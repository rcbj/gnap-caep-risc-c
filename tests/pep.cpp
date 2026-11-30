// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP. These tests do not skip: the image clones iya-pep-c at the
// pinned commit, and a missing engine fails the build. They bind 127.0.0.1:0
// only. The AuthZEN corpus stays in iya-pep-c.

#include "full.hpp"
#include "harness.h"
#include "iya/gnap.hpp"
#include "iya_gnap.h"
#include "pep.hpp"
#include "util.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using iya::gnap::Client;
using iya::gnap::Error;
using iya::gnap::Grant;
using iya::gnap::Json;
using iya::gnap::SignalEvent;
using iya::gnap::SignalsReceiver;
using iya::gnap::Subject;
using iya::gnap::Type;
using iya::gnap::create_self_signed;
using iya::gnap::default_pdp_url;
using iya::gnap::now_ms;
using iya::gnap::resolve_full;
using iya::gnap::subject_for;
using iya::gnap::subject_id;
using iya::gnap::wants_events;

std::string jstr_of(const Json& doc, const char* key) {
  const Json* value = doc.get(key);
  return value != nullptr && value->type == Type::String ? value->text : std::string();
}

#define CHECK(cond)                                                                 \
  do {                                                                              \
    if (!(cond)) {                                                                  \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
      return 1;                                                                     \
    }                                                                               \
  } while (0)

const char* kReadOnly =
    "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" "
    "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>"
    "<Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf><Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\">"
    "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue>"
    "<AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" "
    "AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" "
    "MustBePresent=\"false\"/></Match></AllOf></AnyOf></Target></Rule></Policy>";

struct TempDir {
  std::string path;
  TempDir() {
    char buf[] = "/tmp/gnap-c-pep-XXXXXX";
    if (mkdtemp(buf) != nullptr) path = buf;
  }
  ~TempDir() {
    if (!path.empty()) rmdir(path.c_str());
  }
  std::string file(const char* name) const { return path + "/" + name; }
};

bool write_file(const std::string& path, const std::string& text) {
  std::ofstream out(path, std::ios::binary);
  if (!out) return false;
  out << text;
  return static_cast<bool>(out);
}

Subject person_of(const std::string& sub, bool has_uid, const std::string& uid, const std::string& preferred,
                  const std::string& claims) {
  Subject person;
  person.present = true;
  person.sub = sub;
  person.has_uid = has_uid;
  person.uid = uid;
  person.preferred_username = preferred;
  person.claims_json = claims.empty() ? "{}" : claims;
  return person;
}

Json base_doc(const std::string& private_pem) {
  Json doc = Json::object();
  doc.set("grantEndpoint", Json::str("https://idp.example/gnap"));
  doc.set("application", Json::str("app"));
  doc.set("privateKey", Json::str(private_pem));
  doc.set("keyProof", Json::str("httpsig"));
  return doc;
}

struct HttpHit {
  std::string method;
  std::string path;
};

struct HttpServer {
  int listen_fd = -1;
  int port = 0;
  std::atomic<bool> stop{false};
  std::thread accept_thread;
  std::mutex mu;
  std::vector<std::thread> connections;
  std::vector<HttpHit> hits;
  std::function<std::string(const std::string& method, const std::string& path, const std::string& body, int& status,
                            std::string& type)>
      handler;

  bool start() {
    listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) return false;
    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
    socklen_t len = sizeof(addr);
    if (getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return false;
    port = ntohs(addr.sin_port);
    if (listen(listen_fd, 64) != 0) return false;
    accept_thread = std::thread([this] { accept_loop(); });
    return port != 0;
  }

  void halt() {
    stop = true;
    // shutdown() wakes accept(); the descriptor is closed and cleared only after the accept thread
    // has been joined, so the two threads never touch listen_fd at once.
    if (listen_fd >= 0) ::shutdown(listen_fd, SHUT_RDWR);
    if (accept_thread.joinable()) accept_thread.join();
    if (listen_fd >= 0) {
      ::close(listen_fd);
      listen_fd = -1;
    }
    std::vector<std::thread> mine;
    {
      std::lock_guard<std::mutex> lock(mu);
      mine.swap(connections);
    }
    for (auto& thread : mine)
      if (thread.joinable()) thread.join();
  }

  std::string base() const { return "http://127.0.0.1:" + std::to_string(port); }

  void note(const std::string& method, const std::string& path) {
    std::lock_guard<std::mutex> lock(mu);
    hits.push_back({method, path});
  }

  void accept_loop() {
    while (!stop) {
      int client = ::accept(listen_fd, nullptr, nullptr);
      if (client < 0) break;
      std::lock_guard<std::mutex> lock(mu);
      connections.emplace_back([this, client] { serve(client); });
    }
  }

  void serve(int client) {
    timeval tv{};
    tv.tv_sec = 5;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::string data;
    char buf[4096];
    while (data.find("\r\n\r\n") == std::string::npos) {
      ssize_t n = ::recv(client, buf, sizeof(buf), 0);
      if (n <= 0) {
        ::close(client);
        return;
      }
      data.append(buf, static_cast<size_t>(n));
      if (data.size() > 1024 * 1024) {
        ::close(client);
        return;
      }
    }
    auto header_end = data.find("\r\n\r\n");
    std::string head = data.substr(0, header_end);
    std::string rest = data.substr(header_end + 4);
    auto line_end = head.find("\r\n");
    std::string start = line_end == std::string::npos ? head : head.substr(0, line_end);
    auto sp1 = start.find(' ');
    auto sp2 = sp1 == std::string::npos ? std::string::npos : start.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) {
      ::close(client);
      return;
    }
    std::string method = start.substr(0, sp1);
    std::string target = start.substr(sp1 + 1, sp2 - sp1 - 1);
    auto query = target.find('?');
    std::string path = query == std::string::npos ? target : target.substr(0, query);
    long length = 0;
    auto cl = head.find("\r\nContent-Length:");
    if (cl == std::string::npos) cl = head.find("\r\ncontent-length:");
    if (cl != std::string::npos) {
      length = std::strtol(head.c_str() + cl + 17, nullptr, 10);
    }
    if (length < 0) length = 0;
    while (static_cast<long>(rest.size()) < length) {
      ssize_t n = ::recv(client, buf, sizeof(buf), 0);
      if (n <= 0) break;
      rest.append(buf, static_cast<size_t>(n));
    }
    std::string body = rest.substr(0, static_cast<size_t>(length));
    note(method, path);
    int status = 404;
    std::string type = "application/json";
    std::string payload = "{\"error\":\"not_found\"}";
    try {
      if (handler) payload = handler(method, path, body, status, type);
    } catch (const std::exception& err) {
      status = 500;
      payload = std::string("{\"error\":\"") + err.what() + "\"}";
    }
    std::string raw = "HTTP/1.1 " + std::to_string(status) + (status == 204 ? " No Content" : " OK") +
                      "\r\nContent-Type: " + type + "\r\nContent-Length: " + std::to_string(payload.size()) +
                      "\r\nConnection: close\r\n\r\n" + payload;
    size_t sent = 0;
    while (sent < raw.size()) {
      ssize_t n = ::send(client, raw.data() + sent, raw.size() - sent, MSG_NOSIGNAL);
      if (n <= 0) break;
      sent += static_cast<size_t>(n);
    }
    ::close(client);
  }
};

int test_pdp_url() {
  CHECK(default_pdp_url("https://sts.example/realm/acme/gnap") == "https://sts.example/realm/acme");
  CHECK(default_pdp_url("https://sts.example/realm/acme/as/gnap") == "https://sts.example/realm/acme");
  CHECK(default_pdp_url("https://sts.example/gnap") == "https://sts.example");
  CHECK(default_pdp_url("https://sts.example:8443/realm/acme/gnap/") == "https://sts.example:8443/realm/acme");
  CHECK(default_pdp_url("http://127.0.0.1:9/realm/r/gnap") == "http://127.0.0.1:9/realm/r");
  CHECK(default_pdp_url("not a url") == "");
  CHECK(default_pdp_url("https://idp.example/realm/acme/gnap") != "https://idp.example");
  CHECK(default_pdp_url("https://sts/realm/acme/gnap") == "https://sts/realm/acme");
  CHECK(default_pdp_url("https://sts/gnap") == "https://sts");
  return 0;
}

int test_subject_id() {
  CHECK(subject_id(person_of("pairwise", true, "ada", "Ada", "{\"username\":\"from-token\"}")) == "ada");
  CHECK(subject_id(person_of("pairwise", false, "", "Ada", "{\"username\":\"from-token\"}")) == "from-token");
  CHECK(subject_id(person_of("pairwise", true, "", "Ada", "{\"username\":\"\"}")) == "Ada");
  CHECK(subject_id(person_of("pairwise", false, "", "Ada", "{}")) == "Ada");
  CHECK(subject_id(person_of("pairwise", false, "", "", "{}")) == "pairwise");
  Subject empty = person_of("", false, "", "", "{}");
  empty.present = true;
  CHECK(subject_id(empty) == "");
  auto with_acr = person_of("sub", true, "ada", "", "{\"acr\":\"urn:example:loa2\",\"username\":\"from-token\"}");
  CHECK(subject_id(with_acr) == "ada");
  return 0;
}

int test_add_subjects() {
  auto key = create_self_signed("app", {}, {});
  Json doc = base_doc(key.private_key_pem);
  Json access = Json::array();
  access.push(Json::str("profile"));
  doc.set("access", access);
  Json ssf = Json::object();
  ssf.set("transmitter", Json::str("https://idp.example"));
  doc.set("ssf", ssf);
  auto full = resolve_full(doc.dump(), ".");
  CHECK(full.add_subjects);
  ssf.set("addSubjects", Json::boolean(false));
  doc.set("ssf", ssf);
  auto off = resolve_full(doc.dump(), ".");
  CHECK(!off.add_subjects);
  ssf.set("addSubjects", Json::str("yes"));
  doc.set("ssf", ssf);
  bool threw = false;
  try {
    resolve_full(doc.dump(), ".");
  } catch (const Error& err) {
    threw = true;
    CHECK(err.code == "config");
    CHECK(std::string(err.what()) == "ssf.addSubjects must be true or false");
  }
  CHECK(threw);
  doc.set("signals", Json::boolean(false));
  auto ignored = resolve_full(doc.dump(), ".");
  CHECK(ignored.add_subjects);
  CHECK(ignored.signals == 0);
  return 0;
}

int test_same_key() {
  TempDir dir;
  CHECK(!dir.path.empty());
  auto client_key = create_self_signed("app", {}, {});
  auto other = create_self_signed("pep", {}, {});
  std::string same = dir.file("same.pem");
  std::string different = dir.file("pep.pem");
  CHECK(write_file(same, client_key.private_key_pem));
  CHECK(write_file(different, other.private_key_pem));
  Json doc = base_doc(client_key.private_key_pem);
  doc.set("grantEndpoint", Json::str("https://sts.example/realm/acme/gnap"));
  Json pep = Json::object();
  pep.set("name", Json::str("pep-test"));
  pep.set("assertionKey", Json::str(same));
  pep.set("pdpUrl", Json::str("https://sts.example"));
  pep.set("mode", Json::str("central"));
  doc.set("pep", pep);
  bool threw = false;
  try {
    resolve_full(doc.dump(), dir.path);
  } catch (const Error& err) {
    threw = true;
    CHECK(err.code == "config");
    CHECK(std::string(err.what()) == iya::gnap::kSameKey);
  }
  CHECK(threw);
  pep.set("assertionKey", Json::str(different));
  doc.set("pep", pep);
  auto central = resolve_full(doc.dump(), dir.path);
  CHECK(central.pep.has_value());
  CHECK(!wants_events(&*central.pep));
  pep.set("permitCacheMs", Json::integer(1000));
  doc.set("pep", pep);
  auto cached = resolve_full(doc.dump(), dir.path);
  CHECK(wants_events(&*cached.pep));
  pep = Json::object();
  pep.set("name", Json::str("pep-test"));
  pep.set("assertionKey", Json::str(different));
  pep.set("pdpUrl", Json::str("https://sts.example"));
  doc.set("pep", pep);
  auto local = resolve_full(doc.dump(), dir.path);
  CHECK(wants_events(&*local.pep));
  CHECK(std::string(iya::pep::ModeName(local.pep->GetStatus().mode)) == "local");
  Subject ada = person_of("sub", true, "ada", "", "{\"acr\":\"urn:example:loa2\",\"username\":\"from-token\"}");
  CHECK(subject_for(ada).id == "ada");
  unlink(same.c_str());
  unlink(different.c_str());
  return 0;
}

int test_decide_grant() {
  auto key = create_self_signed("app", {}, {});
  Client client = Client::from_json(base_doc(key.private_key_pem).dump(), ".");
  auto access = iya::pep::Access::Of("read", "order", "42");
  Subject who = person_of("sub", true, "ada", "", "{\"acr\":\"1\"}");
  Grant open;
  open.access_token = "token";
  open.subject = who;
  open.has_expires_at = true;
  open.expires_at_ms = now_ms() + 120000;
  auto none = client.decide_grant(open, access);
  CHECK(none.HttpStatus() == 403);
  CHECK(none.why == "no pep section is configured");
  Grant missing = open;
  missing.subject.present = false;
  auto unnamed = client.decide_grant(missing, access);
  CHECK(unnamed.HttpStatus() == 403);
  CHECK(unnamed.why == "the grant names no subject");
  CHECK(client.decide(Subject{}, access).why == "the grant names no subject");
  Grant expired = open;
  expired.expires_at_ms = 1;
  CHECK(client.decide_grant(expired, access).why == "the grant's access token has expired");
  Grant revoked = open;
  revoked.has_continuation = true;
  revoked.continuation_uri = "https://idp.example/continue/1";
  client.remember_revoked(revoked.continuation_uri);
  CHECK(client.decide_grant(revoked, access).why == "the grant was revoked");
  CHECK(client.decide_grant(revoked, access).HttpStatus() == 403);
  for (int index = 0; index < 10000; index++) {
    client.remember_revoked("https://idp.example/continue/" + std::to_string(index));
  }
  client.remember_revoked("https://idp.example/continue/last");
  Grant oldest = open;
  oldest.has_continuation = true;
  oldest.continuation_uri = "https://idp.example/continue/0";
  Grant newest = open;
  newest.has_continuation = true;
  newest.continuation_uri = "https://idp.example/continue/last";
  CHECK(client.decide_grant(oldest, access).why == "no pep section is configured");
  CHECK(client.decide_grant(newest, access).why == "the grant was revoked");
  return 0;
}

int test_local_mode() {
  std::atomic<bool> policies_up{false};
  std::atomic<int> evaluations{0};
  std::atomic<int> policy_pulls{0};
  HttpServer server;
  server.handler = [&](const std::string& method, const std::string& path, const std::string&, int& status,
                       std::string&) {
    if (method == "POST" && path == "/oauth2/token") {
      status = 200;
      return std::string("{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
    }
    if (method == "POST" && path == "/xacml/pep/register") {
      status = 201;
      return std::string("{\"registered\":true}");
    }
    if (method == "POST" && path == "/xacml/pep/heartbeat") {
      status = 200;
      return std::string("{\"acknowledged\":true,\"current\":true}");
    }
    if (method == "GET" && path == "/xacml/pep/authzen-catalogue") {
      status = 200;
      return std::string(
          "{\"syncToken\":\"c1\",\"rows\":[{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}],"
          "\"settings\":{\"obligationsProfile\":false}}");
    }
    if (path == "/xacml/pep/policies") {
      policy_pulls.fetch_add(1);
      if (method != "GET" || !policies_up.load()) {
        status = 503;
        return std::string("{\"error\":\"server_error\",\"error_description\":\"not now\"}");
      }
      status = 200;
      Json body = Json::object();
      body.set("syncToken", Json::str("p1"));
      Json policies = Json::array();
      Json row = Json::object();
      row.set("policyId", Json::str("orders"));
      row.set("kind", Json::str("Policy"));
      row.set("version", Json::str("1.0"));
      row.set("isRoot", Json::boolean(true));
      row.set("document", Json::str(kReadOnly));
      policies.push(std::move(row));
      body.set("policies", std::move(policies));
      return body.dump();
    }
    if (method == "POST" && path == "/admin-api/pep-audit") {
      status = 200;
      return std::string("{\"acknowledged\":0}");
    }
    if (method == "POST" && path == "/access/v1/evaluation") {
      evaluations.fetch_add(1);
      status = 200;
      return std::string("{\"decision\":true}");
    }
    status = 404;
    return std::string("{\"error\":\"not_found\"}");
  };
  CHECK(server.start());
  TempDir dir;
  CHECK(!dir.path.empty());
  auto client_key = create_self_signed("app", {}, {});
  auto pep_key = create_self_signed("pep", {}, {});
  std::string key_path = dir.file("pep-key.pem");
  CHECK(write_file(key_path, pep_key.private_key_pem));
  Json doc = base_doc(client_key.private_key_pem);
  Json section = Json::object();
  section.set("name", Json::str("pep-test"));
  section.set("mode", Json::str("local"));
  section.set("assertionKey", Json::str(key_path));
  section.set("pdpUrl", Json::str(server.base()));
  section.set("pollIntervalMs", Json::integer(1000));
  section.set("signals", Json::boolean(false));
  doc.set("pep", std::move(section));
  std::unique_ptr<Client> client;
  try {
    client = std::make_unique<Client>(Client::from_json(doc.dump(), dir.path));
  } catch (const std::exception& err) {
    std::fprintf(stderr, "local pep did not start: %s\n", err.what());
    server.halt();
    unlink(key_path.c_str());
    return 1;
  }
  Subject who = person_of("0b6e-pairwise", true, "alice", "alice.token",
                          "{\"acr\":\"urn:example:mfa\",\"amr\":[\"pwd\",\"otp\"],\"auth_time\":1700000000}");
  who.acr = "urn:example:mfa";
  who.amr = {"pwd", "otp"};
  auto closed = client->decide(who, iya::pep::Access::Of("read", "order", "42"));
  int rc = 0;
  if (closed.kind != iya::pep::DecisionKind::Unavailable || closed.HttpStatus() != 403) {
    std::fprintf(stderr, "closed: %s\n", closed.why.c_str());
    rc = 1;
  }
  policies_up = true;
  bool held = false;
  for (int i = 0; rc == 0 && i < 120; i++) {
    if (client->pep() != nullptr && client->pep()->GetStatus().holds_policy) {
      held = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  if (rc == 0 && !held) {
    std::string last = client->pep() == nullptr ? "no pep" : client->pep()->GetStatus().last_error;
    std::fprintf(stderr, "the poll did not pull a policy: %s\n", last.c_str());
    rc = 1;
  }
  if (rc == 0) {
    auto read = client->decide(who, iya::pep::Access::Of("read", "order", "42"));
    auto write = client->decide(who, iya::pep::Access::Of("write", "order", "42"));
    if (!read.IsPermit() || read.HttpStatus() != 200 || write.kind != iya::pep::DecisionKind::Deny ||
        write.HttpStatus() != 403 || evaluations.load() != 0 || policy_pulls.load() < 2) {
      std::fprintf(stderr, "read %s write %s evaluations %d pulls %d\n", read.why.c_str(), write.why.c_str(),
                   evaluations.load(), policy_pulls.load());
      rc = 1;
    }
  }
  client.reset();
  server.halt();
  unlink(key_path.c_str());
  return rc;
}

struct TxState {
  std::mutex mu;
  std::string base;
  std::vector<Json> streams;
  int created = 0;
  std::vector<Json> adds;
  std::vector<Json> removes;
  std::vector<Json> patches;
  int polls_fail = 0;
  std::map<std::string, std::string> queue;
};

std::string sign_set(const std::string& payload) {
  char out[8192];
  if (harness_sign_rs256("{\"alg\":\"RS256\",\"kid\":\"k1\",\"typ\":\"secevent+jwt\"}", payload.c_str(), 0, out,
                         sizeof(out)) != 0) {
    return "";
  }
  return out;
}

bool event_listed(const Json& stream) {
  const Json* requested = stream.get("events_requested");
  if (requested == nullptr || requested->type != Type::Array) return false;
  for (const auto& item : requested->arr)
    if (item.type == Type::String && item.text == iya::pep::kPoliciesChangedEvent) return true;
  return false;
}

int start_tx(HttpServer& server, TxState& state) {
  server.handler = [&](const std::string& method, const std::string& path, const std::string& text, int& status,
                       std::string&) {
    std::lock_guard<std::mutex> lock(state.mu);
    Json parsed = Json::object();
    if (!text.empty()) {
      try {
        parsed = Json::parse(text);
      } catch (const std::exception&) {
        parsed = Json::object();
      }
    }
    if (path == "/.well-known/ssf-configuration") {
      status = 200;
      Json body = Json::object();
      body.set("issuer", Json::str(state.base));
      body.set("jwks_uri", Json::str(state.base + "/jwks"));
      body.set("configuration_endpoint", Json::str(state.base + "/ssf/stream"));
      body.set("add_subject_endpoint", Json::str(state.base + "/ssf/add"));
      body.set("remove_subject_endpoint", Json::str(state.base + "/ssf/remove"));
      Json methods = Json::array();
      methods.push(Json::str("urn:ietf:rfc:8936"));
      body.set("delivery_methods_supported", std::move(methods));
      return body.dump();
    }
    if (path == "/jwks") {
      status = 200;
      return std::string("{\"keys\":[") + harness_rsa_jwk() + "]}";
    }
    if (path == "/ssf/stream" && method == "GET") {
      status = 200;
      Json list = Json::array();
      for (const auto& stream : state.streams) list.push(stream);
      return list.dump();
    }
    if (path == "/ssf/stream" && method == "POST") {
      state.created += 1;
      Json stream = Json::object();
      stream.set("stream_id", Json::str("s" + std::to_string(state.created)));
      stream.set("iss", Json::str(state.base));
      stream.set("aud", Json::str("my-app"));
      Json delivery = Json::object();
      delivery.set("method", Json::str("urn:ietf:rfc:8936"));
      delivery.set("endpoint_url", Json::str(state.base + "/ssf/poll/s" + std::to_string(state.created)));
      stream.set("delivery", std::move(delivery));
      const Json* requested = parsed.get("events_requested");
      if (requested != nullptr) {
        stream.set("events_requested", *requested);
        stream.set("events_delivered", *requested);
      }
      state.streams.push_back(stream);
      status = 201;
      return stream.dump();
    }
    if (path == "/ssf/stream" && method == "PATCH") {
      state.patches.push_back(parsed);
      Json updated = Json::object();
      std::string id = parsed.get("stream_id") && parsed.get("stream_id")->type == Type::String
                           ? parsed.get("stream_id")->text
                           : "";
      for (auto& stream : state.streams) {
        if (stream.get("stream_id") && stream.get("stream_id")->text == id) {
          if (parsed.get("events_requested") != nullptr) {
            stream.set("events_requested", *parsed.get("events_requested"));
            stream.set("events_delivered", *parsed.get("events_requested"));
          }
          updated = stream;
        }
      }
      status = 200;
      return updated.dump();
    }
    if (path == "/ssf/add" && method == "POST") {
      state.adds.push_back(parsed);
      status = 204;
      return std::string();
    }
    if (path == "/ssf/remove" && method == "POST") {
      state.removes.push_back(parsed);
      status = 204;
      return std::string();
    }
    if (path.rfind("/ssf/poll/", 0) == 0) {
      if (state.polls_fail > 0) {
        state.polls_fail -= 1;
        status = 500;
        return std::string("{\"error\":\"down\"}");
      }
      const Json* ack = parsed.get("ack");
      if (ack != nullptr && ack->type == Type::Array) {
        for (const auto& item : ack->arr)
          if (item.type == Type::String) state.queue.erase(item.text);
      }
      Json sets = Json::object();
      for (const auto& item : state.queue) sets.set(item.first, Json::str(item.second));
      Json body = Json::object();
      body.set("sets", std::move(sets));
      body.set("moreAvailable", Json::boolean(false));
      status = 200;
      return body.dump();
    }
    status = 404;
    return std::string("{\"error\":\"not_found\"}");
  };
  if (!server.start()) return 1;
  state.base = server.base();
  return 0;
}

iya::pep::Pep make_pep(const std::string& key_path, iya::pep::Mode mode, const std::string& application,
                       uint64_t cache_ms) {
  auto config = iya::pep::PepConfig::New("pep-test", mode, key_path, "https://sts.example", application);
  config.permit_cache_ms = cache_ms;
  return iya::pep::Pep::Create(std::move(config));
}

SignalsReceiver make_receiver(const std::string& base, iya::pep::Pep* pep) {
  SignalsReceiver receiver(
      base, [](const std::vector<std::string>&, const SignalEvent&) {},
      [](const std::string&, const std::string&, const std::string&) { return std::map<std::string, std::string>{}; },
      60000);
  receiver.use_pep(pep);
  return receiver;
}

int test_policy_event() {
  HttpServer server;
  TxState state;
  CHECK(start_tx(server, state) == 0);
  TempDir dir;
  auto key = create_self_signed("pep", {}, {});
  std::string key_path = dir.file("pep.pem");
  CHECK(write_file(key_path, key.private_key_pem));
  auto pep = make_pep(key_path, iya::pep::Mode::Local, "demo-app", 0);
  auto receiver = make_receiver(state.base, &pep);
  receiver.track("local-1", "urn:uuid:ada", "ada@example.com", "sid-1");
  int rc = 0;
  try {
    receiver.start();
    Json created;
    Json first_subject;
    bool saw_person = false;
    {
      std::lock_guard<std::mutex> lock(state.mu);
      CHECK(!state.streams.empty());
      created = state.streams.back();
      CHECK(!state.adds.empty());
      first_subject = state.adds[0].get("subject") ? *state.adds[0].get("subject") : Json::nul();
      CHECK(state.adds[0].get("verified") && state.adds[0].get("verified")->b);
      for (size_t i = 1; i < state.adds.size(); i++) {
        const Json* subject = state.adds[i].get("subject");
        if (subject && subject->get("format") && subject->get("format")->text == "iss_sub" && subject->get("sub") &&
            subject->get("sub")->text == "urn:uuid:ada" && subject->get("iss") &&
            subject->get("iss")->text == state.base) {
          saw_person = true;
        }
      }
    }
    CHECK(event_listed(created));
    CHECK(first_subject.get("format") && first_subject.get("format")->text == "opaque");
    CHECK(first_subject.get("id") && first_subject.get("id")->text == "demo-app");
    CHECK(saw_person);
    CHECK(std::string(iya::pep::EventStreamName(pep.GetStatus().event_stream)) == "requested");
    Json payload = Json::object();
    payload.set("iss", Json::str(state.base));
    payload.set("aud", Json::str("my-app"));
    payload.set("jti", Json::str("jti-policy"));
    payload.set("iat", Json::integer(1));
    Json events = Json::object();
    Json sync = Json::object();
    sync.set("sync", Json::str("p2"));
    events.set(iya::pep::kPoliciesChangedEvent, std::move(sync));
    payload.set("events", std::move(events));
    std::string token = sign_set(payload.dump());
    CHECK(!token.empty());
    {
      std::lock_guard<std::mutex> lock(state.mu);
      state.queue["jti-policy"] = token;
    }
    receiver.poll_once();
    CHECK(pep.GetStatus().events_received == 1);
    receiver.untrack("local-1");
    bool removed_person = false;
    bool removed_app = false;
    {
      std::lock_guard<std::mutex> lock(state.mu);
      for (const auto& item : state.removes) {
        const Json* subject = item.get("subject");
        if (subject == nullptr || subject->get("format") == nullptr) continue;
        if (subject->get("format")->text == "iss_sub") removed_person = true;
        if (subject->get("format")->text == "opaque") removed_app = true;
      }
    }
    CHECK(removed_person);
    CHECK(!removed_app);
  } catch (const std::exception& err) {
    std::fprintf(stderr, "policy event: %s\n", err.what());
    rc = 1;
  }
  receiver.stop();
  server.halt();
  unlink(key_path.c_str());
  return rc;
}

int test_reused_stream() {
  HttpServer server;
  TxState state;
  CHECK(start_tx(server, state) == 0);
  Json old = Json::object();
  old.set("stream_id", Json::str("old"));
  old.set("iss", Json::str(state.base));
  old.set("aud", Json::str("my-app"));
  Json delivery = Json::object();
  delivery.set("method", Json::str("urn:ietf:rfc:8936"));
  delivery.set("endpoint_url", Json::str(state.base + "/ssf/poll/old"));
  old.set("delivery", std::move(delivery));
  Json events = Json::array();
  events.push(Json::str("https://schemas.openid.net/secevent/caep/event-type/session-revoked"));
  old.set("events_requested", events);
  old.set("events_delivered", events);
  {
    std::lock_guard<std::mutex> lock(state.mu);
    state.streams.push_back(old);
  }
  TempDir dir;
  auto key = create_self_signed("pep", {}, {});
  std::string key_path = dir.file("pep.pem");
  CHECK(write_file(key_path, key.private_key_pem));
  auto pep = make_pep(key_path, iya::pep::Mode::Local, "demo-app", 0);
  auto receiver = make_receiver(state.base, &pep);
  int rc = 0;
  try {
    receiver.start();
    std::lock_guard<std::mutex> lock(state.mu);
    CHECK(!state.patches.empty());
    CHECK(event_listed(state.patches[0]) ||
          (state.patches[0].get("events_requested") && event_listed(state.patches[0])));
    const Json* requested = state.patches[0].get("events_requested");
    bool found = false;
    if (requested && requested->type == Type::Array) {
      for (const auto& item : requested->arr)
        if (item.type == Type::String && item.text == iya::pep::kPoliciesChangedEvent) found = true;
    }
    CHECK(found);
    CHECK(state.created == 0);
  } catch (const std::exception& err) {
    std::fprintf(stderr, "reused stream: %s\n", err.what());
    rc = 1;
  }
  receiver.stop();
  server.halt();
  unlink(key_path.c_str());
  return rc;
}

// Rust's the_peps_stream_state_follows_the_polls: the PEP's view of its event
// stream follows the receiver. Nothing before it starts (down, signals being
// on), what the stream carries once it starts, down after a failed poll (the
// PEP polls its own policies then), back after a good one, and down again once
// stopped.
int test_stream_state() {
  HttpServer server;
  TxState state;
  CHECK(start_tx(server, state) == 0);
  TempDir dir;
  auto key = create_self_signed("pep", {}, {});
  std::string key_path = dir.file("pep.pem");
  CHECK(write_file(key_path, key.private_key_pem));
  auto config = iya::pep::PepConfig::New("pep-test", iya::pep::Mode::Local, key_path, "https://sts.example", "demo-app");
  config.signals = true;
  auto pep = iya::pep::Pep::Create(std::move(config));
  auto receiver = make_receiver(state.base, &pep);
  auto stream_state = [&pep] { return std::string(iya::pep::EventStreamName(pep.GetStatus().event_stream)); };
  int rc = 0;
  try {
    CHECK(stream_state() == "down");
    // start() returns once the background thread's first poll has landed, so
    // the polls below are this test's own.
    receiver.start();
    bool asked = false;
    {
      std::lock_guard<std::mutex> lock(state.mu);
      CHECK(!state.streams.empty());
      asked = event_listed(state.streams.back());
    }
    CHECK(asked);
    CHECK(stream_state() == "requested");
    {
      std::lock_guard<std::mutex> lock(state.mu);
      state.polls_fail = 1;
    }
    bool failed = false;
    try {
      receiver.poll_once();
    } catch (const std::exception&) {
      failed = true;
    }
    CHECK(failed);
    CHECK(stream_state() == "down");
    bool more = true;
    bool good = true;
    try {
      more = receiver.poll_once();
    } catch (const std::exception& err) {
      std::fprintf(stderr, "stream state: the good poll failed: %s\n", err.what());
      good = false;
    }
    CHECK(good);
    CHECK(!more);
    CHECK(stream_state() == "requested");
    receiver.stop();
    CHECK(stream_state() == "down");
  } catch (const std::exception& err) {
    std::fprintf(stderr, "stream state: %s\n", err.what());
    rc = 1;
  }
  receiver.stop();
  server.halt();
  unlink(key_path.c_str());
  return rc;
}

int test_central_without_cache() {
  HttpServer server;
  TxState state;
  CHECK(start_tx(server, state) == 0);
  TempDir dir;
  auto key = create_self_signed("pep", {}, {});
  std::string key_path = dir.file("pep.pem");
  CHECK(write_file(key_path, key.private_key_pem));
  auto pep = make_pep(key_path, iya::pep::Mode::Central, "demo-app", 0);
  auto receiver = make_receiver(state.base, &pep);
  int rc = 0;
  try {
    receiver.start();
    std::lock_guard<std::mutex> lock(state.mu);
    CHECK(!state.streams.empty());
    CHECK(!event_listed(state.streams.back()));
    CHECK(state.adds.empty());
    CHECK(std::string(iya::pep::EventStreamName(pep.GetStatus().event_stream)) == "none");
  } catch (const std::exception& err) {
    std::fprintf(stderr, "central: %s\n", err.what());
    rc = 1;
  }
  receiver.stop();
  server.halt();
  unlink(key_path.c_str());
  return rc;
}

// The C API's decide carries the full access (action and resource properties and
// context) to the PEP, and hands back the Permit's obligations and advice; a Deny
// comes back as one. Then the status is the PEP's, and a receiver whose TLS key is
// the PEP's own key is refused.
int test_c_api_decides() {
  std::mutex mu;
  std::vector<std::string> bodies;
  int answered = 0;
  HttpServer server;
  server.handler = [&](const std::string& method, const std::string& path, const std::string& body, int& status,
                       std::string&) {
    if (method == "POST" && path == "/oauth2/token") {
      status = 200;
      return std::string("{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
    }
    if (method == "POST" && path == "/xacml/pep/register") {
      status = 201;
      return std::string("{\"registered\":true}");
    }
    if (method == "POST" && path == "/xacml/pep/heartbeat") {
      status = 200;
      return std::string("{\"acknowledged\":true,\"current\":true}");
    }
    if (method == "GET" && path == "/xacml/pep/authzen-catalogue") {
      status = 200;
      return std::string(
          "{\"syncToken\":\"c1\",\"rows\":[{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}],"
          "\"settings\":{\"obligationsProfile\":true}}");
    }
    if (method == "POST" && path == "/admin-api/pep-audit") {
      status = 200;
      return std::string("{\"acknowledged\":0}");
    }
    if (method == "POST" && path == "/access/v1/evaluation") {
      std::lock_guard<std::mutex> lock(mu);
      bodies.push_back(body);
      answered += 1;
      status = 200;
      if (answered == 1) {
        return std::string(
            "{\"decision\":true,\"context\":{\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\","
            "\"properties\":{\"acr_value\":\"phr\"}}],\"advice\":[{\"id\":\"urn:example:advice:banner\","
            "\"attributes\":[{\"id\":\"urn:example:text\",\"value\":\"be careful\"}]}]}}");
      }
      return std::string("{\"decision\":false,\"context\":{\"reason_admin\":{\"en\":\"not the owner\"}}}");
    }
    status = 404;
    return std::string("{\"error\":\"not_found\"}");
  };
  CHECK(server.start());
  TempDir dir;
  CHECK(!dir.path.empty());
  auto client_key = create_self_signed("app", {}, {});
  auto pep_key = create_self_signed("pep", {}, {});
  std::string key_path = dir.file("pep-key.pem");
  CHECK(write_file(key_path, pep_key.private_key_pem));
  Json doc = base_doc(client_key.private_key_pem);
  Json section = Json::object();
  section.set("name", Json::str("pep-test"));
  section.set("mode", Json::str("central"));
  section.set("assertionKey", Json::str(key_path));
  section.set("pdpUrl", Json::str(server.base()));
  Json supported = Json::array();
  supported.push(Json::str("step-up"));
  section.set("supportedObligations", std::move(supported));
  doc.set("pep", std::move(section));
  iya_gnap_error err{};
  iya_gnap_client* client = iya_gnap_client_from_json(doc.dump().c_str(), dir.path.c_str(), &err);
  if (client == nullptr) {
    std::fprintf(stderr, "client: %s\n", err.message ? err.message : "");
    server.halt();
    unlink(key_path.c_str());
    return 1;
  }
  int rc = 0;
  auto fail = [&rc](const char* what) {
    std::fprintf(stderr, "FAIL c api: %s\n", what);
    rc = 1;
  };
  iya_gnap_access access{};
  access.action = "read";
  access.resource_type = "order";
  access.resource_id = "42";
  access.action_properties_json = "{\"method\":\"GET\"}";
  access.resource_properties_json = "{\"owner\":\"ada\"}";
  access.context_json = "{\"ip\":\"192.0.2.1\"}";
  const char* who = "{\"sub\":\"pairwise\",\"uid\":\"ada\",\"claims\":{\"acr\":\"urn:example:mfa\"}}";
  iya_gnap_decision decision{};
  if (iya_gnap_decide(client, who, &access, &decision, &err) != 0) fail("decide failed");
  if (std::string(decision.kind) != "permit" || decision.http_status != 200 || decision.permit != 1) fail("not a permit");
  Json obligations = Json::parse(decision.obligations_json ? decision.obligations_json : "null");
  if (obligations.type != Type::Array || obligations.arr.size() != 1 ||
      jstr_of(obligations.arr[0], "id") != "o1" || jstr_of(obligations.arr[0], "type") != "step-up" ||
      obligations.arr[0].get("properties") == nullptr ||
      jstr_of(*obligations.arr[0].get("properties"), "acr_value") != "phr") {
    fail("the obligations");
  }
  Json advice = Json::parse(decision.advice_json ? decision.advice_json : "null");
  if (advice.type != Type::Array || advice.arr.size() != 1 ||
      jstr_of(advice.arr[0], "id") != "urn:example:advice:banner" || advice.arr[0].get("properties") == nullptr ||
      jstr_of(*advice.arr[0].get("properties"), "urn:example:text") != "be careful") {
    fail("the advice");
  }
  iya_gnap_decision_free(&decision);
  if (iya_gnap_decide(client, who, &access, &decision, &err) != 0) fail("second decide failed");
  if (std::string(decision.kind) != "deny" || decision.http_status != 403 || std::string(decision.why) != "not the owner" ||
      std::string(decision.obligations_json) != "[]" || std::string(decision.advice_json) != "[]") {
    fail("not the deny");
  }
  iya_gnap_decision_free(&decision);
  {
    std::lock_guard<std::mutex> lock(mu);
    if (bodies.empty()) {
      fail("no evaluation was sent");
    } else {
      Json sent = Json::parse(bodies[0]);
      const Json* subject = sent.get("subject");
      const Json* action = sent.get("action");
      const Json* resource = sent.get("resource");
      const Json* context = sent.get("context");
      if (subject == nullptr || jstr_of(*subject, "id") != "ada" || subject->get("properties") == nullptr ||
          jstr_of(*subject->get("properties"), "acr") != "urn:example:mfa") {
        fail("the subject");
      }
      if (action == nullptr || jstr_of(*action, "name") != "read" || action->get("properties") == nullptr ||
          jstr_of(*action->get("properties"), "method") != "GET") {
        fail("the action properties");
      }
      if (resource == nullptr || jstr_of(*resource, "id") != "42" || resource->get("properties") == nullptr ||
          jstr_of(*resource->get("properties"), "owner") != "ada") {
        fail("the resource properties");
      }
      if (context == nullptr || jstr_of(*context, "ip") != "192.0.2.1" || jstr_of(*context, "application") != "app") {
        fail("the context");
      }
    }
  }
  char* status = nullptr;
  if (iya_gnap_pep_status(client, &status, &err) != 0 || status == nullptr) {
    fail("status failed");
  } else {
    Json parsed = Json::parse(status);
    if (jstr_of(parsed, "name") != "pep-test" || jstr_of(parsed, "mode") != "central" ||
        jstr_of(parsed, "application") != "app" || jstr_of(parsed, "keyThumbprint").empty() ||
        parsed.get("decisions") == nullptr || parsed.get("decisions")->as_float() != 2) {
      fail("the status");
    }
  }
  iya_gnap_string_free(status);
  if (iya_gnap_has_pep() != 1) fail("has_pep");
  iya_gnap_receiver_options options;
  iya_gnap_receiver_options_init(&options);
  options.transmitter = "https://127.0.0.1:9";
  options.tls_cert = "unused.pem";
  options.tls_key = key_path.c_str();
  options.pep_of = client;
  iya_gnap_error rerr{};
  iya_gnap_receiver* refused = iya_gnap_receiver_create(&options, nullptr, nullptr, nullptr, nullptr, &rerr);
  if (refused != nullptr || rerr.code == nullptr || std::string(rerr.code) != "config" ||
      std::string(rerr.message ? rerr.message : "").find("the PEP's key") == std::string::npos) {
    fail("a receiver on the PEP's key was not refused");
  }
  if (refused != nullptr) iya_gnap_receiver_free(refused);
  iya_gnap_error_clear(&rerr);
  iya_gnap_error_clear(&err);
  iya_gnap_client_free(client);
  server.halt();
  unlink(key_path.c_str());
  return rc;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::fprintf(stderr, "test name required\n");
    return 2;
  }
  std::signal(SIGPIPE, SIG_IGN);
  std::string name = argv[1];
  if (name == "TestThePDPURLIsTheGrantEndpointsRealm") return test_pdp_url();
  if (name == "TestSubjectIDPrefersAccountThenUsernameThenPreferredThenSub") return test_subject_id();
  if (name == "TestAddSubjectsDefaultsOnAndOnlyABoolean") return test_add_subjects();
  if (name == "TestTheAssertionKeyMustNotBeTheClientKey") return test_same_key();
  if (name == "TestDecideGrantDeniesAnEndedGrantWithoutAsking") return test_decide_grant();
  if (name == "TestLocalModeFailsClosedThenDecidesInProcess") return test_local_mode();
  if (name == "TestTheReceiverAsksForThePolicyEventAndNamesTheApplication") return test_policy_event();
  if (name == "TestAReusedStreamGetsThePolicyEventAdded") return test_reused_stream();
  if (name == "TestThePEPsStreamStateFollowsThePolls") return test_stream_state();
  if (name == "TestCentralWithoutACacheDoesNotAskForThePolicyEvent") return test_central_without_cache();
  if (name == "TestTheCAPIDecidesWithFullAccessAndCarriesObligationsAndAdvice") return test_c_api_decides();
  std::fprintf(stderr, "unknown test %s\n", name.c_str());
  return 2;
}

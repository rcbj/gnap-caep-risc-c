// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The concurrency suite (ctest -R concurrency_). Threads start together at a barrier and each
// test repeats for many rounds, against the in-process stub authorization server and
// transmitter (tests/harness.cpp). The docker test stage also runs these under ThreadSanitizer
// (tests/tsan.sh), which is what catches a race that does not change an answer.

#include "harness.h"
#include "iya/gnap.hpp"
#include "iya_gnap.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;
std::mutex g_check_mu;

void check(bool cond, const char* file, int line, const char* text) {
  if (cond) return;
  std::lock_guard<std::mutex> lock(g_check_mu);
  std::fprintf(stderr, "%s:%d: %s\n", file, line, text);
  g_failures++;
}

#define CHECK(cond) check((cond), __FILE__, __LINE__, #cond)

// Releases n threads at once.
class Barrier {
 public:
  explicit Barrier(int n) : n_(n) {}
  void wait() {
    std::unique_lock<std::mutex> lock(mu_);
    int gen = gen_;
    if (++count_ == n_) {
      count_ = 0;
      gen_++;
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [&] { return gen != gen_; });
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  int n_;
  int count_ = 0;
  int gen_ = 0;
};

void together(int n, const std::function<void(int)>& body) {
  Barrier barrier(n);
  std::vector<std::thread> threads;
  for (int i = 0; i < n; i++) {
    threads.emplace_back([&, i] {
      barrier.wait();
      body(i);
    });
  }
  for (auto& thread : threads) thread.join();
}

std::string json_escape(const std::string& in) {
  std::string out;
  for (char c : in) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(c);
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string client_json(const std::string& proof, const std::string& finish_uri, const std::string& extra = "") {
  std::string base = harness_auth_base();
  return "{\"grantEndpoint\":\"" + base + "/gnap\",\"idTokenIssuer\":\"" + base +
         "\",\"application\":\"gnap-caep-risc-c-demo\","
         "\"access\":[\"ssf.read\",\"ssf.manage\"],"
         "\"subIdFormats\":[\"iss_sub\",\"account\",\"opaque\"],\"assertionFormats\":[\"id_token\"],"
         "\"keyProof\":\"" +
         proof + "\",\"privateKey\":\"" + json_escape(harness_auth_client_key()) + "\",\"certificate\":\"" +
         json_escape(harness_auth_client_cert()) + "\",\"finishUri\":\"" + finish_uri +
         "\",\"finishMethod\":\"redirect\",\"tlsCa\":\"" + json_escape(harness_auth_server_cert()) + "\"" + extra + "}";
}

iya::gnap::Client open_client() {
  return iya::gnap::Client::from_json(client_json("mtls", "http://127.0.0.1:3999/callback"), ".");
}

// One person's sign-in: the grant request, then the authorization server's finish redirect.
struct Started {
  std::string pending;
  std::string query;
};

Started start_sign_in(iya::gnap::Client& client, const std::string& who) {
  auto result = client.request_grant();
  Started out;
  out.pending = result.pending_id;
  char location[4096];
  if (harness_finish_location(result.redirect_url.c_str(), who.c_str(), location, sizeof(location)) != 0) {
    throw std::runtime_error("no finish location for " + result.redirect_url);
  }
  std::string text = location;
  auto q = text.find('?');
  out.query = q == std::string::npos ? "" : text.substr(q + 1);
  return out;
}

// One interaction finish, raced by several threads (redirects and pushes): exactly one grant.
int concurrency_one_finish_one_grant() {
  harness_auth_start();
  auto client = open_client();
  const int kThreads = 8;
  const int kRounds = 40;
  for (int round = 0; round < kRounds; round++) {
    harness_clear_seen();
    Started started = start_sign_in(client, "alice");
    std::string hash = started.query.substr(started.query.find("hash=") + 5);
    hash = hash.substr(0, hash.find('&'));
    std::atomic<int> granted{0};
    std::atomic<int> refused{0};
    together(kThreads, [&](int i) {
      try {
        if (i % 4 == 3) {
          client.finish_push_json("{\"hash\":\"" + hash + "\",\"interact_ref\":\"as:alice\"}");
        } else {
          client.finish_redirect(started.query, {started.pending});
        }
        granted++;
      } catch (const iya::gnap::Error&) {
        refused++;
      }
    });
    CHECK(granted.load() == 1);
    CHECK(refused.load() == kThreads - 1);
    CHECK(harness_url_count("/continue") == 1);
  }
  return g_failures ? 1 : 0;
}

// An email is matched only when verified: a sign-in whose email the server
// did not verify has no email, so it is never tracked by it.
int subject_unverified_email_is_not_taken() {
  harness_auth_start();
  auto client = open_client();
  Started verified = start_sign_in(client, "user-ve");
  iya::gnap::Grant one = client.finish_redirect(verified.query, {verified.pending}).grant;
  CHECK(one.subject.email == "user-ve@example.com");
  Started unverified = start_sign_in(client, "unverified-ve");
  iya::gnap::Grant two = client.finish_redirect(unverified.query, {unverified.pending}).grant;
  CHECK(two.subject.present && two.subject.sub == "unverified-ve");
  CHECK(two.subject.email.empty());
  Started as_string = start_sign_in(client, "strverified-ve");
  iya::gnap::Grant three = client.finish_redirect(as_string.query, {as_string.pending}).grant;
  CHECK(three.subject.present && three.subject.email.empty());
  return g_failures ? 1 : 0;
}

// Many people sign in at once through one client: each ends with their own grant and subject.
int concurrency_many_users_sign_in() {
  harness_auth_start();
  auto client = open_client();
  const int kUsers = 12;
  for (int round = 0; round < 5; round++) {
    std::vector<iya::gnap::Grant> grants(kUsers);
    std::vector<std::string> errors(kUsers);
    together(kUsers, [&](int i) {
      std::string who = "user" + std::to_string(round) + "x" + std::to_string(i);
      try {
        Started started = start_sign_in(client, who);
        grants[i] = client.finish_redirect(started.query, {started.pending}).grant;
      } catch (const std::exception& err) {
        errors[i] = err.what();
      }
    });
    std::set<std::string> ids;
    std::set<std::string> tokens;
    for (int i = 0; i < kUsers; i++) {
      std::string who = "user" + std::to_string(round) + "x" + std::to_string(i);
      if (!errors[i].empty()) std::fprintf(stderr, "%s: %s\n", who.c_str(), errors[i].c_str());
      CHECK(errors[i].empty());
      CHECK(grants[i].subject.present && grants[i].subject.sub == who);
      CHECK(grants[i].subject.email == who + "@example.com");
      CHECK(grants[i].access_token == "access-" + who);
      ids.insert(grants[i].grant_id);
      tokens.insert(grants[i].access_token);
    }
    CHECK(ids.size() == static_cast<size_t>(kUsers));
    CHECK(tokens.size() == static_cast<size_t>(kUsers));
  }
  return g_failures ? 1 : 0;
}

iya::gnap::Grant signed_in(iya::gnap::Client& client, const std::string& who) {
  Started started = start_sign_in(client, who);
  return client.finish_redirect(started.query, {started.pending}).grant;
}

// Rotation of one grant is single-flight: one request, every caller gets the same new token.
// Different grants each rotate once. ensure_fresh shares the same flight.
int concurrency_rotate_single_flight() {
  harness_auth_start();
  harness_auth_reset();
  harness_set_strict_manage(1);
  harness_set_rotate_delay_ms(150);
  auto client = open_client();
  const int kThreads = 8;
  for (int round = 0; round < 5; round++) {
    std::string who = "rot" + std::to_string(round);
    iya::gnap::Grant grant = signed_in(client, who);
    harness_clear_seen();
    std::vector<std::string> got(kThreads);
    std::vector<std::string> errors(kThreads);
    together(kThreads, [&](int i) {
      try {
        if (i % 2 == 0) {
          got[i] = client.rotate(grant).access_token;
        } else {
          iya::gnap::Grant expiring = grant;
          expiring.has_expires_at = true;
          expiring.expires_at_ms = 0;
          got[i] = client.ensure_fresh(expiring).access_token;
        }
      } catch (const std::exception& err) {
        errors[i] = err.what();
      }
    });
    std::string path = "/token/grant-" + who;
    CHECK(harness_url_count(path.c_str()) == 1);
    for (int i = 0; i < kThreads; i++) {
      if (!errors[i].empty()) std::fprintf(stderr, "rotate %d: %s\n", i, errors[i].c_str());
      CHECK(errors[i].empty());
      CHECK(!got[i].empty() && got[i] == got[0]);
    }
    CHECK(got[0] != grant.access_token);
  }
  // Different grants: each rotates exactly once, and each caller gets its own grant's token.
  const int kGrants = 4;
  std::vector<iya::gnap::Grant> grants;
  for (int i = 0; i < kGrants; i++) grants.push_back(signed_in(client, "many" + std::to_string(i)));
  harness_clear_seen();
  std::vector<std::string> got(kGrants * 2);
  together(kGrants * 2, [&](int i) {
    try {
      got[i] = client.rotate(grants[i % kGrants]).access_token;
    } catch (const std::exception& err) {
      std::fprintf(stderr, "rotate many: %s\n", err.what());
    }
  });
  for (int i = 0; i < kGrants; i++) {
    std::string path = "/token/grant-many" + std::to_string(i);
    CHECK(harness_url_count(path.c_str()) == 1);
    CHECK(!got[i].empty() && got[i] == got[i + kGrants]);
    CHECK(got[i].find("grant-many" + std::to_string(i)) != std::string::npos);
  }
  harness_auth_reset();
  return g_failures ? 1 : 0;
}

struct Ended {
  std::mutex mu;
  std::vector<std::string> ids;
};

std::unique_ptr<iya::gnap::SignalsReceiver> receiver_for(Ended& ended) {
  auto receiver = std::make_unique<iya::gnap::SignalsReceiver>(
      harness_tx_base(),
      [&ended](const std::vector<std::string>& ids, const iya::gnap::SignalEvent&) {
        std::lock_guard<std::mutex> lock(ended.mu);
        ended.ids.insert(ended.ids.end(), ids.begin(), ids.end());
      },
      [](const std::string&, const std::string&, const std::string&) {
        return std::map<std::string, std::string>{{"authorization", "GNAP app-token"}};
      },
      60000);
  return receiver;
}

// Concurrent track and untrack of the same person: when every session is gone the stream no
// longer carries the person, and while one is tracked it does.
int concurrency_track_untrack_same_person() {
  harness_tx_start();
  harness_tx_set_subjects(1);
  harness_tx_set_subject_delay_ms(15);
  Ended ended;
  auto receiver = receiver_for(ended);
  receiver->start();
  const int kThreads = 6;
  for (int round = 0; round < 12; round++) {
    std::string person = "pat" + std::to_string(round);
    together(kThreads, [&](int i) {
      std::string id = person + "-s" + std::to_string(i);
      receiver->track(id, person, "", "");
      receiver->untrack(id);
    });
    CHECK(harness_tx_subscribed(person.c_str()) == 0);
    // One thread signs a session in while another signs the same session out, at varying moments
    // (the sign-out may land while the Add Subject is still in flight). Once everybody is out,
    // the person is not subscribed.
    together(kThreads, [&](int i) {
      std::string id = person + "-x" + std::to_string(i % (kThreads / 2));
      if (i < kThreads / 2) {
        receiver->track(id, person, "", "");
      } else {
        std::this_thread::sleep_for(std::chrono::milliseconds((round * 7 + i * 5) % 25));
        receiver->untrack(id);
      }
    });
    for (int i = 0; i < kThreads / 2; i++) receiver->untrack(person + "-x" + std::to_string(i));
    CHECK(harness_tx_subscribed(person.c_str()) == 0);
    // Mixed: half stay tracked, so the person must stay subscribed.
    together(kThreads, [&](int i) {
      std::string id = person + "-k" + std::to_string(i);
      receiver->track(id, person, "", "");
      if (i % 2 == 0) receiver->untrack(id);
    });
    CHECK(harness_tx_subscribed(person.c_str()) == 1);
    for (int i = 1; i < kThreads; i += 2) receiver->untrack(person + "-k" + std::to_string(i));
    CHECK(harness_tx_subscribed(person.c_str()) == 0);
  }
  receiver->stop();
  return g_failures ? 1 : 0;
}

// The receiver's index, keys, configuration and stream under concurrent track, untrack, poll,
// stream id (C++ and C), verify and TLS changes, with events arriving. No crash, no lost
// session, and (under TSan) no race.
int concurrency_receiver_shared_state() {
  harness_tx_start();
  Ended ended;
  auto receiver = receiver_for(ended);
  receiver->start();
  std::string stream = receiver->stream_id();
  CHECK(!stream.empty());
  const int kThreads = 8;
  for (int round = 0; round < 10; round++) {
    char jti[64];
    harness_tx_deliver(iya::gnap::kEventCredentialChange, "{\"format\":\"email\",\"email\":\"nobody@example.com\"}", 0, jti,
                       sizeof(jti));
    together(kThreads, [&](int i) {
      std::string id = "r" + std::to_string(round) + "-" + std::to_string(i);
      for (int k = 0; k < 5; k++) {
        switch ((i + k) % 5) {
          case 0:
            receiver->track(id, "p" + std::to_string(i), "p" + std::to_string(i) + "@example.com", "");
            break;
          case 1:
            receiver->poll_once();
            break;
          case 2:
            CHECK(receiver->stream_id() == stream);
            break;
          case 3:
            receiver->verify_stream("state-" + id);
            break;
          default:
            receiver->set_tls(iya::gnap::TlsOpt{});
            break;
        }
      }
    });
  }
  receiver->stop();

  // The C getter: every thread's pointer stays valid and reads the stream id.
  iya_gnap_error err;
  std::memset(&err, 0, sizeof(err));
  iya_gnap_receiver_options options;
  iya_gnap_receiver_options_init(&options);
  options.transmitter = harness_tx_base();
  options.poll_interval_ms = 60000;
  iya_gnap_receiver* c_receiver = iya_gnap_receiver_create(
      &options, [](const char* const*, size_t, void*) {}, nullptr,
      [](const char*, const char*, const char*, void*) -> char* {
        char* out = static_cast<char*>(std::malloc(64));
        std::snprintf(out, 64, "{\"authorization\":\"GNAP app-token\"}");
        return out;
      },
      nullptr, &err);
  CHECK(c_receiver != nullptr);
  if (c_receiver != nullptr) {
    CHECK(iya_gnap_receiver_start(c_receiver, &err) == 0);
    std::vector<const char*> seen(kThreads, nullptr);
    together(kThreads, [&](int i) {
      for (int k = 0; k < 50; k++) seen[i] = iya_gnap_receiver_stream_id(c_receiver);
    });
    std::string first = seen[0] == nullptr ? "" : seen[0];
    CHECK(!first.empty());
    for (const char* one : seen) CHECK(one != nullptr && first == one);
    iya_gnap_receiver_stop(c_receiver);
    iya_gnap_receiver_free(c_receiver);
  }
  iya_gnap_error_clear(&err);
  return g_failures ? 1 : 0;
}

// A session-revoked event about one person ends that person's sessions only, while others are
// signed in, and concurrent polls deliver it once.
int concurrency_session_revoked_ends_only_that_person() {
  harness_tx_start();
  Ended ended;
  auto receiver = receiver_for(ended);
  receiver->start();
  for (int round = 0; round < 10; round++) {
    std::string a = "ann" + std::to_string(round);
    std::string b = "bob" + std::to_string(round);
    together(4, [&](int i) {
      if (i < 2) receiver->track(a + "-" + std::to_string(i), a, a + "@example.com", "");
      else receiver->track(b + "-" + std::to_string(i), b, b + "@example.com", "");
    });
    {
      std::lock_guard<std::mutex> lock(ended.mu);
      ended.ids.clear();
    }
    std::string sub = std::string("{\"format\":\"iss_sub\",\"iss\":\"") + harness_tx_base() + "\",\"sub\":\"" + a + "\"}";
    char jti[64];
    harness_tx_deliver(iya::gnap::kEventSessionRevoked, sub.c_str(), 0, jti, sizeof(jti));
    together(4, [&](int) { receiver->poll_once(); });
    receiver->poll_once();
    std::lock_guard<std::mutex> lock(ended.mu);
    std::set<std::string> got(ended.ids.begin(), ended.ids.end());
    CHECK(got.size() == 2);
    CHECK(got.count(a + "-0") == 1 && got.count(a + "-1") == 1);
    for (const auto& id : got) CHECK(id.rfind(b, 0) != 0);
    receiver->untrack(b + "-2");
    receiver->untrack(b + "-3");
  }
  receiver->stop();
  return g_failures ? 1 : 0;
}

// An account-wide event whose subject is complex {user, session} ends every
// session of the user, and one naming only a session ends every session of
// that session's person; session-revoked alone narrows to the session.
int concurrency_account_event_ends_every_session() {
  harness_tx_start();
  Ended ended;
  auto receiver = receiver_for(ended);
  receiver->start();
  std::string iss = harness_tx_base();
  std::string user = "{\"format\":\"iss_sub\",\"iss\":\"" + iss + "\",\"sub\":\"cara\"}";
  std::string session = "{\"format\":\"opaque\",\"id\":\"IDP-1\"}";
  std::string with_user = "{\"format\":\"complex\",\"user\":" + user + ",\"session\":" + session + "}";
  std::string only_session = "{\"format\":\"complex\",\"session\":" + session + "}";
  auto run = [&](const char* event, const std::string& subject) {
    together(3, [&](int i) {
      if (i == 0) receiver->track("cara-1", "cara", "", "IDP-1");
      else if (i == 1) receiver->track("cara-2", "cara", "", "IDP-2");
      else receiver->track("dan-1", "dan", "", "IDP-3");
    });
    {
      std::lock_guard<std::mutex> lock(ended.mu);
      ended.ids.clear();
    }
    char jti[64];
    harness_tx_deliver(event, subject.c_str(), 0, jti, sizeof(jti));
    together(3, [&](int) { receiver->poll_once(); });
    receiver->poll_once();
    std::set<std::string> got;
    {
      std::lock_guard<std::mutex> lock(ended.mu);
      got.insert(ended.ids.begin(), ended.ids.end());
    }
    receiver->untrack("cara-1");
    receiver->untrack("cara-2");
    receiver->untrack("dan-1");
    return got;
  };
  std::set<std::string> both = {"cara-1", "cara-2"};
  for (int round = 0; round < 3; round++) {
    for (const char* event : {iya::gnap::kEventAccountDisabled, iya::gnap::kEventCredentialCompromise}) {
      CHECK(run(event, with_user) == both);
      CHECK(run(event, only_session) == both);
    }
    CHECK(run(iya::gnap::kEventSessionRevoked, with_user) == std::set<std::string>{"cara-1"});
  }
  receiver->stop();
  return g_failures ? 1 : 0;
}

// Polls racing stop() and start(): no crash, no deadlock, and the receiver polls again after.
int concurrency_poll_versus_stop() {
  harness_tx_start();
  Ended ended;
  auto receiver = receiver_for(ended);
  for (int round = 0; round < 10; round++) {
    receiver->start();
    together(6, [&](int i) {
      try {
        if (i == 0) receiver->stop();
        else if (i == 1) receiver->start();
        else receiver->poll_once();
      } catch (const std::exception& err) {
        std::fprintf(stderr, "poll versus stop: %s\n", err.what());
      }
    });
    receiver->stop();
  }
  receiver->start();
  CHECK(receiver->poll_once() == false);
  receiver->stop();
  return g_failures ? 1 : 0;
}

// ---- The demo, run as its own process against the stubs, with several cookie jars. ----

int free_port() {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  socklen_t len = sizeof(addr);
  getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
  int port = ntohs(addr.sin_port);
  ::close(fd);
  return port;
}

int connect_to(int port) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(static_cast<uint16_t>(port));
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  timeval tv{};
  tv.tv_sec = 20;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  return fd;
}

struct Reply {
  int status = 0;
  std::map<std::string, std::string> cookies;
  std::string location;
  std::string body;
};

// A browser: one cookie jar.
struct Jar {
  int port = 0;
  std::map<std::string, std::string> cookies;

  Reply send(const std::string& method, const std::string& target) {
    Reply reply;
    int fd = connect_to(port);
    if (fd < 0) return reply;
    std::string cookie;
    for (const auto& item : cookies) {
      if (!cookie.empty()) cookie += "; ";
      cookie += item.first + "=" + item.second;
    }
    std::string request = method + " " + target + " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n";
    if (!cookie.empty()) request += "Cookie: " + cookie + "\r\n";
    request += "\r\n";
    ::send(fd, request.data(), request.size(), MSG_NOSIGNAL);
    std::string raw;
    char buf[4096];
    while (true) {
      ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) break;
      raw.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    auto split = raw.find("\r\n\r\n");
    if (split == std::string::npos) return reply;
    std::string head = raw.substr(0, split);
    reply.body = raw.substr(split + 4);
    reply.status = std::atoi(head.substr(head.find(' ') + 1, 3).c_str());
    size_t at = head.find("\r\n");
    while (at != std::string::npos && at < head.size()) {
      size_t next = head.find("\r\n", at + 2);
      std::string line = head.substr(at + 2, next == std::string::npos ? std::string::npos : next - at - 2);
      std::string lower = line;
      for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
      if (lower.rfind("location:", 0) == 0) reply.location = line.substr(line.find(':') + 2);
      if (lower.rfind("set-cookie:", 0) == 0) {
        std::string value = line.substr(line.find(':') + 2);
        std::string pair = value.substr(0, value.find(';'));
        auto eq = pair.find('=');
        std::string name = pair.substr(0, eq);
        std::string content = pair.substr(eq + 1);
        reply.cookies[name] = value;
        if (content.empty()) cookies.erase(name);
        else cookies[name] = content;
      }
      at = next;
    }
    return reply;
  }

  // GET /login, the approval at the authorization server, then the finish redirect.
  bool sign_in(const std::string& who) {
    Reply login = send("GET", "/login");
    if (login.status != 302) return false;
    char location[4096];
    if (harness_finish_location(login.location.c_str(), who.c_str(), location, sizeof(location)) != 0) return false;
    std::string finish = location;
    auto path = finish.find("/callback");
    Reply done = send("GET", finish.substr(path));
    return done.status == 303 && done.cookies.count("gnap_caep_risc_c_sid") == 1;
  }

  std::string status() { return send("GET", "/live-status").body; }
};

bool signed_in_as(const std::string& status, const std::string& who) {
  return status.find("\"signedIn\":true") != std::string::npos && status.find(who) != std::string::npos;
}

bool signed_out(const std::string& status) { return status.find("\"signedIn\":false") != std::string::npos; }

int concurrency_demo_many_browsers(const char* demo_path) {
  if (demo_path == nullptr) {
    std::fprintf(stderr, "the demo binary's path is the second argument\n");
    return 1;
  }
  harness_auth_start();
  harness_auth_reset();
  harness_tx_start();
  int port = free_port();
  char dir_template[] = "/tmp/gnap-demo-XXXXXX";
  std::string dir = mkdtemp(dir_template);
  std::string config = dir + "/gnap.json";
  {
    std::string extra = std::string(",\"ssf\":{\"transmitter\":\"") + harness_tx_base() + "\",\"pollIntervalMs\":200}";
    std::ofstream out(config);
    out << client_json("mtls", "http://127.0.0.1:" + std::to_string(port) + "/callback", extra);
  }
  pid_t child = fork();
  if (child == 0) {
    std::string port_env = std::to_string(port);
    setenv("PORT", port_env.c_str(), 1);
    setenv("GNAP_CONFIG", config.c_str(), 1);
    execl(demo_path, demo_path, static_cast<char*>(nullptr));
    _exit(127);
  }
  bool up = false;
  for (int i = 0; i < 200 && !up; i++) {
    Jar probe{port, {}};
    up = probe.send("GET", "/healthz").body == "ok";
    if (!up) std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  CHECK(up);
  if (up) {
    // Two clients that connect and send nothing: a demo that served one request at a time would
    // wait on them, and nobody below would be served in time.
    int idle_a = connect_to(port);
    int idle_b = connect_to(port);
    const int kUsers = 8;
    std::vector<Jar> jars(kUsers, Jar{port, {}});
    std::vector<int> ok(kUsers, 0);
    auto began = std::chrono::steady_clock::now();
    together(kUsers, [&](int i) { ok[i] = jars[i].sign_in("dm" + std::to_string(i)) ? 1 : 0; });
    double took = std::chrono::duration<double>(std::chrono::steady_clock::now() - began).count();
    CHECK(took < 10.0);
    for (int i = 0; i < kUsers; i++) {
      CHECK(ok[i] == 1);
      std::string status = jars[i].status();
      CHECK(signed_in_as(status, "dm" + std::to_string(i) + "@example.com"));
      for (int j = 0; j < kUsers; j++)
        if (j != i) CHECK(status.find("dm" + std::to_string(j) + "@") == std::string::npos);
    }
    // One sign-out leaves everybody else signed in.
    jars[0].send("POST", "/logout");
    CHECK(signed_out(jars[0].status()));
    for (int i = 1; i < kUsers; i++) CHECK(signed_in_as(jars[i].status(), "dm" + std::to_string(i) + "@"));
    // A session-revoked event about dm1 ends dm1's session only.
    std::string sub = std::string("{\"format\":\"iss_sub\",\"iss\":\"") + harness_tx_base() + "\",\"sub\":\"dm1\"}";
    char jti[64];
    harness_tx_deliver(iya::gnap::kEventSessionRevoked, sub.c_str(), 0, jti, sizeof(jti));
    bool gone = false;
    for (int i = 0; i < 100 && !gone; i++) {
      gone = signed_out(jars[1].status());
      if (!gone) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    CHECK(gone);
    for (int i = 2; i < kUsers; i++) CHECK(signed_in_as(jars[i].status(), "dm" + std::to_string(i) + "@"));
    // Signing in again in the same browser replaces its session; the one replaced is ended.
    CHECK(jars[2].sign_in("dm2b"));
    CHECK(signed_in_as(jars[2].status(), "dm2b@"));
    CHECK(harness_url_count("/continue/grant-dm2") == 1);
    CHECK(harness_url_count("/continue/grant-dm0") == 1);
    CHECK(harness_url_count("/continue/grant-dm3") == 0);
    // Every transmitter call was the application's own client-only grant, never a person's.
    CHECK(harness_tx_other_authorizations("GNAP app-token") == 0);
    if (idle_a >= 0) ::close(idle_a);
    if (idle_b >= 0) ::close(idle_b);
  }
  kill(child, SIGTERM);
  int wstatus = 0;
  waitpid(child, &wstatus, 0);
  std::remove(config.c_str());
  rmdir(dir.c_str());
  return g_failures ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  std::string name = argv[1];
  int rc = 2;
  try {
    if (name == "concurrency_one_finish_one_grant") rc = concurrency_one_finish_one_grant();
    else if (name == "concurrency_many_users_sign_in") rc = concurrency_many_users_sign_in();
    else if (name == "subject_unverified_email_is_not_taken") rc = subject_unverified_email_is_not_taken();
    else if (name == "concurrency_rotate_single_flight") rc = concurrency_rotate_single_flight();
    else if (name == "concurrency_track_untrack_same_person") rc = concurrency_track_untrack_same_person();
    else if (name == "concurrency_receiver_shared_state") rc = concurrency_receiver_shared_state();
    else if (name == "concurrency_session_revoked_ends_only_that_person") rc = concurrency_session_revoked_ends_only_that_person();
    else if (name == "concurrency_poll_versus_stop") rc = concurrency_poll_versus_stop();
    else if (name == "concurrency_account_event_ends_every_session") rc = concurrency_account_event_ends_every_session();
    else if (name == "concurrency_demo_many_browsers") rc = concurrency_demo_many_browsers(argc > 2 ? argv[2] : nullptr);
  } catch (const std::exception& err) {
    std::fprintf(stderr, "%s: %s\n", name.c_str(), err.what());
    rc = 1;
  }
  harness_auth_stop();
  harness_tx_stop();
  if (g_failures != 0) return 1;
  return rc;
}

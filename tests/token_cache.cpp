// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The client's own cache of grants in progress (docs/token-cache.md): sealed
// entries, ids and finish hashes kept as HMACs, a random pending id, push
// finishes over sealed entries, redaction, and the opt-in hardening;
// concurrency with threads
// released together over many rounds. ctest runs each case by name (tc_*);
// the Docker test stage runs them again under ThreadSanitizer.

#include "harness.h"
#include "iya/gnap.hpp"
#include "iya_gnap.h"

#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "token_cache.hpp"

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


namespace tc = iya::gnap::tokencache;

std::string query_value(const std::string& query, const std::string& name) {
  auto at = query.find(name + "=");
  if (at == std::string::npos) return {};
  std::string value = query.substr(at + name.size() + 1);
  return value.substr(0, value.find('&'));
}

int tc_envelope() {
  tc::SecretKey key(std::string(32, 'a'));
  std::string one = tc::Seal(key, "k1", "ns", "slot", "plain");
  std::string two = tc::Seal(key, "k1", "ns", "slot", "plain");
  CHECK(one != two);
  CHECK(one.find("plain") == std::string::npos);
  std::string out;
  CHECK(tc::Open(key, "ns", "slot", one, out) && out == "plain");
  CHECK(!tc::Open(key, "ns", "other", one, out));
  CHECK(!tc::Open(key, "other", "slot", one, out));
  CHECK(!tc::Open(tc::SecretKey(std::string(32, 'b')), "ns", "slot", one, out));
  std::string flipped = one;
  size_t ct = flipped.find("\"ct\":\"") + 7;
  flipped[ct] = flipped[ct] == 'A' ? 'B' : 'A';
  CHECK(!tc::Open(key, "ns", "slot", flipped, out));
  CHECK(tc::SlotKey(&key, "ns", "a") != tc::SlotKey(nullptr, "ns", "a"));
  return g_failures;
}

// The pending id is a random value of the client's own: never sent to the
// authorization server, different every time; the finish works for that id
// only, and once.
int tc_pending_id_is_random() {
  harness_auth_start();
  auto client = open_client();
  std::string last;
  for (int round = 0; round < 5; round++) {
    Started s = start_sign_in(client, "ada");
    CHECK(std::string(harness_last_post_gnap_body()).find(s.pending) == std::string::npos);
    CHECK(s.pending.size() >= 40);
    CHECK(s.pending != last);
    last = s.pending;
    bool refused = false;
    try {
      client.finish_redirect(s.query, {"not-" + s.pending});
    } catch (const iya::gnap::Error&) {
      refused = true;
    }
    CHECK(refused);
    auto done = client.finish_redirect(s.query, {s.pending});
    CHECK(!done.grant.access_token.empty());
    refused = false;
    try {
      client.finish_redirect(s.query, {s.pending});
    } catch (const iya::gnap::Error& e) {
      refused = std::string(e.what()).find(s.pending) == std::string::npos;
    }
    CHECK(refused);
  }
  return g_failures;
}

// Push finishes over sealed entries: each finds its own grant in progress,
// once; a wrong hash and a second push are refused; eight pushes at once,
// round after round, each give their own grant.
int tc_push_finish_sealed() {
  harness_auth_start();
  auto client = open_client();
  for (int round = 0; round < 5; round++) {
    std::vector<Started> started(8);
    for (int i = 0; i < 8; i++) started[i] = start_sign_in(client, "push-" + std::to_string(i));
    auto push = [&](int i, const std::string& hash) {
      return client.finish_push_json("{\"hash\":\"" + hash + "\",\"interact_ref\":\"" +
                                     query_value(started[i].query, "interact_ref") + "\"}");
    };
    bool refused = false;
    try {
      push(0, query_value(started[1].query, "hash"));
    } catch (const iya::gnap::Error&) {
      refused = true;
    }
    CHECK(refused);
    std::atomic<int> granted{0};
    together(8, [&](int i) {
      try {
        auto done = push(i, query_value(started[i].query, "hash"));
        if (!done.grant.access_token.empty()) granted++;
      } catch (const iya::gnap::Error&) {
      }
    });
    CHECK(granted == 8);
    refused = false;
    try {
      push(0, query_value(started[0].query, "hash"));
    } catch (const iya::gnap::Error&) {
      refused = true;
    }
    CHECK(refused);
  }
  return g_failures;
}

// A revoked grant is refused after revoke, by its continuation URI's HMAC.
int tc_revoked_is_remembered() {
  harness_auth_start();
  auto client = open_client();
  Started s = start_sign_in(client, "ada");
  auto done = client.finish_redirect(s.query, {s.pending});
  CHECK(client.grant_refusal(done.grant).empty());
  client.remember_revoked(done.grant.continuation_uri);
  CHECK(client.grant_refusal(done.grant) == "the grant was revoked");
  return g_failures;
}

int tc_redaction() {
  harness_auth_start();
  auto client = open_client();
  Started s = start_sign_in(client, "ada");
  auto done = client.finish_redirect(s.query, {s.pending});
  iya::gnap::KeyMaterial key;
  key.private_key_pem = harness_auth_client_key();
  iya::gnap::TlsOpt tls = client.tls();
  iya::gnap::GrantResult result;
  result.pending_id = s.pending;
  std::ostringstream out;
  out << done.grant << done << key << tls << result;
  std::string text = out.str();
  for (const std::string& secret : {done.grant.access_token, done.grant.manage_token, done.grant.continuation_token,
                                    done.grant.continuation_uri, done.grant.manage_uri, key.private_key_pem, s.pending})
    CHECK(secret.empty() || text.find(secret) == std::string::npos);
  CHECK(text.find("<redacted>") != std::string::npos);
  return g_failures;
}

int tc_hardening() {
  CHECK(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 1);
  iya::gnap::harden_process(iya::gnap::kHardenAll);
  struct rlimit core;
  CHECK(getrlimit(RLIMIT_CORE, &core) == 0 && core.rlim_cur == 0);
  CHECK(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0);
  CHECK(tc::LockingKeys());
  iya_gnap_error err{};
  CHECK(iya_gnap_harden_process(IYA_GNAP_HARDEN_NO_CORE_FILES, &err) == 0);
  return g_failures;
}

// Many people start and finish at once, round after round: each gets their
// own grant, and a finish for another person's pending id is refused.
int tc_concurrency_sealed_pending() {
  harness_auth_start();
  auto client = open_client();
  for (int round = 0; round < 10; round++) {
    std::vector<Started> started(8);
    together(8, [&](int i) { started[i] = start_sign_in(client, "user-" + std::to_string(i)); });
    std::atomic<int> granted{0};
    std::atomic<int> crossed{0};
    together(8, [&](int i) {
      try {
        client.finish_redirect(started[i].query, {started[(i + 1) % 8].pending});
        crossed++;
      } catch (const iya::gnap::Error&) {
      }
      try {
        auto done = client.finish_redirect(started[i].query, {started[i].pending});
        if (!done.grant.access_token.empty()) granted++;
      } catch (const iya::gnap::Error&) {
      }
    });
    CHECK(crossed == 0);
    CHECK(granted == 8);
  }
  return g_failures;
}

}  // namespace

int main(int argc, char** argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc < 2) return 2;
  std::string name = argv[1];
  std::map<std::string, std::function<int()>> cases = {
      {"tc_envelope", tc_envelope},
      {"tc_pending_id_is_random", tc_pending_id_is_random},
      {"tc_push_finish_sealed", tc_push_finish_sealed},
      {"tc_revoked_is_remembered", tc_revoked_is_remembered},
      {"tc_redaction", tc_redaction},
      {"tc_hardening", tc_hardening},
      {"tc_concurrency_sealed_pending", tc_concurrency_sealed_pending},
  };
  auto it = cases.find(name);
  if (it == cases.end()) {
    std::fprintf(stderr, "no case %s\n", name.c_str());
    return 2;
  }
  int rc = 1;
  try {
    rc = it->second();
  } catch (const std::exception& e) {
    std::fprintf(stderr, "%s threw: %s\n", name.c_str(), e.what());
    rc = 1;
  }
  harness_auth_stop();
  if (rc == 0) std::printf("ok %s\n", name.c_str());
  return rc == 0 ? 0 : 1;
}

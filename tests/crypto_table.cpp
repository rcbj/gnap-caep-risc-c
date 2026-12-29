// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The algorithm table (src/crypto_table.cpp): one row for every algorithm the
// library handles and none for anything else; every Iya row says what moving
// it to the standard library waits for (this test prints that checklist); the
// two providers working at once, from threads started together at a barrier,
// on the interoperability vectors; and base64url decoded strictly.

#include "crypto_table.hpp"
#include "sigalg.hpp"
#include "signer.hpp"
#include "jws_forge.hpp"
#include "sig_vectors_lib.hpp"
#include "vector_json.hpp"

#include <condition_variable>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace crypto = iya::gnap::crypto;
namespace sigalg = iya::gnap::sigalg;

namespace {

int failures = 0;
std::mutex failures_mutex;

void check(bool ok, const std::string& what) {
  if (!ok) {
    std::lock_guard<std::mutex> lock(failures_mutex);
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

std::set<std::string> rows_of(crypto::Family family) {
  std::set<std::string> out;
  for (const auto& row : crypto::table())
    if (row.family == family) out.insert(row.id);
  return out;
}

void expect_rows(crypto::Family family, const std::vector<std::string>& handled) {
  std::set<std::string> want(handled.begin(), handled.end());
  std::set<std::string> have = rows_of(family);
  for (const auto& id : want) check(have.count(id) == 1, std::string(crypto::family_name(family)) + ": no row for " + id);
  for (const auto& id : have) check(want.count(id) == 1, std::string(crypto::family_name(family)) + ": a row for " + id + ", which is not handled");
}

void TestEveryAlgorithmHasOneRow() {
  std::map<std::pair<int, std::string>, int> seen;
  for (const auto& row : crypto::table()) seen[{static_cast<int>(row.family), row.id}]++;
  for (const auto& entry : seen) check(entry.second == 1, "two rows for " + entry.first.second);
  expect_rows(crypto::Family::JwsVerify, sigalg::jws_algorithms());
  expect_rows(crypto::Family::JwsSign, sigalg::signing_algorithms());

  // What is refused has no row, so no provider is ever asked about it.
  for (const char* refused : {"none", "HS256", "HS384", "HS512", "RSA1_5", "Ed448", "ESP256"})
    check(crypto::provider_for(crypto::Family::JwsVerify, refused) == crypto::Provider::Iya && rows_of(crypto::Family::JwsVerify).count(refused) == 0,
          std::string(refused) + " has a row");
}

// The checklist for a later switch: every Iya row, and what it waits for.
void TestEveryIyaRowNamesWhatItWaitsFor() {
  int iya = 0;
  for (const auto& row : crypto::table()) {
    std::string library = row.library;
    if (row.provider == crypto::Provider::Iya) {
      iya++;
      check(library == "OpenSSL", std::string(row.id) + " is Iya but names " + library);
      check(std::string(row.until).size() > 20, std::string(row.id) + " is Iya and does not say what it waits for");
      std::cout << "iya  " << crypto::family_name(row.family) << "  " << row.id << "\n     waits for " << row.until << "\n";
    } else {
      check(library.rfind("libjwt ", 0) == 0, std::string(row.id) + " is Standard but names " + library);
      check(std::string(row.until).empty(), std::string(row.id) + " is Standard and still says it waits");
    }
  }
  std::cout << iya << " of " << crypto::table().size() << " rows are Iya\n";
}

class Barrier {
 public:
  explicit Barrier(int n) : left_(n) {}
  void wait() {
    std::unique_lock<std::mutex> lock(mutex_);
    if (--left_ == 0) {
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [this] { return left_ == 0; });
  }

 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  int left_;
};

// Standard and Iya rows at once (libjwt and this library's OpenSSL code),
// every thread on every kind, all started together.
void TestStandardAndIyaRowsRunInParallel() {
  std::vector<vectors::Vector> all = vectors::load_all(SIG_VECTORS_DIR);
  std::vector<const vectors::Vector*> jws;
  std::set<std::string> want_jws = {"RS256", "PS384", "ES256", "ES256K", "ML-DSA-44", "SLH-DSA-SHA2-128s"};
  for (const auto& v : all)
    if (v.kind == "jws" && v.expect == "valid" && v.variant.empty() && want_jws.count(v.alg)) jws.push_back(&v);
  check(jws.size() == want_jws.size(), "the parallel test did not find every vector it names");

  const int threads = 8;
  const int rounds = 4;
  Barrier start(threads);
  std::vector<std::thread> pool;
  for (int t = 0; t < threads; t++) {
    pool.emplace_back([&, t] {
      start.wait();
      for (int round = 0; round < rounds; round++) {
        for (size_t i = 0; i < jws.size(); i++) {
          const auto* v = jws[(i + t) % jws.size()];
          Outcome got = verify_set(v->body.str("token"), v->body.get("jwks")->raw);
          check(got.ok, "parallel " + v->file + ": " + got.message);
        }

      }
    });
  }
  for (auto& thread : pool) thread.join();
}

// base64url segments are decoded strictly (RFC 7515 section 2): a last
// character whose unused low bits are not zero spells the same octets as the
// canonical one, and is refused. Every valid JWS vector, Standard and Iya rows
// both, in its header, payload and signature, and in the JWK members x and n.
const std::string kB64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// The same text with its last character's unused bits set, or "" when the
// length leaves no unused bits.
std::string non_canonical(const std::string& text) {
  size_t rest = text.size() % 4;
  if (text.empty() || (rest != 2 && rest != 3)) return "";
  size_t v = kB64url.find(text.back());
  if (v == std::string::npos) return "";
  std::string out = text;
  out.back() = kB64url[v | 1];
  return out;
}

std::vector<std::string> split_dots(const std::string& token) {
  std::vector<std::string> parts;
  size_t start = 0;
  for (size_t dot; (dot = token.find('.', start)) != std::string::npos; start = dot + 1) parts.push_back(token.substr(start, dot - start));
  parts.push_back(token.substr(start));
  return parts;
}

std::string join_dots(const std::vector<std::string>& parts) {
  std::string out;
  for (size_t i = 0; i < parts.size(); i++) out += (i ? "." : "") + parts[i];
  return out;
}

void TestNonCanonicalBase64urlIsRefused() {
  std::vector<vectors::Vector> all = vectors::load_all(SIG_VECTORS_DIR);
  int standard = 0;
  int iya = 0;
  for (const auto& v : all) {
    // HMAC is refused on a Security Event Token whatever its encoding.
    if (v.kind != "jws" || v.expect != "valid" || !v.variant.empty() || v.alg.rfind("HS", 0) == 0) continue;
    std::string token = v.body.str("token");
    std::string jwks = v.body.get("jwks")->raw;
    check(verify_set(token, jwks).ok, v.file + ": the canonical token does not verify");
    std::vector<std::string> parts = split_dots(token);
    if (parts.size() != 3) continue;
    bool tried = false;
    for (size_t i = 0; i < 3; i++) {
      std::string bent = non_canonical(parts[i]);
      if (bent.empty()) continue;
      std::vector<std::string> copy = parts;
      copy[i] = bent;
      check(!verify_set(join_dots(copy), jwks).ok, v.file + ": segment " + std::to_string(i) + " with a non-canonical last character verified");
      tried = true;
    }
    for (const char* member : {"\"x\":\"", "\"n\":\""}) {
      size_t at = jwks.find(member);
      if (at == std::string::npos) continue;
      at += std::string(member).size();
      size_t end = jwks.find('"', at);
      std::string bent = end == std::string::npos ? "" : non_canonical(jwks.substr(at, end - at));
      if (bent.empty()) continue;
      check(!verify_set(token, jwks.substr(0, at) + bent + jwks.substr(end)).ok, v.file + ": a JWK member with a non-canonical last character verified");
      tried = true;
    }
    if (tried) (crypto::is_standard(crypto::Family::JwsVerify, v.alg) ? standard : iya)++;
  }
  check(standard > 0, "no Standard JWS row was tried with a non-canonical segment");
  check(iya > 0, "no Iya JWS row was tried with a non-canonical segment");

}

// RSASSA-PSS is verified with the salt length equal to the hash length (RFC
// 7518 section 3.5), MGF1 over the same hash: a signature with no salt, or
// with the longest salt the key allows, is refused, and one with the hash's
// length verifies.
void TestPssSaltIsHashLength() {
  for (const char* alg : {"PS256", "PS384", "PS512"}) {
    jws_forge::Key key;
    jws_forge::make_key(alg, key);
    std::string header = std::string("{\"alg\":\"") + alg + "\",\"kid\":\"forge\"}";
    std::string payload = "{\"iss\":\"https://forge.example\",\"jti\":\"pss\"}";
    Outcome right = verify_set(jws_forge::sign(alg, key, header, payload, RSA_PSS_SALTLEN_DIGEST), key.jwks);
    check(right.ok, std::string(alg) + " with the salt length equal to the hash length does not verify: " + right.message);
    check(!verify_set(jws_forge::sign(alg, key, header, payload, 0), key.jwks).ok,
          std::string(alg) + " with no salt verified");
    check(!verify_set(jws_forge::sign(alg, key, header, payload, RSA_PSS_SALTLEN_MAX), key.jwks).ok,
          std::string(alg) + " with the longest salt verified");
  }
}

// A member named twice in the header or the payload is refused on a Standard
// row and on an Iya row, whether or not the second spelling uses an escape;
// the same token without the duplicate verifies.
void TestDuplicateMemberNameIsRefused() {
  check(crypto::is_standard(crypto::Family::JwsVerify, "ES256"), "ES256 is not a Standard row");
  check(!crypto::is_standard(crypto::Family::JwsVerify, "ML-DSA-44"), "ML-DSA-44 is not an Iya row");
  for (const char* alg : {"ES256", "ML-DSA-44"}) {
    jws_forge::Key key;
    jws_forge::make_key(alg, key);
    std::string header = std::string("{\"alg\":\"") + alg + "\",\"kid\":\"forge\"}";
    std::string payload = "{\"iss\":\"https://forge.example\",\"jti\":\"one\"}";
    Outcome control = verify_set(jws_forge::sign(alg, key, header, payload), key.jwks);
    check(control.ok, std::string(alg) + ": the token without a duplicate does not verify: " + control.message);
    for (const std::string& bad : {std::string("{\"iss\":\"https://forge.example\",\"jti\":\"one\",\"jti\":\"two\"}"),
                                   std::string("{\"iss\":\"https://forge.example\",\"jti\":\"one\",\"j\\u0074i\":\"two\"}"),
                                   std::string("{\"iss\":\"https://forge.example\",\"x\":{\"jti\":1,\"jti\":2}}")}) {
      check(!verify_set(jws_forge::sign(alg, key, header, bad), key.jwks).ok,
            std::string(alg) + ": a payload naming a member twice verified: " + bad);
    }
    std::string twice = std::string("{\"alg\":\"") + alg + "\",\"kid\":\"forge\",\"kid\":\"forge\"}";
    check(!verify_set(jws_forge::sign(alg, key, twice, payload), key.jwks).ok,
          std::string(alg) + ": a header naming kid twice verified");
  }
}

const std::map<std::string, std::function<void()>> kTests = {
    {"TestEveryAlgorithmHasOneRow", TestEveryAlgorithmHasOneRow},
    {"TestEveryIyaRowNamesWhatItWaitsFor", TestEveryIyaRowNamesWhatItWaitsFor},
    {"TestStandardAndIyaRowsRunInParallel", TestStandardAndIyaRowsRunInParallel},
    {"TestNonCanonicalBase64urlIsRefused", TestNonCanonicalBase64urlIsRefused},
    {"TestPssSaltIsHashLength", TestPssSaltIsHashLength},
    {"TestDuplicateMemberNameIsRefused", TestDuplicateMemberNameIsRefused},
};

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2 || kTests.count(argv[1]) == 0) {
    std::cerr << "usage: crypto_table_tests <test>\n";
    return 2;
  }
  kTests.at(argv[1])();
  if (failures) {
    std::cerr << argv[1] << ": " << failures << " failure(s)\n";
    return 1;
  }
  std::cout << argv[1] << ": ok\n";
  return 0;
}

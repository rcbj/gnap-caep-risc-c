// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The signature interop vectors in tests/vectors (made by iya-sts's signer) run
// through this library's public verification paths. sig_vectors_lib.hpp binds
// those paths for this library.

#include "sig_vectors_lib.hpp"
#include "vector_json.hpp"

#include <openssl/evp.h>

#include <cstdio>
#include <functional>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#ifndef SIG_VECTORS_DIR
#error "SIG_VECTORS_DIR names tests/vectors"
#endif

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
  if (!ok) {
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

const std::vector<vectors::Vector>& all() {
  static const std::vector<vectors::Vector> loaded = vectors::load_all(SIG_VECTORS_DIR);
  return loaded;
}

bool is_hmac(const std::string& alg) { return alg.rfind("HS", 0) == 0; }

std::string b64url(const unsigned char* data, size_t len) {
  static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  unsigned int acc = 0;
  int bits = 0;
  for (size_t i = 0; i < len; i++) {
    acc = (acc << 8) | data[i];
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out.push_back(abc[(acc >> bits) & 0x3F]);
    }
  }
  if (bits > 0) out.push_back(abc[(acc << (6 - bits)) & 0x3F]);
  return out;
}

std::string b64url(const std::string& text) {
  return b64url(reinterpret_cast<const unsigned char*>(text.data()), text.size());
}

// The jti the vector's payload carries, which a verified token must return.
std::string jti_of(const vectors::Vector& vector) {
  const vectors::Value* payload = vector.body.get("payload");
  return payload ? payload->str("jti") : std::string();
}

// A JWS the library accepts as a Security Event Token, as its jti, or "".
std::map<std::string, bool> passing_jws;

void TestEveryValidJwsVectorVerifies() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || vector.expect != "valid" || is_hmac(vector.alg)) continue;
    ran++;
    Outcome got = verify_set(vector.body.str("token"), vector.body.get("jwks")->raw);
    check(got.ok, vector.file + " should verify as a SET: " + got.message);
    if (got.ok) {
      check(got.payload.find(jti_of(vector)) != std::string::npos, vector.file + " returned another payload");
      passing_jws[vector.alg] = true;
    }
  }
  check(ran > 0, "no valid JWS vectors were found");
}

void TestEveryInvalidJwsVectorIsRefused() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || vector.expect != "invalid") continue;
    ran++;
    Outcome got = verify_set(vector.body.str("token"), vector.body.get("jwks")->raw);
    check(!got.ok, vector.file + " should be refused");
    check(got.code == kSignatureCode, vector.file + " refused with " + got.code + " (" + got.message + "), not " +
                                          kSignatureCode);
  }
  check(ran > 0, "no invalid JWS vectors were found");
}

// Security Event Tokens are never HMAC: a shared secret is not a transmitter's key.
void TestHmacVectorsAreRefusedAsSecurityEventTokens() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || !is_hmac(vector.alg)) continue;
    ran++;
    Outcome got = verify_set(vector.body.str("token"), vector.body.get("jwks")->raw);
    check(!got.ok && got.code == kSignatureCode, vector.file + " should be refused as a SET");
  }
  check(ran > 0, "no HMAC vectors were found");
}

// The RFC 9864 name Ed25519 has no iya-sts vector (iya-sts never puts it in a
// JWS), so this test signs one itself.
std::string ed25519_token(std::string& jwks) {
  EVP_PKEY* key = nullptr;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
  if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &key) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return "";
  }
  EVP_PKEY_CTX_free(ctx);
  unsigned char pub[32];
  size_t pub_len = sizeof pub;
  EVP_PKEY_get_raw_public_key(key, pub, &pub_len);
  jwks = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"fully-specified\",\"use\":\"sig\",\"x\":\"" +
         b64url(pub, pub_len) + "\"}]}";
  std::string input = b64url("{\"typ\":\"secevent+jwt\",\"alg\":\"Ed25519\",\"kid\":\"fully-specified\"}") + "." +
                      b64url("{\"iss\":\"https://sts.example.test\",\"jti\":\"ed25519-by-name\",\"events\":{}}");
  unsigned char sig[64];
  size_t sig_len = sizeof sig;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  bool ok = md && EVP_DigestSignInit(md, nullptr, nullptr, nullptr, key) == 1 &&
            EVP_DigestSign(md, sig, &sig_len, reinterpret_cast<const unsigned char*>(input.data()), input.size()) == 1;
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(key);
  return ok ? input + "." + b64url(sig, sig_len) : "";
}

void TestTheAlgorithmNamedEd25519Verifies() {
  std::string jwks;
  std::string token = ed25519_token(jwks);
  check(!token.empty(), "could not sign an Ed25519 token");
  Outcome got = verify_set(token, jwks);
  check(got.ok, "a JWS with alg Ed25519 should verify: " + got.message);
  if (got.ok) passing_jws["Ed25519"] = true;
}

// Every algorithm the library lists must be proven by a vector that verifies.
void TestEveryListedAlgorithmHasAPassingVector() {
  TestEveryValidJwsVectorVerifies();
  TestTheAlgorithmNamedEd25519Verifies();
  for (const auto& alg : jws_allow_list()) {
    check(passing_jws.count(alg) == 1, "the allow-list names " + alg + ", and no vector of it verifies");
  }
}

std::string replace_once(std::string text, const std::string& from, const std::string& to) {
  auto at = text.find(from);
  if (at != std::string::npos) text.replace(at, from.size(), to);
  return text;
}

const vectors::Vector* named(const std::string& file) {
  for (const auto& vector : all())
    if (vector.file == file) return &vector;
  return nullptr;
}

// EdDSA's curve is the key's: an Ed448 signature does not verify under a key
// that claims Ed25519, nor an Ed25519 one under a key that claims Ed448.
void TestEdDSACurveComesFromTheKey() {
  const auto* ed448 = named("jws/EdDSA-ed448.json");
  const auto* ed25519 = named("jws/EdDSA-ed25519.json");
  check(ed448 && ed25519, "the EdDSA vectors are missing");
  if (!ed448 || !ed25519) return;
  std::string relabeled = replace_once(ed448->body.get("jwks")->raw, "\"Ed448\"", "\"Ed25519\"");
  check(!verify_set(ed448->body.str("token"), relabeled).ok, "an Ed448 key labeled Ed25519 should be refused");
  relabeled = replace_once(ed25519->body.get("jwks")->raw, "\"Ed25519\"", "\"Ed448\"");
  check(!verify_set(ed25519->body.str("token"), relabeled).ok, "an Ed25519 key labeled Ed448 should be refused");
  std::string no_crv = replace_once(ed448->body.get("jwks")->raw, "\"crv\": \"Ed448\",", "");
  check(!verify_set(ed448->body.str("token"), no_crv).ok, "an OKP key without crv should be refused");
}

// An AKP key is bound to one algorithm (RFC 9964): without alg, or with another, it is not used.
void TestAnAkpKeyMustNameItsAlgorithm() {
  const auto* ml = named("jws/ML-DSA-44.json");
  check(ml != nullptr, "the ML-DSA-44 vector is missing");
  if (!ml) return;
  std::string jwks = ml->body.get("jwks")->raw;
  check(verify_set(ml->body.str("token"), jwks).ok, "ML-DSA-44 should verify with its own key");
  check(!verify_set(ml->body.str("token"), replace_once(jwks, "\"alg\": \"ML-DSA-44\",", "")).ok,
        "an AKP key without alg should be refused");
  check(!verify_set(ml->body.str("token"), replace_once(jwks, "\"alg\": \"ML-DSA-44\"", "\"alg\": \"ML-DSA-65\"")).ok,
        "an AKP key for another algorithm should be refused");
}

const std::map<std::string, std::function<void()>>& cases() {
  static const std::map<std::string, std::function<void()>> table = {
      {"TestEveryValidJwsVectorVerifies", TestEveryValidJwsVectorVerifies},
      {"TestEveryInvalidJwsVectorIsRefused", TestEveryInvalidJwsVectorIsRefused},
      {"TestHmacVectorsAreRefusedAsSecurityEventTokens", TestHmacVectorsAreRefusedAsSecurityEventTokens},
      {"TestTheAlgorithmNamedEd25519Verifies", TestTheAlgorithmNamedEd25519Verifies},
      {"TestEveryListedAlgorithmHasAPassingVector", TestEveryListedAlgorithmHasAPassingVector},
      {"TestEdDSACurveComesFromTheKey", TestEdDSACurveComesFromTheKey},
      {"TestAnAkpKeyMustNameItsAlgorithm", TestAnAkpKeyMustNameItsAlgorithm},
  };
  return table;
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> names;
  if (argc > 1) {
    for (int i = 1; i < argc; i++) names.push_back(argv[i]);
  } else {
    for (const auto& item : cases()) names.push_back(item.first);
  }
  for (const auto& name : names) {
    auto found = cases().find(name);
    if (found == cases().end()) {
      std::cerr << "no test named " << name << "\n";
      return 2;
    }
    int before = failures;
    try {
      found->second();
    } catch (const std::exception& ex) {
      failures++;
      std::cerr << "FAIL: " << name << " threw " << ex.what() << "\n";
    }
    std::cout << (failures == before ? "ok   " : "FAIL ") << name << "\n";
  }
  return failures == 0 ? 0 : 1;
}

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// What the client signs: a GNAP key proof (httpsig, jwsd, jws) with every JWS
// algorithm iya-sts accepts, each checked here with this library's own verifier
// over the bytes iya-sts verifies; the key rules (the curve by OID, RSA 2048 or
// more, X25519/X448 refused, keyAlgorithm reaching PS*/RS384/RS512). With
// OUTBOUND_ARTIFACTS=<dir> each proof is also written as a sig-interop-vectors
// outbound artifact (kind gnap) for tools/sts-verify.mjs; post-quantum ones carry
// known_defect rcbj/iya-sts#2709.

#include "codec.hpp"
#include "crypto_table.hpp"
#include "crypto.hpp"
#include "full.hpp"
#include "json.hpp"
#include "sigalg.hpp"
#include "signer.hpp"
#include "url.hpp"
#include "util.hpp"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <cstdlib>
#include <ctime>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#ifndef OUTBOUND_VECTORS_DIR
#error "OUTBOUND_VECTORS_DIR names tests/vectors/outbound"
#endif

using namespace iya::gnap;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
  if (!ok) {
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

const char* kTarget = "https://as.example.test/gnap";

std::string private_text(const sigalg::Signer& signer) {
  if (signer.pkey() == nullptr) return signer.private_jwk_json();
  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PKCS8PrivateKey(bio, signer.pkey(), nullptr, nullptr, 0, nullptr, nullptr);
  char* data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string out(data, static_cast<size_t>(len));
  BIO_free(bio);
  return out;
}

sigalg::Jwk jwk_of(const ClientKey& key) {
  Json doc = Json::parse(key.public_jwk);
  sigalg::Jwk jwk;
  jwk.kid = jstr_key(doc, "kid");
  jwk.kty = jstr_key(doc, "kty");
  jwk.crv = jstr_key(doc, "crv");
  jwk.alg = jstr_key(doc, "alg");
  jwk.x = jstr_key(doc, "x");
  jwk.y = jstr_key(doc, "y");
  jwk.n = jstr_key(doc, "n");
  jwk.e = jstr_key(doc, "e");
  jwk.pub = jstr_key(doc, "pub");
  return jwk;
}

bool verifies(const ClientKey& key, const std::string& input, const std::vector<unsigned char>& sig) {
  try {
    return sigalg::verify_jws(key.alg, jwk_of(key), input, sig.data(), sig.size());
  } catch (const std::exception& e) {
    std::cerr << key.alg << ": " << e.what() << "\n";
    return false;
  }
}

// An HTTP message signature (RFC 9421) is over a signature base, and a jwsd
// proof's payload is the hash of the body: neither is a JWS with a JSON
// payload, which is what sigalg::verify_jws's standard provider verifies. So
// a classic algorithm's signature over them is checked here with OpenSSL
// against the signer's own public key: RSA PKCS#1 v1.5 or PSS (salt the hash
// length), ECDSA r||s, EdDSA. The post-quantum ones go through
// sigalg::verify_jws, whose Iya code verifies any octets.
bool signature_verifies(const ClientKey& key, const std::string& base, const std::vector<unsigned char>& sig) {
  const std::string& alg = key.alg;
  if (!crypto::is_standard(crypto::Family::JwsVerify, alg)) return verifies(key, base, sig);
  EVP_PKEY* pkey = key.signer ? key.signer->pkey() : nullptr;
  if (pkey == nullptr) return false;
  const EVP_MD* md = nullptr;
  if (alg != "EdDSA") {
    std::string bits = alg.substr(2, 3);
    md = bits == "256" ? EVP_sha256() : bits == "384" ? EVP_sha384() : EVP_sha512();
  }
  std::vector<unsigned char> der;
  const unsigned char* s = sig.data();
  size_t s_len = sig.size();
  if (alg[0] == 'E' && alg != "EdDSA") {
    size_t half = sig.size() / 2;
    BIGNUM* r = BN_bin2bn(sig.data(), static_cast<int>(half), nullptr);
    BIGNUM* t = BN_bin2bn(sig.data() + half, static_cast<int>(half), nullptr);
    ECDSA_SIG* es = ECDSA_SIG_new();
    ECDSA_SIG_set0(es, r, t);
    unsigned char* out = nullptr;
    int n = i2d_ECDSA_SIG(es, &out);
    ECDSA_SIG_free(es);
    if (n <= 0) return false;
    der.assign(out, out + n);
    OPENSSL_free(out);
    s = der.data();
    s_len = der.size();
  }
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  EVP_PKEY_CTX* pctx = nullptr;
  bool ok = EVP_DigestVerifyInit(ctx, &pctx, md, nullptr, pkey) == 1;
  if (ok && alg[0] == 'P') {
    ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1 &&
         EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) == 1;
  }
  ok = ok && EVP_DigestVerify(ctx, s, s_len, reinterpret_cast<const unsigned char*>(base.data()), base.size()) == 1;
  EVP_MD_CTX_free(ctx);
  return ok;
}

std::vector<unsigned char> b64url(const std::string& text) {
  std::vector<unsigned char> out;
  b64url_decode(text, out, false);
  return out;
}

std::string grant_body(const ClientKey& key) {
  Json body = Json::object();
  Json access = Json::object();
  Json list = Json::array();
  list.push(Json::str("read"));
  access.set("access", std::move(list));
  body.set("access_token", std::move(access));
  Json client = Json::object();
  client.set("key", public_key_object(key));
  body.set("client", std::move(client));
  return body.dump();
}

void write_artifact(const std::string& proof, const ClientKey& key, const std::map<std::string, std::string>& headers,
                    const std::string& body) {
  const char* dir = std::getenv("OUTBOUND_ARTIFACTS");
  if (dir == nullptr || *dir == '\0') return;
  Json doc = Json::object();
  doc.set("kind", Json::str("gnap"));
  doc.set("alg", Json::str(key.alg));
  doc.set("proof", Json::str(proof));
  doc.set("description", Json::str("gnap-caep-risc-c " + proof + " key proof of a grant request, " + key.alg));
  doc.set("method", Json::str("POST"));
  doc.set("target_uri", Json::str(kTarget));
  Json h = Json::object();
  h.set("host", Json::str("as.example.test"));
  for (const auto& item : headers) h.set(item.first, Json::str(item.second));
  doc.set("headers", std::move(h));
  doc.set("body", Json::str(body));
  doc.set("client_key", public_key_object(key));
  if (key.alg == "ES256K") {
    // secp256k1 is not an approved curve: iya-sts's product mode refuses it.
    Json by_mode = Json::object();
    by_mode.set("development", Json::str("accepted"));
    by_mode.set("product", Json::str("refused"));
    doc.set("expect_by_mode", std::move(by_mode));
  } else {
    doc.set("expect", Json::str("accepted"));
  }
  if (pending_iya_sts_2709(key.alg)) {
    doc.set("known_defect", Json::str("rcbj/iya-sts#2709: iya-sts refuses every post-quantum GNAP key proof"));
  }
  std::ofstream(std::string(dir) + "/gnap-" + proof + "--" + key.alg + ".json") << doc.dump() << "\n";
}

// The signature base of the httpsig headers sign_http wrote (RFC 9421 2.5).
std::string httpsig_base(const std::map<std::string, std::string>& h, const std::string& body) {
  std::string input = h.at("signature-input");
  std::string params = input.substr(input.find('=') + 1);
  std::string base = "\"@method\": POST\n\"@target-uri\": " + std::string(kTarget) + "\n";
  if (!body.empty()) base += "\"content-digest\": " + h.at("content-digest") + "\n";
  return base + "\"@signature-params\": " + params;
}

std::shared_ptr<ClientKey> key_for(const std::string& alg, const std::string& proof) {
  sigalg::Signer signer = sigalg::Signer::Generate(alg == "EdDSA-Ed448" ? "Ed448" : alg);
  return load_client_key(private_text(signer), "", proof, alg == "EdDSA-Ed448" ? "EdDSA" : alg);
}

std::vector<std::string> every_alg() {
  std::vector<std::string> out;
  for (const auto& alg : key_proof_algorithms()) out.push_back(alg);
  out.push_back("EdDSA-Ed448");
  return out;
}

void TestEveryAlgorithmSignsHttpsig() {
  for (const auto& alg : every_alg()) {
    try {
      auto key = key_for(alg, "httpsig");
      std::string body = grant_body(*key);
      auto h = sign_http(*key, "POST", kTarget, {{"content-type", "application/json"}}, &body);
      check(h.at("signature-input").find(";alg=") == std::string::npos, alg + ": an alg parameter (GNAP forbids it)");
      check(h.at("signature-input").find("tag=\"gnap\"") != std::string::npos, alg + ": tag");
      check(h.at("content-digest").rfind("sha-256=:", 0) == 0, alg + ": content-digest");
      std::string sig = h.at("signature");
      std::vector<unsigned char> raw;
      b64std_decode(sig.substr(6, sig.size() - 7), raw);
      check(signature_verifies(*key, httpsig_base(h, body), raw), alg + ": the httpsig signature does not verify");
      std::map<std::string, std::string> sent = h;
      sent["content-type"] = "application/json";
      write_artifact("httpsig", *key, sent, body);
    } catch (const std::exception& e) {
      check(false, alg + " httpsig: " + e.what());
    }
  }
}

void TestEveryAlgorithmSignsJwsd() {
  for (const auto& alg : every_alg()) {
    try {
      auto key = key_for(alg, "jwsd");
      std::string body = grant_body(*key);
      std::string jws = make_detached_jws(*key, "POST", kTarget, &body, "");
      auto first = jws.find('.');
      auto second = jws.find('.', first + 1);
      auto header_raw = b64url(jws.substr(0, first));
      Json header = Json::parse(std::string(header_raw.begin(), header_raw.end()));
      check(jstr_key(header, "typ") == "gnap-binding-jwsd" && jstr_key(header, "alg") == key->alg &&
                jstr_key(header, "kid") == key->kid && jstr_key(header, "uri") == kTarget,
            alg + ": jwsd header " + header.dump());
      check(jws.substr(first + 1, second - first - 1) == b64url_encode(sha256_bytes(body)), alg + ": jwsd payload");
      check(signature_verifies(*key, jws.substr(0, second), b64url(jws.substr(second + 1))), alg + ": the jwsd signature does not verify");
      write_artifact("jwsd", *key, {{"content-type", "application/json"}, {"detached-jws", jws}}, body);
    } catch (const std::exception& e) {
      check(false, alg + " jwsd: " + e.what());
    }
  }
}

void TestEveryAlgorithmSignsJws() {
  for (const auto& alg : every_alg()) {
    try {
      auto key = key_for(alg, "jws");
      std::string body = grant_body(*key);
      std::string jws = make_attached_jws(*key, "POST", kTarget, body, "");
      auto first = jws.find('.');
      auto second = jws.find('.', first + 1);
      auto header_raw = b64url(jws.substr(0, first));
      Json header = Json::parse(std::string(header_raw.begin(), header_raw.end()));
      auto payload = b64url(jws.substr(first + 1, second - first - 1));
      check(jstr_key(header, "typ") == "gnap-binding-jws" && jstr_key(header, "htm") == "POST", alg + ": jws header");
      check(std::string(payload.begin(), payload.end()) == body, alg + ": the jws payload is not the request");
      check(verifies(*key, jws.substr(0, second), b64url(jws.substr(second + 1))), alg + ": the jws signature does not verify");
      write_artifact("jws", *key, {{"content-type", "application/jose"}}, jws);
    } catch (const std::exception& e) {
      check(false, alg + " jws: " + e.what());
    }
  }
}

std::string refusal(const std::string& pem, const std::string& alg = "") {
  try {
    load_client_key(pem, "", "httpsig", alg);
    return "";
  } catch (const std::exception& e) {
    return e.what();
  }
}

std::string pem_of(EVP_PKEY* key) {
  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PKCS8PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
  char* data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string out(data, static_cast<size_t>(len));
  BIO_free(bio);
  EVP_PKEY_free(key);
  return out;
}

// The defects: the curve was named by the key's size (secp256k1 and brainpoolP256r1
// loaded as P-256 / ES256), RSA had no minimum, X25519/X448 were not refused at load,
// an RSA key always signed RS256.
void TestKeyRules() {
  auto k1 = load_client_key(pem_of(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1")), "", "httpsig");
  check(k1->alg == "ES256K" && Json::parse(k1->public_jwk).get("crv")->text == "secp256k1", "secp256k1: " + k1->public_jwk);
  std::string why = refusal(pem_of(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "brainpoolP256r1")));
  check(!why.empty(), "a brainpoolP256r1 key loaded");
  why = refusal(read_file(std::string(OUTBOUND_VECTORS_DIR) + "/rsa-1024-test-key.pem"));
  check(why.find("2048") != std::string::npos, "a 1024-bit RSA key: " + why);
  for (const char* agreement : {"X25519", "X448"}) {
    why = refusal(pem_of(EVP_PKEY_Q_keygen(nullptr, nullptr, agreement)));
    check(!why.empty(), std::string(agreement) + " loaded as a signing key");
  }
  std::string rsa = private_text(sigalg::Signer::Generate("RS256"));
  check(load_client_key(rsa, "", "httpsig")->alg == "RS256", "RSA default");
  for (const char* alg : {"PS256", "PS384", "PS512", "RS384", "RS512"}) {
    auto key = load_client_key(rsa, "", "httpsig", alg);
    check(key->alg == alg && Json::parse(key->public_jwk).get("alg")->text == alg, std::string(alg) + " is not reachable");
  }
  std::string p256 = private_text(sigalg::Signer::Generate("ES256"));
  check(load_client_key(p256, "", "jwsd")->alg == "ES256", "P-256 default ES256");
  why = refusal(p256, "ES384");
  check(why.find("keyAlgorithm ES384") != std::string::npos, "ES384 on a P-256 key: " + why);
  auto ed448 = load_client_key(private_text(sigalg::Signer::Generate("Ed448")), "", "httpsig");
  check(ed448->alg == "EdDSA" && Json::parse(ed448->public_jwk).get("crv")->text == "Ed448", "Ed448: " + ed448->public_jwk);
}

void TestConfigReadsKeyAlgorithmAndJws() {
  std::string rsa = private_text(sigalg::Signer::Generate("RS256"));
  std::string pem_json;
  for (char c : rsa) {
    if (c == '\n') pem_json += "\\n";
    else pem_json.push_back(c);
  }
  std::string base = "{\"grantEndpoint\":\"https://as.example.test/gnap\",\"application\":\"outbound-test\",\"privateKey\":\"" + pem_json + "\"";
  FullConfig full = resolve_full(base + ",\"keyProof\":\"jws\",\"keyAlgorithm\":\"PS512\"}", "");
  check(full.key->proof == "jws" && full.key->alg == "PS512", "keyProof jws, keyAlgorithm PS512");
  try {
    resolve_full(base + ",\"keyAlgorithm\":\"ES256\"}", "");
    check(false, "keyAlgorithm ES256 on an RSA key loaded");
  } catch (const Error& e) {
    check(e.code == "config", e.what());
  }
  try {
    resolve_full(base + ",\"keyProof\":\"dpop\"}", "");
    check(false, "keyProof dpop loaded");
  } catch (const Error& e) {
    check(std::string(e.what()).find("mtls, httpsig, jwsd, jws") != std::string::npos, e.what());
  }
}

const std::map<std::string, std::function<void()>> kTests = {
    {"TestEveryAlgorithmSignsHttpsig", TestEveryAlgorithmSignsHttpsig},
    {"TestEveryAlgorithmSignsJwsd", TestEveryAlgorithmSignsJwsd},
    {"TestEveryAlgorithmSignsJws", TestEveryAlgorithmSignsJws},
    {"TestKeyRules", TestKeyRules},
    {"TestConfigReadsKeyAlgorithmAndJws", TestConfigReadsKeyAlgorithmAndJws},
};

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2 || !kTests.count(argv[1])) {
    std::cerr << "usage: gnap_outbound <test>\n";
    for (const auto& kv : kTests) std::cerr << "  " << kv.first << "\n";
    return 2;
  }
  kTests.at(argv[1])();
  if (failures) return 1;
  std::cout << "ok " << argv[1] << "\n";
  return 0;
}

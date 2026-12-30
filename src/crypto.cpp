// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "crypto.hpp"
#include "json_names.hpp"

#include "codec.hpp"
#include "sigalg.hpp"
#include "signer.hpp"
#include "url.hpp"
#include "util.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstring>
#include <ctime>
#include <map>
#include <memory>

namespace iya::gnap {
namespace {

struct BioFree {
  void operator()(BIO* bio) const { BIO_free(bio); }
};
struct PkeyFree {
  void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct X509Free {
  void operator()(X509* cert) const { X509_free(cert); }
};
struct MdFree {
  void operator()(EVP_MD_CTX* ctx) const { EVP_MD_CTX_free(ctx); }
};
struct BnFree {
  void operator()(BIGNUM* bn) const { BN_free(bn); }
};

using BioPtr = std::unique_ptr<BIO, BioFree>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using CertPtr = std::unique_ptr<X509, X509Free>;

std::string bio_string(BIO* bio) {
  char* data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  if (len <= 0 || data == nullptr) return "";
  return std::string(data, static_cast<size_t>(len));
}

std::string b64url_vec(const std::vector<unsigned char>& data) { return b64url_encode(data.data(), data.size()); }

std::vector<unsigned char> bn_bytes(const BIGNUM* bn) {
  if (bn == nullptr || BN_is_zero(bn)) return {0};
  std::vector<unsigned char> out(static_cast<size_t>(BN_num_bytes(bn)));
  BN_bn2bin(bn, out.data());
  return out;
}

std::vector<unsigned char> bn_pad(const BIGNUM* bn, int size) {
  std::vector<unsigned char> out(static_cast<size_t>(size));
  if (bn != nullptr) BN_bn2binpad(bn, out.data(), size);
  return out;
}

PkeyPtr read_private(const std::string& pem) {
  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) throw Error("config", "the private key could not be read: no PEM key");
  EVP_PKEY* key = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
  if (key != nullptr) return PkeyPtr(key);
  unsigned long err = ERR_peek_last_error();
  if (err != 0) {
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    throw Error("config", std::string("the private key could not be read: ") + buf);
  }
  throw Error("config", "the private key could not be read: no PEM key");
}

CertPtr read_cert(const std::string& pem) {
  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) throw Error("config", "the certificate could not be read: no PEM certificate");
  X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
  if (cert == nullptr) {
    unsigned long err = ERR_peek_last_error();
    if (err == 0) throw Error("config", "the certificate could not be read: no PEM certificate");
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    throw Error("config", std::string("the certificate could not be read: ") + buf);
  }
  return CertPtr(cert);
}

std::string pkcs8_pem(EVP_PKEY* key) {
  BioPtr bio(BIO_new(BIO_s_mem()));
  if (PEM_write_bio_PKCS8PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    throw Error("config", "the private key could not be read: no PEM key");
  }
  return bio_string(bio.get());
}

std::string cert_pem_of(X509* cert) {
  BioPtr bio(BIO_new(BIO_s_mem()));
  if (PEM_write_bio_X509(bio.get(), cert) != 1) throw Error("config", "the certificate could not be read: no PEM certificate");
  return bio_string(bio.get());
}

std::vector<unsigned char> cert_der(X509* cert) {
  int len = i2d_X509(cert, nullptr);
  if (len <= 0) throw Error("config", "the certificate could not be read: no PEM certificate");
  std::vector<unsigned char> out(static_cast<size_t>(len));
  unsigned char* p = out.data();
  i2d_X509(cert, &p);
  return out;
}

std::vector<std::string> cert_blocks(const std::string& text) {
  std::vector<std::string> out;
  const std::string begin = "-----BEGIN CERTIFICATE-----";
  const std::string end = "-----END CERTIFICATE-----";
  size_t at = 0;
  while (at < text.size()) {
    auto start = text.find(begin, at);
    if (start == std::string::npos) break;
    auto stop = text.find(end, start);
    if (stop == std::string::npos) break;
    stop += end.size();
    out.push_back(text.substr(start, stop - start));
    at = stop;
  }
  return out;
}

std::vector<unsigned char> b64url_strict(const std::string& value, const std::string& what) {
  for (char c : value) {
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) throw Error("signature", "the JWS " + what + " is not base64url");
  }
  std::vector<unsigned char> out;
  if (!b64url_decode(value, out, true)) throw Error("signature", "the JWS " + what + " is not base64url");
  return out;
}

std::string sf_string(const std::string& value) {
  std::string escaped;
  for (char c : value) {
    if (c == '\\' || c == '"') escaped.push_back('\\');
    escaped.push_back(c);
  }
  return "\"" + escaped + "\"";
}

std::string lower_header(std::string name) {
  for (char& c : name)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return name;
}

sigalg::Jwk sigalg_jwk(const Json& key) {
  sigalg::Jwk jwk;
  jwk.kid = jstr_key(key, "kid");
  jwk.kty = jstr_key(key, "kty");
  jwk.crv = jstr_key(key, "crv");
  jwk.alg = jstr_key(key, "alg");
  jwk.use = jstr_key(key, "use");
  jwk.x = jstr_key(key, "x");
  jwk.y = jstr_key(key, "y");
  jwk.n = jstr_key(key, "n");
  jwk.e = jstr_key(key, "e");
  jwk.pub = jstr_key(key, "pub");
  return jwk;
}

}  // namespace

ClientKey::~ClientKey() = default;

namespace {

// A private JWK as given in privateKey (JSON text): the members Signer::FromJwk reads.
sigalg::PrivateJwk private_jwk_of(const std::string& text) {
  Json doc;
  try {
    doc = Json::parse(text);
  } catch (const Error&) {
    throw Error("config", "the private key could not be read: not a PEM key and not a JSON JWK");
  }
  if (doc.type != Type::Object) throw Error("config", "the private key could not be read: the JWK is not a JSON object");
  sigalg::PrivateJwk jwk;
  jwk.kty = jstr_key(doc, "kty");
  jwk.crv = jstr_key(doc, "crv");
  jwk.alg = jstr_key(doc, "alg");
  jwk.x = jstr_key(doc, "x");
  jwk.y = jstr_key(doc, "y");
  jwk.d = jstr_key(doc, "d");
  jwk.n = jstr_key(doc, "n");
  jwk.e = jstr_key(doc, "e");
  jwk.p = jstr_key(doc, "p");
  jwk.q = jstr_key(doc, "q");
  jwk.dp = jstr_key(doc, "dp");
  jwk.dq = jstr_key(doc, "dq");
  jwk.qi = jstr_key(doc, "qi");
  jwk.pub = jstr_key(doc, "pub");
  jwk.priv = jstr_key(doc, "priv");
  return jwk;
}

std::string joined(const std::vector<std::string>& items) {
  std::string out;
  for (size_t i = 0; i < items.size(); i++) out += (i ? ", " : "") + items[i];
  return out;
}

}  // namespace

const std::vector<std::string>& key_proof_algorithms() { return sigalg::signing_algorithms(); }

bool pending_iya_sts_2709(const std::string& alg) {
  // The post-quantum algorithms: AKP keys (ML-DSA, SLH-DSA and the composites).
  return alg.rfind("ML-DSA-", 0) == 0 || alg.rfind("SLH-DSA-", 0) == 0;
}

std::shared_ptr<ClientKey> load_client_key(const std::string& private_pem, const std::string& certificate_pem,
                                           const std::string& proof, const std::string& algorithm) {
  std::shared_ptr<sigalg::Signer> signer;
  try {
    std::string text = trim_copy(private_pem);
    if (!text.empty() && text[0] == '{') {
      signer = std::make_shared<sigalg::Signer>(sigalg::Signer::FromJwk(private_jwk_of(text)));
    } else {
      signer = std::make_shared<sigalg::Signer>(sigalg::Signer::FromPem(private_pem));
    }
  } catch (const sigalg::KeyError& err) {
    throw Error("config", std::string("the private key cannot sign a GNAP key proof: ") + err.what());
  }
  std::string alg = trim_copy(algorithm);
  if (alg.empty()) alg = signer->default_algorithm();
  if (!signer->can_sign(alg)) {
    throw Error("config", "keyAlgorithm " + alg + " is not one this key signs (" + joined(signer->algorithms()) + ")");
  }
  std::string kid = signer->thumbprint();
  CertPtr cert;
  if (!trim_copy(certificate_pem).empty()) {
    cert = read_cert(certificate_pem);
    PkeyPtr pub(X509_get_pubkey(cert.get()));
    if (signer->pkey() == nullptr || !pub || EVP_PKEY_eq(signer->pkey(), pub.get()) != 1) {
      throw Error("config", "the certificate is not the public half of the private key");
    }
  }
  std::string chosen = proof;
  if (chosen.empty()) chosen = cert ? "mtls" : "httpsig";
  if (chosen != "mtls" && chosen != "httpsig" && chosen != "jwsd" && chosen != "jws") {
    throw Error("config", "keyProof must be mtls, httpsig, jwsd, jws, not " + chosen);
  }
  if (chosen == "mtls" && !cert) throw Error("config", "keyProof \"mtls\" needs certificate");
  auto out = std::make_shared<ClientKey>();
  // The PEM the TLS client (mtls) and the PEP's key-separation check read; a
  // composite key has no single OpenSSL key, so it is its private JWK.
  out->private_pem = signer->pkey() != nullptr ? pkcs8_pem(signer->pkey()) : signer->private_jwk_json();
  out->alg = alg;
  out->kid = kid;
  out->public_jwk = signer->public_jwk_json(alg, kid);
  out->signer = signer;
  if (chosen == "mtls") {
    auto blocks = cert_blocks(certificate_pem);
    std::string leaf_source = certificate_pem;
    if (!blocks.empty()) leaf_source = blocks[0];
    out->cert_pem = trim_copy(leaf_source) + "\n";
    auto chain_source = blocks;
    if (chain_source.empty()) chain_source.push_back(certificate_pem);
    std::string chain;
    for (size_t i = 0; i < chain_source.size(); i++) {
      if (i) chain.push_back('\n');
      chain += trim_copy(chain_source[i]);
    }
    chain.push_back('\n');
    auto der = cert_der(cert.get());
    out->thumb = b64url_encode(sha256_bytes(der));
    out->chain_pem = chain;
    out->proof = "mtls";
    return out;
  }
  out->proof = chosen;
  out->thumb = kid;
  out->cert_pem = certificate_pem;
  return out;
}

Json public_key_object(const ClientKey& key) {
  if (key.proof == "mtls") {
    if (trim_copy(key.cert_pem).empty()) throw Error("config", "mutual TLS needs the client certificate");
    Json out = Json::object();
    out.set("proof", Json::str("mtls"));
    out.set("cert", Json::str(trim_copy(key.cert_pem)));
    return out;
  }
  if (key.public_jwk.empty()) throw Error("config", key.proof + " needs a JWK");
  Json out = Json::object();
  out.set("proof", Json::str(key.proof));
  // RFC 9635 7.1: the JWK carries alg (the key proof's algorithm) and kid (iya-sts
  // refuses a JWK without both).
  out.set("jwk", Json::parse(key.public_jwk));
  return out;
}

std::vector<unsigned char> sign_message(const ClientKey& key, const std::string& data) {
  if (!key.signer) throw Error("config", "a key of this type is not a GNAP client key this library loads");
  try {
    return key.signer->sign(key.alg, data.data(), data.size());
  } catch (const sigalg::KeyError& err) {
    throw Error("signature", std::string("the signature could not be made: ") + err.what());
  }
}

std::map<std::string, std::string> sign_http(const ClientKey& key, const std::string& method, const std::string& url,
                                             const std::map<std::string, std::string>& headers, const std::string* body) {
  std::string href = url;
  try {
    href = href_string(url);
  } catch (const Error&) {
  }
  std::map<std::string, std::string> lower;
  for (const auto& item : headers) lower[lower_header(item.first)] = item.second;
  std::vector<std::string> components{"@method", "@target-uri"};
  std::map<std::string, std::string> added;
  if (body != nullptr && !body->empty()) {
    added["content-digest"] = content_digest(*body);
    lower["content-digest"] = added["content-digest"];
    components.push_back("content-digest");
  }
  if (lower.count("authorization")) components.push_back("authorization");
  std::string nonce = b64url_encode(random_bytes(16));
  std::string quoted;
  for (size_t i = 0; i < components.size(); i++) {
    if (i) quoted.push_back(' ');
    quoted += "\"" + components[i] + "\"";
  }
  long created = static_cast<long>(std::time(nullptr));
  std::string params = "(" + quoted + ");created=" + std::to_string(created) + ";nonce=" + sf_string(nonce) +
                       ";keyid=" + sf_string(key.kid) + ";tag=\"gnap\"";
  std::string base;
  for (const auto& component : components) {
    std::string value;
    if (component == "@method") {
      value = method;
      for (char& c : value)
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    } else if (component == "@target-uri") {
      value = href;
    } else {
      auto found = lower.find(component);
      if (found == lower.end()) throw Error("signature", "Cannot sign \"" + component + "\": the request has no such header");
      value = trim_copy(found->second);
    }
    if (value.find('\r') != std::string::npos || value.find('\n') != std::string::npos) {
      throw Error("signature", "Cannot sign \"" + component + "\": the value contains a line break");
    }
    if (!base.empty()) base.push_back('\n');
    base += "\"" + component + "\": " + value;
  }
  if (!base.empty()) base.push_back('\n');
  base += "\"@signature-params\": " + params;
  auto signature = sign_message(key, base);
  added["signature-input"] = "sig1=" + params;
  added["signature"] = "sig1=:" + b64std_encode(signature.data(), signature.size()) + ":";
  return added;
}

std::string make_detached_jws(const ClientKey& key, const std::string& method, const std::string& url,
                              const std::string* body, const std::string& token) {
  std::string href = url;
  try {
    href = href_string(url);
  } catch (const Error&) {
  }
  Json header = Json::object();
  header.set("alg", Json::str(key.alg));
  header.set("created", Json::integer(static_cast<long long>(std::time(nullptr))));
  std::string htm = method;
  for (char& c : htm)
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  header.set("htm", Json::str(htm));
  header.set("kid", Json::str(key.kid));
  header.set("typ", Json::str("gnap-binding-jwsd"));
  header.set("uri", Json::str(href));
  if (!token.empty()) header.set("ath", Json::str(b64url_encode(sha256_bytes(token))));
  std::string encoded = b64url_encode(header.dump());
  std::string payload;
  if (body != nullptr && !body->empty()) payload = b64url_encode(sha256_bytes(*body));
  auto signature = sign_message(key, encoded + "." + payload);
  return encoded + "." + payload + "." + b64url_encode(signature.data(), signature.size());
}

std::string make_attached_jws(const ClientKey& key, const std::string& method, const std::string& url,
                              const std::string& body, const std::string& token) {
  std::string href = url;
  try {
    href = href_string(url);
  } catch (const Error&) {
  }
  Json header = Json::object();
  header.set("alg", Json::str(key.alg));
  header.set("created", Json::integer(static_cast<long long>(std::time(nullptr))));
  std::string htm = method;
  for (char& c : htm)
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  header.set("htm", Json::str(htm));
  header.set("kid", Json::str(key.kid));
  header.set("typ", Json::str("gnap-binding-jws"));
  header.set("uri", Json::str(href));
  if (!token.empty()) header.set("ath", Json::str(b64url_encode(sha256_bytes(token))));
  std::string signing_input = b64url_encode(header.dump()) + "." + b64url_encode(body);
  auto signature = sign_message(key, signing_input);
  return signing_input + "." + b64url_encode(signature.data(), signature.size());
}

JwsParts verify_jws_with_keys(const std::string& token, const std::vector<Json>& keys) {
  std::vector<std::string> parts;
  size_t start = 0;
  for (size_t i = 0; i <= token.size(); i++) {
    if (i == token.size() || token[i] == '.') {
      parts.push_back(token.substr(start, i - start));
      start = i + 1;
    }
  }
  if (parts.size() != 3 || parts[0].empty() || parts[1].empty() || parts[2].empty()) {
    throw Error("signature", "the token is not a compact JWS");
  }
  auto header_raw = b64url_strict(parts[0], "header");
  auto payload_raw = b64url_strict(parts[1], "payload");
  Json header;
  Json payload;
  try {
    header = Json::parse(std::string(reinterpret_cast<const char*>(header_raw.data()), header_raw.size()));
  } catch (const Error&) {
    throw Error("signature", "the token's header or payload is not JSON");
  }
  if (header.type != Type::Object) throw Error("signature", "the token's header is not a JSON object");
  try {
    payload = Json::parse(std::string(reinterpret_cast<const char*>(payload_raw.data()), payload_raw.size()));
  } catch (const Error&) {
    throw Error("signature", "the token's header or payload is not JSON");
  }
  if (payload.type != Type::Object) throw Error("signature", "the token's payload is not a JSON object");
  if (json_names::has_duplicate(std::string(reinterpret_cast<const char*>(header_raw.data()), header_raw.size())) ||
      json_names::has_duplicate(std::string(reinterpret_cast<const char*>(payload_raw.data()), payload_raw.size())))
    throw Error("signature", "the token's header or payload names a member twice");
  std::string alg = jstr_key(header, "alg");
  std::string kty = sigalg::jws_kty(alg);
  if (kty.empty()) {
    std::string shown = alg.empty() ? "(no alg)" : alg;
    throw Error("signature", "the token is signed with " + shown + ", which this client does not verify (" +
                                 sigalg::jws_algorithm_list() + ")");
  }
  if (header.has("crit")) throw Error("signature", "the token's header has a crit member this client does not understand");
  std::string kid;
  if (const Json* kid_value = header.get("kid"); kid_value != nullptr && kid_value->type == Type::String) kid = kid_value->text;
  std::vector<sigalg::Jwk> candidates;
  for (const auto& key : keys) {
    sigalg::Jwk jwk = sigalg_jwk(key);
    if (sigalg::jwk_applies(alg, kid, jwk)) candidates.push_back(std::move(jwk));
  }
  if (candidates.empty()) {
    std::string suffix = kid.empty() ? "" : " with kid " + kid;
    throw Error("signature", "no " + kty + " signing key" + suffix + " was published");
  }
  auto signature = b64url_strict(parts[2], "signature");
  std::string data = parts[0] + "." + parts[1];
  for (const auto& jwk : candidates) {
    try {
      if (sigalg::verify_jws(alg, jwk, data, signature.data(), signature.size())) return JwsParts{header, payload};
    } catch (const sigalg::Unavailable& unavailable) {
      throw Error("signature", std::string("the token cannot be verified: ") + unavailable.what());
    }
  }
  throw Error("signature", "the token's signature does not verify against the published keys");
}

std::string fingerprint_cert_pem(const std::string& pem) {
  CertPtr cert = read_cert(pem);
  auto der = cert_der(cert.get());
  auto sum = sha256_bytes(der);
  return hex_colon(sum.data(), sum.size());
}

std::string interaction_hash(const std::string& client_nonce, const std::string& server_nonce,
                             const std::string& interact_ref, const std::string& grant_endpoint) {
  return b64url_encode(sha256_bytes(client_nonce + "\n" + server_nonce + "\n" + interact_ref + "\n" + grant_endpoint));
}

std::string content_digest(const std::string& body) {
  auto sum = sha256_bytes(body);
  return "sha-256=:" + b64std_encode(sum.data(), sum.size()) + ":";
}

KeyMaterial create_self_signed(const std::string& common_name, const std::vector<std::string>& dns_names,
                               const std::vector<std::string>& ip_addresses) {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (ctx == nullptr || EVP_PKEY_keygen_init(ctx) != 1 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) != 1) {
    EVP_PKEY_CTX_free(ctx);
    throw Error("config", "the key could not be generated");
  }
  EVP_PKEY* raw_key = nullptr;
  if (EVP_PKEY_keygen(ctx, &raw_key) != 1) {
    EVP_PKEY_CTX_free(ctx);
    throw Error("config", "the key could not be generated");
  }
  EVP_PKEY_CTX_free(ctx);
  PkeyPtr key(raw_key);
  CertPtr cert(X509_new());
  if (!cert) throw Error("config", "the certificate could not be generated");
  X509_set_version(cert.get(), 2);
  BIGNUM* serial_bn = BN_new();
  if (BN_rand(serial_bn, 128, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) != 1) {
    BN_free(serial_bn);
    throw Error("config", "the certificate could not be generated");
  }
  ASN1_INTEGER* serial = BN_to_ASN1_INTEGER(serial_bn, nullptr);
  BN_free(serial_bn);
  X509_set_serialNumber(cert.get(), serial);
  ASN1_INTEGER_free(serial);
  X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
  X509_gmtime_adj(X509_getm_notAfter(cert.get()), 1095LL * 24 * 60 * 60);
  X509_set_pubkey(cert.get(), key.get());
  X509_NAME* name = X509_get_subject_name(cert.get());
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name.c_str()), -1,
                             -1, 0);
  X509_set_issuer_name(cert.get(), name);
  X509V3_CTX v3;
  X509V3_set_ctx_nodb(&v3);
  X509V3_set_ctx(&v3, cert.get(), cert.get(), nullptr, nullptr, 0);
  X509_EXTENSION* usage = X509V3_EXT_conf_nid(nullptr, &v3, NID_key_usage, "digitalSignature");
  if (usage != nullptr) {
    X509_add_ext(cert.get(), usage, -1);
    X509_EXTENSION_free(usage);
  }
  X509_EXTENSION* basic = X509V3_EXT_conf_nid(nullptr, &v3, NID_basic_constraints, "CA:FALSE");
  if (basic != nullptr) {
    X509_add_ext(cert.get(), basic, -1);
    X509_EXTENSION_free(basic);
  }
  std::string san;
  for (const auto& dns : dns_names) {
    if (!san.empty()) san.push_back(',');
    san += "DNS:" + dns;
  }
  for (const auto& ip : ip_addresses) {
    if (!san.empty()) san.push_back(',');
    san += "IP:" + ip;
  }
  if (!san.empty()) {
    X509_EXTENSION* alt = X509V3_EXT_conf_nid(nullptr, &v3, NID_subject_alt_name, san.c_str());
    if (alt != nullptr) {
      X509_add_ext(cert.get(), alt, -1);
      X509_EXTENSION_free(alt);
    }
  }
  if (X509_sign(cert.get(), key.get(), EVP_sha256()) == 0) throw Error("config", "the certificate could not be generated");
  KeyMaterial material;
  material.private_key_pem = pkcs8_pem(key.get());
  material.certificate_pem = cert_pem_of(cert.get());
  auto der = cert_der(cert.get());
  auto sum = sha256_bytes(der);
  material.fingerprint = hex_colon(sum.data(), sum.size());
  return material;
}

std::string mtls_published_cert(const std::string& private_pem, const std::string& certificate_pem) {
  auto key = load_client_key(private_pem, certificate_pem, "mtls");
  return trim_copy(key->cert_pem);
}

std::string mtls_tls_chain(const std::string& private_pem, const std::string& certificate_pem) {
  auto key = load_client_key(private_pem, certificate_pem, "mtls");
  return key->chain_pem;
}

std::string certificate_fingerprint(const std::string& certificate_pem) { return fingerprint_cert_pem(certificate_pem); }

VerifiedJws verify_compact_jws(const std::string& token, const std::string& jwks_json) {
  Json doc = Json::parse(jwks_json);
  std::vector<Json> keys;
  if (doc.type == Type::Array) {
    keys = doc.arr;
  } else if (doc.type == Type::Object && doc.get("keys") != nullptr && doc.get("keys")->type == Type::Array) {
    keys = doc.get("keys")->arr;
  } else {
    throw Error("signature", "the JWKS is not a JSON object");
  }
  auto parts = verify_jws_with_keys(token, keys);
  return VerifiedJws{parts.header.dump(), parts.payload.dump()};
}

}  // namespace iya::gnap

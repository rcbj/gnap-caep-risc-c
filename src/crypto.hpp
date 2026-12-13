// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "json.hpp"

#include <map>
#include <memory>
#include <string>
#include <vector>

#include <openssl/evp.h>

namespace iya::gnap::sigalg {
class Signer;
}

namespace iya::gnap {

struct ClientKey {
  std::string proof;
  std::string private_pem;
  std::string alg;
  std::string kid;
  std::string thumb;
  // The public JWK registered in the grant request (RFC 7638 members, alg, kid).
  std::string public_jwk;
  std::string cert_pem;
  std::string chain_pem;
  std::shared_ptr<sigalg::Signer> signer;

  ClientKey() = default;
  ~ClientKey();
  ClientKey(const ClientKey&) = delete;
  ClientKey& operator=(const ClientKey&) = delete;
};

// private_pem is a PEM private key (RSA 2048+, EC P-256/384/521 or secp256k1 by OID,
// Ed25519, Ed448, ML-DSA, SLH-DSA) or a private JWK as JSON (also AKP composites).
// algorithm is the JWS algorithm the key proofs use; "" takes the key's default
// (ES256 for P-256, RS256 for RSA, EdDSA, the AKP key's alg).
std::shared_ptr<ClientKey> load_client_key(const std::string& private_pem, const std::string& certificate_pem,
                                           const std::string& proof, const std::string& algorithm = "");
// The JWS algorithms a key proof can be signed with.
const std::vector<std::string>& key_proof_algorithms();
// True for the algorithms iya-sts refuses in every GNAP key proof until rcbj/iya-sts#2709.
bool pending_iya_sts_2709(const std::string& alg);
Json public_key_object(const ClientKey& key);
std::vector<unsigned char> sign_message(const ClientKey& key, const std::string& data);
std::map<std::string, std::string> sign_http(const ClientKey& key, const std::string& method, const std::string& url,
                                             const std::map<std::string, std::string>& headers, const std::string* body);
std::string make_detached_jws(const ClientKey& key, const std::string& method, const std::string& url,
                              const std::string* body, const std::string& token);
// RFC 9635 7.3.4: the compact JWS that is the body of a `jws` key proof request
// (typ gnap-binding-jws, its payload the JSON request).
std::string make_attached_jws(const ClientKey& key, const std::string& method, const std::string& url,
                              const std::string& body, const std::string& token);
struct JwsParts {
  Json header;
  Json payload;
};
JwsParts verify_jws_with_keys(const std::string& token, const std::vector<Json>& keys);
std::string fingerprint_cert_pem(const std::string& pem);

}  // namespace iya::gnap

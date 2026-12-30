// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Signature verification for every algorithm an iya-sts identity provider signs
// with: JWS (RFC 7515/7518, RFC 8037 EdDSA on Ed25519 and Ed448, RFC 8812 ES256K,
// FIPS 204 ML-DSA and FIPS 205 SLH-DSA in JOSE per RFC 9964, and the composite
// ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs -03 and -07). GNAP
// carries no XML, so there is no XML Signature here. OpenSSL 3.5 or later does
// the cryptography.

#pragma once

#include <openssl/evp.h>

#include <cstddef>
#include <stdexcept>
#include <string>
#include <vector>

namespace iya::gnap::sigalg {

// The OpenSSL this process runs lacks the algorithm (older than 3.5, or a
// provider without it). Not a verdict on the signature: report it as it is.
class Unavailable : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// The members of a published JWK this module reads, as their base64url text.
struct Jwk {
  std::string kid;
  std::string kty;
  std::string crv;
  std::string alg;
  std::string use;
  std::string x;
  std::string y;
  std::string n;
  std::string e;
  std::string pub;
};

// The JWS algorithms verified with a published public key, in documentation order.
const std::vector<std::string>& jws_algorithms();
// "RS256, RS384, ..." for error messages.
std::string jws_algorithm_list();
bool jws_supported(const std::string& alg);
// "RSA", "EC", "OKP" or "AKP"; "" for an algorithm this module does not verify.
std::string jws_kty(const std::string& alg);
// Whether a published key may verify a JWS signed with alg: kid (when the token
// names one), use, kty, the curve, and the key's own alg (required for AKP).
bool jwk_applies(const std::string& alg, const std::string& kid, const Jwk& key);
// True when sig is alg's signature of signing_input under key. False for any
// failure, a malformed key or a wrong length included. Throws Unavailable when
// the running OpenSSL cannot do alg.
//
// signing_input is a JWS signing input, BASE64URL(header) "." BASE64URL(payload),
// each canonical. On a Standard row (src/crypto_table.cpp) libjwt verifies it,
// and libjwt verifies only a payload that is a JSON object: any other payload
// (a hash, an HTTP message signature base) is false there, whatever the
// signature. A signing input over 1 MiB is false on every row.
bool verify_jws(const std::string& alg, const Jwk& key, const std::string& signing_input, const unsigned char* sig,
                size_t sig_len);

// The running OpenSSL, as OpenSSL_version(OPENSSL_VERSION) gives it.
std::string openssl_runtime();

}  // namespace iya::gnap::sigalg

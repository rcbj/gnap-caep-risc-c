// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "crypto_table.hpp"

namespace iya::gnap::crypto {
namespace {

constexpr Provider S = Provider::Standard;
constexpr Provider I = Provider::Iya;
constexpr const char* kJwt = "libjwt 3.8.0";
constexpr const char* kOwn = "OpenSSL";

// What the Iya rows wait for. No released libjwt verifies these: 3.8.0 has
// ML-DSA only as an experimental build option (WITH_ML_DSA), and no SLH-DSA,
// composite or RFC 9864 fully-specified EdDSA name.
constexpr const char* kJwtMlDsa = "a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA";
constexpr const char* kJwtSlhDsa = "a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus)";
constexpr const char* kJwtComposite = "a libjwt release with draft-ietf-jose-pq-composite-sigs";
constexpr const char* kJwtPss = "a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5)";
constexpr const char* kJwtEd25519 = "a libjwt release with the RFC 9864 fully-specified name Ed25519";
constexpr const char* kJwtSign =
    "a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and "
    "the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects)";

const std::vector<Row> kTable = {
    // JWS, verified
    {Family::JwsVerify, "RS256", S, kJwt, ""},
    {Family::JwsVerify, "RS384", S, kJwt, ""},
    {Family::JwsVerify, "RS512", S, kJwt, ""},
    {Family::JwsVerify, "PS256", I, kOwn, kJwtPss},
    {Family::JwsVerify, "PS384", I, kOwn, kJwtPss},
    {Family::JwsVerify, "PS512", I, kOwn, kJwtPss},
    {Family::JwsVerify, "ES256", S, kJwt, ""},
    {Family::JwsVerify, "ES384", S, kJwt, ""},
    {Family::JwsVerify, "ES512", S, kJwt, ""},
    {Family::JwsVerify, "ES256K", S, kJwt, ""},
    {Family::JwsVerify, "EdDSA", S, kJwt, ""},
    {Family::JwsVerify, "Ed25519", I, kOwn, kJwtEd25519},
    {Family::JwsVerify, "ML-DSA-44", I, kOwn, kJwtMlDsa},
    {Family::JwsVerify, "ML-DSA-65", I, kOwn, kJwtMlDsa},
    {Family::JwsVerify, "ML-DSA-87", I, kOwn, kJwtMlDsa},
    {Family::JwsVerify, "SLH-DSA-SHA2-128s", I, kOwn, kJwtSlhDsa},
    {Family::JwsVerify, "SLH-DSA-SHAKE-128s", I, kOwn, kJwtSlhDsa},
    {Family::JwsVerify, "ML-DSA-44-ES256", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-65-ES256", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-65-ES384", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-87-ES384", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-44-Ed25519", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-65-Ed25519", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-87-Ed448", I, kOwn, kJwtComposite},

    // JWS, signed
    {Family::JwsSign, "RS256", I, kOwn, kJwtSign},
    {Family::JwsSign, "RS384", I, kOwn, kJwtSign},
    {Family::JwsSign, "RS512", I, kOwn, kJwtSign},
    {Family::JwsSign, "PS256", I, kOwn, kJwtSign},
    {Family::JwsSign, "PS384", I, kOwn, kJwtSign},
    {Family::JwsSign, "PS512", I, kOwn, kJwtSign},
    {Family::JwsSign, "ES256", I, kOwn, kJwtSign},
    {Family::JwsSign, "ES384", I, kOwn, kJwtSign},
    {Family::JwsSign, "ES512", I, kOwn, kJwtSign},
    {Family::JwsSign, "ES256K", I, kOwn, kJwtSign},
    {Family::JwsSign, "EdDSA", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-44", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-65", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-87", I, kOwn, kJwtSign},
    {Family::JwsSign, "SLH-DSA-SHA2-128s", I, kOwn, kJwtSign},
    {Family::JwsSign, "SLH-DSA-SHAKE-128s", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-44-ES256", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-65-ES256", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-65-ES384", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-87-ES384", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-44-Ed25519", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-65-Ed25519", I, kOwn, kJwtSign},
    {Family::JwsSign, "ML-DSA-87-Ed448", I, kOwn, kJwtSign},
};

}  // namespace

const std::vector<Row>& table() { return kTable; }

Provider provider_for(Family family, const std::string& id) {
  for (const auto& row : kTable)
    if (row.family == family && id == row.id) return row.provider;
  return Provider::Iya;
}

bool is_standard(Family family, const std::string& id) { return provider_for(family, id) == Provider::Standard; }

const char* family_name(Family family) {
  switch (family) {
    case Family::JwsVerify: return "JWS verification";
    case Family::JwsSign: return "JWS signing";
  }
  return "";
}

}  // namespace iya::gnap::crypto

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The one place a cryptographic provider is chosen. Every JWS algorithm this library handles has one row here, naming who does
// the cryptography:
//
//   Standard  a maintained standard library: libjwt;
//   Iya       this library's own OpenSSL code, kept for what no released
//             version of those libraries does in the form iya-sts uses.
//
// The policy (which algorithms are accepted at all, key sizes, key selection,
// strict base64url, the refusals) is the caller's and is
// the same whichever provider a row names. Moving an algorithm to the standard
// library is a change of one row, once the interoperability vectors pass
// through it; `until` says what that waits for, and tests/crypto_table.cpp
// lists every Iya row with it.

#pragma once

#include <string>
#include <vector>

namespace iya::gnap::crypto {

enum class Provider { Standard, Iya };

enum class Family {
  JwsVerify,   // JWS alg, verified
  JwsSign,     // JWS alg, signed by this library
};

struct Row {
  Family family;
  const char* id;        // the alg or URI
  Provider provider;
  const char* library;   // "libjwt 3.8.0", or "OpenSSL" for Iya
  const char* until;     // Iya rows: what a switch waits for; "" for Standard rows
};

const std::vector<Row>& table();
// The row's provider. An id with no row is never handled: the callers refuse
// it before asking, and this answers Iya so nothing new reaches a library.
Provider provider_for(Family family, const std::string& id);
bool is_standard(Family family, const std::string& id);
const char* family_name(Family family);

}  // namespace iya::gnap::crypto

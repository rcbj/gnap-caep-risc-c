// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Binds tests/sig_vectors.cpp to this library: a Security Event Token is
// verified with iya::gnap::verify_compact_jws, the receiver's own check.

#pragma once

#include "iya/gnap.hpp"
#include "sigalg.hpp"

#include <string>
#include <vector>

#define SIG_VECTORS_XML 0
#define SIG_VECTORS_ID_TOKEN 0

struct Outcome {
  bool ok = false;
  std::string payload;
  std::string code;
  std::string message;
};

constexpr const char* kSignatureCode = "signature";

inline Outcome verify_set(const std::string& token, const std::string& jwks_json) {
  Outcome out;
  try {
    auto verified = iya::gnap::verify_compact_jws(token, jwks_json);
    out.ok = true;
    out.payload = verified.payload_json;
  } catch (const iya::gnap::Error& err) {
    out.code = err.code;
    out.message = err.what();
  }
  return out;
}

inline const std::vector<std::string>& jws_allow_list() { return iya::gnap::sigalg::jws_algorithms(); }

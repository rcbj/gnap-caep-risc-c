// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "json.hpp"

#include "iya/gnap_features.h"

#if IYA_GNAP_HAS_PEP
#include "iya/pep.hpp"
#endif

#include <optional>
#include <string>

namespace iya::gnap {

inline constexpr char kSameKey[] =
    "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own";
inline constexpr char kNoPep[] =
    "pep is configured, and this build has no embedded PEP (build with -DIYA_GNAP_PEP=ON)";
// The reason every decision carries when no PEP is configured (or built).
inline constexpr char kNoPepSection[] = "no pep section is configured";

std::string default_pdp_url(const std::string& grant_endpoint);
std::string subject_id(const Subject& person);
std::string subject_label(const Subject& person);
#if IYA_GNAP_HAS_PEP
iya::pep::Subject subject_for(const Subject& person);
bool wants_events(const iya::pep::Pep* pep);
std::optional<iya::pep::Pep> build_pep(const Json& section, const std::string& grant_endpoint,
                                       const std::string& application, bool signals, const std::string& tls_ca,
                                       const std::string& base_dir, const std::string& client_private_pem);
Json pep_live_view(const iya::pep::Status& status);
// The PEP's status for a host's health page, camelCase; {} when pep is null. Holds no secret.
Json pep_status_json(const iya::pep::Pep* pep);
#endif

}  // namespace iya::gnap

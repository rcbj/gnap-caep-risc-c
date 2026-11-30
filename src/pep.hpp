// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "json.hpp"

#include "iya/pep.hpp"

#include <optional>
#include <string>

namespace iya::gnap {

inline constexpr char kSameKey[] =
    "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own";

std::string default_pdp_url(const std::string& grant_endpoint);
std::string subject_id(const Subject& person);
iya::pep::Subject subject_for(const Subject& person);
bool wants_events(const iya::pep::Pep* pep);
std::optional<iya::pep::Pep> build_pep(const Json& section, const std::string& grant_endpoint,
                                       const std::string& application, bool signals, const std::string& tls_ca,
                                       const std::string& base_dir, const std::string& client_private_pem);
std::string subject_label(const Subject& person);
Json pep_live_view(const iya::pep::Status& status);

}  // namespace iya::gnap

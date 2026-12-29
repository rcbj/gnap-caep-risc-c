// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Redaction and the opt-in process hardening (docs/token-cache.md).

#include "iya/gnap.hpp"

#include <ostream>

#include "token_cache.hpp"

namespace iya::gnap {
namespace {

const char* hidden(const std::string& value) { return value.empty() ? "<none>" : "<redacted>"; }

}  // namespace

std::ostream& operator<<(std::ostream& out, const Grant& g) {
  return out << "Grant{access_token=" << hidden(g.access_token) << ", bearer=" << (g.bearer ? "true" : "false")
             << ", manage_uri=" << hidden(g.manage_uri) << ", manage_token=" << hidden(g.manage_token)
             << ", continuation_uri=" << hidden(g.continuation_uri) << ", continuation_token=" << hidden(g.continuation_token)
             << ", subject=" << g.subject.sub << ", grant_id=" << g.grant_id << "}";
}

std::ostream& operator<<(std::ostream& out, const GrantResult& r) {
  out << "GrantResult{redirect_url=" << r.redirect_url << ", pending_id=" << hidden(r.pending_id);
  if (r.has_grant) out << ", grant=" << r.grant;
  return out << "}";
}

std::ostream& operator<<(std::ostream& out, const Finished& f) { return out << "Finished{grant=" << f.grant << "}"; }

std::ostream& operator<<(std::ostream& out, const KeyMaterial& k) {
  return out << "KeyMaterial{private_key_pem=" << hidden(k.private_key_pem) << ", fingerprint=" << k.fingerprint << "}";
}

std::ostream& operator<<(std::ostream& out, const TlsOpt& t) {
  return out << "TlsOpt{ca=" << (t.ca.empty() ? "<none>" : "<set>") << ", cert=" << (t.cert.empty() ? "<none>" : "<set>")
             << ", key=" << hidden(t.key) << ", insecure=" << (t.insecure ? "true" : "false") << "}";
}

void harden_process(unsigned flags) {
  std::string failed = tokencache::Harden(flags);
  if (!failed.empty()) throw Error("config", "process hardening failed: " + failed);
}

}  // namespace iya::gnap

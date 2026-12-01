// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "pep.hpp"

#include "url.hpp"
#include "util.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <optional>

namespace iya::gnap {
namespace {

std::vector<std::string> path_segments(const std::string& path) {
  std::vector<std::string> out;
  std::string current;
  for (char c : path) {
    if (c == '/') {
      if (!current.empty()) out.push_back(current);
      current.clear();
    } else {
      current.push_back(c);
    }
  }
  if (!current.empty()) out.push_back(current);
  return out;
}

#if IYA_GNAP_HAS_PEP
iya::pep::J pep_json(const Json& value) {
  std::string dumped = value.type == Type::Null ? "null" : value.dump();
  return iya::pep::Parse(dumped);
}

#endif

Json claims_of(const Subject& person) {
  if (person.claims_json.empty()) return Json::object();
  try {
    Json parsed = Json::parse(person.claims_json);
    if (parsed.type == Type::Object) return parsed;
  } catch (const std::exception&) {
  }
  return Json::object();
}

#if IYA_GNAP_HAS_PEP
void absolutize_key(iya::pep::J& section, const std::string& base_dir) {
  const iya::pep::J* key = section.find("assertionKey");
  if (key == nullptr || key->type != iya::pep::JType::String || key->s.empty() || key->s[0] == '/') return;
  std::string joined = join_path(base_dir.empty() ? std::string(".") : base_dir, key->s);
  char* absolute = realpath(joined.c_str(), nullptr);
  if (absolute != nullptr) {
    section.set("assertionKey", iya::pep::J::str(absolute));
    std::free(absolute);
    return;
  }
  section.set("assertionKey", iya::pep::J::str(joined));
}

#endif

}  // namespace

std::string default_pdp_url(const std::string& grant_endpoint) {
  Url parts;
  if (!parse_absolute(grant_endpoint, parts) || parts.scheme.empty() || parts.host.empty()) return "";
  std::string origin = origin_of(parts);
  auto segments = path_segments(parts.path);
  if (segments.size() >= 2 && segments[0] == "realm" && !segments[1].empty()) {
    return origin + "/realm/" + segments[1];
  }
  return origin;
}

std::string subject_id(const Subject& person) {
  if (person.has_uid && !person.uid.empty()) return person.uid;
  Json claims = claims_of(person);
  if (const Json* username = claims.get("username");
      username != nullptr && username->type == Type::String && !username->text.empty()) {
    return username->text;
  }
  if (!person.preferred_username.empty()) return person.preferred_username;
  return person.sub;
}

#if IYA_GNAP_HAS_PEP
iya::pep::Subject subject_for(const Subject& person) {
  iya::pep::J properties = pep_json(claims_of(person));
  if (properties.type != iya::pep::JType::Object) properties = iya::pep::J::obj();
  if (!person.acr.empty() && !properties.has("acr")) properties.set("acr", iya::pep::J::str(person.acr));
  if (!person.amr.empty() && !properties.has("amr")) {
    iya::pep::J amr = iya::pep::J::arr();
    for (const auto& item : person.amr) amr.a.push_back(iya::pep::J::str(item));
    properties.set("amr", std::move(amr));
  }
  return iya::pep::Subject::User(subject_id(person), std::move(properties));
}

bool wants_events(const iya::pep::Pep* pep) {
  if (pep == nullptr) return false;
  const iya::pep::PepConfig& config = pep->Config();
  return config.mode == iya::pep::Mode::Local || config.permit_cache_ms > 0;
}

std::optional<iya::pep::Pep> build_pep(const Json& section, const std::string& grant_endpoint,
                                       const std::string& application, bool signals, const std::string& tls_ca,
                                       const std::string& base_dir, const std::string& client_private_pem) {
  if (section.type != Type::Object) throw Error("config", "pep must be an object");
  iya::pep::J mapped = pep_json(section);
  if (!mapped.has("signals")) mapped.set("signals", iya::pep::J::boolean(signals));
  if (!mapped.has("tlsCa") && tls_ca.find("-----BEGIN") != std::string::npos) {
    mapped.set("tlsCa", iya::pep::J::str(tls_ca));
  }
  absolutize_key(mapped, base_dir);
  iya::pep::PepConfig config = iya::pep::PepConfig::FromJson(mapped, default_pdp_url(grant_endpoint), application);
  iya::pep::Pep pep = iya::pep::Pep::Create(std::move(config));
  std::optional<std::string> client_thumb = iya::pep::PemThumbprint(client_private_pem);
  std::string pep_thumb = pep.KeyThumbprint();
  if (client_thumb && !client_thumb->empty() && !pep_thumb.empty() && *client_thumb == pep_thumb) {
    throw Error("config", kSameKey);
  }
  return pep;
}

#endif

std::string subject_label(const Subject& person) {
  if (person.has_uid && !person.uid.empty()) return person.uid;
  Json claims = claims_of(person);
  if (const Json* username = claims.get("username");
      username != nullptr && username->type == Type::String && !username->text.empty()) {
    return username->text;
  }
  if (!person.preferred_username.empty()) return person.preferred_username;
  if (!person.email.empty()) return person.email;
  if (!person.name.empty()) return person.name;
  return person.sub;
}

#if IYA_GNAP_HAS_PEP
Json pep_live_view(const iya::pep::Status& status) {
  Json body = Json::object();
  body.set("mode", Json::str(iya::pep::ModeName(status.mode)));
  body.set("registered", Json::boolean(status.registered));
  body.set("holdsPolicy", Json::boolean(status.holds_policy));
  body.set("policyCount", Json::integer(static_cast<long long>(status.policy_count)));
  body.set("eventsReceived", Json::integer(static_cast<long long>(status.events_received)));
  body.set("syncToken", status.sync_token.empty() ? Json::nul() : Json::str(status.sync_token));
  body.set("lastError", status.last_error.empty() ? Json::nul() : Json::str(status.last_error));
  return body;
}

namespace {

void put_u64(Json& out, const char* key, uint64_t value) {
  if (value > static_cast<uint64_t>(INT64_MAX)) value = static_cast<uint64_t>(INT64_MAX);
  out.set(key, Json::integer(static_cast<long long>(value)));
}

void put_ms(Json& out, const char* key, const std::optional<std::chrono::milliseconds>& value) {
  if (!value) return;
  put_u64(out, key, static_cast<uint64_t>(value->count() < 0 ? 0 : value->count()));
}

}  // namespace

// The members and names saml2-sp-c's pep_status_json reports.
Json pep_status_json(const iya::pep::Pep* pep) {
  Json out = Json::object();
  if (pep == nullptr) return out;
  iya::pep::Status status;
  try {
    status = pep->GetStatus();
  } catch (const std::exception&) {
    out.set("error", Json::str("status could not be read"));
    return out;
  }
  out.set("name", Json::str(status.name));
  out.set("mode", Json::str(iya::pep::ModeName(status.mode)));
  out.set("application", Json::str(status.application));
  out.set("registered", Json::boolean(status.registered));
  out.set("running", Json::boolean(status.running));
  out.set("holdsPolicy", Json::boolean(status.holds_policy));
  put_u64(out, "policyCount", status.policy_count);
  out.set("syncToken", Json::str(status.sync_token));
  out.set("eventStream", Json::str(iya::pep::EventStreamName(status.event_stream)));
  put_u64(out, "eventsReceived", status.events_received);
  put_u64(out, "decisions", status.decisions);
  put_u64(out, "allowed", status.allowed);
  put_u64(out, "refused", status.refused);
  put_u64(out, "unavailable", status.unavailable);
  put_u64(out, "undischargeable", status.undischargeable);
  out.set("lastError", Json::str(status.last_error));
  out.set("keyThumbprint", Json::str(status.key_thumbprint));
  out.set("pdpUrl", Json::str(status.pdp_url));
  put_u64(out, "protocolVersion", status.protocol_version);
  put_u64(out, "permitCacheEntries", status.permit_cache_entries);
  put_u64(out, "permitCacheHits", status.permit_cache_hits);
  put_u64(out, "recordsQueued", status.records_queued);
  out.set("catalogueToken", Json::str(status.catalogue_token));
  put_u64(out, "catalogueSubjectProperties", status.catalogue_subject_properties);
  put_ms(out, "sincePolicyUpdate", status.since_policy_update);
  put_ms(out, "sinceLastPull", status.since_last_pull);
  put_ms(out, "untilNextPull", status.until_next_pull);
  put_ms(out, "sinceLastHeartbeat", status.since_last_heartbeat);
  put_ms(out, "untilNextHeartbeat", status.until_next_heartbeat);
  put_ms(out, "sinceLastEvent", status.since_last_event);
  put_u64(out, "pullsChanged", status.pulls_changed);
  put_u64(out, "pullFailures", status.pull_failures);
  put_u64(out, "pulls", status.pulls);
  put_u64(out, "heartbeatFailures", status.heartbeat_failures);
  put_u64(out, "heartbeats", status.heartbeats);
  put_u64(out, "registrations", status.registrations);
  put_u64(out, "recordsShipped", status.records_shipped);
  put_u64(out, "recordsDropped", status.records_dropped);
  put_u64(out, "eventsIgnored", status.events_ignored);
  put_ms(out, "uptime", status.uptime);
  put_u64(out, "meanDecisionMicros", status.mean_decision_micros);
  put_u64(out, "maxDecisionMicros", status.max_decision_micros);
  return out;
}
#endif

}  // namespace iya::gnap

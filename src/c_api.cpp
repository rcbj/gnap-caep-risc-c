// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya_gnap.h"

#include "iya/gnap.hpp"

#include "json.hpp"
#include "pep.hpp"
#include "util.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <new>
#include <optional>
#include <set>
#include <string>
#include <vector>

struct iya_gnap_client {
  iya::gnap::Client client;
};

struct iya_gnap_grant {
  iya::gnap::Grant grant;
};

struct iya_gnap_result {
  iya::gnap::GrantResult result;
};

struct iya_gnap_receiver {
  std::unique_ptr<iya::gnap::SignalsReceiver> receiver;
  iya_gnap_on_end on_end = nullptr;
  void* end_user = nullptr;
  iya_gnap_headers_fn headers = nullptr;
  void* header_user = nullptr;
  // Every stream id this handle has returned. iya_gnap_receiver_stream_id hands out a pointer into
  // this set, so the pointer stays valid until iya_gnap_receiver_free even when another thread asks
  // again, or the receiver restarts on another stream. A std::set never moves its elements.
  std::mutex ids_mu;
  std::set<std::string> stream_ids;
};

namespace {

char* dup_str(const std::string& value) {
  char* out = static_cast<char*>(std::malloc(value.size() + 1));
  if (out == nullptr) return nullptr;
  std::memcpy(out, value.data(), value.size() + 1);
  return out;
}

int fail_out(iya_gnap_error* err, const iya::gnap::Error& error) {
  std::fprintf(stderr, "%s\n", error.what());
  if (err != nullptr) {
    err->failed = 1;
    err->code = dup_str(error.code);
    err->message = dup_str(error.what());
  }
  return -1;
}

template <typename Fn>
int guard(iya_gnap_error* err, Fn fn) {
  try {
    fn();
    if (err != nullptr) {
      err->failed = 0;
      err->code = nullptr;
      err->message = nullptr;
    }
    return 0;
  } catch (const iya::gnap::Error& error) {
    return fail_out(err, error);
  } catch (const std::exception& error) {
    return fail_out(err, iya::gnap::Error("protocol", error.what()));
  }
}

std::string or_empty(const char* text) { return text == nullptr ? std::string() : std::string(text); }

// A decision as the C API carries it, built from the PEP's or, without the PEP, by hand.
struct CDecision {
  std::string kind = "unavailable";
  std::string why;
  std::string obligations = "[]";
  std::string advice = "[]";
  bool permit = false;
};

void fill_decision(const CDecision& decision, iya_gnap_decision* out) {
  if (out == nullptr) return;
  std::memset(out, 0, sizeof *out);
  std::snprintf(out->kind, sizeof out->kind, "%s", decision.kind.c_str());
  std::snprintf(out->why, sizeof out->why, "%s", decision.why.c_str());
  out->permit = decision.permit ? 1 : 0;
  out->http_status = decision.permit ? 200 : 403;
  out->obligations_json = dup_str(decision.obligations);
  out->advice_json = dup_str(decision.advice);
  if (out->obligations_json == nullptr || out->advice_json == nullptr) {
    std::free(out->obligations_json);
    std::free(out->advice_json);
    out->obligations_json = nullptr;
    out->advice_json = nullptr;
    throw std::bad_alloc();
  }
}

CDecision deny(const std::string& why) {
  CDecision out;
  out.kind = "deny";
  out.why = why;
  return out;
}

CDecision unavailable(const std::string& why) {
  CDecision out;
  out.why = why;
  return out;
}

iya::gnap::Json object_or_empty(const char* text, const char* what) {
  if (text == nullptr || text[0] == '\0') return iya::gnap::Json::object();
  iya::gnap::Json parsed;
  try {
    parsed = iya::gnap::Json::parse(text);
  } catch (const std::exception&) {
    throw iya::gnap::Error("config", std::string(what) + " is not JSON");
  }
  if (parsed.type != iya::gnap::Type::Object) throw iya::gnap::Error("config", std::string(what) + " must be a JSON object");
  return parsed;
}

// The access, checked whether or not the PEP is built, so bad arguments fail the same way.
struct CAccess {
  std::string action;
  std::string resource_type;
  std::string resource_id;
  iya::gnap::Json action_properties;
  iya::gnap::Json resource_properties;
  iya::gnap::Json context;
};

CAccess access_from(const iya_gnap_access* in) {
  if (in == nullptr) throw iya::gnap::Error("config", "access is required");
  CAccess access;
  access.action = or_empty(in->action);
  access.resource_type = or_empty(in->resource_type);
  access.resource_id = or_empty(in->resource_id);
  access.action_properties = object_or_empty(in->action_properties_json, "access.action_properties_json");
  access.resource_properties = object_or_empty(in->resource_properties_json, "access.resource_properties_json");
  access.context = object_or_empty(in->context_json, "access.context_json");
  return access;
}

std::string text_member(const iya::gnap::Json& doc, const char* key) {
  const iya::gnap::Json* value = doc.get(key);
  return value != nullptr && value->type == iya::gnap::Type::String ? value->text : std::string();
}

// A person from the JSON iya_gnap_person_json writes, plus preferred_username, acr, amr and
// claims (the token's claims, an object).
iya::gnap::Subject person_from(const char* subject_json) {
  iya::gnap::Json doc = object_or_empty(subject_json, "subject_json");
  iya::gnap::Subject person;
  person.present = true;
  person.sub = text_member(doc, "sub");
  person.iss = text_member(doc, "iss");
  const iya::gnap::Json* uid = doc.get("uid");
  if (uid != nullptr && uid->type == iya::gnap::Type::String) {
    person.has_uid = true;
    person.uid = uid->text;
  }
  person.email = text_member(doc, "email");
  person.name = text_member(doc, "name");
  person.sid = text_member(doc, "sid");
  person.preferred_username = text_member(doc, "preferred_username");
  person.acr = text_member(doc, "acr");
  if (const iya::gnap::Json* amr = doc.get("amr"); amr != nullptr && amr->type == iya::gnap::Type::Array) {
    for (const auto& item : amr->arr)
      if (item.type == iya::gnap::Type::String) person.amr.push_back(item.text);
  }
  if (const iya::gnap::Json* claims = doc.get("claims"); claims != nullptr) {
    if (claims->type != iya::gnap::Type::Object) throw iya::gnap::Error("config", "subject_json.claims must be a JSON object");
    person.claims_json = claims->dump();
  }
  return person;
}

#if IYA_GNAP_HAS_PEP
iya::pep::J pep_j(const iya::gnap::Json& value) { return iya::pep::Parse(value.dump()); }

iya::pep::Access pep_access(const CAccess& in) {
  iya::pep::Access access = iya::pep::Access::Of(in.action, in.resource_type, in.resource_id);
  access.action_properties = pep_j(in.action_properties);
  access.resource_properties = pep_j(in.resource_properties);
  access.context = pep_j(in.context);
  return access;
}

std::string obligations_text(const std::vector<iya::pep::Obligation>& list) {
  iya::pep::J out = iya::pep::J::arr();
  for (const iya::pep::Obligation& obligation : list) {
    iya::pep::J one = iya::pep::J::obj();
    one.set("id", iya::pep::J::str(obligation.id));
    one.set("type", iya::pep::J::str(obligation.kind));
    one.set("properties", obligation.properties);
    out.a.push_back(std::move(one));
  }
  return iya::pep::Stringify(out);
}

CDecision from_pep(const iya::pep::Decision& decision) {
  CDecision out;
  out.kind = decision.kind == iya::pep::DecisionKind::Permit ? "permit"
             : decision.kind == iya::pep::DecisionKind::Deny ? "deny"
                                                              : "unavailable";
  out.why = decision.why;
  out.permit = decision.IsPermit();
  out.obligations = obligations_text(decision.obligations);
  out.advice = obligations_text(decision.advice);
  return out;
}
#endif

iya_gnap_grant* grant_box(iya::gnap::Grant grant) {
  auto* out = new iya_gnap_grant;
  out->grant = std::move(grant);
  return out;
}

}  // namespace

void iya_gnap_free(void* p) { std::free(p); }

void iya_gnap_error_clear(iya_gnap_error* err) {
  if (err == nullptr) return;
  std::free(err->code);
  std::free(err->message);
  err->code = nullptr;
  err->message = nullptr;
  err->failed = 0;
}

int iya_gnap_resolve(const char* json, const char* base_dir, char** access_json, int* signals, char** transmitter,
                     int* poll_ms, iya_gnap_error* err) {
  return guard(err, [&] {
    auto cfg = iya::gnap::Config::resolve_json(json == nullptr ? "" : json, base_dir == nullptr ? "" : base_dir);
    if (access_json != nullptr) *access_json = dup_str(cfg.access_json);
    if (signals != nullptr) *signals = cfg.signals;
    if (transmitter != nullptr) *transmitter = dup_str(cfg.ssf_transmitter);
    if (poll_ms != nullptr) *poll_ms = cfg.poll_interval_ms;
  });
}

int iya_gnap_interaction_hash(const char* client_nonce, const char* server_nonce, const char* interact_ref,
                              const char* grant_endpoint, char** out, iya_gnap_error* err) {
  return guard(err, [&] {
    auto hash = iya::gnap::interaction_hash(client_nonce == nullptr ? "" : client_nonce,
                                            server_nonce == nullptr ? "" : server_nonce,
                                            interact_ref == nullptr ? "" : interact_ref,
                                            grant_endpoint == nullptr ? "" : grant_endpoint);
    if (out != nullptr) *out = dup_str(hash);
  });
}

int iya_gnap_content_digest(const char* body, char** out, iya_gnap_error* err) {
  return guard(err, [&] {
    auto digest = iya::gnap::content_digest(body == nullptr ? "" : body);
    if (out != nullptr) *out = dup_str(digest);
  });
}

int iya_gnap_create_self_signed(const char* common_name, const char* const* dns, size_t dns_count, const char* const* ips,
                                size_t ip_count, char** key_pem, char** cert_pem, char** fingerprint, iya_gnap_error* err) {
  return guard(err, [&] {
    std::vector<std::string> dns_names;
    std::vector<std::string> ip_names;
    for (size_t i = 0; i < dns_count; i++) dns_names.emplace_back(dns[i] == nullptr ? "" : dns[i]);
    for (size_t i = 0; i < ip_count; i++) ip_names.emplace_back(ips[i] == nullptr ? "" : ips[i]);
    auto material = iya::gnap::create_self_signed(common_name == nullptr ? "" : common_name, dns_names, ip_names);
    if (key_pem != nullptr) *key_pem = dup_str(material.private_key_pem);
    if (cert_pem != nullptr) *cert_pem = dup_str(material.certificate_pem);
    if (fingerprint != nullptr) *fingerprint = dup_str(material.fingerprint);
  });
}

int iya_gnap_mtls_published_cert(const char* key_pem, const char* cert_pem, char** out, iya_gnap_error* err) {
  return guard(err, [&] {
    auto cert = iya::gnap::mtls_published_cert(key_pem == nullptr ? "" : key_pem, cert_pem == nullptr ? "" : cert_pem);
    if (out != nullptr) *out = dup_str(cert);
  });
}

int iya_gnap_mtls_tls_chain(const char* key_pem, const char* cert_pem, char** out, iya_gnap_error* err) {
  return guard(err, [&] {
    auto chain = iya::gnap::mtls_tls_chain(key_pem == nullptr ? "" : key_pem, cert_pem == nullptr ? "" : cert_pem);
    if (out != nullptr) *out = dup_str(chain);
  });
}

int iya_gnap_cert_fingerprint(const char* cert_pem, char** out, iya_gnap_error* err) {
  return guard(err, [&] {
    auto fp = iya::gnap::certificate_fingerprint(cert_pem == nullptr ? "" : cert_pem);
    if (out != nullptr) *out = dup_str(fp);
  });
}

iya_gnap_client* iya_gnap_client_from_json(const char* json, const char* base_dir, iya_gnap_error* err) {
  iya_gnap_client* client = nullptr;
  if (guard(err, [&] {
        client = new iya_gnap_client{iya::gnap::Client::from_json(json == nullptr ? "" : json, base_dir == nullptr ? "" : base_dir)};
      }) != 0) {
    return nullptr;
  }
  return client;
}

iya_gnap_client* iya_gnap_client_from_file(const char* path, iya_gnap_error* err) {
  iya_gnap_client* client = nullptr;
  if (guard(err, [&] {
        client = new iya_gnap_client{iya::gnap::Client::from_file(path == nullptr ? "" : path)};
      }) != 0) {
    return nullptr;
  }
  return client;
}

int iya_gnap_resolve_file(const char* path, char** access_json, int* signals, char** transmitter, int* poll_ms,
                          iya_gnap_error* err) {
  return guard(err, [&] {
    auto cfg = iya::gnap::Config::from_file(path == nullptr ? "" : path);
    if (access_json != nullptr) *access_json = dup_str(cfg.access_json);
    if (signals != nullptr) *signals = cfg.signals;
    if (transmitter != nullptr) *transmitter = dup_str(cfg.ssf_transmitter);
    if (poll_ms != nullptr) *poll_ms = cfg.poll_interval_ms;
  });
}

void iya_gnap_client_free(iya_gnap_client* client) { delete client; }

iya_gnap_result* iya_gnap_request_grant(iya_gnap_client* client, iya_gnap_error* err) {
  iya_gnap_result* result = nullptr;
  if (guard(err, [&] {
        result = new iya_gnap_result;
        result->result = client->client.request_grant();
      }) != 0) {
    return nullptr;
  }
  return result;
}

const char* iya_gnap_result_redirect(const iya_gnap_result* result) {
  if (result == nullptr || result->result.redirect_url.empty()) return nullptr;
  return result->result.redirect_url.c_str();
}

const char* iya_gnap_result_pending_id(const iya_gnap_result* result) {
  if (result == nullptr || !result->result.has_pending) return nullptr;
  return result->result.pending_id.c_str();
}

iya_gnap_grant* iya_gnap_result_take_grant(iya_gnap_result* result) {
  if (result == nullptr || !result->result.has_grant) return nullptr;
  result->result.has_grant = false;
  return grant_box(std::move(result->result.grant));
}

void iya_gnap_result_free(iya_gnap_result* result) { delete result; }

const char* iya_gnap_grant_access_token(const iya_gnap_grant* grant) {
  return grant == nullptr ? nullptr : grant->grant.access_token.c_str();
}
int iya_gnap_grant_bearer(const iya_gnap_grant* grant) { return grant != nullptr && grant->grant.bearer ? 1 : 0; }
const char* iya_gnap_grant_subject_sub(const iya_gnap_grant* grant) {
  if (grant == nullptr || !grant->grant.subject.present) return nullptr;
  return grant->grant.subject.sub.c_str();
}
const char* iya_gnap_grant_subject_email(const iya_gnap_grant* grant) {
  if (grant == nullptr) return nullptr;
  return grant->grant.subject.email.c_str();
}
const char* iya_gnap_grant_subject_sid(const iya_gnap_grant* grant) {
  if (grant == nullptr) return nullptr;
  return grant->grant.subject.sid.c_str();
}
const char* iya_gnap_grant_subject_name(const iya_gnap_grant* grant) {
  if (grant == nullptr) return nullptr;
  return grant->grant.subject.name.c_str();
}
int iya_gnap_grant_assertion_verified(const iya_gnap_grant* grant) {
  return grant != nullptr && grant->grant.subject.assertion_verified ? 1 : 0;
}
const char* iya_gnap_grant_id(const iya_gnap_grant* grant) {
  return grant == nullptr ? nullptr : grant->grant.grant_id.c_str();
}
const char* iya_gnap_grant_continuation_uri(const iya_gnap_grant* grant) {
  if (grant == nullptr || !grant->grant.has_continuation) return nullptr;
  return grant->grant.continuation_uri.c_str();
}
void iya_gnap_grant_set_expires_at(iya_gnap_grant* grant, double expires_at_ms) {
  if (grant == nullptr) return;
  grant->grant.has_expires_at = true;
  grant->grant.expires_at_ms = expires_at_ms;
}
void iya_gnap_grant_free(iya_gnap_grant* grant) { delete grant; }

iya_gnap_grant* iya_gnap_finish_redirect(iya_gnap_client* client, const char* query, const char* const* allowed,
                                         size_t allowed_count, iya_gnap_error* err) {
  iya_gnap_grant* grant = nullptr;
  if (guard(err, [&] {
        std::vector<std::string> ids;
        for (size_t i = 0; i < allowed_count; i++) ids.emplace_back(allowed[i] == nullptr ? "" : allowed[i]);
        auto finished = client->client.finish_redirect(query == nullptr ? "" : query, ids);
        grant = grant_box(std::move(finished.grant));
      }) != 0) {
    return nullptr;
  }
  return grant;
}

iya_gnap_grant* iya_gnap_finish_redirect_pairs(iya_gnap_client* client, const char* const* keys, const char* const* values,
                                               size_t pair_count, const char* const* allowed, size_t allowed_count,
                                               iya_gnap_error* err) {
  iya_gnap_grant* grant = nullptr;
  if (guard(err, [&] {
        std::vector<std::pair<std::string, std::string>> pairs;
        for (size_t i = 0; i < pair_count; i++) {
          pairs.emplace_back(keys[i] == nullptr ? "" : keys[i], values[i] == nullptr ? "" : values[i]);
        }
        std::vector<std::string> ids;
        for (size_t i = 0; i < allowed_count; i++) ids.emplace_back(allowed[i] == nullptr ? "" : allowed[i]);
        auto finished = client->client.finish_redirect_pairs(pairs, ids);
        grant = grant_box(std::move(finished.grant));
      }) != 0) {
    return nullptr;
  }
  return grant;
}

iya_gnap_grant* iya_gnap_finish_push_json(iya_gnap_client* client, const char* json, iya_gnap_error* err) {
  iya_gnap_grant* grant = nullptr;
  if (guard(err, [&] {
        auto finished = client->client.finish_push_json(json == nullptr ? "" : json);
        grant = grant_box(std::move(finished.grant));
      }) != 0) {
    return nullptr;
  }
  return grant;
}

iya_gnap_grant* iya_gnap_rotate(iya_gnap_client* client, const iya_gnap_grant* grant, iya_gnap_error* err) {
  iya_gnap_grant* next = nullptr;
  if (guard(err, [&] { next = grant_box(client->client.rotate(grant->grant)); }) != 0) return nullptr;
  return next;
}

int iya_gnap_revoke(iya_gnap_client* client, const iya_gnap_grant* grant, iya_gnap_error* err) {
  return guard(err, [&] { client->client.revoke(grant->grant); });
}

iya_gnap_grant* iya_gnap_request_client_grant(iya_gnap_client* client, iya_gnap_error* err) {
  iya_gnap_grant* grant = nullptr;
  if (guard(err, [&] { grant = grant_box(client->client.request_client_grant()); }) != 0) return nullptr;
  return grant;
}

iya_gnap_grant* iya_gnap_ensure_fresh(iya_gnap_client* client, const iya_gnap_grant* grant, iya_gnap_error* err) {
  iya_gnap_grant* next = nullptr;
  if (guard(err, [&] { next = grant_box(client->client.ensure_fresh(grant->grant)); }) != 0) return nullptr;
  return next;
}

int iya_gnap_call(iya_gnap_client* client, const iya_gnap_grant* grant, const char* method, const char* url, int* status,
                  char** body, iya_gnap_error* err) {
  return guard(err, [&] {
    auto answer = client->client.call(grant->grant, url == nullptr ? "" : url, method == nullptr ? "" : method, nullptr);
    if (status != nullptr) *status = answer.status;
    if (body != nullptr) *body = dup_str(answer.body);
  });
}

int iya_gnap_person_json(const char* subject_json, const char* issuer, char** out, iya_gnap_error* err) {
  return guard(err, [&] {
    auto person = iya::gnap::person_from_subject_json(subject_json == nullptr ? "" : subject_json, issuer == nullptr ? "" : issuer);
    iya::gnap::Json doc = iya::gnap::Json::object();
    doc.set("sub", iya::gnap::Json::str(person.sub));
    doc.set("iss", iya::gnap::Json::str(person.iss));
    if (person.has_uid) doc.set("uid", iya::gnap::Json::str(person.uid));
    else doc.set("uid", iya::gnap::Json::nul());
    doc.set("email", iya::gnap::Json::str(person.email));
    doc.set("name", iya::gnap::Json::str(person.name));
    doc.set("sid", iya::gnap::Json::str(person.sid));
    doc.set("assertion_verified", iya::gnap::Json::boolean(person.assertion_verified));
    if (out != nullptr) *out = dup_str(doc.dump());
  });
}

int iya_gnap_verify_jws(const char* token, const char* jwks_json, char** payload_json, iya_gnap_error* err) {
  return guard(err, [&] {
    auto verified = iya::gnap::verify_compact_jws(token == nullptr ? "" : token, jwks_json == nullptr ? "" : jwks_json);
    if (payload_json != nullptr) *payload_json = dup_str(verified.payload_json);
  });
}

int iya_gnap_subject_of(const char* sub_id_json, const char* issuer, char** out, iya_gnap_error* err) {
  return guard(err, [&] {
    auto text = iya::gnap::subject_of_json(sub_id_json == nullptr ? "" : sub_id_json, issuer == nullptr ? "" : issuer);
    if (out != nullptr) *out = dup_str(text);
  });
}

iya_gnap_receiver* iya_gnap_receiver_new(const char* transmitter, iya_gnap_on_end on_end, void* end_user,
                                         iya_gnap_headers_fn headers, void* header_user, int poll_interval_ms,
                                         iya_gnap_error* err) {
  auto* box = new iya_gnap_receiver;
  box->on_end = on_end;
  box->end_user = end_user;
  box->headers = headers;
  box->header_user = header_user;
  if (guard(err, [&] {
        box->receiver = std::make_unique<iya::gnap::SignalsReceiver>(
            transmitter == nullptr ? "" : transmitter,
            [box](const std::vector<std::string>& ids, const iya::gnap::SignalEvent&) {
              std::vector<const char*> ptrs;
              ptrs.reserve(ids.size());
              for (const auto& id : ids) ptrs.push_back(id.c_str());
              if (box->on_end != nullptr) box->on_end(ptrs.empty() ? nullptr : ptrs.data(), ptrs.size(), box->end_user);
            },
            [box](const std::string& method, const std::string& url, const std::string& body) {
              std::map<std::string, std::string> out;
              if (box->headers == nullptr) return out;
              char* raw = box->headers(method.c_str(), url.c_str(), body.c_str(), box->header_user);
              if (raw == nullptr) return out;
              try {
                auto doc = iya::gnap::Json::parse(raw);
                std::free(raw);
                if (doc.type == iya::gnap::Type::Object) {
                  for (const auto& item : doc.obj)
                    if (item.second.type == iya::gnap::Type::String) out[item.first] = item.second.text;
                }
              } catch (...) {
                std::free(raw);
                throw;
              }
              return out;
            },
            poll_interval_ms);
      }) != 0) {
    delete box;
    return nullptr;
  }
  return box;
}

int iya_gnap_receiver_on(iya_gnap_receiver* receiver, const char* type, iya_gnap_on_event fn, void* user,
                         iya_gnap_error* err) {
  return guard(err, [&] {
    std::string event = type == nullptr ? "" : type;
    receiver->receiver->on(event, [fn, user](const iya::gnap::SignalEvent& event) {
      if (fn != nullptr) fn(event.type.c_str(), event.ended ? 1 : 0, user);
    });
  });
}

int iya_gnap_receiver_set_on_unauthorized(iya_gnap_receiver* receiver, iya_gnap_on_unauthorized fn, void* user,
                                          iya_gnap_error* err) {
  return guard(err, [&] {
    if (fn == nullptr) {
      receiver->receiver->set_on_unauthorized(nullptr);
      return;
    }
    receiver->receiver->set_on_unauthorized(
        [fn, user](const std::string& method, const std::string& url) { fn(method.c_str(), url.c_str(), user); });
  });
}

int iya_gnap_receiver_start(iya_gnap_receiver* receiver, iya_gnap_error* err) {
  return guard(err, [&] { receiver->receiver->start(); });
}

void iya_gnap_receiver_stop(iya_gnap_receiver* receiver) {
  if (receiver != nullptr && receiver->receiver) receiver->receiver->stop();
}

int iya_gnap_receiver_poll(iya_gnap_receiver* receiver, iya_gnap_error* err) {
  return guard(err, [&] { receiver->receiver->poll_once(); });
}

int iya_gnap_receiver_track(iya_gnap_receiver* receiver, const char* local_id, const char* person, const char* email,
                            const char* idp_session, iya_gnap_error* err) {
  return guard(err, [&] {
    receiver->receiver->track(local_id == nullptr ? "" : local_id, person == nullptr ? "" : person,
                              email == nullptr ? "" : email, idp_session == nullptr ? "" : idp_session);
  });
}

int iya_gnap_receiver_verify(iya_gnap_receiver* receiver, const char* state, iya_gnap_error* err) {
  return guard(err, [&] { receiver->receiver->verify_stream(state == nullptr ? "" : state); });
}

const char* iya_gnap_receiver_stream_id(const iya_gnap_receiver* receiver) {
  if (receiver == nullptr || receiver->receiver == nullptr) return nullptr;
  std::string id = receiver->receiver->stream_id();
  auto* box = const_cast<iya_gnap_receiver*>(receiver);
  std::lock_guard<std::mutex> lock(box->ids_mu);
  return box->stream_ids.insert(id).first->c_str();
}

void iya_gnap_receiver_free(iya_gnap_receiver* receiver) { delete receiver; }

void iya_gnap_receiver_options_init(iya_gnap_receiver_options* options) {
  if (options == nullptr) return;
  std::memset(options, 0, sizeof *options);
  options->add_subjects = 1;
}

iya_gnap_receiver* iya_gnap_receiver_create(const iya_gnap_receiver_options* options, iya_gnap_on_end on_end,
                                            void* end_user, iya_gnap_headers_fn headers, void* header_user,
                                            iya_gnap_error* err) {
  if (options == nullptr) {
    fail_out(err, iya::gnap::Error("config", "receiver options are required"));
    return nullptr;
  }
  iya::gnap::TlsOpt tls;
  tls.ca = or_empty(options->tls_ca);
  tls.cert = or_empty(options->tls_cert);
  tls.key = or_empty(options->tls_key);
  if (tls.cert.empty() != tls.key.empty()) {
    fail_out(err, iya::gnap::Error("config", "tls_cert and tls_key go together"));
    return nullptr;
  }
#if IYA_GNAP_HAS_PEP
  iya::pep::Pep* pep = options->pep_of == nullptr ? nullptr : options->pep_of->client.pep();
  if (pep != nullptr && !tls.key.empty()) {
    // As the Rust library: the stream's TLS client key must not be the PEP's own key.
    std::string pem = tls.key;
    if (pem.find("-----BEGIN") == std::string::npos) {
      std::string error;
      std::string read;
      if (iya::gnap::read_text_file_ok(pem, read, error)) pem = read;
    }
    std::optional<std::string> thumb = iya::pep::PemThumbprint(pem);
    if (thumb && !thumb->empty() && *thumb == pep->KeyThumbprint()) {
      fail_out(err, iya::gnap::Error("config", "the receiver's tls_key is the PEP's key; the PEP needs a key of its own"));
      return nullptr;
    }
  }
#endif
  iya_gnap_receiver* box = iya_gnap_receiver_new(options->transmitter, on_end, end_user, headers, header_user,
                                                 options->poll_interval_ms, err);
  if (box == nullptr) return nullptr;
  if (guard(err, [&] {
        if (!tls.ca.empty() || !tls.cert.empty()) box->receiver->set_tls(tls);
        box->receiver->set_description(or_empty(options->description));
        box->receiver->set_add_subjects(options->add_subjects != 0);
#if IYA_GNAP_HAS_PEP
        if (options->pep_of != nullptr) box->receiver->use_pep(options->pep_of->client.pep());
#endif
      }) != 0) {
    delete box;
    return nullptr;
  }
  return box;
}

int iya_gnap_decide(iya_gnap_client* client, const char* subject_json, const iya_gnap_access* access,
                    iya_gnap_decision* out, iya_gnap_error* err) {
  return guard(err, [&] {
    if (client == nullptr) throw iya::gnap::Error("config", "client is null");
    CAccess asked = access_from(access);
    if (subject_json == nullptr) {
      fill_decision(deny("no signed-in person"), out);
      return;
    }
    iya::gnap::Subject person = person_from(subject_json);
#if IYA_GNAP_HAS_PEP
    fill_decision(from_pep(client->client.decide(person, pep_access(asked))), out);
#else
    (void)asked;
    (void)person;
    fill_decision(unavailable(iya::gnap::kNoPepSection), out);
#endif
  });
}

int iya_gnap_decide_grant(iya_gnap_client* client, const iya_gnap_grant* grant, const iya_gnap_access* access,
                          iya_gnap_decision* out, iya_gnap_error* err) {
  return guard(err, [&] {
    if (client == nullptr) throw iya::gnap::Error("config", "client is null");
    if (grant == nullptr) throw iya::gnap::Error("config", "grant is null");
    CAccess asked = access_from(access);
#if IYA_GNAP_HAS_PEP
    fill_decision(from_pep(client->client.decide_grant(grant->grant, pep_access(asked))), out);
#else
    (void)asked;
    std::string refused = client->client.grant_refusal(grant->grant);
    fill_decision(refused.empty() ? unavailable(iya::gnap::kNoPepSection) : deny(refused), out);
#endif
  });
}

void iya_gnap_decision_free(iya_gnap_decision* decision) {
  if (decision == nullptr) return;
  std::free(decision->obligations_json);
  std::free(decision->advice_json);
  decision->obligations_json = nullptr;
  decision->advice_json = nullptr;
}

int iya_gnap_pep_status(const iya_gnap_client* client, char** json_out, iya_gnap_error* err) {
  return guard(err, [&] {
    if (client == nullptr || json_out == nullptr) throw iya::gnap::Error("config", "client and json_out are required");
#if IYA_GNAP_HAS_PEP
    std::string text = iya::gnap::pep_status_json(client->client.pep()).dump();
#else
    std::string text = "{}";
#endif
    *json_out = dup_str(text);
    if (*json_out == nullptr) throw std::bad_alloc();
  });
}

int iya_gnap_has_pep(void) { return IYA_GNAP_HAS_PEP ? 1 : 0; }

void iya_gnap_string_free(char* value) { std::free(value); }

extern "C" int iya_gnap_harden_process(unsigned flags, iya_gnap_error* err) {
  return guard(err, [&] { iya::gnap::harden_process(flags); });
}

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_GNAP_H
#define IYA_GNAP_H

#include <stddef.h>

#include "iya/gnap_features.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IYA_GNAP_EVENT_SESSION_REVOKED "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
#define IYA_GNAP_EVENT_CREDENTIAL_CHANGE "https://schemas.openid.net/secevent/caep/event-type/credential-change"
#define IYA_GNAP_EVENT_CREDENTIAL_COMPROMISE "https://schemas.openid.net/secevent/risc/event-type/credential-compromise"
#define IYA_GNAP_EVENT_ACCOUNT_DISABLED "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
#define IYA_GNAP_POLL_DELIVERY "urn:ietf:rfc:8936"

typedef struct iya_gnap_error {
  int failed;
  char *code;
  char *message;
} iya_gnap_error;

/* Opt-in process hardening (docs/token-cache.md); the library never calls it.
   IYA_GNAP_HARDEN_NO_DUMPS is prctl(PR_SET_DUMPABLE, 0),
   IYA_GNAP_HARDEN_NO_CORE_FILES is setrlimit(RLIMIT_CORE, 0), and
   IYA_GNAP_HARDEN_LOCK_KEYS holds every cache key made afterwards in
   OpenSSL's secure heap (locked, guarded, not dumped). NO_DUMPS is Linux only. 0, or -1 with err naming the step that failed (the others apply). */
#define IYA_GNAP_HARDEN_NO_DUMPS 1u
#define IYA_GNAP_HARDEN_NO_CORE_FILES 2u
#define IYA_GNAP_HARDEN_LOCK_KEYS 4u
#define IYA_GNAP_HARDEN_ALL 7u
int iya_gnap_harden_process(unsigned flags, iya_gnap_error *err);

void iya_gnap_free(void *p);
void iya_gnap_error_clear(iya_gnap_error *err);

int iya_gnap_resolve(const char *json, const char *base_dir, char **access_json, int *signals,
                     char **transmitter, int *poll_ms, iya_gnap_error *err);

int iya_gnap_interaction_hash(const char *client_nonce, const char *server_nonce, const char *interact_ref,
                              const char *grant_endpoint, char **out, iya_gnap_error *err);

int iya_gnap_content_digest(const char *body, char **out, iya_gnap_error *err);

int iya_gnap_create_self_signed(const char *common_name, const char *const *dns, size_t dns_count,
                                const char *const *ips, size_t ip_count, char **key_pem, char **cert_pem,
                                char **fingerprint, iya_gnap_error *err);

int iya_gnap_mtls_published_cert(const char *key_pem, const char *cert_pem, char **out, iya_gnap_error *err);
int iya_gnap_mtls_tls_chain(const char *key_pem, const char *cert_pem, char **out, iya_gnap_error *err);
int iya_gnap_cert_fingerprint(const char *cert_pem, char **out, iya_gnap_error *err);

typedef struct iya_gnap_client iya_gnap_client;
typedef struct iya_gnap_grant iya_gnap_grant;
typedef struct iya_gnap_result iya_gnap_result;

iya_gnap_client *iya_gnap_client_from_json(const char *json, const char *base_dir, iya_gnap_error *err);
iya_gnap_client *iya_gnap_client_from_file(const char *path, iya_gnap_error *err);
int iya_gnap_resolve_file(const char *path, char **access_json, int *signals, char **transmitter, int *poll_ms,
                          iya_gnap_error *err);
void iya_gnap_client_free(iya_gnap_client *client);

iya_gnap_result *iya_gnap_request_grant(iya_gnap_client *client, iya_gnap_error *err);
const char *iya_gnap_result_redirect(const iya_gnap_result *result);
const char *iya_gnap_result_pending_id(const iya_gnap_result *result);
iya_gnap_grant *iya_gnap_result_take_grant(iya_gnap_result *result);
void iya_gnap_result_free(iya_gnap_result *result);

const char *iya_gnap_grant_access_token(const iya_gnap_grant *grant);
int iya_gnap_grant_bearer(const iya_gnap_grant *grant);
const char *iya_gnap_grant_subject_sub(const iya_gnap_grant *grant);
/* The email claim, only when email_verified is the boolean true; "" otherwise. */
const char *iya_gnap_grant_subject_email(const iya_gnap_grant *grant);
const char *iya_gnap_grant_subject_sid(const iya_gnap_grant *grant);
const char *iya_gnap_grant_subject_name(const iya_gnap_grant *grant);
int iya_gnap_grant_assertion_verified(const iya_gnap_grant *grant);
const char *iya_gnap_grant_id(const iya_gnap_grant *grant);
const char *iya_gnap_grant_continuation_uri(const iya_gnap_grant *grant);
void iya_gnap_grant_set_expires_at(iya_gnap_grant *grant, double expires_at_ms);
void iya_gnap_grant_free(iya_gnap_grant *grant);

iya_gnap_grant *iya_gnap_finish_redirect(iya_gnap_client *client, const char *query, const char *const *allowed,
                                         size_t allowed_count, iya_gnap_error *err);
iya_gnap_grant *iya_gnap_finish_redirect_pairs(iya_gnap_client *client, const char *const *keys,
                                               const char *const *values, size_t pair_count,
                                               const char *const *allowed, size_t allowed_count,
                                               iya_gnap_error *err);
iya_gnap_grant *iya_gnap_finish_push_json(iya_gnap_client *client, const char *json, iya_gnap_error *err);
iya_gnap_grant *iya_gnap_rotate(iya_gnap_client *client, const iya_gnap_grant *grant, iya_gnap_error *err);
int iya_gnap_revoke(iya_gnap_client *client, const iya_gnap_grant *grant, iya_gnap_error *err);
/* A client-only grant (RFC 9635 section 1.6.2): no interaction and no subject. What a Shared
   Signals receiver polls with; never poll with a person's grant. */
iya_gnap_grant *iya_gnap_request_client_grant(iya_gnap_client *client, iya_gnap_error *err);
iya_gnap_grant *iya_gnap_ensure_fresh(iya_gnap_client *client, const iya_gnap_grant *grant, iya_gnap_error *err);
int iya_gnap_call(iya_gnap_client *client, const iya_gnap_grant *grant, const char *method, const char *url,
                  int *status, char **body, iya_gnap_error *err);

int iya_gnap_person_json(const char *subject_json, const char *issuer, char **out, iya_gnap_error *err);
int iya_gnap_verify_jws(const char *token, const char *jwks_json, char **payload_json, iya_gnap_error *err);
int iya_gnap_subject_of(const char *sub_id_json, const char *issuer, char **out, iya_gnap_error *err);

typedef void (*iya_gnap_on_end)(const char *const *ids, size_t count, void *user);
typedef void (*iya_gnap_on_event)(const char *type, int ended, void *user);
typedef char *(*iya_gnap_headers_fn)(const char *method, const char *url, const char *body, void *user);

typedef struct iya_gnap_receiver iya_gnap_receiver;
iya_gnap_receiver *iya_gnap_receiver_new(const char *transmitter, iya_gnap_on_end on_end, void *end_user,
                                         iya_gnap_headers_fn headers, void *header_user, int poll_interval_ms,
                                         iya_gnap_error *err);
int iya_gnap_receiver_on(iya_gnap_receiver *receiver, const char *type, iya_gnap_on_event fn, void *user,
                         iya_gnap_error *err);
/* Called when the transmitter answers a call 401: the credential the headers function supplied is
   unknown, revoked or expired (iya-sts: a GNAP token whose grant was finalized, STS-GNAP-0541).
   Drop what the headers function cached (a GNAP application's client-only grant); the receiver
   then asks it again and sends the same call once more. Without one a 401 is a failed call. Set
   it before iya_gnap_receiver_start. fn NULL removes it. */
typedef void (*iya_gnap_on_unauthorized)(const char *method, const char *url, void *user);
int iya_gnap_receiver_set_on_unauthorized(iya_gnap_receiver *receiver, iya_gnap_on_unauthorized fn, void *user,
                                          iya_gnap_error *err);
int iya_gnap_receiver_start(iya_gnap_receiver *receiver, iya_gnap_error *err);
void iya_gnap_receiver_stop(iya_gnap_receiver *receiver);
int iya_gnap_receiver_poll(iya_gnap_receiver *receiver, iya_gnap_error *err);
/* email: a verified address only (iya_gnap_grant_subject_email gives one),
   or NULL; an event that names an address ends the sessions tracked with it. */
int iya_gnap_receiver_track(iya_gnap_receiver *receiver, const char *local_id, const char *person, const char *email,
                            const char *idp_session, iya_gnap_error *err);
int iya_gnap_receiver_verify(iya_gnap_receiver *receiver, const char *state, iya_gnap_error *err);
/* The stream id ("" before start). The pointer is owned by the receiver handle and stays valid
   until iya_gnap_receiver_free, whichever thread asks; do not free it. */
const char *iya_gnap_receiver_stream_id(const iya_gnap_receiver *receiver);
void iya_gnap_receiver_free(iya_gnap_receiver *receiver);

/* The Shared Signals receiver, with its TLS client identity, Add/Remove Subject
   and the embedded PEP. tls_* NULL or "" are left out; tls_cert and tls_key
   are PEM or a file path, and go together. description NULL or "" sends none.
   add_subjects is 1 (the default after iya_gnap_receiver_options_init) or 0.
   pep_of is the client whose PEP the stream serves, or NULL; it must outlive
   the receiver. Refused when tls_key is that PEP's key. headers may be NULL. */
typedef struct iya_gnap_receiver_options {
  const char *transmitter;
  int poll_interval_ms;
  const char *tls_ca;
  const char *tls_cert;
  const char *tls_key;
  const char *description;
  int add_subjects;
  const iya_gnap_client *pep_of;
} iya_gnap_receiver_options;
void iya_gnap_receiver_options_init(iya_gnap_receiver_options *options);
iya_gnap_receiver *iya_gnap_receiver_create(const iya_gnap_receiver_options *options, iya_gnap_on_end on_end,
                                            void *end_user, iya_gnap_headers_fn headers, void *header_user,
                                            iya_gnap_error *err);

/* The embedded PEP (iya-sts#1206). The *_json members are JSON objects, or
   NULL for {}. context's application and supported_obligations are the PEP's
   own and are overwritten. */
typedef struct iya_gnap_access {
  const char *action;
  const char *resource_type;
  const char *resource_id;
  const char *action_properties_json;
  const char *resource_properties_json;
  const char *context_json;
} iya_gnap_access;

/* kind is "permit", "deny" or "unavailable". A Permit is http_status 200 and
   permit 1; everything else is 403. obligations_json and advice_json are the
   Permit's obligations and advice, each a JSON array of {id, type, properties}
   ("[]" otherwise); free them with iya_gnap_decision_free. */
typedef struct iya_gnap_decision {
  char kind[32];
  char why[2048];
  int http_status;
  int permit;
  char *obligations_json;
  char *advice_json;
} iya_gnap_decision;

/* subject_json is the grant subject as iya_gnap_person_json writes it (sub,
   uid, email, name, ...; a "claims" object is the token's claims), or NULL for
   no signed-in person (a Deny). A missing pep section, or a build without the
   PEP (IYA_GNAP_HAS_PEP 0), is "unavailable" and does not fail the call; only
   bad arguments do. */
int iya_gnap_decide(iya_gnap_client *client, const char *subject_json, const iya_gnap_access *access,
                    iya_gnap_decision *out, iya_gnap_error *err);
/* A Deny without asking when the grant names no subject, was revoked through
   this client, or its access token has expired. */
int iya_gnap_decide_grant(iya_gnap_client *client, const iya_gnap_grant *grant, const iya_gnap_access *access,
                          iya_gnap_decision *out, iya_gnap_error *err);
void iya_gnap_decision_free(iya_gnap_decision *decision);
/* The PEP's status as a JSON object ({} without a pep section). Holds no secret.
   Free *json_out with iya_gnap_string_free. */
int iya_gnap_pep_status(const iya_gnap_client *client, char **json_out, iya_gnap_error *err);
/* 1 when this build has the embedded PEP. */
int iya_gnap_has_pep(void);

/* Frees a string this library returned (the same as iya_gnap_free). */
void iya_gnap_string_free(char *value);

#ifdef __cplusplus
}
#endif

#endif

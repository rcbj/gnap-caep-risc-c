// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "crypto.hpp"
#include "http.hpp"
#include "pep.hpp"
#include "subject.hpp"
#include "url.hpp"
#include "util.hpp"

#if IYA_GNAP_HAS_PEP
#include "iya/pep.hpp"
#endif

#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <thread>

namespace iya::gnap {
namespace {

// iya-pep's pep-policies-changed event type, named here so a build without the PEP still
// reads a stream's event list the same way.
constexpr char kPolicyEvent[] = "urn:iya:sts:secevent:event-type:pep-policies-changed";

const char* kDefaultEvents[] = {
    kEventSessionRevoked, kEventCredentialChange,
    "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change",
    "https://schemas.openid.net/secevent/caep/event-type/token-claims-change", kEventAccountDisabled,
    "https://schemas.openid.net/secevent/risc/event-type/account-enabled",
    "https://schemas.openid.net/secevent/risc/event-type/account-purged", kEventCredentialCompromise,
    "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked",
    "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required"};

const char* kEnding[] = {kEventSessionRevoked, kEventAccountDisabled,
                         "https://schemas.openid.net/secevent/risc/event-type/account-purged", kEventCredentialCompromise,
                         "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"};

const char* kVerification = "https://schemas.openid.net/secevent/ssf/event-type/verification";
const char* kStreamUpdated = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";

struct Tracked {
  std::string local_id;
  std::string person;
  std::string email;
  std::string idp_session;
  bool has_expires = false;
  double expires_at = 0;
};

std::string lower_copy(std::string value) {
  for (char& c : value)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return value;
}

bool signature_retry(const std::string& message) {
  return message.find("publishes no") != std::string::npos || message.find("signing key") != std::string::npos ||
         message.find("does not verify") != std::string::npos;
}

std::vector<std::string> audience_list(const Json* value) {
  std::vector<std::string> out;
  if (value == nullptr || value->type == Type::Null) return out;
  if (value->type == Type::Array) {
    for (const auto& item : value->arr) out.push_back(item.type == Type::String ? item.text : item.dump());
    return out;
  }
  if (value->type == Type::String) return {value->text};
  return {value->dump()};
}

std::string clip(const std::string& value, size_t max) {
  if (value.size() <= max) return value;
  return value.substr(0, max);
}

}  // namespace

// Thread safety. transmitter, on_end, headers, end_on, interval and max_events are set in the
// constructor and never change. Everything else that more than one thread touches is under mu:
// the index, the configuration, the keys, the stream, the events, acks and errors, the handlers,
// TLS, the description, the subject sets and the PEP stream state. mu is never held across an
// HTTP call or a callback. gate serialises polls; life serialises start and stop. Add and Remove
// Subject for one subject run under that subject's own lock (subject_locks), and each run
// reconciles against the index as it is then, so concurrent track and untrack of the same person
// leave the stream subscribed exactly when somebody is still tracked.
struct SignalsReceiver::Impl {
  std::string transmitter;
  SignalsReceiver::EndFn on_end;
  SignalsReceiver::HeaderFn headers;
  SignalsReceiver::UnauthorizedFn on_unauthorized;  // under mu
  std::vector<std::string> events;
  std::vector<std::string> end_on;
  int interval = 5000;
  int max_events = 50;
  std::vector<Tracked> index;
  Json config;
  bool has_config = false;
  std::vector<Json> keys;
  double keys_at = 0;
  Json stream;
  bool has_stream = false;
  std::vector<std::string> ack;
  Json errs = Json::object();
  std::map<std::string, std::vector<SignalsReceiver::EventFn>> handlers;
  TlsOpt tls;
  std::mutex mu;
  std::mutex gate;
  std::mutex life;
  std::map<std::string, std::shared_ptr<std::mutex>> subject_locks;
  std::condition_variable cv;
  bool stop = false;
  bool entered = false;
  std::thread worker;
  bool started = false;
#if IYA_GNAP_HAS_PEP
  std::atomic<iya::pep::Pep*> pep{nullptr};
  iya::pep::EventStream pep_stream_state = iya::pep::EventStream::None;
  bool has_pep_stream_state = false;
#endif
  std::atomic<bool> add_subjects{true};
  std::string description;
  std::set<std::string> reported;
  std::set<std::string> added;
  std::string application_key;
  bool first_polled = false;

  ~Impl() { stop_join(); }

  void stop_join() {
    std::lock_guard<std::mutex> life_lock(life);
    {
      std::lock_guard<std::mutex> lock(mu);
      stop = true;
    }
    cv.notify_all();
    if (worker.joinable()) worker.join();
    started = false;
    note_down();
  }

  Json config_copy() {
    std::lock_guard<std::mutex> lock(mu);
    return config;
  }

  Json stream_copy() {
    std::lock_guard<std::mutex> lock(mu);
    return stream;
  }

  // One call to the transmitter. A 401 goes to on_unauthorized, and then the call is sent once more
  // with headers asked for again, so a credential the application replaced in the hook is used at once.
  Answer call(const std::string& method, const std::string& url, const Json* body) {
    std::string dumped;
    const std::string* text = nullptr;
    if (body != nullptr) {
      dumped = body->dump();
      text = &dumped;
    }
    Answer answer = send_once(method, url, text);
    if (answer.status != 401) return answer;
    SignalsReceiver::UnauthorizedFn hook;
    {
      std::lock_guard<std::mutex> lock(mu);
      hook = on_unauthorized;
    }
    if (!hook) return answer;
    try {
      hook(method, url);
    } catch (const std::exception& ex) {
      std::printf("ssf: the on_unauthorized hook threw: %s\n", ex.what());
    } catch (...) {
      std::printf("ssf: the on_unauthorized hook threw\n");
    }
    return send_once(method, url, text);
  }

  Answer send_once(const std::string& method, const std::string& url, const std::string* text) {
    std::map<std::string, std::string> headers_out{{"accept", "application/json"}};
    if (headers) {
      auto extra = headers(method, url, text == nullptr ? "" : *text);
      for (const auto& item : extra) headers_out[lower_copy(item.first)] = item.second;
    }
    if (text != nullptr && !headers_out.count("content-type")) headers_out["content-type"] = "application/json";
    TlsOpt tls_copy;
    {
      std::lock_guard<std::mutex> lock(mu);
      tls_copy = tls;
    }
    return http_send(url, method, headers_out, text, tls_copy, "ssf");
  }

  void discover() {
    auto urls = well_known(transmitter, "ssf-configuration");
    Error last("ssf", "no transmitter configuration at " + (urls.empty() ? "" : urls[0]));
    if (urls.size() == 2) last = Error("ssf", "no transmitter configuration at " + urls[0] + " or " + urls[1]);
    for (size_t i = 0; i < urls.size(); i++) {
      Answer answer = call("GET", urls[i], nullptr);
      if (answer.status == 404 && i + 1 != urls.size()) continue;
      Json parsed;
      bool bad = false;
      try {
        parsed = answer.body.empty() ? Json::nul() : Json::parse(answer.body);
      } catch (const Error&) {
        bad = true;
      }
      if (bad || answer.status != 200 || parsed.type != Type::Object || jstr_key(parsed, "configuration_endpoint").empty() ||
          jstr_key(parsed, "jwks_uri").empty()) {
        last = Error("ssf", urls[i] + " answered " + std::to_string(answer.status) + " without a usable transmitter configuration");
        continue;
      }
      if (const Json* methods = parsed.get("delivery_methods_supported");
          methods != nullptr && methods->type == Type::Array && !methods->arr.empty()) {
        bool found = false;
        for (const auto& item : methods->arr)
          if (jstr(&item) == kPollDelivery) found = true;
        if (!found) throw Error("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
      }
      std::lock_guard<std::mutex> lock(mu);
      config = parsed;
      has_config = true;
      return;
    }
    throw last;
  }

  std::vector<Json> jwks(bool force) {
    std::string uri;
    {
      std::lock_guard<std::mutex> lock(mu);
      if (!force && !keys.empty() && now_ms() - keys_at < 3600000) return keys;
      uri = jstr_key(config, "jwks_uri");
    }
    Answer answer = call("GET", uri, nullptr);
    Json parsed;
    try {
      parsed = Json::parse(answer.body);
    } catch (const Error&) {
      parsed = Json::nul();
    }
    if (answer.status != 200 || parsed.type != Type::Object || parsed.get("keys") == nullptr ||
        parsed.get("keys")->type != Type::Array) {
      throw Error("ssf", "the transmitter's JWKS answered " + std::to_string(answer.status));
    }
    std::vector<Json> next;
    for (const auto& item : parsed.get("keys")->arr)
      if (item.type == Type::Object) next.push_back(item);
    std::lock_guard<std::mutex> lock(mu);
    keys = next;
    keys_at = now_ms();
    return keys;
  }

#if IYA_GNAP_HAS_PEP
  void note_pep(iya::pep::EventStream state) {
    iya::pep::Pep* target = pep.load();
    if (target == nullptr) return;
    try {
      target->SetEventStream(state);
    } catch (const std::exception& err) {
      std::fprintf(stderr, "ssf: the PEP did not take the stream state: %s\n", err.what());
    }
  }

  void note_down() {
    if (pep == nullptr) return;
    note_pep(iya::pep::EventStream::Down);
  }

  void note_restored() {
    if (pep.load() == nullptr) return;
    iya::pep::EventStream state;
    {
      std::lock_guard<std::mutex> lock(mu);
      if (!has_pep_stream_state) return;
      state = pep_stream_state;
    }
    note_pep(state);
  }
#else
  void note_down() {}
  void note_restored() {}
#endif

  std::optional<bool> carries(const Json& doc, const char* name) const {
    const Json* listed = doc.get(name);
    if (listed == nullptr || listed->type != Type::Array) return std::nullopt;
    for (const auto& item : listed->arr) {
      if (item.type == Type::String && item.text == kPolicyEvent) return true;
    }
    return false;
  }

  std::optional<std::vector<std::string>> string_list(const Json* value) const {
    if (value == nullptr || value->type != Type::Array) return std::nullopt;
    std::vector<std::string> out;
    for (const auto& item : value->arr)
      if (item.type == Type::String) out.push_back(item.text);
    return out;
  }

  Json with_requested_events(Json stream_doc, const std::string& endpoint) {
    auto requested = string_list(stream_doc.get("events_requested"));
    if (!requested) requested = string_list(stream_doc.get("events_delivered"));
    if (!requested) return stream_doc;
    std::vector<std::string> wanted;
    {
      std::lock_guard<std::mutex> lock(mu);
      wanted = events;
    }
    std::vector<std::string> missing;
    for (const auto& event : wanted)
      if (!contains_string(*requested, event)) missing.push_back(event);
    if (missing.empty()) return stream_doc;
    std::string stream_id = jstr_key(stream_doc, "stream_id");
    std::string joined = missing[0];
    for (size_t i = 1; i < missing.size(); i++) joined += ", " + missing[i];
    Json body = Json::object();
    body.set("stream_id", Json::str(stream_id));
    Json merged = Json::array();
    for (const auto& item : *requested) merged.push(Json::str(item));
    for (const auto& item : missing) merged.push(Json::str(item));
    body.set("events_requested", std::move(merged));
    try {
      Answer answer = call("PATCH", endpoint, &body);
      Json parsed = Json::nul();
      try {
        parsed = answer.body.empty() ? Json::nul() : Json::parse(answer.body);
      } catch (const Error&) {
        parsed = Json::nul();
      }
      if (answer.status == 200 && parsed.type == Type::Object && jstr_key(parsed, "stream_id") == stream_id) {
        if (parsed.get("delivery") == nullptr && stream_doc.get("delivery") != nullptr) {
          parsed.set("delivery", *stream_doc.get("delivery"));
        }
        return parsed;
      }
      std::fprintf(stderr, "ssf: adding %s to stream %s answered %d: %s\n", joined.c_str(), stream_id.c_str(), answer.status,
                   clip(answer.body, 300).c_str());
    } catch (const std::exception& err) {
      std::fprintf(stderr, "ssf: adding %s to stream %s failed: %s\n", joined.c_str(), stream_id.c_str(), err.what());
    }
    return stream_doc;
  }

  static bool subject_of_tracked(const Tracked& session, const std::string& issuer_in, Json& out) {
    std::string person = trim_copy(session.person);
    if (!person.empty()) {
      std::string issuer = trim_copy(issuer_in);
      if (issuer.empty()) return false;
      out = Json::object();
      out.set("format", Json::str("iss_sub"));
      out.set("iss", Json::str(issuer));
      out.set("sub", Json::str(person));
      return true;
    }
    if (!session.email.empty()) {
      out = Json::object();
      out.set("format", Json::str("email"));
      out.set("email", Json::str(session.email));
      return true;
    }
    return false;
  }

  // Brings the stream's subscription for one subject in line with the index: added while
  // somebody tracked (or the application) has it, removed once nobody has. Runs under that
  // subject's own lock, so for one subject only one Add or Remove Subject is in flight, and the
  // last run sees the last track or untrack. Different subjects run in parallel.
  void reconcile(const Json& subject, const char* what) {
    if (!add_subjects.load()) return;
    std::string key = subject.dump();
    std::shared_ptr<std::mutex> one;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto& slot = subject_locks[key];
      if (!slot) slot = std::make_shared<std::mutex>();
      one = slot;
    }
    {
      std::lock_guard<std::mutex> subject_lock(*one);
      reconcile_locked(subject, key, what);
    }
    std::lock_guard<std::mutex> lock(mu);
    auto found = subject_locks.find(key);
    // Ours and the map's: nobody else holds or waits for this subject's lock.
    if (found != subject_locks.end() && found->second.use_count() == 2) subject_locks.erase(found);
  }

  void reconcile_locked(const Json& subject, const std::string& key, const char* what) {
    bool want = false;
    bool have = false;
    bool tried = false;
    std::string add_endpoint;
    std::string remove_endpoint;
    std::string stream_id;
    {
      std::lock_guard<std::mutex> lock(mu);
      std::string issuer = jstr_key(config, "issuer");
      want = !application_key.empty() && key == application_key;
      for (const auto& other : index) {
        if (want) break;
        Json theirs;
        if (subject_of_tracked(other, issuer, theirs) && theirs.dump() == key) want = true;
      }
      have = added.count(key) != 0;
      tried = reported.count(key) != 0;
      add_endpoint = jstr_key(config, "add_subject_endpoint");
      remove_endpoint = jstr_key(config, "remove_subject_endpoint");
      stream_id = jstr_key(stream, "stream_id");
      if (!want && !have && tried) reported.erase(key);
    }
    // Before start there is no stream; start() reconciles everybody tracked by then.
    if (stream_id.empty()) return;
    std::string format = jstr_key(subject, "format");
    if (want && !have) {
      // A refused Add Subject is not retried for the same subject while it stays tracked.
      if (tried || add_endpoint.empty()) return;
      {
        std::lock_guard<std::mutex> lock(mu);
        reported.insert(key);
      }
      Json body = Json::object();
      body.set("stream_id", Json::str(stream_id));
      body.set("subject", subject);
      body.set("verified", Json::boolean(true));
      try {
        Answer answer = call("POST", add_endpoint, &body);
        if (answer.status == 200 || answer.status == 201 || answer.status == 204) {
          std::lock_guard<std::mutex> lock(mu);
          added.insert(key);
          return;
        }
        std::fprintf(stderr, "ssf: Add Subject (%s) for %s on stream %s answered %d: %s\n", format.c_str(), what,
                     stream_id.c_str(), answer.status, clip(answer.body, 300).c_str());
      } catch (const std::exception& err) {
        std::fprintf(stderr, "ssf: Add Subject (%s) for %s on stream %s failed: %s\n", format.c_str(), what,
                     stream_id.c_str(), err.what());
      }
      return;
    }
    if (!want && have) {
      {
        std::lock_guard<std::mutex> lock(mu);
        added.erase(key);
        reported.erase(key);
      }
      if (remove_endpoint.empty()) return;
      Json body = Json::object();
      body.set("stream_id", Json::str(stream_id));
      body.set("subject", subject);
      try {
        Answer answer = call("POST", remove_endpoint, &body);
        if (answer.status == 200 || answer.status == 204) return;
        std::fprintf(stderr, "ssf: Remove Subject (%s) for a signed-out person on stream %s answered %d: %s\n",
                     format.c_str(), stream_id.c_str(), answer.status, clip(answer.body, 300).c_str());
      } catch (const std::exception& err) {
        std::fprintf(stderr, "ssf: Remove Subject (%s) for a signed-out person on stream %s failed: %s\n",
                     format.c_str(), stream_id.c_str(), err.what());
      }
    }
  }

  void reconcile_session(const Tracked& session, const char* what) {
    if (!add_subjects.load()) return;
    Json subject;
    std::string issuer;
    {
      std::lock_guard<std::mutex> lock(mu);
      issuer = jstr_key(config, "issuer");
    }
    if (!subject_of_tracked(session, issuer, subject)) return;
    reconcile(subject, what);
  }

  void subject_added(const Tracked& session) { reconcile_session(session, "a signed-in person"); }

  void subject_gone(const Tracked& session) { reconcile_session(session, "a signed-out person"); }

  void add_application() {
#if IYA_GNAP_HAS_PEP
    iya::pep::Pep* target = pep.load();
    if (!add_subjects.load() || target == nullptr) return;
    std::string application = target->Config().application;
    if (application.empty()) return;
    Json subject = Json::object();
    subject.set("format", Json::str("opaque"));
    subject.set("id", Json::str(application));
    {
      std::lock_guard<std::mutex> lock(mu);
      application_key = subject.dump();
    }
    reconcile(subject, "the application its PEP hears about");
#endif
  }

  void add_known() {
    std::vector<Tracked> known;
    {
      std::lock_guard<std::mutex> lock(mu);
      known = index;
    }
    for (const auto& session : known) subject_added(session);
  }

  void ensure_stream() {
    std::string endpoint = jstr_key(config_copy(), "configuration_endpoint");
    std::vector<std::string> wanted;
    std::string about;
    {
      std::lock_guard<std::mutex> lock(mu);
      wanted = events;
      about = description;
    }
    Answer answer = call("GET", endpoint, nullptr);
    if (answer.status == 200) {
      Json parsed;
      try {
        parsed = Json::parse(answer.body);
      } catch (const Error&) {
        parsed = Json::nul();
      }
      std::vector<const Json*> streams;
      if (parsed.type == Type::Array) {
        for (const auto& item : parsed.arr) streams.push_back(&item);
      } else if (parsed.type != Type::Null) {
        streams.push_back(&parsed);
      }
      for (const Json* item : streams) {
        if (item->type != Type::Object || jstr_key(*item, "stream_id").empty()) continue;
        const Json* delivery = item->get("delivery");
        if (delivery != nullptr && jstr_key(*delivery, "method") == kPollDelivery) {
          Json found = with_requested_events(*item, endpoint);
          std::lock_guard<std::mutex> lock(mu);
          stream = std::move(found);
          has_stream = true;
          return;
        }
      }
    } else if (answer.status != 404) {
      throw Error("ssf", "listing the streams at " + endpoint + " answered " + std::to_string(answer.status) + ": " +
                             clip(answer.body, 300));
    }
    Json payload = Json::object();
    Json delivery = Json::object();
    delivery.set("method", Json::str(kPollDelivery));
    payload.set("delivery", std::move(delivery));
    Json events_json = Json::array();
    for (const auto& item : wanted) events_json.push(Json::str(item));
    payload.set("events_requested", std::move(events_json));
    if (!about.empty()) payload.set("description", Json::str(about));
    Answer created_answer = call("POST", endpoint, &payload);
    Json created;
    try {
      created = Json::parse(created_answer.body);
    } catch (const Error&) {
      created = Json::nul();
    }
    if ((created_answer.status != 200 && created_answer.status != 201) || created.type != Type::Object ||
        jstr_key(created, "stream_id").empty()) {
      throw Error("ssf", "creating a stream at " + endpoint + " answered " + std::to_string(created_answer.status) + ": " +
                             clip(created_answer.body, 300));
    }
    std::lock_guard<std::mutex> lock(mu);
    stream = created;
    has_stream = true;
  }

  std::vector<std::string> find_index(const std::function<bool(const Tracked&)>& match) {
    double now = now_ms();
    std::vector<std::string> out;
    std::vector<Tracked> kept;
    for (const auto& item : index) {
      if (item.has_expires && item.expires_at <= now) continue;
      kept.push_back(item);
      if (match(item)) out.push_back(item.local_id);
    }
    index = std::move(kept);
    return out;
  }

  std::vector<std::string> sessions_for(const std::string& event_type, const Json& subject) {
    if (event_type == kVerification || event_type == kStreamUpdated) return {};
    std::lock_guard<std::mutex> lock(mu);
    // Only CAEP session-revoked narrows to the session a complex subject
    // names. Every other event is about the account: every session of its
    // person (or email), and, when the subject names only a session, every
    // session of the people that session belongs to.
    std::string idp = jstr_key(subject, "idp_session");
    if (!idp.empty() && event_type == kEventSessionRevoked)
      return find_index([&](const Tracked& item) { return item.idp_session == idp; });
    std::string person = jstr_key(subject, "person");
    if (!person.empty()) return find_index([&](const Tracked& item) { return item.person == person; });
    std::string email = jstr_key(subject, "email");
    if (!email.empty()) {
      std::string wanted = lower_copy(email);
      return find_index([&](const Tracked& item) { return item.email == wanted; });
    }
    if (!idp.empty()) {
      std::vector<std::string> people;
      std::vector<std::string> mails;
      find_index([&](const Tracked& item) {
        if (item.idp_session == idp) {
          if (!item.person.empty()) people.push_back(item.person);
          else if (!item.email.empty()) mails.push_back(item.email);
        }
        return false;
      });
      return find_index([&](const Tracked& item) {
        return item.idp_session == idp || (!item.person.empty() && contains_string(people, item.person)) ||
               (item.person.empty() && !item.email.empty() && contains_string(mails, item.email));
      });
    }
    return {};
  }

  void handle(const std::string& jti, const std::string& token) {
    Json config = config_copy();
    Json stream = stream_copy();
    std::vector<Json> published = jwks(false);
    JwsParts verified;
    try {
      verified = verify_jws_with_keys(token, published);
    } catch (const Error& err) {
      if (!signature_retry(err.what())) throw;
      published = jwks(true);
      verified = verify_jws_with_keys(token, published);
    }
    const Json& header = verified.header;
    const Json& payload = verified.payload;
    if (header.get("typ") != nullptr && header.get("typ")->type != Type::Null && lower_copy(jstr_key(header, "typ")) != "secevent+jwt") {
      std::string shown = header.get("typ")->type == Type::String ? header.get("typ")->text : header.get("typ")->dump();
      throw Error("validation", "the SET's typ is " + shown);
    }
    if (jstr_key(payload, "iss") != jstr_key(config, "issuer")) {
      std::string got = payload.get("iss") == nullptr ? "" : (payload.get("iss")->type == Type::String ? payload.get("iss")->text : payload.get("iss")->dump());
      throw Error("validation", "the SET was issued by " + got + ", not " + jstr_key(config, "issuer"));
    }
    auto want = audience_list(stream.get("aud"));
    auto got = audience_list(payload.get("aud"));
    if (!want.empty()) {
      bool match = false;
      for (const auto& one : got)
        if (contains_string(want, one)) match = true;
      if (!match) {
        std::string shown;
        for (size_t i = 0; i < got.size(); i++) {
          if (i) shown += ", ";
          shown += got[i];
        }
        throw Error("validation", "the SET is for " + shown + ", not this stream");
      }
    }
    if (payload.get("jti") != nullptr && payload.get("jti")->type != Type::Null && jstr_key(payload, "jti") != jti) {
      throw Error("validation", "the SET's jti is not the one it was delivered under");
    }
    const Json* events_doc = payload.get("events");
    if (events_doc == nullptr || events_doc->type != Type::Object || events_doc->obj.empty()) {
      throw Error("validation", "the SET carries no events");
    }
    for (const auto& event_item : events_doc->obj) {
      const Json* subject_source = payload.get("sub_id");
      if (subject_source == nullptr || subject_source->type == Type::Null) {
        if (event_item.second.type == Type::Object) subject_source = event_item.second.get("subject");
      }
      Json subject = subject_source == nullptr ? Json::object() : subject_of_value(*subject_source, jstr_key(config, "issuer"));
      auto sessions = sessions_for(event_item.first, subject);
      bool ends = contains_string(end_on, event_item.first) && !sessions.empty();
      SignalEvent event;
      event.type = event_item.first;
      event.payload_json = event_item.second.dump();
      event.subject_json = subject.dump();
      event.jti = jti;
      event.sessions = sessions;
      event.ended = ends;
      if (ends) {
        try {
          on_end(sessions, event);
        } catch (const std::exception& err) {
          std::fprintf(stderr, "ssf: onEndSessions threw for %s (SET %s is still acknowledged): %s\n", event.type.c_str(),
                       jti.c_str(), err.what());
          event.ended = false;
        }
        std::vector<Tracked> gone;
        if (event.ended) {
          std::lock_guard<std::mutex> lock(mu);
          std::vector<Tracked> kept;
          for (const auto& item : index) {
            bool drop = false;
            for (const auto& id : sessions)
              if (item.local_id == id) drop = true;
            if (drop) gone.push_back(item);
            else kept.push_back(item);
          }
          index = std::move(kept);
        }
        for (const auto& one : gone) subject_gone(one);
      }
      std::vector<EventFn> callbacks;
      {
        std::lock_guard<std::mutex> lock(mu);
        auto typed = handlers.find(event.type);
        if (typed != handlers.end()) callbacks.insert(callbacks.end(), typed->second.begin(), typed->second.end());
        auto star = handlers.find("*");
        if (star != handlers.end()) callbacks.insert(callbacks.end(), star->second.begin(), star->second.end());
      }
      for (const auto& callback : callbacks) {
        try {
          callback(event);
        } catch (const std::exception& err) {
          std::fprintf(stderr, "ssf: a handler for %s threw (SET %s is still acknowledged): %s\n", event.type.c_str(), jti.c_str(),
                       err.what());
        }
      }
    }
  }

  bool poll_now() {
    Json stream = stream_copy();
    const Json* delivery = stream.get("delivery");
    std::string url = delivery == nullptr ? "" : jstr_key(*delivery, "endpoint_url");
    std::vector<std::string> ack_now;
    Json errs_now = Json::object();
    {
      std::lock_guard<std::mutex> lock(mu);
      ack_now.swap(ack);
      errs_now = errs;
      errs = Json::object();
    }
    Json body = Json::object();
    body.set("maxEvents", Json::integer(max_events));
    body.set("returnImmediately", Json::boolean(true));
    if (!ack_now.empty()) {
      Json list = Json::array();
      for (const auto& item : ack_now) list.push(Json::str(item));
      body.set("ack", std::move(list));
    }
    if (!errs_now.obj.empty()) body.set("setErrs", errs_now);
    Answer answer = call("POST", url, &body);
    if (answer.status != 200) {
      std::lock_guard<std::mutex> lock(mu);
      ack.insert(ack.begin(), ack_now.begin(), ack_now.end());
      for (const auto& item : errs_now.obj)
        if (!errs.has(item.first)) errs.set(item.first, item.second);
      throw Error("ssf", "the poll answered " + std::to_string(answer.status) + ": " + clip(answer.body, 300));
    }
    Json parsed = Json::object();
    if (!answer.body.empty()) {
      try {
        parsed = Json::parse(answer.body);
      } catch (const Error&) {
        throw Error("ssf", "the poll answered 200 with a body that is not JSON");
      }
    }
    const Json* sets = parsed.type == Type::Object ? parsed.get("sets") : nullptr;
    if (sets != nullptr && sets->type != Type::Null && sets->type != Type::Object) {
      throw Error("ssf", "the poll sets are not a JSON object");
    }
    if (sets != nullptr && sets->type == Type::Object) {
      for (const auto& item : sets->obj) {
        if (item.second.type != Type::String) throw Error("ssf", "the poll sets are not a JSON object");
        try {
          handle(item.first, item.second.text);
          std::lock_guard<std::mutex> lock(mu);
          ack.push_back(item.first);
        } catch (const Error& err) {
          std::fprintf(stderr, "ssf: SET %s refused: %s\n", item.first.c_str(), err.what());
          std::string code = err.code == "signature" ? "invalid_key" : "invalid_request";
          Json problem = Json::object();
          problem.set("err", Json::str(code));
          problem.set("description", Json::str(err.what()));
          std::lock_guard<std::mutex> lock(mu);
          errs.set(item.first, std::move(problem));
        }
      }
    }
    return parsed.type == Type::Object && parsed.get("moreAvailable") != nullptr && parsed.get("moreAvailable")->type == Type::Bool &&
           parsed.get("moreAvailable")->b;
  }

  bool poll_once() {
    std::lock_guard<std::mutex> gate_lock(gate);
    try {
      bool more = poll_now();
      note_restored();
      return more;
    } catch (...) {
      note_down();
      throw;
    }
  }

  void loop() {
    {
      std::lock_guard<std::mutex> lock(mu);
      entered = true;
    }
    cv.notify_all();
    try {
      poll_once();
    } catch (const std::exception& err) {
      std::fprintf(stderr, "ssf: poll failed: %s\n", err.what());
    }
    {
      std::lock_guard<std::mutex> lock(mu);
      first_polled = true;
    }
    cv.notify_all();
    while (true) {
      std::unique_lock<std::mutex> lock(mu);
      if (stop) return;
      cv.wait_for(lock, std::chrono::milliseconds(interval), [this] { return stop; });
      if (stop) return;
      lock.unlock();
      try {
        poll_once();
      } catch (const std::exception& err) {
        std::fprintf(stderr, "ssf: poll failed: %s\n", err.what());
      }
    }
  }
};

SignalsReceiver::SignalsReceiver(std::string transmitter_in, EndFn on_end, HeaderFn headers, int poll_interval_ms)
    : impl_(std::make_unique<Impl>()) {
  if (!on_end) throw Error("config", "onEndSessions is required");
  if (transmitter_in.rfind("https://", 0) != 0 && transmitter_in.rfind("http://", 0) != 0) {
    throw Error("config", "transmitter must be an http(s) URL");
  }
  impl_->transmitter = trim_right_slash(std::move(transmitter_in));
  impl_->on_end = std::move(on_end);
  impl_->headers = std::move(headers);
  for (const char* item : kDefaultEvents) impl_->events.emplace_back(item);
  for (const char* item : kEnding) impl_->end_on.emplace_back(item);
  impl_->interval = poll_interval_ms == 0 ? 5000 : poll_interval_ms;
}

SignalsReceiver::~SignalsReceiver() = default;
SignalsReceiver::SignalsReceiver(SignalsReceiver&&) noexcept = default;
SignalsReceiver& SignalsReceiver::operator=(SignalsReceiver&&) noexcept = default;

void SignalsReceiver::set_on_unauthorized(UnauthorizedFn fn) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->on_unauthorized = std::move(fn);
}

void SignalsReceiver::on(const std::string& type, EventFn fn) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->handlers[type].push_back(std::move(fn));
}

void SignalsReceiver::start() {
  std::lock_guard<std::mutex> life_lock(impl_->life);
  if (impl_->started) return;
  impl_->discover();
  impl_->jwks(true);
  impl_->ensure_stream();
  Json stream = impl_->stream_copy();
  const Json* delivery = stream.get("delivery");
  if (delivery == nullptr || jstr_key(*delivery, "endpoint_url").empty()) {
    throw Error("ssf", "the stream has no poll endpoint_url");
  }
#if IYA_GNAP_HAS_PEP
  if (impl_->pep.load() != nullptr) {
    auto delivered = impl_->carries(stream, "events_delivered");
    auto requested = impl_->carries(stream, "events_requested");
    bool carried = true;
    if (delivered) carried = *delivered;
    else if (requested) carried = *requested;
    iya::pep::EventStream state = carried ? iya::pep::EventStream::Requested : iya::pep::EventStream::Excluded;
    {
      std::lock_guard<std::mutex> lock(impl_->mu);
      impl_->pep_stream_state = state;
      impl_->has_pep_stream_state = true;
    }
    impl_->note_pep(state);
  }
#endif
  impl_->add_application();
  impl_->add_known();
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->stop = false;
    impl_->entered = false;
    impl_->first_polled = false;
  }
  impl_->worker = std::thread([this] { impl_->loop(); });
  impl_->started = true;
  std::unique_lock<std::mutex> lock(impl_->mu);
  impl_->cv.wait(lock, [this] { return impl_->first_polled; });
}

void SignalsReceiver::stop() { impl_->stop_join(); }

bool SignalsReceiver::poll_once() { return impl_->poll_once(); }

void SignalsReceiver::untrack(const std::string& local_id) {
  std::optional<Tracked> gone;
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    std::vector<Tracked> kept;
    for (const auto& item : impl_->index) {
      if (item.local_id == local_id) gone = item;
      else kept.push_back(item);
    }
    impl_->index = std::move(kept);
  }
  if (!gone) return;
  try {
    impl_->subject_gone(*gone);
  } catch (const std::exception& err) {
    std::fprintf(stderr, "ssf: a subject change was not reported: %s\n", err.what());
  }
}

#if IYA_GNAP_HAS_PEP
void SignalsReceiver::use_pep(iya::pep::Pep* pep) {
  if (pep == nullptr || !wants_events(pep)) {
    impl_->pep = nullptr;
    return;
  }
  impl_->pep = pep;
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!contains_string(impl_->events, iya::pep::kPoliciesChangedEvent)) {
      impl_->events.emplace_back(iya::pep::kPoliciesChangedEvent);
    }
  }
  on(iya::pep::kPoliciesChangedEvent, [pep](const SignalEvent& signal) {
    try {
      iya::pep::J payload = iya::pep::Parse(signal.payload_json.empty() ? "{}" : signal.payload_json);
      pep->OnPolicyEvent(payload);
    } catch (const std::exception& err) {
      std::fprintf(stderr, "ssf: the PEP refused a policy event: %s\n", err.what());
    }
  });
}

#endif

void SignalsReceiver::set_add_subjects(bool add) { impl_->add_subjects = add; }

void SignalsReceiver::set_description(const std::string& description) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->description = description;
}

void SignalsReceiver::set_tls(const TlsOpt& tls) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->tls = tls;
}

void SignalsReceiver::track(const std::string& local_id, const std::string& person, const std::string& email,
                            const std::string& idp_session) {
  Tracked session;
  session.local_id = local_id;
  session.person = person;
  session.email = lower_copy(email);
  session.idp_session = idp_session;
  std::optional<Tracked> replaced;
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    bool found = false;
    for (auto& item : impl_->index) {
      if (item.local_id == local_id) {
        replaced = item;
        item = session;
        found = true;
      }
    }
    if (!found) impl_->index.push_back(session);
  }
  try {
    if (replaced) impl_->subject_gone(*replaced);
    impl_->subject_added(session);
  } catch (const std::exception& err) {
    std::fprintf(stderr, "ssf: a subject change was not reported: %s\n", err.what());
  }
}

void SignalsReceiver::verify_stream(const std::string& state) {
  std::string endpoint = jstr_key(impl_->config_copy(), "verification_endpoint");
  if (endpoint.empty()) throw Error("ssf", "the transmitter publishes no verification_endpoint");
  Json body = Json::object();
  body.set("stream_id", Json::str(jstr_key(impl_->stream_copy(), "stream_id")));
  if (!state.empty()) body.set("state", Json::str(state));
  Answer answer = impl_->call("POST", endpoint, &body);
  if (answer.status != 200 && answer.status != 204) {
    throw Error("ssf", "verification answered " + std::to_string(answer.status));
  }
}

std::string SignalsReceiver::stream_id() const {
  std::lock_guard<std::mutex> lock(impl_->mu);
  return jstr_key(impl_->stream, "stream_id");
}

}  // namespace iya::gnap

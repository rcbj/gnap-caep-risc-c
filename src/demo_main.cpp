// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya/gnap.hpp"

#include "codec.hpp"
#include "json.hpp"
#include "pep.hpp"
#include "url.hpp"
#include "util.hpp"

#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <deque>

#ifdef IYA_GNAP_DEMO_FLOW
namespace iya_demo_flow {
struct Answer {
  int status = 0;
  std::string location;
  std::string body;
};
void Prepare(const std::string& config_path);
std::string Seed(const std::string& username);
Answer Call(const std::string& method, const std::string& target, const std::string& cookie);
void Shutdown();
}  // namespace iya_demo_flow
#endif

namespace {

using iya::gnap::Client;
using iya::gnap::Error;
using iya::gnap::Grant;
using iya::gnap::Json;
using iya::gnap::Subject;
using iya::gnap::Type;
using iya::gnap::Url;
using iya::gnap::b64url_decode;
using iya::gnap::b64url_encode;
using iya::gnap::hostport_of;
using iya::gnap::jstr_key;
using iya::gnap::parse_absolute;
#if IYA_GNAP_HAS_PEP
using iya::gnap::pep_live_view;
using iya::gnap::pep_status_json;
#endif
using iya::gnap::read_text_file_ok;
using iya::gnap::subject_label;

// The demo's cookie names, unique to this repository: browsers do not separate cookies by port, so
// two demos on one host under generic names (gsid, gpending) overwrote each other's sign-in (#59).
constexpr const char* kSessionCookie = "gnap_caep_risc_c_sid";
constexpr const char* kPendingCookie = "gnap_caep_risc_c_pending";

std::string lower_copy(std::string value) {
  for (char& c : value)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return value;
}

std::string trim_copy(const std::string& value) {
  size_t begin = 0;
  while (begin < value.size() && std::isspace(static_cast<unsigned char>(value[begin]))) begin++;
  size_t end = value.size();
  while (end > begin && std::isspace(static_cast<unsigned char>(value[end - 1]))) end--;
  return value.substr(begin, end - begin);
}

std::string trim_right_slash(std::string value) {
  while (!value.empty() && value.back() == '/') value.pop_back();
  return value;
}

std::string query_value(const std::string& query, const std::string& key) {
  size_t i = 0;
  while (i < query.size()) {
    auto amp = query.find('&', i);
    std::string pair = query.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
    auto eq = pair.find('=');
    std::string name = eq == std::string::npos ? pair : pair.substr(0, eq);
    std::string value = eq == std::string::npos ? std::string() : pair.substr(eq + 1);
    if (name == key) return value;
    if (amp == std::string::npos) break;
    i = amp + 1;
  }
  return "";
}

std::string page_tab(const std::string& query) {
  std::string tab = query_value(query, "tab");
  if (tab == "events" || tab == "pep") return tab;
  return "identity";
}

std::string section_tabs(const std::string& active, size_t count) {
  auto link = [&](const std::string& id, const std::string& label) {
    std::string selected = id == active ? "true" : "false";
    return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
  };
  std::string shown = count == 0 ? std::string() : std::to_string(count);
  std::string events = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
  return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">" + link("identity", "Identity") +
         link("events", events) + link("pep", "Policy enforcement") + "</nav>";
}

std::string html_escape(const std::string& value) {
  std::string out;
  for (char c : value) {
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '"') out += "&quot;";
    else if (c == '\'') out += "&#39;";
    else out.push_back(c);
  }
  return out;
}

std::string dash() { return "\u2014"; }

std::string format_millis(uint64_t ms, bool ago) {
  uint64_t s = ms / 1000;
  if (s == 0) return ago ? "just now" : "now";
  std::string text;
  if (s < 120) text = std::to_string(s) + " s";
  else if (s < 7200) text = std::to_string(s / 60) + " min " + std::to_string(s % 60) + " s";
  else text = std::to_string(s / 3600) + " h " + std::to_string((s % 3600) / 60) + " min";
  return ago ? text + " ago" : "in " + text;
}

std::string format_micros(uint64_t micros) {
  if (micros >= 1000) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.1f ms", static_cast<double>(micros) / 1000.0);
    return buf;
  }
  return std::to_string(micros) + " \u00b5s";
}

bool as_u64(const Json* v, uint64_t& out) {
  if (v == nullptr || v->type != Type::Number || v->text.empty() || v->text[0] == '-') return false;
  char* end = nullptr;
  errno = 0;
  unsigned long long n = std::strtoull(v->text.c_str(), &end, 10);
  if (end == v->text.c_str() || *end != '\0' || errno == ERANGE) return false;
  out = static_cast<uint64_t>(n);
  return true;
}

const Json* pick(const Json& status, const char* primary, const char* fallback = nullptr) {
  const Json* v = status.get(primary);
  if (v != nullptr && v->type != Type::Null) return v;
  if (fallback == nullptr) return v;
  const Json* w = status.get(fallback);
  if (w != nullptr && w->type != Type::Null) return w;
  return v != nullptr ? v : w;
}

std::string show(const Json* v) {
  if (v == nullptr || v->type == Type::Null) return dash();
  if (v->type == Type::Bool) return v->b ? "yes" : "no";
  if (v->type == Type::String || v->type == Type::Number) return v->text.empty() ? dash() : v->text;
  return dash();
}

std::string show_key(const Json& status, const char* key) { return show(pick(status, key)); }

std::string raw_string(const Json* v) {
  if (v == nullptr || v->type != Type::String) return {};
  return v->text;
}

std::string ago(const Json& status, const char* ms_key, const char* plain, bool past) {
  uint64_t n = 0;
  if (!as_u64(pick(status, ms_key, plain), n)) return dash();
  return format_millis(n, past);
}

std::string micros_of(const Json& status, const char* key) {
  uint64_t n = 0;
  if (!as_u64(pick(status, key), n)) return dash();
  return format_micros(n);
}

std::string pep_row(const std::string& label, const std::string& value) {
  return "<tr><th>" + html_escape(label) + "</th><td>" + html_escape(value) + "</td></tr>";
}

std::string pep_pane(const char* id, const char* title, const std::string& rows) {
  return std::string("<details class=\"card pane\" id=\"") + id + "\" open><summary><h2>" + html_escape(title) +
         "</h2></summary><table class=\"facts\">" + rows + "</table></details>";
}

// Denied is the refused counter alone. Unavailable is its own row.
std::string policy_panes(const Json& status) {
  bool local = raw_string(pick(status, "mode")) == "local";
  std::string decisions;
  decisions += pep_row("Decisions", show_key(status, "decisions"));
  decisions += pep_row("Allowed", show_key(status, "allowed"));
  decisions += pep_row("Denied", show_key(status, "refused"));
  decisions += pep_row("Unavailable (no decision; refused)", show_key(status, "unavailable"));
  decisions += pep_row("Stopped by an obligation", show_key(status, "undischargeable"));
  decisions += pep_row("Mean time per decision", micros_of(status, "meanDecisionMicros"));
  decisions += pep_row("Slowest decision", micros_of(status, "maxDecisionMicros"));
  if (!local) {
    decisions += pep_row("Permit cache", show_key(status, "permitCacheEntries") + " held, " +
                                            show_key(status, "permitCacheHits") + " answered from it");
  }
  std::string policy;
  policy += pep_row("Policies held", local ? show_key(status, "policyCount") : "\u2014 (central mode: iya-sts decides)");
  policy += pep_row("Last policy update", ago(status, "sincePolicyUpdateMs", "sincePolicyUpdate", true));
  policy += pep_row("Last pull (changed or not)", ago(status, "sinceLastPullMs", "sinceLastPull", true));
  policy += pep_row("Next scheduled pull", ago(status, "untilNextPullMs", "untilNextPull", false));
  policy += pep_row("Pulls", show_key(status, "pulls") + " (" + show_key(status, "pullsChanged") + " brought changes, " +
                                 show_key(status, "pullFailures") + " failed)");
  policy += pep_row("Policy-change events",
                    show_key(status, "eventsReceived") + " acted on, " + show_key(status, "eventsIgnored") +
                        " for another PEP; last " + ago(status, "sinceLastEventMs", "sinceLastEvent", true));
  policy += pep_row("Catalogue claims sent", show_key(status, "catalogueSubjectProperties"));
  if (local) policy += pep_row("Policy set version", show_key(status, "syncToken"));
  policy += pep_row("Catalogue version", show_key(status, "catalogueToken"));
  std::string up = ago(status, "uptimeMs", "uptime", false);
  if (up.compare(0, 3, "in ") == 0) up.erase(0, 3);
  std::string pep;
  pep += pep_row("Name", show_key(status, "name"));
  pep += pep_row("Mode", show_key(status, "mode"));
  pep += pep_row("Application", show_key(status, "application"));
  pep += pep_row("iya-sts", show_key(status, "pdpUrl"));
  pep += pep_row("Registered", show_key(status, "registered"));
  pep += pep_row("Running", show_key(status, "running") + " (up " + up + ")");
  pep += pep_row("Policy-change events on the stream", show_key(status, "eventStream"));
  pep += pep_row("Protocol version", show_key(status, "protocolVersion"));
  pep += pep_row("Key thumbprint", show_key(status, "keyThumbprint"));
  std::string control;
  control += pep_row("Heartbeats", show_key(status, "heartbeats") + " (" + show_key(status, "heartbeatFailures") + " failed)");
  control += pep_row("Last heartbeat", ago(status, "sinceLastHeartbeatMs", "sinceLastHeartbeat", true));
  control += pep_row("Next heartbeat", ago(status, "untilNextHeartbeatMs", "untilNextHeartbeat", false));
  control += pep_row("Registrations", show_key(status, "registrations"));
  control += pep_row("Decision records", show_key(status, "recordsQueued") + " queued, " + show_key(status, "recordsShipped") +
                                            " sent, " + show_key(status, "recordsDropped") + " dropped");
  std::string out = "<h2>Policy enforcement</h2>";
  std::string err = raw_string(pick(status, "lastError"));
  if (!err.empty()) {
    out += "<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">" +
           html_escape(err) + "</p></details>";
  }
  out += pep_pane("pep-decisions", "Decisions", decisions);
  out += pep_pane("pep-cached-policy", "Cached policy", policy);
  out += pep_pane("pep-the-pep", "The PEP", pep);
  out += pep_pane("pep-control-plane", "Control plane", control);
  return out;
}

std::string dir_of(const std::string& path) {
  auto slash = path.find_last_of('/');
  if (slash == std::string::npos) return ".";
  if (slash == 0) return "/";
  return path.substr(0, slash);
}

std::string hex_of(const unsigned char* data, size_t n) {
  static const char* kHex = "0123456789abcdef";
  std::string out(n * 2, '0');
  for (size_t i = 0; i < n; i++) {
    out[i * 2] = kHex[data[i] >> 4];
    out[i * 2 + 1] = kHex[data[i] & 0x0f];
  }
  return out;
}

std::string on_port(const std::string& raw, const std::string& port) {
  Url url;
  if (!parse_absolute(raw, url) || url.host.empty()) return raw;
  std::string host = lower_copy(url.host);
  if (host != "localhost" && host != "127.0.0.1" && host != "::1") return raw;
  std::string shown = url.host;
  if (shown.find(':') != std::string::npos && (shown.empty() || shown.front() != '[')) shown = "[" + shown + "]";
  std::string path = url.path.empty() ? "/" : url.path;
  std::string out = url.scheme + "://" + shown + ":" + port + path;
  if (!url.query.empty()) out += "?" + url.query;
  return out;
}

std::string move_origin(const std::string& value, const std::string& public_url) {
  if (value.empty()) return value;
  Url base;
  Url next;
  if (!parse_absolute(public_url + "/", base) || !parse_absolute(value, next)) return value;
  std::string path = next.path.empty() ? "/" : next.path;
  std::string out = base.scheme + "://" + hostport_of(base) + path;
  if (!next.query.empty()) out += "?" + next.query;
  return out;
}

struct Moved {
  std::string finish;
  std::string display;
};

Moved redirects_for(const std::string& finish, const std::string& display, const std::string& public_url, bool given,
                    const std::string& port) {
  Moved out;
  out.finish = finish;
  out.display = display;
  if (given && !public_url.empty()) {
    if (!finish.empty()) out.finish = move_origin(finish, public_url);
    if (!display.empty()) out.display = move_origin(display, public_url);
    return out;
  }
  if (!port.empty()) {
    if (!finish.empty()) out.finish = on_port(finish, port);
    if (!display.empty()) out.display = on_port(display, port);
  }
  return out;
}

struct Session {
  Subject person;
  Grant grant;
};

struct Header {
  std::string name;
  std::string value;
};

struct Request {
  std::string method;
  std::string path;
  std::string query;
  std::map<std::string, std::string> headers;
  std::string body;
};

bool read_request(int fd, Request& req) {
  std::string data;
  char buf[4096];
  while (data.find("\r\n\r\n") == std::string::npos) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) return false;
    data.append(buf, static_cast<size_t>(n));
    if (data.size() > 1024 * 1024) return false;
  }
  auto header_end = data.find("\r\n\r\n");
  std::string head = data.substr(0, header_end);
  std::string rest = data.substr(header_end + 4);
  auto line_end = head.find("\r\n");
  std::string start = line_end == std::string::npos ? head : head.substr(0, line_end);
  auto sp1 = start.find(' ');
  auto sp2 = sp1 == std::string::npos ? std::string::npos : start.find(' ', sp1 + 1);
  if (sp1 == std::string::npos || sp2 == std::string::npos) return false;
  req.method = start.substr(0, sp1);
  std::string target = start.substr(sp1 + 1, sp2 - sp1 - 1);
  auto q = target.find('?');
  req.path = q == std::string::npos ? target : target.substr(0, q);
  req.query = q == std::string::npos ? std::string() : target.substr(q + 1);
  std::string headers = line_end == std::string::npos ? std::string() : head.substr(line_end + 2);
  size_t at = 0;
  while (at < headers.size()) {
    auto nl = headers.find("\r\n", at);
    std::string line = headers.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
    auto colon = line.find(':');
    if (colon != std::string::npos) {
      std::string name = lower_copy(trim_copy(line.substr(0, colon)));
      std::string value = trim_copy(line.substr(colon + 1));
      auto found = req.headers.find(name);
      if (found == req.headers.end()) req.headers.emplace(name, value);
      else found->second += ", " + value;
    }
    if (nl == std::string::npos) break;
    at = nl + 2;
  }
  long length = 0;
  auto cl = req.headers.find("content-length");
  if (cl != req.headers.end()) length = std::strtol(cl->second.c_str(), nullptr, 10);
  if (length < 0 || length > 1024 * 1024) return false;
  while (static_cast<long>(rest.size()) < length) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) return false;
    rest.append(buf, static_cast<size_t>(n));
  }
  req.body.assign(rest, 0, static_cast<size_t>(length));
  return true;
}

void send_all(int fd, const std::string& raw) {
  size_t sent = 0;
  while (sent < raw.size()) {
    ssize_t n = ::send(fd, raw.data() + sent, raw.size() - sent, MSG_NOSIGNAL);
    if (n <= 0) return;
    sent += static_cast<size_t>(n);
  }
}

void respond(int fd, int status, const char* reason, const std::string& type, const std::string& body,
             const std::vector<Header>& headers) {
  std::ostringstream out;
  out << "HTTP/1.1 " << status << " " << reason << "\r\n";
  bool has_type = false;
  for (const auto& header : headers) {
    out << header.name << ": " << header.value << "\r\n";
    if (lower_copy(header.name) == "content-type") has_type = true;
  }
  if (!has_type && !type.empty()) out << "Content-Type: " << type << "\r\n";
  out << "Content-Length: " << body.size() << "\r\nConnection: close\r\n\r\n" << body;
  send_all(fd, out.str());
}

const char* reason_of(int status) {
  if (status == 200) return "OK";
  if (status == 204) return "No Content";
  if (status == 302) return "Found";
  if (status == 303) return "See Other";
  if (status == 400) return "Bad Request";
  if (status == 401) return "Unauthorized";
  if (status == 403) return "Forbidden";
  if (status == 404) return "Not Found";
  return "Error";
}

struct Demo {
  std::string config_path;
  std::string public_dir;
  std::string config_dir;
  std::string public_url;
  bool public_given = false;
  std::string port;
  std::string secret;
  // session_mu guards sessions, the client pointer (set once, never replaced), client_err, the
  // receiver pointer (set once) and the live-status fields. It is never held across an HTTP call.
  // Client and SignalsReceiver are thread-safe themselves, so requests run concurrently.
  std::mutex session_mu;
  // Only one thread builds the client, and only one starts the receiver.
  std::mutex build_mu;
  std::mutex receiver_mu;
  std::unique_ptr<Client> client;
  std::string client_err;
  std::map<std::string, Session> sessions;
  std::unique_ptr<iya::gnap::SignalsReceiver> receiver;
  // The application's own client-only grant, which the Shared Signals stream is polled with. Never
  // a person's grant. app_mu is held while it is requested or rotated, so that is single-flight.
  std::mutex app_mu;
  bool has_app_grant = false;
  Grant app_grant;
  // For GET /live-status: the receiver's state, and the type and jti of each event it accepted.
  // No tokens.
  std::string receiver_state = "not started (no sign-in yet)";
  std::vector<std::pair<std::string, std::string>> live_events;

  // The id the receiver knows a session by: the grant id, or the subject.
  static std::string tracked_id(const Grant& grant) {
    return grant.grant_id.empty() ? grant.subject.sub : grant.grant_id;
  }

  // Ends every cookie session whose grant the receiver tracks under one of ids. The cookie id and the
  // tracked id differ, so this looks the sessions up by grant. Call with session_mu held.
  void end_tracked(const std::vector<std::string>& ids) {
    for (auto it = sessions.begin(); it != sessions.end();) {
      std::string known = tracked_id(it->second.grant);
      bool drop = false;
      for (const auto& id : ids)
        if (!known.empty() && known == id) drop = true;
      if (drop) it = sessions.erase(it);
      else ++it;
    }
  }

  // Records an accepted event for /live-status. A session-revoked event that ended no tracked
  // session (it named the sign-on session by an id the grant did not carry) ends the sessions of
  // the person it names, matched by subject or email, and nobody else's.
  void remember(const iya::gnap::SignalEvent& event) {
    std::vector<std::string> gone;
    iya::gnap::SignalsReceiver* rx = nullptr;
    std::string person;
    std::string email;
    if (event.type == iya::gnap::kEventSessionRevoked && !event.ended) {
      try {
        Json subject = Json::parse(event.subject_json.empty() ? "{}" : event.subject_json);
        person = jstr_key(subject, "person");
        email = lower_copy(jstr_key(subject, "email"));
      } catch (const std::exception&) {
        person.clear();
        email.clear();
      }
    }
    {
      std::lock_guard<std::mutex> lock(session_mu);
      live_events.emplace_back(event.type, event.jti);
      if (live_events.size() > 100) live_events.erase(live_events.begin());
      if (!person.empty() || !email.empty()) {
        for (auto it = sessions.begin(); it != sessions.end();) {
          const Subject& who = it->second.person;
          bool match = (!person.empty() && who.sub == person) || (!email.empty() && lower_copy(who.email) == email);
          if (match) {
            gone.push_back(tracked_id(it->second.grant));
            it = sessions.erase(it);
          } else {
            ++it;
          }
        }
        rx = receiver.get();
      }
    }
    if (!gone.empty()) {
      std::printf("ssf: session-revoked ended %zu local session(s) of the person it names\n", gone.size());
      std::fflush(stdout);
    }
    if (rx != nullptr) {
      for (const auto& id : gone)
        if (!id.empty()) rx->untrack(id);
    }
  }

  std::string seal(const std::string& payload) const {
    std::string encoded = b64url_encode(payload);
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()), reinterpret_cast<const unsigned char*>(encoded.data()),
         encoded.size(), mac, &len);
    return encoded + "." + hex_of(mac, len);
  }

  bool unseal(const std::string& token, Json& doc) const {
    auto dot = token.rfind('.');
    if (token.empty() || dot == std::string::npos || dot == 0) return false;
    std::string raw = token.substr(0, dot);
    std::string mac_text = token.substr(dot + 1);
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()), reinterpret_cast<const unsigned char*>(raw.data()), raw.size(),
         mac, &len);
    std::string expect = hex_of(mac, len);
    if (expect.size() != mac_text.size() || CRYPTO_memcmp(expect.data(), mac_text.data(), expect.size()) != 0) return false;
    std::vector<unsigned char> decoded;
    if (!b64url_decode(raw, decoded, true)) return false;
    try {
      doc = Json::parse(std::string(decoded.begin(), decoded.end()));
    } catch (const std::exception&) {
      return false;
    }
    return doc.type == Type::Object;
  }

  std::string cookie_value(const Request& req, const std::string& name) const {
    auto found = req.headers.find("cookie");
    if (found == req.headers.end()) return "";
    std::string prefix = name + "=";
    size_t at = 0;
    const std::string& header = found->second;
    while (at < header.size()) {
      auto semi = header.find(';', at);
      std::string item = trim_copy(header.substr(at, semi == std::string::npos ? std::string::npos : semi - at));
      if (item.compare(0, prefix.size(), prefix) == 0) return item.substr(prefix.size());
      if (semi == std::string::npos) break;
      at = semi + 1;
    }
    return "";
  }

  bool pep_configured() {
#if IYA_GNAP_HAS_PEP
    std::lock_guard<std::mutex> lock(session_mu);
    return client && client->pep() != nullptr;
#else
    return false;
#endif
  }

  void html(int fd, int status, const std::string& title, const std::string& body, const std::vector<Header>& extra,
            const Session* session = nullptr) {
    std::string bar;
    if (session != nullptr) {
      std::string who = subject_label(session->person);
      if (pep_configured()) {
        bar += "<nav class=\"site-nav\"><a href=\"/\">Demo home</a><a href=\"/attribute-protected\">Attribute-protected</a>"
               "<a href=\"/orders/42\">Order 42</a></nav>";
      }
      bar += "<details class=\"acct-menu\"><summary>" + html_escape(who) +
             "</summary><form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form></details>";
    }
    std::string page = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>" + html_escape(title) +
                       "</title>\n<link rel=\"stylesheet\" href=\"/styles.css\">\n</head>\n<body>\n<header><div class=\"bar\">" +
                       bar + "</div></header>\n<main>\n" + body + "\n</main>\n</body>\n</html>\n";
    std::vector<Header> headers = extra;
    bool typed = false;
    for (const auto& header : headers)
      if (lower_copy(header.name) == "content-type") typed = true;
    if (!typed) headers.push_back({"Content-Type", "text/html; charset=utf-8"});
    respond(fd, status, reason_of(status), "", page, headers);
  }

  Client* current_client() {
    std::lock_guard<std::mutex> lock(session_mu);
    return client.get();
  }

  // The client, built once: at start, or on the first request after the key appears.
  Client* gnap(std::string& error) {
    if (Client* built = current_client()) return built;
    std::lock_guard<std::mutex> building(build_mu);
    if (Client* built = current_client()) return built;
    std::string text;
    std::string read_error;
    try {
      if (!read_text_file_ok(config_path, text, read_error)) throw Error("config", read_error);
      Json doc = Json::parse(text);
      std::string display_uri;
      Json* display = doc.get("display");
      if (display != nullptr && display->type == Type::Object) display_uri = jstr_key(*display, "uri");
      Moved moved = redirects_for(jstr_key(doc, "finishUri"), display_uri, public_url, public_given, port);
      if (display != nullptr && display->type == Type::Object && !moved.display.empty()) {
        display->set("uri", Json::str(moved.display));
      }
      if (!moved.finish.empty()) doc.set("finishUri", Json::str(moved.finish));
      auto created = std::make_unique<Client>(Client::from_json(doc.dump(), config_dir));
      std::lock_guard<std::mutex> lock(session_mu);
      if (!client) client = std::move(created);
      client_err.clear();
      return client.get();
    } catch (const std::exception& ex) {
      std::lock_guard<std::mutex> lock(session_mu);
      client_err = ex.what();
      error = client_err;
      return nullptr;
    }
  }

  bool signals_wanted(std::string& transmitter, int& interval) {
    std::string text;
    std::string read_error;
    if (!read_text_file_ok(config_path, text, read_error)) return false;
    Json doc;
    try {
      doc = Json::parse(text);
    } catch (const std::exception&) {
      return false;
    }
    if (const Json* signals = doc.get("signals"); signals != nullptr && signals->type == Type::Bool && !signals->b) return false;
    const Json* ssf = doc.get("ssf");
    if (ssf == nullptr || ssf->type != Type::Object) return false;
    transmitter = jstr_key(*ssf, "transmitter");
    if (transmitter.empty()) return false;
    interval = 5000;
    if (const Json* n = ssf->get("pollIntervalMs"); n != nullptr && n->type == Type::Number && n->as_float() != 0) {
      interval = static_cast<int>(n->as_float());
    }
    return true;
  }

  // Forgets the application's grant after the transmitter answered it 401, so the next transmitter
  // call requests a new one.
  void drop_app_grant() {
    std::lock_guard<std::mutex> lock(app_mu);
    if (has_app_grant) std::printf("ssf: the transmitter refused the application's grant (401); requesting a new one\n");
    has_app_grant = false;
  }

  // Authorization for a transmitter call: the application's own client-only grant, requested
  // once and rotated (or requested again) shortly before it expires. Single-flight under app_mu.
  std::map<std::string, std::string> app_headers(const std::string& method, const std::string& url,
                                                 const std::string& body) {
    Client* signer = current_client();
    std::map<std::string, std::string> headers;
    if (signer == nullptr) return headers;
    Grant copy;
    {
      std::lock_guard<std::mutex> lock(app_mu);
      double now = iya::gnap::now_ms();
      bool fresh = has_app_grant && (!app_grant.has_expires_at || app_grant.expires_at_ms - now > 60000);
      if (!fresh) {
        bool renewed = false;
        if (has_app_grant && app_grant.has_manage) {
          try {
            app_grant = signer->ensure_fresh(app_grant);
            renewed = true;
          } catch (const std::exception& ex) {
            std::printf("ssf: the application's grant did not rotate, so a new one is requested: %s\n", ex.what());
          }
        }
        if (!renewed) {
          app_grant = signer->request_client_grant();
          has_app_grant = true;
        }
      }
      copy = app_grant;
    }
    const std::string* text = body.empty() ? nullptr : &body;
    return signer->authorization_headers(copy, method, url, text);
  }

  // Starts the receiver once. Sessions placed before it started are tracked before start(), which
  // adds their subjects; a sign-in that races the start tracks itself after this returns.
  void ensure_receiver() {
    std::lock_guard<std::mutex> starting(receiver_mu);
    {
      std::lock_guard<std::mutex> lock(session_mu);
      if (receiver) return;
    }
    std::string transmitter;
    int interval = 5000;
    if (!signals_wanted(transmitter, interval)) {
      std::lock_guard<std::mutex> lock(session_mu);
      receiver_state = "not configured (signals are off, or no ssf.transmitter)";
      return;
    }
    Client* current = current_client();
    if (current == nullptr) return;
    try {
      auto created = std::make_unique<iya::gnap::SignalsReceiver>(
          transmitter,
          [this](const std::vector<std::string>& ids, const iya::gnap::SignalEvent&) {
            std::lock_guard<std::mutex> lock(session_mu);
            end_tracked(ids);
          },
          [this](const std::string& method, const std::string& url, const std::string& body) {
            return app_headers(method, url, body);
          },
          interval);
      created->set_tls(current->tls());
      // A 401 means the transmitter no longer takes the cached grant (revoked, expired or
      // finalized): drop it, and the receiver's retry asks app_headers again, which requests a new one.
      created->set_on_unauthorized([this](const std::string&, const std::string&) { drop_app_grant(); });
#if IYA_GNAP_HAS_PEP
      created->use_pep(current->pep());
#endif
      created->set_add_subjects(current->add_subjects());
      created->on("*", [this](const iya::gnap::SignalEvent& event) { remember(event); });
      std::vector<Session> known;
      {
        std::lock_guard<std::mutex> lock(session_mu);
        for (const auto& item : sessions) known.push_back(item.second);
      }
      for (const auto& session : known)
        created->track(tracked_id(session.grant), session.person.sub, session.person.email, session.person.sid);
      created->start();
      std::lock_guard<std::mutex> lock(session_mu);
      receiver_state = "polling stream " + created->stream_id() + " at " + transmitter;
      receiver = std::move(created);
    } catch (const std::exception& ex) {
      std::printf("ssf: not started: %s\n", ex.what());
      std::lock_guard<std::mutex> lock(session_mu);
      receiver_state = std::string("not running: ") + ex.what();
    }
  }

  void watch(const Grant& grant, const Subject& person) {
    ensure_receiver();
    iya::gnap::SignalsReceiver* rx = nullptr;
    {
      std::lock_guard<std::mutex> lock(session_mu);
      rx = receiver.get();
    }
    // person.email is set only when the server verified it, so an
    // unverified address is never tracked.
    if (rx != nullptr) rx->track(tracked_id(grant), person.sub, person.email, person.sid);
  }

  // Ends one local session: dropped, untracked and its grant revoked, as a sign-out does.
  void end_session(const std::string& id) {
    Session session;
    bool found = false;
    iya::gnap::SignalsReceiver* rx = nullptr;
    Client* current = nullptr;
    {
      std::lock_guard<std::mutex> lock(session_mu);
      auto it = sessions.find(id);
      if (it != sessions.end()) {
        session = it->second;
        sessions.erase(it);
        found = true;
      }
      rx = receiver.get();
      current = client.get();
    }
    if (!found) return;
    std::string known = tracked_id(session.grant);
    if (rx != nullptr && !known.empty()) rx->untrack(known);
    if (current != nullptr) {
      try {
        current->revoke(session.grant);
      } catch (const std::exception& ex) {
        std::printf("revoke: %s\n", ex.what());
      }
    }
  }

  std::string session_id_of(const Request& req) {
    Json opened;
    if (!unseal(cookie_value(req, kSessionCookie), opened)) return "";
    return jstr_key(opened, "id");
  }

  bool session_of(const Request& req, Session& out) {
    Json opened;
    if (!unseal(cookie_value(req, kSessionCookie), opened)) return false;
    std::string id = jstr_key(opened, "id");
    std::lock_guard<std::mutex> lock(session_mu);
    auto found = sessions.find(id);
    if (found == sessions.end()) return false;
    out = found->second;
    return true;
  }

  // Places the session, then tracks it, then answers: an ending event that arrives once it is
  // tracked finds it in sessions.
  void place(int fd, const Grant& grant, const std::string& extra) {
    unsigned char buf[12];
    RAND_bytes(buf, sizeof(buf));
    std::string local = b64url_encode(buf, sizeof(buf));
    {
      std::lock_guard<std::mutex> lock(session_mu);
      sessions[local] = Session{grant.subject, grant};
    }
    if (grant.subject.present) watch(grant, grant.subject);
    Json payload = Json::object();
    payload.set("id", Json::str(local));
    std::vector<Header> headers;
    headers.push_back({"Location", "/"});
    headers.push_back({"Cache-Control", "no-store"});
    headers.push_back({"Set-Cookie", std::string(kSessionCookie) + "=" + seal(payload.dump()) + "; Path=/; HttpOnly; Secure; SameSite=Lax"});
    if (!extra.empty()) headers.push_back({"Set-Cookie", extra});
    respond(fd, 303, "See Other", "", "", headers);
  }

  size_t event_count() {
    std::lock_guard<std::mutex> lock(session_mu);
    return live_events.size();
  }

  std::string events_panel(const std::string& verify) {
    std::vector<std::pair<std::string, std::string>> copy;
    std::string state;
    {
      std::lock_guard<std::mutex> lock(session_mu);
      copy = live_events;
      state = receiver_state;
    }
    std::string notice;
    if (verify == "sent") {
      notice = "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>";
    } else if (verify == "refused") {
      notice = "<p class=\"problem\">The transmitter refused the verification request.</p>";
    }
    std::string items;
    for (auto it = copy.rbegin(); it != copy.rend(); ++it) {
      items += "<li class=\"log-item\"><p>" + html_escape(it->first) + "</p>";
      if (!it->second.empty()) items += "<p><small>jti " + html_escape(it->second) + "</small></p>";
      items += "</li>";
    }
    if (items.empty()) items = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
    return notice + "<p><small>Shared Signals: " + html_escape(state) + "</small></p>" +
           "<form method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>" +
           "<ul class=\"log\" id=\"log\">" + items + "</ul>";
  }

  std::string policy_panel() {
#if IYA_GNAP_HAS_PEP
    iya::pep::Pep* pep = nullptr;
    {
      std::lock_guard<std::mutex> lock(session_mu);
      if (client) pep = client->pep();
    }
    if (pep != nullptr) {
      Json live = pep_live_view(pep->GetStatus());
      Json full = pep_status_json(pep);
      for (const auto& field : live.obj) {
        if (!full.has(field.first)) full.set(field.first, field.second);
      }
      if (full.type == Type::Object) return policy_panes(full);
    }
#endif
    return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
  }

  void home(int fd, const Request& req) {
    Session opened;
    if (session_of(req, opened)) {
      std::string who = subject_label(opened.person);
      std::string tab = page_tab(req.query);
      std::string panel = "<p>Signed in as " + html_escape(who) + "</p>";
      if (tab == "events") panel = events_panel(query_value(req.query, "verify"));
      else if (tab == "pep") panel = policy_panel();
      html(fd, 200, "Signed in",
           "<h1>Signed in</h1>" + section_tabs(tab, event_count()) + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" +
               tab + "\">" + panel +
               "</div><form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form>",
           {}, &opened);
      return;
    }
    std::string error;
    Client* current = gnap(error);
    std::string problem;
    std::string link;
    if (current == nullptr) {
      std::string msg;
      {
        std::lock_guard<std::mutex> lock(session_mu);
        msg = client_err;
      }
      if (msg.empty()) msg = "the key could not be read";
      problem = "<p>The GNAP client is not configured yet: " + html_escape(msg) +
                ". Generate the key at the privateKey path, then run scripts/configure_iya_sts.py.</p>";
    } else {
      link = "<p><a class=\"button\" href=\"/login\">Sign in with GNAP</a></p>";
    }
    html(fd, 200, "GNAP demo", "<h1>GNAP CAEP RISC demo</h1>" + problem + link, {});
  }

  void login(int fd) {
    std::string error;
    Client* current = gnap(error);
    if (current == nullptr) {
      html(fd, 400, "Sign-in failed",
           "<h1>Sign-in failed</h1><p>" + html_escape(error) + "</p><p><a href=\"/\">Start again</a></p>", {});
      return;
    }
    try {
      iya::gnap::GrantResult started;
      std::string finish;
      started = current->request_grant();
      finish = current->config().finish_uri;
      if (started.has_grant) {
        place(fd, started.grant, "");
        return;
      }
      Json payload = Json::object();
      Json ids = Json::array();
      ids.push(Json::str(started.pending_id));
      payload.set("ids", std::move(ids));
      std::string secure = finish.rfind("https:", 0) == 0 ? "; Secure" : "";
      std::vector<Header> headers;
      headers.push_back({"Location", started.redirect_url});
      headers.push_back({"Set-Cookie", std::string(kPendingCookie) + "=" + seal(payload.dump()) +
                                           "; Path=/callback; Max-Age=600; HttpOnly; SameSite=Lax" + secure});
      headers.push_back({"Cache-Control", "no-store"});
      respond(fd, 302, "Found", "", "", headers);
    } catch (const std::exception& ex) {
      html(fd, 400, "Sign-in failed",
           "<h1>Sign-in failed</h1><p>" + html_escape(ex.what()) + "</p><p><a href=\"/\">Start again</a></p>", {});
    }
  }

  void callback(int fd, const Request& req) {
    std::string clear = std::string(kPendingCookie) + "=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax";
    std::vector<std::string> ids;
    Json opened;
    if (unseal(cookie_value(req, kPendingCookie), opened)) {
      if (const Json* list = opened.get("ids"); list != nullptr && list->type == Type::Array) {
        for (const auto& item : list->arr)
          if (item.type == Type::String) ids.push_back(item.text);
      }
    }
    std::string error;
    Client* current = gnap(error);
    if (current == nullptr) {
      html(fd, 400, "Sign-in failed",
           "<h1>Sign-in failed</h1><p>" + html_escape(error) + "</p><p><a href=\"/\">Start again</a></p>",
           {{"Set-Cookie", clear}});
      return;
    }
    try {
      iya::gnap::Finished done = current->finish_redirect(req.query, ids);
      if (!done.grant.subject.present) throw Error("validation", "the grant has no subject");
      // A browser holds one session. Signing in again replaces it, and the one it replaces is
      // ended (untracked and revoked), not left behind.
      std::string previous = session_id_of(req);
      place(fd, done.grant, clear);
      if (!previous.empty()) end_session(previous);
    } catch (const std::exception& ex) {
      std::printf("sign-in refused: %s\n", ex.what());
      html(fd, 400, "Sign-in failed",
           "<h1>Sign-in failed</h1><p>" + html_escape(ex.what()) + "</p><p><a href=\"/\">Start again</a></p>",
           {{"Set-Cookie", clear}});
    }
  }

  void logout(int fd, const Request& req) {
    std::string id = session_id_of(req);
    if (!id.empty()) end_session(id);
    respond(fd, 303, "See Other", "", "",
            {{"Location", "/"},
             {"Cache-Control", "no-store"},
             {"Set-Cookie", std::string(kSessionCookie) + "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"}});
  }

  void push(int fd, const Request& req) {
    std::string error;
    Client* current = gnap(error);
    if (current == nullptr) {
      Json body = Json::object();
      body.set("error", Json::str(error));
      respond(fd, 400, "Bad Request", "application/json", body.dump(), {});
      return;
    }
    try {
      iya::gnap::Finished done = current->finish_push_json(req.body.empty() ? "null" : req.body);
      if (done.grant.subject.present) watch(done.grant, done.grant.subject);
      respond(fd, 204, "No Content", "", "", {{"Cache-Control", "no-store"}});
    } catch (const std::exception& ex) {
      Json body = Json::object();
      body.set("error", Json::str(ex.what()));
      respond(fd, 400, "Bad Request", "application/json", body.dump(), {});
    }
  }

  // JSON for scripts/live_iya_sts.py: whether this browser is signed in, as whom, the receiver's
  // state, and the type and jti of every event received. It carries no tokens.
  void live_status(int fd, const Request& req) {
    Session opened;
    bool signed_in = session_of(req, opened);
    Json body = Json::object();
    body.set("signedIn", Json::boolean(signed_in));
    std::string who;
    if (signed_in) who = subject_label(opened.person);
    body.set("subject", who.empty() ? Json::nul() : Json::str(who));
    Json events = Json::array();
    {
      std::lock_guard<std::mutex> lock(session_mu);
      body.set("receiver", Json::str(receiver_state));
      for (const auto& item : live_events) {
        Json one = Json::object();
        one.set("type", Json::str(item.first));
        one.set("jti", Json::str(item.second));
        events.push(std::move(one));
      }
    }
    body.set("events", std::move(events));
#if IYA_GNAP_HAS_PEP
    iya::pep::Pep* pep = nullptr;
    {
      std::lock_guard<std::mutex> lock(session_mu);
      if (client) pep = client->pep();
    }
    if (pep != nullptr) body.set("pep", pep_live_view(pep->GetStatus()));
#endif
    respond(fd, 200, "OK", "application/json", body.dump(), {{"Cache-Control", "no-store"}});
  }

  void pep_status(int fd, const Request& req) {
    Session opened;
    if (!session_of(req, opened)) {
      respond(fd, 401, "Unauthorized", "application/json", "{\"error\":\"sign in first\"}",
              {{"Cache-Control", "no-store"}});
      return;
    }
    Json body = Json::object();
    Json policy = Json::object();
#if IYA_GNAP_HAS_PEP
    iya::pep::Pep* pep = nullptr;
    {
      std::lock_guard<std::mutex> lock(session_mu);
      if (client) pep = client->pep();
    }
    if (pep == nullptr) {
#endif
      body.set("registered", Json::boolean(false));
      body.set("mode", Json::nul());
      policy.set("held", Json::boolean(false));
#if IYA_GNAP_HAS_PEP
    } else {
      iya::pep::Status status = pep->GetStatus();
      body.set("registered", Json::boolean(status.registered));
      body.set("mode", Json::str(iya::pep::ModeName(status.mode)));
      policy.set("held", Json::boolean(status.holds_policy));
    }
#endif
    body.set("policy", std::move(policy));
    respond(fd, 200, "OK", "application/json", body.dump(), {{"Cache-Control", "no-store"}});
  }

#if IYA_GNAP_HAS_PEP
  // A protected page is 401 until someone is signed in. Only a permit is 200; every PEP answer
  // other than a permit, including unavailable, is 403.
  void protected_page(int fd, const Request& req, const std::string& action, const std::string& type,
                      const std::string& id, bool attribute) {
    Session opened;
    std::vector<Header> nostore = {{"Cache-Control", "no-store"}};
    if (!session_of(req, opened)) {
      html(fd, 401, "Sign in first", "<h1>Sign in first</h1><p>Sign in first</p>", nostore);
      return;
    }
    Client* current = nullptr;
    {
      std::lock_guard<std::mutex> lock(session_mu);
      current = client.get();
    }
    iya::pep::Decision decision = iya::pep::Decision::Unavailable("no pep section is configured");
    if (current != nullptr) decision = current->decide_grant(opened.grant, iya::pep::Access::Of(action, type, id));
    int status = decision.HttpStatus();
    std::string text;
    if (attribute) {
      text = decision.IsPermit() ? "The PEP permitted it: your attr1 is abc123." : "The PEP denied it.";
    } else if (action == "read") {
      text = decision.IsPermit() ? "The PEP permitted read." : "The PEP denied it.";
    } else if (decision.IsPermit()) {
      text = "The PEP permitted write.";
    } else {
      text = "The PEP denied write on order " + id + ".";
    }
    std::string why = status == 200 ? std::string() : "<p>" + html_escape(decision.why) + "</p>";
    html(fd, status, text, "<h1>" + html_escape(text) + "</h1><p>" + html_escape(text) + "</p>" + why, nostore, &opened);
  }
#endif

  void static_file(int fd, const std::string& name, const std::string& type) {
    std::string text;
    std::string error;
    if (!read_text_file_ok(public_dir + "/" + name, text, error)) {
      html(fd, 404, "Not found", "<h1>Not found</h1>", {});
      return;
    }
    respond(fd, 200, "OK", type, text, {{"Cache-Control", "max-age=300"}});
  }

  void handle(int fd, const Request& req) {
    if (req.path == "/healthz" && req.method == "GET") {
      respond(fd, 200, "OK", "text/plain", "ok", {});
      return;
    }
    if (req.path == "/live-status" && req.method == "GET") {
      live_status(fd, req);
      return;
    }
    if (req.path == "/styles.css" && req.method == "GET") {
      static_file(fd, "styles.css", "text/css; charset=utf-8");
      return;
    }
    if (req.path == "/app.js" && req.method == "GET") {
      static_file(fd, "app.js", "text/javascript; charset=utf-8");
      return;
    }
    if (req.path == "/" && req.method == "GET") {
      home(fd, req);
      return;
    }
    if (req.path == "/login" && req.method == "GET") {
      login(fd);
      return;
    }
    if (req.path == "/callback" && req.method == "GET") {
      callback(fd, req);
      return;
    }
    if (req.path == "/logout" && req.method == "POST") {
      logout(fd, req);
      return;
    }
    if (req.path == "/signals/verify" && req.method == "POST") {
      Session opened;
      if (!session_of(req, opened)) {
        respond(fd, 303, "See Other", "", "", {{"Location", "/"}, {"Cache-Control", "no-store"}});
        return;
      }
      ensure_receiver();
      iya::gnap::SignalsReceiver* rx = nullptr;
      {
        std::lock_guard<std::mutex> lock(session_mu);
        rx = receiver.get();
      }
      std::string outcome = "refused";
      if (rx != nullptr) {
        try {
          unsigned char buf[8];
          RAND_bytes(buf, sizeof buf);
          rx->verify_stream(b64url_encode(buf, sizeof buf));
          try {
            rx->poll_once();
          } catch (const std::exception&) {
          }
          outcome = "sent";
        } catch (const std::exception& ex) {
          std::printf("ssf: verification request refused: %s\n", ex.what());
        }
      }
      respond(fd, 303, "See Other", "", "",
              {{"Location", "/?tab=events&verify=" + outcome}, {"Cache-Control", "no-store"}});
      return;
    }
    if (req.path == "/gnap/push" && req.method == "POST") {
      push(fd, req);
      return;
    }
#if IYA_GNAP_HAS_PEP
    // As the Rust demo: always a `read` on resource type attribute-protected, id attr1,
    // whatever the method. The policy permits it when the person's attr1 is abc123.
    if (req.path == "/attribute-protected") {
      protected_page(fd, req, "read", "attribute-protected", "attr1", true);
      return;
    }
    const std::string orders = "/orders/";
    if (req.path.compare(0, orders.size(), orders) == 0) {
      std::string id = req.path.substr(orders.size());
      if (!id.empty() && id.find('/') == std::string::npos) {
        protected_page(fd, req, req.method == "GET" ? "read" : "write", "order", id, false);
        return;
      }
    }
#endif
    if (req.path == "/pep-status" && req.method == "GET") {
      pep_status(fd, req);
      return;
    }
    html(fd, 404, "Not found", "<h1>Not found</h1>", {});
  }
};

#ifdef IYA_GNAP_DEMO_FLOW
Demo* g_flow_demo = nullptr;

void FlowPrepare(const std::string& config_path) {
  g_flow_demo = new Demo();
  g_flow_demo->config_path = config_path;
  g_flow_demo->config_dir = dir_of(config_path);
  g_flow_demo->public_dir = g_flow_demo->config_dir + "/public";
  g_flow_demo->port.clear();
  g_flow_demo->public_given = false;
  g_flow_demo->secret.assign(32, 's');
  std::string error;
  if (g_flow_demo->gnap(error) == nullptr) throw Error("test", error.empty() ? "the GNAP client did not start" : error);
}

std::string FlowSeed(const std::string& username) {
  if (g_flow_demo == nullptr) throw Error("test", "the demo is not prepared");
  Subject person;
  person.present = true;
  person.sub = username;
  person.preferred_username = username;
  person.acr = "urn:example:loa";
  person.claims_json = std::string("{\"username\":\"") + username + "\"}";
  Grant grant;
  grant.subject = person;
  grant.access_token = "user-token";
  unsigned char buf[12];
  RAND_bytes(buf, sizeof buf);
  std::string local = b64url_encode(buf, sizeof buf);
  {
    std::lock_guard<std::mutex> lock(g_flow_demo->session_mu);
    g_flow_demo->sessions[local] = Session{person, grant};
  }
  Json payload = Json::object();
  payload.set("id", Json::str(local));
  return std::string(kSessionCookie) + "=" + g_flow_demo->seal(payload.dump());
}

iya_demo_flow::Answer FlowCall(const std::string& method, const std::string& target, const std::string& cookie) {
  if (g_flow_demo == nullptr) throw Error("test", "the demo is not prepared");
  int sv[2] = {-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) throw Error("test", "socketpair");
  std::string raw;
  std::mutex raw_mu;
  std::thread reader([&] {
    char buf[4096];
    std::string got;
    while (true) {
      ssize_t n = ::recv(sv[1], buf, sizeof buf, 0);
      if (n <= 0) break;
      got.append(buf, buf + n);
    }
    std::lock_guard<std::mutex> lock(raw_mu);
    raw = std::move(got);
  });
  Request req;
  req.method = method;
  auto q = target.find('?');
  req.path = q == std::string::npos ? target : target.substr(0, q);
  req.query = q == std::string::npos ? std::string() : target.substr(q + 1);
  if (!cookie.empty()) req.headers["cookie"] = cookie;
  std::exception_ptr failed;
  try {
    g_flow_demo->handle(sv[0], req);
  } catch (...) {
    failed = std::current_exception();
  }
  ::shutdown(sv[0], SHUT_WR);
  reader.join();
  ::close(sv[0]);
  ::close(sv[1]);
  if (failed) std::rethrow_exception(failed);
  iya_demo_flow::Answer answer;
  auto head_end = raw.find("\r\n\r\n");
  std::string head = head_end == std::string::npos ? raw : raw.substr(0, head_end);
  answer.body = head_end == std::string::npos ? std::string() : raw.substr(head_end + 4);
  auto line_end = head.find("\r\n");
  std::string start = line_end == std::string::npos ? head : head.substr(0, line_end);
  auto sp1 = start.find(' ');
  auto sp2 = sp1 == std::string::npos ? std::string::npos : start.find(' ', sp1 + 1);
  if (sp1 != std::string::npos) {
    std::string code = sp2 == std::string::npos ? start.substr(sp1 + 1) : start.substr(sp1 + 1, sp2 - sp1 - 1);
    answer.status = std::atoi(code.c_str());
  }
  size_t at = line_end == std::string::npos ? head.size() : line_end + 2;
  while (at < head.size()) {
    auto nl = head.find("\r\n", at);
    std::string line = head.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
    auto colon = line.find(':');
    if (colon != std::string::npos && lower_copy(trim_copy(line.substr(0, colon))) == "location") {
      answer.location = trim_copy(line.substr(colon + 1));
    }
    if (nl == std::string::npos) break;
    at = nl + 2;
  }
  return answer;
}

void FlowShutdown() {
  if (g_flow_demo == nullptr) return;
  std::unique_ptr<iya::gnap::SignalsReceiver> receiver;
  {
    std::lock_guard<std::mutex> lock(g_flow_demo->session_mu);
    receiver = std::move(g_flow_demo->receiver);
  }
  if (receiver) receiver->stop();
  receiver.reset();
  g_flow_demo->client.reset();
  delete g_flow_demo;
  g_flow_demo = nullptr;
}
#endif

void public_url_of(int argc, char** argv, std::string& url, bool& given) {
  const char* env = std::getenv("PUBLIC_URL");
  if (env != nullptr && env[0] != '\0') {
    url = trim_right_slash(env);
    given = true;
  }
  for (int i = 1; i < argc; i++) {
    if (std::strcmp(argv[i], "--public-url") == 0 && i + 1 < argc) {
      url = trim_right_slash(argv[++i]);
      given = true;
    }
  }
}

}  // namespace

#ifdef IYA_GNAP_DEMO_FLOW
namespace iya_demo_flow {
void Prepare(const std::string& config_path) { FlowPrepare(config_path); }
std::string Seed(const std::string& username) { return FlowSeed(username); }
Answer Call(const std::string& method, const std::string& target, const std::string& cookie) {
  return FlowCall(method, target, cookie);
}
void Shutdown() { FlowShutdown(); }
}  // namespace iya_demo_flow
#endif

#ifndef IYA_GNAP_DEMO_NO_MAIN
int main(int argc, char** argv) {
  Demo demo;
  public_url_of(argc, argv, demo.public_url, demo.public_given);
  const char* port = std::getenv("PORT");
  demo.port = port != nullptr && port[0] != '\0' ? port : "3000";
  const char* config = std::getenv("GNAP_CONFIG");
  demo.config_path = config != nullptr && config[0] != '\0' ? config : "demo/gnap.json";
  demo.config_dir = dir_of(demo.config_path);
  demo.public_dir = demo.config_dir + "/public";
  const char* secret = std::getenv("SESSION_SECRET");
  if (secret != nullptr && secret[0] != '\0') {
    demo.secret = secret;
  } else {
    unsigned char buf[32];
    RAND_bytes(buf, sizeof(buf));
    demo.secret.assign(reinterpret_cast<char*>(buf), sizeof(buf));
  }
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    std::perror("socket");
    return 1;
  }
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(static_cast<uint16_t>(std::atoi(demo.port.c_str())));
  if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    std::perror("bind");
    return 1;
  }
  if (listen(fd, 64) != 0) {
    std::perror("listen");
    return 1;
  }
  // The application objects are built once, before the first request: the client and, when
  // signals are on, the receiver. Either may fail here (no key yet, no transmitter yet); then the
  // first request that needs it builds it, once.
  std::string startup_error;
  if (demo.gnap(startup_error) != nullptr) demo.ensure_receiver();
  else std::printf("the GNAP client is not configured yet: %s\n", startup_error.c_str());
  std::printf("gnap-caep-risc demo on port %s, configuration %s\n", demo.port.c_str(), demo.config_path.c_str());
  std::fflush(stdout);
  // Requests are served concurrently by a fixed pool of workers. A connection waits in a bounded
  // queue; when the queue is full it is answered 503 at once. Every socket has a read and a write
  // timeout, so one slow client holds one worker for at most that long.
  const size_t kWorkers = 16;
  const size_t kQueue = 128;
  std::mutex queue_mu;
  std::condition_variable queue_cv;
  std::deque<int> waiting;
  std::vector<std::thread> workers;
  for (size_t i = 0; i < kWorkers; i++) {
    workers.emplace_back([&demo, &queue_mu, &queue_cv, &waiting] {
      while (true) {
        int conn = -1;
        {
          std::unique_lock<std::mutex> lock(queue_mu);
          queue_cv.wait(lock, [&waiting] { return !waiting.empty(); });
          conn = waiting.front();
          waiting.pop_front();
        }
        Request req;
        try {
          if (read_request(conn, req)) demo.handle(conn, req);
        } catch (const std::exception& ex) {
          std::printf("%s\n", ex.what());
          demo.html(conn, 500, "Error",
                    "<h1>Something went wrong</h1><p>" + html_escape(ex.what()) + "</p><p><a href=\"/\">Home</a></p>", {});
        }
        ::close(conn);
      }
    });
  }
  while (true) {
    int conn = ::accept(fd, nullptr, nullptr);
    if (conn < 0) continue;
    timeval tv{};
    tv.tv_sec = 15;
    setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(conn, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    bool queued = false;
    {
      std::lock_guard<std::mutex> lock(queue_mu);
      if (waiting.size() < kQueue) {
        waiting.push_back(conn);
        queued = true;
      }
    }
    if (queued) {
      queue_cv.notify_one();
      continue;
    }
    respond(conn, 503, "Service Unavailable", "text/plain", "busy", {{"Retry-After", "1"}});
    ::close(conn);
  }
}
#endif

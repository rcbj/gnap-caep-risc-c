# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether the person a GNAP grant names may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is the shared [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) library (`iya::pep`, header `iya/pep.hpp`). This library builds it from your configuration, turns a GNAP sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The engine is not copied into this repository. The AuthZEN evaluation table lives in `iya-pep-c`.

The PEP never permits by default. A decision is a permit, a deny, or unavailable, and unavailable (no policy held yet, iya-sts unreachable or answering badly, or a fault while deciding) is a refusal. Every PEP failure is a 403: `iya::pep::Decision::HttpStatus()` is 200 for a permit and 403 for a deny and for unavailable alike.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is unavailable, and any cached permit is dropped | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

`local` is the default when `mode` is omitted. Pick `central` when decisions are infrequent or must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes are meant to give the same answer for the same request. `local` maps the request through the realm's catalogue the way iya-sts does.

## Install

The PEP is optional, as the Rust library's `pep` feature is. The CMake option `IYA_GNAP_PEP` (default `ON`) builds it in:

```bash
cmake -S . -B build                      # with the PEP (IYA_GNAP_PEP=ON)
cmake -S . -B build -DIYA_GNAP_PEP=OFF   # without it: iya-pep-c is never fetched
```

With the option on, CMake FetchContent clones `https://github.com/rcbj/iya-pep-c.git` at commit `1d6a8a2875267c1f3df0e2bca970963ca261f9c6` (that commit, never a branch) while configuring this library. `IYA_PEP_BUILD_TESTS` is forced off, so the engine's own suite is not built here. The Docker `test` and `build` stages are `debian:bookworm` and install `git` and `ca-certificates` so that clone can run. A fetch that fails is left failed. The public C++ headers include `iya/pep.hpp` because `iya_gnap` links `iya::pep` publicly. Installing this package also installs `iya_pep` into the same prefix; `iya_gnapConfig.cmake` calls `find_dependency(iya_pep)` before its own targets. Conan: the recipes' `pep` option (default `True`) sets `IYA_GNAP_PEP`, and adds `iya_pep` to the package's libraries when on.

With the option off, the library builds and works without `iya-pep-c`. The generated header `iya/gnap_features.h` defines `IYA_GNAP_HAS_PEP` as `0`, the C++ PEP methods (`Client::decide`, `Client::decide_grant`, `Client::pep`, `SignalsReceiver::use_pep`) are left out, the demo has no protected pages, and the C functions `iya_gnap_decide` and `iya_gnap_decide_grant` answer `unavailable` (403) after the same ended-grant checks. A configuration with a `pep` section is refused at load with code `config` and the message `pep is configured, and this build has no embedded PEP (build with -DIYA_GNAP_PEP=ON)`: a section this build cannot honour is never ignored. The installed package does not look for `iya_pep`.

The Docker `test` stage builds and runs the suite both ways: with the PEP, where every PEP test runs and none skips, and without it, where it also checks that `iya-pep-c` was not fetched and that the pep section is refused. The demo image is built with the PEP.

`Client::from_file` and `Client::from_json` build the PEP when a `pep` section is present and start it. `Config::resolve_json` builds one in order to validate the section and then drops it, so a resolved view has no running PEP. A configuration with no `pep` section does not start one.

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API; `$API` is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm) and `$TOKEN` a token for it with write access. Every step has a console equivalent, named after it.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

### 1. Register the application

Register the GNAP client in iya-sts as usual. `scripts/configure_iya_sts.py` does it for the demo, and with `--pep` (local) or `--pep central` does steps 2 to 6 for the demo too (see [The demo](#the-demo)). Note its identifier: it is the `application` the PEP is bound to (the configuration's own `application` by default).

`generate-key` still runs before `configure --pep`. The client instance key must already exist. `--pep` creates the PEP key; it does not require that key to exist beforehand. `--dry-run` prints the plan and sends nothing.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person or as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

Console: **Users → New user** (tick **Service account**), then the `remote-peps` group's **Add member**.

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine. The common name is the PEP's name, which is readable, and is never `localhost`:

```bash
openssl ecparam -name prime256v1 -genkey -noout | \
  openssl pkcs8 -topk8 -nocrypt -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<application id>"}')"
```

`application` binds the PEP to the application in the same call (`POST /admin-api/xacml/set-pep-application` does it on its own). An EC P-256 key is preferred; RSA of 2048 bits or more is accepted. **The key must be the PEP's own.** This library compares the RFC 7638 thumbprint of the GNAP client instance key (`privateKey`, via `iya::pep::PemThumbprint`) with `Pep::KeyThumbprint()`. It refuses the configuration when both thumbprints are present and equal: `pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own`. The certificate and any other key are not compared. Thumbprints are not reimplemented here.

Console: **Protocols → XACML → Remote PEPs**, **Certify the key**, then the PEP's Overview, **Embedded in an application**.

When `keyProof` is `mtls` and the realm checks GNAP mutual TLS by PKI (`gnap.mtlsTrust` `pki`, or `auto` while `GET /mode` is product), `configure_iya_sts.py` still asks `POST /admin-api/applications/issue-tls-client-certificate` and replaces the generated client key with that realm-issued certificate. Development `auto` stays pinned, so a memory-mode iya-sts does not take that path. The certificate's common name stays readable.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN attribute catalogue: a claim with no catalogue row is not sent (iya-sts would refuse the whole request). Add one row per claim your policy uses, on **Protocols → XACML → AuthZEN** or with `POST /admin-api/xacml/authzen/set-attribute`. For example, to make `acr` available as `urn:example:acr`:

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

which is the row

| `object` | `property` | `attributeId` |
|---|---|---|
| `subject` | `acr` | `urn:example:acr` |

The same applies to `resource.properties`, `action.properties` and `context` members you put on an access. iya-sts's [AuthZEN page](https://rcbj.github.io/iya-sts/v1.2.0/authzen.html), *The realm's conversion rules*, describes the rows.

### 5. Write the policy

The policy that decides is the application's own fine-grained authorization policy when the application enforces fine-grained authorization, and otherwise the realm's root policy. A `local` PEP is sent that policy and everything it references, and nothing else. The subject's id arrives as XACML's `subject-id`, the action's name as `action-id` and the resource's id as `resource-id`. Anything else comes through the catalogue rows of step 4, or from iya-sts's PIP for attributes on the person's directory entry. The resource's type arrives as `urn:sts:xacml:authzen:resource-type`.

For an application that enforces no fine-grained authorization, a root that permits `read` on an `order` when the person's `acr` arrived, and denies everything else, can be written in ALFA (the console's **Policies** tab does the same):

```bash
api xacml/import-alfa "$(jq -n --arg alfa '
namespace orders {
    attribute act { category = actionCat
        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }
    attribute rtype { category = resourceCat
        id = "urn:sts:xacml:authzen:resource-type" type = string }
    attribute acr { category = subjectCat id = "urn:example:acr" type = string }
    policy ordersRoot {
        id = "urn:example:orders"
        apply firstApplicable
        rule readOrder {
            permit
            target clause act == "read"
            target clause rtype == "order"
            condition integerGreaterThan(stringBagSize(acr), 0)
        }
        rule otherwise { deny }
    }
}' '{name: "orders", alfa: $alfa}')"
api xacml/set-root '{"name":"orders"}'
```

Every change to that policy, or to which policy is the root, is sent to a `local` PEP as `pep-policies-changed` (step 6).

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed` to it. Otherwise the PEP doesn't hear of a change until its fallback poll, and the application's page in the console warns about it.

## Credentials

The application's own credentials (the client instance key and the GNAP tokens), the install-time admin secret, the trust material and the development/product differences are in the README. The PEP's are these:

- **Identity.** The PEP is a service account of its own (step 2): no password (`credential: none`), in `remote-peps`, bound to one application. It is never a person, and never the application.
- **The PEP key** (`pep.assertionKey`, relative to the configuration's directory):
  - **Type.** EC P-256, or RSA of 2048 bits or more.
  - **Made where it runs.** Only its certificate request leaves the machine (step 3), and the file should be readable by the application's user only. The demo's install script writes `generated/pep-key.pem` mode 0600 with `openssl`, never prints it, and `.dockerignore` keeps it out of the image.
  - **Registered by `issue-pep-credential`.** That call certifies the request, registers the key for the PEP's entry, and binds the PEP to the application.
- **What the key authenticates.** Each call the PEP makes starts from an RFC 7523 JWT assertion, signed with this key (`iss` and `sub` are the PEP's `name`), sent to the realm's `/oauth2/token` as client `clientId` (default `sts-remote-pep`). The answer is a DPoP-bound (RFC 9449) access token, and every call carries a DPoP proof signed with the same key. There is one token per audience:
  - `xacml:pep`: registration, heartbeat, catalogue and policy pulls, and `POST /xacml/pip`.
  - `xacml:pep-audit`: decision records.
  - `authzen:evaluate`: `central` evaluations.

  Tokens are renewed before they expire and are never logged. Without a token the call is not made, and a decision that needed it is unavailable (a 403).
- **It must not be the client instance key.** See step 3. The client instance key proves the application's GNAP requests and holds its grants; the PEP key proves a different principal with its own entry, group and binding.
- **Rotation.** Make a new key, have it certified with `issue-pep-credential`, and replace the file. The PEP reads the file again when it changes, and a changed key drops every token it held. For the demo, delete `demo/generated/pep-key.pem` and run `configure_iya_sts.py --pep` again: it makes and certifies a new key and keeps the account.
- **Trust.** The PEP verifies iya-sts with `pep.tlsCa`, by default the library's already-read `tlsCa` when that value contains a PEM and the section omits `tlsCa`.

## Configure

Add a `pep` section to `gnap.json`. The JSON members are camelCase. The PEP is off unless the section is present. `Client::from_file` starts it. A start that fails is a configuration error.

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account (step 2). |
| `mode` | `local` | `local` (the PEP pulls its application's policies, caches them in memory and decides in process) or `central` (it asks iya-sts for every decision). |
| `assertionKey` | required | The PEP's private key in PEM. A relative path is read from the configuration file's directory. An absolute path is kept. When the file exists, the path is its real path. |
| `pdpUrl` | the iya-sts realm the grant endpoint belongs to: `https://sts/realm/acme/gnap` and `https://sts/realm/acme/as/gnap` give `https://sts/realm/acme`, and `https://sts/gnap` gives `https://sts`. The port is kept (`https://sts.example:8443/realm/acme/gnap/` gives `https://sts.example:8443/realm/acme`). An unparseable grant endpoint gives an empty URL | iya-sts, with `/realm/<id>` for a realm. This is the grant endpoint's realm, not `idTokenIssuer`. |
| `application` | the configuration's `application` | The application the PEP is bound to (step 3). |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | on when this library has a Shared Signals transmitter configured | Whether a signal stream hands over policy-change events. Without one, `local` polls at `pollIntervalMs`. |
| `pollIntervalMs` | 15000 | `local` without a signal stream. The engine's minimum is 1000. |
| `fallbackPollMs` | 300000 | `local` with one, in case an event is lost. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 (off) | `central` only: reuse a permit for this long, at most 60000. The policy-change event clears it, and so does a failed evaluation or a failed heartbeat. |
| `supportedObligations` | `[]` | The obligation types your application discharges (see *Obligations*). |
| `decisionRecords` | `true` | `local`: send each decision to iya-sts's audit log. |
| `tlsCa` | the library's `tlsCa`, when that value contains a PEM | PEM trust anchors for iya-sts's TLS. |
| `timeoutMs` | 10000 | Per request to iya-sts. |

An unknown member is refused (`pep.<name> is not a setting`), so a misspelt one does not quietly fall back to a default. `permitCacheMs` above zero, or `mode` `local`, is what makes the receiver ask for policy-change events. A central PEP with no permit cache does not.

## Decide

```cpp
auto client = iya::gnap::Client::from_file("gnap.json");
auto decision = client.decide_grant(grant, iya::pep::Access::Of("read", "order", order_id));
int status = decision.HttpStatus();
```

`iya::pep::Access::Of(action, resource_type, resource_id)` carries the AuthZEN action and resource. Set `resource_properties`, `action_properties` or `context` on that access as your policy needs them, each declared in the catalogue (step 4).

From C:

```c
iya_gnap_access access = {0};
access.action = "read";
access.resource_type = "order";
access.resource_id = order_id;
access.resource_properties_json = "{\"owner\":\"ada\"}";   /* NULL is {} */
iya_gnap_decision decision;
if (iya_gnap_decide_grant(client, grant, &access, &decision, &err) == 0) {
  /* decision.kind: "permit", "deny" or "unavailable"; decision.http_status: 200 or 403 */
  /* decision.obligations_json, decision.advice_json: [{"id", "type", "properties"}] */
  iya_gnap_decision_free(&decision);
}
```

`iya_gnap_access` carries `action`, `resource_type`, `resource_id`, and `action_properties_json`, `resource_properties_json` and `context_json`, each a JSON object or `NULL`; `context`'s `application` and `supported_obligations` are the PEP's own and are overwritten. `iya_gnap_decide(client, subject_json, &access, &decision, &err)` decides for a person given as the JSON `iya_gnap_person_json` writes (`sub`, `iss`, `uid`, `email`, `name`, `sid`), plus `preferred_username`, `acr`, `amr` and `claims` (the verified token claims, an object); a `NULL` subject is a deny. `iya_gnap_decide_grant` is `decide_grant`. A bad argument (a missing access, a member that is not a JSON object) fails the call with code `config`; every PEP outcome, unavailable included, is a decision. `iya_gnap_pep_status(client, &json, &err)` is the PEP's status as a JSON object (`name`, `mode`, `application`, `registered`, `running`, `holdsPolicy`, `policyCount`, `syncToken`, `eventStream`, `eventsReceived`, `decisions`, `lastError`, `keyThumbprint`, `pdpUrl`, `protocolVersion`, the cache, record, catalogue, pull and heartbeat counters, and the `since…`/`until…`/`uptime` times in milliseconds), `{}` without a `pep` section; free it with `iya_gnap_string_free`. `iya_gnap_has_pep()` is 1 in a build with the PEP. These match saml2-sp-c's C API.

**The subject** comes from the sign-in, never from a request header:

- **id:** a non-empty `uid` taken from the grant's `account` subject identifier, else the ID token assertion's `username` claim, else `preferred_username`, else `sub` (kept even when empty).
- **properties:** the verified ID token claims. When those claims omit `acr` or `amr` and the person record has them, this library adds them. `amr` is a list of strings.

Only the properties the catalogue declares are sent.

The display label is a different order, used by the demo and not by the decision: directory uid, then the `username` claim, `preferred_username`, email, name, and `sub`.

**Ended sessions.** `decide_grant` is a deny without asking, in this order: the grant has no subject (`the grant names no subject`), this client revoked its continuation (`the grant was revoked`), or its access token has expired (`expires_at` at or before now: `the grant's access token has expired`). A grant with no `expires_at` is not expired. `decide` of a missing person is the same missing-subject deny. Revoked continuation URIs are remembered, up to 10,000, oldest dropped first. With no `pep` section, the decision is unavailable (`no pep section is configured`). `decide` does not throw out of the PEP: a fault while deciding is unavailable.

**401** for nobody signed in is the application's question, asked before the PEP's. Take the PEP's HTTP status from `Decision::HttpStatus()`.

### Obligations

A permit can carry obligations, which your application must carry out before it grants the access (for example a step-up to a stronger `acr`). The PEP only hands you obligations of types you list in `supportedObligations`. A permit carrying any other obligation is turned into a deny, so an obligation is never silently dropped. Advice can be ignored.

```json
"pep": { "name": "pep-orders", "assertionKey": "pep-key.pem", "supportedObligations": ["step-up"] }
```

## Receive policy-change events

In `local` mode, and in `central` mode with a permit cache, the PEP wants to hear when the policies change. The demo's receiver calls `use_pep` and `set_add_subjects` before `start` when a PEP is configured. From C, `iya_gnap_receiver_create` takes an `iya_gnap_receiver_options` (initialise it with `iya_gnap_receiver_options_init`): `transmitter`, `poll_interval_ms`, the stream's TLS client identity `tls_ca`, `tls_cert` and `tls_key` (PEM or a file path; `tls_cert` and `tls_key` go together), `description` (sent when the stream is created), `add_subjects` (1 by default) and `pep_of`, the client whose PEP the stream serves. A `tls_key` that is that PEP's own key is refused with code `config`. A PEP that does not want events is ignored: no policy event is requested and no subjects are added for it.

The receiver then asks its stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`, verifies each SET like every other one, and hands the event payload to `Pep::OnPolicyEvent`. A stream that already exists and is missing the event is updated with `PATCH`. If the transmitter refuses, the receiver still starts, the refusal is logged, and the stream is kept. The event is only a hint: the PEP pulls with its own credential and never trusts the event's contents.

The receiver also adds each signed-in person to its stream (Add Subject at sign-in, Remove Subject after their last sign-out). `ssf.addSubjects` defaults to true; `false` turns it off. A non-boolean value fails configuration with `ssf.addSubjects must be true or false` when signals are on and a transmitter is configured. The subject is `iss_sub` (the transmitter's issuer and the person's subject) when the person is non-empty, otherwise the lowercased email. A subject is removed only when no other tracked sign-in maps to it. A refusal is reported once and does not fail the sign-in: the receiver claims the report before the HTTP call, does not retry, and does not log the person's identifier. A later successful remove clears that record, so a future sign-in can add the person again.

Because a stream that names subjects carries only events about them, a receiver whose PEP wants events also adds the application itself (`{"format": "opaque", "id": "<application>"}`) when it starts, verified, and never removes it. That id is the `application` member of `pep-policies-changed`'s subject. The application subject is not passed to the remove path.

The receiver tells the PEP how its stream is doing: `requested` when the delivered or requested event list carries the policy event (an absent list counts as carried), `excluded` when the list is present and does not, `down` after a failed poll and once `stop()` is called. A later good poll restores the earlier state. While the stream is `down` the PEP polls its policies itself.

## Operate it

- **Health.** `pep_live_view(pep.GetStatus())` reports `mode`, `registered`, `holdsPolicy`, `policyCount`, `eventsReceived`, `syncToken` and `lastError`. It holds no secret. `GET /live-status` includes that object under `pep` when a PEP is configured. `GET /pep-status` answers `{registered, mode, policy: {held}}` and is 401 without a session (`{"error":"sign in first"}`).
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs** with its kind, application, mode and whether its stream carries policy-change events.
- **Rotating the key.** Generate a new key, certify it with `issue-pep-credential`, and replace the file.
- **Audit.** In `local` mode each decision can become an audit row in iya-sts. In `central` mode iya-sts records its own.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| Every decision unavailable, `registered` false, a problem mentioning 403 | The PEP's entry has no binding, or is bound to another application. Repeat step 3 with the right `application`. |
| Unavailable and a problem naming the token endpoint (`invalid_grant`) | The key isn't certified for this account, or the account isn't in `remote-peps` (steps 2 and 3). |
| Unavailable with no policy held yet (`local`) | The first pull hasn't succeeded. Check `lastError`: a 403 on the policy pull means the PEP isn't registered as an embedded `local` PEP bound to that application. |
| A registration refused with 400 | The iya-sts release doesn't support this PEP's protocol version. Upgrade iya-sts or this library. |
| Deny saying the evaluation was refused | A resource, action or context property you sent has no catalogue row (step 4). Subject claims without a row are dropped, not refused. |
| Deny although the policy should permit | The policy reads a claim that has no catalogue row, so it never arrives (step 4). Or a permit carried an obligation type missing from `supportedObligations`. |
| Policy changes take minutes to apply (`local`) | The stream doesn't carry the event: check `ssfAllowedEvents` (step 6) and the receiver log for a refused stream update. |
| The configuration is refused for the assertion key | It is the GNAP client instance key. The PEP needs a key of its own. |
| The image build fails while cloning | FetchContent could not reach `iya-pep-c` at the pinned commit. The failure is left as it is. |
| The configuration is refused: `this build has no embedded PEP` | The library was built with `-DIYA_GNAP_PEP=OFF` (or Conan's `pep=False`). Rebuild with the PEP, or remove the `pep` section. |

## Tests

`docker build --target test .` runs `tests/pep.cpp`. Those tests do not skip. They cover the grant-endpoint realm, the subject id, `ssf.addSubjects`, the same-key refusal, ended grants, the revoked-URI cap, a local-mode stub that fails closed until a policy is held, the receiver's subject and stream-state calls, and the C API against a central-mode stub (the full access reaches the evaluation, a permit's obligations and advice come back, a deny, the status, and a receiver on the PEP's key refused). `tests/c_tests.c` checks the C API's arguments, ended grants, the empty status and the receiver options in both builds, and the build without the PEP refuses a pep section (`TestAPepSectionIsRefusedWithoutThePep`). They bind `127.0.0.1:0` only. The engine's AuthZEN corpus stays in `iya-pep-c` and is not vendored here.

`python3 scripts/live_iya_sts.py` is the live sign-in. It does not pass `--pep`. Its ports stay 18527 and 18627. It refuses 3000, 8081 and 18481–18495. The nightly workflow runs that script without `--pep`.

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

With a `pep` section, the demo protects `GET /orders/<id>` (a `read` on resource type `order`, permitted when `acr` is non-empty) and `GET /attribute-protected` (always a `read` on resource type `attribute-protected`, id `attr1`, whatever the method, permitted when directory attribute `attr1` is `abc123`). Any other method on an order is a `write`, which the policy denies. 401 without a sign-in (`Sign in first`), 200 on a permit, and 403 on a deny and on unavailable. The signed-in home page and the account menu show the username in the label order above. The top bar links Demo home, Attribute-protected and Order 42 only while someone is signed in and a PEP is configured.

One command sets it up:

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json --pep central   # or --pep (local)
```

It registers the client, then does steps 2 to 6: the service account `pep-gnap-caep-risc-c-demo` (`--pep-name`, pattern `[A-Za-z0-9._-]{1,64}`), a key in `demo/generated/pep-key.pem`, certified and bound to the demo's application, the catalogue row `subject.acr` → `urn:example:acr`, and the application's own policy (PolicyId `urn:example:gnapdemo-orders`), which it enforces. The realm root is untouched. It writes `pep` (`name`, `mode`, `assertionKey`) into the configuration and keeps any other member already there. Run again to switch the mode: the account and the key are kept. The test user gets `attr1=abc123` on every run, with or without `--pep`. Defining that custom attribute uses one token with `admin:read admin:security`. A 403 that names a security administrator on that attribute write is not fatal.

The shipped `demo/gnap.json` has no `pep` section until this script writes one.

## See also

- [`iya-pep-c`](https://github.com/rcbj/iya-pep-c): the library this one links, at the commit named above.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html): the service's side of the binding, registration and the scoped pull.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.

---
title: What the client caches, and how
---

<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# What the client caches, and how

This library does not keep anyone's grant: a `Grant` (access token, management token, continuation token) is a value the application receives and keeps where it keeps its sessions. What the `Client` itself holds in memory is the state of a sign-in in progress (between `request_grant` and the finish), the finish hashes it has already accepted, and the continuation URIs of grants it revoked. That state is kept like this, by default, with nothing outside the library and OpenSSL:

| What | Default |
|---|---|
| A grant in progress (client and server nonces, continuation URI and token, expected subject) | **Encrypted**: an AES-256-GCM envelope (OpenSSL EVP, a fresh random 12-byte nonce per write; additional data the length-prefixed `iya-token-cache/v1`, the namespace `gnap-pending`, the hashed id and the key id) under a random 32-byte key the client makes when it is built and holds only in memory. Never exported, never logged. |
| Its pending id | **A random value** (32 bytes, base64url) the client makes for it and never sends to the authorization server. The client keeps only its HMAC-SHA-256. |
| Used finish hashes, revoked continuation URIs | **Kept as HMAC-SHA-256** under a second random in-memory key, never as they were. |
| Lifetime of a grant in progress | **`transactionTtlSec`** (default 600), checked when the finish is matched, as before. |
| Redaction | **On**: `operator<<` of `Grant`, `GrantResult`, `Finished`, `KeyMaterial` and `TlsOpt` prints `<redacted>` for every token, pending id and private key. No error message names a token or a pending id. |
| Wiping | **On**: keys and every decrypted entry are wiped with `OPENSSL_cleanse` when released. A `std::string` the application receives (a token in a `Grant`) is the application's to wipe. |
| Process hardening | **Off**; the library never calls it. |

A sign-in in progress across an upgrade to this version starts again: pending ids are made differently now.

A finish copies the grants in progress out under the client's lock and decrypts them outside it, then spends the one that matched in one critical section; a push finish (which carries no allow list) never holds the lock while it decrypts. `operator<<` of a `Grant` redacts the continuation and management URIs too.

What this library does **not** do, because it caches no tokens of its own: key providers for a shared store, idle timeouts and absolute lifetimes of a session, compare-and-set write-back of a rotated grant, and removing cached entries on Shared Signals events all belong to the store where the application keeps its grants. The receiver already reports every session an event ends (`onEndSessions`), and `rotate` stays single-flight per grant (README, *Thread safety*). Key proofs (mtls, httpsig, jwsd, jws) bind every GNAP token to the client key already; nothing changed there.

## The opt-in hardening

`iya::gnap::harden_process(flags)` (`iya_gnap_harden_process`) is for the application to call, once, at start:

| Flag | Effect |
|---|---|
| `kHardenNoDumps` (`IYA_GNAP_HARDEN_NO_DUMPS`) | `prctl(PR_SET_DUMPABLE, 0)`: no core dump, and no `ptrace` attach by the same user. Linux only; elsewhere it reports "not supported on this platform" |
| `kHardenNoCoreFiles` (`IYA_GNAP_HARDEN_NO_CORE_FILES`) | `setrlimit(RLIMIT_CORE, 0)` |
| `kHardenLockKeys` (`IYA_GNAP_HARDEN_LOCK_KEYS`) | makes OpenSSL's secure heap (`CRYPTO_secure_malloc_init`, 64 KiB) unless the application already has: one arena with guard pages, locked into memory and on Linux excluded from core dumps (`MADV_DONTDUMP`); every cache key made afterwards is held there |

A step that fails is reported (`Error("config")`, or `-1` with `err` set) and the others still apply.

## Tests

`tests/token_cache.cpp` (`tc_*`): the envelope (fresh nonces; a changed ciphertext, slot, namespace or key fails), the pending id is random and finishes only its own sign-in, once; push finishes over sealed entries (a wrong hash and a second push refused, eight at once); a revoked grant is remembered; redaction; the hardening helper; and eight people starting and finishing at once for ten rounds, none able to finish with another's pending id. The Docker test stage runs them again under ThreadSanitizer.

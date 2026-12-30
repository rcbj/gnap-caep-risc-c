---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

`src/sigalg.cpp` verifies every signature iya-sts can put on what this library receives: the Security Event Tokens of the Shared Signals stream (`SignalsReceiver`) and the `id_token` assertion in a GNAP subject. Both go through the one JWS check in `src/crypto.cpp` that `verify_compact_jws` (C: `iya_gnap_verify_jws`) also runs, which accepts exactly the algorithms `sigalg::jws_algorithms()` lists:

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID token assertion | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID token assertion | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID token assertion | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID token assertion | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | SETs, ID token assertion | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | SETs, ID token assertion | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`; the ML-DSA half takes the Label as its FIPS 204 context. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key that fits is tried. A key must fit the algorithm: its `kty`, an `EC` key's `crv`, an `OKP` key's `crv` (`EdDSA` builds the key on the curve its `crv` names, so an Ed448 key labelled Ed25519 fails), an `AKP` key's `alg`, and a key's own `alg` and `use`, when present, must agree. RSA keys under 2048 bits, or with an even exponent or an exponent of 1, are refused. The SET receiver fetches the JWKS once more when no key fits or none verifies.
- **Refused:** `none`, `HS256`/`HS384`/`HS512` and every other name not in the table (the error lists the table's names), and a header with `crit`.
- **Runtime:** OpenSSL 3.5 or later (Apache-2.0) does all of it: ML-DSA, SLH-DSA and the FIPS 204 context string need 3.5. CMake asks for it (`find_package(OpenSSL 3.5 REQUIRED)`), the Conan recipes require `openssl/[>=3.5 <4]`, the code does not compile against older headers (`#error`), and a process that loads an older `libcrypto` at run time refuses a post-quantum signature with "needs OpenSSL 3.5 or later; this process runs …" instead of a verdict. C++17, CMake 3.16 or later; the Docker images are Debian trixie (OpenSSL 3.5).
- **Interop:** `tests/sig_vectors.cpp` runs every vector in `tests/vectors` (made by iya-sts's own signer) through `verify_compact_jws`, the check the receiver runs: every valid one verifies, every invalid one is refused with the `signature` error, HMAC vectors are refused as SETs, and `TestEveryListedAlgorithmHasAPassingVector` fails if an algorithm on the list has no passing vector.

### Signed by the library

The library signs with the one client key in `privateKey`: a PEM private key (`file:`, `env:` or inline) or a private JWK as JSON (needed for the composite keys, which have no PEM form). `load_client_key` in `src/crypto.cpp` reads it through `Signer` (`src/signer.cpp`, the module the other C/C++ Iya libraries use). It writes the algorithm into the key's JWK (`alg`, and `kid` = the RFC 7638 SHA-256 thumbprint) and registers that JWK by value in every grant request, so the server knows the algorithm before it sees a signature. `keyAlgorithm` picks the algorithm when the key can make more than one (RSA). Omitted, it is the key's own: `ES256` for P-256 stays the default. `keyProof` chooses how the key is proved: `mtls`, `httpsig`, `jwsd` or `jws`. Omitted, it is `mtls` when `certificate` is set and `httpsig` otherwise.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP key proof `httpsig`: HTTP Message Signatures (RFC 9421) on every request to the grant, continuation, token-management and resource URLs (`Client::proof_headers`, `Client::authorization_headers`) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`; `ES256`, `ES384`, `ES512`, `ES256K` (signature `r \|\| s`); `EdDSA` (Ed25519 and Ed448); `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`; the composites `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (draft-ietf-jose-pq-composite-sigs -07). The post-quantum ones are **pending rcbj/iya-sts#2709**: iya-sts refuses every post-quantum GNAP key proof today | from the key: P-256 → `ES256`, P-384 → `ES384`, P-521 → `ES512`, secp256k1 → `ES256K`, RSA → `RS256`, Ed25519/Ed448 → `EdDSA`, an AKP key → its `alg` | The EC curve is read from the key's OID, never its size. P-256, P-384, P-521 and secp256k1 are accepted. brainpool and other curves are refused. RSA needs 2048 bits or more. X25519 and X448 are agreement keys and are refused at load. | `keyProof: "httpsig"` (the default without `certificate`); `keyAlgorithm` (RSA: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`; any other key: its one algorithm). Label `sig1`. Covered components are `"@method"` and `"@target-uri"`, plus `"content-digest"` (`sha-256`, RFC 9530) when there is a body and `"authorization"` when an access token is sent. Parameters are `created`, `nonce` (16 random octets), `keyid` (the thumbprint) and `tag="gnap"`. There is no `alg` parameter, because GNAP forbids it. The algorithm is the registered JWK's `alg`, a JWS name (RFC 9421 §3.3.7). That is how `ES512` and `PS256`, which have no RFC 9421 name, are named correctly. A registered RFC 9421 name (`ecdsa-p256-sha256`, `rsa-pss-sha512`, ...) is never written. |
| GNAP key proof `jwsd`: detached JWS in the `Detached-JWS` header (RFC 9635 §7.3.3) | same as `httpsig` | same as `httpsig` | same as `httpsig` | `keyProof: "jwsd"`. Header `alg`, `kid`, `typ` `gnap-binding-jwsd`, `htm`, `uri`, `created`, and `ath` (base64url SHA-256 of the access token) when one is sent; the payload is the base64url SHA-256 of the body. |
| GNAP key proof `jws`: the request body is a compact JWS (RFC 9635 §7.3.4, `application/jose`) | same as `httpsig` | same as `httpsig` | same as `httpsig` | `keyProof: "jws"`. Header as `jwsd` with `typ` `gnap-binding-jws`, and the payload is the JSON request. A request with no body is sent with the `Detached-JWS` header (RFC 9635 §7.3.4). `Client::call` sends a resource request's body as the JWS. `proof_headers` refuses a body under `jws`, because the proof replaces the body. |
| GNAP key proof `mtls`: the TLS 1.2+ client certificate handshake (RFC 9635 §7.3.1) | whatever OpenSSL negotiates for the key's type | — | a key with an X.509 certificate (not a composite); the certificate must be the key's public half | `keyProof: "mtls"` (the default when `certificate` is set; needs an https grant endpoint). The library signs no message itself: OpenSSL signs the handshake. |
| Self-signed client certificate (`create_self_signed`, C `iya_gnap_create_self_signed`) | `ecdsa-with-SHA256` | — | a new EC P-256 key; valid 3 years; `digitalSignature`, `CA:FALSE` | a helper for setting up `mtls`; nothing calls it unless the application does |

- **Interop:** `tests/outbound.cpp` signs every key proof with every algorithm above and checks each one with this library's verifier, over the bytes iya-sts verifies. With `OUTBOUND_ARTIFACTS=<dir>` it also writes them as sig-interop-vectors outbound artifacts. iya-sts's verifier (`tools/sts-verify.mjs`) accepts all 33 classical proofs. The 36 post-quantum ones are marked `known_defect` rcbj/iya-sts#2709. In product mode `ES256K` is refused, because secp256k1 is not an approved curve.
- The library makes no DPoP proofs, no `private_key_jwt` client assertions and no request objects (GNAP has none).
- The embedded Remote PEP (`pep` section) signs its own RFC 7523 assertion and DPoP proofs with its own `assertionKey`; that signing is done by [`iya-pep-c`](https://github.com/rcbj/iya-pep-c), not by this library (see [docs/remote-pep.md](docs/remote-pep.md)).

## Which library carries each algorithm

Every algorithm below has one row in `src/crypto_table.cpp`, the only place a provider is chosen. **standard** is a released, widely used library: [libjwt](https://github.com/benmcollins/libjwt) 3.8.0 (MPL-2.0), which verifies JWS (RSA PKCS#1 v1.5, ECDSA and EdDSA). **iya** is this library's own code on OpenSSL 3.5, kept for what no released libjwt carries yet: RSASSA-PSS, ML-DSA, SLH-DSA, the composites, the RFC 9864 name `Ed25519`, and every signature the library makes (libjwt 3.8.0 builds the protected header itself and cannot sign an HTTP message signature base, and this library signs headers and bases it builds: `jws`, `jwsd` and `httpsig` key proofs). Moving a row is a one-line change once the release in its last column exists and the vectors in `tests/vectors` pass on it; `crypto_table_tests TestEveryIyaRowNamesWhatItWaitsFor` prints that list.

The rules are this library's whichever provider runs: the key comes from the transmitter's or authorization server's JWKS by `kid`, never from the token; RSA keys of 2048 bits or more; `none` and HMAC are refused before any provider is asked, and so is `crit`; base64url segments are decoded strictly; and claims are checked by this library, never the provider. PSS (`PS256`, `PS384`, `PS512`) is verified by this library's code with salt length equal to the hash length. A compact token longer than 1 MiB is refused on every row, before either provider is asked; libjwt's own JSON limits (jansson's) apply in addition on the standard rows only, and this library's JSON parser reads the header and payload on both, refusing a member name that appears twice in one object.

| Algorithm | Use | Provider | Library | Moves to the standard library with |
|---|---|---|---|---|
| `RS256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `PS256` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS384` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS512` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `ES256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES256K` | JWS, verified | standard | libjwt 3.8.0 | — |
| `EdDSA` | JWS, verified | standard | libjwt 3.8.0 | — |
| `Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with the RFC 9864 fully-specified name Ed25519 |
| `ML-DSA-44` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-65` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-87` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `SLH-DSA-SHA2-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `SLH-DSA-SHAKE-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `ML-DSA-44-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-44-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-Ed448` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `RS256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `RS384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `RS512` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `PS256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `PS384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `PS512` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES512` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES256K` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `EdDSA` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-44` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-87` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `SLH-DSA-SHA2-128s` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `SLH-DSA-SHAKE-128s` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-44-ES256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65-ES256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65-ES384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-87-ES384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-44-Ed25519` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65-Ed25519` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-87-Ed448` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |

## Encryption algorithms

This library performs no encryption or decryption: GNAP and the Shared Signals stream carry signed JSON only, and a JWE (five-part token) is refused as "not a compact JWS". TLS (1.2 or later, through OpenSSL in `src/http.cpp`) is the transport's, not a library feature.

**Other cryptography:** interaction finish hash `sha-256` (RFC 9635 §4.2.3; `hashMethod` accepts only `sha-256`, compared in constant time); `Content-Digest` `sha-256`; `ath` SHA-256; key `kid` = RFC 7638 JWK thumbprint (SHA-256); `mtls` certificate thumbprint SHA-256 of the DER; client nonces (24 octets) and HTTP signature nonces (16 octets) from OpenSSL `RAND_bytes`.

# Outbound test fixtures

`rsa-1024-test-key.pem` is a TEST key made with the openssl CLI for this repository. It is too small on purpose: `tests/outbound.cpp` checks that a 1024-bit RSA client key is refused. Never use it for anything else.

# `docker build --target test .` runs the suite in this image, then the same
# suite built with ThreadSanitizer (tests/tsan.sh). TSAN=required (CI) fails
# the build where TSan cannot run; the default skips it out loud.
# The demo image below does not run it.
FROM debian:trixie AS deps
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev libjansson-dev ca-certificates curl xz-utils && rm -rf /var/lib/apt/lists/*
# libjwt 3.8.0, the standard JOSE library (src/crypto_table.cpp), built from its
# release archive checked against a pinned SHA-256 sum (trixie packages 1.17).
# The script is the one a consumer without such a package runs too.
COPY scripts/build-crypto-deps.sh /tmp/build-crypto-deps.sh
RUN sh /tmp/build-crypto-deps.sh /usr/local && rm /tmp/build-crypto-deps.sh

FROM deps AS test
ARG TSAN=auto
# python3 and openssl run scripts/trust_chain.py in tests/trust.cpp.
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev libjansson-dev ca-certificates git python3 openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Only what the build and the suite read, so a new trust chain in demo/ does not
# rebuild or retest anything.
COPY CMakeLists.txt VERSION ./
COPY cmake cmake
COPY include include
COPY src src
COPY tests tests
COPY scripts scripts
# With the embedded PEP (IYA_GNAP_PEP=ON, the default): every PEP test runs and none skips.
RUN cmake -S . -B build -DIYA_GNAP_PEP=ON && cmake --build build && ctest --test-dir build --output-on-failure
# Without it: iya-pep-c is never fetched, the rest of the suite still passes, and a
# pep section is refused at load (TestAPepSectionIsRefusedWithoutThePep).
RUN cmake -S . -B build-nopep -DIYA_GNAP_PEP=OFF \
    && cmake --build build-nopep \
    && ctest --test-dir build-nopep --output-on-failure \
    && test ! -e build-nopep/_deps/iya_pep-src \
    && ! nm -C build-nopep/libiya_gnap.a | grep -q 'iya::pep::' \
    && grep -q '#define IYA_GNAP_HAS_PEP 0' build-nopep/generated/include/iya/gnap_features.h
# The installed package, static and shared, consumed through find_package.
RUN sh tests/package/check.sh iya_gnap iya_gnap IYA_GNAP
# The suite again, built with ThreadSanitizer, with the embedded PEP.
RUN cmake -S . -B /tmp/build-tsan -DIYA_GNAP_PEP=ON -DCMAKE_BUILD_TYPE=Debug \
      "-DCMAKE_C_FLAGS=-fsanitize=thread -g -O1" "-DCMAKE_CXX_FLAGS=-fsanitize=thread -g -O1" \
      -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread -DCMAKE_SHARED_LINKER_FLAGS=-fsanitize=thread \
    && cmake --build /tmp/build-tsan -j \
    && TSAN=$TSAN sh tests/tsan.sh /tmp/build-tsan

FROM deps AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev libjansson-dev ca-certificates git && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt VERSION ./
COPY cmake cmake
COPY include include
COPY src src
COPY tests tests
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DIYA_GNAP_PEP=ON && cmake --build build --target gnap-demo

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates libssl3 libjansson4 && rm -rf /var/lib/apt/lists/*
COPY --from=deps /usr/local/lib/libjwt.so* /usr/local/lib/
RUN ldconfig
WORKDIR /app
COPY --from=build /src/build/gnap-demo /app/gnap-demo
COPY scripts scripts
# demo/ comes after the build. .dockerignore admits one file of demo/generated:
# idp-ca.pem, the iya-sts listener CA trust chain scripts/configure_iya_sts.py
# writes where tlsCa names it. When it exists, this COPY puts it at
# /app/demo/generated/idp-ca.pem, so the image trusts that iya-sts with no bind
# mount and no fetch; rebuild after running the install script against a
# different iya-sts. When it does not (a fresh clone, CI), the directory COPY
# still succeeds; naming the file, or a glob that matches nothing, would fail
# the build. The client key and certificate never enter the image.
COPY demo demo
EXPOSE 3000
ENV PORT=3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s \
  CMD python3 -c "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:${PORT}/healthz').read()==b'ok'" || exit 1
# Refresh the chain from the authorization server at start (a development
# iya-sts makes a new CA when it restarts), unless TLS_CA_REFRESH=0. A failed
# refresh keeps the chain from the build.
CMD ["sh", "-c", "if [ \"${TLS_CA_REFRESH:-1}\" != \"0\" ]; then python3 scripts/trust_chain.py --config \"${GNAP_CONFIG:-demo/gnap.json}\" || true; fi; exec /app/gnap-demo"]

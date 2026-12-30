#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
#
# Builds the standard cryptography library this library uses
# (src/crypto_table.cpp) into a prefix, from its release archive, checked
# against a SHA-256 sum before anything is unpacked:
#
#   libjwt 3.8.0 (MPL-2.0)  JWS and JWE
#
#   sh scripts/build-crypto-deps.sh [prefix]     (default /usr/local)
#
# OPENSSL_PREFIX=<dir> builds against the OpenSSL installed in <dir> instead
# of the system's, so that this library, these dependencies and the
# application link one OpenSSL. A Conan build sets it to the package folder
# of the openssl/[>=3.5 <4] requirement the recipe resolves
# (`conan cache path openssl/<version>:<package_id>`). libjwt then carries
# an rpath to that OpenSSL's library directory. The application that links
# it needs its own rpath, or LD_LIBRARY_PATH (DYLD_LIBRARY_PATH on macOS), to
# find the same OpenSSL.
#
# then let CMake find it: PKG_CONFIG_PATH=<prefix>/lib/pkgconfig. The
# Dockerfile runs this script; a distribution that packages libjwt >= 3.8.0
# needs nothing from it. It needs a C compiler, cmake, make, pkg-config,
# curl, xz, and the OpenSSL (>= 3.5) and jansson development files.
#
# The sum is the one GitHub publishes for the v3.8.0 release asset.
set -eu
PREFIX="${1:-/usr/local}"
LIBJWT_VERSION=3.8.0
LIBJWT_SHA256=47997a95451017efc17fe7ae1b348fc1afda125eb228bbb6d1c2ee8248ec8c28
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)}"
# sha256sum on Linux, shasum on macOS; both read the same check line.
if command -v sha256sum >/dev/null 2>&1; then SHA256SUM="sha256sum"; else SHA256SUM="shasum -a 256"; fi
OPENSSL_CMAKE=""
OPENSSL_RPATH=""
if [ -n "${OPENSSL_PREFIX:-}" ]; then
  case "$OPENSSL_PREFIX" in
    *[[:space:]]*) echo "build-crypto-deps.sh: OPENSSL_PREFIX must not contain white space" >&2; exit 1 ;;
  esac
  [ -d "$OPENSSL_PREFIX/include/openssl" ] || { echo "build-crypto-deps.sh: no OpenSSL headers in $OPENSSL_PREFIX" >&2; exit 1; }
  OPENSSL_CMAKE="-DOPENSSL_ROOT_DIR=$OPENSSL_PREFIX"
  # libjwt finds this OpenSSL at run time through its own rpath,
  # so it needs no LD_LIBRARY_PATH or DYLD_LIBRARY_PATH. That rpath is its
  # alone: the application that links it needs its own (see the header).
  OPENSSL_LIBDIR="$OPENSSL_PREFIX/lib"
  [ -d "$OPENSSL_PREFIX/lib64" ] && OPENSSL_LIBDIR="$OPENSSL_PREFIX/lib64"
  OPENSSL_RPATH="-DCMAKE_INSTALL_RPATH=$OPENSSL_LIBDIR"
  LDFLAGS="-Wl,-rpath,$OPENSSL_LIBDIR${LDFLAGS:+ $LDFLAGS}"
  export LDFLAGS
  PKG_CONFIG_PATH="$OPENSSL_PREFIX/lib/pkgconfig:$OPENSSL_PREFIX/lib64/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
  export PKG_CONFIG_PATH
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
curl -fsSLo libjwt.tar.xz "https://github.com/benmcollins/libjwt/releases/download/v${LIBJWT_VERSION}/libjwt-${LIBJWT_VERSION}.tar.xz"
echo "${LIBJWT_SHA256}  libjwt.tar.xz" | $SHA256SUM -c -
mkdir libjwt
tar -xJf libjwt.tar.xz -C libjwt --strip-components=1
# libjwt's own ML-DSA support is experimental and stays off: ML-DSA is this
# library's own code until it is not (src/crypto_table.cpp).
cmake -S libjwt -B libjwt/build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DWITH_OPENSSL=ON -DWITH_GNUTLS=OFF -DWITH_MBEDTLS=OFF -DWITH_LIBCURL=OFF -DWITH_TESTS=OFF -DWITH_ML_DSA=OFF \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON ${OPENSSL_CMAKE:+"$OPENSSL_CMAKE"} ${OPENSSL_RPATH:+"$OPENSSL_RPATH"}
cmake --build libjwt/build -j "$JOBS"
cmake --install libjwt/build
if command -v ldconfig >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then ldconfig; fi
PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" pkg-config --atleast-version="$LIBJWT_VERSION" libjwt

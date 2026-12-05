#!/bin/sh
# Build the published Suite B configuration and run the P-256 key-exchange tests.
# The tests are expected to fail until that configuration negotiates only
# secp384r1 and TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
BUILD=${BUILD_DIR:-/tmp/mbedtls-suiteb-p256-kx}

cd "$ROOT"
git submodule update --init --recursive

python3 -m pip install --user 'jsonschema>=3.2.0' 'Jinja2>=2.10.3'

cmake \
    -DMBEDTLS_CONFIG_FILE="${ROOT}/configs/config-suite-b.h" \
    -DTF_PSA_CRYPTO_CONFIG_FILE="${ROOT}/configs/crypto-config-suite-b.h" \
    -DENABLE_PROGRAMS=OFF \
    -DENABLE_TESTING=OFF \
    -DCMAKE_BUILD_TYPE=Release \
    -B "$BUILD" \
    -S "$ROOT"
cmake --build "$BUILD" -j"$(nproc)"

cc -std=c99 -Wall -Wextra -O2 \
    -DMBEDTLS_CONFIG_FILE="\"${ROOT}/configs/config-suite-b.h\"" \
    -DTF_PSA_CRYPTO_CONFIG_FILE="\"${ROOT}/configs/crypto-config-suite-b.h\"" \
    -I"${ROOT}/include" \
    -I"${ROOT}/tf-psa-crypto/include" \
    -I"${ROOT}/tf-psa-crypto/drivers/builtin/include" \
    -I"${BUILD}/tf-psa-crypto/include" \
    -I"${BUILD}/library" \
    -o "${BUILD}/suite-b-p256-kx" \
    "${ROOT}/tests/suite-b-p256-kx.c" \
    -Wl,--start-group \
    "${BUILD}/library/libmbedtls.a" \
    "${BUILD}/library/libmbedx509.a" \
    "${BUILD}/tf-psa-crypto/core/libtfpsacrypto.a" \
    -Wl,--end-group

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
openssl ecparam -name secp384r1 -genkey -noout -out "$TMP/key.pem"
openssl req -new -x509 -key "$TMP/key.pem" -sha384 -days 1 \
    -subj "/CN=localhost" -out "$TMP/cert.pem"

"${BUILD}/suite-b-p256-kx" "$TMP/cert.pem" "$TMP/key.pem"

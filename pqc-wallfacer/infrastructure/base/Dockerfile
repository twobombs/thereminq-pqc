# syntax=docker/dockerfile:1.7
# wallfacer/base — shared root for every Wallfacer image.
# Debian 13 (trixie) ships OpenSSL 3.5, which carries ML-KEM, ML-DSA and SLH-DSA natively (PKI-01).
# Pin the base by digest in .env (DEBIAN_IMAGE=debian:trixie-slim@sha256:...) before production builds.
ARG DEBIAN_IMAGE=debian:trixie-slim
ARG ENABLE_OQS_PROVIDER=0
ARG LIBOQS_REF=0.16.0
ARG OQS_PROVIDER_REF=0.12.0

FROM ${DEBIAN_IMAGE} AS oqs-stage
ARG ENABLE_OQS_PROVIDER
ARG LIBOQS_REF
ARG OQS_PROVIDER_REF
ENV DEBIAN_FRONTEND=noninteractive
RUN mkdir -p /out/ossl-modules \
 && if [ "${ENABLE_OQS_PROVIDER}" = "1" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends \
           ca-certificates git build-essential cmake ninja-build libssl-dev \
      && git clone --depth 1 --branch "${LIBOQS_REF}" https://github.com/open-quantum-safe/liboqs.git /src/liboqs \
      && cmake -S /src/liboqs -B /src/liboqs/build -GNinja \
           -DCMAKE_BUILD_TYPE=Release \
           -DCMAKE_INSTALL_PREFIX=/opt/liboqs \
           -DBUILD_SHARED_LIBS=OFF \
           -DOQS_USE_OPENSSL=ON \
           -DOQS_DIST_BUILD=ON \
      && cmake --build /src/liboqs/build --target install \
      && git clone --depth 1 --branch "${OQS_PROVIDER_REF}" https://github.com/open-quantum-safe/oqs-provider.git /src/oqs-provider \
      && liboqs_DIR=/opt/liboqs/lib/cmake/liboqs cmake -S /src/oqs-provider -B /src/oqs-provider/build -GNinja \
           -DCMAKE_BUILD_TYPE=Release \
      && cmake --build /src/oqs-provider/build \
      && cp /src/oqs-provider/build/lib/oqsprovider.so /out/ossl-modules/oqsprovider.so; \
    fi

FROM ${DEBIAN_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssl ca-certificates coreutils findutils tini \
 && rm -rf /var/lib/apt/lists/*

COPY --from=oqs-stage /out/ossl-modules/ /tmp/oqs-modules/
RUN set -eu; \
    moddir="$(openssl version -m | sed -n 's/^MODULESDIR: "\(.*\)"/\1/p')"; \
    if [ -f /tmp/oqs-modules/oqsprovider.so ]; then \
      install -D -m 0644 /tmp/oqs-modules/oqsprovider.so "$moddir/oqsprovider.so"; \
    fi; \
    rm -rf /tmp/oqs-modules

# PKI-01 + Rev 2: refuse to build on anything older than OpenSSL 3.5, or without native
# SLH-DSA-SHA2-256s (FIPS 205), ML-DSA-87 (FIPS 204), and ML-KEM-1024 (FIPS 203).
RUN set -eu; \
    v="$(openssl version | awk '{print $2}')"; \
    major="${v%%.*}"; rest="${v#*.}"; minor="${rest%%.*}"; \
    if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then \
      echo "wallfacer/base: OpenSSL $v is older than 3.5" >&2; exit 1; \
    fi; \
    env -u OPENSSL_CONF -u OPENSSL_MODULES openssl list -provider default -signature-algorithms | grep -q 'SLH-DSA-SHA2-256s'; \
    env -u OPENSSL_CONF -u OPENSSL_MODULES openssl list -provider default -signature-algorithms | grep -q 'ML-DSA-87'; \
    env -u OPENSSL_CONF -u OPENSSL_MODULES openssl list -provider default -kem-algorithms | grep -q 'ML-KEM-1024'; \
    echo "wallfacer/base: OpenSSL $v with native SLH-DSA-SHA2-256s, ML-DSA-87, and ML-KEM-1024"

# PKI-05 + Rev 2: TLS 1.3 only, ML-KEM-1024 (k=4) default; optional provider-gated FrodoKEM-1344 / HQC profile staged.
COPY openssl-wallfacer.cnf /etc/ssl/openssl-wallfacer.cnf
COPY openssl-wallfacer-frodokem.cnf /etc/ssl/openssl-wallfacer-frodokem.cnf
ENV OPENSSL_CONF=/etc/ssl/openssl-wallfacer.cnf

# PRV-05 + Rev 2: fail-closed dual-family wf-verify v2 and enclave TLS policy selector.
COPY wf-verify wf-tls-policy /usr/local/bin/

RUN chmod 0755 /usr/local/bin/wf-verify /usr/local/bin/wf-tls-policy \
 && groupadd -g 10001 wf \
 && useradd -u 10001 -g wf -M -d /nonexistent -s /usr/sbin/nologin wf

USER wf
ENTRYPOINT ["/usr/bin/tini", "--"]


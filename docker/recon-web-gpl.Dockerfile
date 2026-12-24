# Pinned GPL web recon tool image (sqlmap) built lazily inside dind by the
# sandbox manager. Base image is digest-pinned; the sqlmap source archive is
# pinned by release tag + SHA-256 verified at build time.
#
# Included tool and verified license:
#   - sqlmap 1.10 (sqlmapproject/sqlmap, GPL-2.0; internal-only, not redistributed)
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG SQLMAP_VERSION=1.10
ARG SQLMAP_SHA256=aea3bf921d9a2466bc0e33cf43bc941f527eabf7981ec1de104220def3a1cba4

LABEL org.opencontainers.image.title="pwnix-tools-web-gpl" \
      org.opencontainers.image.description="Pinned GPL web recon CLI tool (sqlmap, detection-only fixed flags)" \
      org.opencontainers.image.version="sqlmap=${SQLMAP_VERSION}" \
      org.opencontainers.image.licenses="GPL-2.0" \
      org.pwnix.license-notes="sqlmap GPL-2.0 internal-only not redistributed; detection-only fixed flags" \
      org.opencontainers.image.source="https://github.com/sqlmapproject/sqlmap"

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      python3=3.12.16-r0; \
    cd /tmp; \
    wget -qO sqlmap.tar.gz "https://github.com/sqlmapproject/sqlmap/archive/refs/tags/${SQLMAP_VERSION}.tar.gz"; \
    echo "${SQLMAP_SHA256}  sqlmap.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/sqlmap; tar -xzf sqlmap.tar.gz -C /opt/sqlmap --strip-components=1; \
    printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap; \
    chmod 0755 /usr/local/bin/sqlmap; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work/out /tmp/cache /tmp/config /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /tmp/config /home/rt /opt/sqlmap; \
    chmod 1777 /tmp; \
    python3 --version; \
    sqlmap --version; \
    sqlmap --help >/dev/null

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache XDG_CONFIG_HOME=/tmp/config
USER 65532:65532

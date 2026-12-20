# Pinned lab MITM capture image (pwnix-mitm:local) built lazily inside dind
# by the sandbox manager. The image runs mitmproxy on an isolated lab network
# only: no host networking, no host mounts, no Docker socket, no operator
# environment and no direct host egress. The scope allowlist, per-engagement CA
# fingerprint verification, bounded HAR/JSONL/WebSocket capture and gRPC
# metadata-only handling are enforced by the baked read-only addon.py.
#
# Pin verification (2026-12-20):
#   - Base image: python:3.12-slim-bookworm
#     Docker Hub OCI index digest:
#     sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
#   - Package: mitmproxy 12.3.2 (MIT)
#     PyPI wheel mitmproxy-12.3.2-py3-none-any.whl sha256:
#     96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291
#   - addon.py sha256:
#     sha256:7b4a8b7e957f96fa858cbea8e6609fe173520a9beeff0650c4b2e86b62b01017
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

LABEL org.opencontainers.image.title="pwnix-mitm" \
      org.opencontainers.image.description="Pinned mitmproxy 12.3.2 scoped lab MITM capture image (metadata-only gRPC, bounded HTTP/WS)" \
      org.opencontainers.image.version="mitmproxy=12.3.2" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.mitm.tool="mitm" \
      org.pwnix.mitm.version="12.3.2" \
      org.pwnix.mitm.wheel_sha256="96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291" \
      org.pwnix.mitm.base_digest="sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2" \
      org.pwnix.mitm.addon_sha256="sha256:7b4a8b7e957f96fa858cbea8e6609fe173520a9beeff0650c4b2e86b62b01017"

ARG MITMPROXY_VERSION=12.3.2
ARG MITMPROXY_WHEEL_SHA256=96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates passwd; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

# Download the exact mitmproxy wheel, verify its SHA-256 digest, install it and
# verify the pinned CLI version reports 12.3.2. No dynamic package resolution
# for the mitmproxy wheel itself; dependencies are installed from the pinned
# base image's Python index at build time.
RUN set -eu; \
    work="$(mktemp -d)"; \
    trap 'rm -rf "$work"' EXIT; \
    pip download --no-deps --dest "$work" "mitmproxy==${MITMPROXY_VERSION}"; \
    wheel="$work/mitmproxy-${MITMPROXY_VERSION}-py3-none-any.whl"; \
    test -s "$wheel"; \
    echo "${MITMPROXY_WHEEL_SHA256}  $wheel" | sha256sum -c -; \
    pip install --no-cache-dir "$wheel"; \
    mitmdump --version | grep -F "${MITMPROXY_VERSION}"; \
    rm -rf "$work"

# Minimal non-root runtime matching the sandbox hardened uid/gid 65532.
# addon.py is baked read-only (0444); capture output stays under /work/out.
RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /opt/pwnix/mitm /etc/pwnix-mitm /work/out/mitm /tmp/pwnix-mitm-conf /tmp/pwnix-mitm-ca; \
    chown -R 65532:65532 /work/out /tmp/pwnix-mitm-conf /tmp/pwnix-mitm-ca; \
    chmod 0555 /opt/pwnix/mitm /etc/pwnix-mitm; \
    chmod 0755 /work /work/out /work/out/mitm /tmp/pwnix-mitm-conf /tmp/pwnix-mitm-ca; \
    chmod 1777 /tmp; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache

COPY addon.py /opt/pwnix/mitm/addon.py
RUN chmod 0444 /opt/pwnix/mitm/addon.py

WORKDIR /work/out
USER 65532:65532

ENTRYPOINT ["mitmdump", "--quiet", "--listen-host", "0.0.0.0", "--listen-port", "8080", "--set", "confdir=/tmp/pwnix-mitm-conf", "--set", "cadir=/tmp/pwnix-mitm-ca", "--scripts", "/opt/pwnix/mitm/addon.py"]

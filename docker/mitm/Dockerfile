# Pinned lab MITM capture image (pwnix-mitm:local) built lazily inside dind
# by the sandbox manager. The image runs mitmproxy on an isolated lab network
# only: no host networking, no host mounts, no Docker socket, no operator
# environment and no direct host egress. The scope allowlist (aligned with the
# Go scope.Matcher semantics), per-engagement CA fingerprint verification,
# bounded HAR/JSONL/WebSocket capture, metadata-only gRPC handling and atomic
# bounded output are enforced by the baked read-only addon.py. Raw capture is
# staged as untrusted bounded data with no operator secrets and is sanitized /
# handed to encrypted evidence storage before report use.
#
# Pin verification (2026-12-20):
#   - Base image: python:3.12-slim-bookworm
#     Docker Hub OCI index digest:
#     sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
#   - Package: mitmproxy 12.3.2 (MIT)
#     PyPI wheel mitmproxy-12.3.2-py3-none-any.whl sha256:
#     96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291
#   - addon.py sha256:
#     sha256:da33e17d6d088ec3b44215f284859e4ccb66e4a0632737ce8f77f94a8d007e1d
#   - Limitation (documented truthfully): the mitmproxy wheel and addon are
#     SHA-256 pinned and the base image is digest pinned, but transitive Python
#     dependencies resolved by pip and the ca-certificates/passwd apt packages
#     are installed from the pinned base image's configured indexes at build
#     time and are not individually hash-pinned in this Dockerfile.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

LABEL org.opencontainers.image.title="pwnix-mitm" \
      org.opencontainers.image.description="Pinned mitmproxy 12.3.2 scoped lab MITM capture image (metadata-only gRPC, bounded HTTP/WS)" \
      org.opencontainers.image.version="mitmproxy=12.3.2" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.mitm.tool="mitm" \
      org.pwnix.mitm.image="mitm" \
      org.pwnix.mitm.version="12.3.2" \
      org.pwnix.mitm.wheel_sha256="96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291" \
      org.pwnix.mitm.base_digest="sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2" \
      org.pwnix.mitm.addon_sha256="sha256:da33e17d6d088ec3b44215f284859e4ccb66e4a0632737ce8f77f94a8d007e1d" \
      org.pwnix.mitm.dockerfile_sha256="sha256:3ddf2fa67f41c62ae3a1c561e5105a908e277609f4082d57fba5f9b1e9855214"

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
# verify the pinned CLI version reports 12.3.2. Transitive Python dependencies
# are resolved from the pinned base image index at build time (documented
# limitation above); the mitmproxy wheel itself is hash verified.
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
    mkdir -p /opt/pwnix/mitm /etc/pwnix-mitm /work/out/mitm /work/pwnix-mitm/conf /work/pwnix-mitm/ca; \
    chown -R 65532:65532 /work/out /work/pwnix-mitm; \
    chmod 0555 /opt/pwnix/mitm /etc/pwnix-mitm; \
    chmod 0755 /work /work/out /work/out/mitm /work/pwnix-mitm; \
    chmod 0750 /work/pwnix-mitm/conf; \
    chmod 0700 /work/pwnix-mitm/ca; \
    chmod 1777 /tmp; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache

COPY addon.py /opt/pwnix/mitm/addon.py
RUN chmod 0444 /opt/pwnix/mitm/addon.py

WORKDIR /work/out
USER 65532:65532

# The sandbox runtime overrides Cmd with the same fixed argv shape using the
# per-engagement CA directory injected under /work. body_size_limit and
# stream_large_bodies bound buffered request/response bodies before the addon
# reads them.
ENTRYPOINT ["mitmdump"]
CMD ["--quiet", "--listen-host", "0.0.0.0", "--listen-port", "8080", "--set", "confdir=/work/pwnix-mitm/conf", "--set", "cadir=/work/pwnix-mitm/ca", "--set", "body_size_limit=32768", "--set", "stream_large_bodies=32768", "--scripts", "/opt/pwnix/mitm/addon.py"]

# Pinned Phase 3 Sliver C2 server service image built lazily inside dind by
# the sandbox manager. The base image and release binary are digest/checksum
# pinned and verified at build time.
#
# Included tool and verified license:
#   - Sliver 1.6.0 (BishopFox/sliver, GPL-3.0; internal-only, not
#     redistributed; LICENSE copied into the image)
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ARG SLIVER_VERSION=1.6.0
ARG SLIVER_LINUX_AMD64_SHA256=1fcc81e36387421ffe639e1059c6a07f31de434635a431131e7bc984b41d7b6a
ARG SLIVER_LINUX_ARM64_SHA256=49edeff25ccdb71533af194294e6ce5e4ec167ccf1d688ef9e586555cae0d724
ARG SLIVER_LICENSE_SHA256=8b1ba204bb69a0ade2bfcf65ef294a920f6bb361b317dba43c7ef29d96332b9b

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0 wget=1.25.0-r1; \
    mkdir -p /out/bin /out/licenses /tmp/dl; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) sliver_arch="amd64"; sliver_sha="${SLIVER_LINUX_AMD64_SHA256}" ;; \
      aarch64) sliver_arch="arm64"; sliver_sha="${SLIVER_LINUX_ARM64_SHA256}" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/dl/sliver-server "https://github.com/BishopFox/sliver/releases/download/v${SLIVER_VERSION}/sliver-server_linux-${sliver_arch}"; \
    echo "${sliver_sha}  /tmp/dl/sliver-server" | sha256sum -c -; \
    install -m 0755 /tmp/dl/sliver-server /out/bin/sliver-server; \
    wget -qO /out/licenses/sliver-LICENSE.txt "https://raw.githubusercontent.com/BishopFox/sliver/v${SLIVER_VERSION}/LICENSE"; \
    echo "${SLIVER_LICENSE_SHA256}  /out/licenses/sliver-LICENSE.txt" | sha256sum -c -; \
    chmod 0644 /out/licenses/sliver-LICENSE.txt; \
    rm -rf /tmp/dl; \
    /out/bin/sliver-server version | grep -q "${SLIVER_VERSION}"

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS final

ARG SLIVER_VERSION=1.6.0

LABEL org.opencontainers.image.title="pwnix-lab-sliver" \
      org.opencontainers.image.description="Pinned Sliver C2 server (GPL-3.0 internal-only, not redistributed)" \
      org.opencontainers.image.version="sliver=${SLIVER_VERSION}" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.pwnix.license-notes="Sliver GPL-3.0 (BishopFox/sliver LICENSE) internal-only, not redistributed by default" \
      org.opencontainers.image.source="https://github.com/BishopFox/sliver"

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0; \
    addgroup -g 65532 rt; \
    adduser -D -u 65532 -G rt -H -h /tmp -s /sbin/nologin rt; \
    mkdir -p /work /usr/share/licenses/pwnix-lab-sliver; \
    chown -R 65532:65532 /work; \
    chmod 0755 /work; \
    chmod 1777 /tmp

COPY --from=builder /out/bin/sliver-server /usr/local/bin/sliver-server
COPY --from=builder /out/licenses/ /usr/share/licenses/pwnix-lab-sliver/

RUN set -eux; \
    chmod 0755 /usr/local/bin/sliver-server; \
    chmod -R a+rX /usr/share/licenses/pwnix-lab-sliver; \
    sliver-server version | grep -q "${SLIVER_VERSION}"; \
    rm -rf /work/.sliver

WORKDIR /work
ENV HOME=/tmp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sliver-server"]
CMD ["daemon"]

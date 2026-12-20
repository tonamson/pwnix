# Pinned Phase 3 pivot tooling image (chisel + ligolo-ng) built lazily inside
# dind by the sandbox manager. The base image is digest-pinned; every release
# archive and license file is verified with a pinned SHA-256 at build time.
#
# Included tools and verified licenses:
#   - chisel 1.10.1 (jpillora/chisel, MIT)
#   - ligolo-ng 0.9.3 (nicocha30/ligolo-ng, GPL-3.0; internal-only, not
#     redistributed). No host TUN device, host network or privileged mode is
#     configured in this image; the ligolo-ng descriptor requires a privileged
#     network/TUN and fails closed in the M7 baseline.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ARG CHISEL_VERSION=1.10.1
ARG CHISEL_LICENSE_SHA256=445b61eeea1445c155ad63e1c47b1abfa80a922f2f133577f19c12bf9582c0ff
ARG LIGOLO_VERSION=0.9.3
ARG LIGOLO_LICENSE_SHA256=3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986
ARG LIGOLO_PROXY_LINUX_AMD64_SHA256=751ba2694dc001ad4c3ea5fba8445cb5c5cc54638f592cf7d073d6aefa8a2a9a
ARG LIGOLO_PROXY_LINUX_ARM64_SHA256=01a5971507d78072b3b1a204bdd80218e547a75e3d5372d1f23bbd12e9e0f6c8
ARG LIGOLO_AGENT_LINUX_AMD64_SHA256=4d764f993075582784005a3abf51f281cdb87a774cb3a794672d09af9481c4b6
ARG LIGOLO_AGENT_LINUX_ARM64_SHA256=a11cb8d26d97e89626e314799088cd5bbd67844dac990bfa5ad5ee01b9efe682

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0 tar=1.35-r3 wget=1.25.0-r1; \
    mkdir -p /out/bin /out/licenses /tmp/dl; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) \
        chisel_arch="amd64"; \
        chisel_sha="0525aa3c5d457f2a4075e66221d5125d434bedf15006d3271c213f5cd6ff2230"; \
        ligolo_arch="amd64"; \
        proxy_sha="${LIGOLO_PROXY_LINUX_AMD64_SHA256}"; \
        agent_sha="${LIGOLO_AGENT_LINUX_AMD64_SHA256}"; \
        ;; \
      aarch64) \
        chisel_arch="arm64"; \
        chisel_sha="f55beb68fb99b69903df1adcff4197fbfdb82cb0ee596848c0f055dc219da983"; \
        ligolo_arch="arm64"; \
        proxy_sha="${LIGOLO_PROXY_LINUX_ARM64_SHA256}"; \
        agent_sha="${LIGOLO_AGENT_LINUX_ARM64_SHA256}"; \
        ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/dl/chisel.gz "https://github.com/jpillora/chisel/releases/download/v${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_linux_${chisel_arch}.gz"; \
    echo "${chisel_sha}  /tmp/dl/chisel.gz" | sha256sum -c -; \
    gzip -dc /tmp/dl/chisel.gz > /out/bin/chisel; \
    chmod 0755 /out/bin/chisel; \
    wget -qO /tmp/dl/ligolo-proxy.tar.gz "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_VERSION}/ligolo-ng_proxy_${LIGOLO_VERSION}_linux_${ligolo_arch}.tar.gz"; \
    echo "${proxy_sha}  /tmp/dl/ligolo-proxy.tar.gz" | sha256sum -c -; \
    mkdir -p /tmp/dl/ligolo-proxy /tmp/dl/ligolo-agent; \
    tar -xzf /tmp/dl/ligolo-proxy.tar.gz -C /tmp/dl/ligolo-proxy; \
    install -m 0755 /tmp/dl/ligolo-proxy/proxy /out/bin/ligolo-proxy; \
    wget -qO /tmp/dl/ligolo-agent.tar.gz "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_VERSION}/ligolo-ng_agent_${LIGOLO_VERSION}_linux_${ligolo_arch}.tar.gz"; \
    echo "${agent_sha}  /tmp/dl/ligolo-agent.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/dl/ligolo-agent.tar.gz -C /tmp/dl/ligolo-agent; \
    install -m 0755 /tmp/dl/ligolo-agent/agent /out/bin/ligolo-agent; \
    wget -qO /out/licenses/chisel-LICENSE.txt "https://raw.githubusercontent.com/jpillora/chisel/v${CHISEL_VERSION}/LICENSE"; \
    echo "${CHISEL_LICENSE_SHA256}  /out/licenses/chisel-LICENSE.txt" | sha256sum -c -; \
    wget -qO /out/licenses/ligolo-ng-LICENSE.txt "https://raw.githubusercontent.com/nicocha30/ligolo-ng/v${LIGOLO_VERSION}/LICENSE"; \
    echo "${LIGOLO_LICENSE_SHA256}  /out/licenses/ligolo-ng-LICENSE.txt" | sha256sum -c -; \
    chmod 0644 /out/licenses/*; \
    rm -rf /tmp/dl; \
    cd /tmp; \
    /out/bin/chisel --version | grep -qx "${CHISEL_VERSION}"; \
    /out/bin/ligolo-proxy --version 2>&1 | grep -q "Ligolo-ng ${LIGOLO_VERSION}"; \
    /out/bin/ligolo-agent --version 2>&1 | grep -q "Ligolo-ng ${LIGOLO_VERSION}"; \
    rm -f /tmp/ligolo-ng.yaml

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS final

ARG CHISEL_VERSION=1.10.1
ARG LIGOLO_VERSION=0.9.3

LABEL org.opencontainers.image.title="pwnix-lab-pivot" \
      org.opencontainers.image.description="Pinned Phase 3 pivot tooling (chisel MIT, ligolo-ng GPL-3.0 internal-only; no TUN/privileged baseline)" \
      org.opencontainers.image.version="chisel=${CHISEL_VERSION},ligolo-ng=${LIGOLO_VERSION}" \
      org.opencontainers.image.licenses="MIT,GPL-3.0" \
      org.pwnix.license-notes="chisel MIT (jpillora/chisel LICENSE); ligolo-ng GPL-3.0 (nicocha30/ligolo-ng LICENSE) internal-only, not redistributed; no host TUN/privileged baseline for ligolo-ng" \
      org.opencontainers.image.source="https://github.com/jpillora/chisel,https://github.com/nicocha30/ligolo-ng"

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0; \
    addgroup -g 65532 rt; \
    adduser -D -u 65532 -G rt -H -h /tmp -s /sbin/nologin rt; \
    mkdir -p /work /work/out /usr/share/licenses/pwnix-lab-pivot; \
    chown -R 65532:65532 /work; \
    chmod 0755 /work; \
    chmod 1777 /tmp

COPY --from=builder /out/bin/chisel /usr/local/bin/chisel
COPY --from=builder /out/bin/ligolo-proxy /usr/local/bin/ligolo-proxy
COPY --from=builder /out/bin/ligolo-agent /usr/local/bin/ligolo-agent
COPY --from=builder /out/licenses/ /usr/share/licenses/pwnix-lab-pivot/

RUN set -eux; \
    chmod 0755 /usr/local/bin/chisel /usr/local/bin/ligolo-proxy /usr/local/bin/ligolo-agent; \
    chmod -R a+rX /usr/share/licenses/pwnix-lab-pivot; \
    cd /tmp; \
    chisel --version | grep -qx "${CHISEL_VERSION}"; \
    ligolo-proxy --version 2>&1 | grep -q "Ligolo-ng ${LIGOLO_VERSION}"; \
    ligolo-agent --version 2>&1 | grep -q "Ligolo-ng ${LIGOLO_VERSION}"; \
    rm -f /tmp/ligolo-ng.yaml

WORKDIR /work
ENV HOME=/work
USER 65532:65532
CMD ["/bin/sh", "-c", "while :; do sleep 3600; done"]

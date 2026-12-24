# Pinned offline PCAP analysis image (tshark) built lazily inside dind by the
# sandbox manager. Base image is digest-pinned; the Alpine package is pinned to
# the verified version resolved from the pinned base repository on 2026-12-25.
#
# Included tool and verified license:
#   - tshark 4.4.7-r0 (wireshark, GPL-2.0-or-later; internal-only, not
#     redistributed; offline read-only analysis only, no live capture)
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

LABEL org.opencontainers.image.title="pwnix-tools-pcap" \
      org.opencontainers.image.description="Pinned offline PCAP analysis CLI (tshark, read-only)" \
      org.opencontainers.image.version="tshark=4.4.7-r0" \
      org.opencontainers.image.licenses="GPL-2.0-or-later" \
      org.pwnix.license-notes="tshark/wireshark GPL-2.0-or-later internal-only not redistributed; offline read-only analysis only" \
      org.opencontainers.image.source="https://gitlab.com/wireshark/wireshark"

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      tshark=4.4.7-r0; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work/out /tmp/cache /tmp/config /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /tmp/config /home/rt; \
    chmod 1777 /tmp; \
    tshark --version

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache XDG_CONFIG_HOME=/tmp/config
USER 65532:65532

# Pinned internal-only exfiltration sender image (M9 Task 5).
# Fixed-argv wrapper over curl, dig (bind-tools) and smbclient (samba-client);
# no shell interpolation of agent input, no unpinned downloads.
#
# Licenses: curl (MIT-like), bind (MPL-2.0), Samba (GPL-3.0), coreutils (GPL-3.0)
# — internal-only, not redistributed; upstream licenses are available in the
# Alpine package metadata/licenses.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache \
      curl=8.14.1-r4 \
      bind-tools=9.20.30-r0 \
      samba-client=4.21.9-r1 \
      coreutils=9.7-r1 \
    && addgroup -g 65532 -S rt \
    && adduser -u 65532 -G rt -S -D -H rt \
    && mkdir -p /work/input /work/out /run/rt-cred \
    && chown -R 65532:65532 /work /run/rt-cred \
    && chmod 0755 /work /work/input /work/out \
    && chmod 0700 /run/rt-cred
COPY rt-exfil /usr/local/bin/rt-exfil
RUN chmod 0755 /usr/local/bin/rt-exfil
LABEL org.opencontainers.image.title="pwnix-tools-exfil" \
      org.opencontainers.image.description="Fixed-argv canary exfiltration sender (HTTP/DNS/SMB)" \
      org.opencontainers.image.version="1" \
      org.opencontainers.image.licenses="MIT,MPL-2.0,GPL-3.0" \
      org.pwnix.exfil.curl="8.14.1-r4" \
      org.pwnix.exfil.bind="9.20.30-r0" \
      org.pwnix.exfil.samba="4.21.9-r1" \
      org.pwnix.exfil.coreutils="9.7-r1"
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rt-exfil"]

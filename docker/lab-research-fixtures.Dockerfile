# Pinned minimal lab target image embedding the V2 U5 benchmark fixtures.
# LAB ONLY: static fixture metadata/labels served on internal lab-research-net
# (no host ports, no host mounts, no privileged mode, no outbound network).
# Base digest verified from the repository's existing pinned alpine base:
# alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
LABEL org.opencontainers.image.title="pwnix-lab-research-fixtures" \
      org.opencontainers.image.description="V2 U5 lab-research fixture targets (mini C/Go/Python apps, OSS CVE snapshot, fuzz target)" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.lab.profile="lab-research" \
      org.pwnix.lab.isolation="internal-network-only"

COPY internal/research/testdata/bench/mini-c/src /lab/fixtures/mini-c
COPY internal/research/testdata/bench/mini-go/src /lab/fixtures/mini-go
COPY internal/research/testdata/bench/mini-py/src /lab/fixtures/mini-py
COPY internal/research/testdata/bench/oss-cve/vulnerable /lab/fixtures/oss-cve
COPY internal/research/testdata/bench/oss-cve/LICENSE.md /lab/fixtures/oss-cve/LICENSE.md
COPY internal/research/testdata/bench/oss-cve/PROVENANCE.md /lab/fixtures/oss-cve/PROVENANCE.md

RUN set -eu; \
    mkdir -p /www/c /www/go /www/py /www/fuzz; \
    printf '{"service":"lab-research-c","fixture":"mini-c","ok":true}\n' > /www/c/index.html; \
    printf '{"service":"lab-research-go","fixture":"mini-go","ok":true}\n' > /www/go/index.html; \
    printf '{"service":"lab-research-py","fixture":"mini-py","ok":true}\n' > /www/py/index.html; \
    printf '{"service":"lab-research-fuzz","fixture":"fuzz-target","ok":true}\n' > /www/fuzz/index.html; \
    chmod -R a+rX /lab /www

USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=15 CMD wget -qO- http://127.0.0.1:8080/ | grep -q '"ok":true' || exit 1
CMD ["httpd", "-f", "-p", "8080", "-h", "/www/c"]

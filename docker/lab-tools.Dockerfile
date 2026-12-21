# Pinned Phase 3 ephemeral lab tools image built lazily inside dind by the
# sandbox manager. The base image is pinned by digest; every tool source is
# pinned by commit/version + SHA-256 verified at build time.
#
# Included tools and verified licenses:
#   - Atomic Red Team pinned commit a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6
#     (redcanaryco/atomic-red-team, MIT; curated Linux technique subset only)
#   - Metasploit Framework 6.5.15 (rapid7/metasploit-framework,
#     BSD-3-Clause; third-party components listed in upstream LICENSE;
#     internal-only, not redistributed; Gemfile.lock pins runtime gems)
#   - Responder 3.2.2.0 pinned commit fb29fe25db9135a9487c961783254b56a20f58ac
#     (lgandx/Responder, GPL-3.0-only; internal-only, not redistributed;
#     bounded non-root wrapper rt-responder for isolated L2 lab networks)
#
# Skipped tools (see phase3 skip metadata and docs):
#   - hashcat: no pinned CPU-only hashcat build verified on Alpine 3.22
#     (hashcat is absent from the pinned repositories and no CPU OpenCL runtime
#     smoke passed); omitted from this image, manifest and lazy registration.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ARG ATOMIC_COMMIT=a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6
ARG ATOMIC_SHA256=05a3da3ea9ba4225d92983ba8066ef74f391bb4e6f3059e578b9b9f539d9bec7
ARG ATOMIC_LICENSE_SHA256=65af6027045d23175366eab50e460ab3ee7790e591cb84cc32c78ac63a4c90e1

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0 tar=1.35-r3 wget=1.25.0-r1; \
    mkdir -p /out/atomic-red-team/atomics /out/licenses; \
    wget -qO /tmp/atomic.tar.gz "https://github.com/redcanaryco/atomic-red-team/archive/${ATOMIC_COMMIT}.tar.gz"; \
    echo "${ATOMIC_SHA256}  /tmp/atomic.tar.gz" | sha256sum -c -; \
    mkdir -p /tmp/atomic-extract; \
    tar -xzf /tmp/atomic.tar.gz -C /tmp/atomic-extract --strip-components=1; \
    echo "${ATOMIC_LICENSE_SHA256}  /tmp/atomic-extract/LICENSE.txt" | sha256sum -c -; \
    cp /tmp/atomic-extract/LICENSE.txt /out/licenses/atomic-LICENSE.txt; \
    for t in T1016 T1033 T1049 T1057 T1082 T1083; do \
      cp -a "/tmp/atomic-extract/atomics/${t}" /out/atomic-red-team/atomics/; \
    done; \
    rm -rf /tmp/atomic.tar.gz /tmp/atomic-extract 2>/dev/null || true; \
    test -f /out/atomic-red-team/atomics/T1016/T1016.yaml

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS msf-builder

ARG MSF_VERSION=6.5.15
ARG MSF_SHA256=536d3b2b521ccb7316274fa6cdecae3b2d7216f536bb687dea195daa8fd75bed
ARG MSF_LICENSE_SHA256=3188f34049114e64d1f9e40fc352c730507380bcbaf5b57686a8d55fb9e7b572

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      ruby=3.4.13-r0 \
      ruby-dev=3.4.13-r0 \
      ruby-bundler=2.6.8-r0 \
      build-base=0.5-r3 \
      libffi-dev=3.8.3-r0 \
      openssl-dev=3.5.10-r0 \
      yaml-dev=0.2.5-r2 \
      zlib-dev=1.4-r0 \
      libxml2-dev=2.13.9-r2 \
      libxslt-dev=1.1.43-r4 \
      libpcap-dev=1.10.7-r0 \
      gmp-dev=6.3.0-r3 \
      postgresql17-dev=17.12-r0; \
    mkdir -p /opt/metasploit /out/licenses; \
    wget -qO /tmp/msf.tar.gz "https://github.com/rapid7/metasploit-framework/archive/refs/tags/${MSF_VERSION}.tar.gz"; \
    echo "${MSF_SHA256}  /tmp/msf.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/msf.tar.gz -C /opt/metasploit --strip-components=1; \
    rm -f /tmp/msf.tar.gz; \
    echo "${MSF_LICENSE_SHA256}  /opt/metasploit/LICENSE" | sha256sum -c -; \
    cp /opt/metasploit/LICENSE /out/licenses/metasploit-LICENSE.txt; \
    chmod 0644 /out/licenses/metasploit-LICENSE.txt

WORKDIR /opt/metasploit
RUN set -eux; \
    bundle config set --local without 'development:test:coverage'; \
    bundle config set --local path /opt/msf-bundle; \
    bundle install --jobs 4 --retry 2; \
    rm -rf /root/.bundle /root/.cache /tmp/* /root/.local; \
    bundle exec ./msfconsole --version 2>&1 | grep -q "${MSF_VERSION}"

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS responder-builder

ARG RESPONDER_COMMIT=fb29fe25db9135a9487c961783254b56a20f58ac
ARG RESPONDER_VERSION=3.2.2.0
ARG RESPONDER_SHA256=9c3bd347018652d1ab3f4552d798018586a2d406198808b108b2e7c783904a54
ARG RESPONDER_LICENSE_SHA256=8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0 tar=1.35-r3 wget=1.25.0-r1; \
    mkdir -p /out/responder /out/licenses /tmp/dl; \
    wget -qO /tmp/dl/responder.tar.gz "https://github.com/lgandx/Responder/archive/${RESPONDER_COMMIT}.tar.gz"; \
    echo "${RESPONDER_SHA256}  /tmp/dl/responder.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/dl/responder.tar.gz -C /out/responder --strip-components=1; \
    echo "${RESPONDER_LICENSE_SHA256}  /out/responder/LICENSE" | sha256sum -c -; \
    cp /out/responder/LICENSE /out/licenses/responder-LICENSE.txt; \
    chmod 0644 /out/licenses/responder-LICENSE.txt; \
    rm -rf /tmp/dl; \
    test -f /out/responder/Responder.py

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS final

ARG ATOMIC_COMMIT=a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6
ARG MSF_VERSION=6.5.15
ARG RESPONDER_COMMIT=fb29fe25db9135a9487c961783254b56a20f58ac
ARG RESPONDER_VERSION=3.2.2.0

LABEL org.opencontainers.image.title="pwnix-lab-tools" \
      org.opencontainers.image.description="Pinned Phase 3 lab tools (Atomic Red Team curated Linux subset, Metasploit Framework 6.5.15 internal-only, Responder 3.2.2.0 bounded lab wrapper; hashcat omitted until verified)" \
      org.opencontainers.image.version="atomic-red-team=${ATOMIC_COMMIT},metasploit=${MSF_VERSION},responder=${RESPONDER_VERSION}" \
      org.opencontainers.image.licenses="MIT,BSD-3-Clause,GPL-3.0-only" \
      org.pwnix.license-notes="Atomic Red Team MIT (redcanaryco/atomic-red-team LICENSE); Metasploit Framework BSD-3-Clause (rapid7/metasploit-framework LICENSE; third-party components listed in LICENSE) internal-only, not redistributed; Responder 3.2.2.0 GPL-3.0-only (lgandx/Responder LICENSE) internal-only, not redistributed; no credentials baked; hashcat omitted per verified skip policy" \
      org.opencontainers.image.source="https://github.com/redcanaryco/atomic-red-team,https://github.com/rapid7/metasploit-framework,https://github.com/lgandx/Responder"

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      python3=3.12.16-r0 \
      py3-yaml=6.0.2-r0 \
      bash=5.2.37-r0 \
      net-tools=2.10-r3 \
      iproute2=6.15.0-r0 \
      procps-ng=4.0.4-r3 \
      coreutils=9.7-r1 \
      findmnt=2.41.6-r1 \
      ruby=3.4.13-r0 \
      ruby-bundler=2.6.8-r0 \
      libpq=17.12-r0 \
      libpcap=1.10.7-r0 \
      libxml2=2.13.9-r2 \
      libxslt=1.1.43-r4 \
      gmp=6.3.0-r3 \
      libssl3=3.5.10-r0 \
      libcrypto3=3.5.10-r0 \
      yaml=0.2.5-r2 \
      zlib=1.4-r0 \
      libffi=3.8.3-r0 \
      libstdc++=14.2.0-r6 \
      libgcc=14.2.0-r6; \
    addgroup -g 65532 rt; \
    adduser -D -u 65532 -G rt -H -h /tmp -s /sbin/nologin rt; \
    mkdir -p /work /work/out /opt/pwnix-lab-tools /usr/share/licenses/pwnix-lab-tools; \
    chown -R 65532:65532 /work; \
    chmod 0755 /work; \
    chmod 1777 /tmp

COPY --from=builder /out/atomic-red-team /opt/atomic-red-team
COPY --from=builder /out/atomic-red-team /opt/pwnix-atomic
COPY --from=builder /out/licenses/ /usr/share/licenses/pwnix-lab-tools/
COPY --from=msf-builder /opt/metasploit /opt/metasploit
COPY --from=msf-builder /opt/msf-bundle /opt/msf-bundle
COPY --from=msf-builder /out/licenses/metasploit-LICENSE.txt /usr/share/licenses/pwnix-lab-tools/metasploit-LICENSE.txt
COPY --from=responder-builder /out/responder /opt/responder
COPY --from=responder-builder /out/licenses/responder-LICENSE.txt /usr/share/licenses/pwnix-lab-tools/responder-LICENSE.txt
COPY lab-tools/pwnix-atomic /usr/local/bin/pwnix-atomic
COPY lab-tools/pwnix-atomic.py /opt/pwnix-lab-tools/rt_atomic.py
COPY lab-tools/pwnix-msf /usr/local/bin/pwnix-msf
COPY lab-tools/pwnix-msf.py /opt/pwnix-lab-tools/rt_msf.py
COPY lab-tools/rt-responder /usr/local/bin/rt-responder
COPY lab-tools/rt-responder.py /opt/pwnix-lab-tools/rt_responder.py

RUN set -eux; \
    chmod 0755 /usr/local/bin/pwnix-atomic /usr/local/bin/pwnix-msf /usr/local/bin/rt-responder; \
    chmod 0644 /opt/pwnix-lab-tools/rt_atomic.py /opt/pwnix-lab-tools/rt_msf.py /opt/pwnix-lab-tools/rt_responder.py; \
    chmod -R a+rX /opt/atomic-red-team /opt/pwnix-atomic /opt/responder /opt/pwnix-lab-tools /usr/share/licenses/pwnix-lab-tools; \
    chmod 0644 /opt/metasploit/.bundle/config; \
    test -f /opt/pwnix-atomic/atomics/T1016/T1016.yaml; \
    test -r /opt/pwnix-atomic/atomics/T1016/T1016.yaml; \
    python3 -m py_compile /opt/pwnix-lab-tools/rt_atomic.py /opt/pwnix-lab-tools/rt_msf.py /opt/pwnix-lab-tools/rt_responder.py; \
    python3 -c 'import yaml; print("lab-tools-python-ok")'; \
    pwnix-atomic --version; \
    pwnix-msf --version | grep -q "${MSF_VERSION}"; \
    pwnix-msf --help >/dev/null; \
    rt-responder --version | grep -q "${RESPONDER_VERSION}"; \
    rt-responder --help >/dev/null; \
    pwnix-atomic --technique-id T1082 --target-profile linux | grep -q '"technique_id":"T1082"'; \
    rm -rf /opt/pwnix-lab-tools/__pycache__ /tmp/.cache /tmp/.config /tmp/pwnix-msf-home

WORKDIR /work
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
CMD ["/bin/sh", "-c", "while :; do sleep 3600; done"]

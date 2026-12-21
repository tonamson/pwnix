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
    chmod 0755 /usr/local/bin/pwnix-atomic /usr/local/bin/pwnix-msf /usr/local/bin/rt-responder; \
    chmod 0644 /opt/pwnix-lab-tools/rt_atomic.py /opt/pwnix-lab-tools/rt_msf.py /opt/pwnix-lab-tools/rt_responder.py; \
    chmod -R a+rX /opt/atomic-red-team /opt/responder /opt/pwnix-atomic /opt/pwnix-lab-tools /usr/share/licenses/pwnix-lab-tools; \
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

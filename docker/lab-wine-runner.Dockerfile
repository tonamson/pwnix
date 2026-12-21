# Pinned pwnix-lab-wine:local transfer/helper image for U3 Windows-native
# execution. Contains rt-winrm-helper (pywinrm WSMan Send/Receive helper over
# the isolated rt-labwin-<engagementID> network) and the verified Windows PE
# tool binaries uploaded to the QEMU Windows lab VM at run time. Every tool and
# archive is pinned by URL/commit/version and SHA-256 and verified at build.
# The image never includes Windows itself, credentials or a host fallback.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1

RUN set -eux; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /work /opt/rt-windows-tools /usr/local/bin; \
    chown -R 65532:65532 /work; \
    chmod 0755 /work

COPY windows-tools/requirements.txt /tmp/windows-tools-requirements.txt
RUN set -eux; \
    python3 -m pip install --no-cache-dir --disable-pip-version-check --no-deps --require-hashes -r /tmp/windows-tools-requirements.txt; \
    rm -f /tmp/windows-tools-requirements.txt

COPY windows-tools/rt-winrm-helper /usr/local/bin/rt-winrm-helper
COPY windows-tools/fetch-tools.py /tmp/fetch-tools.py
COPY windows-tools/staged /tmp/staged
RUN set -eux; \
    chmod 0755 /usr/local/bin/rt-winrm-helper /tmp/fetch-tools.py; \
    python3 /tmp/fetch-tools.py /tmp/staged; \
    chmod -R a+rX /opt/rt-windows-tools; \
    rm -rf /tmp/fetch-tools.py /tmp/staged

LABEL org.opencontainers.image.title="pwnix-lab-wine" \
      org.opencontainers.image.description="Pinned U3 Windows-native WinRM helper and tool transfer image (Rubeus, Mimikatz, SharpHound); no Windows image, no credentials, no host fallback" \
      org.opencontainers.image.version="rubeus=1.6.4,mimikatz=2.2.0-20220919,sharphound=2.18.0,pywinrm=0.5.0" \
      org.opencontainers.image.licenses="BSD-3-Clause,CC-BY-4.0,GPL-3.0,MIT" \
      org.pwnix.license-notes="Rubeus BSD-3-Clause (GhostPack/Rubeus, built artifact pinned via SharpCollection commit a6c0808); Mimikatz CC-BY-4.0 (gentilkiwi/mimikatz trunk); SharpHound GPL-3.0 (SpecterOps/SharpHound); pywinrm MIT; internal-only, not redistributed; Windows guest image is operator-supplied" \
      org.opencontainers.image.source="https://github.com/GhostPack/Rubeus,https://github.com/gentilkiwi/mimikatz,https://github.com/SpecterOps/SharpHound,https://github.com/Flangvik/SharpCollection"

WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rt-winrm-helper"]

# Pinned separate ScoutSuite image (pwnix-cloud-scoutsuite:local) built lazily
# inside dind by the sandbox manager. ScoutSuite is GPL-2.0-only: this image is
# internal-only and is NOT redistributed by default. It is intentionally kept
# out of pwnix-cloud-tools:local so GPL ScoutSuite is never mixed into that image.
# The base image is pinned by digest; ScoutSuite 5.14.0 wheel and dependency
# closure are pinned by SHA-256 and verified at build time.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ARG SCOUTSUITE_VERSION=5.14.0
ARG SCOUTSUITE_WHEEL_SHA256=450f06f55dccadcc447f2c926e5452f97af0f7ebd0a0961545ae40bf35a30e8a
ARG SCOUTSUITE_LICENSE_SHA256=ead06c5e9b243275923928f60659a759507ab7ce56abebdefbcf6fcd22dba96c

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      python3=3.12.16-r0 \
      py3-pip=25.1.1-r0 \
      build-base=0.5-r3 \
      python3-dev=3.12.16-r0 \
      libffi-dev=3.8.3-r0 \
      openssl-dev=3.5.10-r0 \
      linux-headers=6.14.2-r0

COPY cloud-scoutsuite/scoutsuite-requirements.txt /tmp/build/scoutsuite-requirements.txt

RUN set -eux; \
    mkdir -p /opt/pwnix-cloud /usr/share/licenses/pwnix-cloud-tools; \
    python3 -m venv /opt/pwnix-cloud/venv-scoutsuite; \
    /opt/pwnix-cloud/venv-scoutsuite/bin/pip install --disable-pip-version-check --no-cache-dir --no-deps --require-hashes -r /tmp/build/scoutsuite-requirements.txt; \
    wget -qO "/tmp/ScoutSuite-${SCOUTSUITE_VERSION}-py3-none-any.whl" "https://files.pythonhosted.org/packages/a6/06/b5b16e4f58888999cc291032ad4a853573d8e3f470272e82ca990b3f65dc/ScoutSuite-${SCOUTSUITE_VERSION}-py3-none-any.whl"; \
    echo "${SCOUTSUITE_WHEEL_SHA256}  /tmp/ScoutSuite-${SCOUTSUITE_VERSION}-py3-none-any.whl" | sha256sum -c -; \
    /opt/pwnix-cloud/venv-scoutsuite/bin/pip install --disable-pip-version-check --no-cache-dir --no-deps "/tmp/ScoutSuite-${SCOUTSUITE_VERSION}-py3-none-any.whl"; \
    wget -qO /tmp/scoutsuite-LICENSE "https://raw.githubusercontent.com/nccgroup/ScoutSuite/${SCOUTSUITE_VERSION}/LICENSE"; \
    echo "${SCOUTSUITE_LICENSE_SHA256}  /tmp/scoutsuite-LICENSE" | sha256sum -c -; \
    cp /tmp/scoutsuite-LICENSE /usr/share/licenses/pwnix-cloud-tools/scoutsuite-LICENSE.txt; \
    rm -rf /tmp/build /tmp/ScoutSuite-${SCOUTSUITE_VERSION}-py3-none-any.whl /tmp/scoutsuite-LICENSE; \
    /opt/pwnix-cloud/venv-scoutsuite/bin/scout --help >/dev/null

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS final

ARG SCOUTSUITE_VERSION=5.14.0

LABEL org.opencontainers.image.title="pwnix-cloud-scoutsuite" \
      org.opencontainers.image.description="Pinned ScoutSuite (GPL-2.0-only; internal-only, not redistributed; separate optional cloud image)" \
      org.opencontainers.image.version="ScoutSuite=${SCOUTSUITE_VERSION}" \
      org.opencontainers.image.licenses="GPL-2.0-only" \
      org.pwnix.license-notes="ScoutSuite GPL-2.0-only internal-only not redistributed by default; separate image never mixed into pwnix-cloud-tools:local; no credentials baked" \
      org.opencontainers.image.source="https://github.com/nccgroup/ScoutSuite"

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      python3=3.12.16-r0 \
      bash=5.2.37-r0 \
      libgcc=14.2.0-r6 \
      libstdc++=14.2.0-r6 \
      libgomp=14.2.0-r6; \
    adduser -D -u 65532 rt; \
    mkdir -p /work /tmp/cache /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /home/rt; \
    chmod 0755 /tmp/cache; \
    chmod 1777 /tmp

COPY --from=builder /opt/pwnix-cloud /opt/pwnix-cloud
COPY --from=builder /usr/share/licenses/pwnix-cloud-tools /usr/share/licenses/pwnix-cloud-tools
COPY cloud-scoutsuite/pwnix-cloud-scoutsuite /usr/local/bin/pwnix-cloud-scoutsuite
COPY cloud-scoutsuite/pwnix-cloud-wait /usr/local/bin/pwnix-cloud-wait
RUN set -eux; \
    chmod 0755 /usr/local/bin/pwnix-cloud-scoutsuite /usr/local/bin/pwnix-cloud-wait; \
    chmod -R a+rX /opt/pwnix-cloud /usr/share/licenses/pwnix-cloud-tools; \
    pwnix-cloud-scoutsuite --help >/dev/null; \
    rm -rf /tmp/.cache /tmp/cache/*

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnix-cloud-wait"]

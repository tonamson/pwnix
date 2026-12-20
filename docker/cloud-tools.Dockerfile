# Pinned cloud tool image built lazily inside dind by the sandbox manager.
# The base image is pinned by digest, every tool is pinned by version/commit +
# verified SHA-256 checked at build time, and Python dependencies are either
# locked by the checksum-verified Prowler source uv.lock or installed from
# hash-locked requirements files.
#
# Included tools and verified licenses:
#   - Prowler 5.55.0 (prowler-cloud/prowler, Apache-2.0; uv.lock dependency
#     closure installed via pinned uv 0.13.7; internal-only, not redistributed)
#   - Pacu 1.7.0 (RhinoSecurityLabs/pacu, BSD-3-Clause; wheel + 48 pinned
#     dependency artifacts from poetry.lock hashes; internal-only)
#   - Stratus Red Team 2.39.0 (DataDog/stratus-red-team, Apache-2.0; static
#     release binary pinned per architecture)
#   - cloud_enum 0.9 commit 21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19
#     (initstring/cloud_enum, MIT; source tarball + pinned dependencies)
#
# No credentials are baked into this image. Credentials are injected at
# runtime into /run/pwnix-cloud; /usr/local/bin/pwnix-cloud-wait waits for the
# post-start .ready marker before execing the fixed wrapper argv.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ARG UV_VERSION=0.13.7
ARG PROWLER_VERSION=5.55.0
ARG PROWLER_SHA256=c9a6a21e46b395b60e3b605ffd9b18bf211ad214ee01510a70a78ce941330645
ARG PROWLER_LICENSE_SHA256=a0666bd9911fb4b653372b3721c500fdbd097ed1ca83466adb07e7ae7afb82e0
ARG PACU_VERSION=1.7.0
ARG PACU_WHEEL_SHA256=9dd3ca62b93210137db9b26329194ee8e3abe577caa2a1717536d5eb3772a054
ARG PACU_LICENSE_SHA256=00af8974d58dfdca2b81fbcd0f70f20ba1eeacd4682387010590aa0b435888a3
ARG STRATUS_VERSION=2.39.0
ARG STRATUS_LINUX_ARM64_SHA256=44ecf2c4e406c7dbe0e760de1731807cc71acc12a26bfa670bf2596a884faac5
ARG STRATUS_LINUX_X86_64_SHA256=c353f5d5618a9e833945e1ad6b6bb30f499776c3d5264db2bb9867bc18fabb51
ARG STRATUS_LICENSE_SHA256=c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4
ARG STRATUS_NOTICE_SHA256=455ab77504bd1c56f58821302e27456f78b039d0e0d3d4562312bca3889351df
ARG CLOUD_ENUM_VERSION=0.9
ARG CLOUD_ENUM_COMMIT=21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19
ARG CLOUD_ENUM_SHA256=24b6706145b306a55cc6a3112bf784ee7034605e66e6078e45a0ee514d03cb77
ARG CLOUD_ENUM_LICENSE_SHA256=ce07201090d440496a837a6e5a22a1eb59a83ec7463be8f87a7c19273e395d15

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

COPY cloud-tools/pacu-requirements.txt /tmp/build/pacu-requirements.txt
COPY cloud-tools/cloud-enum-requirements.txt /tmp/build/cloud-enum-requirements.txt

RUN set -eux; \
    mkdir -p /opt/pwnix-cloud /usr/share/licenses/pwnix-cloud-tools /tmp/build; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) uv_arch="x86_64"; uv_sha="287491da03f2a785c70fa75b13e1f849918c2f2b5415fe84876b8214eeb792f9"; \
        stratus_arch="x86_64"; stratus_sha="${STRATUS_LINUX_X86_64_SHA256}"; \
        ;; \
      aarch64) uv_arch="aarch64"; uv_sha="2d3ec076a0c4c0e8250bb6418c44080828b544f1a3be0b6e46adf9fb6923de45"; \
        stratus_arch="arm64"; stratus_sha="${STRATUS_LINUX_ARM64_SHA256}"; \
        ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/uv.tar.gz "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${uv_arch}-unknown-linux-musl.tar.gz"; \
    echo "${uv_sha}  /tmp/uv.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/uv.tar.gz -C /tmp; \
    install -m 0755 "/tmp/uv-${uv_arch}-unknown-linux-musl/uv" /usr/local/bin/uv; \
    rm -rf /tmp/uv*; \
    uv --version; \
    wget -qO /tmp/prowler.tar.gz "https://github.com/prowler-cloud/prowler/archive/refs/tags/${PROWLER_VERSION}.tar.gz"; \
    echo "${PROWLER_SHA256}  /tmp/prowler.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/prowler-src; \
    tar -xzf /tmp/prowler.tar.gz -C /opt/prowler-src --strip-components=1; \
    echo "${PROWLER_LICENSE_SHA256}  /opt/prowler-src/LICENSE" | sha256sum -c -; \
    cp /opt/prowler-src/LICENSE /usr/share/licenses/pwnix-cloud-tools/prowler-LICENSE.txt; \
    cd /opt/prowler-src; \
    UV_PROJECT_ENVIRONMENT=/opt/pwnix-cloud/venv-prowler UV_PYTHON=/usr/bin/python3 UV_NO_CACHE=1 UV_CACHE_DIR=/tmp/uv-cache \
      uv sync --locked --no-dev --no-editable --python /usr/bin/python3; \
    cd /; \
    rm -rf /opt/prowler-src /tmp/uv-cache /tmp/prowler.tar.gz; \
    python3 -m venv /opt/pwnix-cloud/venv-pacu; \
    /opt/pwnix-cloud/venv-pacu/bin/pip install --disable-pip-version-check --no-cache-dir --no-deps --require-hashes -r /tmp/build/pacu-requirements.txt; \
    wget -qO "/tmp/pacu-${PACU_VERSION}-py3-none-any.whl" "https://files.pythonhosted.org/packages/ee/8a/bc161b7911f7515801d4caa05b6ee43a5c8519182b4f462f752145c54aeb/pacu-${PACU_VERSION}-py3-none-any.whl"; \
    echo "${PACU_WHEEL_SHA256}  /tmp/pacu-${PACU_VERSION}-py3-none-any.whl" | sha256sum -c -; \
    /opt/pwnix-cloud/venv-pacu/bin/pip install --disable-pip-version-check --no-cache-dir --no-deps "/tmp/pacu-${PACU_VERSION}-py3-none-any.whl"; \
    wget -qO /tmp/pacu-LICENSE "https://raw.githubusercontent.com/RhinoSecurityLabs/pacu/v${PACU_VERSION}/LICENSE"; \
    echo "${PACU_LICENSE_SHA256}  /tmp/pacu-LICENSE" | sha256sum -c -; \
    cp /tmp/pacu-LICENSE /usr/share/licenses/pwnix-cloud-tools/pacu-LICENSE.txt; \
    python3 -m venv /opt/pwnix-cloud/venv-cloud-enum; \
    /opt/pwnix-cloud/venv-cloud-enum/bin/pip install --disable-pip-version-check --no-cache-dir --no-deps --require-hashes -r /tmp/build/cloud-enum-requirements.txt; \
    wget -qO /tmp/cloud-enum.tar.gz "https://github.com/initstring/cloud_enum/archive/${CLOUD_ENUM_COMMIT}.tar.gz"; \
    echo "${CLOUD_ENUM_SHA256}  /tmp/cloud-enum.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/cloud-enum; \
    tar -xzf /tmp/cloud-enum.tar.gz -C /opt/cloud-enum --strip-components=1; \
    echo "${CLOUD_ENUM_LICENSE_SHA256}  /opt/cloud-enum/LICENSE" | sha256sum -c -; \
    cp /opt/cloud-enum/LICENSE /usr/share/licenses/pwnix-cloud-tools/cloud_enum-LICENSE.txt; \
    wget -qO /tmp/stratus.tar.gz "https://github.com/DataDog/stratus-red-team/releases/download/v${STRATUS_VERSION}/stratus-red-team_Linux_${stratus_arch}.tar.gz"; \
    echo "${stratus_sha}  /tmp/stratus.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/stratus.tar.gz -C /tmp; \
    stratus_bin="$(find /tmp -maxdepth 3 -type f -name stratus | head -n 1)"; \
    test -n "${stratus_bin}"; \
    install -m 0755 "${stratus_bin}" /usr/local/bin/stratus; \
    wget -qO /tmp/stratus-LICENSE "https://raw.githubusercontent.com/DataDog/stratus-red-team/v${STRATUS_VERSION}/LICENSE"; \
    echo "${STRATUS_LICENSE_SHA256}  /tmp/stratus-LICENSE" | sha256sum -c -; \
    cp /tmp/stratus-LICENSE /usr/share/licenses/pwnix-cloud-tools/stratus-LICENSE.txt; \
    wget -qO /tmp/stratus-NOTICE "https://raw.githubusercontent.com/DataDog/stratus-red-team/v${STRATUS_VERSION}/NOTICE"; \
    echo "${STRATUS_NOTICE_SHA256}  /tmp/stratus-NOTICE" | sha256sum -c -; \
    cp /tmp/stratus-NOTICE /usr/share/licenses/pwnix-cloud-tools/stratus-NOTICE.txt; \
    rm -rf /tmp/build /tmp/pacu.whl /tmp/pacu-LICENSE /tmp/cloud-enum.tar.gz /tmp/stratus.tar.gz /tmp/stratus-LICENSE /tmp/stratus-NOTICE /tmp/uv-cache; \
    /opt/pwnix-cloud/venv-prowler/bin/prowler --version; \
    HOME=/tmp /opt/pwnix-cloud/venv-pacu/bin/pacu --version; \
    /usr/local/bin/stratus version

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS final

ARG PROWLER_VERSION=5.55.0
ARG PACU_VERSION=1.7.0
ARG STRATUS_VERSION=2.39.0
ARG CLOUD_ENUM_VERSION=0.9

LABEL org.opencontainers.image.title="pwnix-cloud-tools" \
      org.opencontainers.image.description="Pinned cloud CLI tools (Prowler, Pacu, Stratus Red Team, cloud_enum)" \
      org.opencontainers.image.version="prowler=${PROWLER_VERSION},pacu=${PACU_VERSION},stratus-red-team=${STRATUS_VERSION},cloud_enum=${CLOUD_ENUM_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0,BSD-3-Clause,MIT" \
      org.pwnix.license-notes="Prowler Apache-2.0 internal-only; Pacu BSD-3-Clause internal-only; Stratus Red Team Apache-2.0; cloud_enum MIT; all tools pinned by version/commit and SHA-256; no credentials baked" \
      org.opencontainers.image.source="https://github.com/prowler-cloud/prowler,https://github.com/RhinoSecurityLabs/pacu,https://github.com/DataDog/stratus-red-team,https://github.com/initstring/cloud_enum"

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
COPY --from=builder /opt/cloud-enum /opt/cloud-enum
COPY --from=builder /usr/local/bin/stratus /usr/local/bin/stratus
COPY --from=builder /usr/share/licenses/pwnix-cloud-tools /usr/share/licenses/pwnix-cloud-tools
COPY cloud-tools/pwnix-prowler /usr/local/bin/pwnix-prowler
COPY cloud-tools/pwnix-pacu /usr/local/bin/pwnix-pacu
COPY cloud-tools/pwnix-stratus /usr/local/bin/pwnix-stratus
COPY cloud-tools/pwnix-cloud-enum /usr/local/bin/pwnix-cloud-enum
COPY cloud-tools/pwnix-cloud-wait /usr/local/bin/pwnix-cloud-wait
RUN set -eux; \
    chmod 0755 /usr/local/bin/pwnix-prowler /usr/local/bin/pwnix-pacu /usr/local/bin/pwnix-stratus /usr/local/bin/pwnix-cloud-enum /usr/local/bin/pwnix-cloud-wait; \
    chmod -R a+rX /opt/pwnix-cloud /opt/cloud-enum /usr/share/licenses/pwnix-cloud-tools; \
    pwnix-prowler --version; \
    pwnix-pacu --version; \
    pwnix-stratus version; \
    pwnix-stratus --help >/dev/null; \
    pwnix-cloud-enum --help >/dev/null; \
    rm -rf /tmp/.local /tmp/.cache /tmp/.config /tmp/.prowler /tmp/pacu* /tmp/cache/*

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnix-cloud-wait"]

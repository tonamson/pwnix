package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Canonical lazy cloud tool image refs. pwnix-cloud-tools holds the four pinned
// cloud CLI tools; GPL ScoutSuite is intentionally isolated in its own separate
// image and is never mixed into pwnix-cloud-tools:local.
const (
	cloudToolsImage      = "pwnix-cloud-tools:local"
	cloudScoutsuiteImage = "pwnix-cloud-scoutsuite:local"

	// cloudToolsBaseImageRef is the digest-pinned Alpine base used by both
	// cloud images; Dockerfile copies must stay in sync (verified by tests).
	cloudToolsBaseImageRef = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

	// cloudScoutsuiteBaseImageRef is the same verified digest-pinned Alpine base
	// for the separate ScoutSuite image.
	cloudScoutsuiteBaseImageRef = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

var cloudToolVersions = map[string]string{
	"prowler":          "5.55.0",
	"pacu":             "1.7.0",
	"stratus-red-team": "2.39.0",
	"cloud_enum":       "0.9",
	"scoutsuite":       "5.14.0",
}

var cloudToolLicenses = map[string]string{
	"prowler":          "Apache-2.0",
	"pacu":             "BSD-3-Clause",
	"stratus-red-team": "Apache-2.0",
	"cloud_enum":       "MIT",
	"scoutsuite":       "GPL-2.0-only",
}

// cloudToolCapabilitySkips is the machine-readable skip/capability list for
// cloud tools/images that could not be reproducibly pinned and verified on the
// supported architectures. Such images are removed from the Dockerfiles,
// omit lazy registration, and fail closed in EnsureToolImage with no lazy
// builder. All four cloud-tools tools and the optional separate ScoutSuite
// image are currently pinned and built; the list stays empty unless a future
// verification proves a tool unbuildable/unpinnable.
var cloudToolCapabilitySkips = []ToolCapabilitySkip{}

// CloudToolVersions returns the pinned cloud tool versions included in the
// lazy cloud images.
func CloudToolVersions() map[string]string {
	out := make(map[string]string, len(cloudToolVersions))
	for name, version := range cloudToolVersions {
		out[name] = version
	}
	return out
}

// CloudToolLicenses returns the verified license identifiers for the cloud
// tools. ScoutSuite is GPL-2.0-only and lives in a separate internal-only image.
func CloudToolLicenses() map[string]string {
	out := make(map[string]string, len(cloudToolLicenses))
	for name, license := range cloudToolLicenses {
		out[name] = license
	}
	return out
}

// CloudToolCapabilitySkips returns a copy of the cloud tool/image skip list
// with exact reasons.
func CloudToolCapabilitySkips() []ToolCapabilitySkip {
	out := make([]ToolCapabilitySkip, len(cloudToolCapabilitySkips))
	copy(out, cloudToolCapabilitySkips)
	return out
}

// CloudToolSkipForImage returns the skip entry for an omitted cloud image.
func CloudToolSkipForImage(imageRef string) (ToolCapabilitySkip, bool) {
	for _, skip := range cloudToolCapabilitySkips {
		if skip.ImageRef == imageRef {
			return skip, true
		}
	}
	return ToolCapabilitySkip{}, false
}

// cloudToolsDockerfile is the embedded build context Dockerfile for
// pwnix-cloud-tools:local: Prowler 5.55.0 (Apache-2.0), Pacu 1.7.0 (BSD-3-Clause),
// Stratus Red Team 2.39.0 (Apache-2.0), cloud_enum 0.9 commit 21af4f9... (MIT).
// The base image is digest-pinned, tools are pinned by version/commit +
// SHA-256 verified at build time, Dockerfile copies stay in sync with the repo
// (verified by tests), and no credentials are baked.
const cloudToolsDockerfile = `# Pinned cloud tool image built lazily inside dind by the sandbox manager.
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
`
const cloudToolsProwlerWrapper = `#!/bin/sh
# Fixed-path wrapper for Prowler. The fixed cloud context flags are
# translated to provider CLI arguments; credential file paths come from the
# standard environment variables supplied by the sandbox.
set -eu
export HOME="${HOME:-/tmp}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/tmp/cache}"
export PYTHONUNBUFFERED=1
rt_cloud_dir="${PWNIX_CLOUD_DIR:-/run/pwnix-cloud}"
if [ -r "${rt_cloud_dir}/proxy-url" ]; then
  rt_proxy="$(cat "${rt_cloud_dir}/proxy-url")"
  if [ -n "$rt_proxy" ]; then
    HTTP_PROXY="$rt_proxy"; HTTPS_PROXY="$rt_proxy"; ALL_PROXY="$rt_proxy"
    http_proxy="$rt_proxy"; https_proxy="$rt_proxy"; all_proxy="$rt_proxy"
    export HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
    unset NO_PROXY no_proxy 2>/dev/null || true
  fi
fi
case "${1:-}" in
  --version|--help|-h|version)
    exec /opt/pwnix-cloud/venv-prowler/bin/prowler "$@"
    ;;
esac
if [ "$#" -lt 13 ]; then
  echo "pwnix-prowler: missing fixed cloud context flags" >&2
  exit 64
fi
if [ "$1" != "--provider" ] || [ "$3" != "--account-id" ] || [ "$5" != "--account-ref" ] || [ "$7" != "--region" ] || [ "$9" != "--endpoint" ] || [ "${11}" != "--profile" ] || [ "${12}" != "pwnix-cloud" ] || [ "${13}" != "--output=json" ]; then
  echo "pwnix-prowler: invalid fixed cloud context flags" >&2
  exit 64
fi
rt_provider="$2"
rt_account_id="$4"
rt_account_ref="$6"
rt_region="$8"
rt_endpoint="${10}"
case "$rt_provider" in aws|azure|gcp) ;; *) echo "pwnix-prowler: unsupported provider" >&2; exit 64 ;; esac
case "$rt_account_id" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-prowler: invalid account id" >&2; exit 64 ;; esac
case "$rt_account_ref" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-prowler: invalid account ref" >&2; exit 64 ;; esac
case "$rt_region" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-prowler: invalid region" >&2; exit 64 ;; esac
case "$rt_endpoint" in ""|*[!A-Za-z0-9._:/~-]*) echo "pwnix-prowler: invalid endpoint" >&2; exit 64 ;; esac
shift 13
if [ "$rt_provider" = "aws" ]; then
  export AWS_ENDPOINT_URL="$rt_endpoint"
fi
set -- "$rt_provider" --region "$rt_region" --profile pwnix-cloud -M json-ocsf -o /work/out "$@"
exec /opt/pwnix-cloud/venv-prowler/bin/prowler "$@"
`
const cloudToolsPacuWrapper = `#!/bin/sh
# Fixed-path wrapper for Pacu. The fixed cloud context flags are
# translated to AWS environment configuration; credential file paths come from
# the standard environment variables supplied by the sandbox.
set -eu
export HOME="${HOME:-/tmp}"
export PYTHONUNBUFFERED=1
rt_cloud_dir="${PWNIX_CLOUD_DIR:-/run/pwnix-cloud}"
if [ -r "${rt_cloud_dir}/proxy-url" ]; then
  rt_proxy="$(cat "${rt_cloud_dir}/proxy-url")"
  if [ -n "$rt_proxy" ]; then
    HTTP_PROXY="$rt_proxy"; HTTPS_PROXY="$rt_proxy"; ALL_PROXY="$rt_proxy"
    http_proxy="$rt_proxy"; https_proxy="$rt_proxy"; all_proxy="$rt_proxy"
    export HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
    unset NO_PROXY no_proxy 2>/dev/null || true
  fi
fi
case "${1:-}" in
  --version|--help|-h|version)
    exec /opt/pwnix-cloud/venv-pacu/bin/pacu "$@"
    ;;
esac
if [ "$#" -lt 13 ]; then
  echo "pwnix-pacu: missing fixed cloud context flags" >&2
  exit 64
fi
if [ "$1" != "--provider" ] || [ "$3" != "--account-id" ] || [ "$5" != "--account-ref" ] || [ "$7" != "--region" ] || [ "$9" != "--endpoint" ] || [ "${11}" != "--profile" ] || [ "${12}" != "pwnix-cloud" ] || [ "${13}" != "--output=json" ]; then
  echo "pwnix-pacu: invalid fixed cloud context flags" >&2
  exit 64
fi
rt_provider="$2"
rt_account_id="$4"
rt_account_ref="$6"
rt_region="$8"
rt_endpoint="${10}"
if [ "$rt_provider" != "aws" ]; then
  echo "pwnix-pacu: unsupported provider" >&2
  exit 64
fi
case "$rt_account_id" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-pacu: invalid account id" >&2; exit 64 ;; esac
case "$rt_account_ref" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-pacu: invalid account ref" >&2; exit 64 ;; esac
case "$rt_region" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-pacu: invalid region" >&2; exit 64 ;; esac
case "$rt_endpoint" in ""|*[!A-Za-z0-9._:/~-]*) echo "pwnix-pacu: invalid endpoint" >&2; exit 64 ;; esac
shift 13
export AWS_DEFAULT_REGION="$rt_region"
export AWS_REGION="$rt_region"
export AWS_PROFILE=pwnix-cloud
export AWS_ENDPOINT_URL="$rt_endpoint"
exec /opt/pwnix-cloud/venv-pacu/bin/pacu "$@"
`
const cloudToolsStratusWrapper = `#!/bin/sh
# Fixed-path wrapper for Stratus Red Team. The fixed cloud context
# flags are translated to provider environment configuration; credential file
# paths come from the standard environment variables supplied by the sandbox.
set -eu
rt_cloud_dir="${PWNIX_CLOUD_DIR:-/run/pwnix-cloud}"
if [ -r "${rt_cloud_dir}/proxy-url" ]; then
  rt_proxy="$(cat "${rt_cloud_dir}/proxy-url")"
  if [ -n "$rt_proxy" ]; then
    HTTP_PROXY="$rt_proxy"; HTTPS_PROXY="$rt_proxy"; ALL_PROXY="$rt_proxy"
    http_proxy="$rt_proxy"; https_proxy="$rt_proxy"; all_proxy="$rt_proxy"
    export HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
    unset NO_PROXY no_proxy 2>/dev/null || true
  fi
fi
case "${1:-}" in
  --version|--help|-h|version)
    exec /usr/local/bin/stratus "$@"
    ;;
esac
if [ "$#" -lt 13 ]; then
  echo "pwnix-stratus: missing fixed cloud context flags" >&2
  exit 64
fi
if [ "$1" != "--provider" ] || [ "$3" != "--account-id" ] || [ "$5" != "--account-ref" ] || [ "$7" != "--region" ] || [ "$9" != "--endpoint" ] || [ "${11}" != "--profile" ] || [ "${12}" != "pwnix-cloud" ] || [ "${13}" != "--output=json" ]; then
  echo "pwnix-stratus: invalid fixed cloud context flags" >&2
  exit 64
fi
rt_provider="$2"
rt_account_id="$4"
rt_account_ref="$6"
rt_region="$8"
rt_endpoint="${10}"
case "$rt_provider" in aws|azure|gcp) ;; *) echo "pwnix-stratus: unsupported provider" >&2; exit 64 ;; esac
case "$rt_account_id" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-stratus: invalid account id" >&2; exit 64 ;; esac
case "$rt_account_ref" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-stratus: invalid account ref" >&2; exit 64 ;; esac
case "$rt_region" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-stratus: invalid region" >&2; exit 64 ;; esac
case "$rt_endpoint" in ""|*[!A-Za-z0-9._:/~-]*) echo "pwnix-stratus: invalid endpoint" >&2; exit 64 ;; esac
shift 13
if [ "$rt_provider" = "aws" ]; then
  export AWS_DEFAULT_REGION="$rt_region"
  export AWS_REGION="$rt_region"
  export AWS_PROFILE=pwnix-cloud
  export AWS_ENDPOINT_URL="$rt_endpoint"
fi
exec /usr/local/bin/stratus "$@"
`
const cloudToolsCloudEnumWrapper = `#!/bin/sh
# Fixed-path wrapper for cloud_enum. It performs public OSINT checks and does
# not accept cloud credentials.
set -eu
export HOME="${HOME:-/tmp}"
export PYTHONUNBUFFERED=1
rt_cloud_dir="${PWNIX_CLOUD_DIR:-/run/pwnix-cloud}"
if [ -r "${rt_cloud_dir}/proxy-url" ]; then
  rt_proxy="$(cat "${rt_cloud_dir}/proxy-url")"
  if [ -n "$rt_proxy" ]; then
    HTTP_PROXY="$rt_proxy"; HTTPS_PROXY="$rt_proxy"; ALL_PROXY="$rt_proxy"
    http_proxy="$rt_proxy"; https_proxy="$rt_proxy"; all_proxy="$rt_proxy"
    export HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
    unset NO_PROXY no_proxy 2>/dev/null || true
  fi
fi
exec /opt/pwnix-cloud/venv-cloud-enum/bin/python /opt/cloud-enum/cloud_enum.py "$@"
`
const cloudToolsWaitScript = `#!/bin/sh
# Waiting entrypoint for hardened cloud tool containers. The sandbox starts the
# container with a read-only rootfs and an empty /run/pwnix-cloud tmpfs, uploads
# credential files post-start, then creates /run/pwnix-cloud/.ready. Only after
# that marker exists does this entrypoint exec the fixed wrapper command.
set -eu
ready_path="/run/pwnix-cloud/.ready"
max_ticks="${PWNIX_CLOUD_WAIT_TICKS:-120}"
tick=0
while [ ! -e "$ready_path" ]; do
  tick=$((tick + 1))
  if [ "$tick" -gt "$max_ticks" ]; then
    echo "pwnix-cloud-wait: timeout waiting for ${ready_path}" >&2
    exit 124
  fi
  sleep 1
done
if [ "$#" -eq 0 ]; then
  echo "pwnix-cloud-wait: no command supplied" >&2
  exit 2
fi
exec "$@"
`
const cloudToolsPacuRequirements = `awscli==1.29.85 \
    --hash=sha256:fcb5e3debbcabfd3db1126d1ac040fd6ec7d9b2df9e18cd6040f02ccaf3a73ed \
    --hash=sha256:36715409d1103114a66eb204fd5d7e8928cf991b6cf4d62f7735a67a397ac5c1
blessed==1.30.0 \
    --hash=sha256:4061a9f10dd22798716c2548ba36385af6a29d856c897f367c6ccc927e0b3a5a \
    --hash=sha256:4d547019d7b40fc5420ea2ba2bc180fdccc31d6715298e2b49ffa7b020d44667
boto3==1.28.85 \
    --hash=sha256:1fb7e7ba32a6701990168eb7a08e1fb624ae48130784dfab25904ed47deabb31 \
    --hash=sha256:96b4cb2708933cef7dbe1177df37ef0593839942978784147aade0e49511eb2b
botocore==1.31.85 \
    --hash=sha256:b8f35d65f2b45af50c36fc25cc1844d6bd61d38d2148b2ef133b8f10e198555d \
    --hash=sha256:ce58e688222df73ec5691f934be1a2122a52c9d11d3037b586b3fff16ed6d25f
certifi==2026.1.4 \
    --hash=sha256:9943707519e4add1115f44c2bc244f782c0249876bf51b6599fee1ffbedd685c \
    --hash=sha256:ac726dd470482006e014ad384921ed6438c457018f4b3d204aea4281258b2120
cffi==2.0.0 \
    --hash=sha256:3925dd22fa2b7699ed2617149842d2e6adde22b262fcbfada50e3d195e4b3a94 \
    --hash=sha256:2c8f814d84194c9ea681642fd164267891702542f028a15fc97d4674b6206187 \
    --hash=sha256:44d1b5909021139fe36001ae048dbdde8214afa20200eda0f64c068cac5d5529
chalice==1.32.0 \
    --hash=sha256:671fdf45b8fe9315a29acb63a0accfdff60dfc582ea4faf54f0d463323930542 \
    --hash=sha256:c1d469316747ef8850b4b286c60bcf8c53da3bab1a2042d7551284aa8be06af2
charset-normalizer==3.4.4 \
    --hash=sha256:21d142cc6c0ec30d2efee5068ca36c128a30b0f2c53c1c07bd78cb6bc1d3be5f \
    --hash=sha256:780236ac706e66881f3b7f2f32dfe90507a09e67d1d454c762cf642e6e1586e0 \
    --hash=sha256:7a32c560861a02ff789ad905a2fe94e3f840803362c84fecf1851cb4cf3dc37f \
    --hash=sha256:94537985111c35f28720e43603b8e7b43a6ecfb2ce1d3058bbe955b73404e21a
click==8.3.1 \
    --hash=sha256:981153a64e25f12d547d3426c367a4857371575ee7ad18df2a6183ab0545b2a6 \
    --hash=sha256:12ff4785d337a1bb490bb7e9c2b1ee5da3112e94a8622f26a6c77f5d2fc6842a
colorama==0.4.4 \
    --hash=sha256:9f47eda37229f68eee03b24b9748937c7dc3868f906e8ba69fbcbdd3bc5dc3e2 \
    --hash=sha256:5941b2b48a20143d2267e95b1c2a7603ce057ee39fd88e7329b0c292aa16869b
cryptography==46.0.5 \
    --hash=sha256:890bcb4abd5a2d3f852196437129eb3667d62630333aacc13dfd470fad3aaa82 \
    --hash=sha256:80a8d7bfdf38f87ca30a5391c0c9ce4ed2926918e017c29ddf643d0ed2778ea1 \
    --hash=sha256:9f16fbdf4da055efb21c22d81b89f155f02ba420558db21288b3d0035bafd5f4 \
    --hash=sha256:ced80795227d70549a411a4ab66e8ce307899fad2220ce5ab2f296e687eacde9 \
    --hash=sha256:abace499247268e3757271b2f1e244b36b06f8515cf27c4d49468fc9eb16e93d
docutils==0.16 \
    --hash=sha256:0c5b78adfbf7762415433f5515cd5c9e762339e23369dbe8000d84a4bf4ab3af \
    --hash=sha256:c2de3a60e9e7d07be26b7f2b00ca0309c207e06c100f9cc2a94931fc75a478fc
dsnap==1.0.1 \
    --hash=sha256:8c5c08c3cd5cbdcf2b1157702e4755b9becbb85d69a89e9befcc9ede685141d1 \
    --hash=sha256:ab2f0d25389e0a901923e700d0918739d75273b5987dfcb9ca74783c6b153e9c
ecdsa==0.19.1 \
    --hash=sha256:30638e27cf77b7e15c4c4cc1973720149e1033827cfd00661ca5c8cc0cdb24c3 \
    --hash=sha256:478cba7b62555866fcb3bb3fe985e06decbdb68ef55713c4e5ab98c57d508e61
editor==1.7.0 \
    --hash=sha256:8b1ad5e99846b076b96b18f7bc39ae21952c8e20d375c3f8f98fd02cacf19367 \
    --hash=sha256:979b25e3f7e0386af4478e7392ecb99e6c16a42db7c4336d6b16658fa0449fb3
envs==1.4 \
    --hash=sha256:4a1fcf85e4d4443e77c348ff7cdd3bfc4c0178b181d447057de342e4172e5ed1 \
    --hash=sha256:9d8435c6985d1cdd68299e04c58e2bdb8ae6cf66b2596a8079e6f9a93f2a0398
greenlet==3.3.2 \
    --hash=sha256:4c956a19350e2c37f2c48b336a3afb4bff120b36076d9d7fb68cb44e05d95b79 \
    --hash=sha256:6c6f8ba97d17a1e7d664151284cb3315fc5f8353e75221ed4324f84eb162b395 \
    --hash=sha256:2eaf067fc6d886931c7962e8c6bede15d2f01965560f3359b27c80bde2d151f2
idna==3.11 \
    --hash=sha256:771a87f49d9defaf64091e6e6fe9c18d4833f140bd19464795bc32d966ca37ea \
    --hash=sha256:795dafcc9c04ed0c1fb032c2aa73654d8e8c5023a7df64a53f39190ada629902
inquirer==3.4.1 \
    --hash=sha256:717bf146d547b595d2495e7285fd55545cff85e5ce01decc7487d2ec6a605412 \
    --hash=sha256:60d169fddffe297e2f8ad54ab33698249ccfc3fc377dafb1e5cf01a0efb9cbe5
jmespath==1.1.0 \
    --hash=sha256:a5663118de4908c91729bea0acadca56526eb2698e83de10cd116ae0f4e97c64 \
    --hash=sha256:472c87d80f36026ae83c6ddd0f1d05d4e510134ed462851fd5f754c8c3cbb88d
jq==1.11.0 \
    --hash=sha256:d2ac5087d6d16929cf0f9918ed83b3d4c5d765bd160d3af125131bb124001d3a \
    --hash=sha256:a8a67a52445535edffe10733b9da493134bfbf354acdbeb29d9ef28fd39938ac \
    --hash=sha256:67f1032e3a61b4e5dcdd4e390527b0000db521ac9872b64517c83c5f71ef8450
packaging==26.0 \
    --hash=sha256:b36f1fef9334a5588b4166f8bcd26a14e521f2b55e6b9de3aaa80d3ff7a37529 \
    --hash=sha256:00243ae351a257117b6a241061796684b084ed1c516a08c48a3f7e147a9d80b4
pip==25.0.1 \
    --hash=sha256:c46efd13b6aa8279f33f2864459c8ce587ea6a1a59ee20de055868d8f7688f7f \
    --hash=sha256:88f96547ea48b940a3a385494e181e29fb8637898f88d88737c5049780f196ea
policyuniverse==1.5.1.20231109 \
    --hash=sha256:0b0ece0ee8285af31fc39ce09c82a551ca62e62bc2842e23952503bccb973321 \
    --hash=sha256:74e56d410560915c2c5132e361b0130e4bffe312a2f45230eac50d7c094bc40a
pyasn1==0.6.2 \
    --hash=sha256:1eb26d860996a18e9b6ed05e7aae0e9fc21619fcee6af91cca9bad4fbea224bf \
    --hash=sha256:9b59a2b25ba7e4f8197db7686c09fb33e658b98339fadb826e9512629017833b
pycognito==2023.5.0 \
    --hash=sha256:0a73c2bdc966465df3a61cba445f58beee9734638be7b10681792725651168eb \
    --hash=sha256:3843cfff56969f7c4b0b2fd499877941d0bf33e39c4541dc896c2b83bef5db24
pycparser==3.0 \
    --hash=sha256:b727414169a36b7d524c1c3e31839a521725078d7b2ff038656844266160a992 \
    --hash=sha256:600f49d217304a5902ac3c37e1281c9fe94e4d0489de643a9504c5cdfdfc6b29
pypng==0.20220715.0 \
    --hash=sha256:4a43e969b8f5aaafb2a415536c1a8ec7e341cd6a3f957fd5b5f32a4cfeed902c \
    --hash=sha256:739c433ba96f078315de54c0db975aee537cbc3e1d0ae4ed9aab0ca1e427e2c1
python-dateutil==2.9.0.post0 \
    --hash=sha256:a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427 \
    --hash=sha256:37dd54208da7e1cd875388217d5e00ebd4179249f90fb72437e91a35459a0ad3
python-jose==3.5.0 \
    --hash=sha256:abd1202f23d34dfad2c3d28cb8617b90acf34132c7afd60abd0b0b7d3cb55771 \
    --hash=sha256:fb4eaa44dbeb1c26dcc69e4bd7ec54a1cb8dd64d3b4d81ef08d90ff453f2b01b
pyyaml==6.0.3 \
    --hash=sha256:8dc52c23056b9ddd46818a57b78404882310fb473d63f17b07d5c40421e47f8e \
    --hash=sha256:41715c910c881bc081f1e8872880d3c650acf13dfa8214bad49ed4cede7c34ea \
    --hash=sha256:d76623373421df22fb4cf8817020cbb7ef15c725b9d5e45f17e189bfc384190f
qrcode==8.2 \
    --hash=sha256:16e64e0716c14960108e85d853062c9e8bba5ca8252c0b4d0231b9df4060ff4f \
    --hash=sha256:35c3f2a4172b33136ab9f6b3ef1c00260dd2f66f858f24d88418a015f446506c
readchar==4.2.1 \
    --hash=sha256:a769305cd3994bb5fa2764aa4073452dc105a4ec39068ffe6efd3c20c60acc77 \
    --hash=sha256:91ce3faf07688de14d800592951e5575e9c7a3213738ed01d394dcc949b79adb
requests==2.32.5 \
    --hash=sha256:2462f94637a34fd532264295e186976db0f5d453d1cdd31473c85a6a161affb6 \
    --hash=sha256:dbba0bac56e100853db0ea71b82b4dfd5fe2bf6d3754a8893c3af500cec7d7cf
rsa==4.7.2 \
    --hash=sha256:78f9a9bf4e7be0c5ded4583326e7461e3a3c5aae24073648b4bdfa797d78c9d2 \
    --hash=sha256:9d689e6ca1b3038bc82bf8d23e944b6b6037bc02301a574935b2dd946e0353b9
runs==1.3.0 \
    --hash=sha256:e71a551cfa8da9ef882cac1d5a108bda78c9edee5b8d87e37c1003da5b6a7bed \
    --hash=sha256:cca304b631dbefec598c7bfbcfb50d6feace6d3a968734b67fd42d3c728f5a05
s3transfer==0.7.0 \
    --hash=sha256:10d6923c6359175f264811ef4bf6161a3156ce8e350e705396a7557d6293c33a \
    --hash=sha256:fd3889a66f5fe17299fe75b82eae6cf722554edca744ca5d5fe308b104883d2e
setuptools==82.0.0 \
    --hash=sha256:70b18734b607bd1da571d097d236cfcfacaf01de45717d59e6e04b96877532e0 \
    --hash=sha256:22e0a2d69474c6ae4feb01951cb69d515ed23728cf96d05513d36e42b62b37cb
six==1.17.0 \
    --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 \
    --hash=sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81
sqlalchemy==2.0.48 \
    --hash=sha256:546572a1793cc35857a2ffa1fe0e58571af1779bcc1ffa7c9fb0839885ed69a9 \
    --hash=sha256:07edba08061bc277bfdc772dd2a1a43978f5a45994dd3ede26391b405c15221e \
    --hash=sha256:a66fe406437dd65cacd96a72689a3aaaecaebbcd62d81c5ac1c0fdbeac835096 \
    --hash=sha256:5ca74f37f3369b45e1f6b7b06afb182af1fd5dde009e4ffd831830d98cbe5fe7
sqlalchemy-utils==0.41.2 \
    --hash=sha256:85cf3842da2bf060760f955f8467b87983fb2e30f1764fd0e24a48307dc8ec6e \
    --hash=sha256:bc599c8c3b3319e53ce6c5c3c471120bd325d0071fb6f38a10e924e3d07b9990
toml==0.10.2 \
    --hash=sha256:806143ae5bfb6a3c6e736a764057db0e6a0e05e338b5630894a5f779cabb4f9b \
    --hash=sha256:b3bda1d108d5dd99f4a20d24d9c348e91c4db7ab1b749200bded2f839ccbe68f
types-urllib3==1.26.25.14 \
    --hash=sha256:9683bbb7fb72e32bfe9d2be6e04875fbe1b3eeec3cbb4ea231435aa7fd6b4f0e \
    --hash=sha256:229b7f577c951b8c1b92c1bc2b2fdb0b49847bd2af6d1cc2a2e3dd340f3bda8f
typing-extensions==4.15.0 \
    --hash=sha256:f0fa19c6845758ab08074a0cfa8b7aecb71c999ca73d62883bc25cc018c4e548 \
    --hash=sha256:0cea48d173cc12fa28ecabc3b837ea3cf6f38c6d1136f85cbaaf598984861466
urllib3==1.26.20 \
    --hash=sha256:0ed14ccfbf1c30a9072c7ca157e4319b70d65f623e91e7b32fadb2853431016e \
    --hash=sha256:40c2dc0c681e47eb8f90e7e27bf6ff7df2e677421fd46756da1161c39ca70d32
wcwidth==0.6.0 \
    --hash=sha256:1a3a1e510b553315f8e146c54764f4fb6264ffad731b3d78088cdb1478ffbdad \
    --hash=sha256:cdc4e4262d6ef9a1a57e018384cbeb1208d8abbc64176027e2c2455c81313159
wheel==0.46.3 \
    --hash=sha256:4b399d56c9d9338230118d705d9737a2a468ccca63d5e813e2a4fc7815d8bc4d \
    --hash=sha256:e3e79874b07d776c40bd6033f8ddf76a7dad46a7b8aa1b2787a83083519a1803
xmod==1.9.0 \
    --hash=sha256:0a549a055e0391a53e356a63552baa7e562560a6e9423c1437cb53b5d4f697a0 \
    --hash=sha256:98b2e7e8e659c51b635f4e98faf3fa1f3f96dab2805f19ddd6e352bbb4d23991
`
const cloudToolsCloudEnumRequirements = `certifi==2026.11.20 \
    --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f \
    --hash=sha256:af1cb240a8133f105aa52684a3a3258339d7f2fd0bd4e2812698ff5cf5588c4e
charset-normalizer==3.5.3 \
    --hash=sha256:1b2704f4651539eab50ba104a975b96c3cd5246011aa0755d2dd71ac12546644 \
    --hash=sha256:366f5efe95a6149ecbcebf779c2594a6a4ff6fc116402826c72ed0eccd6aabe9 \
    --hash=sha256:87f7d6c595465a25d33fa3d5215a571a98c4cad00ead3ad18ebfb62adb3d3e6e \
    --hash=sha256:3e8da696ef1935a019c10ec16555a062183ddf6d5901e296edeca4b2a8f84e1d \
    --hash=sha256:96e268b0cbda016ac519513294fcd17032264085b600abaac58b93049477e132 \
    --hash=sha256:a250888753faa289e2997962fbb17c4960cbdb58575533ca6fceee68c224bdff
dnspython==2.9.2 \
    --hash=sha256:af15f7d385a6ae2fb35a796fde2138004c8c42c7389090e2addc83e3b3340fd8 \
    --hash=sha256:8d4d39a513e649d634004ce4d39ade2352efcea472a0247535a5c2d18a9d7ba9
idna==3.22 \
    --hash=sha256:31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4 \
    --hash=sha256:136575f565152762663bf6bd8c7f11b78fc2e31c9b7bc2305c5a7bc61b7788ed
requests==2.34.2 \
    --hash=sha256:2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0 \
    --hash=sha256:f288924cae4e29463698d6d60bc6a4da69c89185ad1e0bcc4104f584e960b9ed
requests-futures==1.1.0 \
    --hash=sha256:c9bd8a88d27630a5b418a809f1a89d451d4bc4bdca87c07a50735ab6f66f423a \
    --hash=sha256:f839cf536e6638a6e0ca1cfd54ac761bf3bb2b5a7ecf9349557e53acc5244d36
urllib3==2.8.1 \
    --hash=sha256:12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435 \
    --hash=sha256:e7d3300530d62cdca7358781619e2d9ec169098e948ec0a2c5bef45b652f6b95
`
const cloudScoutsuiteDockerfile = `# Pinned separate ScoutSuite image (pwnix-cloud-scoutsuite:local) built lazily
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
`
const cloudScoutsuiteWrapper = `#!/bin/sh
# Fixed-path wrapper for ScoutSuite. The fixed cloud context flags are
# translated to provider CLI arguments; credential file paths come from the
# standard environment variables supplied by the sandbox.
set -eu
export HOME="${HOME:-/tmp}"
export PYTHONUNBUFFERED=1
rt_cloud_dir="${PWNIX_CLOUD_DIR:-/run/pwnix-cloud}"
if [ -r "${rt_cloud_dir}/proxy-url" ]; then
  rt_proxy="$(cat "${rt_cloud_dir}/proxy-url")"
  if [ -n "$rt_proxy" ]; then
    HTTP_PROXY="$rt_proxy"; HTTPS_PROXY="$rt_proxy"; ALL_PROXY="$rt_proxy"
    http_proxy="$rt_proxy"; https_proxy="$rt_proxy"; all_proxy="$rt_proxy"
    export HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
    unset NO_PROXY no_proxy 2>/dev/null || true
  fi
fi
case "${1:-}" in
  --version|--help|-h|version)
    exec /opt/pwnix-cloud/venv-scoutsuite/bin/scout "$@"
    ;;
esac
if [ "$#" -lt 13 ]; then
  echo "pwnix-cloud-scoutsuite: missing fixed cloud context flags" >&2
  exit 64
fi
if [ "$1" != "--provider" ] || [ "$3" != "--account-id" ] || [ "$5" != "--account-ref" ] || [ "$7" != "--region" ] || [ "$9" != "--endpoint" ] || [ "${11}" != "--profile" ] || [ "${12}" != "pwnix-cloud" ] || [ "${13}" != "--output=json" ]; then
  echo "pwnix-cloud-scoutsuite: invalid fixed cloud context flags" >&2
  exit 64
fi
rt_provider="$2"
rt_account_id="$4"
rt_account_ref="$6"
rt_region="$8"
rt_endpoint="${10}"
case "$rt_provider" in aws|azure|gcp) ;; *) echo "pwnix-cloud-scoutsuite: unsupported provider" >&2; exit 64 ;; esac
case "$rt_account_id" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-cloud-scoutsuite: invalid account id" >&2; exit 64 ;; esac
case "$rt_account_ref" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-cloud-scoutsuite: invalid account ref" >&2; exit 64 ;; esac
case "$rt_region" in ""|*[!A-Za-z0-9._:-]*) echo "pwnix-cloud-scoutsuite: invalid region" >&2; exit 64 ;; esac
case "$rt_endpoint" in ""|*[!A-Za-z0-9._:/~-]*) echo "pwnix-cloud-scoutsuite: invalid endpoint" >&2; exit 64 ;; esac
shift 13
if [ "$rt_provider" = "aws" ]; then
  export AWS_ENDPOINT_URL="$rt_endpoint"
fi
set -- "$rt_provider" --region "$rt_region" --profile pwnix-cloud "$@"
exec /opt/pwnix-cloud/venv-scoutsuite/bin/scout "$@"
`
const cloudScoutsuiteWaitScript = `#!/bin/sh
# Waiting entrypoint for hardened cloud tool containers. The sandbox starts the
# container with a read-only rootfs and an empty /run/pwnix-cloud tmpfs, uploads
# credential files post-start, then creates /run/pwnix-cloud/.ready. Only after
# that marker exists does this entrypoint exec the fixed wrapper command.
set -eu
ready_path="/run/pwnix-cloud/.ready"
max_ticks="${PWNIX_CLOUD_WAIT_TICKS:-120}"
tick=0
while [ ! -e "$ready_path" ]; do
  tick=$((tick + 1))
  if [ "$tick" -gt "$max_ticks" ]; then
    echo "pwnix-cloud-wait: timeout waiting for ${ready_path}" >&2
    exit 124
  fi
  sleep 1
done
if [ "$#" -eq 0 ]; then
  echo "pwnix-cloud-wait: no command supplied" >&2
  exit 2
fi
exec "$@"
`
const cloudScoutsuiteRequirements = `aiohappyeyeballs==2.7.1 \
    --hash=sha256:9243213661e29250eb41368e5daa826fc017156c3b8a11440826b2e3ed376472 \
    --hash=sha256:065665c041c42a5938ed220bdcd7230f22527fbec085e1853d2402c8a3615d9d
aiohttp==3.14.5 \
    --hash=sha256:19e2ba471507c34f8252402ab50f5ab512398b9ea8c8f1cb26beb3f75793ba30 \
    --hash=sha256:3be7dd397d64ca3e1869626fa9318aaebb54b7bf93bc72d7a205448d83e4f748 \
    --hash=sha256:efc21a454892828368b11c2c780de0ff8bc991f73f6b99c6b66e56205470929b \
    --hash=sha256:5558a7f5a05af9ecf744af91e5baefc436f93c9333e656c27ec253f9a6bbe178
aiosignal==1.4.0 \
    --hash=sha256:053243f8b92b990551949e63930a839ff0cf0b0ebbe0597b0f3fb19e1a0fe82e \
    --hash=sha256:f47eecd9468083c2029cc99945502cb7708b082c232f9aca65da147157b251c7
aliyun-python-sdk-actiontrail==2.2.0 \
    --hash=sha256:47947406412953a5cdcc38cb87814742c75338ae9a16df6346423697d9387b0f \
    --hash=sha256:572e3049529fd6c21974fd2e4fc98b057d2c85ca1d90ca23425c22288d265a37
aliyun-python-sdk-core==2.16.1 \
    --hash=sha256:0f25a6e8ec1ea29c76610278cff81cbff85149a6e692bf2398a6f9b77e5e7424
aliyun-python-sdk-ecs==4.24.83 \
    --hash=sha256:e9ecb5ce1c49aaad4825de213e3470a4f4d10d0da656aa4cbf28836478bec93a \
    --hash=sha256:37f51e64950ff2fb41f627b7cecfdeec7a6b12b4848ff4b8473dfd5f79272fe1
aliyun-python-sdk-kms==2.16.5 \
    --hash=sha256:24b6cdc4fd161d2942619479c8d050c63ea9cd22b044fe33b60bbb60153786f0 \
    --hash=sha256:f328a8a19d83ecbb965ffce0ec1e9930755216d104638cd95ecd362753b813b3
aliyun-python-sdk-ocs==0.0.4 \
    --hash=sha256:361a3c2db0245894de80678366307def76141324d6ce32eb7f119aa981d3ec01
aliyun-python-sdk-ram==3.3.1 \
    --hash=sha256:cc07710c80fb3c350fff346708bf1c95b177eaaa24a62ef99b5eafd3b882dea7 \
    --hash=sha256:0fd482d57767862cd9dbd6c992ba3c442b8e199d43bdf2b336b5d41a4edc7957
aliyun-python-sdk-rds==2.7.53 \
    --hash=sha256:37f6256630341caedc8f47fc6f65e883f6d5e3f529c52d39080eddb84df90de6 \
    --hash=sha256:057b4da4e3b645477e5702dfe010a5aa9ef21b96b4d0df8be395db39e0a4de0e
aliyun-python-sdk-sts==3.1.3 \
    --hash=sha256:c3e0f2ba08bbef729e4d32d9fbc75ae11fac3ca9fec44622bb9eda1e236749a4 \
    --hash=sha256:22fedb8bad13f966e711a1f4662eed7b9db33441bc05aa4b0f918aa01e09b967
aliyun-python-sdk-vpc==3.0.48 \
    --hash=sha256:b3915d281bb75e6b1a23f081426721fa902eb606f5820dc2f9a71cfa710c46e1
annotated-doc==0.0.7 \
    --hash=sha256:6bc31bbbec6dfaaedc1676dbc11dbda96fe22a2b5c400e9ebad113fec44a9dc6 \
    --hash=sha256:0a30ef8f5322a4173720ae6712dc9a5e58f5a19868f3f167b4b5778db066c2b5
annotated-types==0.8.0 \
    --hash=sha256:f072f4d804ea359e4eaf198b1af7a8b0943881a87f31bb764f8bf219bb9419e0 \
    --hash=sha256:13b2beaad985e05e2d6407ee4c4f35590b11f8d693a258a561055cac8f64cab7
asn1crypto==1.5.1 \
    --hash=sha256:db4e40728b728508912cbb3d44f19ce188f218e9eba635821bb4b68564f8fd67 \
    --hash=sha256:13ae38502be632115abf8a24cbe5f4da52e3b5231990aff31123c805306ccb9c
asyncio-throttle==0.1.1 \
    --hash=sha256:a01a56f3671e961253cf262918f3e0741e222fc50d57d981ba5c801f284eccfe
attrs==26.1.0 \
    --hash=sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309 \
    --hash=sha256:d03ceb89cb322a8fd706d4fb91940737b6642aa36998fe130a9bc96c985eff32
azure-common==1.1.28 \
    --hash=sha256:5c12d3dcf4ec20599ca6b0d3e09e86e146353d443e7fcc050c9a19c1f9df20ad \
    --hash=sha256:4ac0cd3214e36b6a1b6a442686722a5d8cc449603aa833f3f0f40bda836704a3
azure-core==1.41.0 \
    --hash=sha256:522b4011e8180b1a3dcd2024396a4e7fe9ac37fb8597db47163d230b5efe892d \
    --hash=sha256:f46ff5dfcd230f25cf1c19e8a34b8dc08a337b2503e268bb600a16c00db8ad5a
azure-identity==1.5.0 \
    --hash=sha256:1575972d19fe6651256554b2be4c009d2c996d0e86fb8ab4b0a10cc1ee2ef80a \
    --hash=sha256:872adfa760b2efdd62595659b283deba92d47b7a67557eb9ff48f0b5d04ee396
azure-mgmt-authorization==3.0.0 \
    --hash=sha256:b3f9e584b87d5cc39d41283211237945e620c0b868394880aeded80a126b2c40 \
    --hash=sha256:0a5d7f683bf3372236b841cdbd4677f6b08ed7ce41b999c3e644d4286252057d
azure-mgmt-compute==18.2.0 \
    --hash=sha256:8144fe16293faa18c01dd9ff8d4423082ff30370c5f4eb425a2325e2fa1b048b \
    --hash=sha256:599b829f189f2ed2338dad60b823818943bb236cf6e22128d988a8c787c56ebd
azure-mgmt-core==1.6.0 \
    --hash=sha256:0460d11e85c408b71c727ee1981f74432bc641bb25dfcf1bb4e90a49e776dbc4 \
    --hash=sha256:b26232af857b021e61d813d9f4ae530465255cb10b3dde945ad3743f7a58e79c
azure-mgmt-keyvault==8.0.0 \
    --hash=sha256:99da24e9455f195d1e45a605af04d663e15cb5d5eb005b0ef60638474bbb2b3f \
    --hash=sha256:2c974c6114d8d27152642c82a975812790a5e86ccf609bf370a476d9ea0d2e7d
azure-mgmt-monitor==2.0.0 \
    --hash=sha256:af4917df2fe685e3daf25750f3586f11ccd2e7c2da68df392ca093fc3b7b8089 \
    --hash=sha256:e7f7943fe8f0efe98b3b1996cdec47c709765257a6e09e7940f7838a0f829e82
azure-mgmt-network==17.1.0 \
    --hash=sha256:43a1896c4d674ab28c46e2261f128d3ab7a30bcb19cf806f20ff5bccf95187d9 \
    --hash=sha256:f47852836a5960447ab534784a9285696969f007744ba030828da2eab92621ab
azure-mgmt-rdbms==8.0.0 \
    --hash=sha256:910955a5517f44e81cd6b7ba03aba038f3e7105fd651df2f1452bd24625775bd \
    --hash=sha256:8b018543048fc4fddb4155d9f22246ad0c4be2fb582a29dbb21ec4022724a119
azure-mgmt-redis==12.0.0 \
    --hash=sha256:5f1a559ab6d342a4b476d80830086435161f5739bc2a5c2ee564ee0668ee974e \
    --hash=sha256:8ae563e3df82a2f206d0483ae6f05d93d0d1835111c0bbca7236932521eed356
azure-mgmt-resource==15.0.0 \
    --hash=sha256:15bb46ef4b197426ce7ce8080a490c997111f3f3efe9f728cf8dc420982d54a2 \
    --hash=sha256:80ecb69aa21152b924edf481e4b26c641f11aa264120bc322a14284811df9c14
azure-mgmt-security==1.0.0 \
    --hash=sha256:1f7d98e6c3c6623619bb57ff71105e6e8f2f2a82dc820028246a5bea5a915d38 \
    --hash=sha256:ae1cff598dfe80e93406e524c55c3f2cbffced9f9b7a5577e3375008a4c3bcad
azure-mgmt-sql==1.0.0 \
    --hash=sha256:8fae38fc88ba3388b15854f3a8a2c3f8aaeb9cb609ad37b6545abb8d3ae540e6 \
    --hash=sha256:c7904f8798fbb285a2160c41c8bd7a416c6bd987f5d36a9b98c16f41e24e9f47
azure-mgmt-storage==17.0.0 \
    --hash=sha256:671a2c57bff42e32e18ea7891d2b81d6dcdbb454fe60dc7be7ab09b92c11fd01 \
    --hash=sha256:c0e3fd99028d98c80dddabe1c22dfeb3d694e5c1393c6de80766eb240739e4bc
azure-mgmt-web==1.0.0 \
    --hash=sha256:9a40a897e0097849ab15ec16986e24b92cda58e22c95392b48278512a672e319 \
    --hash=sha256:c4b218a5d1353cd7c55b39c9b2bd1b13bfbe3b8a71bc735122b171eab81670d1
boto3==1.45.3 \
    --hash=sha256:814c585630223140830d721bfcf989db9fa508392c72bf13238f9bf370131d26 \
    --hash=sha256:44ce64993ebd67427820b4aa902a80e4f7edd46ea53e4748d1847f606eeb9163
botocore==1.45.3 \
    --hash=sha256:b79df35b609a8452267bacc640665f7a6cfe70a40676320cdbad727ec8a0efda \
    --hash=sha256:c3f8104ab99e0037c8eccd74292c9c1f98ebb466e0f7614055a0bfbcbfcd6dab
certifi==2026.11.20 \
    --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f \
    --hash=sha256:af1cb240a8133f105aa52684a3a3258339d7f2fd0bd4e2812698ff5cf5588c4e
cffi==2.1.1 \
    --hash=sha256:208f941bb9d18e768138677f0a6d2ce01f590df56043dda1df1535ac57c88517 \
    --hash=sha256:210019b6c7cf07f081b4c54635c8cf744377001350e29cc0f81c4377b4797735 \
    --hash=sha256:dd31f52ea1086513bb9df30f8fcee9b8918323ae067a3d5b78bc826a000712be
charset-normalizer==3.5.3 \
    --hash=sha256:1b2704f4651539eab50ba104a975b96c3cd5246011aa0755d2dd71ac12546644 \
    --hash=sha256:366f5efe95a6149ecbcebf779c2594a6a4ff6fc116402826c72ed0eccd6aabe9 \
    --hash=sha256:87f7d6c595465a25d33fa3d5215a571a98c4cad00ead3ad18ebfb62adb3d3e6e \
    --hash=sha256:3e8da696ef1935a019c10ec16555a062183ddf6d5901e296edeca4b2a8f84e1d \
    --hash=sha256:96e268b0cbda016ac519513294fcd17032264085b600abaac58b93049477e132 \
    --hash=sha256:a250888753faa289e2997962fbb17c4960cbdb58575533ca6fceee68c224bdff
cheroot==11.1.2 \
    --hash=sha256:0f6c0ba05c00fbc869fb46b1de4ec2384e1d85418ae963d3bc10ae83b688dbfa \
    --hash=sha256:bfb70c49663f63b0440f2b54dbc6b0d1650e56dfe4e2641f59b2c6f727b44aca
CherryPy==18.10.0 \
    --hash=sha256:129e444b9a63cea4e765481b156376f1cfe319e64caaaec2485636532373b298 \
    --hash=sha256:6c70e78ee11300e8b21c0767c542ae6b102a49cac5cfd4e3e313d7bb907c5891
cherrypy-cors==1.7.0 \
    --hash=sha256:9cdeddcad89efba5a7bed06ed80150ef7cc418899209e6507481e84be7df6eea \
    --hash=sha256:83384cd664a7ab8b9ab7d4926fe9713acfe0bce3665ee28189a0fa04b9f212d6
circuitbreaker==2.3.0 \
    --hash=sha256:1be3c42840d623eb656c76c64fd8364d7c03f1081decda2b0af84e974be073fc \
    --hash=sha256:8c5a3f39eea40a52ba09c0a356b8da872b7d71608408c79b66d3c7516632b8c2
coloredlogs==10.0 \
    --hash=sha256:34fad2e342d5a559c31b6c889e8d14f97cb62c47d9a2ae7b5ed14ea10a79eff8 \
    --hash=sha256:b869a2dda3fa88154b9dd850e27828d8755bfab5a838a1c97fbc850c6e377c36
crc32c==2.8 \
    --hash=sha256:ecf66cf90266d9c15cea597d5cc86c01917cd1a238dc3c51420c7886fa750d7e \
    --hash=sha256:59eee5f3a69ad0793d5fa9cdc9b9d743b0cd50edf7fccc0a3988a821fef0208c \
    --hash=sha256:578728964e59c47c356aeeedee6220e021e124b9d3e8631d95d9a5e5f06e261c
crcmod==1.7 \
    --hash=sha256:dc7051a0db5f2bd48665a990d3ec1cc305a466a77358ca4492826f41f283601e
cryptography==50.0.2 \
    --hash=sha256:25784ce8b9621c90c643efb9e1e2162ab3b0224cae446ad5e70e7fcb1ce18b51 \
    --hash=sha256:85d0d9a31b9098e98534226d5686b47264b95e62ce459dc2e62fdfc809f9fe93 \
    --hash=sha256:7a8701d6b584d76e909e3d305b7d126b41439876a5aaf76cddc67fc230eafa2e \
    --hash=sha256:ce47f66801c20ec6c6632453bb5960fe38939e9306970b48b3a5a26de7745d94 \
    --hash=sha256:7b46165bb56eb4704e2eaaf86f3c940d19154535d9b0ca7d6d590b04060e00d5
durationpy==0.12 \
    --hash=sha256:a102cfd01a9881dc2c9c91c061e9ad22953623ddc95c329d837a44e0c335e796 \
    --hash=sha256:03e8223034b4a874c1c0022672aead4e6d7ed792bb418be3c5616f6494eb14cc
frozenlist==1.8.0 \
    --hash=sha256:405e8fe955c2280ce66428b3ca55e12b3c4e9c336fb2103a4937e891c69a4a29 \
    --hash=sha256:776f352e8329135506a1d6bf16ac3f87bc25b28e765949282dcc627af36123aa \
    --hash=sha256:0c18a16eab41e82c295618a77502e17b195883241c563b00f0aa5106fc4eaa0d \
    --hash=sha256:3ede829ed8d842f6cd48fc7081d7a41001a56f1f38603f9d49bf3020d59a31ad
google-api-core==1.34.1 \
    --hash=sha256:52bcc9d9937735f8a3986fa0bbf9135ae9cf5393a722387e5eced520e39c774a \
    --hash=sha256:3399c92887a97d33038baa4bfd3bf07acc05d474b0171f333e1f641c1364e552
google-api-python-client==2.204.1 \
    --hash=sha256:26012074fbe9191b93f910d57083be17dfa9ba9a7da6382466058a3e175873a1 \
    --hash=sha256:3ceead4353da46a8f9ee8b72e8685a548e9def14ccb4bb98b53d5f869c2f2391
google-auth==2.63.7 \
    --hash=sha256:f16b9bebc3ce358cbc1196d2ce052c8aad0742a0ab869ec07f85de586abb6058 \
    --hash=sha256:98b2b03bdd951e643512e34d3da528c1a7af85d4d2fead61512c3f5a89a3b944
google-auth-httplib2==0.4.4 \
    --hash=sha256:bbe5d7b2401bb3a4017f4720e1e91bd273ab9a2bb60b84e65edbc0de127852da \
    --hash=sha256:b931de392c20cfaa351cd789274922bd8cdc001e0e9e96de31b39d71347f8e16
google-cloud-appengine-logging==1.8.0 \
    --hash=sha256:a4ce9ce94a9fd8c89ed07fa0b06fcf9ea3642f9532a1be1a8c7b5f82c0a70ec6 \
    --hash=sha256:84b705a69e4109fc2f68dfe36ce3df6a34d5c3d989eee6d0ac1b024dda0ba6f5
google-cloud-audit-log==0.4.0 \
    --hash=sha256:6b88e2349df45f8f4cc0993b687109b1388da1571c502dc1417efa4b66ec55e0 \
    --hash=sha256:8467d4dcca9f3e6160520c24d71592e49e874838f174762272ec10e7950b6feb
google-cloud-container==2.63.0 \
    --hash=sha256:052f3f534b282f8497af52362331bfea8ba9c0b19222c9a2226b83caabc9789c \
    --hash=sha256:6d634073cfd01623639b6b2e5b9b9cc34ae2075121bf88c136e440bb6a3a2f87
google-cloud-core==2.5.0 \
    --hash=sha256:67d977b41ae6c7211ee830c7912e41003ea8194bff15ae7d72fd6f51e57acabc \
    --hash=sha256:7c1b7ef5c92311717bd05301aa1a91ffbc565673d3b0b4163a52d8413a186963
google-cloud-iam==2.21.0 \
    --hash=sha256:1b4a21302b186a31f3a516ccff303779638308b7c801fb61a2406b6a0c6293c4 \
    --hash=sha256:fc560527e22b97c6cbfba0797d867cf956c727ba687b586b9aa44d78e92281a3
google-cloud-kms==1.3.0 \
    --hash=sha256:3ca520b8eeed507f694a17f93d88ff832ecfc23ad97f1f77d476ea5ccc5b0a43 \
    --hash=sha256:ef62aba9f91d590755815e3e701aa5b09f507ee9b7a0acce087f5c427fe1649e
google-cloud-logging==3.14.0 \
    --hash=sha256:4767ebdb3b46a3052d5185a7d5cf02829d33ea12a0aab1d57221110d581b9e1a \
    --hash=sha256:361e83cd692fecc7da10351f641c474591f586f234fc49394db4ba5c8c5994a7
google-cloud-monitoring==1.1.0 \
    --hash=sha256:81e387363b49298ff420893ab6e899d8045d74106f8510f417e482bf35e5350e \
    --hash=sha256:30632fa7aad044a3b4e2b662e6ba99f29f60064c1cfc88bbf4d175c1a12ced66
google-cloud-resource-manager==1.14.0 \
    --hash=sha256:4860c3ea9ace760b317ea90d4e27f1b32e54ededdcc340a7cb70c8ef238d8f7c \
    --hash=sha256:daa70a3a4704759d31f812ed221e3b6f7b660af30c7862e4a0060ea91291db30
google-cloud-storage==2.14.0 \
    --hash=sha256:8641243bbf2a2042c16a6399551fbb13f062cbc9a2de38d6c0bb5426962e9dbd \
    --hash=sha256:2d23fcf59b55e7b45336729c148bb1c464468c69d5efbaee30f7201dd90eb97e
google-crc32c==1.9.1 \
    --hash=sha256:e47d676744bbfbabe31c9d05f3edb826456b0f38a2522709c10f75975c628c08
google-resumable-media==2.11.1 \
    --hash=sha256:295299bf590682f1bdeb381cec845e3c95c04b1efa7c118342c2fca2d47b2d38 \
    --hash=sha256:e00ecb2af9297fcd49a5b5fd444130f62b3b239f93ced529d61c0046d022e0af
googleapis-common-protos==1.73.0 \
    --hash=sha256:dfdaaa2e860f242046be561e6d6cb5c5f1541ae02cfbcb034371aadb2942b4e8 \
    --hash=sha256:778d07cd4fbeff84c6f7c72102f0daf98fa2bfd3fa8bea426edc545588da0b5a
grpc-google-iam-v1==0.12.7 \
    --hash=sha256:834da89f4c4a2abbe842a793ed20fc6d9a77011ef2626755b1b89116fb9596d7 \
    --hash=sha256:009197a7f1eaaa22149c96e5e054ac5934ba7241974e92663d8d3528a21203d1
grpcio==1.86.1 \
    --hash=sha256:1a975c4003ae92965a404bc2baa50abd9e0811951f478fa18c0056ee9a509a14 \
    --hash=sha256:ccaa217907b4ed3fb4e26295498cb15afb6f4792945b9bf7358c5cc5d6f3e078 \
    --hash=sha256:46458eb6eb1e12552f14fd6ef2d69cab1829828072553d41feb0ba4ec0128ce8
grpcio-status==1.49.0rc1 \
    --hash=sha256:d072eb0ece783841c1c0d0c203c63fd61b1eb9945ea453f6bb602122198b3cb2 \
    --hash=sha256:9a9253d863dba4c573a1734055c5f63fe5b9fc49feff55099fe79866ae64c877
httpagentparser==1.9.9 \
    --hash=sha256:755898cc96e796f6bf5327b604a81502622fd00637ef319af133a6ffd1a3e753 \
    --hash=sha256:23bcaf09325b17af7634283ca64da23f485c5d83b9481ff6d88413a7c5bc6de9
httplib2==0.32.1 \
    --hash=sha256:82e7a6ab08fcb27879864ddf63dbb529fb032ca336c331cb1597d6dd8b47c92e \
    --hash=sha256:37900eb8a74576bd99fc39ae1dc8409f95f965d45b56cbcb2194bb55f58a90e1
httplib2shim==0.0.3 \
    --hash=sha256:7c61daebd93ed7930df9ded4dbf47f87d35a8f29363d6e399fbf9fec930f8d17
humanfriendly==10.1 \
    --hash=sha256:4b81ab6caae69668d04ba85f5446bf193a96e98ecc585ed211043892e912ac87 \
    --hash=sha256:d3bb27038cff25c78e64cf09b3cd55bc7016f30f8e255d11022cc5883af17784
idna==3.22 \
    --hash=sha256:31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4 \
    --hash=sha256:136575f565152762663bf6bd8c7f11b78fc2e31c9b7bc2305c5a7bc61b7788ed
isodate==0.7.2 \
    --hash=sha256:28009937d8031054830160fce6d409ed342816b543597cece116d966c6d99e15 \
    --hash=sha256:4cd1aa0f43ca76f4a6c6c0292a85f40b35ec2e43e315b59f06e6d32171a953e6
jaraco.collections==5.2.1 \
    --hash=sha256:ea3415ddfc50206b6ba7d09c3deb358b76a5f8c1ddc82be788e8e8bd151ebfa8 \
    --hash=sha256:dab81970bad6f0ab53b20745f1b01da37926e4c0fcd425046aa45e0d8efa18ed
jaraco.context==6.1.2 \
    --hash=sha256:bf8150b79a2d5d91ae48629d8b427a8f7ba0e1097dd6202a9059f29a36379535 \
    --hash=sha256:f1a6c9d391e661cc5b8d39861ff077a7dc24dc23833ccee564b234b81c82dfe3
jaraco.functools==4.6.0 \
    --hash=sha256:99e3dc0060c5cbe8fcd1cdb36258e2a65ca40f1566b2033b12abb1bb44dd3c30 \
    --hash=sha256:880c577ec9720b3a052d5bc611fb9f2269b3d87902ef42440df443b88e443280
jaraco.text==4.3.0 \
    --hash=sha256:07a06a9eaf8b7eee54f2fec816565ef1eec5aa78fc81e4f1c3131ad09ff45a9a \
    --hash=sha256:ddd5eb6259d0701e08cb642c8d6b63bcc73947d03df9239ea67bbef911b3e4e1
jmespath==1.1.0 \
    --hash=sha256:a5663118de4908c91729bea0acadca56526eb2698e83de10cd116ae0f4e97c64 \
    --hash=sha256:472c87d80f36026ae83c6ddd0f1d05d4e510134ed462851fd5f754c8c3cbb88d
kubernetes==36.0.3 \
    --hash=sha256:8fde9241c4b298e6374a069dcf728359b4e72c2fb29489a975ba4e1c047cf10f \
    --hash=sha256:36993ed25ce59b789c9341473a228fcf268504a2fec7c2b2b1531d73072e5ce7
markdown-it-py==4.4.0 \
    --hash=sha256:54aabf22be5c222fb6267aa11bed4c616658c7cee1ba0dc9bd87a1e3258395ad \
    --hash=sha256:fd3818d620986c906b06e15cd8d2013a55fe58c948ce1fe6f2ebf926145a0503
mdurl==0.1.2 \
    --hash=sha256:84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8 \
    --hash=sha256:bb413d29f5eea38f31dd4754dd7377d4465116fb207585f97bf925588687c1ba
more-itertools==11.2.1 \
    --hash=sha256:35a7377edd1dd6608dcb2cdf534ded55ea32d49448875ad042cd3f879fb1ded0 \
    --hash=sha256:cbf08fd0af284dc69718b9b76a8e6203df624d70209ea511e4219d350c856f63
msal==1.40.0 \
    --hash=sha256:1ba3f419ef75ae01a5367ef4c582bbfc2ee89997446ade053cb2da74aaa58760 \
    --hash=sha256:333d1bd95a4cf81034b187b96077db46d7e501a2e4eb3ccad10e3d842ea92b8b
msal-extensions==0.3.1 \
    --hash=sha256:89df9c0237e1adf16938fa58575db59c2bb9de04a83ffb0452c8dfc79031f717 \
    --hash=sha256:d9029af70f2cbdc5ad7ecfed61cb432ebe900484843ccf72825445dbfe62d311
msgraph-core==0.2.2 \
    --hash=sha256:e297564b9a0ca228493d8851f95cb2de9522143d82efa40ce3a6ad286e21392e \
    --hash=sha256:147324246788abe8ed7e05534cd9e4e0ec98b33b30e011693b8d014cebf97f63
msrest==0.7.1 \
    --hash=sha256:21120a810e1233e5e6cc7fe40b474eeb4ec6f757a15d7cf86702c369f9567c32 \
    --hash=sha256:6e7661f46f3afd88b75667b7187a92829924446c7ea1d169be8c4bb7eeb788b9
multidict==7.3.0 \
    --hash=sha256:efa78a19c0475c6361152a1090e8131257ecf8fe67116957b5f63ef5fcefe37d \
    --hash=sha256:4699d810b45665f1e6380732ee6bb384d9d0b5243456686a8f0c8271ef1fc316 \
    --hash=sha256:d1d864bdcc5bc0e1cbd1d0c2a4ade7ce7e5474955440a60fb1fd6d0196657fdb \
    --hash=sha256:585b872616cf8b13fb406ade703174f8adc7787e947e2819ce7558cb6e56ae1c
netaddr==1.3.0 \
    --hash=sha256:c2c6a8ebe5554ce33b7d5b3a306b71bbb373e000bbbf2350dd5213cc56e3dbbe \
    --hash=sha256:5c3c3d9895b551b763779ba7db7a03487dc1f8e3b385af819af341ae9ef6e48a
oauth2client==4.1.3 \
    --hash=sha256:b8a81cc5d60e2d364f0b1b98f958dbd472887acaf1a5b05e21c28c31a2d6d3ac \
    --hash=sha256:d486741e451287f69568a4d26d70d9acd73a2bbfa275746c535b4209891cccc6
oauthlib==4.0.1 \
    --hash=sha256:498a298876e996301950a5b053d12c31628bb7b895db03666430c69ce182eb61 \
    --hash=sha256:3d73febdb6faa00f277c81fb04be7b7586fb96fc3b7f0b9c772dada69a25ede7
oci==2.195.0 \
    --hash=sha256:791e8cc7ad6045adf7381c498b4e1ed11ba60f6141a5103385669da3f88f915b \
    --hash=sha256:1e98cbf8af7ee0025ca9335bfb3e2303500928f22935327764d5337edd72079f
opentelemetry-api==1.46.2 \
    --hash=sha256:fabde235081afc2c5a5203d5df75e15297720295c423a6258ac729b60d6ac15e \
    --hash=sha256:8d740299afccbd592fce4e3b37cb48f5f4719ed1ace5415b6e5db9654725ad16
oss2==2.19.1 \
    --hash=sha256:a8ab9ee7eb99e88a7e1382edc6ea641d219d585a7e074e3776e9dec9473e59c1
policyuniverse==1.5.1.20231109 \
    --hash=sha256:0b0ece0ee8285af31fc39ce09c82a551ca62e62bc2842e23952503bccb973321 \
    --hash=sha256:74e56d410560915c2c5132e361b0130e4bffe312a2f45230eac50d7c094bc40a
portalocker==2.10.1 \
    --hash=sha256:53a5984ebc86a025552264b459b46a2086e269b21823cb572f8f28ee759e45bf \
    --hash=sha256:ef1bf844e878ab08aee7e40184156e1151f228f103aa5c6bd0724cc330960f8f
portend==3.2.1 \
    --hash=sha256:bd2bb1cd8585e32f1f986c1b8eae2950c8622c648db163b711a2fc2ef8d8d492 \
    --hash=sha256:aa9d40ab1f9e14bdb7d401f42210df35d017c9b97991baeb18568cedfb8c6489
propcache==0.5.4 \
    --hash=sha256:4fbc1a15dc8cd1689508758d626b372b1f09d28d9577667feaf9e6bfcd8efcbc \
    --hash=sha256:8a235f73d6e020855dc29dff012d920c02ee0feab8d73a24185a7569f4be1161 \
    --hash=sha256:62c60aec739ed00124573cce1178138fd690c7676352d67a37328c1cf51d7468 \
    --hash=sha256:ff6b113f50bc066a698db5d944d2c6dc7507168dd3341e255a8892fd0715a558
proto-plus==1.27.1 \
    --hash=sha256:e4643061f3a4d0de092d62aa4ad09fa4756b2cbb89d4627f3985018216f9fefc \
    --hash=sha256:912a7460446625b792f6448bade9e55cd4e41e6ac10e27009ef71a7f317fa147
protobuf==3.20.3 \
    --hash=sha256:a7ca6d488aa8ff7f329d4c545b2dbad8ac31464f1d8b1c87ad1346717731e4db \
    --hash=sha256:2e3427429c9cffebf259491be0af70189607f365c2f41c7c3764af6f337105f2
pyasn1==0.6.5 \
    --hash=sha256:4017b0fce125096b8573b39c989fdb1a4b19cf761e683398184550fea0e66587 \
    --hash=sha256:6b11616a6bcf3a40e635f082bb232fa57b5e0dd7f517bd7ddd69ec3794508a47
pyasn1_modules==0.4.2 \
    --hash=sha256:29253a9207ce32b64c3ac6600edc75368f98473906e8fd1043bd6b5b1de2c14a \
    --hash=sha256:677091de870a80aae844b1ca6134f54652fa2c8c5a52aa396440ac3106e941e6
pycparser==3.12 \
    --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e \
    --hash=sha256:f03387877eab82ce01bbdfd0ba7252ee55a90b1c708d5129e2ce915475cf1db6
pycryptodome==4.8.0 \
    --hash=sha256:0fba27cb9190f280c0ed4678265d5a8142875f7b93dfcfa9b1e64d47f6556935 \
    --hash=sha256:37316a38f460ae946c626af35b80009fc4ade33fb0261b419ec337446d0b555d \
    --hash=sha256:5b3f2e89b0c2850ece98c8df35aac1b7b5fece17a48bf09b2cab04c64662c562
pydantic==2.14.4 \
    --hash=sha256:653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc \
    --hash=sha256:7c19f1d46f8accf55a4617a6116e1ade64840870f397b846a2c53fb9019414ba
pydantic_core==2.50.5 \
    --hash=sha256:b66f2434c895652ac21c030d5a3a92c7811f0f9b98af41bf35be899c2d34aa4c \
    --hash=sha256:3cf575867ecaf89aca440e5a4253d2facf1ca37bab30a4e8c205ec611228126a \
    --hash=sha256:1e740886083ff95530d694e6a3f09ed914bcf92a496d16acd307c6c3484fc36d
pydo==0.49.0 \
    --hash=sha256:3d7a91025cd8d4be6fda9eb71b510a8ecf8a4deb8fea69242ceef94b18aac614 \
    --hash=sha256:a2504180ca9df4fd3588b7d8447574456171adb4d1c7ac9a7909f892975bc82c
Pygments==2.21.0 \
    --hash=sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9 \
    --hash=sha256:610ca751c9bc2492b38eb9a38a7fbc93edbbb2d7182edaf34e66ae493dee5c8c
PyJWT==2.15.1 \
    --hash=sha256:42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193 \
    --hash=sha256:4f259e80cdfb6b3fc18a7de51fd1ef9ec79652f25019bae68975ca2468a34df8
pyOpenSSL==26.5.1 \
    --hash=sha256:4bac4bdf7c4a8004318afbf6291b0a67da0ac5c83c70a277215cd7a846f5df1c \
    --hash=sha256:390635a570ced549027a8cad18315b2a08c6c6fa06a71d6ad0cd3bb40bb1fcaa
pyparsing==3.3.4 \
    --hash=sha256:908d480b884e4c8418067f47abf4c4a90ac920b2b4e9436d6ca18080337b2dac \
    --hash=sha256:dc235457bb2f8ec8dd7c902195634c4287a65c7a8cd616570a530538299fc260
python-dateutil==2.8.0 \
    --hash=sha256:7e6584c74aeed623791615e26efd690f29817a27c73085b78e4bad02493df2fb \
    --hash=sha256:c89805f6f4d64db21ed966fda138f8a5ed7a4fdbc1a8ee329ce1b74e3c74da9e
python-pkcs11==0.9.4 \
    --hash=sha256:050ee672467aa885de79ad4f1f57e4a16f2bca9b4fcac42c72e14e31d5ba700f \
    --hash=sha256:2bbab746a84f15a0727e017289e074a322c061cf0203fa2706729bde9ac60648 \
    --hash=sha256:3d950aadefa473b880dc75f01539133487e65ec2a97db1e955c4f6bef1bd71d5
pytz==2026.6 \
    --hash=sha256:7fed3fee8fd6bd4a2b7b75a8d56021d0624127bf69bd5691f115db929ac570b3 \
    --hash=sha256:3b0fc2727707663d6e517936f444fd8a8b240f1fc32f4bf7ee03274245945284
PyYAML==6.0.5 \
    --hash=sha256:01bc28a0460b74fb5125d953cb8fcbccb5ecf56e8d8774d9f0f9e9e366181fb5 \
    --hash=sha256:a8f976664832f3ed08c675098dbc9cba566b1d3b3b87693fa9c35f5d9ae9c315 \
    --hash=sha256:0a4ff1cc504d5eb9d6b29df2b701379809d9a98a6d30c09a0ae135feb9b3b5f4
requests==2.34.2 \
    --hash=sha256:2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0 \
    --hash=sha256:f288924cae4e29463698d6d60bc6a4da69c89185ad1e0bcc4104f584e960b9ed
requests-oauthlib==2.0.0 \
    --hash=sha256:7dd8a5c40426b779b0868c404bdef9768deccf22749cde15852df527e6269b36 \
    --hash=sha256:b3dffaebd884d8cd778494369603a9e7b58d29111bf6b41bdc2dcd87203af4e9
rich==15.0.0 \
    --hash=sha256:33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb \
    --hash=sha256:edd07a4824c6b40189fb7ac9bc4c52536e9780fbbfbddf6f1e2502c31b068c36
rsa==4.9.1 \
    --hash=sha256:68635866661c6836b8d39430f97a996acbd61bfa49406748ea243539fe239762 \
    --hash=sha256:e7bdbfdb5497da4c07dfd35530e1a902659db6ff241e39d9953cad06ebd0ae75
s3transfer==0.19.4 \
    --hash=sha256:9c2dbe1969cf080cbe1da01a99e96875c790dd4c98cfcc87b6f78a88b7b1d34b \
    --hash=sha256:5a95b3b2406d40a141aaecc970015a4121fa7a34f6645284066cae069d1fa0e3
shellingham==1.5.4 \
    --hash=sha256:7ecfff8f2fd72616f7481040475a65b2bf8af90a56c89140852d1120324e8686 \
    --hash=sha256:8dbca0739d487e5bd35ab3ca4b36e11c4078f3a234bfce294b0a0291363404de
six==1.17.0 \
    --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 \
    --hash=sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81
sqlitedict==2.1.0 \
    --hash=sha256:03d9cfb96d602996f1d4c2db2856f1224b96a9c431bdd16e78032a72940f9e8c
tempora==5.13.0 \
    --hash=sha256:bf5eae4209e0f320778bf375240dcac800f7eb8e838eafee77a349723fca343b \
    --hash=sha256:1e6fe03d8c9ccec557e58f18bf3743e6c1a7b09b32bcda07b73be233ef5b24c1
typer==0.29.4 \
    --hash=sha256:263ada9e3ccb6a12d5d40daaf0d1e7410d8fc34d1db6866fe75b3aecccb5e2de \
    --hash=sha256:e28fb5e6b0c64359149bd670a79d3b3bd201136613ea94c85ef84c6c86e17ce6
typer-slim==0.24.0 \
    --hash=sha256:d5d7ee1ee2834d5020c7c616ed5e0d0f29b9a4b1dd283bdebae198ec09778d0e \
    --hash=sha256:f0ed36127183f52ae6ced2ecb2521789995992c521a46083bfcdbb652d22ad34
typing-inspection==0.4.5 \
    --hash=sha256:bc210535442b39e1bf2805e0c7a17dfd6a4ace760c84c7f7d16245d23a6b1c39 \
    --hash=sha256:7f16c411e7930dc79596d42ab44672a3fe5f60eb34b781a1647e7872363120c7
typing_extensions==4.16.0 \
    --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8 \
    --hash=sha256:dc983d19a509c94dba722ee6abd33940f7c05a89e243c47e907eb4db6f1a43e5
uritemplate==4.2.0 \
    --hash=sha256:962201ba1c4edcab02e60f9a0d3821e82dfc5d2d6662a21abd533879bdb8a686 \
    --hash=sha256:480c2ed180878955863323eea31b0ede668795de182617fef9c6ca09e6ec9d0e
urllib3==2.8.1 \
    --hash=sha256:12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435 \
    --hash=sha256:e7d3300530d62cdca7358781619e2d9ec169098e948ec0a2c5bef45b652f6b95
websocket-client==1.9.2 \
    --hash=sha256:e1a673830a9c7bfa47b1cd3d5e4178f4c9651d80a4eab02c9c23a1c3ec6250ce \
    --hash=sha256:0fcb57545848be86992e128218fd96dd87a6769ffdb1a968dff79632b85604d0
yarl==1.25.1 \
    --hash=sha256:e80f557716fd765439577131e526b8942ffc2c07bdbc5e39fa62f660ba1e963f \
    --hash=sha256:68782fdb4027b8d1eee25ec35e9a6db05e863b899eb0310b3a33b6c3fef55707 \
    --hash=sha256:681c758b0490f9e96b78e5fa8e8dc6e648e9185bb6eaebe73183c33ea0c445f3 \
    --hash=sha256:03dd38de09bc213e9a8b29761eec33ee1d5318dac0e49d8af36e4d27830e23a7
zc.lockfile==4.1 \
    --hash=sha256:d1897568e3bb9dc38121768641393ae7365246700041a40866c91d626c8e8fc7 \
    --hash=sha256:498f37d33a36d1b1534ea31a0fbe3b5d371c862baeb8805f467a6d39948011ef
`

// cloudToolsToolImageSpec builds the lazy cloud-tools image specification.
func cloudToolsToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(cloudToolsDockerfile))
	return ToolImageSpec{
		ImageRef:     cloudToolsImage,
		BaseImageRef: cloudToolsBaseImageRef,
		Dockerfile:   cloudToolsDockerfile,
		BuildFiles: map[string][]byte{
			"cloud-tools/pwnix-prowler":               []byte(cloudToolsProwlerWrapper),
			"cloud-tools/pwnix-pacu":                  []byte(cloudToolsPacuWrapper),
			"cloud-tools/pwnix-stratus":               []byte(cloudToolsStratusWrapper),
			"cloud-tools/pwnix-cloud-enum":            []byte(cloudToolsCloudEnumWrapper),
			"cloud-tools/pwnix-cloud-wait":            []byte(cloudToolsWaitScript),
			"cloud-tools/pacu-requirements.txt":       []byte(cloudToolsPacuRequirements),
			"cloud-tools/cloud-enum-requirements.txt": []byte(cloudToolsCloudEnumRequirements),
		},
		Checksum: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// cloudScoutsuiteToolImageSpec builds the lazy separate ScoutSuite image spec.
func cloudScoutsuiteToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(cloudScoutsuiteDockerfile))
	return ToolImageSpec{
		ImageRef:     cloudScoutsuiteImage,
		BaseImageRef: cloudScoutsuiteBaseImageRef,
		Dockerfile:   cloudScoutsuiteDockerfile,
		BuildFiles: map[string][]byte{
			"cloud-scoutsuite/pwnix-cloud-scoutsuite":      []byte(cloudScoutsuiteWrapper),
			"cloud-scoutsuite/pwnix-cloud-wait":            []byte(cloudScoutsuiteWaitScript),
			"cloud-scoutsuite/scoutsuite-requirements.txt": []byte(cloudScoutsuiteRequirements),
		},
		Checksum: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// EnsureCloudToolsImage lazily builds/ensures pwnix-cloud-tools:local via the
// generic lazy tool image registry.
func (m *Manager) EnsureCloudToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, cloudToolsImage)
}

// EnsureCloudScoutsuiteImage lazily builds/ensures the optional separate
// pwnix-cloud-scoutsuite:local image via the generic lazy tool image registry.
func (m *Manager) EnsureCloudScoutsuiteImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, cloudScoutsuiteImage)
}

func init() {
	if _, skipped := CloudToolSkipForImage(cloudToolsImage); !skipped {
		if err := RegisterToolImage(cloudToolsToolImageSpec()); err != nil {
			panic(fmt.Sprintf("sandbox: register cloud tools image: %v", err))
		}
	}
	if _, skipped := CloudToolSkipForImage(cloudScoutsuiteImage); !skipped {
		if err := RegisterToolImage(cloudScoutsuiteToolImageSpec()); err != nil {
			panic(fmt.Sprintf("sandbox: register cloud scoutsuite image: %v", err))
		}
	}
}

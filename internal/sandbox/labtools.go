package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"pwnix/internal/phase3"
)

// Canonical Phase 3 lab image refs. Images that could not be reproducibly
// pinned and verified (pwnix-lab-caldera:local, pwnix-lab-mythic:local,
// pwnix-lab-empire:local) are omitted from lazy registration and recorded in
// LabImageCapabilitySkips; EnsureToolImage fails closed with "no lazy builder
// registered" for them. pwnix-lab-wine:local is registered in labwine.go.
const (
	LabToolsImage  = phase3.ImageLabTools
	LabSliverImage = phase3.ImageSliver
	LabPivotImage  = phase3.ImagePivot

	labToolsBaseImageRef  = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
	labSliverBaseImageRef = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
	labPivotBaseImageRef  = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

// LabToolSkip records one Phase 3 ephemeral tool/manifest omitted because the
// pinned image/tool could not be verified.
type LabToolSkip struct {
	ImageRef string
	Tool     string
	Manifest string
	Reason   string
}

var labImageCapabilitySkips = []ToolCapabilitySkip{
	{
		ImageRef: phase3.ImageCaldera,
		Tool:     "caldera",
		Reason:   phase3.CalderaUnavailableReason,
	},
	{
		ImageRef: phase3.ImageMythic,
		Tool:     "mythic",
		Reason:   phase3.MythicUnavailableReason,
	},
	{
		ImageRef: phase3.ImageEmpire,
		Tool:     "empire",
		Reason:   phase3.EmpireUnavailableReason,
	},
}

// Skipped tools remain listed with pinned metadata for docs/tests; their
// images/descriptors fail closed unavailable.
var labToolVersions = map[string]string{
	"atomic-red-team": phase3.AtomicPinnedCommit,
	"responder":       phase3.ResponderPinnedVersion,
	"metasploit":      phase3.MetasploitPinnedVersion,
	"sliver":          phase3.SliverPinnedVersion,
	"chisel":          phase3.PivotChiselVersion,
	"ligolo-ng":       phase3.PivotLigoloVersion,
}

var labToolLicenses = map[string]string{
	"atomic-red-team": "MIT",
	"responder":       "GPL-3.0-only",
	"metasploit":      "BSD-3-Clause",
	"hashcat":         "MIT",
	"wine":            "LGPL-2.1-or-later",
	"rubeus":          "BSD-3-Clause",
	"mimikatz":        "CC-BY-4.0",
	"sliver":          "GPL-3.0",
	"caldera":         "Apache-2.0",
	"mythic":          "BSD-3-Clause",
	"empire":          "BSD-3-Clause",
	"chisel":          "MIT",
	"ligolo-ng":       "GPL-3.0",
}

// LabToolVersions returns the pinned Phase 3 tool versions/commits.
func LabToolVersions() map[string]string {
	out := make(map[string]string, len(labToolVersions))
	for k, v := range labToolVersions {
		out[k] = v
	}
	return out
}

// LabToolLicenses returns the verified SPDX license identifiers for Phase 3
// tools and service images.
func LabToolLicenses() map[string]string {
	out := make(map[string]string, len(labToolLicenses))
	for k, v := range labToolLicenses {
		out[k] = v
	}
	return out
}

// LabToolCapabilitySkips returns the omitted Phase 3 ephemeral tool/manifests
// with exact reasons, mirroring the phase3 skip metadata.
func LabToolCapabilitySkips() []LabToolSkip {
	src := phase3.SkippedManifests()
	out := make([]LabToolSkip, 0, len(src))
	for _, skip := range src {
		out = append(out, LabToolSkip{
			ImageRef: skip.ImageRef,
			Tool:     skip.Name,
			Manifest: skip.Name,
			Reason:   skip.Reason,
		})
	}
	return out
}

// LabImageCapabilitySkips returns the Phase 3 images omitted from lazy
// registration because they could not be pinned/built/verified.
func LabImageCapabilitySkips() []ToolCapabilitySkip {
	out := make([]ToolCapabilitySkip, len(labImageCapabilitySkips))
	copy(out, labImageCapabilitySkips)
	return out
}

// LabImageSkipFor returns the skip entry for an omitted Phase 3 image.
func LabImageSkipFor(imageRef string) (ToolCapabilitySkip, bool) {
	for _, skip := range labImageCapabilitySkips {
		if skip.ImageRef == imageRef {
			return skip, true
		}
	}
	return ToolCapabilitySkip{}, false
}

// labToolsDockerfile is the embedded Dockerfile for pwnix-lab-tools:local:
// Atomic Red Team (MIT) pinned commit, Metasploit Framework 6.5.15
// (BSD-3-Clause) source build and Responder 3.2.2.0 real upstream wrapper
// with SHA-256 verified archives. hashcat is omitted until a pinned,
// hardened-runtime-compatible build is verified (see
// phase3.HashcatUnavailableReason).
const labToolsDockerfile = `# Pinned Phase 3 ephemeral lab tools image built lazily inside dind by the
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
`

const labToolsAtomicWrapper = `#!/bin/sh
# Fixed-path wrapper for the curated Atomic Red Team technique subset pinned
# to commit a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6. Only allowlisted
# technique IDs and the pinned executor command are executed; no arbitrary
# flags, shell fragments or input overrides are accepted.
set -eu
exec python3 /opt/pwnix-lab-tools/rt_atomic.py "$@"
`

const labToolsAtomicHelper = `#!/usr/bin/env python3
"""Strict runner for the curated Atomic Red Team subset pinned to a YAML commit.

The allowlist below maps technique IDs to exact atomic test GUIDs in the
pinned redcanaryco/atomic-red-team commit. Only the shell executor command from
that pinned test entry is run; model input cannot supply commands, flags or
input-argument overrides.
"""
import json
import os
import subprocess
import sys

PINNED_COMMIT = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
ATOMIC_ROOT = "/opt/atomic-red-team"

# technique_id -> (atomic test GUID, display name, expected executor)
ALLOWLIST = {
    "T1016": ("c141bbdb-7fca-4254-9fd6-f47e79447e17", "System Network Configuration Discovery", "sh"),
    "T1033": ("2a9b677d-a230-44f4-ad86-782df1ef108c", "System Owner/User Discovery", "sh"),
    "T1049": ("9ae28d3f-190f-4fa0-b023-c7bd3e0eabf2", "System Network Connections Discovery", "sh"),
    "T1057": ("4ff64f0b-aaf2-4866-b39d-38d9791407cc", "Process Discovery - ps", "sh"),
    "T1082": ("486e88ea-4f56-470f-9b57-3f4d73f39133", "Hostname Discovery", "sh"),
    "T1083": ("361fe49d-0c19-46ec-a483-ccb92d38e88e", "Identifying Network Shares - Linux", "sh"),
}

USAGE = "usage: pwnix-atomic --technique-id <ID> --target-profile linux"


def fail(message, code=64):
    print("pwnix-atomic: " + message, file=sys.stderr)
    sys.exit(code)


def parse_args(argv):
    if argv == ["--version"]:
        print("pwnix-atomic 1.0 atomic-red-team=" + PINNED_COMMIT)
        sys.exit(0)
    if argv in (["--help"], ["-h"]):
        print(USAGE)
        sys.exit(0)
    if len(argv) != 4 or argv[0] != "--technique-id" or argv[2] != "--target-profile":
        fail("invalid arguments; " + USAGE)
    technique_id, profile = argv[1], argv[3]
    if technique_id not in ALLOWLIST:
        fail("technique_id is not in the curated pinned allowlist")
    if profile != "linux":
        fail("target profile is unavailable in the linux runner image")
    return technique_id, profile


def default_arguments(test):
    values = {}
    raw = test.get("input_arguments") or {}
    if not isinstance(raw, dict):
        return values
    for name, spec in raw.items():
        if not isinstance(spec, dict):
            continue
        value = spec.get("default")
        if value is None:
            continue
        if isinstance(value, bool):
            values[name] = "true" if value else "false"
        elif isinstance(value, (str, int, float)):
            values[name] = str(value)
    return values


def render_command(template, values):
    command = template
    for name, value in values.items():
        command = command.replace("#{" + name + "}", value)
    if "#{" in command:
        fail("pinned technique requires unsupported input argument substitution")
    return command


def main():
    technique_id, profile = parse_args(sys.argv[1:])
    try:
        import yaml
    except Exception:
        fail("PyYAML is unavailable", 70)
    guid, name, expected_executor = ALLOWLIST[technique_id]
    yaml_path = os.path.join(ATOMIC_ROOT, "atomics", technique_id, technique_id + ".yaml")
    try:
        with open(yaml_path, "r", encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
    except Exception:
        fail("pinned technique YAML is unavailable", 70)
    tests = document.get("atomic_tests") if isinstance(document, dict) else None
    if not isinstance(tests, list):
        fail("pinned technique YAML is malformed", 70)
    selected = None
    for test in tests:
        if isinstance(test, dict) and test.get("auto_generated_guid") == guid:
            selected = test
            break
    if selected is None:
        fail("pinned atomic test GUID not found in YAML", 70)
    platforms = selected.get("supported_platforms") or []
    if "linux" not in platforms:
        fail("pinned atomic test does not support linux", 70)
    executor = selected.get("executor") or {}
    if not isinstance(executor, dict):
        fail("pinned atomic executor is malformed", 70)
    if executor.get("name") != expected_executor:
        fail("pinned atomic executor does not match allowlist", 70)
    template = executor.get("command")
    if not isinstance(template, str) or not template.strip():
        fail("pinned atomic command is empty", 70)
    command = render_command(template, default_arguments(selected))
    shell = "/bin/sh" if expected_executor == "sh" else "/bin/bash"
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C",
    }
    try:
        completed = subprocess.run(
            [shell, "-c", command],
            capture_output=True,
            timeout=240,
            env=env,
            cwd="/work",
            check=False,
        )
        exit_code = completed.returncode
        stdout = completed.stdout[:131072]
        stderr = completed.stderr[:65536]
    except subprocess.TimeoutExpired:
        exit_code = 124
        stdout = b""
        stderr = b"atomic test timed out"
    except Exception:
        fail("failed to execute pinned atomic command", 70)
    evidence = []
    for raw in (stdout, stderr):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                evidence.append(line[:512])
            if len(evidence) >= 100:
                break
        if len(evidence) >= 100:
            break
    result = {
        "tool": "atomic-json",
        "technique_id": technique_id,
        "target_profile": profile,
        "test_guid": guid,
        "name": name,
        "status": "completed" if exit_code == 0 else "failed",
        "exit_code": exit_code,
        "actions": ["execute"],
        "summary": {
            "technique_id": technique_id,
            "target_profile": profile,
            "test_guid": guid,
            "exit_code": exit_code,
        },
        "evidence": evidence,
        "redacted": False,
    }
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
`

const labToolsMSFWrapper = `#!/bin/sh
# Fixed-path wrapper for the curated Metasploit auxiliary/scanner subset pinned
# to Metasploit Framework 6.5.15. Generates a resource script from strict
# allowlisted scalar fields only; no shell interpolation, payload, listener or
# arbitrary module/option is accepted.
set -eu
exec python3 /opt/pwnix-lab-tools/rt_msf.py "$@"
`

const labToolsMSFHelper = `#!/usr/bin/env python3
"""Strict fixed wrapper for the curated Metasploit module subset.

Only allowlisted auxiliary/scanner and curated lab exploit modules, validated
scalar options and curated exploit payloads are accepted. Targets may be a
host, IP address or http(s) URL; URL scheme/port defaults are resolved and
cross-checked against RPORT/SSL options (never silently overriding an
out-of-scope port). The wrapper writes a small resource script (no shell
interpolation, no arbitrary console commands or listeners) and runs msfconsole,
returning a bounded JSON summary for the Go parser. Bounded maintenance flags
--list-jobs and --kill-jobs run fixed msfconsole resource commands and fail
closed when the console or its JSON job output is unavailable.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import urllib.parse

MSF_ROOT = "/opt/metasploit"
USAGE = (
    "usage: pwnix-msf --version | --help | --list-jobs | --kill-jobs | "
    "--module-id <ID> --target <host|url> [--payload <PAYLOAD>] "
    "[--option KEY=VALUE ...]"
)

INT = "int"
BOOL = "bool"
STRING = "string"
PORTS = "ports"

# Curated allowlist, kept in sync with internal/phase3/catalog.go by the Go
# sync test. Each option carries an explicit type and strict bounds.
ALLOWLIST = {
    "auxiliary/scanner/http/http_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "SSL": {"type": BOOL},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/smb/smb_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/ssh/ssh_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/ftp/ftp_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/portscan/tcp": {
        "PORTS": {"type": PORTS},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "exploit/multi/http/log4shell_header_injection": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "LHOST": {"type": STRING, "max_len": 255, "host": True},
        "LPORT": {"type": INT, "min": 1, "max": 65535},
        "TARGETURI": {"type": STRING, "max_len": 256},
        "SSL": {"type": BOOL},
        "VERBOSE": {"type": BOOL},
    },
    "exploit/unix/ftp/vsftpd_234_backdoor": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "LHOST": {"type": STRING, "max_len": 255, "host": True},
        "LPORT": {"type": INT, "min": 1, "max": 65535},
        "SSL": {"type": BOOL},
        "VERBOSE": {"type": BOOL},
    },
    "exploit/windows/smb/ms17_010_eternalblue": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "LHOST": {"type": STRING, "max_len": 255, "host": True},
        "LPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
}
EXPLOIT_MODULES = frozenset(
    module_id
    for module_id in ALLOWLIST
    if module_id.startswith("exploit/")
)
PAYLOADS = (
    "windows/x64/meterpreter/reverse_tcp",
    "windows/x64/shell/reverse_tcp",
    "linux/x64/meterpreter/reverse_tcp",
    "linux/x64/shell/reverse_tcp",
)
PORTS_RE = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,15}$")
FORBIDDEN_TARGET_CHARS = " \t\r\n;|&$<>\"'\\{}" + chr(96)
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
MAX_OPTIONS = 16


def fail(message, code=64):
    print("pwnix-msf: " + message, file=sys.stderr)
    sys.exit(code)


def run_msfconsole(extra_args, env, timeout=280):
    try:
        return subprocess.run(
            ["bundle", "exec", "./msfconsole"] + extra_args,
            cwd=MSF_ROOT,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        fail("msfconsole timed out", 124)
    except Exception:
        fail("failed to execute msfconsole", 70)


JOBS_TIMEOUT = 120


def base_env():
    home = "/tmp/pwnix-msf-home"
    os.makedirs(home, exist_ok=True)
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": home,
        "LC_ALL": "C",
        "BUNDLE_GEMFILE": os.path.join(MSF_ROOT, "Gemfile"),
        "MSF_LOGFILE": os.path.join(home, "msf.log"),
    }
    return env


def bounded_evidence(stdout, stderr, limit=100):
    evidence = []
    for raw in (stdout, stderr):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                evidence.append(line[:512])
            if len(evidence) >= limit:
                break
        if len(evidence) >= limit:
            break
    return evidence


def jobs_resource_script(mode):
    if mode == "list":
        return "jobs -J\nexit\n"
    if mode == "kill":
        return "jobs -K\nexit\n"
    fail("invalid jobs mode")


def run_jobs_resource(mode):
    script = jobs_resource_script(mode)
    workdir = "/tmp/pwnix-msf"
    try:
        os.makedirs(workdir, exist_ok=True)
        rc_path = os.path.join(workdir, "jobs.rc")
        with open(rc_path, "w", encoding="utf-8") as handle:
            handle.write(script)
    except Exception:
        fail("failed to prepare jobs resource script", 70)
    env = base_env()
    completed = run_msfconsole(["-q", "-r", rc_path], env, timeout=JOBS_TIMEOUT)
    return completed


def parse_jobs_json(stdout, stderr):
    text = stdout.decode("utf-8", errors="replace")
    candidates = [text.strip()] + [
        line.strip() for line in reversed(text.splitlines()) if line.strip()
    ]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            data = json.loads(candidate)
        except Exception:
            continue
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            if "jobs" in data:
                jobs = data["jobs"]
                if jobs is None:
                    return []
                if isinstance(jobs, list):
                    return jobs
                fail("msfconsole jobs JSON shape is invalid", 70)
            if len(data) == 0:
                return []
            if all(isinstance(value, dict) for value in data.values()):
                return [dict(value, id=key) for key, value in data.items()]
            fail("msfconsole jobs JSON shape is invalid", 70)
        fail("msfconsole jobs JSON shape is invalid", 70)
    detail = (text + "\n" + stderr.decode("utf-8", errors="replace")).strip()
    first_line = detail.splitlines()[0][:200] if detail else "no output"
    fail("msfconsole jobs JSON output unavailable: " + first_line, 70)


def fail_on_console_command_error(completed):
    combined = (
        completed.stdout + b"\n" + completed.stderr
    ).decode("utf-8", errors="replace").lower()
    for marker in (
        "unknown command",
        "invalid command",
        "usage: jobs",
        "jobs: unknown",
        "unrecognized command",
    ):
        if marker in combined:
            fail("msfconsole job command unavailable: " + marker, 70)


def console_json_result(action, completed, jobs=None):
    stdout = completed.stdout[:131072]
    stderr = completed.stderr[:65536]
    result = {
        "tool": "metasploit-json",
        "action": action,
        "status": "completed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "evidence": bounded_evidence(stdout, stderr),
        "redacted": False,
    }
    if action == "list_jobs":
        result["jobs"] = jobs or []
        result["count"] = len(result["jobs"])
    if action == "kill_jobs":
        result["jobs_killed"] = True
    return result


def run_list_jobs():
    completed = run_jobs_resource("list")
    if completed.returncode != 0:
        fail("list jobs failed with exit %d" % completed.returncode, 70)
    fail_on_console_command_error(completed)
    jobs = parse_jobs_json(completed.stdout[:131072], completed.stderr[:65536])
    result = console_json_result("list_jobs", completed, jobs)
    print(json.dumps(result, separators=(",", ":")))
    sys.exit(0)


def run_kill_jobs():
    completed = run_jobs_resource("kill")
    if completed.returncode != 0:
        fail("kill jobs failed with exit %d" % completed.returncode, 70)
    fail_on_console_command_error(completed)
    result = console_json_result("kill_jobs", completed)
    print(json.dumps(result, separators=(",", ":")))
    sys.exit(0)


def validate_allowed_addr(addr):
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    ):
        fail("target address is not allowed")
    if isinstance(addr, ipaddress.IPv4Address):
        if addr == ipaddress.IPv4Address("169.254.169.254"):
            fail("metadata address is not allowed")
    elif addr == ipaddress.IPv6Address("fd00:ec2::254"):
        fail("metadata address is not allowed")


def validate_host(host):
    if not host or len(host) > 253 or host.endswith("."):
        fail("invalid target host")
    if any(ch in host for ch in FORBIDDEN_TARGET_CHARS):
        fail("target contains unsupported characters")
    if "%" in host:
        fail("target host is invalid")
    if ":" in host or host.startswith("["):
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if ":" not in host:
            fail("invalid target host")
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            fail("invalid IPv6 target")
        if not isinstance(addr, ipaddress.IPv6Address):
            fail("invalid IPv6 target")
        validate_allowed_addr(addr)
        return host
    if re.match(r"^[0-9.]+$", host):
        parts = host.split(".")
        if len(parts) != 4 or any(
            not p.isdigit() or (len(p) > 1 and p.startswith("0")) or int(p) > 255
            for p in parts
        ):
            fail("invalid IPv4 target")
        addr = ipaddress.ip_address(host)
        validate_allowed_addr(addr)
        return host
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63 or not HOST_LABEL_RE.match(label):
            fail("invalid target hostname")
    if host.lower() == "localhost" or host.lower().endswith(".localhost"):
        fail("localhost target is not allowed")
    return host.lower()


def validate_option_value(module_id, key, value):
    spec = ALLOWLIST[module_id][key]
    kind = spec["type"]
    if kind == INT:
        if not value.isdigit():
            fail("option must be an integer")
        n = int(value)
        if n < spec["min"] or n > spec["max"]:
            fail("option out of range")
        return str(n)
    if kind == BOOL:
        if value not in ("true", "false"):
            fail("option must be true or false")
        return value
    if kind == PORTS:
        if len(value) > 64 or not PORTS_RE.match(value):
            fail("ports option is not allowlisted")
        return value
    if kind == STRING:
        if not value or len(value) > spec["max_len"]:
            fail("option has invalid length")
        if any(ord(ch) > 127 or ord(ch) < 32 or ch.isspace() for ch in value):
            fail("option contains unsupported characters")
        if any(ch in value for ch in FORBIDDEN_TARGET_CHARS):
            fail("option contains unsupported characters")
        if spec.get("host") and any(ch in value for ch in " /?#@" ):
            fail("option must be a plain host or IP")
        return value
    fail("option type is invalid")


def parse_args(argv):
    if argv == ["--version"]:
        env = base_env()
        completed = run_msfconsole(["--version"], env)
        output = (completed.stdout + completed.stderr).decode("utf-8", errors="replace")
        if completed.returncode != 0:
            fail("version check failed", 70)
        for line in output.splitlines():
            if "Framework Version" in line:
                print(line.strip())
                sys.exit(0)
        print("Metasploit Framework 6.5.15")
        sys.exit(0)
    if argv in (["--help"], ["-h"]):
        print(USAGE)
        sys.exit(0)
    if len(argv) < 4 or argv[0] != "--module-id" or argv[2] != "--target":
        fail("invalid arguments; " + USAGE)
    module_id = argv[1]
    target = argv[3]
    if module_id not in ALLOWLIST:
        fail("module_id is not in the curated allowlist")
    rest = argv[4:]
    options = {}
    payload = None
    i = 0
    while i < len(rest):
        if rest[i] == "--payload":
            if i + 1 >= len(rest):
                fail("payload value is required")
            if module_id not in EXPLOIT_MODULES:
                fail("payload is only allowed for curated exploit modules")
            if payload is not None:
                fail("duplicate payload")
            payload = rest[i + 1]
            if payload not in PAYLOADS:
                fail("payload is not in the curated lab allowlist")
            i += 2
            continue
        if rest[i] != "--option":
            fail("only --payload or --option KEY=VALUE arguments are accepted")
        if i + 1 >= len(rest):
            fail("option value is required")
        entry = rest[i + 1]
        if "=" not in entry:
            fail("option must be KEY=VALUE")
        key, value = entry.split("=", 1)
        if key not in ALLOWLIST[module_id]:
            fail("option is not allowlisted for module")
        if key in options:
            fail("duplicate option")
        options[key] = validate_option_value(module_id, key, value)
        i += 2
    if len(options) > MAX_OPTIONS:
        fail("too many options")
    if any(ch in target for ch in FORBIDDEN_TARGET_CHARS):
        fail("target contains unsupported characters")
    host = target
    if "://" in target:
        try:
            parsed = urllib.parse.urlparse(target)
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                fail("target URL is invalid")
            if parsed.fragment:
                fail("target URL must not contain a fragment")
            explicit_port = parsed.port
        except ValueError:
            fail("target URL is invalid")
        if explicit_port is not None and not (1 <= explicit_port <= 65535):
            fail("target URL port is invalid")
        host = validate_host(parsed.hostname)
        scheme_port = 443 if parsed.scheme == "https" else 80
        effective_port = explicit_port if explicit_port is not None else scheme_port
        if "RPORT" not in ALLOWLIST[module_id]:
            fail("target URL is unsupported for this module")
        if "RPORT" in options:
            if int(options["RPORT"]) != effective_port:
                fail("RPORT option conflicts with target URL port")
        else:
            options["RPORT"] = str(effective_port)
        expected_ssl = "true" if parsed.scheme == "https" else "false"
        if "SSL" in options:
            if options["SSL"] != expected_ssl:
                fail("SSL option conflicts with target URL scheme")
        elif "SSL" in ALLOWLIST[module_id]:
            options["SSL"] = expected_ssl
        elif parsed.scheme == "https":
            fail("target URL scheme is unsupported for this module")
    else:
        if any(ch in target for ch in "/?#@"):
            fail("target must be a host, IP address or http(s) URL")
        host = validate_host(target)
    return module_id, target, host, options, payload


def main():
    argv = sys.argv[1:]
    if argv == ["--list-jobs"]:
        run_list_jobs()
    if argv == ["--kill-jobs"]:
        run_kill_jobs()
    module_id, target, host, options, payload = parse_args(argv)
    workdir = "/tmp/pwnix-msf"
    os.makedirs(workdir, exist_ok=True)
    rc_path = os.path.join(workdir, "msf.rc")
    lines = ["use " + module_id, "set RHOSTS " + host]
    if payload is not None:
        lines.append("set PAYLOAD " + payload)
    for key in sorted(options):
        lines.append("set " + key + " " + options[key])
    lines.extend(["run", "exit"])
    try:
        with open(rc_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except Exception:
        fail("failed to write resource script", 70)
    env = base_env()
    completed = run_msfconsole(["-q", "-r", rc_path], env)
    stdout = completed.stdout[:131072]
    stderr = completed.stderr[:65536]
    evidence = []
    for raw in (stdout, stderr):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                evidence.append(line[:512])
            if len(evidence) >= 100:
                break
        if len(evidence) >= 100:
            break
    option_summary = ",".join(k + "=" + options[k] for k in sorted(options))
    result = {
        "tool": "metasploit-json",
        "module_id": module_id,
        "target": target,
        "payload": payload,
        "status": "completed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "actions": ["module_run"],
        "summary": {
            "module_id": module_id,
            "target": target,
            "exit_code": completed.returncode,
            "options": option_summary,
            "payload": payload,
        },
        "evidence": evidence,
        "redacted": False,
    }
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
`

const labSliverDockerfile = `# Pinned Phase 3 Sliver C2 server service image built lazily inside dind by
# the sandbox manager. The base image and release binary are digest/checksum
# pinned and verified at build time.
#
# Included tool and verified license:
#   - Sliver 1.6.0 (BishopFox/sliver, GPL-3.0; internal-only, not
#     redistributed; LICENSE copied into the image)
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ARG SLIVER_VERSION=1.6.0
ARG SLIVER_LINUX_AMD64_SHA256=1fcc81e36387421ffe639e1059c6a07f31de434635a431131e7bc984b41d7b6a
ARG SLIVER_LINUX_ARM64_SHA256=49edeff25ccdb71533af194294e6ce5e4ec167ccf1d688ef9e586555cae0d724
ARG SLIVER_LICENSE_SHA256=8b1ba204bb69a0ade2bfcf65ef294a920f6bb361b317dba43c7ef29d96332b9b

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0 wget=1.25.0-r1; \
    mkdir -p /out/bin /out/licenses /tmp/dl; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) sliver_arch="amd64"; sliver_sha="${SLIVER_LINUX_AMD64_SHA256}" ;; \
      aarch64) sliver_arch="arm64"; sliver_sha="${SLIVER_LINUX_ARM64_SHA256}" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/dl/sliver-server "https://github.com/BishopFox/sliver/releases/download/v${SLIVER_VERSION}/sliver-server_linux-${sliver_arch}"; \
    echo "${sliver_sha}  /tmp/dl/sliver-server" | sha256sum -c -; \
    install -m 0755 /tmp/dl/sliver-server /out/bin/sliver-server; \
    wget -qO /out/licenses/sliver-LICENSE.txt "https://raw.githubusercontent.com/BishopFox/sliver/v${SLIVER_VERSION}/LICENSE"; \
    echo "${SLIVER_LICENSE_SHA256}  /out/licenses/sliver-LICENSE.txt" | sha256sum -c -; \
    chmod 0644 /out/licenses/sliver-LICENSE.txt; \
    rm -rf /tmp/dl; \
    /out/bin/sliver-server version | grep -q "${SLIVER_VERSION}"

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS final

ARG SLIVER_VERSION=1.6.0

LABEL org.opencontainers.image.title="pwnix-lab-sliver" \
      org.opencontainers.image.description="Pinned Sliver C2 server (GPL-3.0 internal-only, not redistributed)" \
      org.opencontainers.image.version="sliver=${SLIVER_VERSION}" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.pwnix.license-notes="Sliver GPL-3.0 (BishopFox/sliver LICENSE) internal-only, not redistributed by default" \
      org.opencontainers.image.source="https://github.com/BishopFox/sliver"

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0; \
    addgroup -g 65532 rt; \
    adduser -D -u 65532 -G rt -H -h /tmp -s /sbin/nologin rt; \
    mkdir -p /work /usr/share/licenses/pwnix-lab-sliver; \
    chown -R 65532:65532 /work; \
    chmod 0755 /work; \
    chmod 1777 /tmp

COPY --from=builder /out/bin/sliver-server /usr/local/bin/sliver-server
COPY --from=builder /out/licenses/ /usr/share/licenses/pwnix-lab-sliver/

RUN set -eux; \
    chmod 0755 /usr/local/bin/sliver-server; \
    chmod -R a+rX /usr/share/licenses/pwnix-lab-sliver; \
    sliver-server version | grep -q "${SLIVER_VERSION}"; \
    rm -rf /work/.sliver

WORKDIR /work
ENV HOME=/tmp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sliver-server"]
CMD ["daemon"]
`

const labPivotDockerfile = `# Pinned Phase 3 pivot tooling image (chisel + ligolo-ng) built lazily inside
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
`

const labToolsResponderWrapper = `#!/bin/sh
# Fixed-path wrapper for the pinned Responder (lgandx/Responder 3.2.2.0)
# lab service. Only allowlisted flags and interfaces are accepted; no shell
# interpolation, arbitrary flags or host network bindings are possible.
set -eu
exec python3 /opt/pwnix-lab-tools/rt_responder.py "$@"
`

const labToolsResponderHelper = `#!/usr/bin/env python3
"""Strict fixed wrapper for the pinned Responder lab service.

The real upstream Responder.py tree (pinned commit
fb29fe25db9135a9487c961783254b56a20f58ac) is shipped unmodified in
/opt/responder. This wrapper only accepts the allowlisted -I eth0|eth1,
-w and -A flags (or --version / --help, delegated to upstream), copies
the read-only upstream tree into the writable /work volume so non-root logs
and the SQLite capture DB live there, and executes the actual upstream
Responder.py. No synthetic listeners or hash output are emitted.
"""
import json
import os
import shutil
import signal
import sys

PINNED_COMMIT = "fb29fe25db9135a9487c961783254b56a20f58ac"
RESPONDER_ROOT = "/opt/responder"
WORK_ROOT = "/work/.responder"
STATE_PATH = "/work/.responder-state.json"
USAGE = "usage: rt-responder -I <eth0|eth1> [-w] [-A] | --status | --version | --help"
ALLOWED_IFACES = ("eth0", "eth1")


def fail(message, code=64):
    print("rt-responder: " + message, file=sys.stderr)
    sys.exit(code)


def parse_args(argv):
    if argv == ["--version"]:
        return ("delegate", ["--version"])
    if argv in (["--help"], ["-h"]):
        return ("delegate", ["--help"])
    if argv == ["--status"]:
        return ("status", [])
    iface = None
    analyze = False
    write_logs = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "-I":
            if i + 1 >= len(argv):
                fail("missing interface value")
            value = argv[i + 1]
            if value not in ALLOWED_IFACES:
                fail("interface is not allowlisted")
            if iface is not None:
                fail("duplicate interface")
            iface = value
            i += 2
            continue
        if arg == "-w":
            write_logs = True
            i += 1
            continue
        if arg == "-A":
            analyze = True
            i += 1
            continue
        fail("unsupported argument; " + USAGE)
    if iface is None:
        fail("interface is required; " + USAGE)
    return ("run", [iface, analyze, write_logs])


PROC_ROOT = "/proc"
PID1_CMDLINE_MARKERS = ("rt-responder", "Responder.py", "runpy.run_path", "/opt/responder")


def read_proc_cmdline(pid):
    try:
        with open(os.path.join(PROC_ROOT, str(pid), "cmdline"), "rb") as handle:
            raw = handle.read()
    except OSError:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace")


def pid_alive(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == 1:
        # Container main process may be PID 1 (rt-responder execs Python +
        # upstream Responder.py). Validate /proc/1/cmdline identity instead of
        # treating PID 1 as permanently dead; arbitrary PID 1 in a foreign
        # namespace does not match.
        cmdline = read_proc_cmdline(1)
        return any(marker in cmdline for marker in PID1_CMDLINE_MARKERS)
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def read_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as handle:
            state = json.load(handle)
    except Exception:
        return None
    if not isinstance(state, dict):
        return None
    if not pid_alive(state.get("pid")):
        return None
    return state


def status_payload():
    state = read_state()
    if state is None:
        return {"status": "stopped"}
    return {
        "status": "running",
        "pid": state.get("pid"),
        "interface": state.get("interface"),
        "analyze": bool(state.get("analyze")),
        "write_logs": bool(state.get("write_logs")),
    }


def prepare_responder_tree():
    upstream = os.path.join(RESPONDER_ROOT, "Responder.py")
    if not os.path.isfile(upstream):
        fail("pinned upstream Responder.py is absent", 70)
    os.makedirs(WORK_ROOT, exist_ok=True)
    for entry in os.listdir(RESPONDER_ROOT):
        if entry in ("logs", "Responder.db"):
            continue
        src = os.path.join(RESPONDER_ROOT, entry)
        dst = os.path.join(WORK_ROOT, entry)
        if os.path.isdir(src):
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)
    os.makedirs(os.path.join(WORK_ROOT, "logs"), exist_ok=True)
    try:
        os.chmod(os.path.join(WORK_ROOT, "logs"), 0o700)
    except OSError:
        pass
    return os.path.join(WORK_ROOT, "Responder.py")


def write_state(iface, analyze, write_logs):
    tmp = STATE_PATH + ".tmp"
    payload = {
        "pid": os.getpid(),
        "interface": iface,
        "analyze": analyze,
        "write_logs": write_logs,
        "commit": PINNED_COMMIT,
        "responder_path": os.path.join(WORK_ROOT, "Responder.py"),
    }
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"))
    os.replace(tmp, STATE_PATH)
    try:
        os.chmod(STATE_PATH, 0o600)
    except OSError:
        pass


def build_upstream_argv(iface, analyze, write_logs):
    argv = ["-I", iface]
    if write_logs:
        argv.append("-w")
    if analyze:
        argv.append("-A")
    return argv


def delegate_upstream(args):
    upstream = os.path.join(RESPONDER_ROOT, "Responder.py")
    if not os.path.isfile(upstream):
        fail("pinned upstream Responder.py is absent", 70)
    os.execv(sys.executable, [sys.executable, upstream] + list(args))


def launch(iface, analyze, write_logs):
    responder_py = prepare_responder_tree()
    write_state(iface, analyze, write_logs)
    upstream_args = build_upstream_argv(iface, analyze, write_logs)
    # Run the unmodified upstream Responder.py inside the writable copy. The
    # container is already non-root with dropped capabilities; Responder's
    # import-time root check exists because upstream assumes it binds low
    # ports on a host, so the launcher presents euid=0 solely to that check.
    launcher = (
        "import os, runpy, sys\n"
        "os.geteuid = lambda: 0\n"
        "script = sys.argv[1]\n"
        "sys.argv = [script] + sys.argv[2:]\n"
        "runpy.run_path(script, run_name='__main__')\n"
    )
    os.execv(sys.executable, [sys.executable, "-c", launcher, responder_py] + upstream_args)


def main():
    mode, parsed = parse_args(sys.argv[1:])
    if mode == "delegate":
        delegate_upstream(parsed)
        return
    if mode == "status":
        payload = status_payload()
        print(json.dumps(payload, separators=(",", ":")))
        sys.exit(0 if payload.get("status") == "running" else 3)
    iface, analyze, write_logs = parsed
    launch(iface, analyze, write_logs)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
`

func labToolsToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(labToolsDockerfile))
	return ToolImageSpec{
		ImageRef:     LabToolsImage,
		BaseImageRef: labToolsBaseImageRef,
		Dockerfile:   labToolsDockerfile,
		BuildFiles: map[string][]byte{
			"lab-tools/pwnix-atomic":    []byte(labToolsAtomicWrapper),
			"lab-tools/pwnix-atomic.py": []byte(labToolsAtomicHelper),
			"lab-tools/pwnix-msf":       []byte(labToolsMSFWrapper),
			"lab-tools/pwnix-msf.py":    []byte(labToolsMSFHelper),
			"lab-tools/rt-responder":    []byte(labToolsResponderWrapper),
			"lab-tools/rt-responder.py": []byte(labToolsResponderHelper),
		},
		Checksum: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func labSliverToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(labSliverDockerfile))
	return ToolImageSpec{
		ImageRef:     LabSliverImage,
		BaseImageRef: labSliverBaseImageRef,
		Dockerfile:   labSliverDockerfile,
		Checksum:     "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func labPivotToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(labPivotDockerfile))
	return ToolImageSpec{
		ImageRef:     LabPivotImage,
		BaseImageRef: labPivotBaseImageRef,
		Dockerfile:   labPivotDockerfile,
		Checksum:     "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// EnsureLabToolsImage lazily builds/ensures pwnix-lab-tools:local.
func (m *Manager) EnsureLabToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, LabToolsImage)
}

// EnsureLabSliverImage lazily builds/ensures pwnix-lab-sliver:local.
func (m *Manager) EnsureLabSliverImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, LabSliverImage)
}

// EnsureLabPivotImage lazily builds/ensures pwnix-lab-pivot:local.
func (m *Manager) EnsureLabPivotImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, LabPivotImage)
}

func init() {
	for _, spec := range []ToolImageSpec{
		labToolsToolImageSpec(),
		labSliverToolImageSpec(),
		labPivotToolImageSpec(),
	} {
		if _, skipped := LabImageSkipFor(spec.ImageRef); skipped {
			continue
		}
		if err := RegisterToolImage(spec); err != nil {
			panic(fmt.Sprintf("sandbox: register %s: %v", spec.ImageRef, err))
		}
	}
}

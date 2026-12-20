package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"

	"pwnix/internal/reaadapter"
)

// REA V4 pinned tool image constants. The embedded Dockerfile must stay
// byte-equal to docker/rea-tools.Dockerfile; tests assert sync and checksum.
const (
	REAToolsImageRef     = "pwnix-tools-rea:local"
	REAToolsBaseImageRef = "node@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c"
	defaultREAToolsImage = REAToolsImageRef
)

// reaToolsDockerfile is the embedded build context for the pinned REA 7.1.0
// static-analysis image (Node 24.22.1, no commercial providers).
const reaToolsDockerfile = `# Pinned REA static-analysis/provider image (pwnix-tools-rea:local) built
# lazily inside dind by the sandbox manager. No host mounts, no host MCP
# server, no operator environment, no commercial providers and no outbound
# network are configured in this image; the adapter runs REA CLI/MCP in a
# hardened sandbox with a read-only /work/input artifact mount.
#
# Pin verification (2026-12-20):
#   - Base image: node:24.22.1-bookworm-slim
#     Docker Hub OCI index digest:
#     sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c
#     (verified from registry-1.docker.io/library/node manifest for tag
#     24.22.1-bookworm-slim; docker-content-digest).
#   - Package: rea-agents 7.1.0 (MIT), CLI rea, MCP name
#     io.github.morluto/rea.
#     npm dist.integrity (verified from registry.npmjs.org/rea-agents/7.1.0):
#     sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==
#     Node engine range ^22.23.4 || ^24.22.1 || >=26.12.1 (Node 24.22.1).
#   - Commercial providers (Hopper, IDA, JEB) are never installed or bundled;
#     optional Frida is not installed in this base static image.
FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c

LABEL org.opencontainers.image.title="pwnix-tools-rea" \
      org.opencontainers.image.description="Pinned REA 7.1.0 static artifact analysis provider on Node 24.22.1 (no commercial providers)" \
      org.opencontainers.image.version="rea-agents=7.1.0,node=24.22.1" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/morluto/rea" \
      org.pwnix.rea.tool="rea-tools" \
      org.pwnix.rea.version="7.1.0" \
      org.pwnix.rea.node_version="24.22.1" \
      org.pwnix.rea.npm_integrity="sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==" \
      org.pwnix.rea.base_digest="sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c" \
      org.pwnix.rea.dockerfile_sha256="sha256:2462182d3053cbb4b0834aefc585300b1744352dcfc3dd52a69f247f33aaa4c7"

ARG REA_VERSION=7.1.0
ARG REA_NPM_INTEGRITY=sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_IGNORE_SCRIPTS=true \
    NPM_CONFIG_CACHE=/tmp/npm-cache

# Download the exact npm tarball, verify its SRI SHA-512 integrity before
# installing, install with lifecycle scripts and optional dependencies disabled
# (the published package ships its production runtime), then verify the pinned
# CLI reports REA 7.1.0 on supported Node 24.22.1.
RUN set -eu; \
    work="$(mktemp -d)"; \
    trap 'rm -rf "$work"' EXIT; \
    npm pack "rea-agents@${REA_VERSION}" --ignore-scripts --pack-destination "$work" >/dev/null; \
    tarball="$work/rea-agents-${REA_VERSION}.tgz"; \
    test -s "$tarball"; \
    actual="$(node -e 'const fs=require("node:fs"),c=require("node:crypto");console.log("sha512-"+c.createHash("sha512").update(fs.readFileSync(process.argv[1])).digest("base64"))' "$tarball")"; \
    if [ "$actual" != "${REA_NPM_INTEGRITY}" ]; then \
      echo "rea npm integrity mismatch" >&2; \
      exit 1; \
    fi; \
    npm install -g "rea-agents@${REA_VERSION}" --ignore-scripts --omit=optional --no-audit --no-fund; \
    npm cache clean --force >/dev/null 2>&1 || true; \
    rm -rf "$work" /tmp/npm-cache /root/.npm; \
    command -v rea >/dev/null; \
    rea --version --json | node -e 'let s="";process.stdin.setEncoding("utf8");process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const r=JSON.parse(s);if(r.name!=="rea-agents"||r.version!=="7.1.0"||r.runtime?.id!=="node"||r.runtime?.version!=="24.22.1"||r.supported_runtime?.satisfied!==true){console.error("rea pin verification failed");process.exit(1);}});'

# Pinned procps provides a procps-compatible ps required by REA Linux
# process-ownership inspection (analyze-javascript-application, sqlite, etc.).
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends procps=2:4.0.2-3; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

# Minimal non-root runtime matching the sandbox hardened uid/gid 65532.
# /work/input is the intended read-only artifact mount point; /work/out is the
# only writable workspace directory. The image declares no volumes or host
# paths.
RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /work/input /work/out /tmp/npm-cache; \
    chown -R 65532:65532 /work /tmp/npm-cache; \
    chmod 0555 /work/input; \
    chmod 0755 /work /work/out /tmp/npm-cache; \
    chmod 1777 /tmp; \
    chmod -R a+rX /usr/local/lib/node_modules/rea-agents /usr/local/bin/rea; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache

WORKDIR /work
USER 65532:65532
`

// reaToolsChecksum returns the sha256 of the embedded Dockerfile in the
// registry format sha256:<64 lowercase hex>.
func reaToolsChecksum() string {
	sum := sha256.Sum256([]byte(reaToolsDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

const reaToolsDockerfileChecksumLabel = "org.pwnix.rea.dockerfile_sha256"

var reaToolsDockerfileChecksumPattern = regexp.MustCompile(`(?m)^(\s*org\.pwnix\.rea\.dockerfile_sha256=")[^"]*(".*)$`)

// reaToolsProvenanceChecksum hashes the Dockerfile with the checksum label
// value normalized to empty (avoiding a self-reference cycle). The Dockerfile
// embeds this value in org.pwnix.rea.dockerfile_sha256, and sandbox verifies
// it on existing and freshly built images.
func reaToolsProvenanceChecksum(dockerfile string) string {
	normalized := reaToolsDockerfileChecksumPattern.ReplaceAllString(dockerfile, `${1}${2}`)
	sum := sha256.Sum256([]byte(normalized))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// REAToolsProvenanceLabels returns the required reproducible provenance labels
// embedded in docker/rea-tools.Dockerfile. Runtime image IDs are build-specific
// (timestamp/arch dependent), so freshness/origin is verified by these labels
// (tool, versions, base digest, Dockerfile checksum, npm integrity).
func REAToolsProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.rea.tool":            "rea-tools",
		"org.pwnix.rea.version":         reaadapter.PinnedREAVersion,
		"org.pwnix.rea.node_version":    reaadapter.PinnedNodeVersion,
		"org.pwnix.rea.base_digest":     reaadapter.PinnedBaseImageDigest,
		"org.pwnix.rea.npm_integrity":   reaadapter.PinnedNPMIntegrity,
		reaToolsDockerfileChecksumLabel: reaToolsProvenanceChecksum(reaToolsDockerfile),
	}
}

// reaToolsImageSpec builds the lazy tool image specification registered at
// package init. Registration never pulls or builds an image.
func reaToolsImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:       REAToolsImageRef,
		BaseImageRef:   REAToolsBaseImageRef,
		Dockerfile:     reaToolsDockerfile,
		Checksum:       reaToolsChecksum(),
		RequiredLabels: REAToolsProvenanceLabels(),
	}
}

func init() {
	if err := RegisterToolImage(reaToolsImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register REA tools image: %v", err))
	}
}

// EnsureREAToolsImage lazily builds/ensures pwnix-tools-rea:local through the
// generic tool image registry. Worker startup/EnsureImages never builds it.
func (m *Manager) EnsureREAToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, REAToolsImageRef)
}

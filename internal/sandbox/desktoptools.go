package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"

	"pwnix/internal/reaadapter"
)

// Desktop V4 pinned tool image constants. The embedded Dockerfile must stay
// byte-equal to docker/desktop-tools.Dockerfile; tests assert sync and checksums.
const (
	DesktopToolsImageRef         = "pwnix-desktop-tools:local"
	DesktopToolsBaseImageRef     = "node@" + reaadapter.PinnedBaseImageDigest
	DesktopToolsNodeVersion      = reaadapter.PinnedNodeVersion
	DesktopToolsAsarVersion      = "4.3.4"
	DesktopToolsAsarNPMIntegrity = "sha512-wMqBW59rlXFknVi29koZopvKlHBEOy2m48kHagjOGV+oQ8rxMjHmPvfdRVb0J+5j6eRHsoU0WotaBNCaepVLIA=="
	DesktopToolsBrowserImageRef  = "mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199"
)

// desktopToolsDockerfile is the embedded build context for the pinned desktop
// Electron/CEF/native helper image (Node 24.22.1, @electron/asar 4.3.4, no host
// execution or mounts).
const desktopToolsDockerfile = `# Pinned desktop Electron/CEF/native tool image (pwnix-desktop-tools:local)
# built lazily inside dind by the sandbox manager. No host mounts, no host
# Docker socket, no operator environment and no host execution are configured
# in this image. ASAR inspection parses headers in Go without launching
# Node/Electron; this image provides the pinned @electron/asar CLI and a
# loopback-only CDP target-listing helper.
#
# Pin verification (2026-12-20):
#   - Base image: node:24.22.1-bookworm-slim
#     OCI index digest:
#     sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c
#   - Package: @electron/asar 4.3.4 (MIT), CLI asar, Node engine >=22.12.0.
#     npm dist.integrity (registry.npmjs.org/@electron/asar/4.3.4):
#     sha512-wMqBW59rlXFknVi29koZopvKlHBEOy2m48kHagjOGV+oQ8rxMjHmPvfdRVb0J+5j6eRHsoU0WotaBNCaepVLIA==
#   - Browser/CDP observation reuses the existing pinned Playwright browser
#     image from docker/web-e2e.Dockerfile:
#     mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
#     Only loopback-only CDP HTTP listing runs here; no browser is launched by
#     this image and no commercial provider is installed.
FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c

LABEL org.opencontainers.image.title="pwnix-desktop-tools" \
      org.opencontainers.image.description="Pinned desktop Electron ASAR and loopback CDP helpers on Node 24.22.1 (no host execution)" \
      org.opencontainers.image.version="asar=4.3.4,node=24.22.1" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/electron/asar" \
      org.pwnix.desktop.tool="desktop-tools" \
      org.pwnix.desktop.asar_version="4.3.4" \
      org.pwnix.desktop.node_version="24.22.1" \
      org.pwnix.desktop.asar_integrity="sha512-wMqBW59rlXFknVi29koZopvKlHBEOy2m48kHagjOGV+oQ8rxMjHmPvfdRVb0J+5j6eRHsoU0WotaBNCaepVLIA==" \
      org.pwnix.desktop.base_digest="sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c" \
      org.pwnix.desktop.browser_image="mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199" \
      org.pwnix.desktop.dockerfile_sha256="sha256:a7d7f092633300c76c5e14bc0c7977f2105bce58f5ba7a89719b324d73ae75ad"

ARG ASAR_VERSION=4.3.4
ARG ASAR_NPM_INTEGRITY=sha512-wMqBW59rlXFknVi29koZopvKlHBEOy2m48kHagjOGV+oQ8rxMjHmPvfdRVb0J+5j6eRHsoU0WotaBNCaepVLIA==

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_IGNORE_SCRIPTS=true \
    NPM_CONFIG_CACHE=/tmp/npm-cache

# Verify the exact @electron/asar tarball integrity, then install that
# verified local tarball globally (not a fresh registry version range) with
# lifecycle scripts and optional dependencies disabled, and verify Node
# 24.22.1 and the asar CLI respond correctly.
RUN set -eu; \
    work="$(mktemp -d)"; \
    trap 'rm -rf "$work"' EXIT; \
    npm pack "@electron/asar@${ASAR_VERSION}" --ignore-scripts --pack-destination "$work" >/dev/null; \
    tarball="$(find "$work" -maxdepth 1 -name '*.tgz' -print | head -n 1)"; \
    test -n "$tarball" && test -s "$tarball"; \
    actual="$(node -e 'const fs=require("node:fs"),c=require("node:crypto");console.log("sha512-"+c.createHash("sha512").update(fs.readFileSync(process.argv[1])).digest("base64"))' "$tarball")"; \
    if [ "$actual" != "${ASAR_NPM_INTEGRITY}" ]; then \
      echo "asar npm integrity mismatch" >&2; \
      exit 1; \
    fi; \
    npm install -g "$tarball" --ignore-scripts --omit=optional --no-audit --no-fund; \
    npm cache clean --force >/dev/null 2>&1 || true; \
    rm -rf "$work" /tmp/npm-cache /root/.npm; \
    node -e 'if(process.versions.node!=="24.22.1"){console.error("node pin mismatch");process.exit(1);}'; \
    command -v asar >/dev/null; \
    asar --version | grep -qx "${ASAR_VERSION}"; \
    chmod -R a+rX /usr/local/lib/node_modules /usr/local/bin

# Install the loopback-only CDP target-listing helper. It accepts only
# loopback HTTP(S) endpoints with an explicit port, resolves hostnames via
# node:dns all-addresses loopback pre-resolution before any connect, rejects
# redirects and oversized responses, drops URL query/fragment/userinfo and
# never launches a browser or renderer.
RUN set -eu; \
    printf '%s' 'IyEvdXNyL2Jpbi9lbnYgbm9kZQondXNlIHN0cmljdCc7CmNvbnN0IGRucyA9IHJlcXVpcmUoJ25vZGU6ZG5zJykucHJvbWlzZXM7CmNvbnN0IGh0dHAgPSByZXF1aXJlKCdub2RlOmh0dHAnKTsKY29uc3QgaHR0cHMgPSByZXF1aXJlKCdub2RlOmh0dHBzJyk7CmNvbnN0IG5ldCA9IHJlcXVpcmUoJ25vZGU6bmV0Jyk7CgpmdW5jdGlvbiBmYWlsKG1lc3NhZ2UsIGNvZGUpIHsKICBjb25zb2xlLmVycm9yKG1lc3NhZ2UpOwogIHByb2Nlc3MuZXhpdChjb2RlKTsKfQpmdW5jdGlvbiBpc0xvb3BiYWNrQWRkcmVzcyhhZGRyZXNzKSB7CiAgY29uc3QgaXAgPSBTdHJpbmcoYWRkcmVzcyB8fCAnJykudHJpbSgpLnRvTG93ZXJDYXNlKCk7CiAgaWYgKG5ldC5pc0lQdjQoaXApKSByZXR1cm4gaXAuc3RhcnRzV2l0aCgnMTI3LicpOwogIGlmIChuZXQuaXNJUHY2KGlwKSkgcmV0dXJuIGlwID09PSAnOjoxJyB8fCBpcCA9PT0gJzA6MDowOjA6MDowOjA6MSc7CiAgcmV0dXJuIGZhbHNlOwp9CmFzeW5jIGZ1bmN0aW9uIHJlc29sdmVMb29wYmFja0hvc3QoaG9zdG5hbWUpIHsKICBjb25zdCBob3N0ID0gaG9zdG5hbWUuc3RhcnRzV2l0aCgnWycpICYmIGhvc3RuYW1lLmVuZHNXaXRoKCddJykgPyBob3N0bmFtZS5zbGljZSgxLCAtMSkgOiBob3N0bmFtZTsKICBpZiAobmV0LmlzSVAoaG9zdCkpIHsKICAgIGlmICghaXNMb29wYmFja0FkZHJlc3MoaG9zdCkpIGZhaWwoJ25vbi1sb29wYmFjayBlbmRwb2ludCByZWplY3RlZCcsIDIpOwogICAgcmV0dXJuIGhvc3Q7CiAgfQogIGlmIChob3N0ICE9PSAnbG9jYWxob3N0JykgZmFpbCgnbm9uLWxvb3BiYWNrIGVuZHBvaW50IHJlamVjdGVkJywgMik7CiAgbGV0IGFkZHJlc3NlczsKICB0cnkgewogICAgYWRkcmVzc2VzID0gYXdhaXQgZG5zLmxvb2t1cChob3N0LCB7IGFsbDogdHJ1ZSwgdmVyYmF0aW06IHRydWUgfSk7CiAgfSBjYXRjaCB7CiAgICBmYWlsKCdsb29wYmFjayByZXNvbHV0aW9uIGZhaWxlZCcsIDMpOwogIH0KICBpZiAoIUFycmF5LmlzQXJyYXkoYWRkcmVzc2VzKSB8fCBhZGRyZXNzZXMubGVuZ3RoID09PSAwKSBmYWlsKCdsb29wYmFjayByZXNvbHV0aW9uIGZhaWxlZCcsIDMpOwogIGZvciAoY29uc3QgZW50cnkgb2YgYWRkcmVzc2VzKSB7CiAgICBpZiAoIWVudHJ5IHx8ICFpc0xvb3BiYWNrQWRkcmVzcyhlbnRyeS5hZGRyZXNzKSkgZmFpbCgnbm9uLWxvb3BiYWNrIHJlc29sdXRpb24gcmVqZWN0ZWQnLCAyKTsKICB9CiAgcmV0dXJuIGFkZHJlc3Nlc1swXS5hZGRyZXNzOwp9CmFzeW5jIGZ1bmN0aW9uIG1haW4oKSB7CiAgY29uc3QgYXJncyA9IHByb2Nlc3MuYXJndi5zbGljZSgyKTsKICBsZXQgZW5kcG9pbnQgPSAnJywgdGFyZ2V0ID0gJycsIG1heEJ5dGVzID0gMTA0ODU3NjsKICBmb3IgKGxldCBpID0gMDsgaSA8IGFyZ3MubGVuZ3RoOyBpKyspIHsKICAgIGNvbnN0IGtleSA9IGFyZ3NbaV07CiAgICBpZiAoa2V5ID09PSAnLS1lbmRwb2ludCcpIGVuZHBvaW50ID0gYXJnc1srK2ldIHx8ICcnOwogICAgZWxzZSBpZiAoa2V5ID09PSAnLS10YXJnZXQnKSB0YXJnZXQgPSBhcmdzWysraV0gfHwgJyc7CiAgICBlbHNlIGlmIChrZXkgPT09ICctLW1heC1ieXRlcycpIG1heEJ5dGVzID0gcGFyc2VJbnQoYXJnc1srK2ldIHx8ICcnLCAxMCk7CiAgICBlbHNlIGZhaWwoJ3Vuc3VwcG9ydGVkIGFyZ3VtZW50JywgMik7CiAgfQogIGlmICghTnVtYmVyLmlzRmluaXRlKG1heEJ5dGVzKSB8fCBtYXhCeXRlcyA8IDEwMjQgfHwgbWF4Qnl0ZXMgPiA4Mzg4NjA4KSBmYWlsKCdtYXgtYnl0ZXMgb3V0IG9mIHJhbmdlJywgMik7CiAgaWYgKHRhcmdldCAmJiAhL15bQS1aYS16MC05XVtBLVphLXowLTkuXzotXXswLDEyN30kLy50ZXN0KHRhcmdldCkpIGZhaWwoJ2ludmFsaWQgdGFyZ2V0IGlkJywgMik7CiAgbGV0IHBhcnNlZDsKICB0cnkgeyBwYXJzZWQgPSBuZXcgVVJMKGVuZHBvaW50KTsgfSBjYXRjaCB7IGZhaWwoJ2ludmFsaWQgZW5kcG9pbnQnLCAyKTsgfQogIGlmIChwYXJzZWQucHJvdG9jb2wgIT09ICdodHRwOicgJiYgcGFyc2VkLnByb3RvY29sICE9PSAnaHR0cHM6JykgZmFpbCgnbG9vcGJhY2sgaHR0cCBlbmRwb2ludCByZXF1aXJlZCcsIDIpOwogIGlmICghcGFyc2VkLnBvcnQpIGZhaWwoJ2V4cGxpY2l0IGxvb3BiYWNrIHBvcnQgcmVxdWlyZWQnLCAyKTsKICBpZiAocGFyc2VkLnVzZXJuYW1lIHx8IHBhcnNlZC5wYXNzd29yZCB8fCBwYXJzZWQuc2VhcmNoIHx8IHBhcnNlZC5oYXNoKSBmYWlsKCdjcmVkZW50aWFscywgcXVlcnkgb3IgZnJhZ21lbnQgcmVqZWN0ZWQnLCAyKTsKICBjb25zdCBob3N0ID0gYXdhaXQgcmVzb2x2ZUxvb3BiYWNrSG9zdChwYXJzZWQuaG9zdG5hbWUpOwogIGNvbnN0IGxpYiA9IHBhcnNlZC5wcm90b2NvbCA9PT0gJ2h0dHBzOicgPyBodHRwcyA6IGh0dHA7CiAgY29uc3Qgb3B0aW9ucyA9IHsKICAgIGhvc3RuYW1lOiBob3N0LAogICAgZmFtaWx5OiBuZXQuaXNJUChob3N0KSA9PT0gNiA/IDYgOiA0LAogICAgcG9ydDogTnVtYmVyKHBhcnNlZC5wb3J0KSwKICAgIHBhdGg6ICcvanNvbi9saXN0JywKICAgIG1ldGhvZDogJ0dFVCcsCiAgICBoZWFkZXJzOiB7IEFjY2VwdDogJ2FwcGxpY2F0aW9uL2pzb24nIH0sCiAgICB0aW1lb3V0OiA1MDAwLAogIH07CiAgY29uc3QgcmVxID0gbGliLnJlcXVlc3Qob3B0aW9ucywgKHJlcykgPT4gewogICAgaWYgKHJlcy5zdGF0dXNDb2RlICE9PSAyMDApIHsgcmVzLnJlc3VtZSgpOyBmYWlsKCdwcm9iZSBmYWlsZWQnLCAzKTsgfQogICAgY29uc3QgY2h1bmtzID0gW107CiAgICBsZXQgdG90YWwgPSAwOwogICAgcmVzLm9uKCdkYXRhJywgKGNodW5rKSA9PiB7CiAgICAgIHRvdGFsICs9IGNodW5rLmxlbmd0aDsKICAgICAgaWYgKHRvdGFsID4gbWF4Qnl0ZXMpIHsgcmVxLmRlc3Ryb3koKTsgZmFpbCgncmVzcG9uc2UgdG9vIGxhcmdlJywgNCk7IH0KICAgICAgY2h1bmtzLnB1c2goY2h1bmspOwogICAgfSk7CiAgICByZXMub24oJ2VuZCcsICgpID0+IHsKICAgICAgbGV0IGRhdGE7CiAgICAgIHRyeSB7IGRhdGEgPSBKU09OLnBhcnNlKEJ1ZmZlci5jb25jYXQoY2h1bmtzKS50b1N0cmluZygndXRmOCcpKTsgfSBjYXRjaCB7IGZhaWwoJ2ludmFsaWQgcmVzcG9uc2UnLCA1KTsgfQogICAgICBpZiAoIUFycmF5LmlzQXJyYXkoZGF0YSkpIGZhaWwoJ2ludmFsaWQgcmVzcG9uc2UnLCA1KTsKICAgICAgY29uc3QgY2xlYW4gPSAodmFsdWUsIG1heCkgPT4gU3RyaW5nKHZhbHVlIHx8ICcnKS5yZXBsYWNlKC9bXHUwMDAwLVx1MDAxZlx1MDA3Zl0vZywgJyAnKS5zbGljZSgwLCBtYXgpOwogICAgICBjb25zdCBwYWdlcyA9IGRhdGEuc2xpY2UoMCwgMjU2KS5tYXAoKGl0ZW0pID0+IHsKICAgICAgICBsZXQgcGFnZVVSTCA9IFN0cmluZyhpdGVtLnVybCB8fCAnJyk7CiAgICAgICAgY29uc3QgY3V0ID0gcGFnZVVSTC5zZWFyY2goL1s/I10vKTsKICAgICAgICBpZiAoY3V0ID49IDApIHBhZ2VVUkwgPSBwYWdlVVJMLnNsaWNlKDAsIGN1dCk7CiAgICAgICAgcmV0dXJuIHsgaWQ6IGNsZWFuKGl0ZW0uaWQsIDEyOCksIHR5cGU6IGNsZWFuKGl0ZW0udHlwZSwgNjQpLCB0aXRsZTogY2xlYW4oaXRlbS50aXRsZSwgMjU2KSwgdXJsOiBjbGVhbihwYWdlVVJMLCA1MTIpLCBhdHRhY2hlZDogISFpdGVtLmF0dGFjaGVkIH07CiAgICAgIH0pLmZpbHRlcigoaXRlbSkgPT4gL15bQS1aYS16MC05XVtBLVphLXowLTkuXzotXXswLDEyN30kLy50ZXN0KGl0ZW0uaWQpKTsKICAgICAgY29uc3QgZmlsdGVyZWQgPSB0YXJnZXQgPyBwYWdlcy5maWx0ZXIoKGl0ZW0pID0+IGl0ZW0uaWQgPT09IHRhcmdldCkgOiBwYWdlczsKICAgICAgY29uc29sZS5sb2coSlNPTi5zdHJpbmdpZnkoZmlsdGVyZWQpKTsKICAgIH0pOwogIH0pOwogIHJlcS5vbigndGltZW91dCcsICgpID0+IHsgcmVxLmRlc3Ryb3koKTsgZmFpbCgncHJvYmUgdGltZW91dCcsIDYpOyB9KTsKICByZXEub24oJ2Vycm9yJywgKCkgPT4gZmFpbCgncHJvYmUgZmFpbGVkJywgMykpOwogIHJlcS5lbmQoKTsKfQptYWluKCkuY2F0Y2goKCkgPT4gZmFpbCgncHJvYmUgZmFpbGVkJywgMykpOwo=' | base64 -d > /usr/local/bin/pwnix-desktop-cdp; \
    chmod 0755 /usr/local/bin/pwnix-desktop-cdp; \
    test -s /usr/local/bin/pwnix-desktop-cdp

# Minimal non-root runtime matching the sandbox hardened uid/gid 65532.
# /work/input is the intended read-only artifact mount point; /work/out is the
# only writable workspace directory.
RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /work/input /work/out /tmp/npm-cache; \
    chown -R 65532:65532 /work /tmp/npm-cache; \
    chmod 0555 /work/input; \
    chmod 0755 /work /work/out /tmp/npm-cache; \
    chmod 1777 /tmp; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache

WORKDIR /work
USER 65532:65532
`

const desktopToolsDockerfileChecksumLabel = "org.pwnix.desktop.dockerfile_sha256"

var desktopToolsDockerfileChecksumPattern = regexp.MustCompile(`(?m)^(\s*org\.pwnix\.desktop\.dockerfile_sha256=")[^"]*(".*)$`)

// desktopToolsChecksum returns the sha256 of the embedded Dockerfile in the
// registry format sha256:<64 lowercase hex>.
func desktopToolsChecksum() string {
	sum := sha256.Sum256([]byte(desktopToolsDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// desktopToolsProvenanceChecksum hashes the Dockerfile with the checksum label
// value normalized to empty (avoiding a self-reference cycle) and is embedded
// in org.pwnix.desktop.dockerfile_sha256 for runtime provenance verification.
func desktopToolsProvenanceChecksum(dockerfile string) string {
	normalized := desktopToolsDockerfileChecksumPattern.ReplaceAllString(dockerfile, `${1}${2}`)
	sum := sha256.Sum256([]byte(normalized))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DesktopToolsProvenanceLabels returns the required reproducible provenance
// labels embedded in docker/desktop-tools.Dockerfile.
func DesktopToolsProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.desktop.tool":            "desktop-tools",
		"org.pwnix.desktop.asar_version":    DesktopToolsAsarVersion,
		"org.pwnix.desktop.node_version":    DesktopToolsNodeVersion,
		"org.pwnix.desktop.asar_integrity":  DesktopToolsAsarNPMIntegrity,
		"org.pwnix.desktop.base_digest":     reaadapter.PinnedBaseImageDigest,
		"org.pwnix.desktop.browser_image":   DesktopToolsBrowserImageRef,
		desktopToolsDockerfileChecksumLabel: desktopToolsProvenanceChecksum(desktopToolsDockerfile),
	}
}

// desktopToolsImageSpec builds the lazy tool image specification registered at
// package init. Registration never pulls or builds an image.
func desktopToolsImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:       DesktopToolsImageRef,
		BaseImageRef:   DesktopToolsBaseImageRef,
		Dockerfile:     desktopToolsDockerfile,
		Checksum:       desktopToolsChecksum(),
		RequiredLabels: DesktopToolsProvenanceLabels(),
	}
}

func init() {
	if err := RegisterToolImage(desktopToolsImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register desktop tools image: %v", err))
	}
}

// EnsureDesktopToolsImage lazily builds/ensures pwnix-desktop-tools:local
// through the generic tool image registry. Worker startup/EnsureImages never
// builds it.
func (m *Manager) EnsureDesktopToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, DesktopToolsImageRef)
}

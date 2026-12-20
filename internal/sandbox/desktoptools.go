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
      org.pwnix.desktop.dockerfile_sha256="sha256:6bccf0cdb815c0dcdc44c9b3073f8b7c9459c481eca751ddcd97c1cef69418f5"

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

# Verify the exact @electron/asar tarball integrity before installing the
# pinned package globally with lifecycle scripts and optional dependencies
# disabled, then verify Node 24.22.1 and the asar CLI respond correctly.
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
    npm install -g "@electron/asar@${ASAR_VERSION}" --ignore-scripts --omit=optional --no-audit --no-fund; \
    npm cache clean --force >/dev/null 2>&1 || true; \
    rm -rf "$work" /tmp/npm-cache /root/.npm; \
    node -e 'if(process.versions.node!=="24.22.1"){console.error("node pin mismatch");process.exit(1);}'; \
    command -v asar >/dev/null; \
    asar --version | grep -qx "${ASAR_VERSION}"; \
    chmod -R a+rX /usr/local/lib/node_modules /usr/local/bin

# Install the loopback-only CDP target-listing helper. It accepts only
# loopback HTTP(S) endpoints with an explicit port, rejects redirects and
# oversized responses, drops URL query/fragment/userinfo and never launches a
# browser or renderer.
RUN set -eu; \
    printf '%s' 'IyEvdXNyL2Jpbi9lbnYgbm9kZQondXNlIHN0cmljdCc7CmNvbnN0IGh0dHAgPSByZXF1aXJlKCdub2RlOmh0dHAnKTsKY29uc3QgaHR0cHMgPSByZXF1aXJlKCdub2RlOmh0dHBzJyk7CmNvbnN0IGFyZ3MgPSBwcm9jZXNzLmFyZ3Yuc2xpY2UoMik7CmxldCBlbmRwb2ludCA9ICcnLCB0YXJnZXQgPSAnJywgbWF4Qnl0ZXMgPSAxMDQ4NTc2Owpmb3IgKGxldCBpID0gMDsgaSA8IGFyZ3MubGVuZ3RoOyBpKyspIHsKICBjb25zdCBrZXkgPSBhcmdzW2ldOwogIGlmIChrZXkgPT09ICctLWVuZHBvaW50JykgZW5kcG9pbnQgPSBhcmdzWysraV0gfHwgJyc7CiAgZWxzZSBpZiAoa2V5ID09PSAnLS10YXJnZXQnKSB0YXJnZXQgPSBhcmdzWysraV0gfHwgJyc7CiAgZWxzZSBpZiAoa2V5ID09PSAnLS1tYXgtYnl0ZXMnKSBtYXhCeXRlcyA9IHBhcnNlSW50KGFyZ3NbKytpXSB8fCAnJywgMTApOwogIGVsc2UgeyBjb25zb2xlLmVycm9yKCd1bnN1cHBvcnRlZCBhcmd1bWVudCcpOyBwcm9jZXNzLmV4aXQoMik7IH0KfQpsZXQgcGFyc2VkOwp0cnkgeyBwYXJzZWQgPSBuZXcgVVJMKGVuZHBvaW50KTsgfSBjYXRjaCB7IGNvbnNvbGUuZXJyb3IoJ2ludmFsaWQgZW5kcG9pbnQnKTsgcHJvY2Vzcy5leGl0KDIpOyB9CmlmIChwYXJzZWQucHJvdG9jb2wgIT09ICdodHRwOicgJiYgcGFyc2VkLnByb3RvY29sICE9PSAnaHR0cHM6JykgeyBjb25zb2xlLmVycm9yKCdsb29wYmFjayBodHRwIGVuZHBvaW50IHJlcXVpcmVkJyk7IHByb2Nlc3MuZXhpdCgyKTsgfQpjb25zdCBhbGxvd2VkSG9zdHMgPSBbJzEyNy4wLjAuMScsICdsb2NhbGhvc3QnLCAnWzo6MV0nLCAnOjoxJ107CmlmICghYWxsb3dlZEhvc3RzLmluY2x1ZGVzKHBhcnNlZC5ob3N0bmFtZSkpIHsgY29uc29sZS5lcnJvcignbm9uLWxvb3BiYWNrIGVuZHBvaW50IHJlamVjdGVkJyk7IHByb2Nlc3MuZXhpdCgyKTsgfQppZiAoIXBhcnNlZC5wb3J0KSB7IGNvbnNvbGUuZXJyb3IoJ2V4cGxpY2l0IGxvb3BiYWNrIHBvcnQgcmVxdWlyZWQnKTsgcHJvY2Vzcy5leGl0KDIpOyB9CmlmIChwYXJzZWQudXNlcm5hbWUgfHwgcGFyc2VkLnBhc3N3b3JkIHx8IHBhcnNlZC5zZWFyY2ggfHwgcGFyc2VkLmhhc2gpIHsgY29uc29sZS5lcnJvcignY3JlZGVudGlhbHMsIHF1ZXJ5IG9yIGZyYWdtZW50IHJlamVjdGVkJyk7IHByb2Nlc3MuZXhpdCgyKTsgfQppZiAoIU51bWJlci5pc0Zpbml0ZShtYXhCeXRlcykgfHwgbWF4Qnl0ZXMgPCAxMDI0IHx8IG1heEJ5dGVzID4gODM4ODYwOCkgeyBjb25zb2xlLmVycm9yKCdtYXgtYnl0ZXMgb3V0IG9mIHJhbmdlJyk7IHByb2Nlc3MuZXhpdCgyKTsgfQppZiAodGFyZ2V0ICYmICEvXltBLVphLXowLTldW0EtWmEtejAtOS5fOi1dezAsMTI3fSQvLnRlc3QodGFyZ2V0KSkgeyBjb25zb2xlLmVycm9yKCdpbnZhbGlkIHRhcmdldCBpZCcpOyBwcm9jZXNzLmV4aXQoMik7IH0KY29uc3QgbGliID0gcGFyc2VkLnByb3RvY29sID09PSAnaHR0cHM6JyA/IGh0dHBzIDogaHR0cDsKY29uc3Qgb3B0aW9ucyA9IHsgaG9zdG5hbWU6IHBhcnNlZC5ob3N0bmFtZSA9PT0gJ1s6OjFdJyA/ICc6OjEnIDogcGFyc2VkLmhvc3RuYW1lLCBwb3J0OiBOdW1iZXIocGFyc2VkLnBvcnQpLCBwYXRoOiAnL2pzb24vbGlzdCcsIG1ldGhvZDogJ0dFVCcsIGhlYWRlcnM6IHsgQWNjZXB0OiAnYXBwbGljYXRpb24vanNvbicgfSwgdGltZW91dDogNTAwMCB9Owpjb25zdCByZXEgPSBsaWIucmVxdWVzdChvcHRpb25zLCAocmVzKSA9PiB7CiAgaWYgKHJlcy5zdGF0dXNDb2RlICE9PSAyMDApIHsgcmVzLnJlc3VtZSgpOyBjb25zb2xlLmVycm9yKCdwcm9iZSBmYWlsZWQnKTsgcHJvY2Vzcy5leGl0KDMpOyB9CiAgY29uc3QgY2h1bmtzID0gW107CiAgbGV0IHRvdGFsID0gMDsKICByZXMub24oJ2RhdGEnLCAoY2h1bmspID0+IHsKICAgIHRvdGFsICs9IGNodW5rLmxlbmd0aDsKICAgIGlmICh0b3RhbCA+IG1heEJ5dGVzKSB7IHJlcS5kZXN0cm95KCk7IGNvbnNvbGUuZXJyb3IoJ3Jlc3BvbnNlIHRvbyBsYXJnZScpOyBwcm9jZXNzLmV4aXQoNCk7IH0KICAgIGNodW5rcy5wdXNoKGNodW5rKTsKICB9KTsKICByZXMub24oJ2VuZCcsICgpID0+IHsKICAgIGxldCBkYXRhOwogICAgdHJ5IHsgZGF0YSA9IEpTT04ucGFyc2UoQnVmZmVyLmNvbmNhdChjaHVua3MpLnRvU3RyaW5nKCd1dGY4JykpOyB9IGNhdGNoIHsgY29uc29sZS5lcnJvcignaW52YWxpZCByZXNwb25zZScpOyBwcm9jZXNzLmV4aXQoNSk7IH0KICAgIGlmICghQXJyYXkuaXNBcnJheShkYXRhKSkgeyBjb25zb2xlLmVycm9yKCdpbnZhbGlkIHJlc3BvbnNlJyk7IHByb2Nlc3MuZXhpdCg1KTsgfQogICAgY29uc3QgY2xlYW4gPSAodmFsdWUsIG1heCkgPT4gU3RyaW5nKHZhbHVlIHx8ICcnKS5yZXBsYWNlKC9bXHUwMDAwLVx1MDAxZlx1MDA3Zl0vZywgJyAnKS5zbGljZSgwLCBtYXgpOwogICAgY29uc3QgcGFnZXMgPSBkYXRhLnNsaWNlKDAsIDI1NikubWFwKChpdGVtKSA9PiB7CiAgICAgIGxldCBwYWdlVVJMID0gU3RyaW5nKGl0ZW0udXJsIHx8ICcnKTsKICAgICAgY29uc3QgY3V0ID0gcGFnZVVSTC5zZWFyY2goL1s/I10vKTsKICAgICAgaWYgKGN1dCA+PSAwKSBwYWdlVVJMID0gcGFnZVVSTC5zbGljZSgwLCBjdXQpOwogICAgICByZXR1cm4geyBpZDogY2xlYW4oaXRlbS5pZCwgMTI4KSwgdHlwZTogY2xlYW4oaXRlbS50eXBlLCA2NCksIHRpdGxlOiBjbGVhbihpdGVtLnRpdGxlLCAyNTYpLCB1cmw6IGNsZWFuKHBhZ2VVUkwsIDUxMiksIGF0dGFjaGVkOiAhIWl0ZW0uYXR0YWNoZWQgfTsKICAgIH0pLmZpbHRlcigoaXRlbSkgPT4gL15bQS1aYS16MC05XVtBLVphLXowLTkuXzotXXswLDEyN30kLy50ZXN0KGl0ZW0uaWQpKTsKICAgIGNvbnN0IGZpbHRlcmVkID0gdGFyZ2V0ID8gcGFnZXMuZmlsdGVyKChpdGVtKSA9PiBpdGVtLmlkID09PSB0YXJnZXQpIDogcGFnZXM7CiAgICBjb25zb2xlLmxvZyhKU09OLnN0cmluZ2lmeShmaWx0ZXJlZCkpOwogIH0pOwp9KTsKcmVxLm9uKCd0aW1lb3V0JywgKCkgPT4geyByZXEuZGVzdHJveSgpOyBjb25zb2xlLmVycm9yKCdwcm9iZSB0aW1lb3V0Jyk7IHByb2Nlc3MuZXhpdCg2KTsgfSk7CnJlcS5vbignZXJyb3InLCAoKSA9PiB7IGNvbnNvbGUuZXJyb3IoJ3Byb2JlIGZhaWxlZCcpOyBwcm9jZXNzLmV4aXQoMyk7IH0pOwpyZXEuZW5kKCk7Cg==' | base64 -d > /usr/local/bin/pwnix-desktop-cdp; \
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

package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Web phase 2 image constants. Base image digests are pinned and copied into
// docker/web2-tools.Dockerfile; tests assert exact sync with the repo file.
const (
	defaultWeb2ToolsImage    = "pwnix-tools-web2:local"
	defaultBrowserToolsImage = "pwnix-tools-browser:local"
	web2ToolsBaseImageRef    = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

// ToolCapabilitySkip documents a canonical Web phase 2 tool or optional image
// that is intentionally omitted from lazy registration because it could not
// be reproducibly pinned and verified on the supported architectures. This is
// the machine-readable capability/skip list consumed by capability tests and
// the Task 13 tool-pack documentation.
type ToolCapabilitySkip struct {
	ImageRef string
	Tool     string
	Reason   string
}

var web2ToolVersions = map[string]string{
	"naabu":             "2.8.0",
	"dalfox":            "3.3.0",
	"interactsh-client": "1.4.1",
	"gobuster":          "3.8.2",
	"amass":             "5.1.3",
	"proxify":           "0.0.16",
	"gitleaks":          "8.30.1",
	"trufflehog":        "3.100.2",
	"whatweb":           "0.6.4",
	"nikto":             "2.6.1",
}

var web2ToolCapabilitySkips = []ToolCapabilitySkip{
	{
		ImageRef: defaultWeb2ToolsImage,
		Tool:     "feroxbuster",
		Reason:   "feroxbuster 2.14.0 Linux release binaries (x86_64/aarch64) are dynamically linked against glibc; on the pinned Alpine 3.22 base even with gcompat 1.1.0-r4 + libgcc 14.2.0-r6 it fails at startup with '__res_init: symbol not found' and upstream publishes no musl release asset; omitted from pwnix-tools-web2:local and manifests until a pinned static/musl build is verified",
	},
	{
		ImageRef: defaultBrowserToolsImage,
		Tool:     "gowitness",
		Reason:   "optional pwnix-tools-browser:local image skipped: no digest-pinned Chromium runtime + gowitness combination was verified with headless non-root hardened sandbox smoke; Chromium requires --no-sandbox which weakens the hardened sandbox; image not registered and gowitness manifest omitted",
	},
}

// Web2ToolVersions returns the pinned versions included in pwnix-tools-web2:local.
func Web2ToolVersions() map[string]string {
	out := make(map[string]string, len(web2ToolVersions))
	for name, version := range web2ToolVersions {
		out[name] = version
	}
	return out
}

// SkippedToolCapabilities returns a copy of the verified skipped Web phase 2
// tools/images with exact reasons.
func SkippedToolCapabilities() []ToolCapabilitySkip {
	out := make([]ToolCapabilitySkip, len(web2ToolCapabilitySkips))
	copy(out, web2ToolCapabilitySkips)
	return out
}

// web2ToolsDockerfile is the embedded build context for the pinned Web phase
// 2 CLI tool image. Every binary/source archive is downloaded from a pinned
// release URL/commit and verified with its SHA-256 at build time; Ruby and
// Perl runtimes/modules are pinned Alpine packages. feroxbuster and the
// optional Chromium/gowitness browser image are intentionally skipped (see
// SkippedToolCapabilities and docker/web2-tools.Dockerfile).
const web2ToolsDockerfile = `# Pinned Web phase 2 tool image built lazily inside dind by the sandbox
# manager. The base image is pinned by digest and every tool binary/source is
# pinned by release version/commit + SHA-256 verified at build time.
#
# Included tools and verified licenses:
#   - naabu 2.8.0 (projectdiscovery/naabu, MIT)
#   - dalfox 3.3.0 (hahwul/dalfox, MIT)
#   - interactsh-client 1.4.1 (projectdiscovery/interactsh, MIT)
#   - gobuster 3.8.2 (OJ/gobuster, Apache-2.0)
#   - amass 5.1.3 (owasp-amass/amass, Apache-2.0)
#   - proxify 0.0.16 (projectdiscovery/proxify, MIT)
#   - gitleaks 8.30.1 (gitleaks/gitleaks, MIT)
#   - trufflehog 3.100.2 (trufflesecurity/trufflehog, AGPL-3.0; internal-only, not redistributed by default)
#   - WhatWeb 0.6.4 commit d279d93042d034f3fd29d5a893d44ccc0595d3f8 (urbanadventurer/WhatWeb, GPL-2.0; internal-only, not redistributed)
#   - nikto 2.6.1 commit d201dac320fc5187eac75e723dd07a716196ec5a (sullo/nikto, GPL-3.0-only verified from upstream COPYING; internal-only, not redistributed)
#
# Skipped tools/images (verified on 2026-12-18):
#   - feroxbuster 2.14.0: upstream Linux arm64/amd64 release binaries are
#     dynamically linked against glibc; on this Alpine base even with gcompat
#     1.1.0-r4 + libgcc 14.2.0-r6 it fails at startup with
#     "__res_init: symbol not found" and no musl release asset is published.
#     Omitted from the image and manifests with the skip reason recorded in
#     sandbox.SkippedToolCapabilities().
#   - pwnix-tools-browser:local / gowitness: optional Chromium image skipped; no
#     digest-pinned Chromium runtime + gowitness combination could be verified
#     with headless non-root hardened sandbox smoke; Chromium requires
#     --no-sandbox which weakens the hardened sandbox; not registered and the
#     gowitness manifest is omitted.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG NAABU_VERSION=2.8.0
ARG DALFOX_VERSION=3.3.0
ARG INTERACTSH_VERSION=1.4.1
ARG GOBUSTER_VERSION=3.8.2
ARG AMASS_VERSION=5.1.3
ARG PROXIFY_VERSION=0.0.16
ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.100.2
ARG WHATWEB_VERSION=0.6.4
ARG NIKTO_VERSION=2.6.1

LABEL org.opencontainers.image.title="pwnix-tools-web2" \
      org.opencontainers.image.description="Pinned Web phase 2 CLI tools (naabu, dalfox, interactsh-client, gobuster, amass, proxify, gitleaks, trufflehog, WhatWeb, nikto)" \
      org.opencontainers.image.version="naabu=${NAABU_VERSION},dalfox=${DALFOX_VERSION},interactsh=${INTERACTSH_VERSION},gobuster=${GOBUSTER_VERSION},amass=${AMASS_VERSION},proxify=${PROXIFY_VERSION},gitleaks=${GITLEAKS_VERSION},trufflehog=${TRUFFLEHOG_VERSION},whatweb=${WHATWEB_VERSION},nikto=${NIKTO_VERSION}" \
      org.opencontainers.image.licenses="MIT,Apache-2.0,AGPL-3.0,GPL-2.0,GPL-3.0-only" \
      org.pwnix.license-notes="trufflehog AGPL-3.0 internal-only not redistributed by default; WhatWeb GPL-2.0 internal-only not redistributed; nikto GPL-3.0-only verified from upstream COPYING internal-only not redistributed; feroxbuster skipped (glibc-only binary; no musl release asset); pwnix-tools-browser:local skipped (Chromium not verified)" \
      org.opencontainers.image.source="https://github.com/projectdiscovery/naabu,https://github.com/hahwul/dalfox,https://github.com/projectdiscovery/interactsh,https://github.com/OJ/gobuster,https://github.com/owasp-amass/amass,https://github.com/projectdiscovery/proxify,https://github.com/gitleaks/gitleaks,https://github.com/trufflesecurity/trufflehog,https://github.com/urbanadventurer/WhatWeb,https://github.com/sullo/nikto"

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      ruby=3.4.13-r0 \
      ruby-addressable=2.8.7-r1 \
      ruby-public_suffix=6.0.1-r1 \
      ruby-getoptlong=0.2.1-r0 \
      ruby-resolv-replace=0.1.1-r0 \
      perl=5.40.4-r0 \
      perl-xml-writer=0.900-r2 \
      perl-io-socket-ssl=2.089-r0 \
      perl-net-ssleay=1.94-r2 \
      perl-mozilla-ca=20261020-r1; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) \
        naabu_arch="amd64"; naabu_sha="1f03d72ba77b72fd48d603c3e151c2eb83dbf770c5a79fd08e3ed6ac37b767d9"; \
        dalfox_arch="x86_64"; dalfox_sha="26e979d0f681d280fcf5121b7e59396c5c495c161ffddf411e4baec9fae8bcb4"; \
        interactsh_arch="amd64"; interactsh_client_sha="1b7e2f1c2f61b36b8d3ce9857f0f338ad7dba47c32274465c77e868bcbc5eeeb"; \
        gobuster_arch="x86_64"; gobuster_sha="c8a8c6a966eeb011d682a0ef2305a3e3a86b8b3fabe744350c00a766cc0f8021"; \
        amass_arch="amd64"; amass_sha="4c12b725e4ce4981ece93a5e1566bd7391be1f349468856a79d31a43012ae201"; \
        proxify_arch="amd64"; proxify_sha="242eb958d95b05ca2cf9e2b874ddbee8f143ac13eac4aba3637b2f5736f9c1be"; \
        gitleaks_arch="x64"; gitleaks_sha="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"; \
        trufflehog_arch="amd64"; trufflehog_sha="95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6"; \
        ;; \
      aarch64) \
        naabu_arch="arm64"; naabu_sha="60b65b3e74943ea9264eacf562365cfb92780fb258e7ebb5853f22ae2fafcf84"; \
        dalfox_arch="aarch64"; dalfox_sha="f63b98296b56f0575df5a4539ce1806f07218100d18d87d8db512648b6c5c6cb"; \
        interactsh_arch="arm64"; interactsh_client_sha="53cb19b97fa39ffe152903f61ca0359a2a98b413e9d1d78250d604f0f4308579"; \
        gobuster_arch="arm64"; gobuster_sha="84b175ae5ae770efddb3e675b0e24e56ef0f484a0d751beff0b0629e52c7f4da"; \
        amass_arch="arm64"; amass_sha="02316f4e5703420cd86890c3c61f6d56ed10277d2bfea076d4e5cfd1a6b6099a"; \
        proxify_arch="arm64"; proxify_sha="374d71918dc3e9088bbad5e7f5aa5c643b4f87fbb57a43cdb5e3446f2392a14f"; \
        gitleaks_arch="arm64"; gitleaks_sha="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"; \
        trufflehog_arch="arm64"; trufflehog_sha="50c31206b9a4e8db118b673af3085d5b4d326d73e472219232724bf0a2685a63"; \
        ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    wget -qO naabu.zip "https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu_${NAABU_VERSION}_linux_${naabu_arch}_musl.zip"; \
    echo "${naabu_sha}  naabu.zip" | sha256sum -c -; \
    mkdir naabu-extract; unzip -q naabu.zip -d naabu-extract; \
    install -m 0755 naabu-extract/naabu /usr/local/bin/naabu; \
    wget -qO dalfox.tar.gz "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox-v${DALFOX_VERSION}-linux-${dalfox_arch}-musl.tar.gz"; \
    echo "${dalfox_sha}  dalfox.tar.gz" | sha256sum -c -; \
    mkdir dalfox-extract; tar -xzf dalfox.tar.gz -C dalfox-extract --strip-components=1; \
    install -m 0755 dalfox-extract/dalfox /usr/local/bin/dalfox; \
    wget -qO interactsh-client.zip "https://github.com/projectdiscovery/interactsh/releases/download/v${INTERACTSH_VERSION}/interactsh-client_${INTERACTSH_VERSION}_linux_${interactsh_arch}.zip"; \
    echo "${interactsh_client_sha}  interactsh-client.zip" | sha256sum -c -; \
    mkdir interactsh-client-extract; unzip -q interactsh-client.zip -d interactsh-client-extract; \
    install -m 0755 interactsh-client-extract/interactsh-client /usr/local/bin/interactsh-client; \
    wget -qO gobuster.tar.gz "https://github.com/OJ/gobuster/releases/download/v${GOBUSTER_VERSION}/gobuster_Linux_${gobuster_arch}.tar.gz"; \
    echo "${gobuster_sha}  gobuster.tar.gz" | sha256sum -c -; \
    mkdir gobuster-extract; tar -xzf gobuster.tar.gz -C gobuster-extract; \
    install -m 0755 gobuster-extract/gobuster /usr/local/bin/gobuster; \
    wget -qO amass.tar.gz "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VERSION}/amass_linux_${amass_arch}.tar.gz"; \
    echo "${amass_sha}  amass.tar.gz" | sha256sum -c -; \
    mkdir amass-extract; tar -xzf amass.tar.gz -C amass-extract; \
    install -m 0755 amass-extract/amass_linux_${amass_arch}/amass /usr/local/bin/amass; \
    mkdir -p /opt/amass; \
    cp -R amass-extract/amass_linux_${amass_arch}/resources /opt/amass/resources; \
    wget -qO proxify.zip "https://github.com/projectdiscovery/proxify/releases/download/v${PROXIFY_VERSION}/proxify_${PROXIFY_VERSION}_linux_${proxify_arch}.zip"; \
    echo "${proxify_sha}  proxify.zip" | sha256sum -c -; \
    mkdir proxify-extract; unzip -q proxify.zip -d proxify-extract; \
    install -m 0755 proxify-extract/proxify /usr/local/bin/proxify; \
    wget -qO gitleaks.tar.gz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz"; \
    echo "${gitleaks_sha}  gitleaks.tar.gz" | sha256sum -c -; \
    mkdir gitleaks-extract; tar -xzf gitleaks.tar.gz -C gitleaks-extract; \
    install -m 0755 gitleaks-extract/gitleaks /usr/local/bin/gitleaks; \
    wget -qO trufflehog.tar.gz "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${trufflehog_arch}.tar.gz"; \
    echo "${trufflehog_sha}  trufflehog.tar.gz" | sha256sum -c -; \
    mkdir trufflehog-extract; tar -xzf trufflehog.tar.gz -C trufflehog-extract; \
    install -m 0755 trufflehog-extract/trufflehog /usr/local/bin/trufflehog; \
    wget -qO whatweb.tar.gz "https://github.com/urbanadventurer/WhatWeb/archive/d279d93042d034f3fd29d5a893d44ccc0595d3f8.tar.gz"; \
    echo "f239c8d23b9b1d92d896351236ce0c00f08316897f8581212228adf13c521495  whatweb.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/whatweb; tar -xzf whatweb.tar.gz -C /opt/whatweb --strip-components=1; \
    printf '#!/bin/sh\nexec ruby /opt/whatweb/whatweb "$@"\n' > /usr/local/bin/whatweb; \
    chmod 0755 /usr/local/bin/whatweb; \
    wget -qO nikto.tar.gz "https://github.com/sullo/nikto/archive/d201dac320fc5187eac75e723dd07a716196ec5a.tar.gz"; \
    echo "9b8755009a954c684492193ebd956c31ac3261c96ee90bdc2408213cd9930a84  nikto.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/nikto; tar -xzf nikto.tar.gz -C /opt/nikto --strip-components=1; \
    printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto; \
    chmod 0755 /usr/local/bin/nikto; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work/out /tmp/cache /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /home/rt /opt/whatweb /opt/nikto /opt/amass; \
    chmod 1777 /tmp; \
    naabu -version; \
    naabu -h >/dev/null; \
    naabu -scan-type c -silent -p 1 -timeout 500 -disable-update-check -host 127.0.0.1; \
    dalfox --version; \
    dalfox --help >/dev/null; \
    interactsh-client -version; \
    interactsh-client -h >/dev/null; \
    gobuster --version; \
    gobuster --help >/dev/null; \
    amass -version; \
    amass -h >/dev/null; \
    proxify -version; \
    proxify -h >/dev/null; \
    gitleaks version; \
    mkdir -p /tmp/smoke; echo hello > /tmp/smoke/a.txt; \
    gitleaks dir /tmp/smoke --no-banner --redact --report-format json --report-path /tmp/gitleaks-smoke.json; \
    gitleaks dir --help >/dev/null; \
    trufflehog --version; \
    trufflehog filesystem /tmp/smoke --json --no-verification --no-update --concurrency 1 >/dev/null; \
    trufflehog filesystem --help >/dev/null; \
    whatweb --version; \
    whatweb --help >/dev/null; \
    nikto -Version; \
    nikto -Help >/dev/null; \
    rm -rf /tmp/smoke /tmp/gitleaks-smoke.json /tmp/.cache /tmp/.config /tmp/.local

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache
USER 65532:65532
`

func web2ToolsChecksum() string {
	sum := sha256.Sum256([]byte(web2ToolsDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func web2ToolsToolImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:     defaultWeb2ToolsImage,
		BaseImageRef: web2ToolsBaseImageRef,
		Dockerfile:   web2ToolsDockerfile,
		Checksum:     web2ToolsChecksum(),
	}
}

// EnsureWeb2ToolsImage lazily builds/ensures pwnix-tools-web2:local via the
// generic tool image registry.
func (m *Manager) EnsureWeb2ToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, defaultWeb2ToolsImage)
}

func init() {
	if err := RegisterToolImage(web2ToolsToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register web2 tools image: %v", err))
	}
}

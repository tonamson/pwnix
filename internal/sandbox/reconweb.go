package sandbox

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
)

// M8 recon lazy image constants. Base image digests are pinned and copied into
// the repo Dockerfiles; tests assert byte-equal sync with
// docker/recon-web.Dockerfile, docker/recon-web-gpl.Dockerfile and
// docker/recon-pcap.Dockerfile.
const (
	defaultReconWebImage    = "pwnix-tools-web:local"
	defaultReconWebGPLImage = "pwnix-tools-web-gpl:local"
	defaultReconPCAPImage   = "pwnix-tools-pcap:local"

	reconToolsBaseImageRef = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

// reconToolVersions lists the verified pinned tool/package versions included in
// the M8 recon images (resolved 2026-12-25 from upstream release tags and the
// pinned Alpine 3.22 repository).
var reconToolVersions = map[string]string{
	"subfinder":        "2.17.0",
	"dnsx":             "1.3.1",
	"httpx":            "1.13.1",
	"katana":           "1.9.0",
	"gau":              "2.2.4",
	"ffuf":             "2.3.0",
	"nuclei":           "3.11.1",
	"nuclei-templates": "v10.5.4",
	"bind-tools":       "9.20.30-r0",
	"sqlmap":           "1.10",
	"tshark":           "4.4.7-r0",
}

// Per-binary / per-arch release archive SHA-256 values (bare 64 lowercase hex)
// verified by downloading the pinned release asset and computing sha256.
const (
	reconSubfinderSHA256AMD64  = "a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37"
	reconSubfinderSHA256ARM64  = "24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190"
	reconDNSXSHA256AMD64       = "438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533"
	reconDNSXSHA256ARM64       = "dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1"
	reconHTTPXSHA256AMD64      = "04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866"
	reconHTTPXSHA256ARM64      = "b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91"
	reconKatanaSHA256AMD64     = "143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f"
	reconKatanaSHA256ARM64     = "363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db"
	reconGAUSHA256AMD64        = "10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9"
	reconGAUSHA256ARM64        = "c194992df360d3a24e021c6dc5a5a0576cfd769be1d19cccb29adc1d3759637d"
	reconFFUFSHA256AMD64       = "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb"
	reconFFUFSHA256ARM64       = "e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8"
	reconNucleiSHA256AMD64     = "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"
	reconNucleiSHA256ARM64     = "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"
	reconNucleiTemplatesCommit = "e7a2f7f0267cc447568b0463bf398a85685e6793"
	reconNucleiTemplatesSHA256 = "a589b1e440feedc24f824f4ad92ea1063253dfa379920d06d90689f2fbdf5a9f"
	reconSQLMapSHA256          = "aea3bf921d9a2466bc0e33cf43bc941f527eabf7981ec1de104220def3a1cba4"
)

//go:embed reconassets/curate-nuclei-templates.sh
var reconCurateTemplatesScript []byte

//go:embed reconassets/nuclei-allowlist.json
var reconNucleiAllowlistJSON []byte

// ReconToolVersions returns a copy of the verified pinned recon tool versions.
func ReconToolVersions() map[string]string {
	out := make(map[string]string, len(reconToolVersions))
	for name, version := range reconToolVersions {
		out[name] = version
	}
	return out
}

// reconWebDockerfile is the embedded build context Dockerfile for
// pwnix-tools-web:local. It must stay byte-equal to
// docker/recon-web.Dockerfile (verified by tests).
const reconWebDockerfile = `# Pinned Web MVP recon tool image built lazily inside dind by the sandbox
# manager. The base image is pinned by digest; every release archive is pinned
# by version/commit + per-arch SHA-256 verified at build time.
#
# Included tools and verified licenses:
#   - subfinder 2.17.0 (projectdiscovery/subfinder, MIT)
#   - dnsx 1.3.1 (projectdiscovery/dnsx, MIT)
#   - httpx 1.13.1 (projectdiscovery/httpx, MIT)
#   - katana 1.9.0 (projectdiscovery/katana, MIT)
#   - gau 2.2.4 (lc/gau, MIT)
#   - ffuf 2.3.0 (ffuf/ffuf, MIT)
#   - nuclei 3.11.1 (projectdiscovery/nuclei, MIT)
#   - nuclei-templates commit e7a2f7f0267cc447568b0463bf398a85685e6793
#     (v10.5.4, MIT): curated by allowlist to groups takeover/exposures/
#     misconfig/cves; forbidden protocol keys (code/file/headless/javascript)
#     and interactsh references are rejected at build.
#   - bind-tools 9.20.30-r0 (dig; MPL-2.0; internal build only, not redistributed)
#   - unzip 6.0-r15 (Info-ZIP)
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG SUBFINDER_VERSION=2.17.0
ARG DNSX_VERSION=1.3.1
ARG HTTPX_VERSION=1.13.1
ARG KATANA_VERSION=1.9.0
ARG GAU_VERSION=2.2.4
ARG FFUF_VERSION=2.3.0
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_TEMPLATES_COMMIT=e7a2f7f0267cc447568b0463bf398a85685e6793
ARG NUCLEI_TEMPLATES_SHA256=a589b1e440feedc24f824f4ad92ea1063253dfa379920d06d90689f2fbdf5a9f

LABEL org.opencontainers.image.title="pwnix-tools-web" \
      org.opencontainers.image.description="Pinned Web MVP recon CLI tools (subfinder, dnsx, httpx, katana, gau, ffuf, nuclei) with curated nuclei templates and dig" \
      org.opencontainers.image.version="subfinder=${SUBFINDER_VERSION},dnsx=${DNSX_VERSION},httpx=${HTTPX_VERSION},katana=${KATANA_VERSION},gau=${GAU_VERSION},ffuf=${FFUF_VERSION},nuclei=${NUCLEI_VERSION},nuclei-templates=${NUCLEI_TEMPLATES_COMMIT}" \
      org.opencontainers.image.licenses="MIT,MPL-2.0" \
      org.pwnix.license-notes="subfinder/dnsx/httpx/katana/gau/ffuf/nuclei/nuclei-templates MIT; bind-tools(dig) MPL-2.0 internal build only not redistributed" \
      org.opencontainers.image.source="https://github.com/projectdiscovery/subfinder,https://github.com/projectdiscovery/dnsx,https://github.com/projectdiscovery/httpx,https://github.com/projectdiscovery/katana,https://github.com/lc/gau,https://github.com/ffuf/ffuf,https://github.com/projectdiscovery/nuclei,https://github.com/projectdiscovery/nuclei-templates"

COPY recon-web/curate-nuclei-templates.sh /opt/pwnix-recon/curate-nuclei-templates.sh
COPY recon-web/nuclei-allowlist.json /opt/pwnix-recon/nuclei-allowlist.json

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      unzip=6.0-r15 \
      bind-tools=9.20.30-r0; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) pdx_arch="amd64"; \
        subfinder_sha="a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37"; \
        dnsx_sha="438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533"; \
        httpx_sha="04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866"; \
        katana_sha="143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f"; \
        gau_sha="10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9"; \
        ffuf_sha="b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb"; \
        nuclei_sha="ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"; \
        ;; \
      aarch64) pdx_arch="arm64"; \
        subfinder_sha="24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190"; \
        dnsx_sha="dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1"; \
        httpx_sha="b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91"; \
        katana_sha="363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db"; \
        gau_sha="c194992df360d3a24e021c6dc5a5a0576cfd769be1d19cccb29adc1d3759637d"; \
        ffuf_sha="e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8"; \
        nuclei_sha="8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"; \
        ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    wget -qO subfinder.zip "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${pdx_arch}.zip"; \
    echo "${subfinder_sha}  subfinder.zip" | sha256sum -c -; \
    mkdir subfinder-extract; unzip -q subfinder.zip -d subfinder-extract; \
    install -m 0755 subfinder-extract/subfinder /usr/local/bin/subfinder; \
    wget -qO dnsx.zip "https://github.com/projectdiscovery/dnsx/releases/download/v${DNSX_VERSION}/dnsx_${DNSX_VERSION}_linux_${pdx_arch}.zip"; \
    echo "${dnsx_sha}  dnsx.zip" | sha256sum -c -; \
    mkdir dnsx-extract; unzip -q dnsx.zip -d dnsx-extract; \
    install -m 0755 dnsx-extract/dnsx /usr/local/bin/dnsx; \
    wget -qO httpx.zip "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${pdx_arch}.zip"; \
    echo "${httpx_sha}  httpx.zip" | sha256sum -c -; \
    mkdir httpx-extract; unzip -q httpx.zip -d httpx-extract; \
    install -m 0755 httpx-extract/httpx /usr/local/bin/httpx; \
    wget -qO katana.zip "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_${pdx_arch}.zip"; \
    echo "${katana_sha}  katana.zip" | sha256sum -c -; \
    mkdir katana-extract; unzip -q katana.zip -d katana-extract; \
    install -m 0755 katana-extract/katana /usr/local/bin/katana; \
    wget -qO gau.tar.gz "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/gau_${GAU_VERSION}_linux_${pdx_arch}.tar.gz"; \
    echo "${gau_sha}  gau.tar.gz" | sha256sum -c -; \
    mkdir gau-extract; tar -xzf gau.tar.gz -C gau-extract; \
    install -m 0755 gau-extract/gau /usr/local/bin/gau; \
    wget -qO ffuf.tar.gz "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${pdx_arch}.tar.gz"; \
    echo "${ffuf_sha}  ffuf.tar.gz" | sha256sum -c -; \
    mkdir ffuf-extract; tar -xzf ffuf.tar.gz -C ffuf-extract; \
    install -m 0755 ffuf-extract/ffuf /usr/local/bin/ffuf; \
    wget -qO nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${pdx_arch}.zip"; \
    echo "${nuclei_sha}  nuclei.zip" | sha256sum -c -; \
    mkdir nuclei-extract; unzip -q nuclei.zip -d nuclei-extract; \
    install -m 0755 nuclei-extract/nuclei /usr/local/bin/nuclei; \
    wget -qO nuclei-templates.tar.gz "https://github.com/projectdiscovery/nuclei-templates/archive/${NUCLEI_TEMPLATES_COMMIT}.tar.gz"; \
    echo "${NUCLEI_TEMPLATES_SHA256}  nuclei-templates.tar.gz" | sha256sum -c -; \
    mkdir -p /tmp/nuclei-templates; tar -xzf nuclei-templates.tar.gz -C /tmp/nuclei-templates --strip-components=1; \
    sh /opt/pwnix-recon/curate-nuclei-templates.sh /opt/pwnix-recon/nuclei-allowlist.json /tmp/nuclei-templates /opt/rt-nuclei-templates; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work/out /tmp/cache /tmp/config /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /tmp/config /home/rt /opt/rt-nuclei-templates /opt/pwnix-recon; \
    chmod 1777 /tmp; \
    test -d /opt/rt-nuclei-templates/takeover; \
    test "$(find /opt/rt-nuclei-templates -name '*.yaml' | wc -l)" -ge 4; \
    test -s /opt/rt-nuclei-templates/checksums.sha256; \
    subfinder -version; subfinder -h >/dev/null; \
    dnsx -h >/dev/null; \
    httpx -h >/dev/null; \
    katana -h >/dev/null; \
    nuclei -version; nuclei -h >/dev/null; \
    gau --version; gau -h >/dev/null; \
    ffuf -V; ffuf -h >/dev/null; \
    dig -v

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache XDG_CONFIG_HOME=/tmp/config
USER 65532:65532
`

// reconWebGPLDockerfile is the embedded build context Dockerfile for
// pwnix-tools-web-gpl:local. It must stay byte-equal to
// docker/recon-web-gpl.Dockerfile (verified by tests).
const reconWebGPLDockerfile = `# Pinned GPL web recon tool image (sqlmap) built lazily inside dind by the
# sandbox manager. Base image is digest-pinned; the sqlmap source archive is
# pinned by release tag + SHA-256 verified at build time.
#
# Included tool and verified license:
#   - sqlmap 1.10 (sqlmapproject/sqlmap, GPL-2.0; internal-only, not redistributed)
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG SQLMAP_VERSION=1.10
ARG SQLMAP_SHA256=aea3bf921d9a2466bc0e33cf43bc941f527eabf7981ec1de104220def3a1cba4

LABEL org.opencontainers.image.title="pwnix-tools-web-gpl" \
      org.opencontainers.image.description="Pinned GPL web recon CLI tool (sqlmap, detection-only fixed flags)" \
      org.opencontainers.image.version="sqlmap=${SQLMAP_VERSION}" \
      org.opencontainers.image.licenses="GPL-2.0" \
      org.pwnix.license-notes="sqlmap GPL-2.0 internal-only not redistributed; detection-only fixed flags" \
      org.opencontainers.image.source="https://github.com/sqlmapproject/sqlmap"

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      python3=3.12.16-r0; \
    cd /tmp; \
    wget -qO sqlmap.tar.gz "https://github.com/sqlmapproject/sqlmap/archive/refs/tags/${SQLMAP_VERSION}.tar.gz"; \
    echo "${SQLMAP_SHA256}  sqlmap.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/sqlmap; tar -xzf sqlmap.tar.gz -C /opt/sqlmap --strip-components=1; \
    printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap; \
    chmod 0755 /usr/local/bin/sqlmap; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work/out /tmp/cache /tmp/config /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /tmp/config /home/rt /opt/sqlmap; \
    chmod 1777 /tmp; \
    python3 --version; \
    sqlmap --version; \
    sqlmap --help >/dev/null

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache XDG_CONFIG_HOME=/tmp/config
USER 65532:65532
`

// reconPCAPDockerfile is the embedded build context Dockerfile for
// pwnix-tools-pcap:local. It must stay byte-equal to
// docker/recon-pcap.Dockerfile (verified by tests).
const reconPCAPDockerfile = `# Pinned offline PCAP analysis image (tshark) built lazily inside dind by the
# sandbox manager. Base image is digest-pinned; the Alpine package is pinned to
# the verified version resolved from the pinned base repository on 2026-12-25.
#
# Included tool and verified license:
#   - tshark 4.4.7-r0 (wireshark, GPL-2.0-or-later; internal-only, not
#     redistributed; offline read-only analysis only, no live capture)
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

LABEL org.opencontainers.image.title="pwnix-tools-pcap" \
      org.opencontainers.image.description="Pinned offline PCAP analysis CLI (tshark, read-only)" \
      org.opencontainers.image.version="tshark=4.4.7-r0" \
      org.opencontainers.image.licenses="GPL-2.0-or-later" \
      org.pwnix.license-notes="tshark/wireshark GPL-2.0-or-later internal-only not redistributed; offline read-only analysis only" \
      org.opencontainers.image.source="https://gitlab.com/wireshark/wireshark"

RUN set -eux; \
    apk add --no-cache \
      ca-certificates=20261020-r0 \
      tshark=4.4.7-r0; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work/out /tmp/cache /tmp/config /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /tmp/config /home/rt; \
    chmod 1777 /tmp; \
    tshark --version

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache XDG_CONFIG_HOME=/tmp/config
USER 65532:65532
`

func reconDockerfileChecksum(df string) string {
	sum := sha256.Sum256([]byte(df))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func reconWebToolImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:     defaultReconWebImage,
		BaseImageRef: reconToolsBaseImageRef,
		Dockerfile:   reconWebDockerfile,
		BuildFiles: map[string][]byte{
			"recon-web/curate-nuclei-templates.sh": reconCurateTemplatesScript,
			"recon-web/nuclei-allowlist.json":      reconNucleiAllowlistJSON,
		},
		Checksum: reconDockerfileChecksum(reconWebDockerfile),
	}
}

func reconWebGPLToolImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:     defaultReconWebGPLImage,
		BaseImageRef: reconToolsBaseImageRef,
		Dockerfile:   reconWebGPLDockerfile,
		Checksum:     reconDockerfileChecksum(reconWebGPLDockerfile),
	}
}

func reconPCAPToolImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:     defaultReconPCAPImage,
		BaseImageRef: reconToolsBaseImageRef,
		Dockerfile:   reconPCAPDockerfile,
		Checksum:     reconDockerfileChecksum(reconPCAPDockerfile),
	}
}

// EnsureReconWebImage lazily builds/ensures pwnix-tools-web:local via the
// generic lazy tool image registry.
func (m *Manager) EnsureReconWebImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, defaultReconWebImage)
}

// EnsureReconWebGPLImage lazily builds/ensures pwnix-tools-web-gpl:local.
func (m *Manager) EnsureReconWebGPLImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, defaultReconWebGPLImage)
}

// EnsureReconPCAPImage lazily builds/ensures pwnix-tools-pcap:local.
func (m *Manager) EnsureReconPCAPImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, defaultReconPCAPImage)
}

func init() {
	if err := RegisterToolImage(reconWebToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register recon web image: %v", err))
	}
	if err := RegisterToolImage(reconWebGPLToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register recon web gpl image: %v", err))
	}
	if err := RegisterToolImage(reconPCAPToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register recon pcap image: %v", err))
	}
}

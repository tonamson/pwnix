package sandbox

// intelToolsBaseImageRef is the digest-pinned Alpine base used by the
// pwnix-intel-tools image. Dockerfile copies of this digest must stay in sync
// with docker/intel-tools.Dockerfile (verified by tests).
const intelToolsBaseImageRef = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

// intelToolsDockerfile is the embedded build context for the pinned CLI CVE
// intelligence tool image: osv-scanner 2.8.0, trivy 0.77.0, vulnx 2.1.2.
// Every binary is downloaded by pinned release URL and checked with its
// SHA-256 checksum at build time. cve-bin-tool is intentionally omitted (see
// docker/intel-tools.Dockerfile and docs/guides/cve-research.md).
const intelToolsDockerfile = `# Pinned CLI CVE-intelligence tool image built inside dind by the sandbox
# manager. The base image is pinned by digest and every tool binary is pinned
# by release version + SHA-256 (verified at build time).
#
# Tools (all Apache-2.0 / MIT, no API keys required):
#   - osv-scanner 2.8.0 (google/osv-scanner, Apache-2.0)
#   - trivy 0.77.0 (aquasecurity/trivy, Apache-2.0)
#   - vulnx 2.1.2 (projectdiscovery/vulnx, MIT)
#
# cve-bin-tool is intentionally NOT bundled: its PyPI install pulls an
# unpinned transitive dependency tree (aiohttp/plotly/gsutil/xmlschema, etc.)
# and needs a downloaded CVE database, so it cannot be built reproducibly from
# a pinned base + checksums in this image. See docs/guides/cve-research.md.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG OSV_SCANNER_VERSION=2.8.0
ARG TRIVY_VERSION=0.77.0
ARG VULNX_VERSION=2.1.2

LABEL org.opencontainers.image.title="pwnix-intel-tools" \
      org.opencontainers.image.description="Pinned CVE intelligence CLI tools (osv-scanner, trivy, vulnx)" \
      org.opencontainers.image.version="osv-scanner=${OSV_SCANNER_VERSION},trivy=${TRIVY_VERSION},vulnx=${VULNX_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0,MIT" \
      org.opencontainers.image.source="https://github.com/google/osv-scanner,https://github.com/aquasecurity/trivy,https://github.com/projectdiscovery/vulnx"

RUN set -eux; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) \
        osv_arch="amd64"; osv_sha="8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494"; \
        trivy_arch="64bit"; trivy_sha="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"; \
        vulnx_arch="amd64"; vulnx_sha="e6df0374cb54370328660c808706b84b7bdfbf25ac52547558dc6b8d3c80ae90"; \
        ;; \
      aarch64) \
        osv_arch="arm64"; osv_sha="ec0fa80a543d7d932b9dbc2e8dab5ccf683a10ca236dde51070509bb04a43f63"; \
        trivy_arch="ARM64"; trivy_sha="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"; \
        vulnx_arch="arm64"; vulnx_sha="38fd61f6a1fdba322372be22fb1e5291f5f088df1859ea96847683f28a5188e6"; \
        ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    wget -qO osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${osv_arch}"; \
    echo "${osv_sha}  osv-scanner" | sha256sum -c -; \
    install -m 0755 osv-scanner /usr/local/bin/osv-scanner; \
    wget -qO trivy.tar.gz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"; \
    echo "${trivy_sha}  trivy.tar.gz" | sha256sum -c -; \
    tar -xzf trivy.tar.gz -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    wget -qO vulnx.zip "https://github.com/projectdiscovery/vulnx/releases/download/v${VULNX_VERSION}/vulnx_${VULNX_VERSION}_linux_${vulnx_arch}.zip"; \
    echo "${vulnx_sha}  vulnx.zip" | sha256sum -c -; \
    unzip -q vulnx.zip -d vulnx-extract; \
    install -m 0755 vulnx-extract/vulnx /usr/local/bin/vulnx; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work /tmp/trivy-cache /tmp/cache /home/rt/.cache; \
    chown -R 65532:65532 /work /tmp/trivy-cache /tmp/cache /home/rt; \
    chmod 0755 /tmp/trivy-cache /tmp/cache; \
    chmod 1777 /tmp; \
    osv-scanner --version; \
    trivy --version; \
    vulnx --disable-update-check --silent version

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache
USER 65532:65532
`

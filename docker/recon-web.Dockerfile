# Pinned Web MVP recon tool image built lazily inside dind by the sandbox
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

package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// aptToolsImageRef is the lazy pinned APT/internal tool image used by the
// apt-internal pack (Task 9 manifests reference this exact ref/checksum).
const aptToolsImageRef = "pwnix-tools-apt:local"

// aptToolsBaseImageRef is the digest-pinned Alpine base used by the
// pwnix-tools-apt image. Dockerfile copies of this digest must stay in sync with
// docker/apt-tools.Dockerfile (verified by tests).
const aptToolsBaseImageRef = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

// aptToolsExpectedPaths are the expected binary/script/license paths inside the
// built image; the guarded real-dind smoke tests assert all of them exist.
// Kerbrute is built from the pinned v1.0.3 source tarball on aarch64 because
// upstream publishes no linux_arm64 release asset; x86_64 uses the pinned
// release binary. No tool is skipped.
var aptToolsExpectedPaths = []string{
	"/usr/bin/nmap",
	"/opt/venv/bin/python3",
	"/opt/venv/bin/nxc",
	"/opt/venv/bin/certipy",
	"/opt/venv/bin/bloodhound-python",
	"/usr/local/bin/bloodhound-collect",
	"/opt/venv/bin/certipy-real",
	"/usr/local/bin/kerbrute",
	"/opt/ruby-gems/bin/evil-winrm",
	"/usr/local/bin/impacket-secretsdump",
	"/usr/local/bin/impacket-GetNPUsers",
	"/usr/local/bin/impacket-GetUserSPNs",
	"/usr/local/bin/impacket-smbclient",
	"/usr/local/bin/impacket-wmiexec",
	"/usr/share/nmap/scripts/http-title.nse",
	"/usr/share/nmap/scripts/http-headers.nse",
	"/usr/share/nmap/scripts/smb-os-discovery.nse",
	"/usr/share/nmap/scripts/smb-security-mode.nse",
	"/usr/share/nmap/scripts/smb2-security-mode.nse",
	"/usr/share/nmap/scripts/ldap-rootdse.nse",
	"/usr/share/nmap/scripts/ssl-cert.nse",
	"/usr/share/nmap/scripts/krb5-enum-users.nse",
	"/opt/rt/bin/pwnix-winrm-ps.py",
	"/opt/rt/bin/pwnix-impacket-smbclient-ls.py",
	"/opt/rt/bin/pwnix-kerbrute-run.sh",
	"/opt/rt/bin/pwnix-certipy-auth.py",
	"/opt/rt-nse/allowlist.json",
	"/opt/rt/licenses/impacket",
	"/opt/rt/licenses/evil-winrm",
	"/opt/rt/licenses/netexec",
	"/opt/rt/licenses/certipy",
	"/opt/rt/licenses/bloodhound",
	"/opt/rt/licenses/kerbrute",
	"/opt/rt/licenses/nmap",
	"/opt/rt/licenses/pywinrm",
	"/usr/share/licenses/pwnix-tools-apt/nmap-NPSL.txt",
	"/usr/share/licenses/pwnix-tools-apt/impacket-LICENSE.txt",
	"/usr/share/licenses/pwnix-tools-apt/evil-winrm-LICENSE.txt",
}

// aptToolsSkippedTools records tools that could not be reproducibly pinned and
// verified on the target architecture; such tools are omitted from the
// Dockerfile and manifests. All seven APT tools plus pywinrm and the U2 fixed
// argv helpers are currently pinned/built.
var aptToolsSkippedTools = map[string]string{}

// aptToolsDockerfile is the embedded build context Dockerfile for
// pwnix-tools-apt:local: pinned digest base, pinned Alpine packages, pinned/hashed
// Python packages, checksummed source/release tarballs, pinned RubyGems,
// curated NSE scripts, U2 fixed-argv helpers, build-time version/import/syntax
// smoke and non-root 65532.
const aptToolsDockerfile = `# Pinned APT/internal tool image built lazily inside dind by the sandbox
# manager. The base image is pinned by digest and every tool/runtime package,
# Python package, release binary and Ruby gem is pinned with a verified version
# and SHA-256 checked at build time.
#
# Tools and licenses:
#   - nmap 7.97-r0 (Alpine package, Nmap Public Source License / NPSL 0.95,
#     GPLv2-derived; internal-only, not redistributed by default; upstream NPSL
#     notice is bundled at /usr/share/licenses/pwnix-tools-apt/nmap-NPSL.txt and
#     repeated in image labels). Only the eight curated NSE scripts allowed by
#     the pwnix-tools-apt/U2 manifests are installed (http-title, http-headers,
#     smb-os-discovery, smb-security-mode, smb2-security-mode, ldap-rootdse,
#     ssl-cert, krb5-enum-users); the full nmap-scripts package is not installed.
#     The exact IDs are also written to /opt/rt-nse/allowlist.json.
#   - impacket 0.13.1 (PyPI, Apache-2.0 modified; upstream Impacket LICENSE is a
#     slightly modified Apache Software License; internal-only, not
#     redistributed; upstream LICENSE bundled in the image)
#   - NetExec 1.5.1 (v1.5.1 source tarball, BSD-2-Clause)
#   - Certipy 5.1.0 (certipy-ad PyPI, MIT)
#   - BloodHound.py 1.9.0 (bloodhound PyPI, MIT; BloodHound core is Apache-2.0)
#   - Kerbrute 1.0.3 (Apache-2.0; x86_64 uses the official release binary pinned
#     by SHA-256; upstream publishes no linux_arm64 asset, so aarch64 builds the
#     same pinned source tarball with Alpine Go 1.24.13-r0 using the tarball's
#     go.sum-verified module graph)
#   - evil-winrm 4.1 (RubyGems gem + 17 pinned runtime gem files, LGPL-3.0;
#     internal-only, not redistributed; upstream LICENSE bundled in the image)
#   - pywinrm 0.5.0 (PyPI, MIT) with the pinned requests-ntlm 1.3.0 dependency
#     used by the U2 pwnix-winrm-ps.py helper; the pywinrm LICENSE is bundled.
#
# The image contains no API keys/secrets. Runtime smoke checks run at build
# time as well as in TestBuildToolImageInDind and TestAPTToolImagesBuildLive.
# Two fixed-path wrappers normalize pinned upstream output behavior:
#   - /usr/local/bin/bloodhound-collect normalizes BloodHound.py 1.9.0
#     timestamped JSON outputs to /work/out/bh/*.json or /work/out/bh.zip.
#   - /opt/venv/bin/certipy runs pinned Certipy 5.1.0 with relative output
#     prefix "certipy" in /work/out so /work/out/certipy_Certipy.json is
#     written despite Certipy's output-path slash sanitization.
# U2 fixed-argv helpers are installed under /opt/rt/bin/:
#   - pwnix-winrm-ps.py (bounded pywinrm NTLM PowerShell runner)
#   - pwnix-impacket-smbclient-ls.py (list-only Impacket SMB helper)
#   - pwnix-kerbrute-run.sh (rate-limited Kerbrute wrapper)
#   - pwnix-certipy-auth.py (PFX auth wrapper; fixed supported Certipy 5.1.0 auth
#     flags only: -pfx, optional -password, -dc-ip, -no-save, -no-hash; auth has
#     no -stdout/-json, so no ccache/NT-hash collection and sanitized JSON only)
# Upstream license copies required by the U2 manifests are installed at
# /opt/rt/licenses/{impacket,evil-winrm,netexec,certipy,bloodhound,kerbrute,nmap}
# (plus pywinrm). The build fails if any required license file is missing.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /tmp/build

# Build toolchain and runtimes (exact Alpine 3.22 package versions verified
# from the pinned base). The builder stage is not shipped in the final image.
RUN apk add --no-cache \
      ca-certificates=20261020-r0 \
      python3=3.12.16-r0 \
      python3-dev=3.12.16-r0 \
      build-base=0.5-r3 \
      libffi-dev=3.8.3-r0 \
      openssl-dev=3.5.10-r0 \
      libxml2-dev=2.13.9-r2 \
      libxslt-dev=1.1.43-r4 \
      linux-headers=6.14.2-r0 \
      ruby=3.4.13-r0 \
      ruby-dev=3.4.13-r0 \
      readline-dev=8.2.13-r1 \
      ncurses-dev=6.5_p20250503-r0

COPY apt-build-requirements.txt /tmp/build/apt-build-requirements.txt
COPY apt-requirements.txt /tmp/build/apt-requirements.txt
COPY apt-gems.txt /tmp/build/apt-gems.txt

# Python 3.12 virtualenv with fully pinned/hash-checked packages. Build tooling
# is installed first (from the same hash-checked mode) so sdist fallbacks and
# the NetExec PEP 517 build can run with --no-build-isolation and fetch nothing
# unverified. --no-deps is safe because both files carry the complete pinned
# closure; every line is checked by pip's --require-hashes.
RUN python3 -m venv /opt/venv \
    && PIP=/opt/venv/bin/pip \
    && "$PIP" install --no-cache-dir --disable-pip-version-check --no-deps --require-hashes \
         -r /tmp/build/apt-build-requirements.txt \
    && "$PIP" install --no-cache-dir --disable-pip-version-check --no-deps --no-build-isolation --require-hashes \
         -r /tmp/build/apt-requirements.txt

# Pinned source tarballs for NetExec and two NetExec companion packages that
# upstream ships only via git. Every download is sha256-verified before use.
RUN set -eux; \
    cd /tmp/build; \
    wget -qO netexec.tar.gz https://github.com/Pennyw0rth/NetExec/archive/refs/tags/v1.5.1.tar.gz; \
    echo "75de40a2f93b39f502d80487c2cdad08b86167882daccb78c43cf4ebad817fa5  netexec.tar.gz" | sha256sum -c -; \
    mkdir -p netexec; \
    tar -xzf netexec.tar.gz -C netexec --strip-components=1; \
    mkdir -p /out/licenses; \
    cp /tmp/build/netexec/LICENSE /out/licenses/netexec-LICENSE.txt; \
    wget -qO oscrypto.tar.gz https://codeload.github.com/wbond/oscrypto/tar.gz/1547f535001ba568b239b8797465536759c742a3; \
    echo "5855d4cc18172513c6b2c6dde00b89731faa907c7003d4965862f2f2e0fb9ae4  oscrypto.tar.gz" | sha256sum -c -; \
    mkdir -p oscrypto; \
    tar -xzf oscrypto.tar.gz -C oscrypto --strip-components=1; \
    wget -qO nfsclient.tar.gz https://codeload.github.com/Pennyw0rth/NfsClient/tar.gz/9b61e0a6385743923ccffa6a80f8dbbf0714121d; \
    echo "ccadc301002b52cefe31ea091b0e954fdde79d872e012f7243ae90a5048be36c  nfsclient.tar.gz" | sha256sum -c -; \
    mkdir -p nfsclient; \
    tar -xzf nfsclient.tar.gz -C nfsclient --strip-components=1; \
    /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check --no-deps --no-build-isolation --force-reinstall /tmp/build/oscrypto /tmp/build/nfsclient; \
    POETRY_DYNAMIC_VERSIONING_BYPASS=1.5.1 /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check --no-deps --no-build-isolation /tmp/build/netexec; \
    rm -rf /tmp/build/netexec.tar.gz /tmp/build/netexec /tmp/build/oscrypto.tar.gz /tmp/build/oscrypto /tmp/build/nfsclient.tar.gz /tmp/build/nfsclient

# Pinned Nmap source tarball: extract only the eight curated NSE scripts and
# the upstream NPSL LICENSE (the Alpine nmap-nselibs package supplies script
# libs).
RUN set -eux; \
    cd /tmp/build; \
    wget -qO nmap.tar.bz2 https://nmap.org/dist/nmap-7.97.tar.bz2; \
    echo "af98f27925c670c257dd96a9ddf2724e06cb79b2fd1e0d08c9206316be1645c0  nmap.tar.bz2" | sha256sum -c -; \
    mkdir -p /out/nmap/scripts /out/licenses; \
    tar -xjf nmap.tar.bz2 -C /tmp/build \
      nmap-7.97/LICENSE \
      nmap-7.97/scripts/http-title.nse \
      nmap-7.97/scripts/http-headers.nse \
      nmap-7.97/scripts/smb-os-discovery.nse \
      nmap-7.97/scripts/smb-security-mode.nse \
      nmap-7.97/scripts/smb2-security-mode.nse \
      nmap-7.97/scripts/ldap-rootdse.nse \
      nmap-7.97/scripts/ssl-cert.nse \
      nmap-7.97/scripts/krb5-enum-users.nse; \
    cp /tmp/build/nmap-7.97/scripts/*.nse /out/nmap/scripts/; \
    cp /tmp/build/nmap-7.97/LICENSE /out/licenses/nmap-NPSL.txt; \
    rm -rf /tmp/build/nmap.tar.bz2 /tmp/build/nmap-7.97

# Pinned Kerbrute: official release binary on x86_64; aarch64 builds the
# pinned source tarball with Go 1.24.13-r0 because upstream publishes no
# linux_arm64 release asset. Both use the same sha256-verified source license.
RUN set -eux; \
    cd /tmp/build; \
    wget -qO kerbrute-src.tar.gz https://github.com/ropnop/kerbrute/archive/refs/tags/v1.0.3.tar.gz; \
    echo "9f4aaf8294bd1ffd0cebda043e42277d5fa6f353615f89b97069d58260f4a06d  kerbrute-src.tar.gz" | sha256sum -c -; \
    mkdir -p /out/licenses; \
    tar -xzf kerbrute-src.tar.gz -C /tmp/build kerbrute-1.0.3/LICENSE; \
    cp /tmp/build/kerbrute-1.0.3/LICENSE /out/licenses/kerbrute-LICENSE.txt; \
    case "$(uname -m)" in \
      x86_64) \
        wget -qO /tmp/build/kerbrute https://github.com/ropnop/kerbrute/releases/download/v1.0.3/kerbrute_linux_amd64; \
        echo "710a9d2653c8bd3689e451778dab9daec0de4c4c75f900788ccf23ef254b122a  /tmp/build/kerbrute" | sha256sum -c -; \
        ;; \
      aarch64) \
        apk add --no-cache go=1.24.13-r0; \
        mkdir -p /tmp/build/kerbrute-src /tmp/build/go-mod /tmp/build/go-cache; \
        tar -xzf kerbrute-src.tar.gz -C /tmp/build/kerbrute-src --strip-components=1; \
        (cd /tmp/build/kerbrute-src && CGO_ENABLED=0 GOTOOLCHAIN=local \
           GOMODCACHE=/tmp/build/go-mod GOCACHE=/tmp/build/go-cache \
           go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /tmp/build/kerbrute .); \
        ;; \
      *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    install -m 0755 /tmp/build/kerbrute /usr/local/bin/kerbrute; \
    rm -rf /tmp/build/kerbrute /tmp/build/kerbrute-src /tmp/build/kerbrute-src.tar.gz /tmp/build/go-mod /tmp/build/go-cache

# Pinned/checksummed RubyGems for evil-winrm into a private gem home.
RUN set -eux; \
    mkdir -p /tmp/build/gems /opt/ruby-gems; \
    cd /tmp/build/gems; \
    while read -r sum name; do \
      wget -qO "$name" "https://rubygems.org/downloads/$name"; \
    done < /tmp/build/apt-gems.txt; \
    sha256sum -c /tmp/build/apt-gems.txt; \
    gem install --local --ignore-dependencies --no-document \
      --install-dir /opt/ruby-gems --bindir /opt/ruby-gems/bin \
      /tmp/build/gems/*.gem; \
    rm -rf /tmp/build/gems /tmp/build/apt-gems.txt

# Collect upstream license files for the bundled main tools and the U2
# /opt/rt/licenses/<tool> copies required by the APT manifests. The explicit
# install commands fail the build if any pinned upstream license is missing.
RUN set -eux; \
    cp /opt/venv/lib/python3.12/site-packages/impacket-0.13.1.dist-info/licenses/LICENSE /out/licenses/impacket-LICENSE.txt; \
    cp /opt/venv/lib/python3.12/site-packages/certipy_ad-5.1.0.dist-info/licenses/LICENSE /out/licenses/certipy-LICENSE.txt; \
    cp /opt/venv/lib/python3.12/site-packages/bloodhound-1.9.0.dist-info/licenses/LICENSE /out/licenses/bloodhound-LICENSE.txt; \
    cp /opt/venv/lib/python3.12/site-packages/pywinrm-0.5.0.dist-info/LICENSE /out/licenses/pywinrm-LICENSE.txt; \
    cp /opt/ruby-gems/gems/evil-winrm-4.1/LICENSE /out/licenses/evil-winrm-LICENSE.txt; \
    mkdir -p /out/rt-licenses; \
    install -m 0644 /out/licenses/impacket-LICENSE.txt /out/rt-licenses/impacket; \
    install -m 0644 /out/licenses/evil-winrm-LICENSE.txt /out/rt-licenses/evil-winrm; \
    install -m 0644 /out/licenses/netexec-LICENSE.txt /out/rt-licenses/netexec; \
    install -m 0644 /out/licenses/certipy-LICENSE.txt /out/rt-licenses/certipy; \
    install -m 0644 /out/licenses/bloodhound-LICENSE.txt /out/rt-licenses/bloodhound; \
    install -m 0644 /out/licenses/kerbrute-LICENSE.txt /out/rt-licenses/kerbrute; \
    install -m 0644 /out/licenses/nmap-NPSL.txt /out/rt-licenses/nmap; \
    install -m 0644 /out/licenses/pywinrm-LICENSE.txt /out/rt-licenses/pywinrm; \
    for f in /out/rt-licenses/*; do test -s "$f"; done; \
    ls -l /out/licenses /out/rt-licenses

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

LABEL org.opencontainers.image.title="pwnix-tools-apt" \
      org.opencontainers.image.description="Pinned APT/internal toolset (nmap, Impacket, NetExec, Certipy, BloodHound.py, Kerbrute, evil-winrm, pywinrm)" \
      org.opencontainers.image.version="nmap=7.97-r0,impacket=0.13.1,netexec=1.5.1,certipy-ad=5.1.0,bloodhound=1.9.0,kerbrute=1.0.3,evil-winrm=4.1,pywinrm=0.5.0,requests-ntlm=1.3.0" \
      org.opencontainers.image.licenses="NPSL-0.95,LGPL-3.0-only,Apache-2.0,BSD-2-Clause,MIT" \
      org.opencontainers.image.source="https://nmap.org,https://github.com/fortra/impacket,https://github.com/Pennyw0rth/NetExec,https://github.com/ly4k/Certipy,https://github.com/dirkjanm/BloodHound.py,https://github.com/ropnop/kerbrute,https://github.com/Hackplayers/evil-winrm" \
      rt.rt-tools.apt.nmap.license="Nmap Public Source License (NPSL 0.95, GPLv2-derived); internal-only, not redistributed by default; upstream NPSL notice at /usr/share/licenses/pwnix-tools-apt/nmap-NPSL.txt" \
      rt.rt-tools.apt.impacket.license="Apache-2.0 (modified); internal-only, not redistributed; upstream LICENSE at /usr/share/licenses/pwnix-tools-apt/impacket-LICENSE.txt" \
      rt.rt-tools.apt.netexec.license="BSD-2-Clause" \
      rt.rt-tools.apt.certipy.license="MIT" \
      rt.rt-tools.apt.bloodhound.license="MIT (BloodHound.py; BloodHound core is Apache-2.0)" \
      rt.rt-tools.apt.kerbrute.license="Apache-2.0" \
      rt.rt-tools.apt.evil_winrm.license="LGPL-3.0-only; internal-only, not redistributed; upstream LICENSE at /usr/share/licenses/pwnix-tools-apt/evil-winrm-LICENSE.txt"

# Runtime packages pinned to the same verified Alpine 3.22 versions.
RUN apk add --no-cache \
      nmap=7.97-r0 \
      nmap-nselibs=7.97-r0 \
      python3=3.12.16-r0 \
      ruby=3.4.13-r0 \
      libffi=3.8.3-r0 \
      readline=8.2.13-r1 \
      ncurses-libs=6.5_p20250503-r0 \
      ca-certificates=20261020-r0

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/ruby-gems /opt/ruby-gems
COPY --from=builder /usr/local/bin/kerbrute /usr/local/bin/kerbrute
COPY --from=builder /out/nmap/scripts/ /usr/share/nmap/scripts/
COPY --from=builder /out/licenses/ /usr/share/licenses/pwnix-tools-apt/
COPY --from=builder /out/rt-licenses/ /opt/rt/licenses/
COPY bloodhound-collect.py /usr/local/bin/bloodhound-collect
COPY certipy-wrapper.py /opt/venv/bin/certipy-wrapper
COPY pwnix-winrm-ps.py /opt/rt/bin/pwnix-winrm-ps.py
COPY pwnix-impacket-smbclient-ls.py /opt/rt/bin/pwnix-impacket-smbclient-ls.py
COPY pwnix-kerbrute-run.sh /opt/rt/bin/pwnix-kerbrute-run.sh
COPY pwnix-certipy-auth.py /opt/rt/bin/pwnix-certipy-auth.py

# Impacket 0.13.1 installs sealed-script entry points named <script>.py; expose
# the fixed impacket-* command names used by the APT manifests as symlinks.
# Install the Certipy output-path wrapper around the pinned entry point.
RUN set -eux; \
    ln -sf /opt/venv/bin/secretsdump.py /usr/local/bin/impacket-secretsdump; \
    ln -sf /opt/venv/bin/GetNPUsers.py /usr/local/bin/impacket-GetNPUsers; \
    ln -sf /opt/venv/bin/GetUserSPNs.py /usr/local/bin/impacket-GetUserSPNs; \
    ln -sf /opt/venv/bin/smbclient.py /usr/local/bin/impacket-smbclient; \
    ln -sf /opt/venv/bin/wmiexec.py /usr/local/bin/impacket-wmiexec; \
    mv /opt/venv/bin/certipy /opt/venv/bin/certipy-real; \
    install -m 0755 /opt/venv/bin/certipy-wrapper /opt/venv/bin/certipy; \
    rm -f /opt/venv/bin/certipy-wrapper; \
    mkdir -p /opt/rt/bin /opt/rt-nse /opt/rt/licenses; \
    printf '%s\n' '["http-title","http-headers","smb-os-discovery","smb-security-mode","smb2-security-mode","ldap-rootdse","ssl-cert","krb5-enum-users"]' > /opt/rt-nse/allowlist.json; \
    chmod 0755 /opt/rt/bin /opt/rt/bin/pwnix-winrm-ps.py /opt/rt/bin/pwnix-impacket-smbclient-ls.py /opt/rt/bin/pwnix-kerbrute-run.sh /opt/rt/bin/pwnix-certipy-auth.py; \
    chmod 0644 /opt/rt-nse/allowlist.json /opt/rt/licenses/*; \
    chown 0:0 /opt/rt/bin /opt/rt/bin/* /opt/rt-nse /opt/rt-nse/allowlist.json /opt/rt/licenses /opt/rt/licenses/*; \
    chmod 0755 /usr/local/bin/bloodhound-collect /usr/local/bin/kerbrute; \
    addgroup -g 65532 rt; \
    adduser -D -u 65532 -G rt -H -h /tmp -s /sbin/nologin rt; \
    mkdir -p /work /tmp/cache /tmp/config /tmp/data; \
    chown -R 65532:65532 /work /tmp/cache /tmp/config /tmp/data; \
    chmod 0755 /work /tmp/cache /tmp/config /tmp/data; \
    chmod 1777 /tmp; \
    for f in /usr/share/licenses/pwnix-tools-apt/* /usr/share/nmap/scripts/*.nse /opt/rt/licenses/*; do chmod 0644 "$f"; done

ENV HOME=/tmp \
    XDG_CACHE_HOME=/tmp/cache \
    XDG_CONFIG_HOME=/tmp/config \
    XDG_DATA_HOME=/tmp/data \
    GEM_HOME=/opt/ruby-gems \
    GEM_PATH=/opt/ruby-gems:/usr/lib/ruby/gems/3.4.0 \
    PATH=/opt/rt/bin:/opt/venv/bin:/opt/ruby-gems/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WORKDIR /work

# Build-time smoke: versions, imports, fixed command paths, curated NSE scripts,
# allowlist/license files, and fixed-argv U2 helper syntax/help checks.
RUN set -eux; \
    export HOME=/tmp/apt-smoke-home; \
    mkdir -p /tmp/apt-smoke-home; \
    nmap --version 2>&1 | grep -q "Nmap version 7.97"; \
    test "$(ls /usr/share/nmap/scripts/*.nse | wc -l)" -eq 8; \
    for s in http-title http-headers smb-os-discovery smb-security-mode smb2-security-mode ldap-rootdse ssl-cert krb5-enum-users; do test -f "/usr/share/nmap/scripts/$s.nse"; done; \
    test -f /opt/rt-nse/allowlist.json; \
    python3 -c 'import json; ids = json.load(open("/opt/rt-nse/allowlist.json")); assert ids == ["http-title", "http-headers", "smb-os-discovery", "smb-security-mode", "smb2-security-mode", "ldap-rootdse", "ssl-cert", "krb5-enum-users"], ids; print("apt-nse-allowlist-ok")'; \
    test -s /opt/rt/licenses/impacket; \
    test -s /opt/rt/licenses/evil-winrm; \
    test -s /opt/rt/licenses/netexec; \
    test -s /opt/rt/licenses/certipy; \
    test -s /opt/rt/licenses/bloodhound; \
    test -s /opt/rt/licenses/kerbrute; \
    test -s /opt/rt/licenses/nmap; \
    test -s /opt/rt/licenses/pywinrm; \
    for f in impacket evil-winrm netexec certipy bloodhound kerbrute nmap pywinrm; do test -s "/opt/rt/licenses/$f"; done; \
    nmap -n -Pn -sT -p 1 --script http-title 127.0.0.1 -oX - >/dev/null; \
    python3 -c "import impacket, nxc, certipy, bloodhound, winrm"; \
    python3 -c 'import impacket, nxc, certipy, bloodhound, winrm, pyNfsClient, oscrypto; from oscrypto.keys import parse_pkcs12; print("apt-python-imports-ok")'; \
    certipy --version 2>&1 | grep -q "Certipy v5.1.0"; \
    nxc --version 2>&1 | grep -q "1.5.1"; \
    nxc smb --help >/dev/null; \
    nxc ldap --help >/dev/null; \
    bloodhound-python --help >/dev/null; \
    test -x /usr/local/bin/bloodhound-collect; \
    test -x /opt/venv/bin/certipy; \
    test -x /opt/venv/bin/certipy-real; \
    python3 -c 'import ast; ast.parse(open("/usr/local/bin/bloodhound-collect").read()); ast.parse(open("/opt/venv/bin/certipy").read()); ast.parse(open("/opt/venv/bin/certipy-real").read()); print("apt-wrappers-syntax-ok")'; \
    kerbrute version >/dev/null; \
    kerbrute --help >/dev/null; \
    evil-winrm --version 2>&1 | grep -q "4.1"; \
    evil-winrm --help >/dev/null; \
    impacket-secretsdump -h >/dev/null; \
    impacket-GetNPUsers -h >/dev/null; \
    impacket-GetUserSPNs -h >/dev/null; \
    impacket-smbclient -h >/dev/null; \
    impacket-wmiexec -h >/dev/null; \
    certipy auth -h 2>&1 | grep -q -- "-pfx"; \
    certipy auth -h 2>&1 | grep -q -- "-password"; \
    certipy auth -h 2>&1 | grep -q -- "-dc-ip"; \
    certipy auth -h 2>&1 | grep -q -- "-no-save"; \
    certipy auth -h 2>&1 | grep -q -- "-no-hash"; \
    echo "certipy-auth-fixed-flags-ok"; \
    certipy find -h 2>&1 | grep -q -- "-json"; \
    certipy find -h 2>&1 | grep -q -- "-output"; \
    certipy find -h 2>&1 | grep -q -- "-target"; \
    certipy find -h 2>&1 | grep -q -- "-dc-ip"; \
    certipy find -h 2>&1 | grep -q -- "-vulnerable"; \
    echo "certipy-find-fixed-flags-ok"; \
    test -x /opt/rt/bin/pwnix-winrm-ps.py; \
    test -x /opt/rt/bin/pwnix-impacket-smbclient-ls.py; \
    test -x /opt/rt/bin/pwnix-kerbrute-run.sh; \
    test -x /opt/rt/bin/pwnix-certipy-auth.py; \
    /opt/rt/bin/pwnix-winrm-ps.py --help >/dev/null; \
    /opt/rt/bin/pwnix-impacket-smbclient-ls.py --help >/dev/null; \
    /opt/rt/bin/pwnix-kerbrute-run.sh --help >/dev/null; \
    /opt/rt/bin/pwnix-certipy-auth.py --help >/dev/null; \
    python3 -c 'import ast; paths = ("/opt/rt/bin/pwnix-winrm-ps.py", "/opt/rt/bin/pwnix-impacket-smbclient-ls.py", "/opt/rt/bin/pwnix-certipy-auth.py"); [ast.parse(open(p, encoding="utf-8").read()) for p in paths]; print("apt-u2-helpers-syntax-ok")'; \
    sh -n /opt/rt/bin/pwnix-kerbrute-run.sh; \
    rm -rf /tmp/apt-smoke-home /root/.nxc /root/.cache /tmp/.nxc /tmp/cache /tmp/config /tmp/data; \
    mkdir -p /tmp/cache /tmp/config /tmp/data; \
    chown -R 65532:65532 /tmp/cache /tmp/config /tmp/data; \
    chmod 0755 /tmp/cache /tmp/config /tmp/data

USER 65532:65532
`

// aptToolsBuildRequirements is the embedded hash-checked build tooling
// requirements file (setuptools, wheel, poetry-core, poetry-dynamic-versioning)
// used before the main Python package install.
const aptToolsBuildRequirements = `setuptools==84.2.1 \
    --hash=sha256:ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2 \
    --hash=sha256:3ff8b3b5492a0aa66960f4419365a86b84e013070d4313e4d4a6894f5d64d6bc
wheel==0.48.0 \
    --hash=sha256:3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab \
    --hash=sha256:94800765601e9171bf5d58d066e640662842bcedcbab982b2c90787a2c987322
poetry-core==2.5.0 \
    --hash=sha256:98ee465b66f7e14bb9fbe68fb5e00d0cff184f036993ec94610ae4b5612f3add \
    --hash=sha256:81d04c9253b19d0604718268d781867c8f7b2128e5b25bbf1e84141eec6b89c4
poetry-dynamic-versioning==1.10.2 \
    --hash=sha256:fa2af087436638eb73610fcc3aeec086bcaf45cf6a23d1f647ba315d623e6c7f \
    --hash=sha256:59ab9a0c05702bfcd42f11f8867a6906f685934cbbe897f6e15fe847ff3bd78e
dunamai==1.26.5 \
    --hash=sha256:91099127a6a16dbcb08c941d5a07879d8b24eb2096368dc37750e681573eedc4 \
    --hash=sha256:b1435d8d2b0aceef240cde8e8f6ba910e85b1aa0e22fa9e21454d2d22fb0a89c
packaging==26.4 \
    --hash=sha256:81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2 \
    --hash=sha256:c4b671c41ddb9bf26e543c37723610d28fb6bf7affc4da17cf048d419d2c062a
tomlkit==0.15.3 \
    --hash=sha256:a83ce6de3b648e68dd9b50aabadad749ba823eb58b1d026f3c0a283c4767a9c1 \
    --hash=sha256:b3c3020ec1a4bd469d12e31fb4da938e7f6ba758cdbec3fd9047db63120eaf81
Jinja2==3.1.6 \
    --hash=sha256:85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67 \
    --hash=sha256:0137fb05990d35f1275a587e9aee6d56da821fc83491a0fb838183be43f66d6d
MarkupSafe==3.0.4 \
    --hash=sha256:9f098115c247e11d138ab83a28fa0323c77015007ea2df73ba5fd714dfefd67c \
    --hash=sha256:c9a7f43c0b202b334cc9184af09bb8f21d3a209e038efaf106936fb69e6b026e \
    --hash=sha256:2e9ad7dd851bf45fab9f75cbff4cb493fee9979e8d8c7c9c3ee119022518edd6
`

// aptToolsRequirements is the embedded hash-checked Python requirements file
// (impacket 0.13.1, certipy-ad 5.1.0, bloodhound 1.9.0 and the complete pinned
// dependency closure for NetExec 1.5.1, installed with pip --require-hashes).
const aptToolsRequirements = `aardwolf==0.2.17 \
    --hash=sha256:42ee9e8d457e11b2bb8dc1400268c39c5898cc7b1fa9c3735a43ee2ee28505e0
aesedb==0.1.8 \
    --hash=sha256:e6a3bc77ab9187d79cfeca27620ae21e331ebb66f5ea9254a136e3e29dd8b23a
aiosmb==0.4.14 \
    --hash=sha256:613e6ffc4f2c1d56e48e69943064946403a5c12d43198d9d556e4b04912c0f60 \
    --hash=sha256:4a8eaefac5fb10e1088eb61e8df58aff3fe61fd6f11ce72efd8a6317555f02c3
aiowinreg==0.0.13 \
    --hash=sha256:2e0809f05d62337cb2218d11dcf7ee08eb8c319382dd564293425f03cd332c9b
anyio==4.16.0 \
    --hash=sha256:c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026 \
    --hash=sha256:59bb03251907983d1603d27c3087ddb1e93299ea2163adcdba37899a4fb12ffb
arc4==0.6.0 \
    --hash=sha256:9ac1316a559c16109cb9c7f9414653e2556f85ea53b16a1a766fe13d03c1f9ef
argcomplete==3.6.3 \
    --hash=sha256:f5007b3a600ccac5d25bbce33089211dfd49eab4a7718da3f10e3082525a92ce \
    --hash=sha256:62e8ed4fd6a45864acc8235409461b72c9a28ee785a2011cc5eb78318786c89c
asn1crypto==1.5.1 \
    --hash=sha256:db4e40728b728508912cbb3d44f19ce188f218e9eba635821bb4b68564f8fd67 \
    --hash=sha256:13ae38502be632115abf8a24cbe5f4da52e3b5231990aff31123c805306ccb9c
asn1tools==0.169.0 \
    --hash=sha256:2efc6a83d3ad3c57aea313d7896ffeca82d83155668620a54c88f426ea0eded1 \
    --hash=sha256:3d15caab63d8d27e8ddd0c3ad88975bbd3d48a359070d87be894bba1df767a50
asyauth==0.0.26 \
    --hash=sha256:53fa89f8235188ec070ea713e5e64f72c0e880b359ffe29abd789c845b9da678 \
    --hash=sha256:4c0df27e9ba1a69cd59e37551181698ba77f503e4ecd9966b0a508f4c472f4d2
asysocks==0.2.19 \
    --hash=sha256:be34dd128287371cad5ff6332314034d54d587ba58a0c7dd8be2787138c29d28 \
    --hash=sha256:c8ffa154ad7ca46aaa06c1f86f347bc20f3b8c696186b08fc4193791212b2bec
bcrypt==5.1.0 \
    --hash=sha256:dad6c598951f44e0810aea4e858e220271dd86eed85f1835a39c6ed7214daa37 \
    --hash=sha256:e19a36196219cd287af428f8ad7491314c52fae576587a67a990d9127751bfbd \
    --hash=sha256:2af663381d5f8846b05b05b375ec6f86f6d483990f4b902e95cf287ed86a8e77
beautifulsoup4==4.13.5 \
    --hash=sha256:642085eaa22233aceadff9c69651bc51e8bf3f874fb6d7104ece2beb24b47c4a \
    --hash=sha256:5e70131382930e7c3de33450a2f54a63d5e4b19386eab43a5b34d594268f3695
bitstruct==8.24.0 \
    --hash=sha256:21df5a6209dc3f8082fe3c4b22d080eb27b1499174750e69cd3fe98ac61716d9 \
    --hash=sha256:060457e8513ee64efb7de19cdcfaec97b7dda2e3ab7a743e6c8eceb28f66d7c2 \
    --hash=sha256:c72d8bd3b1762a5bcc9fde16bfa4d52800a4bc8d79f81bc7ee0e0bca5b5e901e
blinker==1.9.0 \
    --hash=sha256:ba0efaa9080b619ff2f3459d1d500c57bddea4a6b424b60a91141db6fd2f08bc \
    --hash=sha256:b4ce2265a7abece45e7cc896e98dbebe6cead56bcf805a3d23136d145f5445bf
bloodhound==1.9.0 \
    --hash=sha256:a29a5c97531c2b4d8c35a3fbf4785015587231b40f326ed914dea3ff5f38d846 \
    --hash=sha256:9f5fb48efef796b9f614c3610d550f0c9c605004dada844ee12e4feffc50c85c
certifi==2026.11.20 \
    --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f \
    --hash=sha256:af1cb240a8133f105aa52684a3a3258339d7f2fd0bd4e2812698ff5cf5588c4e
certipy-ad==5.1.0 \
    --hash=sha256:0ff0d0b78cb1d83349d3ee93fafc2c870198cd36fc59a6d40f0827fe187b5077 \
    --hash=sha256:2b10b3a4e91f8aa1c7e403fef2ec5aa89d84a69e09e7e6e0602af3e036f4271e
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
click==8.5.1 \
    --hash=sha256:8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37 \
    --hash=sha256:9bbfada76703fd1d784b83eea012e3e8c6a001a876543ef104fa56aaaeb072b4
colorama==0.4.6 \
    --hash=sha256:4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6 \
    --hash=sha256:08695f5cb7ed6e0531a20572697297273c47b8cae5a63ffc6d6ed5c201be6e44
cryptography==42.0.8 \
    --hash=sha256:2346b911eb349ab547076f47f2e035fc8ff2c02380a7cbbf8d87114fa0f1c583 \
    --hash=sha256:ad803773e9df0b92e0a817d22fd8a3675493f690b96130a5e24f1b8fabbea9c7 \
    --hash=sha256:2f66d9cd9147ee495a8374a45ca445819f8929a3efcd2e3df6428e46c3cbb10b \
    --hash=sha256:d45b940883a03e19e944456a558b67a41160e367a719833c53de6911cabba2b7 \
    --hash=sha256:fff12c88a672ab9c9c1cf7b0c80e3ad9e2ebd9d828d955c126be4fd3e5578c9e \
    --hash=sha256:cafb92b2bc622cd1aa6a1dce4b93307792633f4c5fe1f46c6b97cf67073ec961 \
    --hash=sha256:31f721658a29331f895a5a54e7e82075554ccfb8b163a18719d342f5ffe5ecb1 \
    --hash=sha256:b297f90c5723d04bcc8265fc2a0f86d4ea2e0f7ab4b6994459548d3a6b992a14 \
    --hash=sha256:8d09d05439ce7baa8e9e95b07ec5b6c886f548deb7e0f69ef25f64b3bce842f2
dnspython==2.7.0 \
    --hash=sha256:b4c34b7d10b51bcc3a5071e7b8dee77939f1e878477eeecc965e9835f63c6c86 \
    --hash=sha256:ce9c432eda0dc91cf618a5cedf1a4e142651196bbcd2c80e89ed5a907e5cfaf1
dploot==4.1.3 \
    --hash=sha256:dc07c2337ab7ed52cccdf3bbe29de92044c8f5622f31742de183e0f1e634f5d9 \
    --hash=sha256:fd2688df7db50600e76d71fa3f4c14ec94ef264b2ea5d4fb1a8e4c55d092a662
dsinternals==1.2.5 \
    --hash=sha256:25c544558381a86644fc6ef3b131f2a7450675b35e324553cb414b696d86d7bd
Flask==3.1.3 \
    --hash=sha256:f4bcbefc124291925f1a26446da31a5178f9483862233b23c0c96a20701f670c \
    --hash=sha256:0ef0e52b8a9cd932855379197dd8f94047b359ca0a78695144304cb45f87c9eb
h11==0.16.0 \
    --hash=sha256:63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86 \
    --hash=sha256:4e35b956cf45792e4caa5885e69fba00bdbc6ffafbfa020300e549b208ee5ff1
httpcore==1.0.9 \
    --hash=sha256:2d400746a40668fc9dec9810239072b40b4484b640a8c38fd654a024c7a1bf55 \
    --hash=sha256:6e34463af53fd2ab5d807f399a9b45ea31c3dfa2276f15a2c3f00afff6e176e8
httpx==0.28.1 \
    --hash=sha256:d909fcccc110f8c7faf814ca82a9a4d816bc5a6dbfea25d6591d6985b8ba59ad \
    --hash=sha256:75e98c5f16b0f35b567856f597f06ff2270a374470a5c2392242528e3e3e42fc
idna==3.22 \
    --hash=sha256:31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4 \
    --hash=sha256:136575f565152762663bf6bd8c7f11b78fc2e31c9b7bc2305c5a7bc61b7788ed
impacket==0.13.1 \
    --hash=sha256:3e5349c1209cdd3b90bff6f8b61c0d89aea0f3dbba6ad02ad254b9d3ef2301d0 \
    --hash=sha256:ed91c802b6beff6546afd2262942bc1a188b4671fb91ec751d46a1d66d28c2cf
invoke==3.0.3 \
    --hash=sha256:f11327165e5cbb89b2ad1d88d3292b5113332c43b8553b494da435d6ec6f5053 \
    --hash=sha256:437b6a622223824380bfb4e64f612711a6b648c795f565efc8625af66fb57f0c
itsdangerous==2.2.0 \
    --hash=sha256:c6242fc49e35958c8b15141343aa660db5fc54d4f13a1db01a3f5891b98700ef \
    --hash=sha256:e0050c0b7da1eea53ffaf149c0cfbb5c6e2e2b69c4bef22c81fa6eb73e5f6173
jwt==1.4.0 \
    --hash=sha256:7560a7f1de4f90de94ac645ee0303ac60c95b9e08e058fb69f6c330f71d71b11 \
    --hash=sha256:f6f789128ac247142c79ee10f3dba6e366ec4e77c9920d18c1592e28aa0a7952
ldap3==2.9.1 \
    --hash=sha256:5869596fc4948797020d3f03b7939da938778a0f9e2009f7a072ccf92b8e8d70 \
    --hash=sha256:f3e7fc4718e3f09dda568b57100095e0ce58633bcabbed8667ce3f8fbaa4229f
ldapdomaindump==0.10.0 \
    --hash=sha256:3797259596df7a5e1fda98388c96b1d94196f5da5551f1af1aaeedda0c9f5a11 \
    --hash=sha256:cbc66b32a7787473ffd169c5319acde46c02fdc9d444556e6448e0def91d3299
lsassy==3.1.16 \
    --hash=sha256:e2672e193815db96ddb3078c6bda1c3e96d425a1072690bf8b8fc17b417c8c2e \
    --hash=sha256:6948360f396c4c704643faadeff5fa5d18336ccc446806ad24e7937e531c57a3
lxml==6.2.1 \
    --hash=sha256:0df3007f0d63a4aa7c410d215e5e28dfa48bd870fa6e5f60aa54203d83baec64 \
    --hash=sha256:d1d84cc7a5a8cf59fb0b5de054802e505ccf7b2d2b4c5a0b218511560fcf42fa \
    --hash=sha256:6cb01e7459e7a99d0e446ef323ec4e2c50549407d606756d1ed5f3e0dc82b8c6
markdown-it-py==4.4.0 \
    --hash=sha256:54aabf22be5c222fb6267aa11bed4c616658c7cee1ba0dc9bd87a1e3258395ad \
    --hash=sha256:fd3818d620986c906b06e15cd8d2013a55fe58c948ce1fe6f2ebf926145a0503
masky==0.2.1 \
    --hash=sha256:bcf545f5e2b762fc49df2f29aa934498bb5dd37ba0a28e0c1683acee2e5ef14b \
    --hash=sha256:973615bebbd9455a1c2a81a6cec626a2032ec2209f242e3e69a6226e4b60b6fc
mdurl==0.1.2 \
    --hash=sha256:84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8 \
    --hash=sha256:bb413d29f5eea38f31dd4754dd7377d4465116fb207585f97bf925588687c1ba
minidump==0.0.24 \
    --hash=sha256:9c016e35c8fe37c82a01b0a266f5416a0b0138934d92affb436ac2e72372bec6 \
    --hash=sha256:f7ae09b944f3b17ccf5cecc66f9ff5a7a45b053474a13aeb012f4c9204470437
minikerberos==0.4.13 \
    --hash=sha256:05c01e3f43e614c976f5538da7e297809bc45db78ec7d0ebe1df91a40a7aa542 \
    --hash=sha256:05b9a6b8a7aaad8c3655dcff4d9f731ea2ef1faeee279c5a39787183a0f3e97f
msldap==0.5.15 \
    --hash=sha256:ee4224cf3964c386a52424a4b6d763a866b4d7ae6d5597a0af58611588668531 \
    --hash=sha256:b8024a2c0559158ec407cb6317201ecc83627248baaeecee5dfd4419ca773e3d
neo4j==6.4.1 \
    --hash=sha256:f56a281c74355522fc2642df8919bec450115431531b8f3f6fe1cc17acb57a27 \
    --hash=sha256:fac99b7cb9679b93ef97dc23f22a3f0e7c3feb2db223eddfd2521f27005cfeaf
netaddr==1.3.0 \
    --hash=sha256:c2c6a8ebe5554ce33b7d5b3a306b71bbb373e000bbbf2350dd5213cc56e3dbbe \
    --hash=sha256:5c3c3d9895b551b763779ba7db7a03487dc1f8e3b385af819af341ae9ef6e48a
oscrypto==1.3.0 \
    --hash=sha256:2b2f1d2d42ec152ca90ccb5682f3e051fb55986e1b170ebde472b133713e7085 \
    --hash=sha256:6f5fef59cb5b3708321db7cca56aed8ad7e662853351e7991fcf60ec606d47a4
paramiko==5.1.0 \
    --hash=sha256:d9fe6d67a9d0bbf3eb85b051d26ab850b678c02d060f32915b944e5ca6d0d9e1 \
    --hash=sha256:239b5f9b2a53006cd54f83cf8495ee742083708ead947882c8dd2786de79f39b
pefile==2024.8.26 \
    --hash=sha256:76f8b485dcd3b1bb8166f1128d395fa3d87af26360c2358fb75b80019b957c6f \
    --hash=sha256:3ff6c5d8b43e8c37bb6e6dd5085658d658a7a0bdcd20b6a07b1fcfc1c4e9d632
pillow==13.0.0 \
    --hash=sha256:4bd024d567eca931b668978d672dba914d4b8e2628e2c3073a2ad178de8a2620 \
    --hash=sha256:23edf4ec4b6f4f240e8df6e4985e9ee2ced86474632433e55fb1e2548744bf40 \
    --hash=sha256:cdcd1ba258178f7356d74170c9a81ba4eab6a5d55748bc402a5a2a6fe6be3510
prompt_toolkit==3.0.53 \
    --hash=sha256:01c0891d7f9237d5e339f7d3e42cdae80b7534abb1c7c0e3352efba6231492f2 \
    --hash=sha256:9ec8a0ad96d5c56148b3f914aa79c1564c3fde5d2e6b876e7bc327e353cf8fa6
pyasn1==0.6.5 \
    --hash=sha256:4017b0fce125096b8573b39c989fdb1a4b19cf761e683398184550fea0e66587 \
    --hash=sha256:6b11616a6bcf3a40e635f082bb232fa57b5e0dd7f517bd7ddd69ec3794508a47
pyasn1-modules==0.4.2 \
    --hash=sha256:29253a9207ce32b64c3ac6600edc75368f98473906e8fd1043bd6b5b1de2c14a \
    --hash=sha256:677091de870a80aae844b1ca6134f54652fa2c8c5a52aa396440ac3106e941e6
pycparser==3.12 \
    --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e \
    --hash=sha256:f03387877eab82ce01bbdfd0ba7252ee55a90b1c708d5129e2ce915475cf1db6
pycryptodome==3.22.0 \
    --hash=sha256:f6cf6aa36fcf463e622d2165a5ad9963b2762bebae2f632d719dfb8544903cf5 \
    --hash=sha256:d21c1eda2f42211f18a25db4eaf8056c94a8563cd39da3683f89fe0d881fb772 \
    --hash=sha256:fd7ab568b3ad7b77c908d7c3f7e167ec5a8f035c64ff74f10d47a4edd043d723
pycryptodomex==3.24.2 \
    --hash=sha256:4625b5dbecb87f935febb790de09ed654daff2931dff051ffa47779ea36f6934 \
    --hash=sha256:b6b327cb30a96c13965892be0a06717bb2cbdbf5e9b26fc4e9389a040b4b0047 \
    --hash=sha256:e4dbc29e2575365d15e272f769329106277649aea081e2119cf43d66950f8f8f
Pygments==2.21.0 \
    --hash=sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9 \
    --hash=sha256:610ca751c9bc2492b38eb9a38a7fbc93edbbb2d7182edaf34e66ae493dee5c8c
pylnk3==0.4.3 \
    --hash=sha256:fafa9293290163fed30541fb38f7df21a0e3f6fcc8324597a898ce694c9a593d \
    --hash=sha256:fbc5f512b581382c2a4c11e6df3796f9975bcfd99e3fca2afe531ea61b3c4ac2
PyNaCl==1.6.2 \
    --hash=sha256:68be3a09455743ff9505491220b64440ced8973fe930f270c8e07ccfa25b1f9e \
    --hash=sha256:8b097553b380236d51ed11356c953bf8ce36a29a3e596e934ecabe76c985a577 \
    --hash=sha256:018494d6d696ae03c7e656e5e74cdfd8ea1326962cc401bcf018f1ed8436811c
pyOpenSSL==25.1.0 \
    --hash=sha256:2b11f239acc47ac2e5aca04fd7fa829800aeee22a2eb30d744572a157bd8a1ab \
    --hash=sha256:8d031884482e0c67ee92bf9a4d8cceb08d92aba7136432ffb0703c5280fc205b
pyparsing==3.3.4 \
    --hash=sha256:908d480b884e4c8418067f47abf4c4a90ac920b2b4e9436d6ca18080337b2dac \
    --hash=sha256:dc235457bb2f8ec8dd7c902195634c4287a65c7a8cd616570a530538299fc260
pyperclip==1.11.0 \
    --hash=sha256:299403e9ff44581cb9ba2ffeed69c7aa96a008622ad0c46cb575ca75b5b84273 \
    --hash=sha256:244035963e4428530d9e3a6101a1ef97209c6825edab1567beac148ccc1db1b6
pypsrp==0.9.1 \
    --hash=sha256:1217b03397589f8e77c98dc9d2a4af2abc34a89ccc15efd4b6758ec76eb1bb7d \
    --hash=sha256:3ad41285739d5f8107dd8277ae00e86ee44153aae5e82fb578ac8048307e0d12
pypykatz==0.6.13 \
    --hash=sha256:c715fc22af49b893dc15e4e376ff167107ad602e1f91a5a2320c3aa7a7e41e3c \
    --hash=sha256:f93d44fc393839c5daf2f061b29b81ffc576dd3391b175deb59a72956db94893
pyspnego==0.13.0 \
    --hash=sha256:4a07cc2ad81db26518ba9e0103afd2564a99be51e3bf1b546d3a8095506fc53b \
    --hash=sha256:3ceefba404f1e861d0bc5b1c4ab650a02d05c74fddcdc260d424eabf2e351ffa
python-dateutil==4.0.0 \
    --hash=sha256:a5e246f79eb80475e691bf93862cead98decd8a498cf53ba0516fcdc0f50dc1c \
    --hash=sha256:d7295ff14fdc0f92f662100bfb6c551d160ca090f2939f1ec5b9794265c03f06
python-libnmap==0.7.3 \
    --hash=sha256:d03629256c2ee9ab37390c28d4c4c2ae9637cd0861dd8ab9e0f32779545936c0
pytz==2026.6 \
    --hash=sha256:7fed3fee8fd6bd4a2b7b75a8d56021d0624127bf69bd5691f115db929ac570b3 \
    --hash=sha256:3b0fc2727707663d6e517936f444fd8a8b240f1fc32f4bf7ee03274245945284
pywinrm==0.5.0 \
    --hash=sha256:c267046d281de613fc7c8a528cdd261564d9b99bdb7c2926221eff3263b700c8 \
    --hash=sha256:5428eb1e494af7954546cd4ff15c9ef1a30a75e05b25a39fd606cef22201e9f1
questionary==2.1.1 \
    --hash=sha256:a51af13f345f1cdea62347589fbb6df3b290306ab8930713bfae4d475a7d4a59 \
    --hash=sha256:3d7e980292bb0107abaa79c68dd3eee3c561b83a0f89ae482860b181c8bd412d
requests==2.32.5 \
    --hash=sha256:2462f94637a34fd532264295e186976db0f5d453d1cdd31473c85a6a161affb6 \
    --hash=sha256:dbba0bac56e100853db0ea71b82b4dfd5fe2bf6d3754a8893c3af500cec7d7cf
requests-ntlm==1.3.0 \
    --hash=sha256:4c7534a7d0e482bb0928531d621be4b2c74ace437e88c5a357ceb7452d25a510 \
    --hash=sha256:b29cc2462623dffdf9b88c43e180ccb735b4007228a542220e882c58ae56c668
rich==15.0.0 \
    --hash=sha256:33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb \
    --hash=sha256:edd07a4824c6b40189fb7ac9bc4c52536e9780fbbfbddf6f1e2502c31b068c36
six==1.17.0 \
    --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 \
    --hash=sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81
soupsieve==4.1.5 \
    --hash=sha256:dc826c879da19a5f4bac5bc326dbf02972eaae9fb63da33737ffa176112e073e \
    --hash=sha256:ecf116ecab8a6e45683751760e7b0808a830695ee0323ccb297bb25cb2f40646
SQLAlchemy==2.1.10 \
    --hash=sha256:e27283ca568e70197dca4f44e25be3d74c6825f34b9fa5e87fe748ac507891f2 \
    --hash=sha256:7f2d271f9dd2d35746bf80a2d860d07969d51f6e2d804aee4bbdb2d1f9c6ba1c \
    --hash=sha256:36e0fa81c6913ea27d3d7785a9ee93e3d136563cb70b24b87286de3cd37cf12c \
    --hash=sha256:fea5643722303be9cd9a9bb18924fb451046522d3a83d9b1dea118411575b182
tabulate==0.10.0 \
    --hash=sha256:f0b0622e567335c8fabaaa659f1b33bcb6ddfe2e496071b743aa113f8774f2d3 \
    --hash=sha256:e2cfde8f79420f6deeffdeda9aaec3b6bc5abce947655d17ac662b126e48a60d
termcolor==3.4.0 \
    --hash=sha256:eacb73868bc126e423bce347b91a8bbe437851dd2ac6adaf917bfcb087b44d76 \
    --hash=sha256:06089fbd67abe6b4b3547771a2119880ddec0da03b2649c4462d2b9a94b05af5
terminaltables==3.1.10 \
    --hash=sha256:e4fdc4179c9e4aab5f674d80f09d76fa436b96fdc698a8505e0a36bf0804a874 \
    --hash=sha256:ba6eca5cb5ba02bba4c9f4f985af80c54ec3dccf94cfcd190154386255e47543
tqdm==4.70.2 \
    --hash=sha256:5420da0446299e28e4ffacbf567e78f76c304202c830ce2d8333284137ec592e \
    --hash=sha256:ade66c02b42aad5b97ae4ac56d6a3811e1bba404be081ae325e95d510f39079c
typing-extensions==4.16.0 \
    --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8 \
    --hash=sha256:dc983d19a509c94dba722ee6abd33940f7c05a89e243c47e907eb4db6f1a43e5
tzdata==2026.6 \
    --hash=sha256:0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec \
    --hash=sha256:85d2cd9c09f81f0bb29db27759fc83af4f1e620efb814f8c5bf8b4cc4feece6d
unicrypto==0.0.12 \
    --hash=sha256:6fb7e9bbaa60c49128ad6584201290ead99b703ae834c28911c82ddca38a0d6f \
    --hash=sha256:7b7fc4f54d56422abbbc41f863f99b27a8674531f4a42003f3f953e4a722bde1
urllib3==2.8.1 \
    --hash=sha256:12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435 \
    --hash=sha256:e7d3300530d62cdca7358781619e2d9ec169098e948ec0a2c5bef45b652f6b95
wcwidth==0.9.6 \
    --hash=sha256:e9dd836195f96d88671ca00e6ae1df2023c86017210bf6357daebd3ce7f2ebdc \
    --hash=sha256:eab8b5b9a702918a4ecfc9461005020a6fc358df583c4be25fb198455624bd65 \
    --hash=sha256:a1e564ff7fc57c735e8d798048c2be7ccad6f6e8caa5e2e44979ec56b98aa85c \
    --hash=sha256:17ed780897b9dcc95eb71324425b2bc0500a6f4d4f2461db6ac4fd212daa3f3c
Werkzeug==3.1.9 \
    --hash=sha256:6392e50c78460ba618e5b21f08a71f59c99ce99cdc6cf6e3dd7e6ccca8754fab \
    --hash=sha256:55ca7c70a75689be937aa27f8ff4b018f06ff4838fc73045560bf0f5a1291060
winacl==0.1.9 \
    --hash=sha256:31ba781a35f3b1bd3c2ece994816c0a5fe113c73018689ab6118010ac0d15099 \
    --hash=sha256:af70c2ec30178bf9e3c8a1c48c25e8781235fe2c1b321adb46e2f2ae1f8d4aab
xmltodict==1.1.1 \
    --hash=sha256:6bf5d7f787c3faa3d6925421162bc403bc8bc8294a915cbf710b23f3b7beed96 \
    --hash=sha256:3a039b00d42d599c1d558cfde30e53b803f3cb4328631b56cd2b154f86998445
`

// aptToolsBloodHoundCollect is the embedded fixed-path wrapper around pinned
// BloodHound.py 1.9.0 that normalizes timestamped output files to
// /work/out/bh/<kind>.json or /work/out/bh.zip. It must stay byte-identical to
// docker/bloodhound-collect.py (verified by tests).
const aptToolsBloodHoundCollect = `#!/opt/venv/bin/python3
"""Fixed-argv wrapper around pinned BloodHound.py 1.9.0 output collection.

BloodHound.py 1.9.0 treats -op as a filename prefix (not a directory),
writes timestamped files such as /work/out/bh_<YYYYMMDDHHMMSS>_users.json,
and its --zip mode only zips files found in the current working directory
whose names start with the absolute prefix, producing an empty archive.

This wrapper keeps the fixed manifest argv, strips upstream --zip handling,
and normalizes completed outputs to the exact paths collected by sandbox:
  - zip=false: /work/out/bh/<kind>.json
  - zip=true:  /work/out/bh.zip with <kind>.json members
All arguments are passed to the pinned binary as an argv list (never a shell).
"""

import os
import re
import subprocess
import sys
import zipfile

REAL_BINARY = "/opt/venv/bin/bloodhound-python"
OUT_DIR = "/work/out"
PREFIX = "/work/out/bh"
KINDS_DEFAULT = ("users", "groups", "computers", "domains")
KINDS_ALL = KINDS_DEFAULT + ("gpos", "ous", "containers")
OUTPUT_FILE_RE = re.compile(r"^bh_\d{14}_([a-z]+)(_\d{2})?\.json$")


class WrapperError(Exception):
    pass


def parse_args(argv):
    real_args = []
    want_zip = False
    collection = None
    prefix_count = 0
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--zip":
            if want_zip:
                raise WrapperError("duplicate --zip")
            want_zip = True
            i += 1
            continue
        if arg in ("-op", "--outputprefix"):
            if i + 1 >= len(argv) or argv[i + 1] != PREFIX:
                raise WrapperError("output prefix must be /work/out/bh")
            prefix_count += 1
            real_args.extend([arg, argv[i + 1]])
            i += 2
            continue
        if arg.startswith("-op=") or arg.startswith("--outputprefix="):
            raise WrapperError("output prefix must use separate -op value arguments")
        if arg in ("-c", "--collectionmethod"):
            if collection is not None:
                raise WrapperError("duplicate collection method")
            if i + 1 >= len(argv) or argv[i + 1] not in ("Default", "All"):
                raise WrapperError("collection method must be Default or All")
            collection = argv[i + 1]
            real_args.extend([arg, collection])
            i += 2
            continue
        if arg.startswith("-c=") or arg.startswith("--collectionmethod="):
            raise WrapperError("collection method must use separate -c value arguments")
        real_args.append(arg)
        i += 1
    if prefix_count != 1:
        raise WrapperError("exactly one -op /work/out/bh prefix is required")
    if collection is None:
        raise WrapperError("collection method is required")
    return real_args, want_zip, collection


def normalize_outputs(out_dir, kinds, want_zip):
    by_kind = {}
    rotated = []
    for name in sorted(os.listdir(out_dir)):
        match = OUTPUT_FILE_RE.match(name)
        if not match:
            continue
        kind = match.group(1)
        if match.group(2):
            rotated.append(name)
            continue
        if kind in kinds:
            by_kind.setdefault(kind, []).append(name)
    if rotated:
        raise WrapperError("rotated bloodhound output files are not supported")
    missing = [kind for kind in kinds if len(by_kind.get(kind, [])) != 1]
    if missing:
        raise WrapperError(
            "missing or duplicate bloodhound outputs: " + ",".join(missing)
        )
    if want_zip:
        zip_path = os.path.join(out_dir, "bh.zip")
        if os.path.exists(zip_path) or os.path.islink(zip_path):
            raise WrapperError("refusing to overwrite existing /work/out/bh.zip")
        tmp_path = zip_path + ".tmp"
        try:
            with zipfile.ZipFile(
                tmp_path, "w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                for kind in kinds:
                    src = os.path.join(out_dir, by_kind[kind][0])
                    archive.write(src, arcname=kind + ".json")
            os.replace(tmp_path, zip_path)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise
        for kind in kinds:
            os.unlink(os.path.join(out_dir, by_kind[kind][0]))
        return
    dest_dir = os.path.join(out_dir, "bh")
    os.makedirs(dest_dir, exist_ok=True)
    for kind in kinds:
        dest = os.path.join(dest_dir, kind + ".json")
        if os.path.exists(dest) or os.path.islink(dest):
            raise WrapperError(
                "refusing to overwrite existing /work/out/bh/" + kind + ".json"
            )
        os.replace(os.path.join(out_dir, by_kind[kind][0]), dest)


def main(argv):
    try:
        real_args, want_zip, collection = parse_args(argv)
    except WrapperError as exc:
        sys.stderr.write("bloodhound-collect: " + str(exc) + "\n")
        return 2
    kinds = KINDS_ALL if collection == "All" else KINDS_DEFAULT
    try:
        os.makedirs(OUT_DIR, exist_ok=True)
    except OSError:
        sys.stderr.write("bloodhound-collect: cannot create output directory\n")
        return 1
    completed = subprocess.run([REAL_BINARY] + real_args)
    if completed.returncode != 0:
        if completed.returncode < 0:
            return 128 + (-completed.returncode)
        return completed.returncode
    try:
        normalize_outputs(OUT_DIR, kinds, want_zip)
    except (WrapperError, OSError) as exc:
        sys.stderr.write("bloodhound-collect: normalize failed: " + str(exc) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
`

// aptToolsCertipyWrapper is the embedded fixed-output wrapper around pinned
// Certipy 5.1.0 that rewrites the fixed -output /work/out/certipy prefix to a
// relative prefix in /work/out so /work/out/certipy_Certipy.json is written
// despite Certipy's slash sanitization. It must stay byte-identical to
// docker/certipy-wrapper.py (verified by tests).
const aptToolsCertipyWrapper = `#!/opt/venv/bin/python3
"""Output-path wrapper around pinned Certipy 5.1.0.

Certipy 5.1.0's file writer replaces "/" (and "\\", ":") with "_" in output
paths, so the fixed ` + "`find ... -output /work/out/certipy`" + ` argument would write
/work/_work_out_certipy_Certipy.json instead of the collected path
/work/out/certipy_Certipy.json. This wrapper rewrites only that exact fixed
argument to the relative prefix "certipy" and runs the pinned binary with cwd
/work/out, producing /work/out/certipy_Certipy.json. Arguments are passed as
an argv list (never a shell); other invocations pass through unchanged.
"""

import os
import subprocess
import sys

REAL_BINARY = "/opt/venv/bin/certipy-real"
OUT_DIR = "/work/out"
FIXED_OUTPUT = "/work/out/certipy"
RELATIVE_OUTPUT = "certipy"


def rewrite_args(argv):
    rewritten = []
    changed = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "-output":
            if i + 1 >= len(argv):
                rewritten.append(arg)
                i += 1
                continue
            value = argv[i + 1]
            if value == FIXED_OUTPUT:
                rewritten.extend(["-output", RELATIVE_OUTPUT])
                changed = True
            else:
                rewritten.extend([arg, value])
            i += 2
            continue
        if arg == "-output=" + FIXED_OUTPUT:
            rewritten.append("-output=" + RELATIVE_OUTPUT)
            changed = True
            i += 1
            continue
        rewritten.append(arg)
        i += 1
    return rewritten, changed


def main(argv):
    real_args, changed = rewrite_args(argv)
    cwd = None
    if changed:
        try:
            os.makedirs(OUT_DIR, exist_ok=True)
        except OSError:
            sys.stderr.write("certipy-wrapper: cannot create output directory\n")
            return 1
        cwd = OUT_DIR
    completed = subprocess.run([REAL_BINARY] + real_args, cwd=cwd)
    if completed.returncode < 0:
        return 128 + (-completed.returncode)
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
`

// aptToolsGems is the embedded sha256sum manifest for the 18 pinned RubyGems
// installed locally for evil-winrm 4.1 (including the gem itself).
const aptToolsGems = `27337aeabad6ffae05c265c450490628ef3ebd4b67be58257393227588f5a97b  base64-0.3.0.gem
786b23cdc1f7d300c68400d618781cf8c812a5eceb657e7792774569a8cae593  bigdecimal-4.1.4.gem
497918d2f9dca528fdca4b88d84e4ef4387256d984b8154e9d5d3fe5a9c8835f  builder-3.3.0.gem
15a3f16f6628da8664d455eb634e7f22031bcf53044923caf56975109e71b9f8  csv-3.3.7.gem
0bfa3080129c664de4a70f01477742dddf7907ade5c502afae38269e28c4f991  evil-winrm-4.1.gem
bcd1642e06f0d16fc9e09ac6d49c3a7298b9789bcb58127302f934e437d60acf  ffi-1.17.4.gem
c51cf30842ee39bd93ce7fc33e20405ff8a04cda9dec6092071b61258284aee1  gssapi-1.3.1.gem
389d887384c777f271cb9377bb642f20bbe0c633d1ef5af78569d4db53c1a2cd  gyoku-1.4.0.gem
9ebadb93fa2815f1916932546db49dc03e85902af04deb2c4a6ddf7bbd54ea89  httpclient-2.11.0.gem
cfcb04ac16b69c4813777022fdceda24e9f798e48092a2b817eb4c0a782b0751  mutex_m-0.3.0.gem
72dd12420ccb3f62c32466c2e4d8ab1cc08ae525c2488f30524be6ee8cb6e606  nori-2.9.1.gem
490ad4a5534243c554b05db6f2dd364c61aea4759fa7613692a5e5c74ec3eaa8  readline-ext-0.2.0.gem
bea035564803d2b68ec88d389c0adfc04f425ce1367b10e50b6eda70622ad5ee  rexml-3.4.8.gem
054aa45ffcae40db4020d3e41da41f40427aa8733181a2b87751f04ba53ca0d5  rubyntlm-0.6.8.gem
483aa0f698822a290c0edf2aee6f41bc80870878cb5cd74af03b48d006c85e9e  rubyzip-3.7.1.gem
c4c38ae982fe72903ec41094b5e5f2dcbbc66f510d0225c9702e5e980d827472  syslog-0.4.0.gem
1dd3377cb9e414097b23718af5640b0bff726889f6cce2542985417c1c78abca  winrm-2.4.2.gem
90317105577b8ab1b5c5cc90b414f5052a0a291d56000793e5e2fd31b009e05f  winrm-fs-1.3.7.gem
`

// aptToolImageSpec builds the lazy tool image specification registered at
// package init. Checksum is the sha256 of the embedded Dockerfile in the
// registry format sha256:<64 lowercase hex>.
func aptToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(aptToolsDockerfile))
	buildFiles := map[string][]byte{
		"apt-build-requirements.txt": []byte(aptToolsBuildRequirements),
		"apt-requirements.txt":       []byte(aptToolsRequirements),
		"apt-gems.txt":               []byte(aptToolsGems),
		"bloodhound-collect.py":      []byte(aptToolsBloodHoundCollect),
		"certipy-wrapper.py":         []byte(aptToolsCertipyWrapper),
	}
	for name, data := range aptHelperBuildFiles() {
		buildFiles[name] = data
	}
	return ToolImageSpec{
		ImageRef:     aptToolsImageRef,
		BaseImageRef: aptToolsBaseImageRef,
		Dockerfile:   aptToolsDockerfile,
		BuildFiles:   buildFiles,
		Checksum:     "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func init() {
	if err := RegisterToolImage(aptToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register apt tools image: %v", err))
	}
}

# Pinned APT/internal tool image built lazily inside dind by the sandbox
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

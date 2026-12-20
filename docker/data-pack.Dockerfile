# Pinned curated data image built lazily inside dind by the sandbox manager.
# The base image is pinned by digest and both upstream sources are pinned to
# exact commits whose downloaded tarballs are SHA-256 verified at build time.
#
# Sources and licenses (both MIT, upstream LICENSE files copied into the
# image at /opt/pwnix-data/licenses):
#   - SecLists (https://github.com/danielmiessler/SecLists)
#     commit 5f007371eecc99c4a2c335b806f78cf5fc03cf57
#     curated bounded subsets:
#       seclists/dir-small.txt       Discovery/Web-Content/common.txt
#       seclists/dir-medium.txt      head -n 20000 of Discovery/Web-Content/raft-small-words.txt
#       seclists/dns-small.txt       Discovery/DNS/subdomains-top1million-5000.txt
#       seclists/users-small.txt     head -n 2000 of Usernames/xato-net-10-million-usernames.txt
#       seclists/passwords-small.txt Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt
#   - PayloadsAllTheThings (https://github.com/swisskyrepo/PayloadsAllTheThings)
#     commit 40ec65b3d4b2d48f7879791ef5066b4e481f42cb
#     allowlisted documentation/payload files for categories xss, sqli, ssrf,
#     command-injection, file-inclusion, directory-traversal, ssti and
#     graphql-api (51 files, <=8 MiB) with per-file SHA-256 verification and a
#     generated payloads-index.json (category/title/path/sha256/
#     source_commit/license + bounded headings/snippets).
#
# Total dataset files are <=25 MiB, all exported paths are under
# /opt/pwnix-data/files/<dataset path> and readable by non-root uid 65532 on a
# read-only rootfs. The final stage adds no extra network tooling or scripts
# beyond the digest-pinned Alpine base (whose BusyBox includes wget/nc/sh);
# the sandbox data helper runs with network none, fixed argv
# ["/bin/cat", "/opt/pwnix-data/files/<path>"] and container hardening.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder

ENV PYTHONDONTWRITEBYTECODE=1

ARG SECLISTS_COMMIT=5f007371eecc99c4a2c335b806f78cf5fc03cf57
ARG PAYLOADS_COMMIT=40ec65b3d4b2d48f7879791ef5066b4e481f42cb

# Pinned Alpine 3.22 python3 used only to validate/copy the payload allowlist
# and generate payloads-index.json + manifest.json in the builder stage.
RUN apk add --no-cache python3=3.12.16-r0

WORKDIR /tmp/build

COPY payloads-index.py /tmp/build/payloads-index.py

# Download pinned commit tarballs, verify their real SHA-256, extract only the
# allowlisted SecLists files + the small PayloadsAllTheThings archive, build
# bounded wordlist subsets, verify every staged dataset SHA-256, and generate
# the payload index + manifest. All temporary archives/files are removed in
# this same layer.
RUN set -eux; \
    wget -qO /tmp/build/seclists.tar.gz "https://codeload.github.com/danielmiessler/SecLists/tar.gz/${SECLISTS_COMMIT}"; \
    echo "4dbaf5eaac0a06963cb0ddc66b841d654f97adf2efed526598f0f7a4ab4f1b20  /tmp/build/seclists.tar.gz" | sha256sum -c -; \
    wget -qO /tmp/build/payloads.tar.gz "https://codeload.github.com/swisskyrepo/PayloadsAllTheThings/tar.gz/${PAYLOADS_COMMIT}"; \
    echo "391e1a9b69b7cd84384470f4ab8cc044090261024988449a8f7f10fb75a072ec  /tmp/build/payloads.tar.gz" | sha256sum -c -; \
    mkdir -p /tmp/build/seclists /tmp/build/payloads /tmp/out/files/seclists /tmp/out/files/payloads /tmp/out/licenses; \
    tar -xzf /tmp/build/seclists.tar.gz -C /tmp/build/seclists --strip-components=1 \
      "SecLists-${SECLISTS_COMMIT}/LICENSE" \
      "SecLists-${SECLISTS_COMMIT}/Discovery/Web-Content/common.txt" \
      "SecLists-${SECLISTS_COMMIT}/Discovery/Web-Content/raft-small-words.txt" \
      "SecLists-${SECLISTS_COMMIT}/Discovery/DNS/subdomains-top1million-5000.txt" \
      "SecLists-${SECLISTS_COMMIT}/Usernames/xato-net-10-million-usernames.txt" \
      "SecLists-${SECLISTS_COMMIT}/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt"; \
    tar -xzf /tmp/build/payloads.tar.gz -C /tmp/build/payloads --strip-components=1; \
    install -m 0444 /tmp/build/seclists/Discovery/Web-Content/common.txt /tmp/out/files/seclists/dir-small.txt; \
    head -n 20000 /tmp/build/seclists/Discovery/Web-Content/raft-small-words.txt > /tmp/out/files/seclists/dir-medium.txt; \
    install -m 0444 /tmp/build/seclists/Discovery/DNS/subdomains-top1million-5000.txt /tmp/out/files/seclists/dns-small.txt; \
    head -n 2000 /tmp/build/seclists/Usernames/xato-net-10-million-usernames.txt > /tmp/out/files/seclists/users-small.txt; \
    install -m 0444 /tmp/build/seclists/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt /tmp/out/files/seclists/passwords-small.txt; \
    (cd /tmp/out/files/seclists && printf '%s\n' \
      "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a  dir-small.txt" \
      "2cd8c7b89a9981abeb9edae42e7aff923fb43f626d4887fe1689b2dc7e92950f  dir-medium.txt" \
      "e331367c140298cb179114fdeefa78f58f696219f0dec017a28bb79487cfcf19  dns-small.txt" \
      "8aa737d5cdf42c19b11afe1deb392ae15d3bd8f90d2608b5b63860f28c2c7c6e  users-small.txt" \
      "c63d5e4ccc31344d662583cc39ca4bd5bd20517ff1d24501f0c4e0c22d9b722a  passwords-small.txt" \
      | sha256sum -c -); \
    install -m 0444 /tmp/build/seclists/LICENSE /tmp/out/licenses/SecLists-LICENSE.txt; \
    install -m 0444 /tmp/build/payloads/LICENSE /tmp/out/licenses/PayloadsAllTheThings-LICENSE.txt; \
    python3 /tmp/build/payloads-index.py \
      --src /tmp/build/payloads \
      --out /tmp/out/files/payloads \
      --root /tmp/out \
      --commit "${PAYLOADS_COMMIT}" \
      --expected-index-sha 88752c53579ac4d6765446a8aa6f46514190bfa4a996b4b35dd9144a9c239588; \
    (cd /tmp/out/files && sha256sum -c /tmp/out/payloads.sha256); \
    test -s /tmp/out/files/payloads/payloads-index.json; \
    test -s /tmp/out/manifest.json; \
    test "$(find /tmp/out/files -type f | wc -l)" -eq 57; \
    test "$(du -sk /tmp/out/files | cut -f1)" -le 25600; \
    rm -rf /tmp/build; \
    find /tmp/out -type d -exec chmod 0555 {} +; \
    find /tmp/out -type f -exec chmod 0444 {} +

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

LABEL org.opencontainers.image.title="pwnix-data" \
      org.opencontainers.image.description="Pinned bounded curated data (SecLists wordlists + PayloadsAllTheThings subset/index)" \
      org.opencontainers.image.version="seclists=5f007371eecc99c4a2c335b806f78cf5fc03cf57,payloads=40ec65b3d4b2d48f7879791ef5066b4e481f42cb" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/danielmiessler/SecLists,https://github.com/swisskyrepo/PayloadsAllTheThings" \
      rt.pwnix-data.seclists.commit="5f007371eecc99c4a2c335b806f78cf5fc03cf57" \
      rt.pwnix-data.seclists.license="MIT" \
      rt.pwnix-data.payloads.commit="40ec65b3d4b2d48f7879791ef5066b4e481f42cb" \
      rt.pwnix-data.payloads.license="MIT"

RUN addgroup -g 65532 rt && adduser -D -u 65532 -G rt -H -h /tmp -s /sbin/nologin rt

COPY --from=builder /tmp/out /opt/pwnix-data

RUN set -eu; \
    chmod 0555 /opt/pwnix-data; \
    test -s /opt/pwnix-data/manifest.json; \
    test -s /opt/pwnix-data/files/payloads/payloads-index.json; \
    test -s /opt/pwnix-data/files/seclists/dir-small.txt; \
    test -z "$(find /opt/pwnix-data -type f ! -perm 0444 -print -quit)"; \
    test -z "$(find /opt/pwnix-data -type d ! -perm 0555 -print -quit)"

WORKDIR /
USER 65532:65532

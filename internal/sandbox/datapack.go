package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"

	"pwnix/internal/dind"
	"pwnix/internal/toolcatalog"
)

const (
	// DataPackImageRef is the lazy pinned curated-data image read by the
	// sandbox manager to stage allowlisted datasets.
	DataPackImageRef = "pwnix-data:local"

	// dataPackBaseImageRef must stay in sync with the FROM lines in
	// docker/data-pack.Dockerfile (verified by tests).
	dataPackBaseImageRef = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

	dataPackHelperTimeout     = 60 * time.Second
	dataPackHelperMemoryBytes = int64(64 << 20)
	dataPackHelperNanoCPUs    = int64(250_000_000)
	dataPackHelperPidsLimit   = int64(64)
	// maxDataPackCacheBytes bounds the in-memory dataset cache (32 MiB).
	maxDataPackCacheBytes = int64(32 << 20)
	dataPackFilesRoot     = "/opt/pwnix-data/files/"
)

// dataPackDockerfile is the embedded build-context Dockerfile for
// pwnix-data:local. It must stay byte-equal to docker/data-pack.Dockerfile
// (verified by tests).
const dataPackDockerfile = `# Pinned curated data image built lazily inside dind by the sandbox manager.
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
`

// dataPackIndexScript is the embedded deterministic payloads index generator
// copied into the build context as payloads-index.py. It must stay byte-equal
// to docker/payloads-index.py (verified by tests).
const dataPackIndexScript = `#!/usr/bin/env python3
"""Validate and index the pinned PayloadsAllTheThings subset for pwnix-data:local.

This script is copied into the build context by datapack.go and run inside the
Docker build. It verifies every allowlisted source file against its pinned
SHA-256, copies it into the image tree, extracts bounded headings/snippets,
writes payloads-index.json and payloads.sha256, and writes
/opt/pwnix-data/manifest.json after the wordlists have been staged.

Standard library only. Deterministic output (sorted keys, compact JSON,
fixed entry order).
"""

import argparse
import hashlib
import json
import os
import re
import sys

PAYLOADS_COMMIT = "40ec65b3d4b2d48f7879791ef5066b4e481f42cb"
SECLISTS_COMMIT = "5f007371eecc99c4a2c335b806f78cf5fc03cf57"
LICENSE = "MIT"

MAX_INDEX_BYTES = 2 * 1024 * 1024
MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 25 * 1024 * 1024
MAX_SNIPPETS = 12
MAX_SNIPPET_CHARS = 320
MAX_HEADINGS = 16
MAX_HEADING_CHARS = 120

# (category, source path relative to PayloadsAllTheThings root, destination path
# relative to /opt/pwnix-data/files/payloads, expected sha256 of the source file).
ALLOWLIST = [
    ("xss", "XSS Injection/README.md", "xss/README.md", "c91931c0c75171cbad660b9eaf0483fe56013e9e98e9d229e25e9c25e9a49cdb"),
    ("xss", "XSS Injection/1 - XSS Filter Bypass.md", "xss/01-filter-bypass.md", "f8e40d7dbdff25eae40ab8fb8c2e9833c9c6a86d1e81c48536ac03b2254c7fb2"),
    ("xss", "XSS Injection/2 - XSS Polyglot.md", "xss/02-polyglot.md", "e41979c882cc807edb05464575894e87c410ab7444facd45d35accc2bda9dcb1"),
    ("xss", "XSS Injection/3 - XSS Common WAF Bypass.md", "xss/03-waf-bypass.md", "3ae9c2aed72e2dc37fb3fe12eea34de6c2be7cbe4966552da9693010d79fb6fa"),
    ("xss", "XSS Injection/4 - CSP Bypass.md", "xss/04-csp-bypass.md", "8c8b411bf02615f4b63f59800a2c7082bd54ce2cb60400b988bf24b1f143b558"),
    ("xss", "XSS Injection/5 - XSS in Angular.md", "xss/05-angular.md", "7ca2092189240095a7b1235ee3d82fa515a2efe82d8185df81d4b524d9c23b32"),
    ("xss", "XSS Injection/Intruders/XSS_Polyglots.txt", "xss/xss-polyglots.txt", "9f6c3b5e327827b24bd30f7786fd4e0834a13ea5d3ebceee401e0d63f4e754eb"),
    ("xss", "XSS Injection/Intruders/BRUTELOGIC-XSS-STRINGS.txt", "xss/brutelogic-xss-strings.txt", "9c3bff1e98c8809a96512fd1898628ab9bbe9bc59f20d10f0300299e20a5fedf"),
    ("xss", "XSS Injection/Intruders/BRUTELOGIC-XSS-JS.txt", "xss/brutelogic-xss-js.txt", "aee4b0513aed4339802619596534929fb06056aebde329308b7bf67973c45791"),
    ("xss", "XSS Injection/Intruders/JHADDIX_XSS.txt", "xss/jhaddix-xss.txt", "8465814a841462c2996e43c04df12419b428a9fa1205dc809feac6d5748bbad6"),
    ("xss", "XSS Injection/Intruders/xss_payloads_quick.txt", "xss/xss-payloads-quick.txt", "596353b83f5d3159f20292a205e7b24fab439d859bc5770ef3cfa6a394b712b1"),
    ("sqli", "SQL Injection/README.md", "sqli/README.md", "a0cd3c42c423f9199c74b65c814f72d7f4ad67c1c8b343110008a17bc9521af8"),
    ("sqli", "SQL Injection/MySQL Injection.md", "sqli/mysql.md", "8fd90e87a6ccce3dde2b673492c0b975296a16d90f1c8f5833a63e4b2f0fc6d9"),
    ("sqli", "SQL Injection/PostgreSQL Injection.md", "sqli/postgresql.md", "df10acafdc75ef880f8090df8a65424b692785f8fbf497e5656dc900e7ba3265"),
    ("sqli", "SQL Injection/MSSQL Injection.md", "sqli/mssql.md", "8aa71b7ce2f251cd54853739f81aeefe7b9e0deae493bdaeca10fd1e7fbadbf1"),
    ("sqli", "SQL Injection/OracleSQL Injection.md", "sqli/oracle.md", "d11a3b01c41ca38acba3ec20c5b3985cfd4a81269c285ce9ce1c05ba2e851871"),
    ("sqli", "SQL Injection/SQLite Injection.md", "sqli/sqlite.md", "f6bad93117b22ac5575260d55967cb030f2780d8dcb70f5a9a5e16e82f1dbf36"),
    ("sqli", "SQL Injection/BigQuery Injection.md", "sqli/bigquery.md", "fc9cef25a620ae18f26192c9d8edf2701617b157d942a47bce1d1fdea1df328f"),
    ("sqli", "SQL Injection/Intruder/Generic_UnionSelect.txt", "sqli/generic-union-select.txt", "97c0c29b5a7dd86522968f697aa945c99279a46bcfdc23abc91380b5843ddf10"),
    ("sqli", "SQL Injection/Intruder/SQLi_Polyglots.txt", "sqli/sqli-polyglots.txt", "06891d333220a7094ff6623a3d03224738c672fc3977b6d4a9f8de91c77c4bdf"),
    ("sqli", "SQL Injection/Intruder/Generic_ErrorBased.txt", "sqli/generic-error-based.txt", "0db851ce365ffa9042b0609f692abc5e06e39c1af175503f12a9ae58e2459b32"),
    ("sqli", "SQL Injection/Intruder/Generic_TimeBased.txt", "sqli/generic-time-based.txt", "5151d74486f125e2cea74c5a4883036680892f36df2bd9aaa40fa42ecacda810"),
    ("sqli", "SQL Injection/Intruder/Auth_Bypass.txt", "sqli/auth-bypass.txt", "37c699933b6985816b53235d21efbcd89a6c3fa7538abab913bc6796ca481d9e"),
    ("ssrf", "Server Side Request Forgery/README.md", "ssrf/README.md", "265259bb7c56d035225381d6df4bbfc84f29cd77a056634affaecd3cbc2e1e31"),
    ("ssrf", "Server Side Request Forgery/SSRF-Advanced-Exploitation.md", "ssrf/advanced-exploitation.md", "59e7475347527cdb94edbb810856d56ef9e677c542f5b01246db328474f029e7"),
    ("ssrf", "Server Side Request Forgery/SSRF-Cloud-Instances.md", "ssrf/cloud-instances.md", "f6b20e634d4ae9864a356146b2b5d66a5f17ac690c359fc4fdeb506976db8c17"),
    ("command-injection", "Command Injection/README.md", "command-injection/README.md", "90ce8a7d48c390dc897de5e62576de27c9ec049dd588ae85438a932bb556c87c"),
    ("command-injection", "Command Injection/Intruder/command_exec.txt", "command-injection/command-exec.txt", "e67a624f363af20b3c35b0016445454a7a36cfe85f9e4ce996b91755e602cf33"),
    ("command-injection", "Command Injection/Intruder/command-execution-unix.txt", "command-injection/command-execution-unix.txt", "93d437305481bcf88f2adb742cba0de8c447a0e62377b9acb481e82c887aa5d4"),
    ("file-inclusion", "File Inclusion/README.md", "file-inclusion/README.md", "ef8cf45b3453ecd8baea2413ccb0e400e33fe7ae86cd7bd731af342db2a892b5"),
    ("file-inclusion", "File Inclusion/Wrappers.md", "file-inclusion/wrappers.md", "35ca7f5a54ffaf5c90458c2f2a799afd8667c52e62a7cd2623ad9c3ae2098d34"),
    ("file-inclusion", "File Inclusion/LFI-to-RCE.md", "file-inclusion/lfi-to-rce.md", "92c90735331c2a90700f3bdf49b6317e86174f0278b0c8dce85166908818ecd1"),
    ("file-inclusion", "File Inclusion/Intruders/JHADDIX_LFI.txt", "file-inclusion/jhaddix-lfi.txt", "72f8385f3660da85e65d9bae538f435830a9710b5edd1947b0388d3524085a6f"),
    ("file-inclusion", "File Inclusion/Intruders/List_Of_File_To_Include.txt", "file-inclusion/list-of-files-to-include.txt", "93c7d6ce76d19a4bcdc7b0e797e86aef1b4f648c9f5caa8e4a6007b8210a14a4"),
    ("file-inclusion", "File Inclusion/Intruders/Linux-files.txt", "file-inclusion/linux-files.txt", "a6140e72d3c41ff8a98e7f6e48f03cbd77128041b0f798523c1ec42630e0fa5c"),
    ("file-inclusion", "File Inclusion/Intruders/Windows-files.txt", "file-inclusion/windows-files.txt", "30c8a9f2685c2e4845456651d08c7e5227ce4b3632d692ca4fd90fb691242f5c"),
    ("file-inclusion", "File Inclusion/Intruders/php-filter-iconv.txt", "file-inclusion/php-filter-iconv.txt", "74a006043e51af20b656e3df58a67f04e445b5c84abd6861b4b3cc394093fff0"),
    ("directory-traversal", "Directory Traversal/README.md", "directory-traversal/README.md", "e32fcb1d1744bf133cc112062015dc5686a280ebc48d1cc3befeba0c5eef24bb"),
    ("directory-traversal", "Directory Traversal/Intruder/directory_traversal.txt", "directory-traversal/directory-traversal.txt", "9e97863bdb5ded069a1df215888aaa4feb2d000e067d2eefaafd1b37586fb204"),
    ("directory-traversal", "Directory Traversal/Intruder/deep_traversal.txt", "directory-traversal/deep-traversal.txt", "b730e8b2e7fbf7bec7da7b34a2d3dd7e46fc4c199370f3e4fd766ff1419ce3d8"),
    ("directory-traversal", "Directory Traversal/Intruder/traversals-8-deep-exotic-encoding.txt", "directory-traversal/traversals-exotic-encoding.txt", "264bba03f964e6570087e6b3cfeea910bf751b968124c9018c6b1cb3661b5569"),
    ("ssti", "Server Side Template Injection/README.md", "ssti/README.md", "04f98964df72bd8701e348fd5533985c3e588fa299972c3b7e1008df3d6f3cf0"),
    ("ssti", "Server Side Template Injection/ASP.md", "ssti/asp.md", "0d97a2de9133f2837f9dd47ce48eba652b2e71b5a2d32760dce41b81727f3dcf"),
    ("ssti", "Server Side Template Injection/Elixir.md", "ssti/elixir.md", "a29d7eefc8c665627c9323fe9f10111eab443e7ab4a87eff145302c7530f13e5"),
    ("ssti", "Server Side Template Injection/Java.md", "ssti/java.md", "19ee3b4f55b6becd396c3c1d24e4bc9206faaa355673880307bdd1cd049d157a"),
    ("ssti", "Server Side Template Injection/JavaScript.md", "ssti/javascript.md", "0bfcd42e2dd6be8e112ccc7ceeac4a2db8f373c3faaa7b5c1a0504516377d592"),
    ("ssti", "Server Side Template Injection/PHP.md", "ssti/php.md", "189cf30c7e41cdc74e910d8e27de21526b656c17e2966aaab677616289dcaf43"),
    ("ssti", "Server Side Template Injection/Python.md", "ssti/python.md", "c4b2c65a28f1e723a5271d30760f7b936f302648683061a7e9b8489d1a1f1b30"),
    ("ssti", "Server Side Template Injection/Ruby.md", "ssti/ruby.md", "1d541d983ca86c72f28efddc368502c53f087a4a787306c2c7bc48b7f3fe1d32"),
    ("ssti", "Server Side Template Injection/Intruder/ssti.fuzz", "ssti/ssti.fuzz", "c79d8cf64202da8333e50d7ae14ade1100e13f25676323846372b189fbb7d138"),
    ("graphql-api", "GraphQL Injection/README.md", "graphql-api/README.md", "0c1fd369383ad9fbcbcac588b1fffc5e6763a2fb24ad18fc5382e7b2f02e7fbc"),
]

WORDLIST_DATASETS = [
    ("dir-small", "seclists/dir-small.txt", "SecLists", "MIT"),
    ("dir-medium", "seclists/dir-medium.txt", "SecLists", "MIT"),
    ("dns-small", "seclists/dns-small.txt", "SecLists", "MIT"),
    ("users-small", "seclists/users-small.txt", "SecLists", "MIT"),
    ("passwords-small", "seclists/passwords-small.txt", "SecLists", "MIT"),
]


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sanitize_text(text, max_chars):
    out = []
    for ch in text:
        if ch in "\n\r\t":
            out.append(" ")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(" ")
        else:
            out.append(ch)
    collapsed = re.sub(r"\s+", " ", "".join(out)).strip()
    if len(collapsed) > max_chars:
        collapsed = collapsed[: max_chars - 1].rstrip() + "…"
    return collapsed


def humanize(path):
    stem = os.path.splitext(os.path.basename(path))[0]
    words = re.sub(r"[-_]+", " ", stem).strip()
    return words[:1].upper() + words[1:] if words else stem


def extract_index_fields(data, dest):
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    is_markdown = dest.lower().endswith(".md")
    lines = text.split("\n")
    headings = []
    seen_headings = set()
    title = ""
    code_candidates = []
    prose_candidates = []
    in_fence = False
    for raw_line in lines:
        line = raw_line.strip()
        if is_markdown and line.startswith("\x60\x60\x60"):
            in_fence = not in_fence
            continue
        if in_fence or (not is_markdown and line):
            cleaned = sanitize_text(line, MAX_SNIPPET_CHARS)
            if len(cleaned) >= 3:
                code_candidates.append(cleaned)
            continue
        if not is_markdown or not line:
            continue
        match = re.match(r"^(#{1,4})\s+(.+)$", line)
        if match:
            heading = sanitize_text(match.group(2).lstrip("#").strip(), MAX_HEADING_CHARS)
            if heading:
                if len(match.group(1)) == 1 and not title:
                    title = heading
                if heading not in seen_headings and len(headings) < MAX_HEADINGS:
                    seen_headings.add(heading)
                    headings.append(heading)
            continue
        if (line.startswith("![") or line.startswith("- [") or line.startswith("* [")
                or line.startswith("|") or line.startswith("<img") or line.startswith("<p align")
                or line.startswith("<div") or line.startswith("---") or line.startswith("===")):
            continue
        cleaned = sanitize_text(line.lstrip(">").lstrip("-*+ ").strip(), MAX_SNIPPET_CHARS)
        if len(cleaned) >= 8:
            prose_candidates.append(cleaned)
    if not title:
        title = humanize(dest)
    snippets = []
    seen_snippets = set()
    for candidate in code_candidates + prose_candidates:
        if candidate in seen_snippets:
            continue
        seen_snippets.add(candidate)
        snippets.append(candidate)
        if len(snippets) >= MAX_SNIPPETS:
            break
    return title, headings, snippets


def write_file(path, data):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    os.chmod(path, 0o444)


def write_manifest(root, files_index):
    files_root = os.path.join(root, "files")
    entries = []
    payload_entries = []
    total_bytes = 0
    for entry in files_index:
        if entry["id"] == "payloads-index":
            continue
        rel = entry["path"]
        full = os.path.join(files_root, rel)
        with open(full, "rb") as handle:
            data = handle.read()
        digest = sha256_hex(data)
        if len(data) > 8 * 1024 * 1024:
            raise SystemExit("dataset %s exceeds per-file bound" % entry["id"])
        entries.append({
            "id": entry["id"],
            "path": rel,
            "sha256": digest,
            "bytes": len(data),
            "source": entry["source"],
            "source_commit": entry["source_commit"],
            "license": entry["license"],
        })
        total_bytes += len(data)
    payload_root = os.path.join(files_root, "payloads")
    for category, _src, dest, expected_sha in ALLOWLIST:
        rel = "payloads/" + dest
        full = os.path.join(payload_root, dest)
        with open(full, "rb") as handle:
            data = handle.read()
        digest = sha256_hex(data)
        if digest != expected_sha:
            raise SystemExit("staged payload hash mismatch for %s" % rel)
        payload_entries.append({
            "path": rel,
            "category": category,
            "sha256": digest,
            "bytes": len(data),
        })
        total_bytes += len(data)
    index_path = os.path.join(payload_root, "payloads-index.json")
    with open(index_path, "rb") as handle:
        index_data = handle.read()
    index_entry = {
        "id": "payloads-index",
        "path": "payloads/payloads-index.json",
        "sha256": sha256_hex(index_data),
        "bytes": len(index_data),
        "source": "PayloadsAllTheThings",
        "source_commit": PAYLOADS_COMMIT,
        "license": LICENSE,
    }
    entries.append(index_entry)
    total_bytes += len(index_data)
    if total_bytes > MAX_TOTAL_BYTES:
        raise SystemExit("total data bytes %d exceed %d" % (total_bytes, MAX_TOTAL_BYTES))
    manifest = {
        "version": 1,
        "datasets": entries,
        "files": payload_entries,
        "total_bytes": total_bytes,
        "sources": {
            "SecLists": {"source_commit": SECLISTS_COMMIT, "license": "MIT"},
            "PayloadsAllTheThings": {"source_commit": PAYLOADS_COMMIT, "license": LICENSE},
        },
    }
    encoded = (json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    manifest_path = os.path.join(root, "manifest.json")
    os.makedirs(root, mode=0o755, exist_ok=True)
    with open(manifest_path, "wb") as handle:
        handle.write(encoded)
    os.chmod(manifest_path, 0o444)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--src", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--expected-index-sha", required=True)
    parser.add_argument("--root", required=True, help="pwnix-data root containing files/ for manifest.json")
    args = parser.parse_args()

    if args.commit != PAYLOADS_COMMIT:
        raise SystemExit("unexpected PayloadsAllTheThings commit: %s" % args.commit)
    if not os.path.isdir(args.src):
        raise SystemExit("payloads source tree missing: %s" % args.src)

    entries = []
    checksum_lines = []
    payload_bytes = 0
    for category, src_rel, dest_rel, expected_sha in ALLOWLIST:
        src_path = os.path.join(args.src, src_rel)
        if not os.path.isfile(src_path):
            raise SystemExit("missing allowlisted payload source file: %s" % src_rel)
        with open(src_path, "rb") as handle:
            data = handle.read()
        digest = sha256_hex(data)
        if digest != expected_sha:
            raise SystemExit("sha256 mismatch for %s: got %s expected %s" % (src_rel, digest, expected_sha))
        payload_bytes += len(data)
        if payload_bytes > MAX_PAYLOAD_BYTES:
            raise SystemExit("payload subset exceeds %d bytes" % MAX_PAYLOAD_BYTES)
        dest_path = os.path.join(args.out, dest_rel)
        write_file(dest_path, data)
        checksum_lines.append("%s  payloads/%s\n" % (digest, dest_rel))
        title, headings, snippets = extract_index_fields(data, dest_rel)
        entries.append({
            "category": category,
            "title": title,
            "path": "payloads/" + dest_rel,
            "source_path": src_rel,
            "sha256": digest,
            "bytes": len(data),
            "headings": headings,
            "snippets": snippets,
            "source_commit": PAYLOADS_COMMIT,
            "license": LICENSE,
        })

    index_doc = {
        "version": 1,
        "source": "PayloadsAllTheThings",
        "source_commit": PAYLOADS_COMMIT,
        "license": LICENSE,
        "entries": entries,
    }
    index_bytes = (json.dumps(index_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    if len(index_bytes) > MAX_INDEX_BYTES:
        raise SystemExit("payloads-index.json exceeds %d bytes" % MAX_INDEX_BYTES)
    index_sha = sha256_hex(index_bytes)
    if index_sha != args.expected_index_sha:
        raise SystemExit("payloads-index.json sha256 mismatch: got %s expected %s" % (index_sha, args.expected_index_sha))
    write_file(os.path.join(args.out, "payloads-index.json"), index_bytes)
    checksum_lines.append("%s  payloads/payloads-index.json\n" % index_sha)
    checksum_path = os.path.join(args.out, "..", "..", "payloads.sha256")
    # checksum file lives outside the files tree at /opt/pwnix-data/payloads.sha256
    checksum_path = os.path.normpath(checksum_path)
    os.makedirs(os.path.dirname(checksum_path), mode=0o755, exist_ok=True)
    with open(checksum_path, "w", encoding="utf-8") as handle:
        handle.writelines(sorted(checksum_lines))
    os.chmod(checksum_path, 0o444)

    manifest_index = [
        {"id": ds_id, "path": rel, "source": source, "source_commit": SECLISTS_COMMIT, "license": lic}
        for ds_id, rel, source, lic in WORDLIST_DATASETS
    ]
    manifest_index.append({
        "id": "payloads-index",
        "path": "payloads/payloads-index.json",
        "source": "PayloadsAllTheThings",
        "source_commit": PAYLOADS_COMMIT,
        "license": LICENSE,
    })
    write_manifest(args.root, manifest_index)
    print("payloads-index sha256:", index_sha)
    print("payload files:", len(ALLOWLIST), "payload bytes:", payload_bytes, "index bytes:", len(index_bytes))


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # fail closed with a clear message
        print("data index error: %s" % exc, file=sys.stderr)
        sys.exit(1)
`

// dataPackImageSpec builds the lazy tool image specification registered at
// package init. Checksum is the sha256 of the embedded Dockerfile in the
// registry format sha256:<64 lowercase hex>.
func dataPackImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(dataPackDockerfile))
	return ToolImageSpec{
		ImageRef:     DataPackImageRef,
		BaseImageRef: dataPackBaseImageRef,
		Dockerfile:   dataPackDockerfile,
		BuildFiles: map[string][]byte{
			"payloads-index.py": []byte(dataPackIndexScript),
		},
		Checksum: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func init() {
	if err := RegisterToolImage(dataPackImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register data pack image: %v", err))
	}
}

// EnsureDataPackImage lazily builds/ensures pwnix-data:local via the generic tool
// image registry.
func (m *Manager) EnsureDataPackImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, DataPackImageRef)
}

func validateDataPackFilePath(p string) error {
	if p == "" {
		return errors.New("path is empty")
	}
	if !strings.HasPrefix(p, "seclists/") && !strings.HasPrefix(p, "payloads/") {
		return fmt.Errorf("path %q is outside the curated data tree", p)
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.Contains(p, "..") {
		return fmt.Errorf("path %q must be a safe relative path", p)
	}
	if path.Clean(p) != p || strings.HasSuffix(p, "/") {
		return fmt.Errorf("path %q must be clean", p)
	}
	for _, r := range p {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("path %q contains control characters", p)
		}
	}
	return nil
}

func (m *Manager) cachedDataFile(id string) ([]byte, bool) {
	m.dataCacheMu.Lock()
	defer m.dataCacheMu.Unlock()
	data, ok := m.dataCache[id]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), data...), true
}

func (m *Manager) cacheDataFile(id string, data []byte) {
	if len(data) == 0 || int64(len(data)) > maxDataPackCacheBytes {
		return
	}
	m.dataCacheMu.Lock()
	defer m.dataCacheMu.Unlock()
	if m.dataCache == nil {
		m.dataCache = map[string][]byte{}
	}
	if _, exists := m.dataCache[id]; exists {
		return
	}
	if m.dataCacheBytes+int64(len(data)) > maxDataPackCacheBytes {
		return
	}
	m.dataCache[id] = append([]byte(nil), data...)
	m.dataCacheBytes += int64(len(data))
}

// ReadDataFile lazily ensures pwnix-data:local, runs a temporary hardened helper
// container with fixed argv ["/bin/cat", "/opt/pwnix-data/files/<catalog path>"]
// (network none, non-root 65532, cap-drop ALL, read-only rootfs, pids/memory
// limits), enforces the catalog MaxBytes bound, always removes the helper
// container, and serves repeated reads from a bounded (<=32 MiB) in-memory
// cache. Only allowlisted catalog dataset IDs/paths are accepted.
func (m *Manager) ReadDataFile(ctx context.Context, datasetID string) (data []byte, err error) {
	if m == nil {
		return nil, errors.New("sandbox: manager is not configured")
	}
	id, err := toolcatalog.ValidateDatasetID(datasetID)
	if err != nil {
		return nil, fmt.Errorf("sandbox: read data file: %w", err)
	}
	ds, ok := toolcatalog.GetDataSet(id)
	if !ok {
		return nil, fmt.Errorf("sandbox: unknown dataset %q", datasetID)
	}
	if err := validateDataPackFilePath(ds.Path); err != nil {
		return nil, fmt.Errorf("sandbox: dataset %q path: %w", id, err)
	}
	if cached, hit := m.cachedDataFile(id); hit {
		return cached, nil
	}
	engine, err := m.requireEngine()
	if err != nil {
		return nil, err
	}
	if err := m.EnsureToolImage(ctx, DataPackImageRef); err != nil {
		return nil, fmt.Errorf("sandbox: ensure data image: %w", err)
	}
	result, readErr := m.readDataFileFromHelper(ctx, engine, ds)
	if readErr != nil {
		return nil, readErr
	}
	m.cacheDataFile(id, result)
	return append([]byte(nil), result...), nil
}

func (m *Manager) readDataFileFromHelper(ctx context.Context, engine *dind.Client, ds toolcatalog.DataSet) (data []byte, err error) {
	helperCtx, cancel := context.WithTimeout(ctx, dataPackHelperTimeout)
	defer cancel()
	pids := dataPackHelperPidsLimit
	spec := dind.ContainerSpec{
		Image:          DataPackImageRef,
		Cmd:            []string{"/bin/cat", dataPackFilesRoot + ds.Path},
		User:           "65532:65532",
		ReadOnlyRootfs: true,
		LogConfig:      containerLogConfig(),
		Memory:         dataPackHelperMemoryBytes,
		PidsLimit:      &pids,
		NanoCPUs:       dataPackHelperNanoCPUs,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		NetworkMode:    "none",
		AutoRemove:     false,
	}
	id, err := engine.ContainerCreate(helperCtx, "", spec)
	if err != nil {
		return nil, fmt.Errorf("sandbox: create data helper for %q: %w", ds.ID, err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cleanupCancel()
		// Remove anonymous volumes with the container (v=1) so any helper
		// filesystem volume cannot persist after cleanup on any path.
		if rmErr := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("sandbox: remove data helper %q: %w", ds.ID, rmErr))
		}
	}()
	if err := engine.ContainerStart(helperCtx, id); err != nil {
		return nil, fmt.Errorf("sandbox: start data helper for %q: %w", ds.ID, err)
	}
	exitCode, err := engine.ContainerWait(helperCtx, id)
	if err != nil {
		return nil, fmt.Errorf("sandbox: wait for data helper %q: %w", ds.ID, err)
	}
	if exitCode != 0 {
		return nil, fmt.Errorf("sandbox: data helper for %q exited with code %d", ds.ID, exitCode)
	}
	stdout, _, truncated, logErr := engine.ContainerLogsLimited(helperCtx, id, ds.MaxBytes)
	if logErr != nil {
		return nil, fmt.Errorf("sandbox: read data helper output for %q: %w", ds.ID, logErr)
	}
	if truncated || int64(len(stdout)) > ds.MaxBytes {
		return nil, fmt.Errorf("sandbox: dataset %q exceeds max_bytes %d", ds.ID, ds.MaxBytes)
	}
	if len(stdout) == 0 {
		return nil, fmt.Errorf("sandbox: dataset %q is empty", ds.ID)
	}
	return append([]byte(nil), stdout...), nil
}

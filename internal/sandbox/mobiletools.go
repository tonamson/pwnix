package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// V4 mobile/Android lazy tool image references. Both images are registered at
// package init and pulled/built only on first authorized use; EnsureImages
// never builds or pulls them.
const (
	AndroidToolsImageRef     = "pwnix-android-tools:local"
	AndroidToolsBaseImageRef = "debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
	MobileLabImageRef        = "pwnix-mobile-lab:local"
	MobileLabBaseImageRef    = "node@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c"
)

// androidToolsDockerfile is the embedded build context for the pinned Android
// static/dynamic tool image (platform-tools, aapt2, apktool, JADX, Frida
// 17.31.1, tshark, uiautomator2, objection). It must stay byte-equal to
// docker/android-tools.Dockerfile; tests assert sync and checksum.
const androidToolsDockerfile = `# Pinned Android static/dynamic tool image (pwnix-android-tools:local) built
# lazily inside dind by the sandbox manager on first authorized use. No host
# mounts, no host Docker socket, no privileged mode and no host networking are
# configured in this image. The base image is digest-pinned and every release
# download is SHA-256 verified at build time; apt and Python packages are
# pinned to exact versions.
#
# Pin verification (2026-12-20):
#   - Base: debian:bookworm-slim index digest
#     sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
#   - Android SDK Platform Tools r37.0.4 linux zip
#     sha256:dc3b78d8707b2163a510bc6a4715315e7735df71282d5112544fceeb96ad9ec8
#   - aapt2 8.7.3-12006047 linux jar
#     sha256:028916a040b58f34c9c89984e1bc48f8da6581662014f2b66391860def8b9c36
#   - apktool 3.0.3 jar
#     sha256:dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423
#   - JADX 1.5.7 zip
#     sha256:1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
#   - Frida 17.31.1 python package + frida-tools 14.13.2
#   - uiautomator2 3.15.0 (Python)
#   - objection 1.12.5 (GPL-3.0; internal-only, not redistributed)
#   - tshark 4.0.17 (Debian bookworm pinned package)
#
# Licenses: Android platform-tools/aapt2/apktool/JADX are Apache-2.0;
# Frida/frida-tools are wxWindows/LGPL-2.1-or-later; tshark is GPL-2.0;
# uiautomator2 is MIT; objection is GPL-3.0 internal-only; in-repo wrappers
# under /opt/rt-mobile/bin are MIT. License notes are bundled at
# /opt/rt/licenses/pwnix-android-tools-LICENSES.txt.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

LABEL org.opencontainers.image.title="pwnix-android-tools" \
      org.opencontainers.image.description="Pinned Android static/dynamic tooling with fixed-argv wrappers (no host mounts, non-root)" \
      org.opencontainers.image.version="platform-tools=37.0.4,aapt2=8.7.3-12006047,apktool=3.0.3,jadx=1.5.7,frida=17.31.1,frida-tools=14.13.2,uiautomator2=3.15.0,objection=1.12.5,tshark=4.0.17" \
      org.opencontainers.image.licenses="Apache-2.0,LGPL-2.1-or-later,GPL-2.0,GPL-3.0,MIT" \
      org.pwnix.mobile.image="android-tools" \
      org.pwnix.mobile.base_digest="sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c" \
      org.pwnix.mobile.platform_tools="37.0.4" \
      org.pwnix.mobile.aapt2="8.7.3-12006047" \
      org.pwnix.mobile.apktool="3.0.3" \
      org.pwnix.mobile.jadx="1.5.7" \
      org.pwnix.mobile.frida="17.31.1" \
      org.pwnix.mobile.uiautomator2="3.15.0" \
      org.pwnix.mobile.objection="1.12.5"

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

ARG PLATFORM_TOOLS_VERSION=37.0.4
ARG PLATFORM_TOOLS_SHA256=dc3b78d8707b2163a510bc6a4715315e7735df71282d5112544fceeb96ad9ec8
ARG AAPT2_VERSION=8.7.3-12006047
ARG AAPT2_SHA256=028916a040b58f34c9c89984e1bc48f8da6581662014f2b66391860def8b9c36
ARG APKTOOL_VERSION=3.0.3
ARG APKTOOL_SHA256=dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423
ARG JADX_VERSION=1.5.7
ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
ARG FRIDA_VERSION=17.31.1
ARG FRIDA_TOOLS_VERSION=14.13.2
ARG UIAUTOMATOR2_VERSION=3.15.0
ARG OBJECTION_VERSION=1.12.5

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 \
      curl=7.88.1-10+deb12u15 \
      unzip=6.0-28+deb12u1 \
      tar=1.34+dfsg-1.2+deb12u1 \
      binutils=2.40-2 \
      openjdk-17-jre-headless=17.0.21.1+2-1~deb12u1 \
      tshark=4.0.17-0+deb12u3 \
      python3=3.11.2-1+b1 \
      python3-venv=3.11.2-1+b1 \
      python3-pip=23.0.1+dfsg-1; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

# Pinned Android SDK Platform Tools (adb) extracted to /opt/android/platform-tools.
RUN set -eu; \
    mkdir -p /opt/android; \
    curl -fsSL -o /tmp/platform-tools.zip "https://dl.google.com/android/repository/platform-tools_r${PLATFORM_TOOLS_VERSION}-linux.zip"; \
    echo "${PLATFORM_TOOLS_SHA256}  /tmp/platform-tools.zip" | sha256sum -c -; \
    unzip -q /tmp/platform-tools.zip -d /opt/android; \
    chmod 0755 /opt/android/platform-tools/adb; \
    rm -f /tmp/platform-tools.zip

# Pinned aapt2 artifact from the pinned Google Maven version.
RUN set -eu; \
    mkdir -p /opt/android/aapt2; \
    curl -fsSL -o /tmp/aapt2.jar "https://dl.google.com/dl/android/maven2/com/android/tools/build/aapt2/${AAPT2_VERSION}/aapt2-${AAPT2_VERSION}-linux.jar"; \
    echo "${AAPT2_SHA256}  /tmp/aapt2.jar" | sha256sum -c -; \
    unzip -p /tmp/aapt2.jar aapt2 > /opt/android/aapt2/aapt2; \
    chmod 0755 /opt/android/aapt2/aapt2; \
    rm -f /tmp/aapt2.jar

# Pinned apktool jar.
RUN set -eu; \
    mkdir -p /opt/apktool; \
    curl -fsSL -o /opt/apktool/apktool.jar "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar"; \
    echo "${APKTOOL_SHA256}  /opt/apktool/apktool.jar" | sha256sum -c -; \
    chmod 0644 /opt/apktool/apktool.jar

# Pinned JADX decompiler release.
RUN set -eu; \
    mkdir -p /opt/jadx; \
    curl -fsSL -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip"; \
    echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c -; \
    unzip -q /tmp/jadx.zip -d /opt/jadx; \
    chmod 0755 /opt/jadx/bin/jadx; \
    ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; \
    rm -f /tmp/jadx.zip

# Pinned Python tooling in an isolated virtualenv: Frida 17.31.1 tools,
# uiautomator2 and objection (GPL-3.0 internal-only).
RUN set -eu; \
    python3 -m venv /opt/rt-mobile/venv; \
    /opt/rt-mobile/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
      "frida==${FRIDA_VERSION}" \
      "frida-tools==${FRIDA_TOOLS_VERSION}" \
      "uiautomator2==${UIAUTOMATOR2_VERSION}" \
      "objection==${OBJECTION_VERSION}"; \
    ln -sf /opt/rt-mobile/venv/bin/frida /usr/local/bin/frida; \
    rm -rf /tmp/pip-* /root/.cache

# Fixed-argv wrappers and license notes. No wrapper uses eval, shell-expanded
# agent text or arbitrary script/command arguments. Static actions enforce the
# caller max-bytes bound; decompile emits a stable static_output_limit_exceeded
# error instead of an oversized archive, while text actions truncate with an
# explicit limitation marker on stderr.
RUN set -eu; \
    mkdir -p /opt/rt-mobile/bin /opt/rt-mobile/flows /opt/rt/licenses /work/input /work/out; \
    cat > /opt/rt-mobile/bin/apk-static <<'SH'
#!/bin/sh
set -eu
action=""; input=""; max_bytes=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --action) action="$2"; shift 2 ;;
    --input) input="$2"; shift 2 ;;
    --max-bytes) max_bytes="$2"; shift 2 ;;
    *) echo "apk-static: unsupported argument" >&2; exit 64 ;;
  esac
done
case "$max_bytes" in ''|*[!0-9]*) echo "apk-static: invalid max-bytes" >&2; exit 64 ;; esac
[ "$max_bytes" -ge 1024 ] || { echo "apk-static: max-bytes below minimum" >&2; exit 64; }
[ "$input" = "/work/input/app.apk" ] || { echo "apk-static: fixed input only" >&2; exit 64; }
emit_bounded() {
  tmp="$(mktemp /tmp/pwnix-apk-static.XXXXXX)"
  rc=0
  "$@" > "$tmp" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    head -c "$max_bytes" "$tmp"
    rm -f "$tmp"
    exit "$rc"
  fi
  size="$(wc -c < "$tmp")"
  if [ "$size" -gt "$max_bytes" ]; then
    head -c "$max_bytes" "$tmp"
    printf '\n{"limitation":"static_output_truncated","code":"static_output_limit_exceeded","max_bytes":%s}\n' "$max_bytes" >&2
  else
    cat "$tmp"
  fi
  rm -f "$tmp"
}
case "$action" in
  manifest) emit_bounded /opt/android/aapt2/aapt2 dump badging "$input" ;;
  components) emit_bounded /opt/android/aapt2/aapt2 dump xmltree --file AndroidManifest.xml "$input" ;;
  permissions) emit_bounded /opt/android/aapt2/aapt2 dump permissions "$input" ;;
  certificates) emit_bounded /usr/bin/keytool -printcert -jarfile "$input" ;;
  decompile)
    tmp="$(mktemp -d /tmp/pwnix-jadx.XXXXXX)"
    trap 'rm -rf "$tmp" /work/out/jadx.tar.gz' EXIT
    /opt/jadx/bin/jadx --no-res -d "$tmp" "$input" >/dev/null
    tar -czf /work/out/jadx.tar.gz -C "$tmp" .
    size="$(wc -c < /work/out/jadx.tar.gz)"
    if [ "$size" -gt "$max_bytes" ]; then
      rm -f /work/out/jadx.tar.gz
      printf '{"error":"static_output_limit_exceeded","limitation":"decompile archive exceeds max_bytes","max_bytes":%s}\n' "$max_bytes" >&2
      exit 65
    fi
    rm -rf "$tmp"
    trap - EXIT
    ;;
  strings) emit_bounded /usr/bin/strings "$input" ;;
  *) echo "apk-static: action not allowlisted" >&2; exit 64 ;;
esac
SH
    cat > /opt/rt-mobile/bin/ipa_plist.py <<'PY'
import json
import plistlib
import sys

mode = sys.argv[1]
data = sys.stdin.buffer.read()
if mode == "plist":
    print(json.dumps(plistlib.loads(data), default=str, sort_keys=True))
elif mode == "urlschemes":
    info = plistlib.loads(data)
    print(json.dumps(info.get("CFBundleURLTypes", []), default=str, sort_keys=True))
elif mode == "entitlements":
    start = data.find(b"<?xml")
    end = data.rfind(b"</plist>")
    if start < 0 or end < 0:
        print(json.dumps({"limitation": "entitlements_unavailable", "code": "plist_not_xml", "reason": "provisioning profile has no parseable XML plist"}, sort_keys=True))
    else:
        try:
            profile = plistlib.loads(data[start:end + 8])
            print(json.dumps(profile.get("Entitlements", {}), default=str, sort_keys=True))
        except Exception as exc:
            print(json.dumps({"limitation": "entitlements_unavailable", "code": "plist_parse_failed", "reason": str(exc)}, sort_keys=True))
else:
    raise SystemExit(64)
PY
    cat > /opt/rt-mobile/bin/ipa-static <<'SH'
#!/bin/sh
set -eu
action=""; input=""; max_bytes=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --action) action="$2"; shift 2 ;;
    --input) input="$2"; shift 2 ;;
    --max-bytes) max_bytes="$2"; shift 2 ;;
    *) echo "ipa-static: unsupported argument" >&2; exit 64 ;;
  esac
done
case "$max_bytes" in ''|*[!0-9]*) echo "ipa-static: invalid max-bytes" >&2; exit 64 ;; esac
[ "$max_bytes" -ge 1024 ] || { echo "ipa-static: max-bytes below minimum" >&2; exit 64; }
[ "$input" = "/work/input/app.ipa" ] || { echo "ipa-static: fixed input only" >&2; exit 64; }
run_plist() { unzip -p "$input" 'Payload/*.app/Info.plist' | /opt/rt-mobile/venv/bin/python /opt/rt-mobile/bin/ipa_plist.py plist; }
run_urlschemes() { unzip -p "$input" 'Payload/*.app/Info.plist' | /opt/rt-mobile/venv/bin/python /opt/rt-mobile/bin/ipa_plist.py urlschemes; }
run_entitlements() { unzip -p "$input" 'Payload/*.app/embedded.mobileprovision' | /opt/rt-mobile/venv/bin/python /opt/rt-mobile/bin/ipa_plist.py entitlements; }
run_frameworks() { unzip -l "$input" | grep -E 'Payload/[^/]+\.app/Frameworks/' || true; }
run_provisioning() { unzip -p "$input" 'Payload/*.app/embedded.mobileprovision'; }
run_strings() { unzip -p "$input" 'Payload/*.app/*' | strings; }
emit_bounded() {
  tmp="$(mktemp /tmp/pwnix-ipa-out.XXXXXX)"
  rc=0
  "$@" > "$tmp" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    head -c "$max_bytes" "$tmp"
    rm -f "$tmp"
    exit "$rc"
  fi
  size="$(wc -c < "$tmp")"
  if [ "$size" -gt "$max_bytes" ]; then
    head -c "$max_bytes" "$tmp"
    printf '\n{"limitation":"static_output_truncated","code":"static_output_limit_exceeded","max_bytes":%s}\n' "$max_bytes" >&2
  else
    cat "$tmp"
  fi
  rm -f "$tmp"
}
case "$action" in
  plist) emit_bounded run_plist ;;
  entitlements) emit_bounded run_entitlements ;;
  urlschemes) emit_bounded run_urlschemes ;;
  frameworks) emit_bounded run_frameworks ;;
  provisioning) emit_bounded run_provisioning ;;
  strings) emit_bounded run_strings ;;
  *) echo "ipa-static: action not allowlisted" >&2; exit 64 ;;
esac
SH
    cat > /opt/rt-mobile/bin/adb-connect-endpoint <<'SH'
#!/bin/sh
set -eu
endpoint="${PWNIX_ADB_ENDPOINT:-${PWNIX_MOBILE_DEVICE_ENDPOINT:-}}"
[ -n "$endpoint" ] || exit 0
case "$endpoint" in
  *[!A-Za-z0-9._:-]*|*..*) echo "adb-connect-endpoint: invalid endpoint" >&2; exit 64 ;;
esac
tmp="$(mktemp /tmp/pwnix-adb-connect.XXXXXX)"
rc=0
timeout 10 /opt/android/platform-tools/adb connect "$endpoint" > "$tmp" 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
  head -c 4096 "$tmp" >&2 || true
  rm -f "$tmp"
  echo "adb-connect-endpoint: adb connect failed or timed out" >&2
  exit 75
fi
rm -f "$tmp"
SH
    cat > /opt/rt-mobile/bin/pwnix-adb <<'SH'
#!/bin/sh
set -eu
/opt/rt-mobile/bin/adb-connect-endpoint
exec /opt/android/platform-tools/adb "$@"
SH
    cat > /opt/rt-mobile/bin/pwnix-frida <<'SH'
#!/bin/sh
set -eu
/opt/rt-mobile/bin/adb-connect-endpoint
exec /usr/local/bin/frida "$@"
SH
    cat > /opt/rt-mobile/bin/objection-action <<'SH'
#!/bin/sh
set -eu
action=""; serial=""; package=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --action) action="$2"; shift 2 ;;
    --serial) serial="$2"; shift 2 ;;
    --package) package="$2"; shift 2 ;;
    *) echo "objection-action: unsupported argument" >&2; exit 64 ;;
  esac
done
case "$serial" in ''|*[!A-Za-z0-9._:-]*) echo "objection-action: invalid serial" >&2; exit 64 ;; esac
case "$package" in ''|*[!A-Za-z0-9._]*) echo "objection-action: invalid package" >&2; exit 64 ;; esac
case "$action" in
  env_info) fixed_cmd="env info" ;;
  activity_list) fixed_cmd="android hooking list activities" ;;
  ssl_pinning_bypass) fixed_cmd="android sslpinning disable" ;;
  root_detection_bypass) fixed_cmd="android root disable" ;;
  *) echo "objection-action: action not allowlisted" >&2; exit 64 ;;
esac
export ANDROID_SERIAL="$serial"
/opt/rt-mobile/bin/adb-connect-endpoint
exec /opt/rt-mobile/venv/bin/objection -g "$package" explore -c "$fixed_cmd"
SH
    chmod 0755 /opt/rt-mobile/bin/apk-static /opt/rt-mobile/bin/ipa-static /opt/rt-mobile/bin/objection-action /opt/rt-mobile/bin/ipa_plist.py /opt/rt-mobile/bin/adb-connect-endpoint /opt/rt-mobile/bin/pwnix-adb /opt/rt-mobile/bin/pwnix-frida; \
    cat > /opt/rt/licenses/pwnix-android-tools-LICENSES.txt <<'TXT'
Android SDK Platform Tools: Apache-2.0
aapt2: Apache-2.0
apktool: Apache-2.0
JADX: Apache-2.0
tshark: GPL-2.0
Frida and frida-tools: wxWindows/LGPL-2.1-or-later
uiautomator2: MIT
objection: GPL-3.0 (internal-only; not redistributed without source compliance)
In-repo fixed wrappers under /opt/rt-mobile/bin: MIT
TXT
    chmod 0644 /opt/rt/licenses/pwnix-android-tools-LICENSES.txt

# Build-time smoke checks for every pinned component and fixed wrapper.
RUN set -eu; \
    /opt/android/platform-tools/adb version; \
    /opt/android/aapt2/aapt2 version; \
    java -jar /opt/apktool/apktool.jar --version; \
    /opt/jadx/bin/jadx --version; \
    tshark --version | head -n 1; \
    /opt/rt-mobile/venv/bin/python -c 'import frida, uiautomator2, objection; print(frida.__version__)'; \
    test -x /opt/rt-mobile/bin/apk-static; \
    test -x /opt/rt-mobile/bin/ipa-static; \
    test -x /opt/rt-mobile/bin/objection-action; \
    test -x /opt/rt-mobile/bin/adb-connect-endpoint; \
    test -x /opt/rt-mobile/bin/pwnix-adb; \
    test -x /opt/rt-mobile/bin/pwnix-frida; \
    command -v timeout >/dev/null; \
    test -x /opt/rt-mobile/bin/ipa_plist.py; \
    command -v keytool >/dev/null; \
    test -x /usr/local/bin/frida

# Non-root runtime matching the sandbox hardened uid/gid 65532.
RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    chown -R 65532:65532 /work /opt/rt-mobile; \
    chmod 0555 /work/input; \
    chmod 0755 /work /work/out /opt/rt-mobile; \
    chmod 1777 /tmp; \
    chmod -R a+rX /opt/android /opt/apktool /opt/jadx /usr/local/bin/frida; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache

WORKDIR /work
USER 65532:65532
`

// mobileLabDockerfile is the embedded build context for the pinned mobile UI
// automation image (Node 24.22.1, Appium, Maestro, fixed UI flows). It must
// stay byte-equal to docker/mobile-lab.Dockerfile; tests assert sync and
// checksum.
const mobileLabDockerfile = `# Pinned mobile UI automation lab image (pwnix-mobile-lab:local) built lazily
# inside dind on first authorized use. Node 24.22.1, Appium, uiautomator2
# driver and Maestro live only in this image (not in pwnix-android-tools).
# No host mounts, no host Docker socket, no privileged mode, no host network
# and no published ports are configured in this image.
#
# Pin verification (2026-12-20):
#   - Base: node:24.22.1-bookworm-slim
#     sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c
#   - Appium 4.1.0 (Apache-2.0) npm package
#   - appium-uiautomator2-driver 10.8.8 (Apache-2.0) npm package
#   - Maestro CLI 2.14.0 zip
#     sha256:8ec4d45b57d8fe1cabac5063fba93fe8badd1b0768a01918be2c192b28b96500
#   - OpenJDK 17 headless (Debian bookworm pinned package) for Maestro
#
# Fixed UI flows are baked at /opt/rt-mobile/flows/<flow>.yaml and the wrapper
# /opt/rt-mobile/bin/pwnix-ui-flow accepts only the allowlisted flow IDs with
# validated package/serial/sku/deeplink inputs. No arbitrary JS, script path or
# shell command is accepted.
FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c

LABEL org.opencontainers.image.title="pwnix-mobile-lab" \
      org.opencontainers.image.description="Pinned Android UI automation lab (Node 24.22.1, Appium, Maestro) with fixed flow wrapper" \
      org.opencontainers.image.version="node=24.22.1,appium=4.1.0,appium-uiautomator2-driver=10.8.8,maestro=2.14.0" \
      org.opencontainers.image.licenses="Apache-2.0,MIT" \
      org.pwnix.mobile.image="mobile-lab" \
      org.pwnix.mobile.base_digest="sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c" \
      org.pwnix.mobile.node="24.22.1" \
      org.pwnix.mobile.appium="4.1.0" \
      org.pwnix.mobile.maestro="2.14.0"

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_CACHE=/tmp/npm-cache \
    MAESTRO_CLI_NO_ANALYTICS=1 \
    MAESTRO_CLI_ANALYSIS_NOTIFICATION_DISABLED=true

ARG APPIUM_VERSION=4.1.0
ARG APPIUM_UIAUTOMATOR2_VERSION=10.8.8
ARG MAESTRO_VERSION=2.14.0
ARG MAESTRO_SHA256=8ec4d45b57d8fe1cabac5063fba93fe8badd1b0768a01918be2c192b28b96500

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 \
      curl=7.88.1-10+deb12u15 \
      unzip=6.0-28+deb12u1 \
      adb=1:29.0.6-28 \
      openjdk-17-jre-headless=17.0.21.1+2-1~deb12u1; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

# Pinned Appium and uiautomator2 driver, installed with versions frozen.
RUN set -eu; \
    npm install -g --no-audit --no-fund \
      "appium@${APPIUM_VERSION}" \
      "appium-uiautomator2-driver@${APPIUM_UIAUTOMATOR2_VERSION}"; \
    npm cache clean --force >/dev/null 2>&1 || true; \
    rm -rf /tmp/npm-cache /root/.npm

# Pinned Maestro CLI release (SHA-256 verified).
RUN set -eu; \
    curl -fsSL -o /tmp/maestro.zip "https://github.com/mobile-dev-inc/Maestro/releases/download/cli-${MAESTRO_VERSION}/maestro.zip"; \
    echo "${MAESTRO_SHA256}  /tmp/maestro.zip" | sha256sum -c -; \
    unzip -q /tmp/maestro.zip -d /opt; \
    chmod 0755 /opt/maestro/bin/maestro; \
    ln -sf /opt/maestro/bin/maestro /usr/local/bin/maestro; \
    rm -f /tmp/maestro.zip

# Fixed UI flow definitions and allowlisted wrapper. Flow YAML files contain no
# arbitrary script execution and only read fixed input env values.
RUN set -eu; \
    mkdir -p /opt/rt-mobile/bin /opt/rt-mobile/flows /opt/rt/licenses /work/input /work/out; \
    cat > /opt/rt-mobile/flows/login-smoke.yaml <<'YAML'
appId: ${PWNIX_MOBILE_PACKAGE}
---
- launchApp
- tapOn:
    text: "Login"
- assertVisible:
    text: "Login"
YAML
    cat > /opt/rt-mobile/flows/iap-purchase-smoke.yaml <<'YAML'
appId: ${PWNIX_MOBILE_PACKAGE}
env:
  TEST_SKU: ${PWNIX_MOBILE_SKU}
---
- launchApp
- tapOn:
    id: "store"
- tapOn:
    id: "sku-${PWNIX_MOBILE_SKU}"
- assertVisible:
    id: "purchase"
YAML
    cat > /opt/rt-mobile/flows/webview-stored-xss.yaml <<'YAML'
appId: ${PWNIX_MOBILE_PACKAGE}
---
- launchApp
- tapOn:
    id: "webview"
- assertVisible:
    id: "content"
YAML
    cat > /opt/rt-mobile/flows/deeplink-admin.yaml <<'YAML'
appId: ${PWNIX_MOBILE_PACKAGE}
env:
  DEEPLINK: ${PWNIX_MOBILE_DEEPLINK}
---
- openLink: ${PWNIX_MOBILE_DEEPLINK}
- assertVisible:
    id: "admin"
YAML
    cat > /opt/rt-mobile/bin/pwnix-ui-flow <<'SH'
#!/bin/sh
set -eu
flow=""; serial=""; package=""; sku=""; deeplink=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --flow) flow="$2"; shift 2 ;;
    --serial) serial="$2"; shift 2 ;;
    --package) package="$2"; shift 2 ;;
    --sku) sku="$2"; shift 2 ;;
    --deeplink) deeplink="$2"; shift 2 ;;
    *) echo "pwnix-ui-flow: unsupported argument" >&2; exit 64 ;;
  esac
done
case "$serial" in ''|*[!A-Za-z0-9._:-]*) echo "pwnix-ui-flow: invalid serial" >&2; exit 64 ;; esac
case "$package" in ''|*[!A-Za-z0-9._]*) echo "pwnix-ui-flow: invalid package" >&2; exit 64 ;; esac
case "$flow" in
  login-smoke) flow_file="/opt/rt-mobile/flows/login-smoke.yaml" ;;
  iap-purchase-smoke) flow_file="/opt/rt-mobile/flows/iap-purchase-smoke.yaml" ;;
  webview-stored-xss) flow_file="/opt/rt-mobile/flows/webview-stored-xss.yaml" ;;
  deeplink-admin) flow_file="/opt/rt-mobile/flows/deeplink-admin.yaml" ;;
  *) echo "pwnix-ui-flow: flow not allowlisted" >&2; exit 64 ;;
esac
case "$sku" in *[!A-Za-z0-9._-]*) echo "pwnix-ui-flow: invalid sku" >&2; exit 64 ;; esac
if [ "$flow" = "iap-purchase-smoke" ] && [ -z "$sku" ]; then echo "pwnix-ui-flow: sku required for iap-purchase-smoke" >&2; exit 64; fi
if [ "$flow" != "iap-purchase-smoke" ] && [ -n "$sku" ]; then echo "pwnix-ui-flow: sku only allowlisted for iap-purchase-smoke" >&2; exit 64; fi
case "$deeplink" in *[!A-Za-z0-9._~/?=\&%-]*) echo "pwnix-ui-flow: invalid deeplink" >&2; exit 64 ;; esac
export PWNIX_MOBILE_PACKAGE="$package"
export PWNIX_MOBILE_SKU="$sku"
export TEST_SKU="$sku"
export PWNIX_MOBILE_DEEPLINK="$deeplink"
export ANDROID_SERIAL="$serial"
endpoint="${PWNIX_ADB_ENDPOINT:-${PWNIX_MOBILE_DEVICE_ENDPOINT:-}}"
if [ -n "$endpoint" ]; then
  case "$endpoint" in
    *[!A-Za-z0-9._:-]*|*..*) echo "pwnix-ui-flow: invalid endpoint" >&2; exit 64 ;;
  esac
  timeout 10 adb connect "$endpoint" >/dev/null 2>&1 || { echo "pwnix-ui-flow: adb connect failed or timed out" >&2; exit 75; }
fi
exec /opt/maestro/bin/maestro --device "$serial" test "$flow_file"
SH
    chmod 0755 /opt/rt-mobile/bin/pwnix-ui-flow; \
    cat > /opt/rt/licenses/pwnix-mobile-lab-LICENSES.txt <<'TXT'
Node.js: MIT
Appium: Apache-2.0
appium-uiautomator2-driver: Apache-2.0
Maestro CLI: Apache-2.0
In-repo fixed UI flow wrapper and YAML flows: MIT
TXT
    chmod 0644 /opt/rt/licenses/pwnix-mobile-lab-LICENSES.txt

RUN set -eu; \
    node --version; \
    appium --version; \
    maestro --version; \
    adb version; \
    test -x /opt/rt-mobile/bin/pwnix-ui-flow; \
    test -f /opt/rt-mobile/flows/login-smoke.yaml

RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /tmp/npm-cache; \
    chown -R 65532:65532 /work /opt/rt-mobile /tmp/npm-cache; \
    chmod 0555 /work/input; \
    chmod 0755 /work /work/out /opt/rt-mobile; \
    chmod 1777 /tmp; \
    chmod -R a+rX /opt/maestro /usr/local/lib/node_modules; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache

WORKDIR /work
USER 65532:65532
`

func androidToolsChecksum() string {
	sum := sha256.Sum256([]byte(androidToolsDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mobileLabChecksum() string {
	sum := sha256.Sum256([]byte(mobileLabDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// AndroidToolsProvenanceLabels returns the required reproducible provenance
// labels embedded in docker/android-tools.Dockerfile. Runtime verification
// rejects stale or mislabeled existing tags and fresh builds whose labels do
// not match these pinned version/base-digest values.
func AndroidToolsProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.mobile.image":          "android-tools",
		"org.pwnix.mobile.base_digest":    "sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c",
		"org.pwnix.mobile.platform_tools": "37.0.4",
		"org.pwnix.mobile.aapt2":          "8.7.3-12006047",
		"org.pwnix.mobile.apktool":        "3.0.3",
		"org.pwnix.mobile.jadx":           "1.5.7",
		"org.pwnix.mobile.frida":          "17.31.1",
		"org.pwnix.mobile.uiautomator2":   "3.15.0",
		"org.pwnix.mobile.objection":      "1.12.5",
	}
}

// MobileLabProvenanceLabels returns the required reproducible provenance
// labels embedded in docker/mobile-lab.Dockerfile.
func MobileLabProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.mobile.image":       "mobile-lab",
		"org.pwnix.mobile.base_digest": "sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c",
		"org.pwnix.mobile.node":        "24.22.1",
		"org.pwnix.mobile.appium":      "4.1.0",
		"org.pwnix.mobile.maestro":     "2.14.0",
	}
}

func androidToolsImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:       AndroidToolsImageRef,
		BaseImageRef:   AndroidToolsBaseImageRef,
		Dockerfile:     androidToolsDockerfile,
		Checksum:       androidToolsChecksum(),
		RequiredLabels: AndroidToolsProvenanceLabels(),
	}
}

func mobileLabImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:       MobileLabImageRef,
		BaseImageRef:   MobileLabBaseImageRef,
		Dockerfile:     mobileLabDockerfile,
		Checksum:       mobileLabChecksum(),
		RequiredLabels: MobileLabProvenanceLabels(),
	}
}

func init() {
	if err := RegisterToolImage(androidToolsImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register Android tools image: %v", err))
	}
	if err := RegisterToolImage(mobileLabImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register mobile lab image: %v", err))
	}
}

// EnsureAndroidToolsImage lazily builds/ensures pwnix-android-tools:local
// through the generic tool image registry. Worker startup/EnsureImages never
// builds it.
func (m *Manager) EnsureAndroidToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, AndroidToolsImageRef)
}

// EnsureMobileLabImage lazily builds/ensures pwnix-mobile-lab:local through the
// generic tool image registry. Worker startup/EnsureImages never builds it.
func (m *Manager) EnsureMobileLabImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, MobileLabImageRef)
}

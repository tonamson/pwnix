# Pinned mobile UI automation lab image (pwnix-mobile-lab:local) built lazily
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

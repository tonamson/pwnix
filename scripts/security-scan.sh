#!/usr/bin/env bash
# U6 security inventory wrapper (Docker-only).
#
# Default offline mode:
#   - Go module inventory (`go list -m all`) in the pinned gotool container
#     (or the documented PWNIX_GOTOOL_IMAGE docker-run fallback for worktrees
#     without a populated compose module volume)
#   - npm dependency inventory (`npm ls --all --json --package-lock-only`) in
#     the pinned node image with only <repo>/web mounted read-only and
#     --network none (lockfile-only; no node_modules volume or network needed)
#   - offline pinned-image reference inventory parsed from Dockerfiles,
#     compose.yaml, embedded Go constants and scripts
#   - image pin verification via scripts/verify-image-pins.sh (report paths
#     sanitized to <repo>)
#
# Every inventory command output is captured under security-reports/ (ignored
# by git) and its status is recorded in summary.json. Any inventory failure
# makes the final exit nonzero with inventory_failed=true. The optional
# --vuln mode is gated by PWNIX_ENABLE_VULN_SCAN=1; it never claims zero
# vulnerabilities when skipped and never bypasses the Tor-only egress policy.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/security-scan.sh [--vuln] [--help]

Default offline inventory (no network required):
  - dependency inventory:
      docker compose run --rm gotool sh -c 'GOPROXY=off go list -m -e all'
        (offline variant of `go list -m all`: emits the full module list without
         remote module metadata lookups)
      docker run --rm --network none -v '<repo>/web:/src/web:ro' -w /src/web \
        -e HOME=/tmp -e npm_config_cache=/tmp/npm-cache \
        node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f \
        sh -c 'npm ls --all --json --package-lock-only'
        (lockfile-only dependency tree; mounts only <repo>/web read-only,
         requires no node_modules volume and no network; clean checkouts work)
    (PWNIX_GOTOOL_IMAGE/PWNIX_GOTOOL_MOD_VOLUME/PWNIX_GOTOOL_BUILD_VOLUME select
     the offline Go inventory container when configured)
  - pinned image reference/digest inventory under security-reports/images.txt
  - ./scripts/verify-image-pins.sh

Optional vulnerability scan:
  --vuln requires PWNIX_ENABLE_VULN_SCAN=1 explicit opt-in and a digest-pinned
  scanner service/DB path. If not requested, opt-in is missing, the scanner
  image/service is unavailable, or the Tor-only egress policy has no verified
  Tor-routed vulnerability DB fetch path, the scan is recorded as skipped with
  the exact reason and residual risk. No zero-vulnerability claim is made.

Reports are written to ./security-reports/ (gitignored) and never committed.
Any inventory command failure sets inventory_failed=true and a nonzero exit;
remaining inventory commands still run for completeness.
EOF
}

MODE="offline"
case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  "")
    ;;
  --vuln)
    if [ "$#" -ne 1 ]; then
      echo "[security-scan] ERROR: --vuln takes no additional arguments" >&2
      usage >&2
      exit 2
    fi
    MODE="vuln"
    ;;
  *)
    echo "[security-scan] ERROR: unknown argument: $1" >&2
    usage >&2
    exit 2
    ;;
esac

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

REPORT_DIR="$ROOT/security-reports"
mkdir -p "$REPORT_DIR"
chmod 700 "$REPORT_DIR"

# The node image is pinned in compose.yaml and verified in internal/hardening
# (node:24-alpine@sha256:deb5...). It is used only for offline lockfile inventory.
NODE_IMAGE_REF="node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f"
GO_METHOD="go list -m -e all (GOPROXY=off; offline module cache)"
WEB_METHOD="npm ls --all --json --package-lock-only (lockfile-only; read-only web mount; --network none)"
IMAGE_METHOD="offline repo pinned-image reference scan"
PIN_METHOD="scripts/verify-image-pins.sh hardening pin tests"

INVENTORY_FAILED=0
GO_STATUS="failed"
GO_RC=1
GO_COMMAND=""
WEB_STATUS="failed"
WEB_RC=1
WEB_COMMAND=""
IMAGE_STATUS="failed"
IMAGE_RC=1
PIN_STATUS="failed"
PIN_RC=1

# ---------------------------------------------------------------------------
# 1) Go module inventory
# ---------------------------------------------------------------------------
if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  GO_COMMAND="docker run --rm --network none -v <repo>:/src -w /src -e CGO_ENABLED=0 -e GOPROXY=off -v ${PWNIX_GOTOOL_MOD_VOLUME:-rt-research-go-mod}:/go/pkg/mod -v ${PWNIX_GOTOOL_BUILD_VOLUME:-rt-research-go-build}:/root/.cache/go-build ${PWNIX_GOTOOL_IMAGE} sh -c 'go list -m -e all'"
  GO_MOD_VOLUME="${PWNIX_GOTOOL_MOD_VOLUME:-rt-research-go-mod}"
  GO_BUILD_VOLUME="${PWNIX_GOTOOL_BUILD_VOLUME:-rt-research-go-build}"
  if docker run --rm --network none \
      -v "$ROOT:/src" -w /src \
      -e CGO_ENABLED=0 -e GOPROXY=off \
      -v "${GO_MOD_VOLUME}:/go/pkg/mod" \
      -v "${GO_BUILD_VOLUME}:/root/.cache/go-build" \
      "$PWNIX_GOTOOL_IMAGE" \
      sh -c 'go list -m -e all' \
      >"$REPORT_DIR/go-modules.txt" 2>"$REPORT_DIR/go-modules.stderr.log"; then
    GO_STATUS="ok"
    GO_RC=0
  else
    GO_RC=$?
    INVENTORY_FAILED=1
  fi
else
  GO_COMMAND="docker compose run --rm -e GOPROXY=off gotool sh -c 'go list -m -e all'"
  if docker compose run --rm -e GOPROXY=off gotool sh -c 'go list -m -e all' \
      >"$REPORT_DIR/go-modules.txt" 2>"$REPORT_DIR/go-modules.stderr.log"; then
    GO_STATUS="ok"
    GO_RC=0
  else
    GO_RC=$?
    INVENTORY_FAILED=1
  fi
fi

# ---------------------------------------------------------------------------
# 2) Web dependency inventory
# ---------------------------------------------------------------------------
WEB_COMMAND="docker run --rm --network none -v <repo>/web:/src/web:ro -w /src/web -e HOME=/tmp -e npm_config_cache=/tmp/npm-cache $NODE_IMAGE_REF sh -c 'npm ls --all --json --package-lock-only'"
if docker run --rm --network none \
    -v "$ROOT/web:/src/web:ro" \
    -w /src/web \
    -e HOME=/tmp \
    -e npm_config_cache=/tmp/npm-cache \
    "$NODE_IMAGE_REF" \
    sh -c 'npm ls --all --json --package-lock-only' \
    >"$REPORT_DIR/npm-ls.json" 2>"$REPORT_DIR/npm-ls.stderr.log"; then
  WEB_STATUS="ok"
  WEB_RC=0
else
  WEB_RC=$?
  INVENTORY_FAILED=1
fi
WEB_PROBLEMS="false"
if grep -q '"problems"' "$REPORT_DIR/npm-ls.json"; then
  WEB_PROBLEMS="true"
fi

# ---------------------------------------------------------------------------
# 3) Offline pinned image reference inventory (refs + digests)
# ---------------------------------------------------------------------------
extract_refs_from_list() {
  local pattern="$1"
  local file_list="$2"
  local dest="$3"
  local tmp
  tmp="$(mktemp "${TMPDIR:-/tmp}/pwnix-scan-refs.XXXXXX")"
  : > "$tmp"
  local f
  while IFS= read -r f; do
    if [ -n "$f" ] && [ -f "$f" ]; then
      if grep -Eo "$pattern" "$f" >> "$tmp"; then
        :
      fi
    fi
  done < "$file_list"
  sort -u "$tmp" > "$dest"
  rm -f "$tmp"
}

generate_image_inventory() {
  local file_list="$REPORT_DIR/.image-files.tmp"
  local refs_tmp="$REPORT_DIR/.refs.tmp"
  local local_tmp="$REPORT_DIR/.locals.tmp"
  : > "$file_list"
  local scan_fail=0
  if ! find docker -type f \( -name 'Dockerfile' -o -name '*.Dockerfile' \) >> "$file_list"; then
    scan_fail=1
  fi
  if [ -f compose.yaml ]; then
    printf '%s\n' compose.yaml >> "$file_list"
  fi
  if ! find internal/sandbox internal/runtime -maxdepth 1 -type f -name '*.go' ! -name '*_test.go' >> "$file_list"; then
    scan_fail=1
  fi
  if ! find scripts -maxdepth 1 -type f -name '*.sh' >> "$file_list"; then
    scan_fail=1
  fi
  extract_refs_from_list '[A-Za-z0-9][A-Za-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}' "$file_list" "$refs_tmp"
  extract_refs_from_list '(pwnix-[a-z0-9-]+|rtguard|rtnet):local' "$file_list" "$local_tmp"
  {
    printf '%s\n' "# Offline pinned external image reference inventory (repo scan)"
    cat "$refs_tmp"
    printf '%s\n' "# Local canonical tool/service tags"
    cat "$local_tmp"
  } > "$REPORT_DIR/images.txt"
  rm -f "$file_list" "$refs_tmp" "$local_tmp"
  return "$scan_fail"
}

if generate_image_inventory; then
  IMAGE_STATUS="ok"
  IMAGE_RC=0
else
  IMAGE_RC=$?
  IMAGE_STATUS="failed"
  INVENTORY_FAILED=1
fi

# ---------------------------------------------------------------------------
# 4) Image pin verification
# ---------------------------------------------------------------------------
PIN_TMP_OUT="$(mktemp "${TMPDIR:-/tmp}/pwnix-verify-pins.XXXXXX")"
if ./scripts/verify-image-pins.sh \
    >"$PIN_TMP_OUT" 2>"$REPORT_DIR/verify-image-pins.stderr.log"; then
  PIN_STATUS="ok"
  PIN_RC=0
else
  PIN_RC=$?
  PIN_STATUS="failed"
  INVENTORY_FAILED=1
fi
while IFS= read -r line; do
  printf '%s\n' "${line//"$ROOT"/<repo>}"
done <"$PIN_TMP_OUT" >"$REPORT_DIR/verify-image-pins.txt"
rm -f "$PIN_TMP_OUT"

# ---------------------------------------------------------------------------
# 5) Optional gated vulnerability scan (never claims zero when skipped)
# ---------------------------------------------------------------------------
VULN_STATUS="skipped"
VULN_REASON="not_requested"
VULN_RESIDUAL="No vulnerability-database scan requested; dependency and image inventories only; unpatched CVEs remain unassessed."
if [ "$MODE" = "vuln" ]; then
  if [ "${PWNIX_ENABLE_VULN_SCAN:-}" != "1" ]; then
    VULN_REASON="opt_in_env_not_set: set PWNIX_ENABLE_VULN_SCAN=1 explicitly to opt in to network-dependent vulnerability scanning"
    VULN_RESIDUAL="Vulnerability scan skipped; no zero-vulnerability claim; dependency and container CVEs remain unassessed."
  else
    # No digest-pinned scanner service exists in compose profile scan or in the
    # Task 1 pin manifest, and the mandatory Tor-only egress policy has no
    # Tor-routed vulnerability DB fetch path; fail closed rather than dialing
    # the Internet directly or faking a digest/result.
    VULN_REASON="scanner_unavailable: no digest-pinned scan profile service in compose.yaml/pin manifest and no Tor-routed vulnerability DB fetch path; network-dependent scan not started"
    VULN_RESIDUAL="Vulnerability scan skipped; dependencies and container images were not assessed against a vulnerability database; residual CVE risk remains; no zero-vulnerability claim."
  fi
fi

GENERATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$INVENTORY_FAILED" -ne 0 ]; then
  INVENTORY_FAILED_JSON="true"
else
  INVENTORY_FAILED_JSON="false"
fi

cat > "$REPORT_DIR/summary.json" <<EOF
{
  "generated_at": "$GENERATED_AT",
  "mode": "$MODE",
  "inventory_method": {
    "summary": "offline dependency, image-reference and pin inventory; no network-dependent CVE scan",
    "go_modules": "$GO_METHOD",
    "web_packages": "$WEB_METHOD",
    "pinned_images": "$IMAGE_METHOD",
    "image_pin_verification": "$PIN_METHOD"
  },
  "inventory_failed": $INVENTORY_FAILED_JSON,
  "inventory": {
    "go_modules": {
      "status": "$GO_STATUS",
      "exit_code": $GO_RC,
      "command": "$GO_COMMAND",
      "report": "security-reports/go-modules.txt",
      "stderr": "security-reports/go-modules.stderr.log"
    },
    "web_packages": {
      "status": "$WEB_STATUS",
      "exit_code": $WEB_RC,
      "command": "$WEB_COMMAND",
      "report": "security-reports/npm-ls.json",
      "stderr": "security-reports/npm-ls.stderr.log",
      "problems_detected": $WEB_PROBLEMS
    },
    "pinned_images": {
      "status": "$IMAGE_STATUS",
      "exit_code": $IMAGE_RC,
      "report": "security-reports/images.txt"
    },
    "image_pin_verification": {
      "status": "$PIN_STATUS",
      "exit_code": $PIN_RC,
      "report": "security-reports/verify-image-pins.txt",
      "stderr": "security-reports/verify-image-pins.stderr.log"
    }
  },
  "vuln_scan": {
    "status": "$VULN_STATUS",
    "reason": "$VULN_REASON",
    "residual_risk": "$VULN_RESIDUAL",
    "findings": null
  }
}
EOF
chmod 600 "$REPORT_DIR"/*

echo "[security-scan] repo: $ROOT"
echo "[security-scan] reports: $REPORT_DIR"
echo "[security-scan] inventory go_modules: $GO_STATUS (exit $GO_RC) -> security-reports/go-modules.txt"
echo "[security-scan] inventory web_packages: $WEB_STATUS (exit $WEB_RC) -> security-reports/npm-ls.json"
echo "[security-scan] inventory pinned_images: $IMAGE_STATUS (exit $IMAGE_RC) -> security-reports/images.txt"
echo "[security-scan] inventory image_pin_verification: $PIN_STATUS (exit $PIN_RC) -> security-reports/verify-image-pins.txt"
echo "[security-scan] vuln_scan: $VULN_STATUS ($VULN_REASON)"
if [ "$INVENTORY_FAILED" -ne 0 ]; then
  echo "[security-scan] inventory_failed=true"
  echo "[security-scan] FAIL: one or more inventory commands failed; see security-reports/summary.json" >&2
  exit 1
fi
echo "[security-scan] inventory_failed=false"
echo "[security-scan] PASS: offline security inventory complete; optional vulnerability scan status: $VULN_STATUS"

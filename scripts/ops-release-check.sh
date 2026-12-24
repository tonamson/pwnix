#!/usr/bin/env bash
# Release readiness gate wrapper (Docker-only). Runs `cmd/pwnixops release-check`
# inside the gotool container and prints a sanitized report (booleans, counts
# and check names only; no secrets or target evidence). Checks the tool cannot
# evaluate in-process are reported as skipped with a reason; they are never
# faked clean. Exit codes mirror the CLI: 0 ok, 2 usage/config, 3 gate failure.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — release check

Usage: scripts/ops-release-check.sh [--mode local|production] [--version V]
         [--commit C] [--scan-report PATH] [--sbom PATH] [--allowlist PATH]
         [--allow-missing-scan] [--json] [--help]

Runs cmd/pwnixops release-check inside the gotool container. --mode sets
PWNIX_DEPLOYMENT_MODE for config loading; all other flags are passed to the CLI.
Exit codes: 0 ok, 2 usage/config, 3 gate failure/environment.
EOF
}

MODE=""
JSON=0
cli_args=(release-check)
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --mode)
      [ "$#" -ge 2 ] || { echo "[ops-release-check] ERROR: --mode requires a value" >&2; exit 2; }
      MODE="$2"; shift 2 ;;
    --mode=*) MODE="${1#--mode=}"; shift ;;
    --json) JSON=1; cli_args+=(--json); shift ;;
    --allow-missing-scan) cli_args+=(--allow-missing-scan); shift ;;
    --version|--commit|--scan-report|--sbom|--allowlist)
      [ "$#" -ge 2 ] || { echo "[ops-release-check] ERROR: $1 requires a value" >&2; exit 2; }
      cli_args+=("$1" "$2"); shift 2 ;;
    *) echo "[ops-release-check] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-release-check] ERROR: docker CLI is required" >&2; exit 3
fi

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-release.$$"
cleanup() { rm -f "$bin"; }
trap cleanup EXIT
CGO_ENABLED=0 go build -o "$bin" ./cmd/pwnixops
set +e
"$bin" "$@"
rc=$?
set -e
exit "$rc"
'

OPS_PROJECT="${PWNIX_OPS_COMPOSE_PROJECT:-pwnix}"
mode_env=()
[ -n "$MODE" ] && mode_env=(-e "PWNIX_DEPLOYMENT_MODE=$MODE")
run_args=(-i -v "$ROOT:/src" -w /src -e CGO_ENABLED=0 "${mode_env[@]}")

if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-${OPS_PROJECT}_go-mod}"
  BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-${OPS_PROJECT}_go-build}"
  docker run --rm "${run_args[@]}" \
    -v "${MOD_VOL}:/go/pkg/mod" -v "${BUILD_VOL}:/root/.cache/go-build" \
    "$PWNIX_GOTOOL_IMAGE" \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
else
  docker compose -p "$OPS_PROJECT" run --rm --no-deps -T "${mode_env[@]}" \
    gotool \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
fi

#!/usr/bin/env bash
# Integrity/retention verification wrapper (Docker-only). Runs cmd/pwnixops
# verify-integrity (PRAGMA integrity/foreign-key, schema, event chain,
# artifact/blob/evidence hashes) and verify-retention (dry-run reference-safe
# retention plan) inside the gotool container against the live data directory
# (bind-mounted read-only; neither command mutates data). Prints sanitized JSON
# (counts and booleans only). Exits nonzero on any failure.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — data integrity / retention verification

Usage: scripts/ops-integrity.sh [--check integrity|retention|all] [--json] [--help]

Runs cmd/pwnixops verify-integrity / verify-retention inside the gotool
container against the live data directory (bind-mounted read-only). Neither
command mutates data. Exit codes: 0 ok, 2 usage/config, 3 verification failure.
EOF
}

CHECK="all"
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --check)
      [ "$#" -ge 2 ] || { echo "[ops-integrity] ERROR: --check requires a value" >&2; exit 2; }
      CHECK="$2"; shift 2 ;;
    --check=*) CHECK="${1#--check=}"; shift ;;
    --json) JSON=1; shift ;;
    *) echo "[ops-integrity] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$CHECK" in
  integrity|retention|all) ;;
  *) echo "[ops-integrity] ERROR: --check must be integrity|retention|all" >&2; exit 2 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-integrity] ERROR: docker CLI is required" >&2; exit 3
fi

resolve_host_data_dir() {
  local raw="${PWNIX_DATA_DIR:-}"
  if [ -z "$raw" ]; then
    local home="${HOME:-/root}"
    if [ ! -e "$home/.pwnix" ] && [ -d "$home/.rt-research" ]; then raw="$home/.rt-research"; else raw="$home/.pwnix"; fi
  else
    case "$raw" in /*) ;; *) raw="$ROOT/$raw" ;; esac
  fi
  printf '%s\n' "$raw"
}
HOST_DATA_DIR="$(resolve_host_data_dir)"
if [ ! -d "$HOST_DATA_DIR" ]; then
  echo "[ops-integrity] ERROR: data directory not found; start the stack first" >&2; exit 3
fi

json_flag=""
[ "$JSON" -eq 1 ] && json_flag="--json"

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-integrity.$$"
cleanup() { rm -f "$bin"; }
trap cleanup EXIT
CGO_ENABLED=0 go build -o "$bin" ./cmd/pwnixops
rc=0
check="$1"; jf="${2:-}"
if [ "$check" = "integrity" ] || [ "$check" = "all" ]; then
  "$bin" verify-integrity $jf || rc=$?
fi
if [ "$check" = "retention" ] || [ "$check" = "all" ]; then
  "$bin" verify-retention $jf || rc=$?
fi
exit "$rc"
'

OPS_PROJECT="${PWNIX_OPS_COMPOSE_PROJECT:-pwnix}"
run_args=(--network none -v "$ROOT:/src" -w /src -e CGO_ENABLED=0
  -e "PWNIX_DATA_DIR=/data" -v "$HOST_DATA_DIR:/data:ro")

if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-${OPS_PROJECT}_go-mod}"
  BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-${OPS_PROJECT}_go-build}"
  docker run --rm "${run_args[@]}" \
    -v "${MOD_VOL}:/go/pkg/mod" -v "${BUILD_VOL}:/root/.cache/go-build" \
    "$PWNIX_GOTOOL_IMAGE" \
    sh -c "$CONTAINER_SCRIPT" sh "$CHECK" "$json_flag"
else
  docker compose -p "$OPS_PROJECT" run --rm --no-deps -T \
    -e "PWNIX_DATA_DIR=/data" -v "$HOST_DATA_DIR:/data:ro" \
    gotool \
    sh -c "$CONTAINER_SCRIPT" sh "$CHECK" "$json_flag"
fi

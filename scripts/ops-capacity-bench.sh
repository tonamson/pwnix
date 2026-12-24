#!/usr/bin/env bash
# Capacity/load benchmark wrapper (Docker-only). Runs cmd/pwnixops capacity
# inside the gotool container. The benchmark seeds its own synthetic non-secret
# fixtures in a throwaway data directory; the live data directory is bind-mounted
# read-only and never written. Prints a sanitized report (measured latencies,
# throughput, resource footprint and reference-budget results) — never secrets.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — capacity benchmark

Usage: scripts/ops-capacity-bench.sh [--profile quick|full] [--json] [--help]

Runs cmd/pwnixops capacity inside the gotool container. The live data directory
is bind-mounted read-only; the benchmark uses its own synthetic fixtures.
Exit codes: 0 ok, 2 usage/config, 3 benchmark/environment failure.
EOF
}

PROFILE="quick"
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --profile)
      [ "$#" -ge 2 ] || { echo "[ops-capacity-bench] ERROR: --profile requires a value" >&2; exit 2; }
      PROFILE="$2"; shift 2 ;;
    --profile=*) PROFILE="${1#--profile=}"; shift ;;
    --json) JSON=1; shift ;;
    *) echo "[ops-capacity-bench] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$PROFILE" in
  quick|full) ;;
  *) echo "[ops-capacity-bench] ERROR: --profile must be quick or full" >&2; exit 2 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-capacity-bench] ERROR: docker CLI is required" >&2; exit 3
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
  echo "[ops-capacity-bench] ERROR: data directory not found; start the stack first" >&2; exit 3
fi

cli_args=(capacity --profile "$PROFILE")
[ "$JSON" -eq 1 ] && cli_args+=(--json)

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-capacity.$$"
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
run_args=(-i --network none
  -v "$ROOT:/src" -w /src -e CGO_ENABLED=0
  -e "PWNIX_DATA_DIR=/data"
  -v "$HOST_DATA_DIR:/data:ro")

if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-${OPS_PROJECT}_go-mod}"
  BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-${OPS_PROJECT}_go-build}"
  docker run --rm "${run_args[@]}" \
    -v "${MOD_VOL}:/go/pkg/mod" -v "${BUILD_VOL}:/root/.cache/go-build" \
    "$PWNIX_GOTOOL_IMAGE" \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
else
  docker compose -p "$OPS_PROJECT" run --rm --no-deps -T \
    -e "PWNIX_DATA_DIR=/data" -v "$HOST_DATA_DIR:/data:ro" \
    gotool \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
fi

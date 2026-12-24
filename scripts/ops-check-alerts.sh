#!/usr/bin/env bash
# Observability check wrapper (Docker-only). Runs cmd/pwnixops observability
# subcommands inside the gotool container: validate alert rules against the live
# Prometheus exposition, evaluate SLO objectives against a point-in-time
# snapshot, and verify log rotation. The live data directory is bind-mounted
# read-only for `slo`/`logs` and is never modified. Output is sanitized (counts
# and booleans only; no paths, secrets or log contents).
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — observability checks

Usage: scripts/ops-check-alerts.sh [--check alerts|slo|logs] [--json] [--help]

Runs cmd/pwnixops inside the gotool container:
  alerts  validate alert rules reference only live exposition metrics (no data dir)
  slo     evaluate SLO objectives from a point-in-time operational snapshot
  logs    verify log rotation (active log present, no oversize files)

The live data directory (PWNIX_DATA_DIR, default ~/.pwnix) is bind-mounted
read-only for slo/logs. Exit codes: 0 ok/pass, 2 usage/config, 3 failure.
EOF
}

CHECK="alerts"
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --check)
      [ "$#" -ge 2 ] || { echo "[ops-check-alerts] ERROR: --check requires a value" >&2; exit 2; }
      CHECK="$2"; shift 2 ;;
    --check=*) CHECK="${1#--check=}"; shift ;;
    --json) JSON=1; shift ;;
    *) echo "[ops-check-alerts] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$CHECK" in
  alerts) cli_args=(alerts check) ;;
  slo)    cli_args=(slo check) ;;
  logs)   cli_args=(logs verify) ;;
  *) echo "[ops-check-alerts] ERROR: --check must be alerts|slo|logs" >&2; exit 2 ;;
esac
[ "$JSON" -eq 1 ] && cli_args+=(--json)

if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-check-alerts] ERROR: docker CLI is required" >&2; exit 3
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

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-obs.$$"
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
run_args=(--network none -v "$ROOT:/src" -w /src -e CGO_ENABLED=0)

# alerts needs no data dir; slo/logs mount it read-only.
if [ "$CHECK" != "alerts" ]; then
  HOST_DATA_DIR="$(resolve_host_data_dir)"
  if [ ! -d "$HOST_DATA_DIR" ]; then
    echo "[ops-check-alerts] ERROR: data directory not found; start the stack first" >&2; exit 3
  fi
  run_args+=(-e "PWNIX_DATA_DIR=/data" -v "$HOST_DATA_DIR:/data:ro")
fi

if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-${OPS_PROJECT}_go-mod}"
  BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-${OPS_PROJECT}_go-build}"
  docker run --rm "${run_args[@]}" \
    -v "${MOD_VOL}:/go/pkg/mod" -v "${BUILD_VOL}:/root/.cache/go-build" \
    "$PWNIX_GOTOOL_IMAGE" \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
else
  compose_args=(-p "$OPS_PROJECT" run --rm --no-deps -T)
  [ "$CHECK" != "alerts" ] && compose_args+=(-e "PWNIX_DATA_DIR=/data" -v "$(resolve_host_data_dir):/data:ro")
  docker compose "${compose_args[@]}" gotool \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
fi

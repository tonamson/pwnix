#!/usr/bin/env bash
# Disaster-recovery drill wrapper (Docker-only). Runs cmd/pwnixops dr-drill: it
# creates a U6 archive from the data directory, restores it to a throwaway
# location inside the container and verifies schema, event chain, artifact
# hashes, vault decryption, U7 blobs, ATEC evidence and retention. It is
# non-destructive: it never stops the stack or moves the live volume. The full
# stop/volume-move/restore/start/readiness cycle is an operator-gated runbook
# in docs/guides/disaster-recovery.md, to be run against a DISPOSABLE compose
# project (COMPOSE_PROJECT_NAME), never the production project. --confirm is
# required. The passphrase is read from a strict-permission file on stdin.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — disaster-recovery drill

Usage: scripts/ops-dr.sh --confirm --passphrase-file <path> [--json] [--help]

Runs cmd/pwnixops dr-drill inside the gotool container. Non-destructive: the
archive is restored and verified in a throwaway directory; the live volume is
never moved. The destructive stop/volume-move/start cycle is documented in
docs/guides/disaster-recovery.md and must use a disposable COMPOSE_PROJECT_NAME.
--confirm is required. Exit codes: 0 ok, 2 usage/config, 3 drill failure.
EOF
}

PASS_FILE=""
JSON=0
CONFIRM=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --confirm) CONFIRM=1; shift ;;
    --passphrase-file)
      [ "$#" -ge 2 ] || { echo "[ops-dr] ERROR: --passphrase-file requires a value" >&2; exit 2; }
      PASS_FILE="$2"; shift 2 ;;
    --passphrase-file=*) PASS_FILE="${1#--passphrase-file=}"; shift ;;
    --json) JSON=1; shift ;;
    *) echo "[ops-dr] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ "$CONFIRM" -eq 1 ] || { echo "[ops-dr] ERROR: --confirm is required" >&2; exit 2; }
[ -n "$PASS_FILE" ] || { echo "[ops-dr] ERROR: --passphrase-file is required" >&2; exit 2; }
if [ ! -f "$PASS_FILE" ] || [ -L "$PASS_FILE" ]; then
  echo "[ops-dr] ERROR: passphrase file must be a regular file" >&2; exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-dr] ERROR: docker CLI is required" >&2; exit 3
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
  echo "[ops-dr] ERROR: data directory not found; start a disposable stack first" >&2; exit 3
fi

cli_args=(dr-drill --confirm --passphrase-stdin)
[ "$JSON" -eq 1 ] && cli_args+=(--json)

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-dr.$$"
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
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}" < "$PASS_FILE"
else
  docker compose -p "$OPS_PROJECT" run --rm --no-deps -T \
    -e "PWNIX_DATA_DIR=/data" -v "$HOST_DATA_DIR:/data:ro" \
    gotool \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}" < "$PASS_FILE"
fi

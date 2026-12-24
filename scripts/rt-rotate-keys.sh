#!/usr/bin/env bash
# Master-key rotation wrapper (Docker-only). Runs cmd/pwnixops rekey: it
# re-encrypts every registered sealed DB column, every trajectory/dataset blob
# and every ATEC evidence artifact under the data directory, then swaps the
# live master key as the final step. It fails closed if any sealed-looking
# column is unregistered.
#
# SAFETY: run ONLY with services stopped and a FRESH backup taken first
# (scripts/pwnix-docker.sh backup). The data directory is mounted read-write.
# On any failure the old key is still live and new-key data may be unreadable;
# restore the pre-rotation backup. --confirm is required; use --dry-run to
# preview counts without writing. No key material is printed.
#
# Token rotation is handled separately by scripts/pwnix-docker.sh rotate-token
# (U6); this script rotates the master key only.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — master-key rotation

Usage: scripts/rt-rotate-keys.sh --master-key (--dry-run | --confirm) [--json] [--help]

Runs cmd/pwnixops rekey inside the gotool container, re-encrypting all sealed
secrets, blobs and ATEC evidence to a new master key, then swapping the live
key. Run with services STOPPED and a FRESH backup. The data directory is
mounted read-write. --confirm is required to write; --dry-run previews counts.
Exit codes: 0 ok, 2 usage/config, 3 rekey failure.
EOF
}

MASTER_KEY=0
CONFIRM=0
DRY_RUN=0
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --master-key) MASTER_KEY=1; shift ;;
    --confirm) CONFIRM=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --json) JSON=1; shift ;;
    *) echo "[rt-rotate-keys] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ "$MASTER_KEY" -eq 1 ] || { echo "[rt-rotate-keys] ERROR: --master-key is required" >&2; exit 2; }
if [ "$DRY_RUN" -eq 0 ] && [ "$CONFIRM" -eq 0 ]; then
  echo "[rt-rotate-keys] ERROR: --confirm is required (or --dry-run to preview)" >&2; exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "[rt-rotate-keys] ERROR: docker CLI is required" >&2; exit 3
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
  echo "[rt-rotate-keys] ERROR: data directory not found" >&2; exit 3
fi

cli_args=(rekey)
if [ "$DRY_RUN" -eq 1 ]; then
  cli_args+=(--dry-run)
else
  cli_args+=(--confirm --new-key-file /data/master.key.new)
fi
[ "$JSON" -eq 1 ] && cli_args+=(--json)

# Read-write for a real rotation; read-only for a dry run.
DATA_MOUNT="$HOST_DATA_DIR:/data"
[ "$DRY_RUN" -eq 1 ] && DATA_MOUNT="$DATA_MOUNT:ro"

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-rekey.$$"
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
run_args=(--network none
  -v "$ROOT:/src" -w /src -e CGO_ENABLED=0
  -e "PWNIX_DATA_DIR=/data"
  -v "$DATA_MOUNT")

if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-${OPS_PROJECT}_go-mod}"
  BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-${OPS_PROJECT}_go-build}"
  docker run --rm "${run_args[@]}" \
    -v "${MOD_VOL}:/go/pkg/mod" -v "${BUILD_VOL}:/root/.cache/go-build" \
    "$PWNIX_GOTOOL_IMAGE" \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
else
  docker compose -p "$OPS_PROJECT" run --rm --no-deps -T \
    -e "PWNIX_DATA_DIR=/data" -v "$DATA_MOUNT" \
    gotool \
    sh -c "$CONTAINER_SCRIPT" sh "${cli_args[@]}"
fi

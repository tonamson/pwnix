#!/usr/bin/env bash
# Backup drill wrapper (Docker-only). Creates a U6 archive from the live data
# directory (mounted read-only), verifies it, restores it to a throwaway
# directory inside the container and checks schema, event chain, artifact
# hashes, vault/provider decryption, U7 dataset blobs, ATEC evidence ciphertext
# and a retention dry-run. The passphrase is read from a strict-permission file
# and streamed on stdin — never argv or the environment. The live data
# directory is never modified. Prints a sanitized JSON report (counts and
# booleans only; no paths, secrets or raw evidence).
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — backup drill

Usage: scripts/ops-backup-drill.sh --passphrase-file <path> [--json] [--help]

Runs cmd/pwnixops backup-drill inside the gotool container against the live
data directory (bind-mounted read-only). The passphrase file must be a regular
file with mode 600/400; its bytes are piped on stdin and never printed.
Exit codes: 0 ok, 2 usage/config, 3 drill failure/environment.
EOF
}

PASS_FILE=""
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --passphrase-file)
      [ "$#" -ge 2 ] || { echo "[ops-backup-drill] ERROR: --passphrase-file requires a value" >&2; exit 2; }
      PASS_FILE="$2"; shift 2 ;;
    --passphrase-file=*) PASS_FILE="${1#--passphrase-file=}"; shift ;;
    --json) JSON=1; shift ;;
    *) echo "[ops-backup-drill] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$PASS_FILE" ] || { echo "[ops-backup-drill] ERROR: --passphrase-file is required" >&2; exit 2; }
if [ ! -f "$PASS_FILE" ] || [ -L "$PASS_FILE" ]; then
  echo "[ops-backup-drill] ERROR: passphrase file must be a regular file" >&2; exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-backup-drill] ERROR: docker CLI is required" >&2; exit 3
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
  echo "[ops-backup-drill] ERROR: data directory not found; start the stack first" >&2; exit 3
fi

cli_args=(backup-drill --passphrase-stdin)
[ "$JSON" -eq 1 ] && cli_args+=(--json)

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-drill.$$"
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

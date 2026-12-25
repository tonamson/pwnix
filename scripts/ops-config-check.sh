#!/usr/bin/env bash
# Production config validation wrapper (Docker-only). Forwards only the
# non-secret configuration variables required for validation, mounts the host
# data directory read-only at its host path when it exists, builds a temporary
# pwnixops binary to preserve exit codes, and never reads/prints operator
# secrets.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — config validation

Usage: scripts/ops-config-check.sh --mode local|production [--json] [--help]

Validates Pwnix configuration from the environment without starting services.
Exit codes: 0 valid, 2 invalid configuration/usage, 3 environment/path failure.
Runs cmd/pwnixops config-check inside the digest-pinned gotool container with
only explicit non-secret config variables forwarded and the host data dir
mounted read-only at its host path when present. Never prints operator secrets,
tokens, master key material or paths.
EOF
}

MODE=""
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --mode)
      [ "$#" -ge 2 ] || { echo "[ops-config-check] ERROR: --mode requires a value" >&2; exit 2; }
      MODE="$2"
      shift 2
      ;;
    --mode=*)
      MODE="${1#--mode=}"
      shift
      ;;
    --json)
      JSON=1
      shift
      ;;
    *)
      echo "[ops-config-check] ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$MODE" in
  local|production) ;;
  "")
    echo "[ops-config-check] ERROR: --mode local|production is required" >&2
    exit 2
    ;;
  *)
    echo "[ops-config-check] ERROR: invalid mode: $MODE (use local|production)" >&2
    exit 2
    ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-config-check] ERROR: docker CLI is required" >&2
  exit 3
fi

# Resolve the host data directory exactly like config.DefaultDataDir/Load:
# explicit PWNIX_DATA_DIR (resolved relative to repo root, matching the script
# cwd), otherwise ~/.pwnix (with legacy ~/.rt-research fallback).
resolve_host_data_dir() {
  local raw="${PWNIX_DATA_DIR:-}"
  if [ -z "$raw" ]; then
    local home="${HOME:-/root}"
    if [ ! -e "$home/.pwnix" ] && [ -d "$home/.rt-research" ]; then
      raw="$home/.rt-research"
    else
      raw="$home/.pwnix"
    fi
  else
    case "$raw" in
      /*) ;;
      *) raw="$ROOT/$raw" ;;
    esac
  fi
  printf '%s\n' "$raw"
}

HOST_DATA_DIR="$(resolve_host_data_dir)"
export PWNIX_DATA_DIR="$HOST_DATA_DIR"

# Explicit allowlist: only configuration/validation vars, never credentials,
# tokens, passphrases, chat IDs or provider/API secrets.
CONFIG_ENV_VARS=(
  PWNIX_DEPLOYMENT_MODE
  PWNIX_SINGLE_OPERATOR_ACK
  PWNIX_TLS_TERMINATED
  PWNIX_HTTP_ADDR
  PWNIX_LOG_LEVEL
  PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS
  PWNIX_DATA_DIR
  PWNIX_LOG_DIR
  PWNIX_READY_PATH
  PWNIX_SHUTDOWN_TIMEOUT
  PWNIX_HTTP_SHUTDOWN_TIMEOUT
  PWNIX_LOG_MAX_MB
  PWNIX_LOG_MAX_FILES
  PWNIX_ENV
  PWNIX_TEST_MODE
  PWNIX_PUBLIC_BASE_URL
  PWNIX_TELEGRAM_API_BASE
  PWNIX_ATOMIC_DIR
  PWNIX_KB_PACKS_DIR
  PWNIX_DATASET_DIR
  PWNIX_TRAJECTORY_BLOB_DIR
  PWNIX_QEMU_IMAGE_DIR
  PWNIX_QEMU_RUNNER_IMAGE
  PWNIX_QEMU_DATA_VOLUME
  PWNIX_LAB_WINE_IMAGE
  PWNIX_LAB_QEMU_IMAGE
  PWNIX_LAB_RECONCILE_SECONDS
  PWNIX_CVE_WATCH_TICK_SECONDS
  PWNIX_CURATOR_TICK_SECONDS
  PWNIX_RETENTION_TICK_SECONDS
  PWNIX_TRACE_CAPTURE
  PWNIX_MAX_CONCURRENT_NODES
  PWNIX_SESSION_TTL
  PWNIX_SERVICE_TTL
  PWNIX_SERVICE_HEALTH_INTERVAL
  PWNIX_RECONCILE_INTERVAL
  PWNIX_MIN_LAB_REPLAYS
  PWNIX_REPORT_TIMEOUT
  PWNIX_POC_REPLAY_TIMEOUT
  PWNIX_TRACE_MAX_BLOB_BYTES
  PWNIX_TRACE_SAMPLE_RATE
)

env_args=()
for var in "${CONFIG_ENV_VARS[@]}"; do
  if [ -n "${!var+x}" ]; then
    env_args+=(-e "$var=${!var}")
  fi
done
# Tell the CLI that existing directories are bind-mounted read-only, so it
# inspects modes/secret files without creating host probe files.
env_args+=(-e "PWNIX_OPS_CONFIG_CHECK_RO=1")

mount_args=()
if [ -L "$HOST_DATA_DIR" ]; then
  # Mount the symlink parent read-only so Lstat sees the symlink rather than
  # a resolved bind-mount target. Never mount / or HOME over the container.
  parent_dir="$(dirname "$HOST_DATA_DIR")"
  if [ "$parent_dir" != "/" ] && [ "$parent_dir" != "${HOME:-/root}" ] && [ -d "$parent_dir" ]; then
    mount_args+=(-v "$parent_dir:$parent_dir:ro")
  fi
elif [ -e "$HOST_DATA_DIR" ]; then
  mount_args+=(-v "$HOST_DATA_DIR:$HOST_DATA_DIR:ro")
fi

mode_args=(--mode "$MODE")
if [ "$JSON" -eq 1 ]; then
  mode_args+=(--json)
fi

# Build a temp binary inside the container and execute it directly so child
# exit codes 0/2/3 are preserved (go run collapses failures to exit 1).
CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-config-check.$$"
cleanup() { rm -f "$bin"; }
trap cleanup EXIT
CGO_ENABLED=0 go build -o "$bin" -buildvcs=false ./cmd/pwnixops
set +e
"$bin" config-check "$@"
rc=$?
set -e
exit "$rc"
'

OPS_PROJECT="${PWNIX_OPS_COMPOSE_PROJECT:-pwnix}"

if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-${OPS_PROJECT}_go-mod}"
  BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-${OPS_PROJECT}_go-build}"
  docker run --rm --network none \
    -v "$ROOT:/src" \
    -w /src \
    -e CGO_ENABLED=0 \
    -v "${MOD_VOL}:/go/pkg/mod" \
    -v "${BUILD_VOL}:/root/.cache/go-build" \
    ${mount_args[@]+"${mount_args[@]}"} \
    ${env_args[@]+"${env_args[@]}"} \
    "$PWNIX_GOTOOL_IMAGE" \
    sh -c "$CONTAINER_SCRIPT" sh "${mode_args[@]}"
else
  # Pin the dev-only gotool compose project like pwnix-docker.sh so running
  # from a worktree does not create duplicate images/volumes/networks.
  docker compose -p "$OPS_PROJECT" run --rm --no-deps \
    ${mount_args[@]+"${mount_args[@]}"} \
    ${env_args[@]+"${env_args[@]}"} \
    gotool \
    sh -c "$CONTAINER_SCRIPT" sh "${mode_args[@]}"
fi

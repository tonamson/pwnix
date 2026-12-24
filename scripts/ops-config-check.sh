#!/usr/bin/env bash
# Production config validation wrapper (Docker-only). Never reads or prints
# operator secrets; delegates to cmd/pwnixops config-check.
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
Runs cmd/pwnixops config-check inside the digest-pinned gotool container.
Never prints operator secrets, tokens, master key material or paths.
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

cmd=(go run ./cmd/pwnixops config-check --mode "$MODE")
if [ "$JSON" -eq 1 ]; then
  cmd+=(--json)
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-config-check] ERROR: docker CLI is required" >&2
  exit 3
fi

if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-rt-research-go-mod}"
  BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-rt-research-go-build}"
  docker run --rm --network none \
    -v "$ROOT:/src" \
    -w /src \
    -e CGO_ENABLED=0 \
    -v "${MOD_VOL}:/go/pkg/mod" \
    -v "${BUILD_VOL}:/root/.cache/go-build" \
    "$PWNIX_GOTOOL_IMAGE" \
    "${cmd[@]}"
else
  # Pin the dev-only gotool compose project like pwnix-docker.sh so running
  # from a worktree does not create duplicate images/volumes/networks.
  OPS_PROJECT="${PWNIX_OPS_COMPOSE_PROJECT:-pwnix}"
  docker compose -p "$OPS_PROJECT" run --rm --no-deps gotool "${cmd[@]}"
fi

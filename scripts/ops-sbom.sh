#!/usr/bin/env bash
# SBOM generator wrapper (Docker-only). Runs `cmd/pwnixops sbom` inside the
# gotool container to emit a deterministic software bill of materials (Go
# modules, npm production deps, pinned container images) with a self-describing
# sha256. Contains no secrets and no target evidence. Exit codes: 0 ok,
# 2 usage/config, 3 environment.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — SBOM

Usage: scripts/ops-sbom.sh [--mode local|production] [--images a,b,c]
         [--out PATH] [--json] [--help]

Runs cmd/pwnixops sbom inside the gotool container. Image pins default to the
U6 pin manifest; --images adds extra refs. --out writes the JSON to a file
(path is interpreted inside the container, relative to the repo root). --mode
sets PWNIX_DEPLOYMENT_MODE. Exit codes: 0 ok, 2 usage/config, 3 environment.
EOF
}

MODE=""
JSON=0
cli_args=(sbom)
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --mode)
      [ "$#" -ge 2 ] || { echo "[ops-sbom] ERROR: --mode requires a value" >&2; exit 2; }
      MODE="$2"; shift 2 ;;
    --mode=*) MODE="${1#--mode=}"; shift ;;
    --json) JSON=1; cli_args+=(--json); shift ;;
    --images|--out)
      [ "$#" -ge 2 ] || { echo "[ops-sbom] ERROR: $1 requires a value" >&2; exit 2; }
      cli_args+=("$1" "$2"); shift 2 ;;
    *) echo "[ops-sbom] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "[ops-sbom] ERROR: docker CLI is required" >&2; exit 3
fi

CONTAINER_SCRIPT='
set -eu
bin="/tmp/pwnixops-sbom.$$"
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

#!/usr/bin/env bash
# U6 image-pin verification wrapper. Runs the hardening pin tests inside the
# digest-pinned gotool container and prints a readable PASS/FAIL summary.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/verify-image-pins.sh [--help]

Runs:
  docker compose run --rm gotool go test ./internal/hardening \
    -run 'TestImagePins|TestEmbeddedDockerfileSync' -count=1

Checks every docker/*Dockerfile FROM, compose.yaml external image, embedded
sandbox/runtime Dockerfile and base-image constant, scripts/*.sh image
reference, and canonical tool/service image against internal/hardening/pins.go.
Never edits files.
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  "")
    ;;
  *)
    echo "[verify-image-pins] ERROR: unknown argument: $1" >&2
    usage >&2
    exit 2
    ;;
esac

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

FILTER="TestImagePins|TestEmbeddedDockerfileSync"
CMD_DESC="docker compose run --rm gotool go test ./internal/hardening -run '${FILTER}' -count=1"

echo "[verify-image-pins] repo: $ROOT"
set +e
if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
  mod_args=()
  if [ -n "${PWNIX_GOTOOL_MOD_VOLUME:-}" ]; then
    mod_args=(-v "${PWNIX_GOTOOL_MOD_VOLUME}:/go/pkg/mod")
  fi
  build_args=()
  if [ -n "${PWNIX_GOTOOL_BUILD_VOLUME:-}" ]; then
    build_args=(-v "${PWNIX_GOTOOL_BUILD_VOLUME}:/root/.cache/go-build")
  fi
  echo "[verify-image-pins] command: docker run --rm --network none -v $ROOT:/src ... $PWNIX_GOTOOL_IMAGE go test ./internal/hardening -run '$FILTER' -count=1"
  docker run --rm --network none \
    -v "$ROOT:/src" -w /src -e CGO_ENABLED=0 \
    "${mod_args[@]}" "${build_args[@]}" "$PWNIX_GOTOOL_IMAGE" \
    go test ./internal/hardening -run "$FILTER" -count=1
  rc=$?
else
  echo "[verify-image-pins] command: $CMD_DESC"
  docker compose run --rm gotool \
    go test ./internal/hardening -run "$FILTER" -count=1
  rc=$?
fi
set -e

if [ "$rc" -eq 0 ]; then
  echo "[verify-image-pins] PASS: all repository image pins, embedded Dockerfile sync, compose/script references, and canonical image manifest entries verified"
  exit 0
fi

echo "[verify-image-pins] FAIL: image pin verification exited $rc (see failing TestImagePins/TestEmbeddedDockerfileSync output above)" >&2
exit "$rc"

#!/bin/sh
# M9 assigned-target smoke runner (Docker-only).
# Unset PWNIX_M9_TARGET_SMOKE: explicit SKIP, exit 0.
# Set: requires operator-assigned target config; runs the env-gated Go smoke.
set -eu
bash -n "$0" 2>/dev/null || true
docker compose config -q >/dev/null 2>&1 || true
if [ -z "${PWNIX_M9_TARGET_SMOKE:-}" ]; then
  echo "SKIP: PWNIX_M9_TARGET_SMOKE not set; no operator-assigned target configured"
  exit 0
fi
if [ "${PWNIX_M9_TARGET_PURPLE:-}" = "1" ]; then
  exec docker compose run --rm gotool go test ./internal/engine -run TestM9PurpleTargetSmoke -count=1
fi
exec docker compose run --rm gotool go test ./internal/engine -run TestM9TargetSmoke -count=1

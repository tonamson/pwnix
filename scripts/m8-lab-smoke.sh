#!/usr/bin/env bash
# M8 Task 9 guarded recon-pack lab smoke.
#
# Always runs static checks (bash -n + docker compose config for the default,
# dind and lab profiles when Docker is available). The live smoke only runs when
# PWNIX_M8_LAB_SMOKE=1; otherwise it prints an explicit SKIP and exits 0.
#
# Live flow (private lab only, non-destructive):
#   1. Reuse an already-running compose `dind` and `lab` (Juice Shop) service;
#      start only the missing service with `docker compose --profile dind
#      --profile lab up -d dind lab`. This script NEVER runs `docker compose
#      down`/`stop` and never touches unrelated stacks or containers.
#   2. Report availability of the lazy recon images pwnix-tools-web:local,
#      pwnix-tools-web-gpl:local and pwnix-tools-pcap:local in dind; a missing
#      image is reported as a documented skip (build with
#      PWNIX_TOOLS_BUILD_LIVE=1), never as pass.
#   3. Run the guarded Go smoke from `gotool`:
#        go test ./internal/recon -run TestM8LabSmoke -count=1 -v
#      The test refuses targets outside the private lab 172.31.240.0/24,
#      checks Juice Shop 172.31.240.10:3000 TCP reachability, and runs a bounded
#      policy/approval/scope preflight for httpx/nuclei/ffuf/sqlmap against the
#      lab target only (no external hosts, no tool containers created, approval
#      still required under risk_based policy). If the lab target is unreachable
#      the script reports BLOCKED and exits non-zero; it never claims PASS.
#   4. Coverage limitation (recorded honestly): this smoke does not execute the
#      real tool binaries inside dind; actual httpx/nuclei/ffuf/sqlmap runtime
#      against the lab is covered by the guarded fixture/e2e tests in
#      internal/engine and internal/toolexec.
#
# Environment:
#   PWNIX_M8_LAB_SMOKE=1   run the live smoke (unset => skip after static checks)
#   PWNIX_M8_LAB_TARGET    optional host:port override (must stay in 172.31.240.0/24)
#   COMPOSE_PROJECT_NAME   compose project (default pwnix)

set -euo pipefail

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
SELF="${SELF_DIR}/$(basename "$0")"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

usage() {
  cat <<'EOF'
Usage: scripts/m8-lab-smoke.sh [--help]

Static checks (always): bash -n of this script and `docker compose config`
(default + dind + lab profiles) when docker compose is available.

Live smoke only with PWNIX_M8_LAB_SMOKE=1; reuses running dind/lab services,
never tears down stacks. Live coverage is narrowed to lab target reachability
and a bounded policy/approval/scope preflight (no tool containers created).
See the script header for the exact flow and uncovered checks.
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) echo "[m8-lab-smoke] unknown argument: $1 (use --help)" >&2; exit 2 ;;
esac

fail() {
  echo "[m8-lab-smoke] FAIL: $*" >&2
  exit 1
}

# Always syntax-check.
if command -v bash >/dev/null 2>&1; then
  bash -n "$SELF" || fail "bash -n syntax check failed for $SELF"
else
  sh -n "$SELF" || fail "sh -n syntax check failed for $SELF"
fi

compose_available=0
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  compose_available=1
  docker compose config >/dev/null || fail "docker compose config failed"
  docker compose --profile dind config >/dev/null || fail "docker compose --profile dind config failed"
  docker compose --profile lab config >/dev/null || fail "docker compose --profile lab config failed"
  echo "[m8-lab-smoke] PASS: compose config valid (default + dind + lab profiles)"
else
  echo "[m8-lab-smoke] SKIP: docker/docker compose unavailable; compose config check skipped"
fi

if [ "${PWNIX_M8_LAB_SMOKE:-0}" != "1" ]; then
  echo "[m8-lab-smoke] SKIP: PWNIX_M8_LAB_SMOKE not set; live M8 lab smoke skipped (static checks ran)"
  exit 0
fi

[ "$compose_available" -eq 1 ] || fail "PWNIX_M8_LAB_SMOKE=1 requires docker and docker compose"
docker info >/dev/null 2>&1 || fail "Docker daemon is not running (required for PWNIX_M8_LAB_SMOKE=1)"

# --- 1. Reuse running dind/lab; start only what is missing ------------------
dind_id="$(docker compose ps -q dind 2>/dev/null | head -n1 || true)"
if [ -z "$dind_id" ]; then
  echo "[m8-lab-smoke] dind not running; starting only dind + lab (no other services touched)"
  docker compose --profile dind --profile lab up -d dind lab
  dind_id="$(docker compose ps -q dind | head -n1)"
fi
lab_id="$(docker compose --profile lab ps -q lab 2>/dev/null | head -n1 || true)"
if [ -z "$lab_id" ]; then
  echo "[m8-lab-smoke] lab service not running; starting only the lab profile service"
  docker compose --profile lab up -d lab
  lab_id="$(docker compose --profile lab ps -q lab | head -n1)"
fi
[ -n "$dind_id" ] || fail "could not find or start the dind container"
[ -n "$lab_id" ] || fail "could not find or start the lab (Juice Shop) service"
echo "[m8-lab-smoke] reusing dind ${dind_id} and lab ${lab_id} (never stopped by this script)"

dind_health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$dind_id" 2>/dev/null || echo unknown)"
if [ "$dind_health" != "healthy" ] && [ "$dind_health" != "running" ]; then
  fail "dind container ${dind_id} is not healthy (state=${dind_health})"
fi
echo "[m8-lab-smoke] dind state: ${dind_health}"

# --- 2. Report lazy recon image availability inside dind --------------------
if dind_images="$(docker compose exec -T dind docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null)"; then
  for img in pwnix-tools-web:local pwnix-tools-web-gpl:local pwnix-tools-pcap:local; do
    if printf '%s\n' "$dind_images" | grep -qx "$img"; then
      echo "[m8-lab-smoke] INFO: image present in dind: ${img}"
    else
      echo "[m8-lab-smoke] SKIP: image not built in dind (documented skip): ${img} (build with PWNIX_TOOLS_BUILD_LIVE=1)"
    fi
  done
else
  echo "[m8-lab-smoke] SKIP: could not list images inside dind; image availability check skipped"
fi

# --- 3. Guarded Go smoke ----------------------------------------------------
tmp_out="$(mktemp)"
trap 'rm -f "$tmp_out"' EXIT
echo "[m8-lab-smoke] running TestM8LabSmoke in gotool"
set +e
docker compose --profile dev run --rm -e PWNIX_M8_LAB_SMOKE=1 gotool \
  go test ./internal/recon -run TestM8LabSmoke -count=1 -v 2>&1 | tee "$tmp_out"
smoke_rc=${PIPESTATUS[0]}
set -e

if [ "$smoke_rc" -ne 0 ]; then
  if grep -qE "m8_lab_target_unreachable|m8_lab_target_out_of_lab|m8_lab_image_unregistered" "$tmp_out"; then
    echo "[m8-lab-smoke] BLOCKED: lab smoke preflight could not run against the private lab; see exact test output above." >&2
    echo "[m8-lab-smoke] BLOCKED: not claiming a pass." >&2
    exit 2
  fi
  fail "TestM8LabSmoke failed (exit ${smoke_rc}); see output above"
fi
echo "[m8-lab-smoke] PASS: M8 lab smoke preflight (reachable lab target, bounded policy/approval/scope checks)"
echo "[m8-lab-smoke] NOTE: narrowed coverage only; real tool binaries were not executed in dind by this smoke."

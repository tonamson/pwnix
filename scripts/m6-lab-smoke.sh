#!/usr/bin/env bash
# M6 Task 11 guarded L3 gateway lab smoke.
#
# Always runs script syntax and compose configuration checks. The live smoke is
# guarded: it only runs when PWNIX_M6_LAB_SMOKE=1; otherwise it prints an explicit
# SKIP and exits 0.
#
# Live flow (documented, non-destructive, NARROWED coverage):
#   1. Reuse an already-running compose `dind` container; only start it with
#      `docker compose --profile dind up -d dind` when it is absent. This script
#      NEVER runs `docker compose down`/`stop` and never touches unrelated
#      stacks or containers.
#   2. Run the guarded Go smoke from `gotool-dind` (attached to dind-net):
#        go test ./internal/toolexec -run TestL3GatewayLabSmoke -count=1 -v
#      This is a raw L3 probe, not the full Task 11 lab-smoke matrix. The test
#      provisions rtnet + the per-engagement L3 segment inside dind, creates the
#      target container attached ONLY to the egress/target network (`rt-egress`)
#      via the documented helper `labAttachTargetToEgress` (mirrors
#      internal/sandbox attachTargetToEgress), never to the L3 segment network,
#      and drives raw `wget` probes through sandbox.Manager.RunTool(gateway).
#      ONLY on a routing-capable dind does it verify: allowed port 3000 connect
#      via the L3 gateway, another port denied, connection rate cap drops bursts,
#      and rtnet audit entries are readable via AuditSince. The tool containers,
#      L3 network and rtnet container are removed by the test's t.Cleanup; the
#      script then inspects dind and fails if cleanup cannot be verified.
#   2a. NOT covered by this live script (covered only by fake/unit tests in the
#      normal `go test ./...` suite, never live here): engine approval ->
#      nmap_scan/naabu_scan gateway execution path; DNS rate cap; rtguard
#      proxy/rate limiting; persistent rtnet audit cursor/events and
#      no-secrets-in-events checks; whatweb_scan/gobuster_scan via proxy (both
#      manifests are Task 10 skips: proxy env unsupported / no JSON output). A
#      PASS here is a narrowed raw L3 probe PASS, not full brief coverage.
#   3. Optional APT image version smoke with PWNIX_M6_APT_SMOKE=1:
#        go test ./internal/sandbox -run TestBuildToolImageInDind -count=1 -v
#      (requires the image build to be available in dind).
#
# If this dind cannot route L3-gateway traffic (known Task 3 limitation), the
# script reports BLOCKED with the exact test output and exits non-zero; it never
# claims a pass. In that case only rtnet provisioning, initial policy push,
# target/L3 setup and cleanup verification were reached; the denied-port,
# connection rate-cap and audit read checks and no-secrets-in-events were NOT
# reached. No external hosts are attacked; all traffic is inside dind.
#
# Environment:
#   PWNIX_M6_LAB_SMOKE=1    run the live smoke (unset => skip after static checks)
#   PWNIX_M6_APT_SMOKE=1   additionally run the APT image build/version smoke
#   COMPOSE_PROJECT_NAME compose project (default pwnix)

set -euo pipefail

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
SELF="${SELF_DIR}/$(basename "$0")"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

usage() {
  cat <<'EOF'
Usage: scripts/m6-lab-smoke.sh [--help]

Static checks (always): bash -n of this script and `docker compose config`
(plus `--profile dind config` when docker compose is available).

Live smoke only with PWNIX_M6_LAB_SMOKE=1; reuses a running dind, never tears down
stacks. Live coverage is narrowed to the raw L3 gateway probe (allowed/denied/
connection rate cap/rtnet audit read) plus cleanup; see the script header for
the exact flow, the uncovered checks and the documented target placement.
Optional APT image smoke with PWNIX_M6_APT_SMOKE=1.
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) echo "[m6-lab-smoke] unknown argument: $1 (use --help)" >&2; exit 2 ;;
esac

fail() {
  echo "[m6-lab-smoke] FAIL: $*" >&2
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
  echo "[m6-lab-smoke] PASS: compose config valid (default + dind profile)"
else
  echo "[m6-lab-smoke] SKIP: docker/docker compose unavailable; compose config check skipped"
fi

if [ "${PWNIX_M6_LAB_SMOKE:-${RT_M6_LAB_SMOKE:-0}}" != "1" ]; then
  echo "[m6-lab-smoke] SKIP: PWNIX_M6_LAB_SMOKE not set; live L3 gateway smoke skipped (static checks ran)"
  exit 0
fi

[ "$compose_available" -eq 1 ] || fail "PWNIX_M6_LAB_SMOKE=1 requires docker and docker compose"
docker info >/dev/null 2>&1 || fail "Docker daemon is not running (required for PWNIX_M6_LAB_SMOKE=1)"

# --- 1. Reuse a running dind, start only dind when absent -------------------
dind_id="$(docker compose ps -q dind 2>/dev/null | head -n1 || true)"
if [ -z "$dind_id" ]; then
  echo "[m6-lab-smoke] dind not running; starting only the dind service (no other services touched)"
  docker compose --profile dind up -d dind
  dind_id="$(docker compose ps -q dind | head -n1)"
fi
[ -n "$dind_id" ] || fail "could not find or start the dind container"
echo "[m6-lab-smoke] reusing dind container ${dind_id} (never stopped by this script)"

for _ in $(seq 1 60); do
  health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$dind_id" 2>/dev/null || echo unknown)"
  [ "$health" = "healthy" ] || [ "$health" = "running" ] && break
  sleep 1
done
if [ "${health:-unknown}" != "healthy" ] && [ "${health:-unknown}" != "running" ]; then
  fail "dind container ${dind_id} is not healthy (state=${health:-unknown})"
fi
echo "[m6-lab-smoke] dind state: ${health}"

# Report (do not modify) any already-running rtw/lab containers.
for svc in rtw lab; do
  id="$(docker compose ps -q "$svc" 2>/dev/null | head -n1 || true)"
  if [ -n "$id" ]; then
    echo "[m6-lab-smoke] note: ${svc} already running (${id}); left untouched"
  fi
done

tmp_out="$(mktemp)"
inspect_err="$(mktemp)"
trap 'rm -f "$tmp_out" "$inspect_err"' EXIT

# --- 2. Guarded Go L3 gateway smoke ----------------------------------------
echo "[m6-lab-smoke] running TestL3GatewayLabSmoke in gotool-dind"
set +e
docker compose --profile dind run --rm gotool-dind \
  go test ./internal/toolexec -run TestL3GatewayLabSmoke -count=1 -v 2>&1 | tee "$tmp_out"
smoke_rc=${PIPESTATUS[0]}
set -e

if grep -q "m6-lab-smoke-admin-token" "$tmp_out"; then
  fail "smoke output leaked the rtnet admin token"
fi

# Leftover tool/target/rtnet containers or the lab L3 network inside dind would
# mean cleanup failed. Capture inspection failures separately so a failed
# `docker compose exec` can never be mistaken for a clean dind.
set +e
container_out="$(docker compose exec -T dind docker ps -a --format '{{.Names}}' 2>"$inspect_err")"
container_rc=$?
set -e
if [ "$container_rc" -ne 0 ]; then
  fail "could not inspect dind for leftover containers (exit ${container_rc}): $(cat "$inspect_err")"
fi
leftovers="$(printf '%s\n' "$container_out" | grep -E '^(rtnet|rt-tool-|pwnix-lab-target-)' || true)"
if [ -n "$leftovers" ]; then
  fail "smoke left containers behind in dind: ${leftovers}"
fi

: >"$inspect_err"
set +e
network_out="$(docker compose exec -T dind docker network ls --format '{{.Name}}' 2>"$inspect_err")"
network_rc=$?
set -e
if [ "$network_rc" -ne 0 ]; then
  fail "could not inspect dind for leftover L3 networks (exit ${network_rc}): $(cat "$inspect_err")"
fi
network_leftovers="$(printf '%s\n' "$network_out" | grep -E '^rt-l3-lab-smoke-' || true)"
if [ -n "$network_leftovers" ]; then
  fail "smoke left L3 networks behind in dind: ${network_leftovers}"
fi
echo "[m6-lab-smoke] cleanup verified: no rtnet/rt-tool-/pwnix-lab-target- containers and no rt-l3-lab-smoke-* networks remain in dind"

if [ "$smoke_rc" -ne 0 ]; then
  if grep -qE "L3 gateway capability unavailable|Network unreachable|endpoint gateway routing/nftables not supported" "$tmp_out"; then
    echo "[m6-lab-smoke] BLOCKED: this dind cannot route L3-gateway traffic (known Task 3 limitation)." >&2
    if grep -q "allowed flow to .*:3000 failed" "$tmp_out"; then
      echo "[m6-lab-smoke] BLOCKED: exact failure is the allowed-flow probe above (wget: Network unreachable to the egress target)." >&2
      echo "[m6-lab-smoke] BLOCKED: reached before failure: rtnet provisioning, L3 network/target setup, initial policy push, and post-test cleanup verification." >&2
    else
      echo "[m6-lab-smoke] BLOCKED: failed during rtnet/L3 provisioning or the allowed-flow probe; see exact test output above; post-test cleanup was inspected/verified." >&2
    fi
    echo "[m6-lab-smoke] BLOCKED: NOT reached due to this early routing/provisioning failure: denied-port probe, connection rate-cap probe, rtnet audit read (AuditSince), audit cursor persistence, no-secrets-in-events, engine nmap_scan/naabu_scan gateway flow, DNS rate cap, rtguard proxy/rate limiting, whatweb_scan/gobuster_scan proxy." >&2
    echo "[m6-lab-smoke] BLOCKED: not claiming a pass." >&2
    exit 2
  fi
  fail "TestL3GatewayLabSmoke failed (exit ${smoke_rc}); see output above"
fi
echo "[m6-lab-smoke] PASS: raw L3 gateway probe (allowed/denied/rate-cap/audit)"
echo "[m6-lab-smoke] NOTE: narrowed coverage only; engine nmap_scan/naabu_scan gateway path, DNS rate cap, rtguard proxy/rate limiting, persistent audit cursor/events and no-secrets-in-events are covered by unit/fake tests, not this live probe; whatweb_scan/gobuster_scan are skipped manifests."

# --- 3. Optional APT image version smoke ------------------------------------
if [ "${PWNIX_M6_APT_SMOKE:-${RT_M6_APT_SMOKE:-0}}" = "1" ]; then
  echo "[m6-lab-smoke] running optional APT image build/version smoke"
  docker compose --profile dind run --rm -e PWNIX_DIND_IMAGE_BUILD=1 gotool-dind \
    go test ./internal/sandbox -run TestBuildToolImageInDind -count=1 -v
  echo "[m6-lab-smoke] PASS: APT image smoke"
else
  echo "[m6-lab-smoke] SKIP: PWNIX_M6_APT_SMOKE not set; optional APT image smoke skipped"
fi

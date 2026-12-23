#!/usr/bin/env bash
# V2 U5 lab smoke checks.
#
# Always runs bash -n syntax checks for this script and pwnix-lab-web.sh plus
# `docker compose --profile lab-web --profile lab-research config >/dev/null`
# when docker compose is available.
#
# Live smoke is opt-in via PWNIX_LAB_RESEARCH=1 and/or PWNIX_LAB_WEB=1:
#   - lab-research: starts the internal lab-research fixture services, waits
#     health, probes every target from lab-research-c over lab-research-net;
#   - lab-web: starts the internal lab-web services, validates health/probe
#     reachability from lab-webgoat (no host ports are required for probes);
#   - cleans up only the started lab services/networks unless
#     PWNIX_KEEP_LAB_RESEARCH=1 or PWNIX_KEEP_LAB_WEB=1.
# Missing Docker/images/targets fail clearly; unset live flags print SKIP and
# exit 0 after the syntax/compose checks. No fake pass is ever printed.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
SELF="${SELF_DIR}/$(basename "$0")"
WEB_SCRIPT="${SELF_DIR}/pwnix-lab-web.sh"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
RESEARCH_NET="${COMPOSE_PROJECT_NAME}_lab-research-net"
WEB_NET="${COMPOSE_PROJECT_NAME}_lab-web-net"
RESEARCH_SERVICES=(lab-research-c lab-research-go lab-research-py lab-research-fuzz)
WEB_SERVICES=(lab lab-webgoat lab-web-owasp-benchmark lab-web-dvwa)

usage() {
  cat <<'EOF'
Usage: scripts/lab-research-smoke.sh [--help]

Checks:
  1. bash -n for scripts/lab-research-smoke.sh and scripts/pwnix-lab-web.sh (always).
  2. docker compose --profile lab-web --profile lab-research config >/dev/null
     when docker compose is available; otherwise an explicit SKIP is printed.
  3. Live smoke only when PWNIX_LAB_RESEARCH=1 and/or PWNIX_LAB_WEB=1:
       - starts only the requested profile services;
       - waits for health checks;
       - probes lab-research and/or lab-web targets from inside the isolated
         lab networks and prints actual probe output;
       - stops/removes only those services and project networks on exit unless
         PWNIX_KEEP_LAB_RESEARCH=1 / PWNIX_KEEP_LAB_WEB=1 is set.

Environment:
  PWNIX_LAB_RESEARCH=1       enable lab-research live smoke
  PWNIX_LAB_WEB=1            enable lab-web live smoke
  PWNIX_KEEP_LAB_RESEARCH=1  keep lab-research services/networks after smoke
  PWNIX_KEEP_LAB_WEB=1       keep lab-web services/networks after smoke
  COMPOSE_PROJECT_NAME       compose project (default pwnix)

When live flags are unset the script prints explicit SKIP reasons after the
syntax/compose checks. Missing Docker or images when live is enabled fails
clearly with no fabricated pass.
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) echo "[lab-research-smoke] unknown argument: $1 (use --help)" >&2; exit 2 ;;
esac

fail() {
  echo "[lab-research-smoke] FAIL: $*" >&2
  exit 1
}

# Always syntax-check both scripts.
if command -v bash >/dev/null 2>&1; then
  bash -n "$SELF" || fail "bash -n syntax check failed for $SELF"
  [ -f "$WEB_SCRIPT" ] || fail "missing helper script $WEB_SCRIPT"
  bash -n "$WEB_SCRIPT" || fail "bash -n syntax check failed for $WEB_SCRIPT"
else
  sh -n "$SELF" || fail "sh -n syntax check failed for $SELF"
fi
echo "[lab-research-smoke] PASS: bash -n syntax checks (smoke + pwnix-lab-web.sh)"

compose_available=0
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  compose_available=1
  docker compose --profile lab-web --profile lab-research config >/dev/null ||
    fail "docker compose --profile lab-web --profile lab-research config failed"
  echo "[lab-research-smoke] PASS: docker compose config valid (lab-web + lab-research)"
else
  echo "[lab-research-smoke] SKIP: docker/docker compose unavailable; compose config check skipped"
fi

live_research="${PWNIX_LAB_RESEARCH:-0}"
live_web="${PWNIX_LAB_WEB:-0}"
if [ "$live_research" != "1" ] && [ "$live_web" != "1" ]; then
  echo "[lab-research-smoke] SKIP: PWNIX_LAB_RESEARCH/PWNIX_LAB_WEB not enabled; live lab smoke skipped (syntax/compose checks ran)"
  exit 0
fi

[ "$compose_available" -eq 1 ] || fail "live lab smoke requires docker and docker compose"
docker info >/dev/null 2>&1 || fail "Docker daemon is not running (required for live lab smoke)"

started_research=0
started_web=0
cleanup() {
  local rc=$?
  if [ "$started_research" -eq 1 ] && [ "${PWNIX_KEEP_LAB_RESEARCH:-0}" != "1" ]; then
    docker compose --profile lab-research stop "${RESEARCH_SERVICES[@]}" >/dev/null 2>&1 || true
    docker compose --profile lab-research rm -f "${RESEARCH_SERVICES[@]}" >/dev/null 2>&1 || true
    docker network rm "${RESEARCH_NET}" >/dev/null 2>&1 || true
    echo "[lab-research-smoke] cleaned up lab-research services/network"
  elif [ "$started_research" -eq 1 ]; then
    echo "[lab-research-smoke] PWNIX_KEEP_LAB_RESEARCH=1: keeping lab-research services/network"
  fi
  if [ "$started_web" -eq 1 ] && [ "${PWNIX_KEEP_LAB_WEB:-0}" != "1" ]; then
    docker compose --profile lab-web stop "${WEB_SERVICES[@]}" >/dev/null 2>&1 || true
    docker compose --profile lab-web rm -f "${WEB_SERVICES[@]}" >/dev/null 2>&1 || true
    docker network rm "${WEB_NET}" >/dev/null 2>&1 || true
    echo "[lab-research-smoke] cleaned up lab-web services/network"
  elif [ "$started_web" -eq 1 ]; then
    echo "[lab-research-smoke] PWNIX_KEEP_LAB_WEB=1: keeping lab-web services/network"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

if [ "$live_research" = "1" ]; then
  echo "[lab-research-smoke] starting lab-research profile (${RESEARCH_SERVICES[*]})"
  # Mark before the compose attempt so a partial creation is cleaned up.
  started_research=1
  if ! docker compose --profile lab-research up -d --wait "${RESEARCH_SERVICES[@]}"; then
    fail "docker compose --profile lab-research up failed (missing base image/build?)"
  fi
  for target in "${RESEARCH_SERVICES[@]}"; do
    probe_cmd="wget -qO- http://${target}:8080/ | grep -q '\"service\":\"${target}\"'"
    probe_ok=0
    for attempt in $(seq 1 30); do
      if docker compose --profile lab-research exec -T lab-research-c sh -c "$probe_cmd" >/dev/null 2>&1; then
        probe_ok=1
        break
      fi
      sleep 1
    done
    if [ "$probe_ok" -ne 1 ]; then
      fail "lab-research probe failed: lab-research-c -> ${target}:8080"
    fi
    echo "[lab-research-smoke] PASS: lab-research-c -> http://${target}:8080/ ({service:${target}})"
  done
fi

if [ "$live_web" = "1" ]; then
  echo "[lab-research-smoke] starting lab-web profile (${WEB_SERVICES[*]})"
  # Mark before the compose attempt so a partial creation is cleaned up.
  started_web=1
  if ! docker compose --profile lab-web up -d --wait "${WEB_SERVICES[@]}"; then
    fail "docker compose --profile lab-web up failed (missing pinned images?)"
  fi
  probe_ports=("lab:3000" "lab-webgoat:8080" "lab-web-owasp-benchmark:8443" "lab-web-dvwa:80")
  for probe in "${probe_ports[@]}"; do
    host="${probe%%:*}"
    port="${probe##*:}"
    probe_ok=0
    for attempt in $(seq 1 60); do
      if docker compose --profile lab-web exec -T lab-webgoat bash -c "exec 3<>/dev/tcp/${host}/${port}" >/dev/null 2>&1; then
        probe_ok=1
        break
      fi
      sleep 1
    done
    if [ "$probe_ok" -ne 1 ]; then
      fail "lab-web probe failed: lab-webgoat -> ${host}:${port}"
    fi
    echo "[lab-research-smoke] PASS: lab-webgoat -> ${host}:${port} reachable on lab-web-net"
  done
fi

echo "[lab-research-smoke] PASS: live gated lab smoke completed"

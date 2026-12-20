#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Pin the compose project so running from a worktree/other path does not
# create duplicate volumes/images/networks.
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

LAB_IP="${PWNIX_LAB_IP:-${RT_LAB_IP:-172.31.240.10}}"
LAB_HOST_URL="http://127.0.0.1:3000"
LAB_SANDBOX_URL="http://${LAB_IP}:3000"

usage() {
  cat <<USAGE
Pwnix — OWASP Juice Shop lab target helper

Usage: ./scripts/pwnix-lab.sh <command>

Commands:
  up | lab-up           Start the lab service (profile "lab") and wait healthy
  down | lab-down       Stop and remove the lab container
  status | lab-status   Show lab status and check host reachability
  help | -h | --help    Show this help

URLs:
  Host:        ${LAB_HOST_URL}
  In-sandbox:  ${LAB_SANDBOX_URL} (scope target inside dind)

Environment overrides (for hosts where 172.31.0.0/16 is already in use by
another Docker stack; set both together):
  PWNIX_LAB_SUBNET   lab-net subnet (default 172.31.240.0/24)
  PWNIX_LAB_IP       static lab IPv4 address (default 172.31.240.10)
USAGE
}

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "[rt-lab] docker not found on PATH" >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "[rt-lab] Docker daemon is not running (start Docker Desktop / dockerd)" >&2
    exit 1
  fi
}

compose() {
  docker compose "$@"
}

cmd_up() {
  need_docker
  echo "[rt-lab] starting lab service (profile lab)..."
  compose --profile lab up -d --wait lab
  echo "[rt-lab] lab is up"
  echo "[rt-lab] host URL:       ${LAB_HOST_URL}"
  echo "[rt-lab] sandbox target: ${LAB_SANDBOX_URL}"
}

cmd_down() {
  need_docker
  echo "[rt-lab] stopping lab service..."
  compose --profile lab stop lab >/dev/null 2>&1 || true
  compose --profile lab rm -f lab >/dev/null 2>&1 || true
  echo "[rt-lab] lab stopped"
}

cmd_status() {
  need_docker
  compose --profile lab ps
  if command -v curl >/dev/null 2>&1; then
    local code=""
    if code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${LAB_HOST_URL}/" 2>/dev/null)" && [ "$code" = "200" ]; then
      echo "[rt-lab] host check: ${LAB_HOST_URL} reachable (HTTP ${code})"
    else
      echo "[rt-lab] host check: ${LAB_HOST_URL} not reachable"
    fi
  else
    echo "[rt-lab] curl not found; skipping host reachability check" >&2
  fi
}

if [ "$#" -lt 1 ]; then
  usage
  exit 1
fi

command="$1"
shift
case "$command" in
  up|lab-up) cmd_up ;;
  down|lab-down) cmd_down ;;
  status|lab-status) cmd_status ;;
  help|-h|--help) usage ;;
  *)
    echo "[rt-lab] unknown command: $command" >&2
    usage >&2
    exit 2
    ;;
esac

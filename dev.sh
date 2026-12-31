#!/usr/bin/env bash
# dev.sh — full-stack dev loop with hot reload, no production image rebuilds.
#
#   Go backend (rtd + rtw): run in Docker on a Go toolchain image with `air`
#   watching the bind-mounted source. Edit .go on the host → air rebuilds and
#   restarts the binary in-container (seconds, incremental). See compose.dev.yaml.
#
#   Frontend: runs on the HOST with `next dev` (continuous watch), proxying /api
#   to the dockerized rtd. The prod `web` container is a test helper and stays
#   down — nothing to exclude. Pass --web-docker to skip the host frontend.
#
# Usage:
#   ./dev.sh                      # rtd+rtw+dind (Go watch) + host next dev + follow logs
#   ./dev.sh lab dvwa             # also bring up extra services (labs/db) by name
#   ./dev.sh --no-web             # backend only, no host frontend
#   ./dev.sh --no-logs lab        # don't tail docker logs at the end
#
# Ctrl-C stops log-following (and the host next dev); containers keep running.
# Stop everything: docker compose -f compose.yaml -f compose.dev.yaml down
set -euo pipefail
cd "$(dirname "$0")"

COMPOSE=(docker compose -f compose.yaml -f compose.dev.yaml)
SERVICES=(rtd rtw dind)
RUN_WEB=1
FOLLOW_LOGS=1

for arg in "$@"; do
  case "$arg" in
    --no-web|--except-web) RUN_WEB=0 ;;
    --web-docker) RUN_WEB=0 ;; # frontend not on host; (docker web watch is optional/unused)
    --no-logs) FOLLOW_LOGS=0 ;;
    --*) echo "unknown flag: $arg" >&2; exit 2 ;;
    *) SERVICES+=("$arg") ;; # extra service names (labs, db, …)
  esac
done

echo "==> Backend (Go hot-reload) up: ${SERVICES[*]}"
"${COMPOSE[@]}" up -d --build "${SERVICES[@]}"

WEB_PID=""
if [ "$RUN_WEB" -eq 1 ]; then
  echo "==> Frontend (host, watch) on http://localhost:3100"
  (
    cd web
    [ -f .env ] || cp .env.example .env
    [ -d node_modules ] || npm install
    if command -v yarn >/dev/null 2>&1 && [ -f yarn.lock ]; then
      yarn dev
    else
      npm run dev
    fi
  ) &
  WEB_PID=$!
  # Stop the host frontend when this script exits.
  trap '[ -n "$WEB_PID" ] && kill "$WEB_PID" 2>/dev/null || true' EXIT INT TERM
fi

if [ "$FOLLOW_LOGS" -eq 1 ]; then
  echo "==> Following docker logs (Ctrl-C to detach; containers keep running)"
  "${COMPOSE[@]}" logs -f "${SERVICES[@]}"
elif [ -n "$WEB_PID" ]; then
  wait "$WEB_PID"
fi

#!/usr/bin/env bash
# dev.sh — full-stack dev loop in Docker, hot reload, no production image rebuilds.
#
#   Go backend (rtd + rtw): Go toolchain image + `air` watching the bind-mounted
#   source. Edit .go on the host → air rebuilds + restarts in-container (seconds).
#   Frontend (web): `next dev` in a node container watching ./web → HMR on host
#   edits. Open http://localhost:3100. /api is proxied to the rtd container.
#
# Everything watches host changes; nothing needs a prod image rebuild. See
# compose.dev.yaml.
#
# Usage:
#   ./dev.sh                 # rtd+rtw+dind+web, all watching, then tail logs
#   ./dev.sh lab dvwa        # also bring up extra services (labs/db) by name
#   ./dev.sh --no-logs       # don't tail docker logs at the end
#
# Ctrl-C only detaches the log tail; containers keep running.
# Stop everything: docker compose -f compose.yaml -f compose.dev.yaml --profile dev down
set -euo pipefail
cd "$(dirname "$0")"

COMPOSE=(docker compose -f compose.yaml -f compose.dev.yaml --profile dev)
SERVICES=(rtd rtw dind web)
FOLLOW_LOGS=1
DEEP_CLEAN=0

for arg in "$@"; do
  case "$arg" in
    --no-logs) FOLLOW_LOGS=0 ;;
    --clean) DEEP_CLEAN=1 ;;
    --*) echo "unknown flag: $arg" >&2; exit 2 ;;
    *) SERVICES+=("$arg") ;; # extra service names (labs, db, …)
  esac
done

# Reclaim Docker disk before building (the build fails with "no space left on
# device" when /var/lib/docker fills). NEVER prune volumes — they hold lab/VM
# state and the data dir's neighbours. By default: stopped containers, dangling
# images, and ALL build cache; --clean also drops every unused image (re-pulled
# on next use).
echo "==> Reclaiming Docker disk (volumes are never touched)"
docker container prune -f >/dev/null 2>&1 || true
docker builder prune -af >/dev/null 2>&1 || true
if [ "$DEEP_CLEAN" -eq 1 ]; then
  docker image prune -af >/dev/null 2>&1 || true
else
  docker image prune -f >/dev/null 2>&1 || true
fi
docker system df 2>/dev/null | head -5 || true

# First run clones the frontend env file so next.config picks up the API proxy.
[ -f web/.env ] || cp web/.env.example web/.env

echo "==> Up (Go + web hot-reload): ${SERVICES[*]}"
"${COMPOSE[@]}" up -d --build "${SERVICES[@]}"

echo "==> Frontend: http://localhost:3100   API: http://localhost:8787"
echo "    (first run is slow: go mod download + npm ci populate the caches)"

if [ "$FOLLOW_LOGS" -eq 1 ]; then
  echo "==> Following docker logs (Ctrl-C to detach; containers keep running)"
  "${COMPOSE[@]}" logs -f "${SERVICES[@]}"
fi

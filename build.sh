#!/usr/bin/env bash
# build.sh — full-stack build + run loop in Docker, hot reload, no host toolchain.
#
# Runs the same on Windows (Git Bash or WSL) and macOS: everything builds and
# runs inside Docker, so there is no host Node/Go toolchain and no host
# node_modules. The web image (docker/web-dev.Dockerfile) bakes its deps at
# build time in the alpine/musl layer, so the lightningcss musl binary is always
# present regardless of host OS.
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
#   ./build.sh               # default: everything on :8787 — web static export
#                            #   baked into the rtd image, UI + API one port, no
#                            #   separate next-dev container. Update flow:
#                            #   git pull && ./build.sh
#   ./build.sh lab dvwa      # also bring up extra services (labs/db) by name
#   ./build.sh --no-logs     # don't tail docker logs at the end
#   ./build.sh --dev         # hot-reload loop: next dev on :3100 + air, for
#                            #   editing web/Go without a rebuild each change.
#   ./build.sh --prod        # explicit alias for the default (:8787) build.
#
# Ctrl-C only detaches the log tail; containers keep running.
# Stop everything: docker compose -f compose.yaml -f compose.dev.yaml --profile dev down
set -euo pipefail
cd "$(dirname "$0")"

# Default to the single-port :8787 baked build; --dev opts into the hot-reload
# split (next dev :3100 + air). --prod stays as an explicit alias of the default.
PROD=1
FOLLOW_LOGS=1
DEEP_CLEAN=0
EXTRA_SERVICES=()

for arg in "$@"; do
  case "$arg" in
    --prod) PROD=1 ;;
    --dev) PROD=0 ;;
    --no-logs) FOLLOW_LOGS=0 ;;
    --clean) DEEP_CLEAN=1 ;;
    --*) echo "unknown flag: $arg" >&2; exit 2 ;;
    *) EXTRA_SERVICES+=("$arg") ;; # extra service names (labs, db, …)
  esac
done

if [ "$PROD" -eq 1 ]; then
  # Production: the web static export (next build, output: export) is baked into
  # the pwnixd (rtd) image and served with the API on :8787. No dev override, no
  # next dev, no bind-mounted source.
  COMPOSE=(docker compose -f compose.yaml)
  SERVICES=(rtd rtw dind)
else
  COMPOSE=(docker compose -f compose.yaml -f compose.dev.yaml --profile dev)
  SERVICES=(rtd rtw dind web)
fi
# Append extra service names without expanding an empty array (bash 3.2 + set -u).
if [ "${#EXTRA_SERVICES[@]}" -gt 0 ]; then
  SERVICES+=("${EXTRA_SERVICES[@]}")
fi

# Reclaim Docker disk before building (the build fails with "no space left on
# device" when /var/lib/docker fills). NEVER prune volumes — they hold lab/VM
# state and the data dir's neighbours. By default: stopped containers, dangling
# images, and build cache above 15GB (the rest is what makes rebuilds fast);
# --clean also drops every unused image (re-pulled on next use).
echo "==> Reclaiming Docker disk (volumes are never touched)"
docker container prune -f >/dev/null 2>&1 || true
docker builder prune -f --max-used-space 15GB >/dev/null 2>&1 || true
if [ "$DEEP_CLEAN" -eq 1 ]; then
  docker image prune -af >/dev/null 2>&1 || true
else
  docker image prune -f >/dev/null 2>&1 || true
fi
docker system df 2>/dev/null | head -5 || true

if [ "$PROD" -eq 1 ]; then
  # Tear down any running dev stack so the dev :3100 next-dev + air containers
  # are replaced by the baked prod image. The ./data bind (SQLite DB) persists,
  # and lab targets (juice-shop etc., their own profiles) are left running.
  echo "==> Replacing dev stack with prod build"
  docker compose -f compose.yaml -f compose.dev.yaml --profile dev down --remove-orphans >/dev/null 2>&1 || true
  echo "==> Up (prod, web baked into rtd): ${SERVICES[*]}"
  PWNIX_VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo prod)" \
  PWNIX_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" \
  PWNIX_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "${COMPOSE[@]}" up -d --build "${SERVICES[@]}"
  echo "==> App (UI + API): http://localhost:8787"
  echo "    (first build is slow: npm ci + next build + go build run in Docker)"
else
  # First run clones the frontend env file so next.config picks up the API proxy.
  [ -f web/.env ] || cp web/.env.example web/.env

  echo "==> Up (Go + web hot-reload): ${SERVICES[*]}"
  # --renew-anon-volumes re-seeds the web node_modules anonymous volume from the
  # freshly built image every run, so a deps change (new package-lock) always
  # takes effect and a stale musl/glibc node_modules can never linger.
  "${COMPOSE[@]}" up -d --build --renew-anon-volumes "${SERVICES[@]}"

  echo "==> Frontend: http://localhost:3100   API: http://localhost:8787"
  echo "    (first run is slow: go mod download + npm ci populate the caches)"
fi

if [ "$FOLLOW_LOGS" -eq 1 ]; then
  echo "==> Following docker logs (Ctrl-C to detach; containers keep running)"
  "${COMPOSE[@]}" logs -f "${SERVICES[@]}"
fi

#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Pin the compose project so running from a worktree/other path does not
# create duplicate volumes/images/networks.
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

usage() {
  cat <<'USAGE'
Pwnix — Docker helper

Usage: ./scripts/pwnix-docker.sh <command> [args]

Commands:
  build [service...]     Build images (default: rtd rtw; e.g. build rtw)
  up                     Start dind + rtd + rtw and wait until healthy
  deploy                 Build rtd/rtw, then start the stack
  fresh [--keep-data]    Remove project data/cache, rebuild --no-cache, start
  down                   Stop and remove project containers/networks (keeps data)
  status                 Show compose service status
  logs [service...]      Follow logs (default: rtd rtw dind)
  token                  Print the operator token from /data/auth.token
  rotate-token [--yes]   Stop rtd/rtw, remove /data/auth.token, restart rtd
                          with a new token; invalidates all existing tokens,
                          cookies and sessions (prints no token)
  metrics                Fetch authenticated GET /api/v1/metrics/operational
  test [go|web|all]      Run Go/web tests in containers (default: all)
  certify [args]         Run the Docker-only certification runner via
                          scripts/run-certification.sh (passes all args through;
                          try `certify --help`)
  clean [options]        Remove project containers, volumes, images, build cache
                          (host data dir ./data is always preserved; back up via
                          scripts/pwnix-backup.sh)
        --yes             Do not ask for confirmation
        --keep-data       Keep named volumes (dind-data, go/npm caches)
        --system          Also run `docker system prune -af --volumes` (WARNING:
                          removes ALL unused Docker images/volumes/containers on
                          this machine, including other projects)
  backup [args]          Encrypted backup via scripts/pwnix-backup.sh create
  restore <archive> [--force]
                         Restore encrypted archive via scripts/pwnix-backup.sh
                         restore (requires rtd and rtw stopped first)
  help | -h | --help     Show this help

Examples:
  ./scripts/pwnix-docker.sh deploy
  ./scripts/pwnix-docker.sh fresh
  ./scripts/pwnix-docker.sh clean --yes
  ./scripts/pwnix-docker.sh test
  ./scripts/pwnix-docker.sh rotate-token
  ./scripts/pwnix-docker.sh metrics
  ./scripts/pwnix-docker.sh backup --no-logs
  ./scripts/pwnix-docker.sh restore /data/backups/rt-backup-20261224T120000Z.rtbak --force
  ./scripts/pwnix-docker.sh certify --quick --out /tmp/rt-cert-quick
USAGE
}

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "[rt-docker] docker not found on PATH" >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "[rt-docker] Docker daemon is not running (start Docker Desktop / dockerd)" >&2
    exit 1
  fi
}

compose() {
  docker compose "$@"
}

compose_active_services() {
  local state services svc active=""
  for state in running paused restarting; do
    if ! services="$(compose ps --status "$state" --services)"; then
      return 2
    fi
    while IFS= read -r svc; do
      case "$svc" in
        rtd|rtw)
          case " $active " in
            *" $svc "*) ;;
            *) active="${active:+$active }$svc" ;;
          esac
          ;;
      esac
    done <<< "$services"
  done
  printf '%s\n' "$active"
}

prune_build_cache() {
  # Keep the Docker VM root disk bounded: drop dangling images and build cache
  # older than 24h. Never touches running containers or tagged project images.
  docker builder prune -f --filter until=24h >/dev/null 2>&1 || true
  docker image prune -f >/dev/null 2>&1 || true
}

cmd_build() {
  need_docker
  if [ "$#" -eq 0 ]; then
    echo "[rt-docker] building images: rtd rtw"
    compose build rtd rtw
  else
    echo "[rt-docker] building images: $*"
    compose build "$@"
  fi
  prune_build_cache
}

cmd_up() {
  need_docker
  local up_args=(-d --remove-orphans --wait dind rtd rtw)
  if [ "${PWNIX_DOCKER_NO_BUILD:-0}" = "1" ]; then
    up_args=(--no-build "${up_args[@]}")
  fi
  echo "[rt-docker] starting dind rtd rtw..."
  compose up "${up_args[@]}"
  echo "[rt-docker] stack is up: http://127.0.0.1:8787/en/providers"
  echo "[rt-docker] operator token: ./scripts/pwnix-docker.sh token"
}

cmd_deploy() {
  cmd_build
  cmd_up
}

cmd_down() {
  need_docker
  compose down --remove-orphans
}

cmd_status() {
  need_docker
  compose ps
}

cmd_logs() {
  need_docker
  if [ "$#" -eq 0 ]; then
    compose logs -f --tail=100 rtd rtw dind
  else
    compose logs -f --tail=100 "$@"
  fi
}

cmd_token() {
  need_docker
  if ! compose ps --status running --services | grep -qx "rtd"; then
    echo "[rt-docker] rtd is not running; start it first with: ./scripts/pwnix-docker.sh up" >&2
    exit 1
  fi
  compose exec -T rtd cat /data/auth.token
}

cmd_rotate_token() {
  need_docker
  local assume_yes=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      --yes) assume_yes=1 ;;
      *)
        echo "[rt-docker] unknown rotate-token option: $arg" >&2
        exit 2
        ;;
    esac
  done
  if [ "$assume_yes" -ne 1 ]; then
    echo "Rotate the operator token?"
    echo "  - stops rtd and rtw if running"
    echo "  - removes /data/auth.token and starts rtd to generate a new token"
    echo "  - invalidates all existing tokens, cookies and sessions"
    printf "Continue? [y/N] "
    local reply=""
    if ! IFS= read -r reply; then
      reply=""
    fi
    case "$reply" in
      y|Y|yes|YES) ;;
      *)
        echo "[rt-docker] aborted"
        exit 1
        ;;
    esac
  fi
  local active=""
  if ! active="$(compose_active_services)"; then
    echo "[rt-docker] unable to query active services; refusing token rotation" >&2
    exit 1
  fi
  local paused_services=""
  if ! paused_services="$(compose ps --status paused --services)"; then
    echo "[rt-docker] unable to query paused services; refusing token rotation" >&2
    exit 1
  fi
  local svc
  for svc in rtw rtd; do
    case " $active " in
      *" $svc "*)
        echo "[rt-docker] stopping $svc..."
        case " $paused_services " in
          *" $svc "*) compose unpause "$svc" ;;
        esac
        compose stop "$svc"
        ;;
    esac
  done
  compose run --rm --no-deps --entrypoint rm rtd -f /data/auth.token
  echo "[rt-docker] starting rtd..."
  compose up -d --wait rtd
  echo "[rt-docker] operator token rotated; previous token, cookies and sessions are invalid"
  echo "[rt-docker] retrieve the new token with: ./scripts/pwnix-docker.sh token"
  case " $active " in
    *" rtw "*) echo "[rt-docker] rtw was stopped during rotation; restart with: ./scripts/pwnix-docker.sh up" ;;
  esac
}

cmd_metrics() {
  if [ "$#" -ne 0 ]; then
    echo "[rt-docker] metrics accepts no arguments" >&2
    exit 2
  fi
  need_docker
  local services=""
  if ! services="$(compose ps --status running --services)"; then
    echo "[rt-docker] unable to query running services" >&2
    exit 1
  fi
  local rtd_running=0
  local svc
  while IFS= read -r svc; do
    if [ "$svc" = "rtd" ]; then
      rtd_running=1
    fi
  done <<< "$services"
  if [ "$rtd_running" -ne 1 ]; then
    echo "[rt-docker] rtd is not running; start it first with: ./scripts/pwnix-docker.sh up" >&2
    exit 1
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "[rt-docker] curl not found on PATH; required for metrics helper" >&2
    exit 1
  fi
  local token=""
  if ! token="$(compose exec -T rtd cat /data/auth.token | tr -d '\r\n')"; then
    echo "[rt-docker] failed to read operator token from rtd" >&2
    exit 1
  fi
  if [ -z "$token" ]; then
    echo "[rt-docker] operator token file is empty" >&2
    exit 1
  fi
  if ! printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/json"\n' "$token" \
    | curl -q -fsS --max-time 15 --noproxy '*' --config - "http://127.0.0.1:8787/api/v1/metrics/operational"; then
    unset token
    echo "[rt-docker] metrics request failed (check rtd health/logs)" >&2
    exit 1
  fi
  unset token
}

cmd_test() {
  need_docker
  local target="${1:-all}"
  case "$target" in
    go)
      compose run --rm gotool go test -count=1 ./...
      ;;
    web)
      compose run --rm web npm test
      ;;
    all)
      compose run --rm gotool go test -count=1 ./...
      compose run --rm web npm test
      ;;
    *)
      echo "[rt-docker] unknown test target: $target (use go|web|all)" >&2
      exit 2
      ;;
  esac
}

cmd_backup() {
  need_docker
  "$ROOT/scripts/pwnix-backup.sh" create "$@"
}

cmd_restore() {
  need_docker
  "$ROOT/scripts/pwnix-backup.sh" restore "$@"
}

cmd_certify() {
  "$ROOT/scripts/run-certification.sh" "$@"
}

cmd_clean() {
  need_docker
  local assume_yes=0 keep_data=0 system=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      -y|--yes) assume_yes=1 ;;
      --keep-data|--keep-volumes) keep_data=1 ;;
      --system) system=1 ;;
      *)
        echo "[rt-docker] unknown clean option: $arg" >&2
        exit 2
        ;;
    esac
  done

  if [ "$assume_yes" -ne 1 ]; then
    echo "About to remove:"
    echo "  - compose containers and networks for project ${COMPOSE_PROJECT_NAME}"
    if [ "$keep_data" -eq 0 ]; then
      echo "  - compose named volumes (dind-data, go-mod, web-node-modules, npm-cache)"
    fi
    echo "  - host data dir (${PWNIX_HOST_DATA_DIR:-${RT_HOST_DATA_DIR:-./data}}) is preserved; back it up with ./scripts/pwnix-backup.sh"
    echo "  - locally built images ${COMPOSE_PROJECT_NAME}-rtd / -rtw / -gotool"
    echo "  - Docker build cache (docker builder prune -af) and dangling images"
    if [ "$system" -eq 1 ]; then
      echo "  - ALL unused Docker images/volumes/containers on this machine (--system)"
    fi
    printf "Continue? [y/N] "
    local reply=""
    read -r reply || true
    case "$reply" in
      y|Y|yes|YES) ;;
      *)
        echo "[rt-docker] aborted"
        exit 1
        ;;
    esac
  fi

  if [ "$keep_data" -eq 1 ]; then
    compose down --remove-orphans >/dev/null 2>&1 || true
  else
    compose down --remove-orphans --volumes >/dev/null 2>&1 || true
  fi

  local img
  for img in "${COMPOSE_PROJECT_NAME}-rtd" "${COMPOSE_PROJECT_NAME}-rtw" "${COMPOSE_PROJECT_NAME}-gotool"; do
    docker image rm -f "$img" >/dev/null 2>&1 || true
  done

  docker builder prune -af
  docker image prune -f
  if [ "$system" -eq 1 ]; then
    docker system prune -af --volumes
  fi
  echo "[rt-docker] clean complete"
}

cmd_fresh() {
  local keep_data=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      --keep-data|--keep-volumes) keep_data=1 ;;
      *)
        echo "[rt-docker] unknown fresh option: $arg" >&2
        exit 2
        ;;
    esac
  done

  if [ "$keep_data" -eq 1 ]; then
    cmd_clean --yes --keep-data
  else
    cmd_clean --yes
  fi
  need_docker
  echo "[rt-docker] rebuilding rtd rtw without cache..."
  compose build --no-cache rtd rtw
  cmd_up
}

if [ "$#" -lt 1 ]; then
  usage
  exit 1
fi

command="$1"
shift
case "$command" in
  build) cmd_build "$@" ;;
  up|start) cmd_up ;;
  deploy) cmd_deploy ;;
  fresh) cmd_fresh "$@" ;;
  down|stop) cmd_down ;;
  status|ps) cmd_status ;;
  logs) cmd_logs "$@" ;;
  token) cmd_token ;;
  rotate-token) cmd_rotate_token "$@" ;;
  metrics) cmd_metrics "$@" ;;
  test) cmd_test "$@" ;;
  backup) cmd_backup "$@" ;;
  restore) cmd_restore "$@" ;;
  certify) cmd_certify "$@" ;;
  clean|prune) cmd_clean "$@" ;;
  help|-h|--help) usage ;;
  *)
    echo "[rt-docker] unknown command: $command" >&2
    usage >&2
    exit 2
    ;;
esac

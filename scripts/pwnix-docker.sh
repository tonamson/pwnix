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
  test [go|web|all]      Run Go/web tests in containers (default: all)
  clean [options]        Remove project containers, volumes, images, build cache
                          (host data dir ./data is always preserved; back up via
                          scripts/pwnix-backup.sh)
        --yes             Do not ask for confirmation
        --keep-data       Keep named volumes (dind-data, go/npm caches)
        --system          Also run `docker system prune -af --volumes` (WARNING:
                          removes ALL unused Docker images/volumes/containers on
                          this machine, including other projects)
  backup                Consistent backup of host data dir to ./backups
  restore <archive>     Restore a backup archive (stops rtd/rtw first)
  help | -h | --help     Show this help

Examples:
  ./scripts/pwnix-docker.sh deploy
  ./scripts/pwnix-docker.sh fresh
  ./scripts/pwnix-docker.sh clean --yes
  ./scripts/pwnix-docker.sh test
  ./scripts/pwnix-docker.sh backup
  ./scripts/pwnix-docker.sh restore backups/pwnix-data-20261219T080000Z.tar.gz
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
  echo "[rt-docker] starting dind rtd rtw..."
  compose up -d --remove-orphans --wait dind rtd rtw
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
  "$ROOT/scripts/pwnix-backup.sh" backup "$@"
}

cmd_restore() {
  need_docker
  "$ROOT/scripts/pwnix-backup.sh" restore "$@"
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
  test) cmd_test "$@" ;;
  backup) cmd_backup "$@" ;;
  restore) cmd_restore "$@" ;;
  clean|prune) cmd_clean "$@" ;;
  help|-h|--help) usage ;;
  *)
    echo "[rt-docker] unknown command: $command" >&2
    usage >&2
    exit 2
    ;;
esac

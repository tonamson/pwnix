#!/usr/bin/env bash
# Operator helper for the isolated hybrid APT lab (compose profile "lab-apt":
# Samba AD DC + Alpine member on lab-apt-net). Never uses a global
# `docker compose down`: only the lab-apt services are stopped/removed and the
# lab-apt network is cleaned up best-effort. The named pwnix-lab-vm-images volume
# and the rest of the stack (including dind/rtd/rtw) are never touched.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Pin the compose project so running from a worktree/other path does not
# create duplicate resources.
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

LAB_APT_IP="${PWNIX_LAB_APT_IP:-${RT_LAB_APT_IP:-172.33.10.10}}"
LAB_APT_SERVICE="samba-ad"
MEMBER_SERVICE="member"

usage() {
  cat <<USAGE
Pwnix — hybrid APT lab helper (Samba AD DC + Linux member)

Usage: ./scripts/pwnix-lab-apt.sh <command>

Commands:
  up | lab-up           Build/start samba-ad and member (profile "lab-apt") and wait healthy
  down | lab-down       Stop/remove only the lab-apt containers and network (never global down)
  status | lab-status   Show lab-apt container status
  help | -h | --help    Show this help

Environment overrides (set subnet and static IP together when 172.33.10.0/24
is already allocated):
  PWNIX_LAB_APT_SUBNET   lab-apt-net subnet (default 172.33.10.0/24)
  PWNIX_LAB_APT_IP       samba-ad static IPv4 address (default 172.33.10.10)
  PWNIX_SAMBA_REALM      Samba realm (default LAB.RT)
  PWNIX_SAMBA_DOMAIN     Samba NetBIOS domain (default LAB)
  PWNIX_SAMBA_ADMIN_PASSWORD  required lab-only admin password (no default)
  PWNIX_SAMBA_SEED_FIXTURES   seed svc_sql/alice/bob/rt_operator when "1"
                           (default "0"; changes lab directory state)
  PWNIX_SAMBA_USER_PASSWORD   required fixture password when seeding is enabled;
                           no default is baked into the repo or image

Networking:
  samba-ad: 172.33.10.10 (LDAP 389, Kerberos 88, SMB 445)
  member:   Alpine client on lab-apt-net (not attached to control or dind-net)
USAGE
}

require_seed_env() {
  if [ -z "${PWNIX_SAMBA_ADMIN_PASSWORD:-${RT_SAMBA_ADMIN_PASSWORD:-}}" ]; then
    echo "[pwnix-lab-apt] PWNIX_SAMBA_ADMIN_PASSWORD is required (no baked-in default)" >&2
    exit 2
  fi
  if [ "${PWNIX_SAMBA_SEED_FIXTURES:-${RT_SAMBA_SEED_FIXTURES:-0}}" != "1" ]; then
    return 0
  fi
  if [ -z "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD:-}}" ]; then
    echo "[pwnix-lab-apt] PWNIX_SAMBA_SEED_FIXTURES=1 requires PWNIX_SAMBA_USER_PASSWORD" >&2
    exit 2
  fi
}

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "[pwnix-lab-apt] docker not found on PATH" >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "[pwnix-lab-apt] Docker daemon is not running (start Docker Desktop / dockerd)" >&2
    exit 1
  fi
}

compose() {
  docker compose --profile lab-apt "$@"
}

cmd_up() {
  need_docker
  require_seed_env
  echo "[pwnix-lab-apt] starting lab-apt services (samba-ad, member) on ${LAB_APT_IP}..."
  compose up -d --wait "$LAB_APT_SERVICE" "$MEMBER_SERVICE"
  echo "[pwnix-lab-apt] lab-apt is up (samba-ad=${LAB_APT_IP})"
}

cmd_down() {
  need_docker
  echo "[pwnix-lab-apt] stopping lab-apt services only..."
  compose stop "$LAB_APT_SERVICE" "$MEMBER_SERVICE" >/dev/null 2>&1 || true
  compose rm -f "$LAB_APT_SERVICE" "$MEMBER_SERVICE" >/dev/null 2>&1 || true
  docker network rm "${COMPOSE_PROJECT_NAME}_lab-apt-net" >/dev/null 2>&1 || true
  echo "[pwnix-lab-apt] lab-apt stopped (no global compose down; volumes untouched)"
}

cmd_status() {
  need_docker
  compose ps "$LAB_APT_SERVICE" "$MEMBER_SERVICE"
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
    echo "[pwnix-lab-apt] unknown command: $command" >&2
    usage >&2
    exit 2
    ;;
esac

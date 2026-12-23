#!/usr/bin/env bash
# Operator helper for the isolated V2 U5 lab-web validation targets
# (compose profile "lab-web": Juice Shop, WebGoat, OWASP Benchmark, DVWA).
# Never runs a global compose down; only the lab-web services and the
# project-scoped lab-web-net are touched. New lab-web services publish no
# host ports; legacy lab/lab-webgoat retain their pre-existing loopback-only
# OWASP validation mappings and are validated to never bind a non-loopback
# address.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
LAB_WEB_SERVICES=(lab lab-webgoat lab-web-owasp-benchmark lab-web-dvwa)
LEGACY_PORT_SERVICES=(lab lab-webgoat)
ZERO_PORT_SERVICES=(lab-web-owasp-benchmark lab-web-dvwa)
LAB_WEB_NET="${COMPOSE_PROJECT_NAME}_lab-web-net"
FORBIDDEN_NETWORKS=(
  "${COMPOSE_PROJECT_NAME}_control"
  "control"
  "${COMPOSE_PROJECT_NAME}_dind-net"
  "dind-net"
)

network_is_forbidden() {
  local networks="$1" forbidden
  for forbidden in "${FORBIDDEN_NETWORKS[@]}"; do
    if printf '%s' "$networks" | grep -Fq "\"${forbidden}\":"; then
      printf '%s' "$forbidden"
      return 0
    fi
  done
  return 1
}

usage() {
  cat <<USAGE
Pwnix — V2 U5 lab-web helper (compose profile "lab-web")

Usage: ./scripts/pwnix-lab-web.sh <up|down|status|attach-dind|detach-dind|help>

Commands:
  up             Build/start lab-web services (lab, lab-webgoat,
                 lab-web-owasp-benchmark, lab-web-dvwa) and wait healthy/running
  down           Stop/remove only the lab-web services and project lab-web-net
  status         Show lab-web containers, network isolation and published ports
  attach-dind    Idempotently attach the running compose dind container to
                 ${LAB_WEB_NET} (lab-only explicit request)
  detach-dind    Idempotently disconnect dind from ${LAB_WEB_NET}
  help           Show this help

Environment:
  COMPOSE_PROJECT_NAME          compose project (default pwnix)
  PWNIX_LAB_WEB_ATTACH_DIND=1   attach dind during up (default 0)
  PWNIX_LAB_WEB_SUBNET          lab-web-net subnet (default 172.35.10.0/24)

Safety: new lab-web services (OWASP Benchmark, DVWA) publish NO host ports and
join only the internal lab-web-net. Legacy lab-lab/WebGoat keep their existing
loopback-only mappings (declared for the lab-owasp10 validation profile). The
script fails if a lab-web container binds any non-loopback port, joins host
networking, or joins control/dind-net. Never expose this lab publicly.
USAGE
}

fail() {
  echo "[pwnix-lab-web] FAIL: $*" >&2
  exit 1
}

need_docker() {
  command -v docker >/dev/null 2>&1 || fail "docker not found on PATH"
  docker compose version >/dev/null 2>&1 || fail "docker compose v2 is required"
  docker info >/dev/null 2>&1 || fail "Docker daemon is not running"
}

compose() {
  docker compose --profile lab-web "$@"
}

require_profile() {
  local services
  services="$(compose config --services 2>/dev/null || true)"
  printf '%s\n' "$services" | grep -qx 'lab-web-owasp-benchmark' ||
    fail "lab-web profile/services are unavailable in compose.yaml"
  printf '%s\n' "$services" | grep -qx 'lab-web-dvwa' ||
    fail "lab-web profile/services are unavailable in compose.yaml"
}

dind_container() {
  docker compose ps -q dind 2>/dev/null | head -n 1 || true
}

container_id() {
  compose ps -q "$1" 2>/dev/null | head -n 1 || true
}

attach_dind() {
  local dind
  dind="$(dind_container)"
  [ -n "$dind" ] || fail "no running dind container found for project ${COMPOSE_PROJECT_NAME}"
  if docker inspect -f '{{json .NetworkSettings.Networks}}' "$dind" 2>/dev/null | grep -q "\"${LAB_WEB_NET}\""; then
    echo "[pwnix-lab-web] dind already attached to ${LAB_WEB_NET}"
    return 0
  fi
  docker network inspect "${LAB_WEB_NET}" >/dev/null 2>&1 || fail "network ${LAB_WEB_NET} does not exist; run up first"
  docker network connect "${LAB_WEB_NET}" "$dind"
  echo "[pwnix-lab-web] attached dind to ${LAB_WEB_NET} (lab-only explicit request)"
}

detach_dind() {
  local dind
  dind="$(dind_container)"
  [ -n "$dind" ] || return 0
  if docker inspect -f '{{json .NetworkSettings.Networks}}' "$dind" 2>/dev/null | grep -q "\"${LAB_WEB_NET}\""; then
    docker network disconnect "${LAB_WEB_NET}" "$dind" >/dev/null 2>&1 || true
    echo "[pwnix-lab-web] detached dind from ${LAB_WEB_NET}"
  fi
}

validate_ports() {
  local svc cid ports netmode networks
  for svc in "${LAB_WEB_SERVICES[@]}"; do
    cid="$(container_id "$svc")"
    [ -n "$cid" ] || continue
    netmode="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$cid" 2>/dev/null || echo unknown)"
    [ "$netmode" != "host" ] || fail "${svc} uses host network mode"
    networks="$(docker inspect -f '{{json .NetworkSettings.Networks}}' "$cid" 2>/dev/null || echo '{}')"
    local forbidden
    if forbidden="$(network_is_forbidden "$networks")"; then
      fail "${svc} is attached to forbidden control/dind network ${forbidden}: ${networks}"
    fi
    ports="$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$cid" 2>/dev/null || echo '{}')"
    for zero_svc in "${ZERO_PORT_SERVICES[@]}"; do
      if [ "$svc" = "$zero_svc" ]; then
        case "$ports" in
          null|"{}"|"map[]"|'') ;;
          *) fail "${svc} must not publish host ports: ${ports}" ;;
        esac
      fi
    done
    for legacy_svc in "${LEGACY_PORT_SERVICES[@]}"; do
      if [ "$svc" = "$legacy_svc" ]; then
        if printf '%s' "$ports" | grep -Eq '"HostIp":"(0\.0\.0\.0|::)"|"HostIp":""'; then
          fail "${svc} publishes a non-loopback host port: ${ports}"
        fi
      fi
    done
  done
  if docker network inspect "${LAB_WEB_NET}" >/dev/null 2>&1; then
    local internal
    internal="$(docker network inspect -f '{{.Internal}}' "${LAB_WEB_NET}" 2>/dev/null || echo false)"
    [ "$internal" = "true" ] || fail "${LAB_WEB_NET} must be an internal network"
  fi
}

cmd_up() {
  need_docker
  require_profile
  echo "[pwnix-lab-web] starting lab-web services (${LAB_WEB_SERVICES[*]}) on ${LAB_WEB_NET}..."
  compose up -d --wait "${LAB_WEB_SERVICES[@]}" || fail "compose up failed for lab-web services"
  if [ "${PWNIX_LAB_WEB_ATTACH_DIND:-0}" = "1" ]; then
    attach_dind
  fi
  validate_ports
  echo "[pwnix-lab-web] up ok (lab-web-net internal; no non-loopback host ports)"
}

cmd_down() {
  need_docker
  require_profile
  detach_dind
  echo "[pwnix-lab-web] stopping/removing ONLY ${LAB_WEB_SERVICES[*]}..."
  compose stop "${LAB_WEB_SERVICES[@]}" >/dev/null 2>&1 || true
  compose rm -f "${LAB_WEB_SERVICES[@]}" >/dev/null 2>&1 || true
  docker network rm "${LAB_WEB_NET}" >/dev/null 2>&1 || true
  echo "[pwnix-lab-web] down ok (no global compose down; other services/volumes untouched)"
}

cmd_status() {
  need_docker
  require_profile
  echo "[pwnix-lab-web] project=${COMPOSE_PROJECT_NAME} profile=lab-web"
  compose ps -a "${LAB_WEB_SERVICES[@]}" || true
  if docker network inspect "${LAB_WEB_NET}" >/dev/null 2>&1; then
    echo "[pwnix-lab-web] ${LAB_WEB_NET} internal=$(docker network inspect -f '{{.Internal}}' "${LAB_WEB_NET}")"
  else
    echo "[pwnix-lab-web] ${LAB_WEB_NET} not created"
  fi
  validate_ports
  echo "[pwnix-lab-web] status ok"
}

if [ "${PWNIX_LAB_WEB_HELPERS_ONLY:-0}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

if [ "$#" -lt 1 ]; then
  usage
  exit 2
fi

action="$1"
shift
case "$action" in
  up|lab-up) cmd_up ;;
  down|lab-down) cmd_down ;;
  status|lab-status) cmd_status ;;
  attach-dind) need_docker; require_profile; LAB_WEB_NET="${LAB_WEB_NET}" attach_dind ;;
  detach-dind) need_docker; detach_dind ;;
  help|-h|--help) usage ;;
  *) usage >&2; exit 2 ;;
esac

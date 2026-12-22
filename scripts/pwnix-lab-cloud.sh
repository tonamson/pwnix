#!/usr/bin/env bash
# V2 U3 lab-cloud helper: manages the optional pinned LocalStack lab-cloud
# profile on the isolated lab-cloud-net network (default 172.34.10.0/24,
# override with PWNIX_LAB_CLOUD_SUBNET / RT_LAB_CLOUD_SUBNET). No host ports are
# ever published and dind is never attached by default; set
# PWNIX_LAB_CLOUD_ATTACH_DIND=1 to explicitly connect the running dind
# container to lab-cloud-net (lab-only) and the script disconnects it on down.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
SERVICE="${PWNIX_LAB_CLOUD_SERVICE:-lab-cloud-localstack}"
SUBNET="${PWNIX_LAB_CLOUD_SUBNET:-${RT_LAB_CLOUD_SUBNET:-172.34.10.0/24}}"

usage() {
  cat <<'EOF'
Usage: scripts/pwnix-lab-cloud.sh <up|down|kill-switch|status|smoke> [--help]

Commands:
  up      Start the pinned LocalStack lab-cloud service (profile lab-cloud) on
          internal network lab-cloud-net (subnet PWNIX_LAB_CLOUD_SUBNET,
          default 172.34.10.0/24). Optionally attach the running dind container
          when PWNIX_LAB_CLOUD_ATTACH_DIND=1 (lab-only explicit attach).
  down    Stop/remove the lab-cloud profile services and detach dind if this
          script attached it.
  kill-switch  Emergency teardown: same as down (only lab-cloud profile
          services are touched; never runs a global compose down).
  status  Show compose containers/networks, published-port and host-mount
          assertions.
  smoke   Run scripts/lab-cloud-smoke.sh with PWNIX_LAB_CLOUD_LIVE=1,
          PWNIX_LAB_CLOUD_LOCALSTACK=1 and PWNIX_M7_LAB_SMOKE=1 (default;
          seeds S3 bucket/IAM user and validates vault-backed materialization;
          real provider resource cleanup APIs are not implemented and fail
          closed).

Environment:
  COMPOSE_PROJECT_NAME          compose project (default pwnix)
  PWNIX_LAB_CLOUD_SUBNET        lab-cloud-net subnet (default 172.34.10.0/24)
  PWNIX_LAB_CLOUD_ATTACH_DIND   set to 1 to explicitly attach dind (lab-only)
  PWNIX_LAB_CLOUD_LOCALSTACK    set to 1 for LocalStack live smoke
  PWNIX_M7_LAB_SMOKE            set to 1 to run the Go live cloud/vault smoke
                                (smoke subcommand defaults it to 1)
  PWNIX_LAB_CLOUD_REGION        AWS region for LocalStack (default us-east-1)
  PWNIX_KEEP_LAB_CLOUD          keep services running after smoke (default off)

Safety: the profile publishes no host ports, mounts no host paths/socket, and
joins only the internal lab-cloud-net network. Never point it at production
cloud accounts.
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  up|down|kill-switch|status|smoke) ACTION="$1" ;;
  *) usage >&2; exit 2 ;;
esac
if [ "${2:-}" = "--help" ]; then usage; exit 0; fi

fail() { echo "[pwnix-lab-cloud] FAIL: $*" >&2; exit 1; }

compose_ok() { command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; }

dind_container() {
  docker compose ps -q dind 2>/dev/null | head -n 1 || true
}

network_name() {
  echo "${COMPOSE_PROJECT_NAME}_lab-cloud-net"
}

attach_dind_if_requested() {
  if [ "${PWNIX_LAB_CLOUD_ATTACH_DIND:-${RT_LAB_CLOUD_ATTACH_DIND:-0}}" != "1" ]; then
    return 0
  fi
  local dind net
  dind="$(dind_container)"
  [ -n "$dind" ] || fail "PWNIX_LAB_CLOUD_ATTACH_DIND=1 requires a running dind container"
  net="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$(docker compose --profile lab-cloud ps -q "$SERVICE" | head -n 1)")"
  [ -n "$net" ] || net="$(network_name)"
  if docker inspect -f '{{json .NetworkSettings.Networks}}' "$dind" | grep -q "\"${net}\""; then
    echo "[pwnix-lab-cloud] dind already attached to ${net}"
    return 0
  fi
  docker network connect --alias lab-cloud-localstack "$dind" "$net"
  echo "[pwnix-lab-cloud] attached dind to ${net} (lab-only explicit request)"
}

detach_dind() {
  local dind net
  dind="$(dind_container)"
  net="$(network_name)"
  [ -n "$dind" ] || return 0
  if docker inspect -f '{{json .NetworkSettings.Networks}}' "$dind" 2>/dev/null | grep -q "\"${net}\""; then
    docker network disconnect "$net" "$dind" >/dev/null 2>&1 || true
    echo "[pwnix-lab-cloud] detached dind from ${net}"
  fi
}

assert_no_published_ports() {
  local cid ports mounts
  cid="$(docker compose --profile lab-cloud ps -q "$SERVICE" 2>/dev/null | head -n 1 || true)"
  [ -n "$cid" ] || return 0
  ports="$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$cid")"
  case "$ports" in
    null|"{}"|"map[]") ;;
    *) fail "lab-cloud service published host ports: ${ports}" ;;
  esac
  local netmode
  netmode="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$cid" 2>/dev/null || echo '')"
  case "$netmode" in
    host) fail "lab-cloud service attached to host network namespace (NetworkMode=host)" ;;
  esac
  mounts="$(docker inspect -f '{{json .Mounts}}' "$cid" 2>/dev/null || echo '[]')"
  case "$mounts" in
    *'"Type":"bind"'*|*'"Source":"/var/run/docker.sock"'*)
      fail "lab-cloud service has a host bind mount: ${mounts}" ;;
  esac
}

validate_compose_config() {
  docker compose --profile lab-cloud config >/dev/null || fail "docker compose --profile lab-cloud config failed"
}

case "$ACTION" in
  up)
    compose_ok || fail "docker compose is required"
    validate_compose_config
    echo "[pwnix-lab-cloud] subnet=${SUBNET} service=${SERVICE}"
    docker compose --profile lab-cloud up -d --wait "$SERVICE" || fail "compose up ${SERVICE} failed"
    attach_dind_if_requested
    assert_no_published_ports
    echo "[pwnix-lab-cloud] up ok"
    ;;
  down|kill-switch)
    compose_ok || fail "docker compose is required"
    validate_compose_config
    detach_dind
    docker compose --profile lab-cloud stop "$SERVICE" >/dev/null 2>&1 || true
    docker compose --profile lab-cloud rm -f "$SERVICE" >/dev/null 2>&1 || true
    if [ "$ACTION" = "kill-switch" ]; then
      echo "[pwnix-lab-cloud] kill-switch ok (only ${SERVICE} stopped/removed; dind detached if attached)"
    else
      echo "[pwnix-lab-cloud] down ok"
    fi
    ;;
  status)
    compose_ok || fail "docker compose is required"
    validate_compose_config
    docker compose --profile lab-cloud ps "$SERVICE" || true
    assert_no_published_ports
    echo "[pwnix-lab-cloud] status ok (no published host ports or host bind mounts)"
    ;;
  smoke)
    compose_ok || fail "docker compose is required"
    PWNIX_LAB_CLOUD_LIVE=1 PWNIX_LAB_CLOUD_LOCALSTACK=1 PWNIX_M7_LAB_SMOKE="${PWNIX_M7_LAB_SMOKE:-1}" PWNIX_LAB_CLOUD_ATTACH_DIND="${PWNIX_LAB_CLOUD_ATTACH_DIND:-0}" \
      bash "${SELF_DIR}/lab-cloud-smoke.sh"
    ;;
esac

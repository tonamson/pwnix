#!/usr/bin/env bash
# Optional lab-cloud smoke checks for the M7 cloud pack.
#
# Always runs script syntax + compose config checks (when docker compose is
# available). The live mock smoke is double-gated: PWNIX_LAB_CLOUD_LIVE=1 enables
# starting the isolated lab-cloud mock and explicitly attaching the dind
# container to lab-cloud-net; PWNIX_M7_LAB_SMOKE=1 additionally runs the Go dind
# smokes (TestM7LabCloudSmoke for lab-cloud reachability plus
# TestM7RunnerLiveSmoke for post-start secret injection visibility/mode and
# hardened lab service resource lifecycle). All credentials used here are dummy
# test values and the endpoint is the local mock (no live cloud provider calls).
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
SELF="${SELF_DIR}/$(basename "$0")"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
LAB_CLOUD_PORT="${PWNIX_LAB_CLOUD_PORT:-${RT_LAB_CLOUD_PORT:-4566}}"

DIND_CONTAINER=""
LAB_CLOUD_NETWORK=""
ATTACHED_DIND=0
STARTED_LAB_CLOUD=0

usage() {
  cat <<'EOF'
Usage: scripts/lab-cloud-smoke.sh [--help]

Checks:
  1. bash/sh syntax check of this script (always).
  2. `docker compose --profile lab-cloud config` when docker compose is
     available; default compose stays unaffected.
  3. Live optional mock smoke only when PWNIX_LAB_CLOUD_LIVE=1:
     - starts the isolated `lab-cloud` mock service (profile lab-cloud,
       network lab-cloud-net, no published ports, never on control/dind-net);
     - attaches the running dind container to lab-cloud-net with the explicit
       attach_lab_cloud_to_dind helper:
         docker network connect --alias lab-cloud "$DIND_CONTAINER" "$LAB_CLOUD_NETWORK"
       and resolves the mock IP via:
         docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$LAB_CLOUD_CONTAINER"
       to set the double-opt-in mock endpoint http://<ip>:<port>;
     - exports dummy credentials (AWS_ACCESS_KEY_ID=test,
       AWS_SECRET_ACCESS_KEY=test, AWS_SESSION_TOKEN=test,
       AWS_DEFAULT_REGION=us-east-1) and endpoint PWNIX_LAB_CLOUD_ENDPOINT;
     - verifies reachability from inside dind (wget over the attached
       lab-cloud-net) and, when PWNIX_M7_LAB_SMOKE=1, runs the Go dind smokes
       TestM7LabCloudSmoke (lab-cloud reachability) and TestM7RunnerLiveSmoke
       (secret injection visibility/mode + hardened service lifecycle) via
       gotool-dind;
     - disconnects dind from lab-cloud-net and stops lab-cloud in a trap
       unless PWNIX_KEEP_LAB_CLOUD=1.

Environment:
  PWNIX_LAB_CLOUD_LIVE=1   enable the live mock smoke (unset => skip with reason)
  PWNIX_M7_LAB_SMOKE=1     additionally run the Go dind smoke (unset => skip)
  PWNIX_LAB_CLOUD_LOCALSTACK=1  start/seed pinned LocalStack lab-cloud-localstack
                                and validate vault-backed materialization
                                (live only; real provider cleanup API is
                                unsupported and fails closed)
  PWNIX_LAB_CLOUD_SUBNET   lab-cloud-net subnet (default 172.34.10.0/24)
  PWNIX_KEEP_LAB_CLOUD=1   keep lab-cloud running/attached after the smoke
  PWNIX_LAB_CLOUD_PORT     mock port (default 4566)
  COMPOSE_PROJECT_NAME  compose project (default pwnix)

When PWNIX_LAB_CLOUD_LIVE is not 1 the script prints an explicit skip reason and
exits 0 after syntax/compose checks. When enabled and docker/dind/compose are
unavailable the script fails clearly (non-zero).
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  "")
    ;;
  *)
    echo "[lab-cloud-smoke] unknown argument: $1 (use --help)" >&2
    exit 2
    ;;
esac

fail() {
  echo "[lab-cloud-smoke] FAIL: $*" >&2
  exit 1
}

# Always syntax-check this script.
if command -v bash >/dev/null 2>&1; then
  bash -n "$SELF" || fail "bash -n syntax check failed for $SELF"
else
  sh -n "$SELF" || fail "sh -n syntax check failed for $SELF"
fi

assert_container_hardened() {
  local cid="$1" label="$2" ports mounts netmode
  [ -n "$cid" ] || fail "${label} container id missing"
  ports="$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$cid")"
  case "$ports" in
    null|"{}"|"map[]") ;;
    *) fail "${label} published host ports: ${ports}" ;;
  esac
  netmode="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$cid" 2>/dev/null || echo '')"
  case "$netmode" in
    host) fail "${label} attached to host network namespace (NetworkMode=host)" ;;
  esac
  mounts="$(docker inspect -f '{{json .Mounts}}' "$cid" 2>/dev/null || echo '[]')"
  case "$mounts" in
    *'"Type":"bind"'*|*'"Source":"/var/run/docker.sock"'*)
      fail "${label} has a host bind mount/socket: ${mounts}" ;;
  esac
}

compose_available=0
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  compose_available=1
  if ! docker compose --profile lab-cloud config >/dev/null; then
    fail "docker compose --profile lab-cloud config failed"
  fi
  echo "[lab-cloud-smoke] PASS: compose config valid (--profile lab-cloud)"
else
  echo "[lab-cloud-smoke] SKIP: docker/docker compose unavailable; compose config check skipped"
fi

if [ "${PWNIX_LAB_CLOUD_LIVE:-${RT_LAB_CLOUD_LIVE:-0}}" != "1" ]; then
  echo "[lab-cloud-smoke] SKIP: PWNIX_LAB_CLOUD_LIVE not set; live lab-cloud smoke skipped (syntax/compose checks ran)"
  exit 0
fi

[ "$compose_available" -eq 1 ] || fail "PWNIX_LAB_CLOUD_LIVE=1 requires docker and docker compose"
docker info >/dev/null 2>&1 || fail "Docker daemon is not running (required for PWNIX_LAB_CLOUD_LIVE=1)"

cleanup() {
  if [ "${PWNIX_KEEP_LAB_CLOUD:-${RT_KEEP_LAB_CLOUD:-0}}" = "1" ]; then
    echo "[lab-cloud-smoke] PWNIX_KEEP_LAB_CLOUD=1: keeping lab-cloud running/attached"
    return
  fi
  if [ "$ATTACHED_DIND" -eq 1 ] && [ -n "$DIND_CONTAINER" ] && [ -n "$LAB_CLOUD_NETWORK" ]; then
    docker network disconnect "$LAB_CLOUD_NETWORK" "$DIND_CONTAINER" >/dev/null 2>&1 || true
    echo "[lab-cloud-smoke] detached dind from ${LAB_CLOUD_NETWORK}"
  fi
  if [ "$STARTED_LAB_CLOUD" -eq 1 ]; then
    docker compose --profile lab-cloud stop lab-cloud >/dev/null 2>&1 || true
    echo "[lab-cloud-smoke] stopped lab-cloud mock"
  fi
  if [ "${STARTED_LOCALSTACK:-0}" -eq 1 ]; then
    docker compose --profile lab-cloud stop lab-cloud-localstack >/dev/null 2>&1 || true
    echo "[lab-cloud-smoke] stopped lab-cloud-localstack"
  fi
}
trap cleanup EXIT INT TERM

DIND_CONTAINER="$(docker compose ps -q dind 2>/dev/null | head -n 1 || true)"
[ -n "$DIND_CONTAINER" ] || fail "dind container not found for project ${COMPOSE_PROJECT_NAME}; start the stack before live lab-cloud smoke"
dind_running="$(docker inspect -f '{{.State.Running}}' "$DIND_CONTAINER" 2>/dev/null || echo false)"
[ "$dind_running" = "true" ] || fail "dind container ${DIND_CONTAINER} is not running"

echo "[lab-cloud-smoke] starting isolated lab-cloud mock (profile lab-cloud)"
STARTED_LAB_CLOUD=1
if ! docker compose --profile lab-cloud up -d --wait lab-cloud; then
  fail "docker compose --profile lab-cloud up -d --wait lab-cloud failed"
fi
LAB_CLOUD_CONTAINER="$(docker compose --profile lab-cloud ps -q lab-cloud 2>/dev/null | head -n 1 || true)"
[ -n "$LAB_CLOUD_CONTAINER" ] || fail "lab-cloud container not found after compose up"

assert_container_hardened "$LAB_CLOUD_CONTAINER" "lab-cloud"
LAB_CLOUD_NETWORK="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$LAB_CLOUD_CONTAINER")"
[ -n "$LAB_CLOUD_NETWORK" ] || fail "could not resolve lab-cloud network"
LAB_CLOUD_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$LAB_CLOUD_CONTAINER")"
[ -n "$LAB_CLOUD_IP" ] || fail "could not resolve lab-cloud mock IP"
ENDPOINT="http://${LAB_CLOUD_IP}:${LAB_CLOUD_PORT}"
echo "[lab-cloud-smoke] lab-cloud network=${LAB_CLOUD_NETWORK} mock=${LAB_CLOUD_CONTAINER} endpoint=${ENDPOINT}"

# Explicit reachability helper: attach the dind container to the isolated
# lab-cloud network. dind is never on lab-cloud-net by default.
attach_lab_cloud_to_dind() {
  if docker inspect -f '{{json .NetworkSettings.Networks}}' "$DIND_CONTAINER" | grep -q "\"${LAB_CLOUD_NETWORK}\""; then
    echo "[lab-cloud-smoke] dind already attached to ${LAB_CLOUD_NETWORK}"
    return 0
  fi
  docker network connect --alias lab-cloud "$DIND_CONTAINER" "$LAB_CLOUD_NETWORK"
  ATTACHED_DIND=1
  echo "[lab-cloud-smoke] attached dind to ${LAB_CLOUD_NETWORK} (alias lab-cloud)"
}
attach_lab_cloud_to_dind

# Dummy credentials only; endpoint is the local mock (allowlisted + lab-cloud
# double opt-in in application settings). No live cloud API calls.
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_SESSION_TOKEN=test
export AWS_DEFAULT_REGION=us-east-1
export PWNIX_LAB_CLOUD_ENDPOINT="$ENDPOINT"

body="$(docker exec "$DIND_CONTAINER" wget -qO- --timeout=5 "${ENDPOINT}/" 2>/dev/null || true)"
case "$body" in
  *pwnix-lab-cloud-mock*) ;;
  *) fail "dind could not reach lab-cloud mock at ${ENDPOINT}/ (dummy creds, attached network ${LAB_CLOUD_NETWORK})" ;;
esac
echo "[lab-cloud-smoke] PASS: dind reached lab-cloud mock at ${ENDPOINT}/"

if [ "${PWNIX_M7_LAB_SMOKE:-${RT_M7_LAB_SMOKE:-0}}" = "1" ]; then
  echo "[lab-cloud-smoke] running Go dind smokes TestM7LabCloudSmoke + TestM7RunnerLiveSmoke (PWNIX_M7_LAB_SMOKE=1)"
  if ! docker compose --profile dind run --rm \
      -e PWNIX_M7_LAB_SMOKE=1 \
      -e PWNIX_LAB_CLOUD_ENDPOINT="$ENDPOINT" \
      gotool-dind go test ./internal/sandbox ./internal/labrunner -run 'TestM7LabCloudSmoke|TestM7RunnerLiveSmoke' -count=1 -v; then
    fail "Go dind smokes TestM7LabCloudSmoke/TestM7RunnerLiveSmoke failed (requires PWNIX_TOOLS_BUILD_LIVE=1 built pwnix-cloud-tools:local and pwnix-lab-tools:local images in dind)"
  fi
else
  echo "[lab-cloud-smoke] SKIP: PWNIX_M7_LAB_SMOKE not set; Go dind smokes (secret injection visibility/mode, service lifecycle, lab-cloud reachability) skipped"
fi

if [ "${PWNIX_LAB_CLOUD_LOCALSTACK:-${RT_LAB_CLOUD_LOCALSTACK:-0}}" = "1" ] || [ "${PWNIX_LAB_CLOUD_LOCALSTACK:-}" = "1" ]; then
  echo "[lab-cloud-smoke] starting pinned LocalStack (profile lab-cloud, internal lab-cloud-net only)"
  STARTED_LOCALSTACK=1
  docker compose --profile lab-cloud up -d --wait lab-cloud-localstack || fail "docker compose --profile lab-cloud up -d --wait lab-cloud-localstack failed"
  LS_CONTAINER="$(docker compose --profile lab-cloud ps -q lab-cloud-localstack 2>/dev/null | head -n 1 || true)"
  [ -n "$LS_CONTAINER" ] || fail "lab-cloud-localstack container not found after compose up"
  assert_container_hardened "$LS_CONTAINER" "lab-cloud-localstack"
  LS_NETWORK="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$LS_CONTAINER")"
  [ "$LS_NETWORK" = "lab-cloud-net" ] || [ "$LS_NETWORK" = "${COMPOSE_PROJECT_NAME}_lab-cloud-net" ] || fail "localstack attached to unexpected network: ${LS_NETWORK}"
  LS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$LS_CONTAINER")"
  [ -n "$LS_IP" ] || fail "could not resolve lab-cloud-localstack IP"
  # No published host ports / host bind mounts for lab-cloud services (asserted above).
  LS_ENDPOINT="http://${LS_IP}:${LAB_CLOUD_PORT}"
  echo "[lab-cloud-smoke] seeding LocalStack S3 bucket and IAM user at ${LS_ENDPOINT}"
  seeded=0
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if docker compose --profile lab-cloud exec -T lab-cloud-localstack sh -c \
        'awslocal s3 mb s3://pwnix-lab-smoke >/dev/null 2>&1 || true; awslocal iam create-user --user-name pwnix-lab-smoke >/dev/null 2>&1 || true; awslocal s3 ls >/dev/null 2>&1 && awslocal iam list-users >/dev/null 2>&1'; then
      seeded=1
      break
    fi
    sleep 2
  done
  [ "$seeded" -eq 1 ] || fail "LocalStack seeding failed (awslocal s3/iam)"
  echo "[lab-cloud-smoke] PASS: seeded LocalStack S3 bucket/IAM user (dummy lab account)"
  ls_body="$(docker exec "$DIND_CONTAINER" wget -qO- --timeout=5 "${LS_ENDPOINT}/_localstack/health" 2>/dev/null || true)"
  [ -n "$ls_body" ] || fail "dind could not reach LocalStack health at ${LS_ENDPOINT}/_localstack/health (network ${LS_NETWORK})"
  echo "[lab-cloud-smoke] PASS: dind reached LocalStack health at ${LS_ENDPOINT}/_localstack/health"
  if [ "${PWNIX_M7_LAB_SMOKE:-${RT_M7_LAB_SMOKE:-0}}" = "1" ]; then
    echo "[lab-cloud-smoke] running Go cloud vault materialization smoke (PWNIX_LAB_CLOUD_LIVE=1; fake-provider cleanup attestation is unit-tested only)"
    if ! docker compose --profile dind run --rm \
        -e PWNIX_LAB_CLOUD_LIVE=1 \
        -e PWNIX_LAB_CLOUD_ENDPOINT="$LS_ENDPOINT" \
        -e PWNIX_TOOLS_BUILD_LIVE= \
        gotool-dind go test ./internal/cloud -run 'TestCloudLabLiveSmoke' -count=1 -v; then
      fail "Go cloud live vault materialization smoke failed (requires PWNIX_LAB_CLOUD_LIVE=1 and LocalStack seed)"
    fi
  else
    echo "[lab-cloud-smoke] SKIP: PWNIX_M7_LAB_SMOKE not set; Go cloud vault materialization smoke skipped"
  fi
else
  echo "[lab-cloud-smoke] SKIP: PWNIX_LAB_CLOUD_LOCALSTACK not set; LocalStack seeding and vault materialization smoke skipped (mock reachability ran)"
fi

echo "[lab-cloud-smoke] PASS: lab-cloud smoke completed (endpoint=${ENDPOINT})"

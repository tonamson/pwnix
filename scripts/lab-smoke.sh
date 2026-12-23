#!/usr/bin/env bash
# Live smoke test for the M2 sandbox provisioning + OWASP Juice Shop lab target.
# Starts dind + rtw, waits for rtw provisioning, verifies guard/images, starts
# the lab profile, verifies host reachability, and verifies that an inner dind
# container on the rt-egress network can reach the lab static IP.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

LAB_IP="${PWNIX_LAB_IP:-${RT_LAB_IP:-172.31.240.10}}"
LAB_HOST_PORT="${PWNIX_LAB_HOST_PORT:-${RT_LAB_HOST_PORT:-3000}}"
LAB_HOST_URL="http://127.0.0.1:${LAB_HOST_PORT}"
LAB_SANDBOX_URL="http://${LAB_IP}:3000"
RTW_READY_TIMEOUT="${RTW_READY_TIMEOUT:-180}"
TMP_CONTAINER="pwnix-lab-smoke-$$"

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "[lab-smoke] docker not found on PATH" >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "[lab-smoke] Docker daemon is not running (start Docker Desktop / dockerd)" >&2
    exit 1
  fi
}

compose() {
  docker compose "$@"
}

cleanup() {
  compose exec -T dind docker rm -f "$TMP_CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "[lab-smoke] FAIL: $*" >&2
  exit 1
}

rtw_logs_since() {
  local since="$1"
  local id="$2"
  docker logs --since "$since" "$id" 2>&1 || true
}

need_docker

if [ -n "${PWNIX_LAB_SUBNET:-${RT_LAB_SUBNET:-}}" ] || [ -n "${PWNIX_LAB_IP:-${RT_LAB_IP:-}}" ]; then
  echo "[lab-smoke] NOTE: lab overrides active: subnet=${PWNIX_LAB_SUBNET:-${RT_LAB_SUBNET:-default}} ip=${LAB_IP}"
fi

echo "== 1/6 start dind + rtw and wait for provisioning =="
if ! compose up -d --wait dind rtw; then
  compose logs --tail=80 rtw >&2 || true
  fail "docker compose up -d --wait dind rtw failed"
fi
rtw_id="$(compose ps -q rtw | head -n1)"
[ -n "$rtw_id" ] || fail "rtw container not found after compose up"
rtw_since="$(docker inspect -f '{{.State.StartedAt}}' "$rtw_id")"

deadline=$((SECONDS + RTW_READY_TIMEOUT))
ready=0
while [ "$SECONDS" -lt "$deadline" ]; do
  rtw_logs="$(rtw_logs_since "$rtw_since" "$rtw_id")"
  if grep -q "rtw ready" <<<"$rtw_logs"; then
    ready=1
    break
  fi
  state="$(docker inspect -f '{{.State.Status}}' "$rtw_id" 2>/dev/null || true)"
  if [ "$state" = "exited" ] || [ "$state" = "dead" ]; then
    rtw_logs_since "$rtw_since" "$rtw_id" >&2
    fail "rtw exited before logging 'rtw ready' (state=$state)"
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  compose logs --tail=80 rtw >&2 || true
  fail "timed out after ${RTW_READY_TIMEOUT}s waiting for 'rtw ready' in rtw logs"
fi
rtw_logs_since "$rtw_since" "$rtw_id" | grep -E "rtguard ready|rtw ready" | tail -5 || true
echo "[lab-smoke] PASS: rtw provisioned (rtguard ready + rtw ready logged)"

echo "== 2/6 verify rtguard container running inside dind =="
guard_ps="$(compose exec -T dind docker ps --filter name=rtguard --format '{{.Names}} {{.Status}}')" \
  || fail "could not list containers inside dind"
printf '%s\n' "$guard_ps"
printf '%s\n' "$guard_ps" | grep -q '^rtguard Up' || fail "rtguard container is not running inside dind"
echo "[lab-smoke] PASS: rtguard running inside dind"

echo "== 3/6 verify sandbox images inside dind =="
images="$(compose exec -T dind docker images --format '{{.Repository}}:{{.Tag}}')" \
  || fail "could not list images inside dind"
printf '%s\n' "$images"
printf '%s\n' "$images" | grep -qx 'rtguard:local' || fail "image rtguard:local missing in dind"
printf '%s\n' "$images" | grep -qx 'pwnix-sandbox-web:local' || fail "image pwnix-sandbox-web:local missing in dind"
echo "[lab-smoke] PASS: rtguard:local and pwnix-sandbox-web:local present in dind"

echo "== 4/6 start lab (profile lab) =="
compose --profile lab up -d --wait lab || fail "docker compose --profile lab up -d --wait lab failed"
echo "[lab-smoke] PASS: lab service running"

echo "== 5/6 verify host reachability of lab =="
command -v curl >/dev/null 2>&1 || fail "curl is required on the host for this smoke test"
code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "${LAB_HOST_URL}/")" || fail "curl ${LAB_HOST_URL} failed"
[ "$code" = "200" ] || fail "expected HTTP 200 from ${LAB_HOST_URL}/, got ${code}"
echo "[lab-smoke] PASS: ${LAB_HOST_URL} reachable (HTTP ${code})"

echo "== 6/6 verify inner dind egress network can reach lab static IP =="
inner_body="$(compose exec -T dind docker run --name "$TMP_CONTAINER" --network rt-egress alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f \
  wget -qO- --timeout=5 "${LAB_SANDBOX_URL}/")" || fail "inner container on rt-egress could not fetch ${LAB_SANDBOX_URL}/"
compose exec -T dind docker rm -f "$TMP_CONTAINER" >/dev/null 2>&1 || true
printf '%s\n' "$inner_body" | grep -q 'OWASP Juice Shop' || fail "unexpected response body from ${LAB_SANDBOX_URL}/"
echo "[lab-smoke] PASS: inner rt-egress container reached ${LAB_SANDBOX_URL}/ (OWASP Juice Shop responded)"

echo
echo "[lab-smoke] ALL CHECKS PASSED"
echo "[lab-smoke] host URL: ${LAB_HOST_URL}; sandbox target: ${LAB_SANDBOX_URL}"

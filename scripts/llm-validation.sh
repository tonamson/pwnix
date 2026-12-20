#!/usr/bin/env bash
# End-to-end validation orchestration: start the Pwnix stack plus the
# OWASP Juice Shop lab profile, wait for rtw readiness and lab reachability,
# then run cmd/pwnixval against rtd with the local OpenAI-compatible provider.
#
# The preferred setup stores the LLM API key only in the rtd SQLite database as
# an encrypted provider profile (created via POST /api/v1/providers or the UI).
# When a provider profile with PWNIX_LLM_PROVIDER_NAME already exists, this script
# needs no LLM key at all. PWNIX_LLM_API_KEY (env or optional .env.validation) is
# only used if rtval must create a missing provider profile; secrets are never
# echoed or written to disk by this script. Do not run with `set -x`.
#
# Environment:
#   PWNIX_LLM_API_KEY            Optional; only needed to create a missing provider profile
#                             (preferred: store it in DB via API/UI; optional .env.validation)
#   PWNIX_LLM_BASE_URL           default http://host.docker.internal:20128/v1
#   PWNIX_LLM_MODEL              default cmd/deepseek/deepseek-v4.1-flash
#   PWNIX_LLM_PROVIDER_NAME      default "Local OpenAI-compatible LLM (validation)"
#   PWNIX_LAB_SUBNET             default 172.31.240.0/24 (compose lab-net subnet)
#   PWNIX_LAB_IP                 default 172.31.240.10 (scope/lab static IP)
#   PWNIX_LAB_PORT               default 3000 (lab port inside compose network / scope)
#   PWNIX_LAB_HOST_PORT          default 3000 (host published lab port for reachability check)
#   PWNIX_API_URL                default http://rtd:8787 (used from the gotool container)
#   PWNIX_GOAL                   default "Test http://<PWNIX_LAB_IP>:<PWNIX_LAB_PORT> for OWASP Top 10 issues"
#   PWNIX_BUDGET_TOKENS          default 0 (unlimited)
#   PWNIX_VALIDATION_TIMEOUT     default 1800 (seconds or Go duration)
#   PWNIX_APPROVAL_POLL_INTERVAL default 1s
#   PWNIX_KEEP_RATE_RULE         default 0 (set 1 to keep the temporary rate rule)
#   PWNIX_VALIDATION_OUT         default .superpowers/validation/llm-validation-summary-<timestamp>.json
#   PWNIX_VALIDATION_ENV_FILE    default <repo>/.env.validation
#   PWNIX_STOP_STACK             default 0 (set 1 to `docker compose down` on exit, keeps data volumes)
#   RTW_READY_TIMEOUT         default 180 (seconds to wait for "rtw ready" log)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

log() {
  echo "[llm-validation] $*"
}

fail() {
  echo "[llm-validation] ERROR: $*" >&2
  exit 1
}

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    fail "docker not found on PATH"
  fi
  if ! docker info >/dev/null 2>&1; then
    fail "Docker daemon is not running (start Docker Desktop / dockerd)"
  fi
}

compose() {
  docker compose "$@"
}

ENV_FILE="${PWNIX_VALIDATION_ENV_FILE:-${RT_VALIDATION_ENV_FILE:-$ROOT/.env.validation}}"
if [ -z "${PWNIX_LLM_API_KEY:-${RT_LLM_API_KEY:-}}" ] && [ -f "$ENV_FILE" ]; then
  log "loading validation environment from ${ENV_FILE} (secrets not echoed)"
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi
lab_subnet_override="${PWNIX_LAB_SUBNET:-${RT_LAB_SUBNET:-}}"
lab_ip_override="${PWNIX_LAB_IP:-${RT_LAB_IP:-}}"

export PWNIX_API_URL="${PWNIX_API_URL:-${RT_API_URL:-http://rtd:8787}}"
export PWNIX_LAB_SUBNET="${PWNIX_LAB_SUBNET:-${RT_LAB_SUBNET:-172.31.240.0/24}}"
export PWNIX_LAB_IP="${PWNIX_LAB_IP:-${RT_LAB_IP:-172.31.240.10}}"
export PWNIX_LAB_PORT="${PWNIX_LAB_PORT:-${RT_LAB_PORT:-3000}}"
export PWNIX_LAB_HOST_PORT="${PWNIX_LAB_HOST_PORT:-${RT_LAB_HOST_PORT:-3000}}"
export PWNIX_LLM_BASE_URL="${PWNIX_LLM_BASE_URL:-${RT_LLM_BASE_URL:-http://host.docker.internal:20128/v1}}"
export PWNIX_LLM_MODEL="${PWNIX_LLM_MODEL:-${RT_LLM_MODEL:-cmd/deepseek/deepseek-v4.1-flash}}"
export PWNIX_LLM_PROVIDER_NAME="${PWNIX_LLM_PROVIDER_NAME:-${RT_LLM_PROVIDER_NAME:-Local OpenAI-compatible LLM (validation)}}"
export PWNIX_BUDGET_TOKENS="${PWNIX_BUDGET_TOKENS:-${RT_BUDGET_TOKENS:-0}}"
export PWNIX_GOAL="${RT_GOAL:-Test http://${PWNIX_LAB_IP:-${RT_LAB_IP}}:${PWNIX_LAB_PORT:-${RT_LAB_PORT}} for OWASP Top 10 issues}"
export PWNIX_VALIDATION_TIMEOUT="${PWNIX_VALIDATION_TIMEOUT:-${RT_VALIDATION_TIMEOUT:-1800}}"
export PWNIX_APPROVAL_POLL_INTERVAL="${PWNIX_APPROVAL_POLL_INTERVAL:-${RT_APPROVAL_POLL_INTERVAL:-1s}}"
export PWNIX_KEEP_RATE_RULE="${PWNIX_KEEP_RATE_RULE:-${RT_KEEP_RATE_RULE:-0}}"
export PWNIX_STOP_STACK="${PWNIX_STOP_STACK:-${RT_STOP_STACK:-0}}"
RTW_READY_TIMEOUT="${RTW_READY_TIMEOUT:-180}"

if [ -z "${PWNIX_VALIDATION_OUT:-${RT_VALIDATION_OUT:-}}" ]; then
  PWNIX_VALIDATION_OUT=".superpowers/validation/llm-validation-summary-$(date +%Y%m%d-%H%M%S).json"
fi
case "${PWNIX_VALIDATION_OUT:-${RT_VALIDATION_OUT}}" in
  /*)
    case "${PWNIX_VALIDATION_OUT:-${RT_VALIDATION_OUT}}" in
      "$ROOT"/*) PWNIX_VALIDATION_OUT="${PWNIX_VALIDATION_OUT:-${RT_VALIDATION_OUT}}"; PWNIX_VALIDATION_OUT="${PWNIX_VALIDATION_OUT#"$ROOT"/}" ;;
      *) fail "PWNIX_VALIDATION_OUT must be relative to the repo or under ${ROOT} so the gotool container can write it" ;;
    esac
    ;;
esac
case "/${PWNIX_VALIDATION_OUT:-${RT_VALIDATION_OUT}}/" in
  */../*) fail "PWNIX_VALIDATION_OUT must not contain '..' path segments" ;;
esac
export PWNIX_VALIDATION_OUT
VALIDATION_OUT_HOST="$ROOT/${PWNIX_VALIDATION_OUT:-${RT_VALIDATION_OUT}}"
mkdir -p "$(dirname "$VALIDATION_OUT_HOST")"

cleanup() {
  if [ "${PWNIX_STOP_STACK:-${RT_STOP_STACK:-0}}" = "1" ]; then
    log "PWNIX_STOP_STACK=1: stopping stack (data volumes preserved)"
    compose --profile lab down --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

need_docker

if [ -n "$lab_subnet_override" ] || [ -n "$lab_ip_override" ]; then
  log "lab network override active: subnet=${PWNIX_LAB_SUBNET:-${RT_LAB_SUBNET}} ip=${PWNIX_LAB_IP:-${RT_LAB_IP}} port=${PWNIX_LAB_PORT:-${RT_LAB_PORT}}"
fi

log "starting dind + rtd + rtw"
if ! compose up -d --wait dind rtd rtw; then
  compose logs --tail=100 rtw >&2 || true
  fail "docker compose up -d --wait dind rtd rtw failed"
fi

log "starting OWASP Juice Shop lab (profile lab)"
if ! compose --profile lab up -d --wait lab; then
  compose logs --tail=100 lab >&2 || true
  fail "docker compose --profile lab up -d --wait lab failed"
fi

log "waiting for rtw readiness (timeout ${RTW_READY_TIMEOUT}s)"
rtw_id="$(compose ps -q rtw | head -n1)"
[ -n "$rtw_id" ] || fail "rtw container not found after compose up"
rtw_since="$(docker inspect -f '{{.State.StartedAt}}' "$rtw_id")"
deadline=$((SECONDS + RTW_READY_TIMEOUT))
ready=0
while [ "$SECONDS" -lt "$deadline" ]; do
  rtw_logs="$(docker logs --since "$rtw_since" "$rtw_id" 2>&1 || true)"
  if grep -q "rtw ready" <<<"$rtw_logs"; then
    ready=1
    break
  fi
  state="$(docker inspect -f '{{.State.Status}}' "$rtw_id" 2>/dev/null || true)"
  if [ "$state" = "exited" ] || [ "$state" = "dead" ]; then
    docker logs --since "$rtw_since" "$rtw_id" >&2 || true
    fail "rtw exited before logging 'rtw ready' (state=${state})"
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  compose logs --tail=100 rtw >&2 || true
  fail "timed out after ${RTW_READY_TIMEOUT}s waiting for 'rtw ready' in rtw logs"
fi
log "rtw is ready"

LAB_HOST_URL="http://127.0.0.1:${PWNIX_LAB_HOST_PORT:-${RT_LAB_HOST_PORT}}/"
log "checking lab reachability at ${LAB_HOST_URL}"
command -v curl >/dev/null 2>&1 || fail "curl is required on the host for the lab reachability check"
lab_ok=0
lab_code=""
for _ in $(seq 1 15); do
  lab_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "$LAB_HOST_URL" 2>/dev/null || true)"
  if [ "$lab_code" = "200" ]; then
    lab_ok=1
    break
  fi
  sleep 1
done
[ "$lab_ok" -eq 1 ] || fail "lab not reachable at ${LAB_HOST_URL} (last HTTP ${lab_code:-none})"
log "lab reachable (HTTP 200 at ${LAB_HOST_URL})"

if ! compose ps --status running --services | grep -qx "rtd"; then
  fail "rtd service is not running"
fi
auth_token="$(compose exec -T rtd cat /data/auth.token 2>/dev/null | tr -d '[:space:]')"
if [ -z "$auth_token" ]; then
  fail "operator token /data/auth.token is empty or unreadable"
fi
export PWNIX_AUTH_TOKEN="$auth_token"
unset auth_token

run_env_args=(
  -e PWNIX_API_URL
  -e PWNIX_AUTH_TOKEN
  -e PWNIX_LAB_IP
  -e PWNIX_LAB_PORT
  -e PWNIX_LLM_BASE_URL
  -e PWNIX_LLM_MODEL
  -e PWNIX_LLM_PROVIDER_NAME
  -e PWNIX_BUDGET_TOKENS
  -e PWNIX_GOAL
  -e PWNIX_VALIDATION_TIMEOUT
  -e PWNIX_APPROVAL_POLL_INTERVAL
  -e PWNIX_KEEP_RATE_RULE
  -e PWNIX_VALIDATION_OUT
)
if [ -n "${PWNIX_LLM_API_KEY:-${RT_LLM_API_KEY:-}}" ]; then
  export PWNIX_LLM_API_KEY
  run_env_args+=(-e PWNIX_LLM_API_KEY)
else
  log "PWNIX_LLM_API_KEY is not set: reusing an existing DB provider profile named \"${PWNIX_LLM_PROVIDER_NAME:-${RT_LLM_PROVIDER_NAME}}\" (store the key via POST /api/v1/providers or the UI; export PWNIX_LLM_API_KEY only if no profile exists yet)"
fi

log "running rtval (model=${PWNIX_LLM_MODEL:-${RT_LLM_MODEL}}, target=http://${PWNIX_LAB_IP:-${RT_LAB_IP}}:${PWNIX_LAB_PORT:-${RT_LAB_PORT}}, timeout=${PWNIX_VALIDATION_TIMEOUT:-${RT_VALIDATION_TIMEOUT}})"
log "summary output (host): ${VALIDATION_OUT_HOST}"
rc=0
compose run --rm -T \
  "${run_env_args[@]}" \
  gotool go run ./cmd/pwnixval || rc=$?

if [ -f "$VALIDATION_OUT_HOST" ]; then
  log "summary file: ${VALIDATION_OUT_HOST}"
else
  echo "[llm-validation] WARN: summary file was not written: ${VALIDATION_OUT_HOST}" >&2
fi

if [ "$rc" -ne 0 ]; then
  echo "[llm-validation] validation FAILED (exit code ${rc})" >&2
  exit "$rc"
fi
log "validation completed successfully"
log "summary file: ${VALIDATION_OUT_HOST}"

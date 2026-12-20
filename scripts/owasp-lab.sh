#!/usr/bin/env bash
# OWASP Top 10 validation lab helper (compose profile "lab-owasp10").
#
# Starts/stops/inspects ONLY the three local, deliberately vulnerable lab
# targets: Juice Shop (lab), WebGoat (lab-webgoat), WrongSecrets
# (lab-wrongsecrets). It never starts or stops dind/rtd/rtw/unrelated stacks.
# All host ports are bound to 127.0.0.1 only. NEVER expose this lab publicly
# and tear it down after validation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

LAB_SERVICES=(lab lab-webgoat lab-wrongsecrets)
LAB_PROFILE="lab-owasp10"
SMOKE_TIMEOUT="${PWNIX_OWASP_SMOKE_TIMEOUT:-${RT_OWASP_SMOKE_TIMEOUT:-60}}"

LAB_IP="${PWNIX_LAB_IP:-${RT_LAB_IP:-172.31.240.10}}"
WEBGOAT_IP="${PWNIX_OWASP_WEBGOAT_IP:-${RT_OWASP_WEBGOAT_IP:-172.31.240.11}}"
WRONGSECRETS_IP="${PWNIX_OWASP_WRONGSECRETS_IP:-${RT_OWASP_WRONGSECRETS_IP:-172.31.240.12}}"

LAB_HOST_PORT="${PWNIX_LAB_HOST_PORT:-${RT_LAB_HOST_PORT:-3000}}"
WEBGOAT_HOST_PORT="${PWNIX_OWASP_WEBGOAT_HOST_PORT:-${RT_OWASP_WEBGOAT_HOST_PORT:-3101}}"
WRONGSECRETS_HOST_PORT="${PWNIX_OWASP_WRONGSECRETS_HOST_PORT:-${RT_OWASP_WRONGSECRETS_HOST_PORT:-3102}}"

LAB_HOST_URL="http://127.0.0.1:${LAB_HOST_PORT}"
WEBGOAT_HOST_URL="http://127.0.0.1:${WEBGOAT_HOST_PORT}"
WRONGSECRETS_HOST_URL="http://127.0.0.1:${WRONGSECRETS_HOST_PORT}"

LAB_SANDBOX_URL="http://${LAB_IP}:3000"
WEBGOAT_SANDBOX_URL="http://${WEBGOAT_IP}:8080"
WRONGSECRETS_SANDBOX_URL="http://${WRONGSECRETS_IP}:8080"

usage() {
  cat <<USAGE
Pwnix — OWASP Top 10 validation lab helper (profile "${LAB_PROFILE}")

Usage: ./scripts/owasp-lab.sh <command>

Commands:
  up        Start ONLY lab, lab-webgoat, lab-wrongsecrets and wait healthy
  down      Stop and remove ONLY those three lab containers (never global down;
            exits non-zero with a warning if removal fails or containers remain)
  status    Show the three lab containers and their health/status
  urls      Print localhost URLs and in-sandbox lab-net URLs
  smoke     Verify running containers and HTTP responses (read-only; no changes)
  help      Show this help (-h | --help)

Localhost URLs (bound to 127.0.0.1 only):
  Juice Shop:   ${LAB_HOST_URL}
  WebGoat:      ${WEBGOAT_HOST_URL}/WebGoat/login
  WrongSecrets: ${WRONGSECRETS_HOST_URL}/

In-sandbox lab-net targets (reachable from dind rt-egress when configured):
  Juice Shop:   ${LAB_SANDBOX_URL}
  WebGoat:      ${WEBGOAT_SANDBOX_URL}/WebGoat/login
  WrongSecrets: ${WRONGSECRETS_SANDBOX_URL}/

Environment overrides:
  COMPOSE_PROJECT_NAME             default pwnix (never use another project)
  PWNIX_LAB_HOST_PORT                 default 3000
  PWNIX_OWASP_WEBGOAT_HOST_PORT       default 3101
  PWNIX_OWASP_WRONGSECRETS_HOST_PORT  default 3102
  PWNIX_LAB_SUBNET                    default 172.31.240.0/24 (set with ALL IPs below)
  PWNIX_LAB_IP                        default 172.31.240.10
  PWNIX_OWASP_WEBGOAT_IP              default 172.31.240.11
  PWNIX_OWASP_WRONGSECRETS_IP         default 172.31.240.12
  PWNIX_OWASP_SMOKE_TIMEOUT           smoke retry window in seconds (default 60)

WARNING: lab targets are intentionally vulnerable. Local validation only;
never publish these ports or run on untrusted networks.
USAGE
}

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "[owasp-lab] docker not found on PATH" >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "[owasp-lab] Docker daemon is not running (start Docker Desktop / dockerd)" >&2
    exit 1
  fi
}

compose() {
  docker compose --profile "$LAB_PROFILE" "$@"
}

cmd_up() {
  need_docker
  echo "[owasp-lab] starting ${LAB_SERVICES[*]} (profile ${LAB_PROFILE}, project ${COMPOSE_PROJECT_NAME})..."
  if ! compose up -d --wait "${LAB_SERVICES[@]}"; then
    echo "[owasp-lab] compose up failed; recent lab logs:" >&2
    compose logs --tail=60 "${LAB_SERVICES[@]}" >&2 || true
    exit 1
  fi
  echo "[owasp-lab] all three lab services are healthy"
  cmd_urls
}

cmd_down() {
  need_docker
  echo "[owasp-lab] stopping and removing ONLY ${LAB_SERVICES[*]} (no global compose down)..."
  local rc=0 svc id remaining=""
  if ! compose stop "${LAB_SERVICES[@]}" >/dev/null; then
    echo "[owasp-lab] WARNING: compose stop failed for lab services" >&2
    rc=1
  fi
  if ! compose rm -f "${LAB_SERVICES[@]}" >/dev/null; then
    echo "[owasp-lab] WARNING: compose rm failed for lab services" >&2
    rc=1
  fi
  for svc in "${LAB_SERVICES[@]}"; do
    if ! id="$(compose ps -a -q "$svc" 2>/dev/null)"; then
      echo "[owasp-lab] FAIL: could not verify removal of ${svc} (compose ps -a -q failed)" >&2
      exit 1
    fi
    if [ -n "$id" ]; then
      remaining="${remaining} ${svc}"
    fi
  done
  if [ -n "$remaining" ]; then
    echo "[owasp-lab] FAIL: lab container(s) still present after down:${remaining}; no global compose down was run and other services/networks/volumes were untouched" >&2
    exit 1
  fi
  if [ "$rc" -ne 0 ]; then
    echo "[owasp-lab] FAIL: lab stop/rm reported errors; verify with ./scripts/owasp-lab.sh status" >&2
    exit 1
  fi
  echo "[owasp-lab] lab containers removed; other services/networks/volumes untouched"
}

cmd_status() {
  need_docker
  echo "[owasp-lab] project=${COMPOSE_PROJECT_NAME} profile=${LAB_PROFILE}"
  local svc id state health
  for svc in "${LAB_SERVICES[@]}"; do
    id="$(compose ps -q "$svc" 2>/dev/null | head -n1 || true)"
    if [ -z "$id" ]; then
      echo "  ${svc}: (no container)"
      continue
    fi
    state="$(docker inspect -f '{{.State.Status}}' "$id" 2>/dev/null || echo unknown)"
    health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id" 2>/dev/null || echo unknown)"
    echo "  ${svc}: ${state} (health=${health}, container=${id:0:12})"
  done
  compose ps -a "${LAB_SERVICES[@]}" || true
}

cmd_urls() {
  cat <<URLS
[owasp-lab] localhost URLs (127.0.0.1 only):
  Juice Shop:   ${LAB_HOST_URL}
  WebGoat:      ${WEBGOAT_HOST_URL}/WebGoat/login
  WrongSecrets: ${WRONGSECRETS_HOST_URL}/
[owasp-lab] in-sandbox lab-net targets:
  Juice Shop:   ${LAB_SANDBOX_URL}
  WebGoat:      ${WEBGOAT_SANDBOX_URL}/WebGoat/login
  WrongSecrets: ${WRONGSECRETS_SANDBOX_URL}/
URLS
}

check_running() {
  local svc="$1" id
  id="$(compose ps -q "$svc" 2>/dev/null | head -n1 || true)"
  if [ -z "$id" ]; then
    echo "[owasp-lab] FAIL: ${svc} container is not present; run ./scripts/owasp-lab.sh up first" >&2
    return 1
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$id" 2>/dev/null || echo false)" != "true" ]; then
    echo "[owasp-lab] FAIL: ${svc} container is not running; run ./scripts/owasp-lab.sh up first" >&2
    return 1
  fi
  return 0
}

# smoke_check <label> <url> <expected-substring>
smoke_check() {
  local label="$1" url="$2" needle="$3"
  local deadline=$((SECONDS + SMOKE_TIMEOUT))
  local body_file code last_err=""
  body_file="$(mktemp)"
  while :; do
    code="$(curl -sS --max-time 5 -o "$body_file" -w '%{http_code}' "$url" 2>/dev/null || true)"
    if [ "$code" = "200" ] && grep -qF -- "$needle" "$body_file" 2>/dev/null; then
      rm -f "$body_file"
      echo "[owasp-lab] PASS: ${label} ${url} -> HTTP 200 contains '${needle}'"
      return 0
    fi
    if [ "$code" = "200" ]; then
      last_err="HTTP 200 but expected text '${needle}' not found"
    else
      last_err="HTTP ${code:-none}"
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
      break
    fi
    sleep 1
  done
  rm -f "$body_file"
  echo "[owasp-lab] FAIL: ${label} ${url} -> ${last_err}" >&2
  return 1
}

cmd_smoke() {
  need_docker
  if ! command -v curl >/dev/null 2>&1; then
    echo "[owasp-lab] FAIL: curl is required on the host for smoke checks" >&2
    exit 1
  fi
  local failures=0
  local svc
  for svc in "${LAB_SERVICES[@]}"; do
    if ! check_running "$svc"; then
      failures=$((failures + 1))
    fi
  done
  if [ "$failures" -ne 0 ]; then
    exit 1
  fi

  smoke_check "Juice Shop" "${LAB_HOST_URL}/" "OWASP Juice Shop" || failures=$((failures + 1))
  smoke_check "WebGoat health" "${WEBGOAT_HOST_URL}/WebGoat/actuator/health" '"status":"UP"' || failures=$((failures + 1))
  smoke_check "WrongSecrets" "${WRONGSECRETS_HOST_URL}/" "OWASP WrongSecrets" || failures=$((failures + 1))

  if [ "$failures" -ne 0 ]; then
    echo "[owasp-lab] SMOKE FAILED (${failures} check(s))" >&2
    exit 1
  fi
  echo "[owasp-lab] SMOKE PASSED (Juice Shop, WebGoat health, WrongSecrets)"
}

if [ "$#" -lt 1 ]; then
  usage >&2
  exit 1
fi

command="$1"
shift
case "$command" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  urls) cmd_urls ;;
  smoke) cmd_smoke ;;
  help|-h|--help) usage ;;
  *)
    echo "[owasp-lab] unknown command: ${command}" >&2
    usage >&2
    exit 2
    ;;
esac

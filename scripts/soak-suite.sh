#!/usr/bin/env bash
# U6 soak/chaos test suite runner (Docker-only).
#
# Runs the bounded soak and chaos tests in the gotool container via Docker
# Compose. No host Go toolchain is used. Each package runs serially in its own
# compose invocation; failures are collected, reported and returned nonzero.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/soak-suite.sh [--profile quick|full] [--json] [--help]

Runs `go test -count=1 -timeout <timeout> -run 'TestSoak|TestChaos'` for the
selected soak packages inside the pinned gotool container:

  ./internal/store ./internal/queue ./internal/engine ./internal/ratelimit
  ./internal/api ./internal/backup ./internal/retention ./internal/metrics
  ./internal/hardening

Profiles:
  quick (default)  package default bounded quick iterations (PWNIX_SOAK_FULL=0),
                   timeout 10m
  full             PWNIX_SOAK_FULL=1 with higher package soak iterations,
                   timeout 30m

Options:
  --profile quick|full  select soak profile (default: quick)
  --json                print only the sanitized JSON summary on stdout;
                        progress/test output goes to stderr
  -h, --help            show this help

Exits 0 only when every selected package passes; exits nonzero on any failure.
Requires Docker Compose and the gotool service from compose.yaml. When invoked
under an external Docker serialization lock, wrap the whole script invocation.
EOF
}

PROFILE="quick"
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      if [ "$#" -lt 2 ]; then
        echo "[soak-suite] ERROR: --profile requires quick or full" >&2
        usage >&2
        exit 2
      fi
      PROFILE="$2"
      shift 2
      ;;
    --profile=*)
      PROFILE="${1#--profile=}"
      shift
      ;;
    --json)
      JSON=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "[soak-suite] ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      echo "[soak-suite] ERROR: unexpected argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done
if [ "$#" -gt 0 ]; then
  echo "[soak-suite] ERROR: unexpected argument: $1" >&2
  usage >&2
  exit 2
fi

case "$PROFILE" in
  quick)
    SOAK_FULL=0
    TIMEOUT="10m"
    ;;
  full)
    SOAK_FULL=1
    TIMEOUT="30m"
    ;;
  *)
    echo "[soak-suite] ERROR: invalid profile: $PROFILE (use quick or full)" >&2
    usage >&2
    exit 2
    ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "[soak-suite] ERROR: docker CLI not found on PATH" >&2
  exit 1
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

PACKAGES=(
  ./internal/store
  ./internal/queue
  ./internal/engine
  ./internal/ratelimit
  ./internal/api
  ./internal/backup
  ./internal/retention
  ./internal/metrics
  ./internal/hardening
)
RUN_REGEX='TestSoak|TestChaos'

log() {
  if [ "$JSON" = "1" ]; then
    printf '%s\n' "$*" >&2
  else
    printf '%s\n' "$*"
  fi
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  printf '%s' "$s"
}

started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
start_s="$(date +%s)"
overall=0
pass_count=0
fail_count=0

PKG_NAMES=()
PKG_STATUS=()
PKG_EXIT=()
PKG_DUR=()
PKG_CMD=()

for pkg in "${PACKAGES[@]}"; do
  cmd_desc="docker compose run --rm -e PWNIX_SOAK_FULL=${SOAK_FULL} gotool go test -count=1 -timeout ${TIMEOUT} -run '${RUN_REGEX}' ${pkg}"
  log "[soak-suite] RUN ${pkg} (profile=${PROFILE}, timeout=${TIMEOUT})"
  pkg_start="$(date +%s)"
  set +e
  if [ "$JSON" = "1" ]; then
    docker compose run --rm -e "PWNIX_SOAK_FULL=${SOAK_FULL}" gotool \
      go test -count=1 -timeout "$TIMEOUT" -run "$RUN_REGEX" "$pkg" >&2 2>&1
    rc=$?
  else
    docker compose run --rm -e "PWNIX_SOAK_FULL=${SOAK_FULL}" gotool \
      go test -count=1 -timeout "$TIMEOUT" -run "$RUN_REGEX" "$pkg"
    rc=$?
  fi
  set -e
  pkg_dur=$(( $(date +%s) - pkg_start ))
  if [ "$rc" -eq 0 ]; then
    status="pass"
    pass_count=$((pass_count + 1))
  else
    status="fail"
    fail_count=$((fail_count + 1))
    overall=1
  fi
  PKG_NAMES+=("$pkg")
  PKG_STATUS+=("$status")
  PKG_EXIT+=("$rc")
  PKG_DUR+=("$pkg_dur")
  PKG_CMD+=("$cmd_desc")
  log "[soak-suite] ${status} ${pkg} (exit=${rc}, ${pkg_dur}s)"
done

finished_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
total_dur=$(( $(date +%s) - start_s ))
if [ "$overall" -eq 0 ]; then
  ok_json=true
else
  ok_json=false
fi

if [ "$JSON" = "1" ]; then
  {
    printf '{\n'
    printf '  "suite": "pwnix-soak",\n'
    printf '  "profile": "%s",\n' "$(json_escape "$PROFILE")"
    printf '  "soak_full": %s,\n' "$([ "$SOAK_FULL" -eq 1 ] && printf 'true' || printf 'false')"
    printf '  "timeout": "%s",\n' "$(json_escape "$TIMEOUT")"
    printf '  "run": "%s",\n' "$(json_escape "$RUN_REGEX")"
    printf '  "started_at": "%s",\n' "$(json_escape "$started_at")"
    printf '  "finished_at": "%s",\n' "$(json_escape "$finished_at")"
    printf '  "duration_seconds": %d,\n' "$total_dur"
    printf '  "ok": %s,\n' "$ok_json"
    printf '  "passed": %d,\n' "$pass_count"
    printf '  "failed": %d,\n' "$fail_count"
    printf '  "packages": [\n'
    count=${#PKG_NAMES[@]}
    i=0
    while [ "$i" -lt "$count" ]; do
      sep=","
      if [ "$i" -eq $((count - 1)) ]; then
        sep=""
      fi
      printf '    {"package": "%s", "status": "%s", "exit_code": %s, "duration_seconds": %s, "command": "%s"}%s\n' \
        "$(json_escape "${PKG_NAMES[$i]}")" \
        "$(json_escape "${PKG_STATUS[$i]}")" \
        "${PKG_EXIT[$i]}" \
        "${PKG_DUR[$i]}" \
        "$(json_escape "${PKG_CMD[$i]}")" \
        "$sep"
      i=$((i + 1))
    done
    printf '  ]\n'
    printf '}\n'
  }
  log "[soak-suite] total runtime: ${total_dur}s (profile=${PROFILE}, passed=${pass_count}, failed=${fail_count})"
else
  printf '[soak-suite] total runtime: %ss (profile=%s, passed=%s, failed=%s)\n' \
    "$total_dur" "$PROFILE" "$pass_count" "$fail_count"
  if [ "$overall" -eq 0 ]; then
    printf '[soak-suite] PASS: soak suite (%s) completed\n' "$PROFILE"
  else
    printf '[soak-suite] FAIL: soak suite (%s) had failures\n' "$PROFILE" >&2
  fi
fi
exit "$overall"

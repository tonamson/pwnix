#!/usr/bin/env bash
# Production/local deployment bootstrap. Validates compose config, host data
# directory and secret file modes, runs the sanitized config check, starts the
# control-plane stack and waits for readiness. It never prints the operator
# token, master key or other secret values.
set -euo pipefail
umask 077

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Pwnix — bootstrap

Usage: scripts/pwnix-bootstrap.sh --mode local|production [--no-build] [--json] [--help]

  --mode local|production   Deployment mode (validated before starting).
  --no-build                Skip image build and start existing images.
  --json                    Emit a single sanitized JSON result on stdout.
  --help                    Show this help.

The script validates compose configuration and host data-dir/secret-file
permissions, calls scripts/ops-config-check.sh, starts dind/rtd/rtw, waits for
GET /api/v1/readyz, and prints the UI URL plus the token hint
'./scripts/pwnix-docker.sh token'. It never prints the token or master key.
EOF
}

MODE=""
NO_BUILD=0
JSON=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --mode)
      [ "$#" -ge 2 ] || { echo "[pwnix-bootstrap] ERROR: --mode requires a value" >&2; exit 2; }
      MODE="$2"
      shift 2
      ;;
    --mode=*)
      MODE="${1#--mode=}"
      shift
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    --json)
      JSON=1
      shift
      ;;
    *)
      echo "[pwnix-bootstrap] ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$MODE" in
  local|production) ;;
  "")
    echo "[pwnix-bootstrap] ERROR: --mode local|production is required" >&2
    exit 2
    ;;
  *)
    echo "[pwnix-bootstrap] ERROR: invalid mode: $MODE (use local|production)" >&2
    exit 2
    ;;
esac

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
PROJECT="$COMPOSE_PROJECT_NAME"
case "$PROJECT" in
  ""|*[!a-zA-Z0-9_.-]*)
    echo "[pwnix-bootstrap] ERROR: invalid COMPOSE_PROJECT_NAME" >&2
    exit 2
    ;;
esac
export PWNIX_DEPLOYMENT_MODE="$MODE"
if [ "$MODE" = "production" ]; then
  tls_ack="$(printf '%s' "${PWNIX_TLS_TERMINATED:-0}" | tr '[:upper:]' '[:lower:]')"
  case "$tls_ack" in
    1|true) ;;
    *)
      echo "[pwnix-bootstrap] ERROR: production mode requires PWNIX_TLS_TERMINATED=1 (container rtd binds 0.0.0.0 with loopback-only host publish)" >&2
      exit 2
      ;;
  esac
fi

compose() {
  docker compose -p "$PROJECT" "$@"
}

HOST_DATA_DIR_RAW="${PWNIX_HOST_DATA_DIR:-${RT_HOST_DATA_DIR:-./data}}"
case "$HOST_DATA_DIR_RAW" in
  /*) DATA_DIR="$HOST_DATA_DIR_RAW" ;;
  *) DATA_DIR="$ROOT/$HOST_DATA_DIR_RAW" ;;
esac

TMP_LOG="$(mktemp "${TMPDIR:-/tmp}/pwnix-bootstrap.XXXXXX")"
STACK_START_ATTEMPTED=0
PROJECT_PREEXISTED=0
cleanup() {
  local rc=$?
  rm -f "$TMP_LOG"
  # Tear down a stack created in a brand-new (temporary) project on failure so
  # failed smoke/bootstrap runs never leave containers/volumes/images behind.
  # Existing projects and PWNIX_BOOTSTRAP_KEEP_FAILED=1 are left untouched.
  if [ "$rc" -ne 0 ] && [ "$STACK_START_ATTEMPTED" -eq 1 ] && [ "$PROJECT_PREEXISTED" -eq 0 ] && [ "${PWNIX_BOOTSTRAP_KEEP_FAILED:-0}" != "1" ]; then
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    docker image rm -f "${PROJECT}-rtd:latest" "${PROJECT}-rtw:latest" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

log() {
  if [ "$JSON" -eq 1 ]; then
    printf '[pwnix-bootstrap] %s\n' "$*" >&2
  else
    printf '[pwnix-bootstrap] %s\n' "$*"
  fi
}

fail() {
  printf '[pwnix-bootstrap] ERROR: %s\n' "$*" >&2
  exit 1
}

run_step() {
  if [ "$JSON" -eq 1 ]; then
    if ! "$@" >>"$TMP_LOG" 2>&1; then
      cat "$TMP_LOG" >&2
      return 1
    fi
  else
    "$@"
  fi
}

file_mode() {
  local path="$1"
  if stat -c '%a' "$path" 2>/dev/null; then
    return 0
  fi
  stat -f '%Lp' "$path"
}

check_secret_file() {
  local path="$1"
  local label="$2"
  if [ -L "$path" ]; then
    fail "production/local $label must not be a symlink"
  fi
  [ -f "$path" ] || fail "$label is not a regular file"
  local mode
  mode="$(file_mode "$path")"
  if (( (8#$mode & 8#077) != 0 )); then
    fail "$label permissions must be owner-only (0600/0400); found group/other access"
  fi
}

# 1. Validate compose configuration with an explicit project so raw compose
# commands and pwnix-docker.sh cannot diverge/duplicate stacks.
if ! command -v docker >/dev/null 2>&1; then
  fail "docker CLI is required"
fi
if [ -n "$(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT}" 2>/dev/null || true)" ] || \
   docker volume ls --format '{{.Name}}' 2>/dev/null | grep -q "^${PROJECT}_"; then
  PROJECT_PREEXISTED=1
fi
if ! compose config -q >>"$TMP_LOG" 2>&1; then
  cat "$TMP_LOG" >&2
  fail "docker compose config validation failed"
fi
services="$(compose config --services)"
for svc in dind rtd rtw; do
  if ! printf '%s\n' "$services" | grep -qx "$svc"; then
    fail "compose configuration is missing required service: $svc"
  fi
done

# 2. Host data directory and volume checks.
if [ -L "$DATA_DIR" ]; then
  fail "host data dir must not be a symlink"
fi
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"
if [ ! -d "$DATA_DIR" ] || [ ! -w "$DATA_DIR" ]; then
  fail "host data dir is not a writable directory"
fi
probe="$(mktemp "$DATA_DIR/.bootstrap-probe.XXXXXX")" || fail "host data dir is not writable"
rm -f "$probe"

# Existing secret files must never be group/other readable or symlinks.
for filename in master.key auth.token; do
  if [ -e "$DATA_DIR/$filename" ] || [ -L "$DATA_DIR/$filename" ]; then
    check_secret_file "$DATA_DIR/$filename" "$filename"
  fi
done
if [ -e "$DATA_DIR/backups" ] || [ -L "$DATA_DIR/backups" ]; then
  if [ -L "$DATA_DIR/backups" ] || [ ! -d "$DATA_DIR/backups" ]; then
    fail "backups path must be a real directory"
  fi
  while IFS= read -r backup_file; do
    [ -n "$backup_file" ] || continue
    if [ -L "$backup_file" ]; then
      fail "backup entries must not be symlinks"
    fi
    mode="$(file_mode "$backup_file")"
    if (( (8#$mode & 8#077) != 0 )); then
      fail "backup files must be owner-only (0600)"
    fi
  done < <(find "$DATA_DIR/backups" -maxdepth 1 -type f -print)
fi

# 3. Sanitized config validation. The dev-only gotool helper always uses the
# pinned default compose project (pwnix) unless overridden, avoiding building a
# duplicate gotool image under a temporary stack project.
OPS_PROJECT="${PWNIX_OPS_COMPOSE_PROJECT:-pwnix}"
if [ "$JSON" -eq 1 ]; then
  set +e
  PWNIX_DATA_DIR="$DATA_DIR" COMPOSE_PROJECT_NAME="$OPS_PROJECT" "$ROOT/scripts/ops-config-check.sh" --mode "$MODE" --json >>"$TMP_LOG" 2>&1
  config_rc=$?
  set -e
  if [ "$config_rc" -ne 0 ]; then
    cat "$TMP_LOG" >&2
    fail "configuration check failed (exit $config_rc)"
  fi
else
  if ! PWNIX_DATA_DIR="$DATA_DIR" COMPOSE_PROJECT_NAME="$OPS_PROJECT" "$ROOT/scripts/ops-config-check.sh" --mode "$MODE"; then
    fail "configuration check failed"
  fi
fi

# 4. Start dind/rtd/rtw. Build by default; --no-build starts existing images.
log "starting stack (mode=$MODE project=$PROJECT)"
STACK_START_ATTEMPTED=1
if [ "$NO_BUILD" -eq 1 ]; then
  if ! run_step env PWNIX_DOCKER_NO_BUILD=1 "$ROOT/scripts/pwnix-docker.sh" up; then
    fail "pwnix-docker.sh up --no-build failed"
  fi
else
  if ! run_step "$ROOT/scripts/pwnix-docker.sh" deploy; then
    fail "pwnix-docker.sh deploy failed"
  fi
fi

# 5. Wait for dependency/schema readiness on loopback only (no Internet calls).
READY_URL="http://127.0.0.1:8787/api/v1/readyz"
UI_URL="http://127.0.0.1:8787/en/providers"
deadline=$((SECONDS + 180))
ready=0
while [ "$SECONDS" -lt "$deadline" ]; do
  if command -v curl >/dev/null 2>&1; then
    if curl -q -fsS --max-time 3 --noproxy '*' "$READY_URL" >/dev/null 2>&1; then
      ready=1
      break
    fi
  else
    if compose exec -T rtd wget -qO- http://127.0.0.1:8787/api/v1/readyz >/dev/null 2>&1; then
      ready=1
      break
    fi
  fi
  sleep 2
done
if [ "$ready" -ne 1 ]; then
  fail "stack did not become ready at $READY_URL"
fi
log "stack is ready"

if [ "$JSON" -eq 1 ]; then
  printf '{"ok":true,"mode":"%s","project":"%s","url":"%s","token_hint":"./scripts/pwnix-docker.sh token"}\n' \
    "$MODE" "$PROJECT" "$UI_URL"
else
  printf '[pwnix-bootstrap] URL: %s\n' "$UI_URL"
  printf '[pwnix-bootstrap] operator token: ./scripts/pwnix-docker.sh token\n'
fi

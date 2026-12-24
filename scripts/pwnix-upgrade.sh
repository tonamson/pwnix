#!/usr/bin/env bash
# Production upgrade orchestration: preflight, encrypted backup via U6,
# stop services, apply pending migrations in one container, restart and verify.
# On failure after mutation begins, invokes scripts/pwnix-rollback.sh.
#
# Passphrases are never accepted in argv or exported to containers. The
# --backup-passphrase-file host file is validated and passed only by path to
# the U6 wrapper, which streams its contents over stdin.
set -euo pipefail
umask 077

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CALLER_PWD="$(pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
PROJECT="$COMPOSE_PROJECT_NAME"

PASS_FILE=""
CONFIRM=0
ARCHIVE_CONTAINER=""
MUTATION_STARTED=0
ROLLBACK_DONE=0
TMP_DIR=""

usage() {
  cat <<'USAGE'
Pwnix — upgrade with preflight, backup and restore-based rollback

Usage: scripts/pwnix-upgrade.sh --backup-passphrase-file PATH [--confirm] [--help]

Flags:
  --backup-passphrase-file PATH  Host file containing the backup passphrase
                                 (regular non-symlink file, mode 0600/0400,
                                 non-empty, <=1 MiB). Never passed in argv/env.
  --confirm                      Do not prompt for interactive confirmation.
  --help                         Show this help.

Sequence:
  1. Read-only preflight (config, dirs, key/token modes, DB integrity/schema,
     active runs/jobs, backup age, disk, pinned images, lab markers, chain).
  2. Encrypted backup via scripts/pwnix-backup.sh create (U6 RTBAKV1 format).
  3. Preflight with --require-backup-fresh (aborts before mutation on stale
     backup or active work).
  4. Stop rtw then rtd, apply pending migrations in one rtd container via
     `pwnixops migrate --confirm --require-backup-fresh` (goose Up only).
  5. Start dind/rtd/rtw --wait, verify /api/v1/readyz, preflight and
     migrate-plan current==target.
  6. Any failure after mutation begins invokes scripts/pwnix-rollback.sh with
     the same passphrase file and created archive.

COMPOSE_PROJECT_NAME defaults to pwnix and is honored/exported consistently.
No down migrations are run. Passphrases are never printed.
USAGE
}

die_usage() {
  echo "[pwnix-upgrade] ERROR: $*" >&2
  exit 2
}

die() {
  echo "[pwnix-upgrade] ERROR: $*" >&2
  exit 1
}

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    die "docker not found on PATH"
  fi
  if ! docker info >/dev/null 2>&1; then
    die "Docker daemon is not running (start Docker Desktop / dockerd)"
  fi
}

compose() {
  docker compose -p "$PROJECT" "$@"
}

run_pwnixops() {
  compose run --rm --no-deps -T --entrypoint pwnixops rtd "$@"
}

validate_passphrase_file() {
  local raw="$1"
  if [ -z "$raw" ]; then
    die_usage "--backup-passphrase-file is required"
  fi
  case "$raw" in
    /*) ;;
    *) raw="$CALLER_PWD/$raw" ;;
  esac
  if [ -L "$raw" ]; then
    die "passphrase file must not be a symlink"
  fi
  if [ ! -f "$raw" ]; then
    die "passphrase file does not exist or is not a regular file"
  fi
  if [ ! -r "$raw" ]; then
    die "passphrase file is not readable"
  fi
  if [ ! -s "$raw" ]; then
    die "passphrase file is empty"
  fi
  local mode=""
  if mode="$(stat -c '%a' "$raw" 2>/dev/null)"; then
    :
  elif mode="$(stat -f '%Lp' "$raw" 2>/dev/null)"; then
    :
  else
    die "cannot determine passphrase file permissions"
  fi
  while [ "${mode#0}" != "$mode" ]; do
    mode="${mode#0}"
  done
  case "$mode" in
    600|400) ;;
    *) die "passphrase file permissions must be 0600 or 0400 (got $mode)" ;;
  esac
  local size=""
  size="$(wc -c < "$raw" | tr -d '[:space:]')"
  if [ "$size" -gt 1048576 ]; then
    die "passphrase file is too large (maximum 1 MiB)"
  fi
  PASS_FILE="$raw"
}

rollback_now() {
  local reason="$1"
  if [ "$ROLLBACK_DONE" -eq 1 ]; then
    return 0
  fi
  ROLLBACK_DONE=1
  echo "[pwnix-upgrade] ERROR: $reason; invoking restore-based rollback" >&2
  COMPOSE_PROJECT_NAME="$PROJECT" PWNIX_SKIP_DOCKER_CHECK="${PWNIX_SKIP_DOCKER_CHECK:-0}" \
    "$ROOT/scripts/pwnix-rollback.sh" --backup-passphrase-file "$PASS_FILE" --archive "$ARCHIVE_CONTAINER" --confirm
}

cleanup() {
  local rc=$?
  trap - EXIT
  if [ -n "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR" || true
  fi
  unset PWNIX_BACKUP_PASSPHRASE_FILE PASS_FILE
  if [ "$rc" -ne 0 ] && [ "$MUTATION_STARTED" -eq 1 ] && [ "$ROLLBACK_DONE" -eq 0 ]; then
    if ! rollback_now "unexpected upgrade failure"; then
      echo "[pwnix-upgrade] ERROR: rollback failed; services may be stopped and manual recovery is required" >&2
    fi
  fi
  exit "$rc"
}

parse_schema_plan() {
  local plan_json="$1"
  case "$plan_json" in
    *'"unknown":false'*) ;;
    *) return 1 ;;
  esac
  case "$plan_json" in
    *'"pending":[]'*) ;;
    *) return 1 ;;
  esac
  local current target
  current="$(printf '%s\n' "$plan_json" | sed -n 's/.*"current":\([0-9][0-9]*\).*/\1/p')"
  target="$(printf '%s\n' "$plan_json" | sed -n 's/.*"target":\([0-9][0-9]*\).*/\1/p')"
  if [ -z "$current" ] || [ -z "$target" ] || [ "$current" != "$target" ]; then
    return 1
  fi
  return 0
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --backup-passphrase-file)
      [ "$#" -ge 2 ] || die_usage "--backup-passphrase-file requires a path"
      PASS_FILE="$2"
      shift 2
      ;;
    --backup-passphrase-file=*)
      PASS_FILE="${1#--backup-passphrase-file=}"
      shift
      ;;
    --confirm)
      CONFIRM=1
      shift
      ;;
    *)
      die_usage "unknown argument: $1"
      ;;
  esac
done

case "$PROJECT" in
  ""|*[!a-zA-Z0-9_.-]*) die_usage "invalid COMPOSE_PROJECT_NAME" ;;
esac
if [ -z "$PASS_FILE" ]; then
  die_usage "--backup-passphrase-file is required"
fi
validate_passphrase_file "$PASS_FILE"

if [ "$CONFIRM" -ne 1 ]; then
  echo "Upgrade will run preflight, create an encrypted backup, stop rtw/rtd,"
  echo "apply pending migrations with pwnixops migrate, restart and verify."
  printf "Continue? [y/N] "
  reply=""
  if ! IFS= read -r reply; then
    reply=""
  fi
  case "$reply" in
    y|Y|yes|YES) ;;
    *)
      echo "[pwnix-upgrade] aborted" >&2
      exit 1
      ;;
  esac
fi

need_docker
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pwnix-upgrade.XXXXXX")"
trap cleanup EXIT

# 1. Structural preflight before creating a backup.
if ! run_pwnixops preflight --json >"$TMP_DIR/preflight.log" 2>&1; then
  cat "$TMP_DIR/preflight.log" >&2
  die "preflight failed; no upgrade performed"
fi
cat "$TMP_DIR/preflight.log"

# 2. Encrypted backup via the U6 wrapper (passphrase file path only; stdin).
if ! PWNIX_BACKUP_PASSPHRASE_FILE="$PASS_FILE" \
  "$ROOT/scripts/pwnix-backup.sh" create --json >"$TMP_DIR/backup.log" 2>&1; then
  cat "$TMP_DIR/backup.log" >&2
  die "backup creation failed; no upgrade performed"
fi
cat "$TMP_DIR/backup.log"
ARCHIVE_CONTAINER="$(sed -n 's/.*"archive":"\([^"]*\)".*/\1/p' "$TMP_DIR/backup.log" | tail -n 1)"
if [ -z "$ARCHIVE_CONTAINER" ]; then
  ARCHIVE_CONTAINER="$(sed -n 's/^\[rt-backup\] archive: \(.*\)$/\1/p' "$TMP_DIR/backup.log" | tail -n 1)"
fi
if [[ ! "$ARCHIVE_CONTAINER" =~ ^/data/backups/rt-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.rtbak$ ]] || [[ "$ARCHIVE_CONTAINER" == *..* ]]; then
  die "unable to determine created backup archive path; no upgrade performed"
fi

# 3. Re-run preflight requiring the freshly created backup before mutation.
if ! run_pwnixops preflight --require-backup-fresh --json >"$TMP_DIR/preflight-fresh.log" 2>&1; then
  cat "$TMP_DIR/preflight-fresh.log" >&2
  die "preflight with fresh backup failed; no upgrade performed"
fi
cat "$TMP_DIR/preflight-fresh.log"

# 4. Stop services, then migrate in one container.
MUTATION_STARTED=1
if ! compose stop rtw >"$TMP_DIR/stop-rtw.log" 2>&1; then
  cat "$TMP_DIR/stop-rtw.log" >&2
  rollback_now "failed to stop rtw" || true
  die "failed to stop rtw"
fi
if ! compose stop rtd >"$TMP_DIR/stop-rtd.log" 2>&1; then
  cat "$TMP_DIR/stop-rtd.log" >&2
  rollback_now "failed to stop rtd" || true
  die "failed to stop rtd"
fi
if ! run_pwnixops migrate --confirm --require-backup-fresh --json >"$TMP_DIR/migrate.log" 2>&1; then
  cat "$TMP_DIR/migrate.log" >&2
  rollback_now "migration failed" || true
  die "migration failed; rollback attempted"
fi
cat "$TMP_DIR/migrate.log"

# 5. Start and verify readiness/integrity/schema.
if ! compose up -d --remove-orphans --wait dind rtd rtw >"$TMP_DIR/up.log" 2>&1; then
  cat "$TMP_DIR/up.log" >&2
  rollback_now "service start failed after migration" || true
  die "service start failed after migration; rollback attempted"
fi
cat "$TMP_DIR/up.log"
if ! compose exec -T rtd wget -qO- http://127.0.0.1:8787/api/v1/readyz >"$TMP_DIR/ready.log" 2>&1; then
  cat "$TMP_DIR/ready.log" >&2
  rollback_now "readiness verification failed" || true
  die "readiness verification failed; rollback attempted"
fi
if ! grep -q '"status":"ok"' "$TMP_DIR/ready.log"; then
  cat "$TMP_DIR/ready.log" >&2
  rollback_now "readiness response was not ok" || true
  die "readiness response was not ok; rollback attempted"
fi
if ! run_pwnixops preflight --json >"$TMP_DIR/post-preflight.log" 2>&1; then
  cat "$TMP_DIR/post-preflight.log" >&2
  rollback_now "post-migration preflight failed" || true
  die "post-migration preflight failed; rollback attempted"
fi
if ! plan_json="$(run_pwnixops migrate-plan --json 2>"$TMP_DIR/plan.err")"; then
  cat "$TMP_DIR/plan.err" >&2
  rollback_now "post-migration schema verification failed" || true
  die "post-migration schema verification failed; rollback attempted"
fi
if ! parse_schema_plan "$plan_json"; then
  printf '%s\n' "$plan_json" >&2
  rollback_now "post-migration schema is not current" || true
  die "post-migration schema is not current; rollback attempted"
fi
cat "$TMP_DIR/post-preflight.log"
printf '%s\n' "$plan_json"

echo "[pwnix-upgrade] upgrade complete; backup archive: $ARCHIVE_CONTAINER"

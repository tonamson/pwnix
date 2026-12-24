#!/usr/bin/env bash
# Restore-based rollback: stop services, verify/restore an encrypted U6 backup
# archive, start services, verify DB/schema/chain/evidence and record the
# backup hash. No down migrations are ever run and .restore-old-* directories
# preserved by U6 restore are never deleted.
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
ARCHIVE_NAME=""
BACKUP_HASH=""
TMP_DIR=""

usage() {
  cat <<'USAGE'
Pwnix — restore-based rollback (no down migrations)

Usage: scripts/pwnix-rollback.sh --backup-passphrase-file PATH [--archive PATH] [--confirm] [--help]

Flags:
  --backup-passphrase-file PATH  Host file containing the backup passphrase
                                 (regular non-symlink file, mode 0600/0400,
                                 non-empty, <=1 MiB). Never passed in argv/env.
  --archive PATH                 Container archive path under /data/backups
                                 (default: latest rt-backup-*.rtbak archive).
  --confirm                      Do not prompt for interactive confirmation.
  --help                         Show this help.

Sequence:
  1. Select and hash the encrypted archive (sha256 printed as rollback record).
  2. Stop rtw/rtd so U6 restore can proceed (it refuses while services run).
  3. Verify the archive with scripts/pwnix-backup.sh verify.
  4. Restore with scripts/pwnix-backup.sh restore <archive> --force; existing
     conflicting managed entries are preserved by U6 under .restore-old-<UTC>/.
  5. Start dind/rtd/rtw --wait, verify /api/v1/readyz, preflight (DB integrity,
     schema, event chain, evidence custody) and migrate-plan current==target.
  6. Record archive basename and sha256 in output.

COMPOSE_PROJECT_NAME defaults to pwnix. Passphrases are never printed.
No down migrations are run. .restore-old-* directories are never deleted.
USAGE
}

die_usage() {
  echo "[pwnix-rollback] ERROR: $*" >&2
  exit 2
}

die() {
  echo "[pwnix-rollback] ERROR: $*" >&2
  exit 1
}

need_docker() {
  if [ "${PWNIX_SKIP_DOCKER_CHECK:-0}" = "1" ]; then
    return 0
  fi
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

cleanup() {
  local rc=$?
  trap - EXIT
  if [ -n "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR" || true
  fi
  unset PWNIX_BACKUP_PASSPHRASE_FILE PASS_FILE
  exit "$rc"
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

validate_archive_path() {
  local p="$1"
  if [[ ! "$p" =~ ^/data/backups/rt-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.rtbak$ ]] || [[ "$p" == *..* ]]; then
    die_usage "--archive must be a safe /data/backups/rt-backup-*.rtbak path"
  fi
  ARCHIVE_CONTAINER="$p"
  ARCHIVE_NAME="${p##*/}"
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
    --archive)
      [ "$#" -ge 2 ] || die_usage "--archive requires a container path"
      ARCHIVE_CONTAINER="$2"
      shift 2
      ;;
    --archive=*)
      ARCHIVE_CONTAINER="${1#--archive=}"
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
  echo "Rollback will stop rtw/rtd, verify and restore the selected backup,"
  echo "restart services and verify DB/schema/chain/evidence. No down migrations."
  printf "Continue? [y/N] "
  reply=""
  if ! IFS= read -r reply; then
    reply=""
  fi
  case "$reply" in
    y|Y|yes|YES) ;;
    *)
      echo "[pwnix-rollback] aborted" >&2
      exit 1
      ;;
  esac
fi

need_docker
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pwnix-rollback.XXXXXX")"
trap cleanup EXIT

# 1. Resolve archive (explicit or latest rt-backup-*.rtbak) and record hash.
if [ -n "$ARCHIVE_CONTAINER" ]; then
  if [[ ! "$ARCHIVE_CONTAINER" =~ ^/data/backups/rt-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.rtbak$ ]] || [[ "$ARCHIVE_CONTAINER" == *..* ]]; then
    die_usage "archive must be a safe /data/backups/rt-backup-*.rtbak path"
  fi
  ARCHIVE_NAME="${ARCHIVE_CONTAINER##*/}"
else
  if ! list_out="$(COMPOSE_PROJECT_NAME="$PROJECT" "$ROOT/scripts/pwnix-backup.sh" list 2>"$TMP_DIR/list.err")"; then
    cat "$TMP_DIR/list.err" >&2
    die "unable to list backup archives"
  fi
  latest_name="$(printf '%s\n' "$list_out" | awk '{print $NF}' | grep -E '^rt-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.rtbak$' | sort | tail -n 1 || true)"
  if [ -z "$latest_name" ]; then
    die "no backup archive found in /data/backups"
  fi
  ARCHIVE_CONTAINER="/data/backups/$latest_name"
  ARCHIVE_NAME="$latest_name"
fi

hash_out=""
if ! hash_out="$(compose run --rm --no-deps -T --entrypoint sha256sum rtd "$ARCHIVE_CONTAINER" 2>"$TMP_DIR/hash.err")"; then
  cat "$TMP_DIR/hash.err" >&2
  die "unable to compute backup archive hash"
fi
BACKUP_HASH="$(printf '%s\n' "$hash_out" | awk '{print $1}' | grep -E '^[0-9a-f]{64}$' | head -n 1 || true)"
if [ -z "$BACKUP_HASH" ]; then
  die "backup archive hash output was not a sha256 digest"
fi
printf '[pwnix-rollback] backup archive: %s\n' "$ARCHIVE_NAME"
printf '[pwnix-rollback] backup sha256: %s\n' "$BACKUP_HASH"

# 2. Stop services; U6 restore refuses while rtd/rtw are active.
if ! compose stop rtw rtd >"$TMP_DIR/stop.log" 2>&1; then
  cat "$TMP_DIR/stop.log" >&2
  die "failed to stop rtw/rtd"
fi

# 3. Verify the encrypted archive before touching live data.
if ! PWNIX_BACKUP_PASSPHRASE_FILE="$PASS_FILE" \
  "$ROOT/scripts/pwnix-backup.sh" verify "$ARCHIVE_CONTAINER" --json >"$TMP_DIR/verify.log" 2>&1; then
  cat "$TMP_DIR/verify.log" >&2
  die "backup verification failed; live data was not restored"
fi
cat "$TMP_DIR/verify.log"

# 4. Restore with U6 --force (preserves conflicts under .restore-old-<UTC>/).
if ! PWNIX_BACKUP_PASSPHRASE_FILE="$PASS_FILE" \
  "$ROOT/scripts/pwnix-backup.sh" restore "$ARCHIVE_CONTAINER" --force >"$TMP_DIR/restore.log" 2>&1; then
  cat "$TMP_DIR/restore.log" >&2
  die "restore failed; live data unchanged or staged entries preserved; services remain stopped"
fi
cat "$TMP_DIR/restore.log"

# 5. Start and verify readiness, DB/schema/chain/evidence.
if ! compose up -d --remove-orphans --wait dind rtd rtw >"$TMP_DIR/up.log" 2>&1; then
  cat "$TMP_DIR/up.log" >&2
  die "services failed to start after restore"
fi
cat "$TMP_DIR/up.log"
if ! compose exec -T rtd wget -qO- http://127.0.0.1:8787/api/v1/readyz >"$TMP_DIR/ready.log" 2>&1; then
  cat "$TMP_DIR/ready.log" >&2
  die "readiness verification failed after restore"
fi
if ! grep -q '"status":"ok"' "$TMP_DIR/ready.log"; then
  cat "$TMP_DIR/ready.log" >&2
  die "readiness response was not ok after restore"
fi
if ! run_pwnixops preflight --json >"$TMP_DIR/preflight.log" 2>&1; then
  cat "$TMP_DIR/preflight.log" >&2
  die "post-restore preflight failed (DB integrity/schema/chain/evidence)"
fi
if ! plan_json="$(run_pwnixops migrate-plan --json 2>"$TMP_DIR/plan.err")"; then
  cat "$TMP_DIR/plan.err" >&2
  die "post-restore schema verification failed"
fi
if ! parse_schema_plan "$plan_json"; then
  printf '%s\n' "$plan_json" >&2
  die "post-restore schema is not current"
fi
cat "$TMP_DIR/preflight.log"
printf '%s\n' "$plan_json"

echo "[pwnix-rollback] restore complete and verified; archive: $ARCHIVE_NAME sha256: $BACKUP_HASH"

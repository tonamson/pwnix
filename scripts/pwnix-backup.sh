#!/usr/bin/env bash
# Pwnix encrypted backup/restore operator script (Docker-only).
#
# Runs the rtbackup binary in the rtd image via docker compose so archives live
# in the shared /data volume. Passphrases are streamed to rtbackup over stdin
# (--passphrase-stdin) and never placed in command arguments or container env.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CALLER_PWD="$(pwd)"
cd "$ROOT"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

unset PASS_PHRASE PASS_FILE_ENV
PASS_FILE_ENV="${PWNIX_BACKUP_PASSPHRASE_FILE:-}"
unset PWNIX_BACKUP_PASSPHRASE_FILE
PASS_MODE=""
PASS_FILE=""
PASS_PHRASE=""
TMP_EXPORT=""

usage() {
  cat <<'USAGE'
Pwnix - encrypted backup and restore (Docker-only)

Usage: ./scripts/pwnix-backup.sh <command> [args]

Commands:
  create [--out <container-path>] [--no-logs] [--json]
      Create an encrypted .rtbak archive (default: /data/backups/rt-backup-<UTC>.rtbak).
      --out must be an absolute path under /data ending in .rtbak.
  export <archive-name> [dest]
      Copy /data/backups/<archive-name> to a host file with mode 0600
      (default dest: ./backups/<archive-name>). archive-name must match
      ^rt-backup-[0-9TZ-]+\.rtbak$ (basename only; no path separators).
  list
      List rt-backup-*.rtbak archives in /data/backups with their byte sizes.
  verify <archive-path-in-container> [--json]
      Verify archive integrity, manifest hashes and entry paths.
  restore <archive-path-in-container> [--force]
      Restore an archive into /data. Fails unless rtd and rtw are stopped; there
      is no override. --force preserves existing managed entries under
      .restore-old-<UTC>/ before restoring.
  drill [--work-dir <container-path>] [--json]
      Create, verify and restore a fresh backup into temporary directories.
  retention [--dry-run|--apply] [--json]
      Run the stored retention policy (dry-run is the default; --apply deletes).
  help | -h | --help
      Show this help.

Passphrase:
  Interactive use prompts twice with no echo. Non-interactive use reads the
  host file named by PWNIX_BACKUP_PASSPHRASE_FILE: it must be a non-empty
  regular file (not a symlink) with mode 0600 or 0400. The passphrase bytes are
  streamed to rtbackup via stdin using --passphrase-stdin and are never passed
  as container arguments or environment variables.

Examples:
  ./scripts/pwnix-backup.sh create
  PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup.pass ./scripts/pwnix-backup.sh create --no-logs --json
  ./scripts/pwnix-backup.sh list
  ./scripts/pwnix-backup.sh export rt-backup-20261224T120000Z.rtbak ~/private/rt-backup-20261224T120000Z.rtbak
  ./scripts/pwnix-backup.sh verify /data/backups/rt-backup-20261224T120000Z.rtbak --json
  docker compose stop rtd rtw
  ./scripts/pwnix-backup.sh restore /data/backups/rt-backup-20261224T120000Z.rtbak --force
  docker compose up -d --wait dind rtd rtw
  ./scripts/pwnix-backup.sh drill --json
  ./scripts/pwnix-backup.sh retention --dry-run --json

Security notes:
  - Passphrases are never accepted as command-line arguments or container env.
  - Backups are encrypted (RTBAKV1 AES-256-GCM); a lost passphrase cannot be recovered.
  - Restore requires rtd and rtw to be stopped.
  - Store exported backup copies off-host with mode 0600 and encrypted at rest.
USAGE
}

die_usage() {
  echo "[rt-backup] ERROR: $*" >&2
  exit 2
}

die() {
  echo "[rt-backup] ERROR: $*" >&2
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
  docker compose "$@"
}

active_services() {
  local state services svc active=""
  for state in running paused restarting; do
    if ! services="$(compose ps --status "$state" --services)"; then
      return 2
    fi
    while IFS= read -r svc; do
      case "$svc" in
        rtd|rtw)
          case " $active " in
            *" $svc "*) ;;
            *) active="${active:+$active }$svc" ;;
          esac
          ;;
      esac
    done <<< "$services"
  done
  printf '%s\n' "$active"
}

cleanup() {
  if [ -n "$TMP_EXPORT" ]; then
    rm -f "$TMP_EXPORT"
  fi
  PASS_PHRASE=""
}

trap cleanup EXIT

validate_archive_name() {
  local name="$1"
  local archive_re='^rt-backup-[0-9TZ-]+\.rtbak$'
  if [[ ! "$name" =~ $archive_re ]]; then
    die_usage "invalid archive name (expected basename matching ^rt-backup-[0-9TZ-]+\\.rtbak\$)"
  fi
}

validate_safe_container_path() {
  local label="$1"
  local path="$2"
  local path_re='^/data/[A-Za-z0-9._/-]+$'
  if [[ ! "$path" =~ $path_re ]]; then
    die_usage "$label must be an absolute path under /data/ with safe characters"
  fi
  case "$path" in
    *..*|*'/./'*|*'//'*|*/)
      die_usage "$label contains traversal or invalid path components"
      ;;
  esac
}

validate_out_path() {
  local path="$1"
  validate_safe_container_path "create --out" "$path"
  case "$path" in
    *.rtbak) ;;
    *) die_usage "create --out must end with .rtbak" ;;
  esac
}

validate_work_dir() {
  local path="$1"
  local path_re='^/(tmp|data)/[A-Za-z0-9._/-]+$'
  if [[ ! "$path" =~ $path_re ]]; then
    die_usage "drill --work-dir must be an absolute path under /tmp/ or /data/ with safe characters"
  fi
  case "$path" in
    *..*|*'/./'*|*'//'*|*/)
      die_usage "drill --work-dir contains traversal or invalid path components"
      ;;
  esac
}

validate_passphrase_file() {
  local file="$1"
  if [ -z "$file" ]; then
    die "PWNIX_BACKUP_PASSPHRASE_FILE is empty"
  fi
  if [ -L "$file" ]; then
    die "passphrase file must not be a symlink"
  fi
  if [ ! -f "$file" ]; then
    die "passphrase file does not exist or is not a regular file"
  fi
  if [ ! -r "$file" ]; then
    die "passphrase file is not readable"
  fi
  if [ ! -s "$file" ]; then
    die "passphrase file is empty"
  fi
  local mode=""
  if mode="$(stat -c '%a' "$file" 2>/dev/null)"; then
    :
  elif mode="$(stat -f '%Lp' "$file" 2>/dev/null)"; then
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
  size="$(wc -c < "$file" | tr -d '[:space:]')"
  if [ "$size" -gt 1048576 ]; then
    die "passphrase file is too large (maximum 1 MiB)"
  fi
}

acquire_passphrase() {
  local env_file="${PASS_FILE_ENV:-}"
  if [ -n "$env_file" ]; then
    case "$env_file" in
      /*) ;;
      *) env_file="$CALLER_PWD/$env_file" ;;
    esac
    validate_passphrase_file "$env_file"
    PASS_FILE="$env_file"
    PASS_MODE="file"
    PASS_FILE_ENV=""
    return 0
  fi
  PASS_FILE_ENV=""
  if [ ! -t 0 ]; then
    die "passphrase required: set PWNIX_BACKUP_PASSPHRASE_FILE to a 0600/0400 host file or run interactively"
  fi
  local p1=""
  local p2=""
  printf 'Backup passphrase: ' >&2
  if ! IFS= read -r -s p1; then
    printf '\n' >&2
    die "failed to read passphrase"
  fi
  printf '\n' >&2
  printf 'Confirm passphrase: ' >&2
  if ! IFS= read -r -s p2; then
    printf '\n' >&2
    die "failed to confirm passphrase"
  fi
  printf '\n' >&2
  if [ "$p1" != "$p2" ]; then
    unset p1 p2
    die "passphrases do not match"
  fi
  if [ "${#p1}" -lt 12 ]; then
    unset p1 p2
    die "passphrase must be at least 12 characters"
  fi
  PASS_PHRASE="$p1"
  PASS_MODE="interactive"
  unset p1 p2
}

run_rtbackup() {
  if [ "$PASS_MODE" = "file" ]; then
    compose run --rm --no-deps -T --entrypoint rtbackup rtd "$@" < "$PASS_FILE"
  elif [ "$PASS_MODE" = "interactive" ]; then
    printf '%s\n' "$PASS_PHRASE" | compose run --rm --no-deps -T --entrypoint rtbackup rtd "$@"
  else
    die "internal passphrase state missing"
  fi
}

cmd_create() {
  local out=""
  local include_logs=1
  local json=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --out)
        if [ "$#" -lt 2 ]; then
          die_usage "create --out requires a container path"
        fi
        out="$2"
        shift 2
        ;;
      --out=*)
        out="${1#--out=}"
        shift
        ;;
      --no-logs)
        include_logs=0
        shift
        ;;
      --json)
        json=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die_usage "unknown create option: $1"
        ;;
    esac
  done
  local stamp=""
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  if [ -z "$out" ]; then
    out="/data/backups/rt-backup-${stamp}.rtbak"
  else
    validate_out_path "$out"
  fi
  need_docker
  acquire_passphrase
  local args=(create --data-dir /data --out "$out")
  if [ "$include_logs" -eq 0 ]; then
    args+=(--include-logs=false)
  fi
  if [ "$json" -eq 1 ]; then
    local json_out=""
    local status=0
    if json_out="$(run_rtbackup "${args[@]}" --passphrase-stdin --json)"; then
      status=0
    else
      status=$?
    fi
    if [ "$status" -ne 0 ]; then
      if [ -n "$json_out" ]; then
        printf '%s\n' "$json_out"
      fi
      exit "$status"
    fi
    case "$json_out" in
      \{*\})
        printf '%s,"archive":"%s"}\n' "${json_out%?}" "$out"
        ;;
      *)
        printf '%s\n' "$json_out"
        printf '[rt-backup] archive: %s\n' "$out"
        ;;
    esac
  else
    run_rtbackup "${args[@]}" --passphrase-stdin
    printf '[rt-backup] archive: %s\n' "$out"
    printf '[rt-backup] archive is inside the /data volume and encrypted; copy off-host with: ./scripts/pwnix-backup.sh export %s\n' "${out##*/}"
  fi
}

cmd_export() {
  if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    die_usage "export requires <archive-name> [dest]"
  fi
  local name="$1"
  local dest=""
  if [ "$#" -eq 2 ]; then
    dest="$2"
  fi
  validate_archive_name "$name"
  if [ -z "$dest" ]; then
    dest="$ROOT/backups/$name"
  else
    case "$dest" in
      /*) ;;
      *) dest="$CALLER_PWD/$dest" ;;
    esac
  fi
  if [ -d "$dest" ]; then
    die "export destination is a directory: $dest"
  fi
  need_docker
  local dest_dir=""
  dest_dir="$(dirname "$dest")"
  umask 077
  mkdir -p "$dest_dir"
  local tmp=""
  tmp="$(mktemp "${dest}.partial.XXXXXX")"
  TMP_EXPORT="$tmp"
  chmod 600 "$tmp"
  compose run --rm --no-deps -T --entrypoint cat rtd "/data/backups/$name" > "$tmp"
  if [ ! -s "$tmp" ]; then
    die "exported archive is empty or missing in /data/backups"
  fi
  chmod 600 "$tmp"
  mv -f "$tmp" "$dest"
  TMP_EXPORT=""
  local size=""
  size="$(wc -c < "$dest" | tr -d '[:space:]')"
  printf '[rt-backup] exported /data/backups/%s to %s (mode 0600, %s bytes)\n' "$name" "$dest" "$size"
}

cmd_list() {
  if [ "$#" -ne 0 ]; then
    die_usage "list accepts no arguments"
  fi
  need_docker
  compose run --rm --no-deps -T --entrypoint sh rtd -c '
    set -eu
    dir=/data/backups
    if [ ! -d "$dir" ]; then
      echo "[rt-backup] no backup directory at /data/backups"
      exit 0
    fi
    found=0
    for f in "$dir"/rt-backup-*.rtbak; do
      if [ ! -f "$f" ]; then
        continue
      fi
      name="${f##*/}"
      case "$name" in
        rt-backup-*.rtbak) ;;
        *) continue ;;
      esac
      size=$(wc -c < "$f")
      printf "%12s  %s\n" "$size" "$name"
      found=1
    done
    if [ "$found" -eq 0 ]; then
      echo "[rt-backup] no backup archives found in /data/backups"
    fi
  '
}

cmd_verify() {
  local archive=""
  local json=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      --json)
        json=1
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      -*)
        die_usage "unknown verify option: $arg"
        ;;
      *)
        if [ -n "$archive" ]; then
          die_usage "verify accepts exactly one archive path"
        fi
        archive="$arg"
        ;;
    esac
  done
  if [ -z "$archive" ]; then
    die_usage "verify requires <archive-path-in-container>"
  fi
  validate_safe_container_path "archive path" "$archive"
  need_docker
  acquire_passphrase
  local args=(verify "$archive" --passphrase-stdin)
  if [ "$json" -eq 1 ]; then
    args+=(--json)
  fi
  run_rtbackup "${args[@]}"
}

cmd_restore() {
  local archive=""
  local force=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      --force)
        force=1
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      -*)
        die_usage "unknown restore option: $arg"
        ;;
      *)
        if [ -n "$archive" ]; then
          die_usage "restore accepts exactly one archive path"
        fi
        archive="$arg"
        ;;
    esac
  done
  if [ -z "$archive" ]; then
    die_usage "restore requires <archive-path-in-container> [--force]"
  fi
  validate_safe_container_path "archive path" "$archive"
  need_docker
  local active=""
  if ! active="$(active_services)"; then
    die "unable to query running, paused or restarting compose services; refusing restore"
  fi
  if [ -n "$active" ]; then
    echo "[rt-backup] ERROR: restore requires rtd and rtw to be stopped (active: $active)" >&2
    echo "[rt-backup] stop services first: docker compose stop rtd rtw" >&2
    echo "[rt-backup] then rerun: ./scripts/pwnix-backup.sh restore $archive" >&2
    exit 1
  fi
  acquire_passphrase
  local args=(restore "$archive" --data-dir /data)
  if [ "$force" -eq 1 ]; then
    args+=(--force)
  fi
  args+=(--passphrase-stdin)
  run_rtbackup "${args[@]}"
  echo "[rt-backup] restore complete; start services with: docker compose up -d --wait dind rtd rtw"
}

cmd_drill() {
  local work_dir=""
  local json=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --work-dir)
        if [ "$#" -lt 2 ]; then
          die_usage "drill --work-dir requires a container path"
        fi
        work_dir="$2"
        shift 2
        ;;
      --work-dir=*)
        work_dir="${1#--work-dir=}"
        shift
        ;;
      --json)
        json=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die_usage "unknown drill option: $1"
        ;;
    esac
  done
  local stamp=""
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  if [ -z "$work_dir" ]; then
    work_dir="/tmp/rt-drill-${stamp}"
  else
    validate_work_dir "$work_dir"
  fi
  need_docker
  acquire_passphrase
  local args=(drill --data-dir /data --work-dir "$work_dir" --passphrase-stdin)
  if [ "$json" -eq 1 ]; then
    args+=(--json)
  fi
  run_rtbackup "${args[@]}"
}

cmd_retention() {
  local dry_run=0
  local apply=0
  local json=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run)
        dry_run=1
        shift
        ;;
      --apply)
        apply=1
        shift
        ;;
      --json)
        json=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die_usage "unknown retention option: $1"
        ;;
    esac
  done
  if [ "$dry_run" -eq 1 ] && [ "$apply" -eq 1 ]; then
    die_usage "choose either --dry-run or --apply"
  fi
  need_docker
  local args=(retention --data-dir /data)
  if [ "$apply" -eq 1 ]; then
    args+=(--apply)
  else
    args+=(--dry-run)
  fi
  if [ "$json" -eq 1 ]; then
    args+=(--json)
  fi
  compose run --rm --no-deps -T --entrypoint rtbackup rtd "${args[@]}"
}

if [ "$#" -lt 1 ]; then
  usage >&2
  exit 2
fi

command="$1"
shift
case "$command" in
  create) cmd_create "$@" ;;
  export) cmd_export "$@" ;;
  list) cmd_list "$@" ;;
  verify) cmd_verify "$@" ;;
  restore) cmd_restore "$@" ;;
  drill) cmd_drill "$@" ;;
  retention) cmd_retention "$@" ;;
  help|-h|--help) usage ;;
  *)
    echo "[rt-backup] ERROR: unknown command: $command" >&2
    usage >&2
    exit 2
    ;;
esac

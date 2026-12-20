#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

DATA_DIR="${PWNIX_HOST_DATA_DIR:-${RT_HOST_DATA_DIR:-$ROOT/data}}"
case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$ROOT/$DATA_DIR" ;;
esac
BACKUP_DIR="${PWNIX_BACKUP_DIR:-${RT_BACKUP_DIR:-$ROOT/backups}}"

usage() {
  cat <<'USAGE'
Pwnix — host data backup/restore

Usage: ./scripts/pwnix-backup.sh <backup|restore> [args]

Commands:
  backup               Stop rtd/rtw briefly, archive DATA_DIR to ./backups/<timestamp>.tar.gz
                       (contains SQLite DB, master.key, auth.token, artifacts; mode 0600)
  restore <archive>    Stop rtd/rtw, move current data dir aside, extract archive into DATA_DIR

Env:
  PWNIX_HOST_DATA_DIR     Host data dir (default: ./data)
  PWNIX_BACKUP_DIR        Backup destination (default: ./backups)
USAGE
}

compose() {
  docker compose "$@"
}

running_writers() {
  if ! command -v docker >/dev/null 2>&1; then
    return 0
  fi
  docker compose ps --status running --services 2>/dev/null | grep -E '^(rtd|rtw)$' || true
}

restart_services() {
  local svcs="$1"
  local svc
  for svc in $svcs; do
    docker compose start "$svc" >/dev/null
  done
}

cmd_backup() {
  if [ ! -s "$DATA_DIR/rt.db" ]; then
    echo "[rt-backup] no database at $DATA_DIR/rt.db" >&2
    exit 1
  fi
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  local stamp out tmp
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  out="$BACKUP_DIR/pwnix-data-$stamp.tar.gz"
  tmp="$out.partial"
  local running
  running="$(running_writers)"
  if [ -n "$running" ]; then
    docker compose stop rtd rtw >/dev/null 2>&1 || true
  fi
  trap 'rm -f "$tmp"' ERR
  if [ -n "$running" ]; then
    trap 'rm -f "$tmp"; restart_services "$running"' EXIT
  else
    trap 'rm -f "$tmp"' EXIT
  fi
  umask 077
  tar -C "$DATA_DIR" -czf "$tmp" .
  if ! tar -tzf "$tmp" | grep -qE '^\./?rt\.db$'; then
    echo "[rt-backup] archive validation failed: rt.db missing" >&2
    exit 1
  fi
  if ! tar -tzf "$tmp" | grep -qE '^\./?master\.key$'; then
    echo "[rt-backup] warning: master.key missing from archive (encrypted secrets in DB/artifacts may be unrecoverable)" >&2
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$out"
  rm -f "$tmp"
  if [ -n "$running" ]; then
    restart_services "$running"
  fi
  trap - EXIT ERR
  echo "[rt-backup] wrote $out ($(du -h "$out" | cut -f1))"
  echo "[rt-backup] contains secrets (master.key, auth.token, DB, artifacts) — keep private"
  echo "[rt-backup] restore: ./scripts/pwnix-backup.sh restore $out"
}

cmd_restore() {
  local archive="${1:-}"
  if [ -z "$archive" ]; then
    echo "[rt-backup] restore requires an archive path" >&2
    exit 2
  fi
  case "$archive" in
    /*) ;;
    *) archive="$ROOT/$archive" ;;
  esac
  if [ ! -s "$archive" ]; then
    echo "[rt-backup] archive not found: $archive" >&2
    exit 1
  fi
  if ! tar -tzf "$archive" | grep -qE '^\./?rt\.db$'; then
    echo "[rt-backup] archive does not contain rt.db: $archive" >&2
    exit 1
  fi
  local running
  running="$(running_writers)"
  if [ -n "$running" ]; then
    docker compose stop rtd rtw >/dev/null 2>&1 || true
  fi
  local stamp old
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  old="$DATA_DIR.pre-restore-$stamp"
  if [ -e "$DATA_DIR" ]; then
    mv "$DATA_DIR" "$old"
    echo "[rt-backup] moved previous data dir to $old"
  fi
  mkdir -p "$DATA_DIR"
  if ! tar -xzf "$archive" -C "$DATA_DIR"; then
    rm -rf "$DATA_DIR"
    if [ -e "$old" ]; then mv "$old" "$DATA_DIR"; fi
    echo "[rt-backup] restore failed; previous data dir restored" >&2
    exit 1
  fi
  chmod 700 "$DATA_DIR" "$BACKUP_DIR" 2>/dev/null || true
  find "$DATA_DIR" -maxdepth 1 -type f \( -name 'master.key' -o -name 'auth.token' -o -name 'rt.db' \) -exec chmod 600 {} +
  if [ ! -s "$DATA_DIR/rt.db" ]; then
    echo "[rt-backup] restored data is missing rt.db" >&2
    exit 1
  fi
  if [ -n "$running" ]; then
    restart_services "$running"
  fi
  echo "[rt-backup] restored $archive into $DATA_DIR"
  if [ -z "$running" ]; then
    echo "[rt-backup] start stack: ./scripts/pwnix-docker.sh up"
  fi
}

case "${1:-}" in
  backup)
    shift
    cmd_backup "$@"
    ;;
  restore)
    shift
    cmd_restore "$@"
    ;;
  help|-h|--help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

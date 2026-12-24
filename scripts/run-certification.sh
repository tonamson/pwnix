#!/usr/bin/env bash
# U6 Docker-only certification runner.
#
# Executes the V2 U6 certification gates in order, tees every step to its own
# log under the output directory, and writes a machine-readable summary.json.
# Required gates fail fast (recorded as fail, remaining steps recorded as
# skipped with a reason). Never pushes/commits and never writes secrets.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/run-certification.sh [--quick|--full] [--out DIR]
                                    [--skip-web-build] [--skip-race]
                                    [--with-vuln-scan] [--help]

Docker-only certification gates (default: --quick):
  1. ./scripts/verify-image-pins.sh
  2. ./scripts/repro-build-check.sh [--web when --full] (Go repro always)
  3. docker compose build gotool rtd rtw
  4. gotool: gofmt clean && go vet ./... && go test ./... -count=1 -timeout 20m
  5. race: selected bounded packages (default) or all packages (--full) via
     gotool with CGO_ENABLED=1 (unless --skip-race). Default runs full package
     suites for queue/backup/retention/metrics/ratelimit/hardening and bounded
     TestSoak|TestChaos concurrency tests for store/engine/api (their full
     suites exceed the 20m package timeout under -race due SQLite migrations);
     --full runs all packages ./....
  6. web: deterministic npm ci + npm test + npm run build in web container
     with the repo root mounted at /src (so docs/internal source-contract tests
     resolve too), then docker compose build rtd (unless --skip-web-build;
     generated web files restored/removed on exit)
  7. ./scripts/soak-suite.sh --profile quick|full
  8. ./scripts/security-scan.sh (offline inventory); optional --vuln scan only
     when --with-vuln-scan sets PWNIX_ENABLE_VULN_SCAN=1 (honest skipped if
     unavailable; never claims zero vulnerabilities)
  9. rtbackup --help; backup/drill/restore Go tests; live backup drill when a
     running rtd/rtw certification stack is available (otherwise skipped)
 10. V2 §12 DoD deterministic checks: corrected e2e test command, U1-U8 phase
     acceptance subsets with per-phase summary entries, and optional gated live
     lab checks (PWNIX_CERT_LIVE_LAB=1; otherwise each script recorded skipped
     with reason "PWNIX_CERT_LIVE_LAB not set")

Options:
  --quick             run quick certification profile (default)
  --full              run full profile (full soak/race/all packages, repro --web)
  --out DIR           output directory for logs and summary.json
                      (default: $PWNIX_CERT_OUT or /tmp/rt-cert-<UTC>-<pid>;
                       must be outside the repository and not an ancestor of
                       it; a new path is created 0700, an existing directory
                       must be empty or a prior pwnix-certification-v1 output
                       directory with a valid marker summary.json)
  --skip-web-build    record web step as skipped (does not run npm/build)
  --skip-race         record race step as skipped (does not run -race)
  --with-vuln-scan    opt in to PWNIX_ENABLE_VULN_SCAN=1 --vuln scan
  -h, --help          show this help

Required step failures exit nonzero; explicit skipped entries never count as
pass. Logs and summary.json contain sanitized commands/status only (no
passphrases, tokens, or target secrets).
EOF
}

MODE="quick"
MODE_FLAG=""
OUT_DIR=""
SKIP_WEB_BUILD=0
SKIP_RACE=0
WITH_VULN_SCAN=0
CALLER_PWD="$(pwd)"

die_usage() {
  echo "[cert] ERROR: $*" >&2
  usage >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --quick)
      if [ -n "$MODE_FLAG" ] && [ "$MODE_FLAG" != "quick" ]; then
        die_usage "cannot combine --quick with --$MODE_FLAG"
      fi
      MODE="quick"
      MODE_FLAG="quick"
      shift
      ;;
    --full)
      if [ -n "$MODE_FLAG" ] && [ "$MODE_FLAG" != "full" ]; then
        die_usage "cannot combine --full with --$MODE_FLAG"
      fi
      MODE="full"
      MODE_FLAG="full"
      shift
      ;;
    --out)
      if [ "$#" -lt 2 ]; then
        die_usage "--out requires a directory path"
      fi
      if [ -z "$2" ]; then
        die_usage "--out must not be empty"
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    --out=*)
      OUT_DIR="${1#--out=}"
      if [ -z "$OUT_DIR" ]; then
        die_usage "--out requires a directory path"
      fi
      shift
      ;;
    --skip-web-build)
      SKIP_WEB_BUILD=1
      shift
      ;;
    --skip-race)
      SKIP_RACE=1
      shift
      ;;
    --with-vuln-scan)
      WITH_VULN_SCAN=1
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
      die_usage "unknown option: $1"
      ;;
    *)
      die_usage "unexpected argument: $1"
      ;;
  esac
done
if [ "$#" -gt 0 ]; then
  die_usage "unexpected argument: $1"
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
ROOT_REAL="$(cd "$ROOT" && pwd -P)"
cd "$ROOT"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

canonicalize_out_path() {
  local abs="$1" part out="" p suffix="" base real
  local -a parts=()
  IFS='/' read -r -a parts <<< "$abs"
  for part in "${parts[@]}"; do
    case "$part" in
      ""|".") continue ;;
      "..") return 1 ;;
      *) out="$out/$part" ;;
    esac
  done
  if [ -z "$out" ]; then
    printf '%s' "/"
    return 0
  fi
  p="$out"
  while [ ! -e "$p" ] && [ ! -L "$p" ]; do
    base="${p##*/}"
    suffix="/$base$suffix"
    p="${p%/*}"
    if [ -z "$p" ]; then
      p="/"
    fi
  done
  if [ ! -d "$p" ]; then
    return 1
  fi
  if ! real="$(CDPATH= cd -- "$p" 2>/dev/null && pwd -P)"; then
    return 1
  fi
  if [ "$real" = "/" ]; then
    printf '/%s' "${suffix#/}"
  else
    printf '%s%s' "$real" "$suffix"
  fi
}

dir_is_empty() {
  local dir="$1" entry
  for entry in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    if [ -e "$entry" ] || [ -L "$entry" ]; then
      return 1
    fi
  done
  return 0
}

summary_has_schema_marker() {
  local summary="$1" size
  if [ ! -f "$summary" ] || [ ! -r "$summary" ] || [ -L "$summary" ]; then
    return 1
  fi
  size="$(wc -c < "$summary" 2>/dev/null | tr -d '[:space:]')"
  case "$size" in
    ''|*[!0-9]*) return 1 ;;
  esac
  if [ "$size" -le 0 ] || [ "$size" -gt 1048576 ]; then
    return 1
  fi
  awk '
    { s = s $0 }
    END {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      if (s !~ /^\{.*\}$/) exit 1
      if (s !~ /"schema"[[:space:]]*:[[:space:]]*"pwnix-certification-v1"/) exit 1
      o = gsub(/\{/, "{", s)
      c = gsub(/\}/, "}", s)
      if (o < 1 || o != c) exit 1
    }
  ' "$summary"
}

dir_is_prior_certification() {
  local dir="$1" entry base summary
  summary="$dir/summary.json"
  if [ ! -f "$summary" ] || [ -L "$summary" ]; then
    return 1
  fi
  if ! summary_has_schema_marker "$summary"; then
    return 1
  fi
  for entry in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    if [ -e "$entry" ] || [ -L "$entry" ]; then
      base="${entry##*/}"
      case "$base" in
        summary.json) ;;
        summary.json.tmp|step-*.log)
          if [ ! -f "$entry" ] || [ -L "$entry" ]; then
            return 1
          fi
          ;;
        *) return 1 ;;
      esac
    fi
  done
  return 0
}

if [ -z "$OUT_DIR" ]; then
  if [ -n "${PWNIX_CERT_OUT:-}" ]; then
    OUT_DIR="$PWNIX_CERT_OUT"
  else
    OUT_DIR="/tmp/rt-cert-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  fi
fi
if [ -z "$OUT_DIR" ]; then
  die_usage "--out must not be empty"
fi
case "$OUT_DIR" in
  *$'\n'*|*$'\r'*)
    die_usage "output directory path must not contain newlines"
    ;;
esac
case "$OUT_DIR" in
  /*) ABS_OUT="$OUT_DIR" ;;
  *) ABS_OUT="$CALLER_PWD/$OUT_DIR" ;;
esac
if ! OUT_DIR="$(canonicalize_out_path "$ABS_OUT")"; then
  die_usage "invalid output directory path (traversal, non-directory component, or unresolved symlink)"
fi
if [ -z "$OUT_DIR" ] || [ "$OUT_DIR" = "/" ]; then
  die_usage "refusing to use / as output directory"
fi
case "$OUT_DIR/" in
  "$ROOT/"*|"$ROOT_REAL/"*)
    die_usage "output directory must not be inside the repository (never commit certification evidence)"
    ;;
esac
case "$ROOT/" in
  "$OUT_DIR/"*)
    die_usage "output directory must not be an ancestor of the repository"
    ;;
esac
case "$ROOT_REAL/" in
  "$OUT_DIR/"*)
    die_usage "output directory must not be an ancestor of the repository"
    ;;
esac
if [ -n "${HOME:-}" ]; then
  HOME_REAL="$HOME"
  if HOME_REAL="$(CDPATH= cd -- "$HOME" 2>/dev/null && pwd -P)"; then
    :
  else
    HOME_REAL="$HOME"
  fi
  if [ "$OUT_DIR" = "$HOME" ] || [ "$OUT_DIR" = "$HOME_REAL" ]; then
    die_usage "refusing to use the home directory as the output directory"
  fi
fi

OUT_DIR_STATE="fresh"
if [ -e "$OUT_DIR" ] || [ -L "$OUT_DIR" ]; then
  if [ ! -d "$OUT_DIR" ]; then
    die_usage "output path exists but is not a directory"
  fi
  if dir_is_empty "$OUT_DIR"; then
    OUT_DIR_STATE="empty-existing"
  elif dir_is_prior_certification "$OUT_DIR"; then
    OUT_DIR_STATE="prior-certification"
  else
    die_usage "refusing to use non-empty output directory that is not a prior pwnix-certification-v1 directory"
  fi
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "[cert] ERROR: docker CLI not found on PATH" >&2
  exit 1
fi

case "$OUT_DIR_STATE" in
  fresh)
    if ! (umask 077; mkdir -p "$OUT_DIR"); then
      echo "[cert] ERROR: failed to create output directory" >&2
      exit 1
    fi
    ;;
  prior-certification)
    rm -f "$OUT_DIR/summary.json" "$OUT_DIR/summary.json.tmp" "$OUT_DIR"/step-*.log
    ;;
  empty-existing)
    ;;
esac

CERT_STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CERT_START_S="$(date +%s)"
CERT_FAILED=0
ABORTED=0
SUMMARY_ENABLED=1
SUMMARY_WRITTEN=0

STEP_IDS=()
STEP_NAMES=()
STEP_STATUS=()
STEP_EXIT=()
STEP_DURATION=()
STEP_COMMAND=()
STEP_REASON=()
STEP_LOG=()
PASSED_STEPS=0
FAILED_STEPS=0
SKIPPED_STEPS=0

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  printf '%s' "$s"
}

record_step() {
  local step="$1"
  local name="$2"
  local status="$3"
  local exit_code="$4"
  local duration="$5"
  local command="$6"
  local reason="$7"
  local log_name="$8"
  STEP_IDS+=("$step")
  STEP_NAMES+=("$name")
  STEP_STATUS+=("$status")
  STEP_EXIT+=("$exit_code")
  STEP_DURATION+=("$duration")
  STEP_COMMAND+=("$command")
  STEP_REASON+=("$reason")
  STEP_LOG+=("$log_name")
  case "$status" in
    pass) PASSED_STEPS=$((PASSED_STEPS + 1)) ;;
    fail) FAILED_STEPS=$((FAILED_STEPS + 1)) ;;
    skipped) SKIPPED_STEPS=$((SKIPPED_STEPS + 1)) ;;
    *) echo "[cert] internal error: unknown step status $status" >&2; exit 1 ;;
  esac
}

write_summary() {
  if [ "$SUMMARY_WRITTEN" -eq 1 ]; then
    return 0
  fi
  SUMMARY_WRITTEN=1
  local finished_at total_dur ok_json tmp_file count i sep
  finished_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  total_dur=$(( $(date +%s) - CERT_START_S ))
  if [ "$CERT_FAILED" -eq 0 ]; then ok_json=true; else ok_json=false; fi
  tmp_file="$OUT_DIR/summary.json.tmp"
  {
    printf '{\n'
    printf '  "schema": "pwnix-certification-v1",\n'
    printf '  "mode": "%s",\n' "$(json_escape "$MODE")"
    printf '  "started_at": "%s",\n' "$(json_escape "$CERT_STARTED_AT")"
    printf '  "finished_at": "%s",\n' "$(json_escape "$finished_at")"
    printf '  "duration": %d,\n' "$total_dur"
    printf '  "ok": %s,\n' "$ok_json"
    printf '  "summary": {"passed": %d, "failed": %d, "skipped": %d},\n' \
      "$PASSED_STEPS" "$FAILED_STEPS" "$SKIPPED_STEPS"
    printf '  "steps": [\n'
    count=${#STEP_IDS[@]}
    i=0
    while [ "$i" -lt "$count" ]; do
      sep=","
      if [ "$i" -eq $((count - 1)) ]; then
        sep=""
      fi
      printf '    {"step": "%s", "name": "%s", "status": "%s", "exit_code": %s, "duration": %s, "command": "%s", "reason": "%s", "log": "%s"}%s\n' \
        "$(json_escape "${STEP_IDS[$i]}")" \
        "$(json_escape "${STEP_NAMES[$i]}")" \
        "$(json_escape "${STEP_STATUS[$i]}")" \
        "${STEP_EXIT[$i]}" \
        "${STEP_DURATION[$i]}" \
        "$(json_escape "${STEP_COMMAND[$i]}")" \
        "$(json_escape "${STEP_REASON[$i]}")" \
        "$(json_escape "${STEP_LOG[$i]}")" \
        "$sep"
      i=$((i + 1))
    done
    printf '  ]\n'
    printf '}\n'
  } > "$tmp_file"
  mv -f "$tmp_file" "$OUT_DIR/summary.json"
}

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pwnix-cert-tmp.XXXXXX")"
WEB_SNAPSHOT_DIR="$TMP_DIR/web-config"
mkdir -p "$WEB_SNAPSHOT_DIR"
if [ -f "$ROOT/web/tsconfig.json" ]; then
  cp -p "$ROOT/web/tsconfig.json" "$WEB_SNAPSHOT_DIR/tsconfig.json"
else
  : > "$WEB_SNAPSHOT_DIR/tsconfig.json.absent"
fi
if [ -f "$ROOT/web/next-env.d.ts" ]; then
  cp -p "$ROOT/web/next-env.d.ts" "$WEB_SNAPSHOT_DIR/next-env.d.ts"
else
  : > "$WEB_SNAPSHOT_DIR/next-env.d.ts.absent"
fi

restore_web_generated() {
  if [ -d "$WEB_SNAPSHOT_DIR" ]; then
    if [ -f "$WEB_SNAPSHOT_DIR/tsconfig.json" ]; then
      if ! cp -p "$WEB_SNAPSHOT_DIR/tsconfig.json" "$ROOT/web/tsconfig.json"; then
        echo "[cert] ERROR: failed to restore web/tsconfig.json" >&2
      fi
    elif [ -f "$WEB_SNAPSHOT_DIR/tsconfig.json.absent" ]; then
      rm -f "$ROOT/web/tsconfig.json"
    fi
    if [ -f "$WEB_SNAPSHOT_DIR/next-env.d.ts" ]; then
      if ! cp -p "$WEB_SNAPSHOT_DIR/next-env.d.ts" "$ROOT/web/next-env.d.ts"; then
        echo "[cert] ERROR: failed to restore web/next-env.d.ts" >&2
      fi
    elif [ -f "$WEB_SNAPSHOT_DIR/next-env.d.ts.absent" ]; then
      rm -f "$ROOT/web/next-env.d.ts"
    fi
  fi
  rm -f "$ROOT/web/tsconfig.tsbuildinfo"
  rm -rf "$ROOT/web/out" "$ROOT/web/.next"
}

cleanup() {
  local rc=$?
  set +e
  if [ "$rc" -ne 0 ]; then
    CERT_FAILED=1
  fi
  restore_web_generated
  if [ -d "$WEB_SNAPSHOT_DIR" ]; then
    rm -rf "$WEB_SNAPSHOT_DIR"
  fi
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
  if [ "$SUMMARY_ENABLED" -eq 1 ] && [ "$SUMMARY_WRITTEN" -eq 0 ]; then
    if ! write_summary; then
      echo "[cert] ERROR: failed to write summary JSON during cleanup" >&2
    fi
  fi
  return "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

run_required_step() {
  local step="$1"
  local name="$2"
  local cmd_desc="$3"
  shift 3
  local safe_step="${step//./-}"
  local log_name="step-${safe_step}-${name}.log"
  local log_path="$OUT_DIR/$log_name"
  local start_s end_s rc duration status
  if [ "$ABORTED" -eq 1 ]; then
    record_step "$step" "$name" "skipped" 0 0 "$cmd_desc" "not run: earlier required step failed" ""
    echo "[cert] SKIP [$step] $name: not run (earlier required step failed)"
    return 0
  fi
  start_s="$(date +%s)"
  echo "[cert] RUN [$step] $name: $cmd_desc"
  set +e
  "$@" 2>&1 | tee "$log_path"
  rc=${PIPESTATUS[0]}
  set -e
  end_s="$(date +%s)"
  duration=$((end_s - start_s))
  if [ "$rc" -eq 0 ]; then
    status="pass"
  else
    status="fail"
    ABORTED=1
    CERT_FAILED=1
  fi
  record_step "$step" "$name" "$status" "$rc" "$duration" "$cmd_desc" "" "$log_name"
  echo "[cert] ${status} [$step] $name (exit=${rc}, ${duration}s)"
  return 0
}

run_build_step() {
  set -e
  docker compose build gotool
  docker compose build rtd rtw
}

run_web_step() {
  set -e
  # Mount the repo root at /src in addition to compose's ./web:/src/web bind
  # and named node_modules volume so web source-contract tests reading
  # ../../docs and ../../internal pass deterministically in a clean checkout.
  docker compose run --rm -v "$ROOT:/src" -e NEXT_TELEMETRY_DISABLED=1 web \
    sh -c 'npm ci --no-audit --no-fund && npm test && npm run build'
  # Restore generated config/output before rebuilding rtd so the Docker build
  # context matches the clean repository and the build cache stays deterministic.
  restore_web_generated
  docker compose build rtd
}

run_repro_step() {
  set -e
  if [ "$MODE" = "full" ]; then
    docker compose run --rm -e NEXT_TELEMETRY_DISABLED=1 web \
      sh -c 'npm ci --no-audit --no-fund'
    ./scripts/repro-build-check.sh --web
  else
    ./scripts/repro-build-check.sh
  fi
}

run_race_default() {
  set -e
  docker compose run --rm -e CGO_ENABLED=1 gotool sh -c '
    set -e
    go test -race -count=1 -timeout 20m ./internal/queue ./internal/backup ./internal/retention ./internal/metrics ./internal/ratelimit ./internal/hardening
    go test -race -count=1 -timeout 20m -p 1 -run "TestSoak|TestChaos" ./internal/store ./internal/engine ./internal/api
  '
}

run_vuln_scan_step() {
  local step="8.vuln"
  local name="security-vuln-scan"
  local cmd_desc="PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln"
  local log_name="step-8-vuln-security-vuln-scan.log"
  local log_path="$OUT_DIR/$log_name"
  local start_s end_s rc duration
  if [ "$ABORTED" -eq 1 ]; then
    record_step "$step" "$name" "skipped" 0 0 "$cmd_desc" "not run: earlier required step failed" ""
    echo "[cert] SKIP [$step] $name: not run (earlier required step failed)"
    return 0
  fi
  start_s="$(date +%s)"
  echo "[cert] RUN [$step] $name: $cmd_desc"
  set +e
  env PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln 2>&1 | tee "$log_path"
  rc=${PIPESTATUS[0]}
  set -e
  end_s="$(date +%s)"
  duration=$((end_s - start_s))
  if [ "$rc" -ne 0 ]; then
    record_step "$step" "$name" "fail" "$rc" "$duration" "$cmd_desc" "" "$log_name"
    ABORTED=1
    CERT_FAILED=1
    echo "[cert] fail [$step] $name (exit=${rc}, ${duration}s)"
    return 0
  fi
  if grep -q 'vuln_scan: skipped' "$log_path"; then
    record_step "$step" "$name" "skipped" 0 "$duration" "$cmd_desc" \
      "vulnerability scan unavailable/skipped by security-scan.sh: no digest-pinned scanner and no Tor-routed vulnerability database fetch path (offline inventory passed; no zero-vulnerability claim)" \
      "$log_name"
    echo "[cert] SKIP [$step] $name: vulnerability scan unavailable/skipped (${duration}s)"
  else
    record_step "$step" "$name" "pass" 0 "$duration" "$cmd_desc" "" "$log_name"
    echo "[cert] pass [$step] $name (${duration}s)"
  fi
  return 0
}

stack_available_for_drill() {
  local running svc has_rtd=0 has_rtw=0 rtd_id working_dir
  if ! running="$(docker compose ps --status running --services 2>/dev/null)"; then
    return 1
  fi
  while IFS= read -r svc; do
    case "$svc" in
      rtd) has_rtd=1 ;;
      rtw) has_rtw=1 ;;
    esac
  done <<< "$running"
  if [ "$has_rtd" -ne 1 ] || [ "$has_rtw" -ne 1 ]; then
    return 1
  fi
  if ! rtd_id="$(docker compose ps -q rtd 2>/dev/null)"; then
    return 1
  fi
  if [ -z "$rtd_id" ]; then
    return 1
  fi
  if ! working_dir="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$rtd_id" 2>/dev/null)"; then
    return 1
  fi
  if [ "$working_dir" != "$ROOT" ] && [ "$working_dir" != "$ROOT_REAL" ]; then
    return 1
  fi
  return 0
}

run_backup_live_drill() {
  local step="9.3"
  local name="backup-live-drill"
  local cmd_desc="PWNIX_BACKUP_PASSPHRASE_FILE=<temporary-0600-file> ./scripts/pwnix-backup.sh drill --json"
  local log_name="step-9-backup-live-drill.log"
  local log_path="$OUT_DIR/$log_name"
  local start_s end_s rc duration pass_dir pass_file
  if [ "$ABORTED" -eq 1 ]; then
    record_step "$step" "$name" "skipped" 0 0 "$cmd_desc" "not run: earlier required step failed" ""
    echo "[cert] SKIP [$step] $name: not run (earlier required step failed)"
    return 0
  fi
  if ! stack_available_for_drill; then
    printf '%s\n' "[cert] live drill skipped: no running rtd/rtw certification stack in this worktree (start the stack or run Task 12 against a started certification stack)" > "$log_path"
    record_step "$step" "$name" "skipped" 0 0 "$cmd_desc" \
      "no running rtd/rtw certification stack in this worktree; live drill not run (Task 12 runs it against the certification stack)" \
      "$log_name"
    echo "[cert] SKIP [$step] $name: no running rtd/rtw certification stack"
    return 0
  fi
  pass_dir="$TMP_DIR/backup-pass"
  mkdir -p "$pass_dir"
  chmod 700 "$pass_dir"
  pass_file="$pass_dir/passphrase"
  (
    umask 077
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$pass_file"
  )
  chmod 600 "$pass_file"
  if [ ! -s "$pass_file" ]; then
    rm -rf "$pass_dir"
    record_step "$step" "$name" "fail" 1 0 "$cmd_desc" "failed to generate temporary drill passphrase file" "$log_name"
    ABORTED=1
    CERT_FAILED=1
    echo "[cert] fail [$step] $name (passphrase setup failed)"
    return 0
  fi
  start_s="$(date +%s)"
  echo "[cert] RUN [$step] $name: $cmd_desc"
  set +e
  env PWNIX_BACKUP_PASSPHRASE_FILE="$pass_file" ./scripts/pwnix-backup.sh drill --json 2>&1 | tee "$log_path"
  rc=${PIPESTATUS[0]}
  set -e
  rm -rf "$pass_dir"
  end_s="$(date +%s)"
  duration=$((end_s - start_s))
  if [ "$rc" -eq 0 ]; then
    record_step "$step" "$name" "pass" 0 "$duration" "$cmd_desc" "" "$log_name"
    echo "[cert] pass [$step] $name (${duration}s)"
  else
    record_step "$step" "$name" "fail" "$rc" "$duration" "$cmd_desc" "" "$log_name"
    ABORTED=1
    CERT_FAILED=1
    echo "[cert] fail [$step] $name (exit=${rc}, ${duration}s)"
  fi
  return 0
}

E2E_PATTERN='TestU3|TestU4|TestPOC|TestBenchmark|TestPlaybook|TestCompilePlaybook|TestCloudPlaybook|TestM6Engine|TestM7CloudE2E|TestCleanupIntegrationU2AndU3|TestNotificationChainE2E'

phase_command_desc() {
  case "$1" in
    U1)
      printf '%s' "go test ./internal/policy ./internal/approval ./internal/verify ./internal/store ./internal/engine ./internal/api ./internal/rtnet ./internal/runtime ./internal/config -run 'TestEvaluateV2PrecedenceAndStepUp|TestCapTrackerExceededAndMetrics|TestApprovalRequestApproveConsumeSingleUse|TestCanonicalApprovalHashDeterministicAndDomainSeparated|TestVerificationPoliciesZeroOneTwoPasses|TestFindingStoreCRUDValidationAndDefaults|TestCleanupActionLifecycleAndAttestation|TestParallelNodesRespectResourceLocks|TestCleanupOrchestratorAttestationAllDoneAndUnknownKind|TestV2APIValidationMaskingAuthAndLoot|TestSessionOpsStartHealthRotateExecFilesStop|TestRtnetBaselineContract|TestQEMUCreateOverlayRunnerAndRef|TestConfigV2Defaults' -count=1"
      ;;
    U2)
      printf '%s' "go test ./internal/playbooks ./internal/engine ./internal/toolexec -run 'TestCompilePlaybookToPlanNodes|TestPlaybookServiceSyncAndRunTracking|TestPlaybookE2EAdEnumerationApprovalAudit|TestPlaybookE2ECleanupAttestationWithOrchestrator|TestPlaybookE2ECredentialReuseFromParser|TestAPTSecurityApprovalHashCanonicalNotConcatenation|TestAPTSecurityOutOfScopeEveryToolDeniedBeforeApproval' -count=1"
      ;;
    U3)
      printf '%s' "go test ./internal/engine ./internal/services ./internal/gateway ./internal/cloudbroker -run 'TestU3E2EFakeLabChain|TestU3E2ECloudFindingsStepUpAndTaggedCleanup|TestServiceLifecycleHealthRotateStop|TestSecurityU3GatewayRejectsScopeBypassRulesAndRollsBack|TestGatewayControllerMultiSegmentPersistenceAndRestart|TestCloudBrokerVaultWriteApprovalLifecycle' -count=1"
      ;;
    U4)
      printf '%s' "go test ./internal/domain ./internal/report ./internal/poc ./internal/api -run 'TestReportEnumsAndDefaults|TestU4GoldenProfilesAllProfilesENVIDeterministic|TestU4VerificationGatePoliciesAndHashEquality|TestPOCE2EPackageReplayAndApprovalSingleUse|TestPOCE2EVerificationPoliciesStandardAndResearch|TestProfileReportAPIValidationPreviewExportApproval|TestPOCPackageAndReplayAPIGating' -count=1"
      ;;
    U5)
      printf '%s' "go test ./internal/research -run 'TestU5E2EFullFlowSecretsCleanupNoLLMAndUntrustedWrapping|TestBenchmarkFixtures|TestBenchmarkGatedSkipAndOperatorDeviation' -count=1"
      ;;
    U6)
      printf '%s' "go test ./internal/hardening ./internal/backup ./internal/retention ./internal/metrics -run 'TestImagePins|TestEmbeddedDockerfileSync|TestSoakHardeningDeterministicPinsScanManifest|TestSoakBackupWALActiveCreateRestoreAndDrill|TestSoakConcurrentRetentionIdempotentAuditChain|TestSoakMetricsSnapshotWalkCapChainCache' -count=1"
      ;;
    U7)
      printf '%s' "go test ./internal/store ./internal/trajectory ./internal/knowledge ./internal/rlenv ./internal/config ./internal/api ./cmd/pwnixexport -run 'TestTrajectoryCaptureRoundTripAndFTS|TestCaptureE2E|TestKnowledgeIngestRedactsAndSearches|TestEnvResetStepReward|TestConfigTrace|TestEngagementTrace|TestProviderProbeCapableAndRecordsProbeCall|TestExportFormatsAndKnowledge' -count=1"
      ;;
    U8)
      printf '%s' "go test ./internal/notify ./internal/chaingraph ./internal/engine ./internal/api ./internal/store -run 'TestNotificationChainE2E|TestChainGraphCrossEngagementIsolation|TestChainAnalysisExperimentPersistsCandidatesOnly|TestChainReadToolsCandidateNeverEscalatesWithoutSharedApproval|TestChainsAPIVerifyStepUpApprovalConsumeAndErrors|TestChainPartialVerifiedUpdateAndCreateCandidateOnly' -count=1"
      ;;
    *)
      printf '%s' "phase acceptance subset $1"
      ;;
  esac
}

run_phase_acceptance() {
  set -e
  local inner="$TMP_DIR/phase-acceptance.sh"
  cat > "$inner" <<'PHASES'
set -u
fail=0
run_phase() {
  phase="$1"
  shift
  if "$@"; then
    echo "[cert-phase] ${phase} pass"
  else
    echo "[cert-phase] ${phase} fail"
    fail=1
  fi
}
run_phase U1 go test ./internal/policy ./internal/approval ./internal/verify ./internal/store ./internal/engine ./internal/api ./internal/rtnet ./internal/runtime ./internal/config -run 'TestEvaluateV2PrecedenceAndStepUp|TestCapTrackerExceededAndMetrics|TestApprovalRequestApproveConsumeSingleUse|TestCanonicalApprovalHashDeterministicAndDomainSeparated|TestVerificationPoliciesZeroOneTwoPasses|TestFindingStoreCRUDValidationAndDefaults|TestCleanupActionLifecycleAndAttestation|TestParallelNodesRespectResourceLocks|TestCleanupOrchestratorAttestationAllDoneAndUnknownKind|TestV2APIValidationMaskingAuthAndLoot|TestSessionOpsStartHealthRotateExecFilesStop|TestRtnetBaselineContract|TestQEMUCreateOverlayRunnerAndRef|TestConfigV2Defaults' -count=1
run_phase U2 go test ./internal/playbooks ./internal/engine ./internal/toolexec -run 'TestCompilePlaybookToPlanNodes|TestPlaybookServiceSyncAndRunTracking|TestPlaybookE2EAdEnumerationApprovalAudit|TestPlaybookE2ECleanupAttestationWithOrchestrator|TestPlaybookE2ECredentialReuseFromParser|TestAPTSecurityApprovalHashCanonicalNotConcatenation|TestAPTSecurityOutOfScopeEveryToolDeniedBeforeApproval' -count=1
run_phase U3 go test ./internal/engine ./internal/services ./internal/gateway ./internal/cloudbroker -run 'TestU3E2EFakeLabChain|TestU3E2ECloudFindingsStepUpAndTaggedCleanup|TestServiceLifecycleHealthRotateStop|TestSecurityU3GatewayRejectsScopeBypassRulesAndRollsBack|TestGatewayControllerMultiSegmentPersistenceAndRestart|TestCloudBrokerVaultWriteApprovalLifecycle' -count=1
run_phase U4 go test ./internal/domain ./internal/report ./internal/poc ./internal/api -run 'TestReportEnumsAndDefaults|TestU4GoldenProfilesAllProfilesENVIDeterministic|TestU4VerificationGatePoliciesAndHashEquality|TestPOCE2EPackageReplayAndApprovalSingleUse|TestPOCE2EVerificationPoliciesStandardAndResearch|TestProfileReportAPIValidationPreviewExportApproval|TestPOCPackageAndReplayAPIGating' -count=1
run_phase U5 go test ./internal/research -run 'TestU5E2EFullFlowSecretsCleanupNoLLMAndUntrustedWrapping|TestBenchmarkFixtures|TestBenchmarkGatedSkipAndOperatorDeviation' -count=1
run_phase U6 go test ./internal/hardening ./internal/backup ./internal/retention ./internal/metrics -run 'TestImagePins|TestEmbeddedDockerfileSync|TestSoakHardeningDeterministicPinsScanManifest|TestSoakBackupWALActiveCreateRestoreAndDrill|TestSoakConcurrentRetentionIdempotentAuditChain|TestSoakMetricsSnapshotWalkCapChainCache' -count=1
run_phase U7 go test ./internal/store ./internal/trajectory ./internal/knowledge ./internal/rlenv ./internal/config ./internal/api ./cmd/pwnixexport -run 'TestTrajectoryCaptureRoundTripAndFTS|TestCaptureE2E|TestKnowledgeIngestRedactsAndSearches|TestEnvResetStepReward|TestConfigTrace|TestEngagementTrace|TestProviderProbeCapableAndRecordsProbeCall|TestExportFormatsAndKnowledge' -count=1
run_phase U8 go test ./internal/notify ./internal/chaingraph ./internal/engine ./internal/api ./internal/store -run 'TestNotificationChainE2E|TestChainGraphCrossEngagementIsolation|TestChainAnalysisExperimentPersistsCandidatesOnly|TestChainReadToolsCandidateNeverEscalatesWithoutSharedApproval|TestChainsAPIVerifyStepUpApprovalConsumeAndErrors|TestChainPartialVerifiedUpdateAndCreateCandidateOnly' -count=1
exit "$fail"
PHASES
  docker compose run --rm -T gotool sh -s < "$inner"
}

run_live_lab_step() {
  local step="$1"
  local name="$2"
  local script="$3"
  local log_name="step-${step}-${name}.log"
  local log_path="$OUT_DIR/$log_name"
  local start_s end_s rc duration skip_line
  if [ "$ABORTED" -eq 1 ]; then
    record_step "$step" "$name" "skipped" 0 0 "./scripts/${script}" "not run: earlier required step failed" ""
    echo "[cert] SKIP [$step] $name: not run (earlier required step failed)"
    return 0
  fi
  start_s="$(date +%s)"
  echo "[cert] RUN [$step] $name: ./scripts/${script}"
  set +e
  "./scripts/${script}" 2>&1 | tee "$log_path"
  rc=${PIPESTATUS[0]}
  set -e
  end_s="$(date +%s)"
  duration=$((end_s - start_s))
  if [ "$rc" -ne 0 ]; then
    record_step "$step" "$name" "fail" "$rc" "$duration" "./scripts/${script}" "" "$log_name"
    ABORTED=1
    CERT_FAILED=1
    echo "[cert] fail [$step] $name (exit=${rc}, ${duration}s)"
    return 0
  fi
  if skip_line="$(grep -m1 'SKIP:' "$log_path")"; then
    record_step "$step" "$name" "skipped" 0 "$duration" "./scripts/${script}" "$skip_line" "$log_name"
    echo "[cert] SKIP [$step] $name: $skip_line"
  else
    record_step "$step" "$name" "pass" 0 "$duration" "./scripts/${script}" "" "$log_name"
    echo "[cert] pass [$step] $name (${duration}s)"
  fi
  return 0
}

# --- Step 1: image pins -----------------------------------------------------
run_required_step "1" "verify-image-pins" "./scripts/verify-image-pins.sh" \
  ./scripts/verify-image-pins.sh

# --- Step 2: reproducible build check --------------------------------------
if [ "$MODE" = "full" ]; then
  REPRO_DESC="docker compose run --rm web sh -c 'npm ci --no-audit --no-fund' && ./scripts/repro-build-check.sh --web"
else
  REPRO_DESC="./scripts/repro-build-check.sh"
fi
run_required_step "2" "repro-build-check" "$REPRO_DESC" run_repro_step

# --- Step 3: compose image builds ------------------------------------------
run_required_step "3" "compose-build" \
  "docker compose build gotool && docker compose build rtd rtw" \
  run_build_step

# --- Step 4: gofmt, vet, full Go suite -------------------------------------
run_required_step "4" "go-full" \
  "docker compose run --rm gotool sh -c 'test -z \"\$(gofmt -l .)\" && go vet ./... && go test ./... -count=1 -timeout 20m'" \
  docker compose run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 20m'

# --- Step 5: race detector ---------------------------------------------------
RACE_FULL_PACKAGES=(./internal/queue ./internal/backup ./internal/retention ./internal/metrics ./internal/ratelimit ./internal/hardening)
RACE_BOUNDED_PACKAGES=(./internal/store ./internal/engine ./internal/api)
RACE_BOUNDED_RUN='TestSoak|TestChaos'
RACE_DEFAULT_DESC="docker compose run --rm -e CGO_ENABLED=1 gotool sh -c 'go test -race -count=1 -timeout 20m ${RACE_FULL_PACKAGES[*]} && go test -race -count=1 -timeout 20m -p 1 -run \"${RACE_BOUNDED_RUN}\" ${RACE_BOUNDED_PACKAGES[*]}'"
if [ "$SKIP_RACE" -eq 1 ]; then
  if [ "$MODE" = "full" ]; then
    RACE_DESC="docker compose run --rm -e CGO_ENABLED=1 gotool go test -race -count=1 -timeout 20m ./..."
  else
    RACE_DESC="$RACE_DEFAULT_DESC"
  fi
  record_step "5" "race" "skipped" 0 0 "$RACE_DESC" "--skip-race requested" ""
  echo "[cert] SKIP [5] race: --skip-race requested"
elif [ "$MODE" = "full" ]; then
  run_required_step "5" "race" \
    "docker compose run --rm -e CGO_ENABLED=1 gotool go test -race -count=1 -timeout 20m ./..." \
    docker compose run --rm -e CGO_ENABLED=1 gotool go test -race -count=1 -timeout 20m ./...
else
  run_required_step "5" "race" "$RACE_DEFAULT_DESC" run_race_default
fi

# --- Step 6: web test/build + rtd rebuild ----------------------------------
if [ "$SKIP_WEB_BUILD" -eq 1 ]; then
  record_step "6" "web" "skipped" 0 0 \
    "docker compose run --rm -v <repo>:/src web sh -c 'npm ci && npm test && npm run build' && docker compose build rtd" \
    "--skip-web-build requested" ""
  echo "[cert] SKIP [6] web: --skip-web-build requested"
else
  run_required_step "6" "web" \
    "docker compose run --rm -v <repo>:/src -e NEXT_TELEMETRY_DISABLED=1 web sh -c 'npm ci --no-audit --no-fund && npm test && npm run build' && docker compose build rtd" \
    run_web_step
fi

# --- Step 7: soak/chaos suite -----------------------------------------------
run_required_step "7" "soak-suite" "./scripts/soak-suite.sh --profile ${MODE}" \
  ./scripts/soak-suite.sh --profile "$MODE"

# --- Step 8: security scan (+ optional gated vuln scan) --------------------
run_required_step "8" "security-scan" "./scripts/security-scan.sh" \
  ./scripts/security-scan.sh

if [ "$WITH_VULN_SCAN" -eq 1 ]; then
  run_vuln_scan_step
else
  record_step "8.vuln" "security-vuln-scan" "skipped" 0 0 \
    "PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln" \
    "--with-vuln-scan not requested; vulnerability-database scan not run (no zero-vulnerability claim)" ""
  echo "[cert] SKIP [8.vuln] security-vuln-scan: --with-vuln-scan not requested"
fi

# --- Step 9: backup/restore/drill verification -----------------------------
run_required_step "9.1" "rtbackup-help" \
  "docker compose run --rm --no-deps --entrypoint rtbackup rtd --help" \
  docker compose run --rm --no-deps --entrypoint rtbackup rtd --help

run_required_step "9.2" "backup-restore-tests" \
  "docker compose run --rm gotool go test ./internal/backup ./internal/store -run 'TestBackup|TestDrill|TestRestore' -count=1" \
  docker compose run --rm gotool go test ./internal/backup ./internal/store -run 'TestBackup|TestDrill|TestRestore' -count=1

run_backup_live_drill

# --- Step 10: V2 §12 DoD deterministic checks ------------------------------
run_required_step "10.e2e" "dod-e2e" \
  "docker compose run --rm gotool go test ./internal/engine ./internal/playbooks ./internal/report ./internal/poc ./internal/research ./internal/notify -run '${E2E_PATTERN}' -count=1" \
  docker compose run --rm gotool go test ./internal/engine ./internal/playbooks ./internal/report ./internal/poc ./internal/research ./internal/notify -run "$E2E_PATTERN" -count=1

run_required_step "10.phase-acceptance" "phase-acceptance" \
  "docker compose run --rm -T gotool sh -s (U1-U8 acceptance test subsets; per-phase markers recorded in summary)" \
  run_phase_acceptance

PHASE_LOG_NAME="step-10-phase-acceptance-phase-acceptance.log"
PHASE_LOG_PATH="$OUT_DIR/$PHASE_LOG_NAME"
for ph in U1 U2 U3 U4 U5 U6 U7 U8; do
  ph_cmd="$(phase_command_desc "$ph")"
  ph_line=""
  if [ -f "$PHASE_LOG_PATH" ] && ph_line="$(grep -m1 "^\[cert-phase\] ${ph} " "$PHASE_LOG_PATH" 2>/dev/null)"; then
    ph_status="${ph_line##* }"
    case "$ph_status" in
      pass|fail)
        record_step "10.${ph}" "acceptance-${ph}" "$ph_status" "$([ "$ph_status" = pass ] && printf 0 || printf 1)" 0 \
          "$ph_cmd" "" "$PHASE_LOG_NAME"
        echo "[cert] ${ph_status} [10.${ph}] acceptance-${ph}"
        ;;
      *)
        record_step "10.${ph}" "acceptance-${ph}" "fail" 1 0 "$ph_cmd" "unexpected phase marker status" "$PHASE_LOG_NAME"
        CERT_FAILED=1
        echo "[cert] fail [10.${ph}] acceptance-${ph}: unexpected phase marker status"
        ;;
    esac
  else
    if [ "$ABORTED" -eq 1 ]; then
      record_step "10.${ph}" "acceptance-${ph}" "skipped" 0 0 "$ph_cmd" \
        "not run: earlier required step failed" "$PHASE_LOG_NAME"
      echo "[cert] SKIP [10.${ph}] acceptance-${ph}: not run (earlier required step failed)"
    else
      record_step "10.${ph}" "acceptance-${ph}" "fail" 1 0 "$ph_cmd" \
        "phase acceptance container did not produce a marker" "$PHASE_LOG_NAME"
      CERT_FAILED=1
      echo "[cert] fail [10.${ph}] acceptance-${ph}: missing phase marker"
    fi
  fi
done

if [ "${PWNIX_CERT_LIVE_LAB:-0}" != "1" ]; then
  for lab_script in lab-apt-validate.sh lab-cloud-smoke.sh lab-research-smoke.sh lab-smoke.sh; do
    lab_base="${lab_script%.sh}"
    lab_step="10.live-${lab_base}"
    lab_name="live-${lab_base}"
    if [ "$ABORTED" -eq 1 ]; then
      lab_reason="not run: earlier required step failed"
    else
      lab_reason="PWNIX_CERT_LIVE_LAB not set"
    fi
    record_step "$lab_step" "$lab_name" "skipped" 0 0 "./scripts/${lab_script}" "$lab_reason" ""
    echo "[cert] SKIP [$lab_step] $lab_name: $lab_reason"
  done
else
  run_live_lab_step "10.live-lab-apt-validate" "live-lab-apt-validate" "lab-apt-validate.sh"
  run_live_lab_step "10.live-lab-cloud-smoke" "live-lab-cloud-smoke" "lab-cloud-smoke.sh"
  run_live_lab_step "10.live-lab-research-smoke" "live-lab-research-smoke" "lab-research-smoke.sh"
  run_live_lab_step "10.live-lab-smoke" "live-lab-smoke" "lab-smoke.sh"
fi

# --- Final summary -----------------------------------------------------------
status_upper() {
  case "$1" in
    pass) printf 'PASS' ;;
    fail) printf 'FAIL' ;;
    skipped) printf 'SKIP' ;;
    *) printf '%s' "$1" ;;
  esac
}

print_summary() {
  local i status_label reason_suffix
  echo "[cert] ===== Certification summary (mode=${MODE}, out=${OUT_DIR}) ====="
  i=0
  while [ "$i" -lt "${#STEP_IDS[@]}" ]; do
    status_label="$(status_upper "${STEP_STATUS[$i]}")"
    reason_suffix=""
    if [ -n "${STEP_REASON[$i]}" ]; then
      reason_suffix=" reason=${STEP_REASON[$i]}"
    fi
    printf '[cert] %-4s [%s] %s exit=%s duration=%ss%s\n' \
      "$status_label" "${STEP_IDS[$i]}" "${STEP_NAMES[$i]}" "${STEP_EXIT[$i]}" "${STEP_DURATION[$i]}" "$reason_suffix"
    i=$((i + 1))
  done
  printf '[cert] Summary: PASSED=%s FAILED=%s SKIPPED=%s\n' "$PASSED_STEPS" "$FAILED_STEPS" "$SKIPPED_STEPS"
  printf '[cert] summary_json: %s\n' "$OUT_DIR/summary.json"
  if [ "$CERT_FAILED" -eq 0 ]; then
    printf '[cert] PASS: certification (%s) completed with required gates passing\n' "$MODE"
  else
    printf '[cert] FAIL: certification (%s) failed required gates\n' "$MODE" >&2
  fi
}

print_summary
write_summary
if [ "$CERT_FAILED" -ne 0 ]; then
  exit 1
fi
exit 0

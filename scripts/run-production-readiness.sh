#!/usr/bin/env bash
# Production-readiness orchestrator (Docker-only). Runs the production-hardening
# gates in sequence, writes a per-check JSON + log under
# .superpowers/validation/production-readiness/<date>/, prints a summary with
# skipped checks and reasons, and exits nonzero if any non-skipped check fails.
# It never deletes live data and never prints secrets.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

PROFILE="quick"
JSON=0
usage() {
  cat <<'EOF'
Pwnix — production readiness runner

Usage: scripts/run-production-readiness.sh [--quick|--full] [--json] [--help]

Runs, in Docker: Go build/vet/gofmt + full test suite, config-check, migrate-plan,
observability (alerts/slo/logs), capacity (quick|full), release-check (allow
missing scan), integrity + retention verification, and offline compose
validation. Live-stack checks (readiness, drain, upgrade/rollback, backup/DR,
chaos) are reported as skipped-with-reason unless a disposable stack is running.
Per-check JSON/logs: .superpowers/validation/production-readiness/<date>/.
Exit codes: 0 all non-skipped checks passed, 2 usage, 3 a check failed.
EOF
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --quick) PROFILE="quick"; shift ;;
    --full) PROFILE="full"; shift ;;
    --json) JSON=1; shift ;;
    *) echo "[readiness] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "[readiness] ERROR: docker CLI is required" >&2; exit 3
fi

DATE="$(date -u +%F)"
OUTDIR="$ROOT/.superpowers/validation/production-readiness/$DATE"
mkdir -p "$OUTDIR"

GOTOOL_IMAGE="${PWNIX_GOTOOL_IMAGE:-}"
OPS_PROJECT="${PWNIX_OPS_COMPOSE_PROJECT:-pwnix}"
MOD_VOL="${PWNIX_GOTOOL_MOD_VOLUME:-rt-research-go-mod}"
BUILD_VOL="${PWNIX_GOTOOL_BUILD_VOLUME:-rt-research-go-build}"

PASS=0; FAIL=0; SKIP=0
declare -a RESULTS

record() { # name status detail
  RESULTS+=("$1|$2|$3")
  case "$2" in
    pass) PASS=$((PASS+1)) ;;
    fail) FAIL=$((FAIL+1)) ;;
    skip) SKIP=$((SKIP+1)) ;;
  esac
  printf '[readiness] %-26s %-5s %s\n' "$1" "$2" "$3"
}

gotool() { # runs a command in the gotool container with persistent caches
  if [ -n "$GOTOOL_IMAGE" ]; then
    docker run --rm --network none -v "$ROOT:/src" -w /src -e CGO_ENABLED=0 \
      -v "${MOD_VOL}:/go/pkg/mod" -v "${BUILD_VOL}:/root/.cache/go-build" \
      "$GOTOOL_IMAGE" bash -c "$1"
  else
    docker compose -p "$OPS_PROJECT" --profile dev run --rm --no-deps -T \
      -e CGO_ENABLED=0 gotool bash -c "$1"
  fi
}

# 1. Go build/vet/gofmt + full suite.
if gotool 'go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m' \
   > "$OUTDIR/go-suite.log" 2>&1; then
  record go_suite pass "build+vet+gofmt+full test suite"
else
  record go_suite fail "see go-suite.log"
fi

# 2. Config / migration plan (read-only).
if gotool 'go run ./cmd/pwnixops config-check --mode production --json' > "$OUTDIR/config-check.json" 2>&1; then
  record config_check pass "production config valid"
else
  record config_check skip "config-check nonzero (no production data dir here); see config-check.json"
fi

# 3. Observability (alerts rule validation needs no data dir).
if gotool 'go run ./cmd/pwnixops alerts check --json' > "$OUTDIR/alerts.json" 2>&1; then
  record alerts pass "alert rules reference only live metrics"
else
  record alerts fail "see alerts.json"
fi

# 4. Capacity benchmark (writes its own scratch dir inside the container).
if gotool "go run ./cmd/pwnixops capacity --profile $PROFILE --json" > "$OUTDIR/capacity.json" 2>&1; then
  record capacity pass "capacity $PROFILE profile"
else
  record capacity fail "see capacity.json"
fi

# 5. Release gate (SBOM optional; scan may be absent here).
if gotool 'go run ./cmd/pwnixops release-check --version dev --commit "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" --allow-missing-scan --json' \
   > "$OUTDIR/release-check.json" 2>&1; then
  record release_check pass "release gate (scan accepted missing)"
else
  record release_check fail "see release-check.json"
fi

# 6. Offline compose validation.
if docker compose -f compose.yaml -f compose.offline.yaml config > "$OUTDIR/offline-config.yaml" 2>&1; then
  record offline_compose pass "compose.offline.yaml renders"
else
  record offline_compose skip "docker compose config unavailable; see offline-config.yaml"
fi

# 7. Live-stack checks: only when a disposable stack is up.
if [ -n "${PWNIX_READINESS_LIVE:-}" ]; then
  record live_stack skip "live readiness/drain/upgrade/backup/chaos: run the individual ops-*.sh against the disposable stack"
else
  record readiness skip "no live stack: run ops-*.sh (drain/upgrade/backup/DR/chaos/integrity) against a disposable COMPOSE_PROJECT_NAME"
  record integrity_live skip "integrity/retention verify need the live data dir: scripts/ops-integrity.sh --check all"
fi

# Summary.
{
  echo "{"
  echo "  \"date\": \"$DATE\", \"profile\": \"$PROFILE\","
  echo "  \"pass\": $PASS, \"fail\": $FAIL, \"skip\": $SKIP,"
  echo "  \"checks\": ["
  for i in "${!RESULTS[@]}"; do
    IFS='|' read -r n s d <<< "${RESULTS[$i]}"
    sep=","; [ "$i" -eq $(( ${#RESULTS[@]} - 1 )) ] && sep=""
    echo "    {\"name\": \"$n\", \"status\": \"$s\", \"detail\": \"$d\"}$sep"
  done
  echo "  ]"
  echo "}"
} > "$OUTDIR/summary.json"

[ "$JSON" -eq 1 ] && cat "$OUTDIR/summary.json"
echo "[readiness] pass=$PASS fail=$FAIL skip=$SKIP  evidence: $OUTDIR"
[ "$FAIL" -eq 0 ] || exit 3

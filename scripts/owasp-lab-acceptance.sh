#!/usr/bin/env bash
# OWASP Top 10 Phase 2 acceptance orchestrator.
#
# Runs preflight/isolation verification, starts only the core stack services
# that are not already running, drives rtaccept phases (health/tools/harness,
# agent+negatives, poc, report, runtime, capture/knowledge/datasets), records
# bounded JSON evidence, and always tears down the lab and any stack services
# this script started. It never runs a global volume-removing compose down, never enables shell
# tracing and never prints operator tokens or provider secrets.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
LAB_PROFILE="lab-owasp10"
LAB_SERVICES=(lab lab-webgoat lab-wrongsecrets)
STACK_SERVICES=(dind rtd rtw)

MODE="quick"
APP="all"
CATEGORY=""
REQUIRE_LIVE=0
INCLUDE_TARGET=0
SCREENSHOTS=0
JSON=0
PHASE_FAIL=0
STARTED_STACK_SERVICES=()
PROVIDER_COPY=""
EVIDENCE_DIR=""

usage() {
  cat <<USAGE
Usage: scripts/owasp-lab-acceptance.sh [flags]

Flags:
  --quick                   One mapped challenge per category (default)
  --full                    All mapped challenges per category
  --app NAME                all|juice-shop|webgoat|wrongsecrets (default all)
  --category ID             A01..A10 filter
  --require-live            Require live acceptance (skips/fake LLM fail)
  --include-target-evidence Preserve authorized target proof in opt-in exports
  --screenshots             Capture live-stack Playwright screenshots (Task 10)
  --json                    Emit bounded machine-readable summary to stdout
  -h, --help                Show this help

Environment:
  COMPOSE_PROJECT_NAME              default pwnix (pinned)
  PWNIX_OWASP_PROVIDER_FILE         host path to 0600 provider JSON (never argv)
  PWNIX_OWASP_PROVIDER_ID           existing DB provider profile id
  PWNIX_OWASP_OPERATOR_SENTINEL     operator secret sentinel to assert absent
  PWNIX_OWASP_TARGET_SENTINEL       synthetic lab target proof sentinel (ATEC)
  PWNIX_OWASP_EVIDENCE_DIR          evidence output dir under .superpowers/validation
  PWNIX_OWASP_LLM_FAKE=1            mark run non_acceptance (fake LLM)
  PWNIX_OWASP_PHASE_TIMEOUT         per-phase rtaccept timeout (default 10m)
  PWNIX_OWASP_APPROVE_LAB_ACTIONS=1 explicitly approve pending tool approvals
                                    for the acceptance-created local lab run
                                    through the normal approval API (default 1;
                                    set 0 to leave approvals for manual review)
  PWNIX_OWASP_LAB_WINE_IMAGE        Wine runner image ref for the acceptance
                                    stack (default unregistered local ref so
                                    startup does not attempt a Wine image build)
  PWNIX_OWASP_KEEP_LAB=1            keep lab containers (debug only; not acceptance)
USAGE
}

while [ "$#" -gt 0 ]; do
  arg="$1"
  case "$arg" in
    --quick) MODE="quick"; shift ;;
    --full) MODE="full"; shift ;;
    --app) shift; APP="${1:-}"; shift ;;
    --app=*) APP="${arg#*=}"; shift ;;
    --category) shift; CATEGORY="${1:-}"; shift ;;
    --category=*) CATEGORY="${arg#*=}"; shift ;;
    --require-live) REQUIRE_LIVE=1; shift ;;
    --include-target-evidence) INCLUDE_TARGET=1; shift ;;
    --screenshots) SCREENSHOTS=1; shift ;;
    --json) JSON=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "owasp-lab-acceptance: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

case "$APP" in
  all|juice-shop|webgoat|wrongsecrets) ;;
  *) echo "owasp-lab-acceptance: invalid --app (all|juice-shop|webgoat|wrongsecrets)" >&2; exit 2 ;;
esac
if [ -n "$CATEGORY" ]; then
  case "$CATEGORY" in
    A01|A02|A03|A04|A05|A06|A07|A08|A09|A10) ;;
    *) echo "owasp-lab-acceptance: invalid --category (A01..A10)" >&2; exit 2 ;;
  esac
fi

need_docker() {
  command -v docker >/dev/null 2>&1 || { echo "owasp-lab-acceptance: docker not found" >&2; exit 1; }
  docker info >/dev/null 2>&1 || { echo "owasp-lab-acceptance: docker daemon unavailable" >&2; exit 1; }
}

compose_accept() {
  docker compose -f compose.yaml -f docker/owasp-acceptance.compose.yaml "$@"
}

file_mode() {
  local path="$1"
  if stat -c '%a' "$path" >/dev/null 2>&1; then
    stat -c '%a' "$path"
  else
    stat -f '%Lp' "$path"
  fi
}

cleanup() {
  local rc=$?
  if [ -f "$ROOT/scripts/owasp-lab.sh" ]; then
    ./scripts/owasp-lab.sh down >/dev/null 2>&1 || true
  fi
  if [ "${#STARTED_STACK_SERVICES[@]}" -gt 0 ]; then
    compose_accept stop "${STARTED_STACK_SERVICES[@]}" >/dev/null 2>&1 || true
    compose_accept rm -f "${STARTED_STACK_SERVICES[@]}" >/dev/null 2>&1 || true
  fi
  if [ -n "$PROVIDER_COPY" ] && [ -f "$PROVIDER_COPY" ]; then
    rm -f "$PROVIDER_COPY" || true
  fi
  exit "$rc"
}
trap cleanup EXIT HUP INT TERM

need_docker

UTC_TS="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_DIR="${PWNIX_OWASP_EVIDENCE_DIR:-$ROOT/.superpowers/validation/owasp-phase2/$UTC_TS}"
mkdir -p "$EVIDENCE_DIR"
EVIDENCE_DIR="$(cd "$EVIDENCE_DIR" && pwd)"

HOST_DATA_DIR="${PWNIX_HOST_DATA_DIR:-./data}"
case "$HOST_DATA_DIR" in
  /*) ;;
  *) HOST_DATA_DIR="$ROOT/${HOST_DATA_DIR#./}" ;;
esac

OPERATOR_SENTINEL="${PWNIX_OWASP_OPERATOR_SENTINEL:-rtaccept-operator-$(date -u +%s)-$$}"
TARGET_SENTINEL="${PWNIX_OWASP_TARGET_SENTINEL:-}"
PROVIDER_CONTAINER_FILE=""
LLM_FAKE=0
if [ -n "${PWNIX_OWASP_PROVIDER_FILE:-}" ]; then
  pf="$PWNIX_OWASP_PROVIDER_FILE"
  if [ ! -f "$pf" ]; then
    echo "owasp-lab-acceptance: provider file not found" >&2
    exit 2
  fi
  mode="$(file_mode "$pf")"
  if [ "$mode" != "600" ] && [ "$mode" != "400" ]; then
    echo "owasp-lab-acceptance: provider file must be mode 0600 (got $mode)" >&2
    exit 2
  fi
  mkdir -p "$HOST_DATA_DIR"
  PROVIDER_COPY="$HOST_DATA_DIR/.owasp-provider.json"
  cp "$pf" "$PROVIDER_COPY"
  chmod 600 "$PROVIDER_COPY"
  PROVIDER_CONTAINER_FILE="/data/.owasp-provider.json"
elif [ -z "${PWNIX_OWASP_PROVIDER_ID:-}" ]; then
  LLM_FAKE=1
fi

# 1. Preflight/isolation verification (keeps lab running for the run).
set +e
PWNIX_OWASP_KEEP_LAB=1 ./scripts/owasp-lab-verify.sh --json >"$EVIDENCE_DIR/preflight.json" 2>"$EVIDENCE_DIR/preflight.stderr"
PREFLIGHT_RC=$?
set -e
printf '%s\n' "$PREFLIGHT_RC" >"$EVIDENCE_DIR/preflight.rc"
if [ "$PREFLIGHT_RC" -ne 0 ]; then
  echo "owasp-lab-acceptance: preflight verify failed (rc=$PREFLIGHT_RC)" >&2
  PHASE_FAIL=1
fi

# 2. Start only core stack services not already running.
for svc in "${STACK_SERVICES[@]}"; do
  if [ -z "$(compose_accept ps -q "$svc" 2>/dev/null | head -n1 || true)" ]; then
    STARTED_STACK_SERVICES+=("$svc")
  fi
done
compose_accept up -d --wait "${STACK_SERVICES[@]}" >"$EVIDENCE_DIR/stack-up.log" 2>&1 || {
  echo "owasp-lab-acceptance: compose up failed" >&2
  PHASE_FAIL=1
}

# 3. Operator token must exist inside the volume (never printed).
if ! compose_accept run --rm --no-deps --entrypoint sh rtd -c 'test -s /data/auth.token' >/dev/null 2>&1; then
  echo "owasp-lab-acceptance: /data/auth.token missing or empty" >&2
  PHASE_FAIL=1
fi

APPROVE_LAB_ACTIONS="${PWNIX_OWASP_APPROVE_LAB_ACTIONS:-1}"
PHASE_ENV=(
  -e "PWNIX_OWASP_OPERATOR_SENTINEL=$OPERATOR_SENTINEL"
  -e "PWNIX_OWASP_LLM_FAKE=$LLM_FAKE"
  -e "PWNIX_OWASP_APPROVE_LAB_ACTIONS=$APPROVE_LAB_ACTIONS"
)
if [ -n "$TARGET_SENTINEL" ]; then
  PHASE_ENV+=(-e "PWNIX_OWASP_TARGET_SENTINEL=$TARGET_SENTINEL")
fi
if [ -n "$PROVIDER_CONTAINER_FILE" ]; then
  PHASE_ENV+=(-e "PWNIX_OWASP_PROVIDER_FILE=$PROVIDER_CONTAINER_FILE")
fi
if [ -n "${PWNIX_OWASP_PROVIDER_ID:-}" ]; then
  PHASE_ENV+=(-e "PWNIX_OWASP_PROVIDER_ID=$PWNIX_OWASP_PROVIDER_ID")
fi

run_phase() {
  local name="$1"; shift
  local out="$EVIDENCE_DIR/${name}.json"
  local args=(
    -api-url http://rtd:8787 -token-file /data/auth.token -data-dir /data
    -timeout "${PWNIX_OWASP_PHASE_TIMEOUT:-10m}"
    -out "/evidence/${name}" -json
  )
  if [ "$APP" != "all" ]; then
    args+=(-app "$APP")
  fi
  if [ -n "$CATEGORY" ]; then
    args+=(-category "$CATEGORY")
  fi
  if [ "$REQUIRE_LIVE" = "1" ]; then
    args+=(-require-live)
  fi
  if [ "$INCLUDE_TARGET" = "1" ]; then
    args+=(-include-target-evidence)
  fi
  args+=("$@")
  set +e
  compose_accept run --rm --no-deps \
    -v "$EVIDENCE_DIR:/evidence" \
    "${PHASE_ENV[@]}" \
    --entrypoint rtaccept rtd "${args[@]}" >"$out" 2>"$EVIDENCE_DIR/${name}.stderr"
  local rc=$?
  set -e
  printf '%s\n' "$rc" >"$EVIDENCE_DIR/${name}.rc"
  if [ "$rc" -ne 0 ]; then
    echo "owasp-lab-acceptance: phase ${name} failed (rc=$rc); see ${out}" >&2
    PHASE_FAIL=1
  fi
}

# 4. Health/tools/harness + agent/negative + PoC/report + runtime + capture.
run_phase health -phase health
run_phase tools -phase tools
run_phase harness -phase harness
run_phase agent -phase agent
run_phase poc -phase poc
run_phase report -phase report
run_phase runtime -phase runtime
run_phase capture -phase capture

# 5. Optional Playwright screenshots (Task 10 script; truthful skip if absent).
SCREENSHOT_RC=0
if [ "$SCREENSHOTS" = "1" ]; then
  if [ -f "$ROOT/scripts/owasp-lab-screenshots.sh" ]; then
    set +e
    PWNIX_OWASP_EVIDENCE_DIR="$EVIDENCE_DIR/screenshots" ./scripts/owasp-lab-screenshots.sh >"$EVIDENCE_DIR/screenshots.log" 2>&1
    SCREENSHOT_RC=$?
    set -e
    if [ "$SCREENSHOT_RC" -ne 0 ]; then
      PHASE_FAIL=1
    fi
  else
    echo "owasp-lab-acceptance: screenshot script not available (skipped)" >"$EVIDENCE_DIR/screenshots.log"
    SCREENSHOT_RC=2
  fi
fi

# 6. Tear down lab and script-started stack services before cleanup evidence.
./scripts/owasp-lab.sh down >"$EVIDENCE_DIR/lab-down.log" 2>&1 || true
if [ "${#STARTED_STACK_SERVICES[@]}" -gt 0 ]; then
  compose_accept stop "${STARTED_STACK_SERVICES[@]}" >"$EVIDENCE_DIR/stack-stop.log" 2>&1 || true
  compose_accept rm -f "${STARTED_STACK_SERVICES[@]}" >"$EVIDENCE_DIR/stack-rm.log" 2>&1 || true
fi
LAB_LEFTOVERS="$(docker ps -a --format '{{.Names}}' | grep -E "(^|[-_])(lab|lab-webgoat|lab-wrongsecrets)$" || true)"
printf '%s\n' "${LAB_LEFTOVERS:-NONE}" >"$EVIDENCE_DIR/cleanup.txt"
CLEANUP_STATUS="pass"
if [ -n "$LAB_LEFTOVERS" ]; then
  CLEANUP_STATUS="fail"
  PHASE_FAIL=1
fi

# 7. Emit bounded summary.
SUMMARY_STATUS="pass"
if [ "$PHASE_FAIL" != "0" ]; then SUMMARY_STATUS="fail"; fi
SUMMARY_PATH="$EVIDENCE_DIR/summary.json"
python3 - "$EVIDENCE_DIR" "$SUMMARY_PATH" "$SUMMARY_STATUS" "$MODE" "$APP" "$CATEGORY" "$REQUIRE_LIVE" "$INCLUDE_TARGET" "$LLM_FAKE" "$CLEANUP_STATUS" "$SCREENSHOT_RC" "$COMPOSE_PROJECT_NAME" <<'PY'
import json, sys, os, datetime, glob
(evidence_dir, out_path, status, mode, app, category, require_live,
 include_target, llm_fake, cleanup_status, screenshot_rc, project) = sys.argv[1:13]

def load(name):
    path = os.path.join(evidence_dir, name + ".json")
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

def rc(name):
    try:
        return int(open(os.path.join(evidence_dir, name + ".rc"), encoding="utf-8").read().strip())
    except Exception:
        return None

phases = {}
for name in ["preflight", "health", "tools", "harness", "agent", "poc", "report", "runtime", "capture"]:
    data = load(name)
    phases[name] = {
        "rc": rc(name),
        "status": (data.get("status") if isinstance(data, dict) else None),
        "non_acceptance": (data.get("non_acceptance") if isinstance(data, dict) else None),
        "checks": (data.get("checks") if isinstance(data, dict) else []),
    }

# Workflow matrix rows map phase checks + cleanup into fixed workflow ids.
workflows = []
def wf(wid, status, detail, phase_names):
    workflows.append({"id": wid, "status": status, "detail": detail, "phases": phase_names})

def phase_ok(name):
    return phases.get(name, {}).get("status") == "pass" and phases.get(name, {}).get("rc") == 0

preflight_rc = rc("preflight")
lab_ok = preflight_rc == 0 and phases["preflight"]["status"] == "pass"
wf("lab", "pass" if lab_ok else "fail",
   "preflight/isolation verify (owasp-lab-verify.sh)", ["preflight"])
wf("tools", "pass" if phase_ok("tools") else "fail", "authenticated /api/v1/tools catalog", ["tools"])
wf("harness", "pass" if phase_ok("harness") else "fail", "harness/readonly/dind probe", ["harness"])
wf("agent", "pass" if phase_ok("agent") else "fail", "engagement/run/negatives", ["agent"])
wf("negatives", "pass" if phase_ok("agent") else "fail", "negative auth/scope/approval cases", ["agent"])
wf("poc", "pass" if phase_ok("poc") else "fail", "PoC package/replay verification", ["poc"])
wf("report", "pass" if phase_ok("report") else "fail", "U4 profiles/EN-VI/ZIP/JSON/HTML/Navigator", ["report"])
wf("runtime", "pass" if phase_ok("runtime") else "fail", "session/script runtime + cleanup", ["runtime"])
wf("chain_map", "pass" if phase_ok("runtime") else "fail", "labmap_query matches CLI/map", ["runtime"])
def check_status(phase, name):
    for c in phases.get(phase, {}).get("checks") or []:
        if c.get("name") == name:
            return c.get("status")
    return None

def sub_wf(wid, phase, check, detail):
    st = check_status(phase, check)
    if st is None:
        wf(wid, "fail", detail + " (check result missing)", [phase])
    elif st == "pass":
        wf(wid, "pass", detail, [phase])
    elif st == "skip":
        wf(wid, "fail" if require_live == "1" else "skip", detail + " (skipped: see phase detail)", [phase])
    else:
        wf(wid, "fail", detail, [phase])

sub_wf("capture", "capture", "capture", "U7 full capture + encrypted RTENC1 blobs")
sub_wf("knowledge", "capture", "knowledge", "knowledge FTS ingest/search/injection")
sub_wf("datasets", "capture", "datasets", "rtexport datasets/manifests")
if include_target == "1":
    atec_status = "pass" if phase_ok("capture") and check_status("capture", "datasets") == "pass" else "fail"
else:
    atec_status = "fail" if require_live == "1" else "skip"
wf("atec", atec_status, "target evidence boundary (requires --include-target-evidence and sentinels)", ["capture"])
wf("cleanup", cleanup_status, "lab containers removed: " + open(os.path.join(evidence_dir, "cleanup.txt"), encoding="utf-8").read().strip(), ["cleanup"])

# Category rows: use the selected category, otherwise all A01..A10 recorded as
# not individually executed unless the live matrix runner populated rows.
rows = []
if category:
    phase_status = "pass" if all(phase_ok(p) for p in ["agent", "poc", "report", "runtime", "capture"]) else "fail"
    rows.append({"id": category, "status": phase_status, "app": app, "evidence": "phase JSON files", "limitation": ""})
else:
    for i in range(1, 11):
        rows.append({"id": "A%02d" % i, "status": "skip", "app": app,
                     "evidence": "", "limitation": "category not individually executed in this invocation; run --category or Task 9 matrix"})

summary = {
    "tool": "owasp-lab-acceptance", "status": status, "mode": mode, "app": app,
    "category": category or "all", "require_live": require_live == "1",
    "include_target_evidence": include_target == "1",
    "non_acceptance": llm_fake == "1",
    "project": project, "screenshots_rc": int(screenshot_rc),
    "workflows": workflows, "categories": rows, "phases": phases,
    "evidence_dir": evidence_dir,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(summary, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY

if [ "$JSON" = "1" ]; then
  cat "$SUMMARY_PATH"
else
  echo "owasp-lab-acceptance: status=${SUMMARY_STATUS} mode=${MODE} evidence=${EVIDENCE_DIR}"
fi
if [ "$SUMMARY_STATUS" = "pass" ]; then exit 0; else exit 1; fi

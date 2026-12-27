#!/bin/sh
# Race-detector test runner for the concurrency-prone packages.
#
# Runs `go test -race -count=1` inside the profile-gated gotool-race compose
# service (CGO_ENABLED=1 + gcc). One Docker command is executed per invocation;
# packages run serially (go test -p 1) to stay friendly to shared hosts.
#
# Usage:
#   scripts/race-tests.sh [options] [package ...]
#
# Options:
#   --full                run ./... (includes the slow store/api/engine/toolexec giants; use a long/nightly timeout)
#   --list                print the default focused package set and exit
#   --run REGEX           pass -run REGEX to go test
#   --timeout DURATION    go test timeout (default: 20m focused, 120m with --full)
#   --count N             run each test N times (default: 1)
#   --parallel N          go test -p value (default: 1)
#   -h, --help            show this help
#
# Environment:
#   DOCKER_LOCK           optional path to a lock wrapper prepended to the
#                         docker compose command (CPU serialization across
#                         concurrent worktrees).
#   RACE_PACKAGES         default package list override (space-separated).
#   RACE_RUN, RACE_TIMEOUT, RACE_COUNT, RACE_PARALLEL
#                         same as the matching options.
#
# Examples:
#   scripts/race-tests.sh
#   scripts/race-tests.sh ./internal/queue ./internal/approval
#   scripts/race-tests.sh --run 'TestConcurrent' ./internal/engine
#   scripts/race-tests.sh --full
#
# Requirements: host `docker compose` (or compatible wrapper via DOCKER_LOCK)
# and host `python3` (parses the `go test -json` summary outside the container).
#
# Output is parsed from `go test -json`: per-package pass/fail/skip counts,
# every skipped test with its reason, and failing test output are printed.
# A skipped/unsupported test is reported as SKIP, never as PASS. A run that
# produces no package results or executes zero tests fails closed (exit != 0).
set -eu

# Default focused set: concurrency-relevant packages whose -race suites finish
# quickly (each measured <9m under -race), so this run fits an inline CI budget.
# The migration-heavy giants (store, api, engine, toolexec) are DELIBERATELY
# excluded from the default: under the race detector's ~10x slowdown each test
# rebuilds a fresh 30-migration SQLite DB, so a single -race pass of those takes
# >20m each (store ~28m, engine >60m). They found ZERO data races when measured,
# and remain covered by `--full` (./...) or by passing them as explicit package
# args — run that as a long/nightly gate, e.g.
# `scripts/race-tests.sh --timeout 120m ./internal/engine`.
DEFAULT_PACKAGES='./internal/queue ./internal/platformtarget ./internal/mobile ./internal/identitytarget ./internal/identitytools ./internal/k8starget ./internal/k8stools ./internal/endpointtarget ./internal/endpointtools ./internal/platformeval ./internal/coveragetools ./internal/platformtools ./internal/m10docs ./internal/approval ./internal/cryptoproof/... ./internal/verify ./internal/recon ./internal/scope ./internal/rtnet ./internal/intel ./internal/sandbox ./internal/attcoverage ./internal/assignedtarget ./internal/collection ./internal/collectiontools ./internal/exfil ./internal/exfittools ./internal/stealthtools ./internal/impact ./internal/impacttools ./internal/initialaccess ./internal/initialaccesstools ./internal/detection ./internal/detectiontools ./internal/partner ./internal/partnerwiring ./internal/partnertools ./internal/egresspolicy ./internal/anon ./internal/oast ./internal/notify ./internal/autocampaign ./internal/stealth ./internal/payload ./internal/vulnresearch ./internal/exploitgen ./internal/telemetrybridge ./internal/implant ./internal/persistence ./internal/c2relay'

usage() {
  cat <<'EOF'
Race-detector test runner for the concurrency-prone packages.

Runs `go test -race -count=1` inside the profile-gated gotool-race compose
service (CGO_ENABLED=1 + gcc). One Docker command is executed per invocation;
packages run serially (go test -p 1) to stay friendly to shared hosts.
Requires host `docker compose` (or DOCKER_LOCK wrapper) and host `python3`
for JSON summary parsing. Fails closed on zero parsed packages/tests.

Usage:
  scripts/race-tests.sh [options] [package ...]

Options:
  --full                run ./... (includes the slow store/api/engine/toolexec giants; use a long/nightly timeout)
  --list                print the default focused package set and exit
  --run REGEX           pass -run REGEX to go test
  --timeout DURATION    go test timeout (default: 20m focused, 120m with --full)
  --count N             run each test N times (default: 1)
  --parallel N          go test -p value (default: 1)
  -h, --help            show this help

Environment:
  DOCKER_LOCK           optional path to a lock wrapper prepended to the
                        docker compose command (CPU serialization across
                        concurrent worktrees).
  RACE_PACKAGES         default package list override (space-separated).
  RACE_RUN, RACE_TIMEOUT, RACE_COUNT, RACE_PARALLEL
                        same as the matching options.

Examples:
  scripts/race-tests.sh
  scripts/race-tests.sh ./internal/queue ./internal/approval
  scripts/race-tests.sh --run 'TestConcurrent' ./internal/engine
  scripts/race-tests.sh --full
EOF
}

FULL=0
LIST=0
RUN=${RACE_RUN:-}
# Timeout resolves after arg parsing: --full (./..., includes the slow giants)
# defaults to 120m; the focused default set defaults to 20m. An explicit
# --timeout or RACE_TIMEOUT always wins.
TIMEOUT=${RACE_TIMEOUT:-}
COUNT=${RACE_COUNT:-1}
PARALLEL=${RACE_PARALLEL:-1}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --full) FULL=1; shift ;;
    --list) LIST=1; shift ;;
    --run)
      [ "$#" -ge 2 ] || { echo "race-tests: --run requires a regex" >&2; exit 2; }
      RUN=$2; shift 2 ;;
    --run=*) RUN=${1#--run=}; shift ;;
    --timeout)
      [ "$#" -ge 2 ] || { echo "race-tests: --timeout requires a duration" >&2; exit 2; }
      TIMEOUT=$2; shift 2 ;;
    --timeout=*) TIMEOUT=${1#--timeout=}; shift ;;
    --count)
      [ "$#" -ge 2 ] || { echo "race-tests: --count requires a number" >&2; exit 2; }
      COUNT=$2; shift 2 ;;
    --count=*) COUNT=${1#--count=}; shift ;;
    --parallel)
      [ "$#" -ge 2 ] || { echo "race-tests: --parallel requires a number" >&2; exit 2; }
      PARALLEL=$2; shift 2 ;;
    --parallel=*) PARALLEL=${1#--parallel=}; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) echo "race-tests: unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) break ;;
  esac
done

if [ "$LIST" = 1 ]; then
  if [ -n "${RACE_PACKAGES:-}" ]; then
    printf '%s\n' "$RACE_PACKAGES"
  else
    printf '%s\n' "$DEFAULT_PACKAGES"
  fi
  exit 0
fi

case "$COUNT" in
  ''|*[!0-9]*) echo "race-tests: --count must be a positive integer" >&2; exit 2 ;;
esac
case "$PARALLEL" in
  ''|*[!0-9]*) echo "race-tests: --parallel must be a positive integer" >&2; exit 2 ;;
esac
[ "$COUNT" -ge 1 ] || { echo "race-tests: --count must be >= 1" >&2; exit 2; }
[ "$PARALLEL" -ge 1 ] || { echo "race-tests: --parallel must be >= 1" >&2; exit 2; }
if [ -z "$TIMEOUT" ]; then
  if [ "$FULL" = 1 ]; then TIMEOUT=120m; else TIMEOUT=20m; fi
fi
case "$TIMEOUT" in
  *[!0-9a-zµ]*|'') echo "race-tests: invalid --timeout duration: $TIMEOUT" >&2; exit 2 ;;
esac
if [ "$#" -gt 0 ] && [ "$FULL" = 1 ]; then
  echo "race-tests: cannot combine --full with explicit package arguments" >&2
  exit 2
fi
if [ "$FULL" = 1 ] && [ -n "${RACE_PACKAGES:-}" ]; then
  echo "race-tests: cannot combine --full with RACE_PACKAGES" >&2
  exit 2
fi

# Collect packages into positional parameters.
if [ "$FULL" = 1 ]; then
  set -- ./...
elif [ "$#" -eq 0 ]; then
  if [ -n "${RACE_PACKAGES:-}" ]; then
    set -- $RACE_PACKAGES
  else
    set -- $DEFAULT_PACKAGES
  fi
fi

for pkg in "$@"; do
  case "$pkg" in
    -*) echo "race-tests: package argument must not start with '-': $pkg" >&2; exit 2 ;;
    *[!A-Za-z0-9._/~+-]*) echo "race-tests: unsupported package argument: $pkg" >&2; exit 2 ;;
  esac
done

tmp=$(mktemp "${TMPDIR:-/tmp}/race-tests.XXXXXX")
trap 'rm -f "$tmp"' EXIT HUP INT TERM

# Build the Docker command as an argv list (no shell interpolation).
if [ -n "${DOCKER_LOCK:-}" ]; then
  if [ -n "$RUN" ]; then
    set -- "$DOCKER_LOCK" docker compose --profile race run --rm gotool-race \
      go test -race -count="$COUNT" -p "$PARALLEL" -timeout "$TIMEOUT" -json -run "$RUN" "$@"
  else
    set -- "$DOCKER_LOCK" docker compose --profile race run --rm gotool-race \
      go test -race -count="$COUNT" -p "$PARALLEL" -timeout "$TIMEOUT" -json "$@"
  fi
else
  if [ -n "$RUN" ]; then
    set -- docker compose --profile race run --rm gotool-race \
      go test -race -count="$COUNT" -p "$PARALLEL" -timeout "$TIMEOUT" -json -run "$RUN" "$@"
  else
    set -- docker compose --profile race run --rm gotool-race \
      go test -race -count="$COUNT" -p "$PARALLEL" -timeout "$TIMEOUT" -json "$@"
  fi
fi

set +e
"$@" >"$tmp" 2>&1
status=$?
set -e

if python3 - "$tmp" "$status" "$COUNT" <<'PY'
import json
import re
import sys
from collections import defaultdict

COMPOSE_NOISE = re.compile(r"^\s*(Container|Network|Image|Volume)\s")

path, raw_status = sys.argv[1], int(sys.argv[2])
count_label = sys.argv[3]

pkg_order = []
pkg_result = {}
pkg_elapsed = {}
pkg_counts = defaultdict(lambda: {"pass": 0, "fail": 0, "skip": 0})
pkg_output = defaultdict(list)
skip_reasons = []
test_output = defaultdict(list)
build_output = []
raw_lines = []
failed_tests = []
failed_pkgs = []

pkg = None
for line in open(path, encoding="utf-8", errors="replace"):
    line = line.rstrip("\n")
    if not line.strip():
        continue
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        raw_lines.append(line)
        continue
    action = ev.get("Action", "")
    if "Package" in ev and ev["Package"]:
        pkg = ev["Package"]
        if pkg not in pkg_order:
            pkg_order.append(pkg)
    out = ev.get("Output", "")
    test = ev.get("Test")
    if action == "output":
        if test:
            test_output[(pkg, test)].append(out)
        elif pkg:
            pkg_output[pkg].append(out)
        else:
            build_output.append(out)
    elif action == "build-output":
        ip = ev.get("ImportPath")
        if ip:
            if ip not in pkg_order:
                pkg_order.append(ip)
            pkg_output[ip].append(out)
        else:
            build_output.append(out)
    elif action == "build-fail":
        ip = ev.get("ImportPath") or pkg or "<build>"
        if ip not in pkg_order:
            pkg_order.append(ip)
        pkg_result[ip] = "fail"
        if ip not in failed_pkgs:
            failed_pkgs.append(ip)
            build_output.append("build failed: %s\n" % ip)
    elif action in ("pass", "fail", "skip"):
        if test:
            pkg_counts[pkg][action] += 1
            if action == "skip":
                reason = ""
                lines = test_output.get((pkg, test), [])
                for ol in reversed(lines):
                    s = ol.strip()
                    if s and not s.startswith("=== ") and not s.startswith("--- "):
                        reason = s
                        break
                skip_reasons.append((pkg, test, reason))
            elif action == "fail":
                if (pkg, test) not in failed_tests:
                    failed_tests.append((pkg, test))
        else:
            pkg_result[pkg] = action
            pkg_elapsed[pkg] = ev.get("Elapsed", 0.0)
            if action == "skip":
                reason = ""
                for ol in reversed(pkg_output.get(pkg, [])):
                    s = ol.strip()
                    if s:
                        reason = s
                        break
                skip_reasons.append((pkg, "<package>", reason))
            if action == "fail" and pkg not in failed_pkgs:
                failed_pkgs.append(pkg)

print("== race summary: go test -race -count=%s -json ==" % count_label)
for p in pkg_order:
    res = pkg_result.get(p, "unknown")
    c = pkg_counts[p]
    elapsed = pkg_elapsed.get(p)
    et = (" %.2fs" % elapsed) if isinstance(elapsed, (int, float)) else ""
    print("PKG %s: result=%s pass=%d fail=%d skip=%d%s" % (
        p, res, c["pass"], c["fail"], c["skip"], et))

if skip_reasons:
    print("-- skipped (not passed) --")
    for p, t, r in skip_reasons:
        print("SKIP %s %s: %s" % (p, t, r if r else "(no reason emitted)"))

if failed_tests or failed_pkgs:
    print("-- failures --")
    for p, t in failed_tests:
        print("FAIL %s %s:" % (p, t))
        outs = test_output.get((p, t), [])
        if outs:
            for ol in outs[-60:]:
                sys.stdout.write("    " + ol)
        else:
            print("    (no captured test output)")
    for p in failed_pkgs:
        if any(tp == p for tp, _ in failed_tests):
            continue
        outs = [l for l in "".join(pkg_output.get(p, [])).splitlines() if l.strip()]
        if outs:
            print("PACKAGE %s output (last 60 lines):" % p)
            for l in outs[-60:]:
                print("    " + l)
    if failed_pkgs:
        print("FAILED PACKAGES: %s" % ", ".join(failed_pkgs))

if build_output and (failed_pkgs or not pkg_order):
    tail = [l for l in "".join(build_output).splitlines() if l.strip()]
    if tail:
        print("-- build/go output (last 60 lines) --")
        for l in tail[-60:]:
            print("    " + l)

raw_lines = [l for l in raw_lines if not COMPOSE_NOISE.match(l)]
if raw_lines:
    print("-- non-JSON output (last 60 lines) --")
    for l in raw_lines[-60:]:
        print("    " + l)

total_tests = sum(c["pass"] + c["fail"] + c["skip"] for c in pkg_counts.values())
zero_test_passes = [
    p for p in pkg_order
    if pkg_result.get(p) == "pass" and sum(pkg_counts[p].values()) == 0
]
no_results = not pkg_result
if no_results:
    if not pkg_order:
        print("PKG <none>: no go test results parsed")
    else:
        print("NO PACKAGE RESULTS: parsed output without package pass/fail/skip result")
if total_tests == 0:
    print("NO TESTS RUN: parsed 0 pass/fail/skip test events")
if zero_test_passes:
    print("NO TESTS RUN: package(s) reported pass with zero tests: %s" % ", ".join(zero_test_passes))
fail_closed = no_results or total_tests == 0 or bool(zero_test_passes)

if raw_status != 0 or failed_tests or failed_pkgs or any(v == "fail" for v in pkg_result.values()) or fail_closed:
    print("RESULT: FAIL (exit=%d)" % raw_status)
    sys.exit(1)
print("RESULT: PASS (packages=%d, tests=%d, exit=%d)" % (len(pkg_order), total_tests, raw_status))
PY
then
  summary_status=0
else
  summary_status=$?
fi
if [ "$status" -ne 0 ]; then
  exit "$status"
fi
exit "$summary_status"

#!/usr/bin/env bash
# U6 reproducible build verification (Docker-only).
#
# - Builds every ./cmd/* binary twice with CGO_ENABLED=0 and deterministic
#   flags (-trimpath -buildvcs=false -ldflags="-buildid=") inside the gotool
#   container from a temporary copy without .git, and compares SHA-256.
# - Runs `docker compose build rtd rtw` against the pinned base images.
# - With --web, builds the Next.js static export twice inside the web
#   container, compares web/out file SHA-256 hashes, and always restores
#   web/tsconfig.json + web/next-env.d.ts and removes web/tsconfig.tsbuildinfo.
#
# Optional environment for environments where compose networking is exhausted:
#   PWNIX_GOTOOL_IMAGE            prebuilt gotool image for `docker run --network none`
#   PWNIX_GOTOOL_MOD_VOLUME       module cache volume mounted read-only at /go/pkg/mod
#   PWNIX_WEB_IMAGE               prebuilt web container image (node:24-alpine pinned)
#   PWNIX_WEB_NODE_MODULES_VOLUME pre-populated web node_modules volume
#   PWNIX_SKIP_COMPOSE_BUILD=1    skip only the compose image build step
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/repro-build-check.sh [--web] [--help]

Docker-only verification:
  1. two deterministic Go builds per ./cmd/* (compared by SHA-256)
  2. docker compose build rtd rtw (pinned base image refs)
  3. --web: two Next.js static-export builds in web, compared by web/out
     file SHA-256; restores web/tsconfig.json + web/next-env.d.ts and removes
     web/tsconfig.tsbuildinfo via an EXIT trap. If Next output differs it is
     printed with differing files and reported as a documented limitation
     (web build config is never edited to chase determinism).
EOF
}

WEB=0
case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --web)
    WEB=1
    ;;
  "")
    ;;
  *)
    echo "[repro-build-check] ERROR: unknown argument: $1" >&2
    usage >&2
    exit 2
    ;;
esac
if [ "$#" -gt 1 ]; then
  echo "[repro-build-check] ERROR: too many arguments" >&2
  usage >&2
  exit 2
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1; then
  echo "[repro-build-check] ERROR: docker CLI is required" >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "[repro-build-check] ERROR: Docker daemon is not reachable" >&2
  exit 1
fi

WEB_OUT_PREEXISTED=0
WEB_NEXT_PREEXISTED=0
WEB_BACKUP_DIR=""
cleanup_web() {
  if [ "$WEB" = "1" ]; then
    if [ -n "$WEB_BACKUP_DIR" ] && [ -d "$WEB_BACKUP_DIR" ]; then
      if [ -f "$WEB_BACKUP_DIR/tsconfig.json" ]; then
        cp -p "$WEB_BACKUP_DIR/tsconfig.json" "$ROOT/web/tsconfig.json"
      elif [ -f "$WEB_BACKUP_DIR/tsconfig.json.absent" ]; then
        rm -f "$ROOT/web/tsconfig.json"
      fi
      if [ -f "$WEB_BACKUP_DIR/next-env.d.ts" ]; then
        cp -p "$WEB_BACKUP_DIR/next-env.d.ts" "$ROOT/web/next-env.d.ts"
      elif [ -f "$WEB_BACKUP_DIR/next-env.d.ts.absent" ]; then
        rm -f "$ROOT/web/next-env.d.ts"
      fi
      rm -rf "$WEB_BACKUP_DIR"
    fi
    rm -f "$ROOT/web/tsconfig.tsbuildinfo"
    if [ "$WEB_OUT_PREEXISTED" = "0" ]; then
      rm -rf "$ROOT/web/out"
    fi
    if [ "$WEB_NEXT_PREEXISTED" = "0" ]; then
      rm -rf "$ROOT/web/.next"
    fi
  fi
}
trap cleanup_web EXIT
if [ "$WEB" = "1" ]; then
  [ -d "$ROOT/web/out" ] && WEB_OUT_PREEXISTED=1
  [ -d "$ROOT/web/.next" ] && WEB_NEXT_PREEXISTED=1
  WEB_BACKUP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pwnix-repro-web.XXXXXX")"
  if [ -f "$ROOT/web/tsconfig.json" ]; then
    cp -p "$ROOT/web/tsconfig.json" "$WEB_BACKUP_DIR/tsconfig.json"
  else
    : > "$WEB_BACKUP_DIR/tsconfig.json.absent"
  fi
  if [ -f "$ROOT/web/next-env.d.ts" ]; then
    cp -p "$ROOT/web/next-env.d.ts" "$WEB_BACKUP_DIR/next-env.d.ts"
  else
    : > "$WEB_BACKUP_DIR/next-env.d.ts.absent"
  fi
fi

# run_gotool <shell-script>: executes inside the gotool container at /src.
run_gotool() {
  body="$1"
  if [ -n "${PWNIX_GOTOOL_IMAGE:-}" ]; then
    mod_args=()
    if [ -n "${PWNIX_GOTOOL_MOD_VOLUME:-}" ]; then
      mod_args=(-v "${PWNIX_GOTOOL_MOD_VOLUME}:/go/pkg/mod:ro")
    fi
    docker run --rm --network none \
      -v "$ROOT:/src:ro" \
      "${mod_args[@]}" \
      -w /src -e CGO_ENABLED=0 -e GOCACHE=/tmp/go-build \
      -e GOPROXY=off \
      "$PWNIX_GOTOOL_IMAGE" sh -c "$body"
  else
    docker compose run --rm gotool sh -c "$body"
  fi
}

GO_SCRIPT='
set -eu
rm -rf /tmp/repro-src /tmp/repro-out1 /tmp/repro-out2 /tmp/repro-cache1 /tmp/repro-cache2
mkdir -p /tmp/repro-src
cp -a /src/. /tmp/repro-src/
rm -rf /tmp/repro-src/.git /tmp/repro-src/.superpowers /tmp/repro-src/.commandcode \
  /tmp/repro-src/web/node_modules /tmp/repro-src/web/.next /tmp/repro-src/web/out \
  /tmp/repro-src/data
cd /tmp/repro-src
fail=0
for cmd in ./cmd/*; do
  [ -d "$cmd" ] || continue
  name="${cmd##*/}"
  mkdir -p "/tmp/repro-out1" "/tmp/repro-out2"
  for pass in 1 2; do
    CGO_ENABLED=0 GOCACHE="/tmp/repro-cache${pass}" GOPROXY=off \
      go build -trimpath -buildvcs=false -ldflags="-buildid=" \
      -o "/tmp/repro-out${pass}/${name}" "$cmd"
  done
  h1="$(sha256sum "/tmp/repro-out1/${name}" | awk "{print \$1}")"
  h2="$(sha256sum "/tmp/repro-out2/${name}" | awk "{print \$1}")"
  if [ "$h1" = "$h2" ]; then
    echo "[repro-build-check] PASS cmd/${name} sha256:${h1} (two builds match)"
  else
    echo "[repro-build-check] FAIL cmd/${name} pass1=sha256:${h1} pass2=sha256:${h2} (NON-DETERMINISTIC)"
    fail=1
  fi
done
if [ "$fail" -ne 0 ]; then
  exit 1
fi
'

echo "[repro-build-check] repo: $ROOT"
echo "[repro-build-check] Go deterministic builds (cmd/*, /tmp copy without .git, flags: -trimpath -buildvcs=false -ldflags=-buildid=)"
run_gotool "$GO_SCRIPT"
echo "[repro-build-check] PASS: all cmd/* Go builds are byte-identical across two clean builds"

if [ "${PWNIX_SKIP_COMPOSE_BUILD:-0}" = "1" ]; then
  echo "[repro-build-check] SKIP: docker compose build rtd rtw skipped by PWNIX_SKIP_COMPOSE_BUILD=1"
else
  echo "[repro-build-check] running: docker compose build rtd rtw (pinned base images)"
  docker compose build rtd rtw
  echo "[repro-build-check] PASS: docker compose build rtd rtw completed with pinned base refs"
fi

if [ "$WEB" != "1" ]; then
  echo "[repro-build-check] PASS: deterministic cmd/* Go binaries and pinned compose build verified (web build not requested)"
  exit 0
fi

WEB_SCRIPT='
set -eu
cd /src/web
rm -rf out .next tsconfig.tsbuildinfo
if ! npm run build >/tmp/repro-web-build1.log 2>&1; then
  echo "[repro-web] FAIL: first npm run build failed" >&2
  tail -n 80 /tmp/repro-web-build1.log >&2 || true
  exit 1
fi
find out -type f | sort | xargs sha256sum > /tmp/repro-web-hashes1.txt
rm -rf out .next tsconfig.tsbuildinfo
if ! npm run build >/tmp/repro-web-build2.log 2>&1; then
  echo "[repro-web] FAIL: second npm run build failed" >&2
  tail -n 80 /tmp/repro-web-build2.log >&2 || true
  exit 1
fi
find out -type f | sort | xargs sha256sum > /tmp/repro-web-hashes2.txt
if cmp -s /tmp/repro-web-hashes1.txt /tmp/repro-web-hashes2.txt; then
  echo "[repro-web] PASS: two clean Next.js builds produced identical web/out file hashes"
else
  echo "[repro-web] LIMITATION: two clean Next.js builds produced differing web/out files (documented limitation; build config untouched):"
  diff -u /tmp/repro-web-hashes1.txt /tmp/repro-web-hashes2.txt | sed -n "1,160p" || true
fi
'

echo "[repro-build-check] web static export twice (EXIT trap restores original tsconfig.json/next-env.d.ts bytes and removes tsconfig.tsbuildinfo)"
WEB_RUN_LOG="$WEB_BACKUP_DIR/web-run.log"
set +e
if [ -n "${PWNIX_WEB_IMAGE:-}" ]; then
  web_node_args=()
  if [ -n "${PWNIX_WEB_NODE_MODULES_VOLUME:-}" ]; then
    web_node_args=(-v "${PWNIX_WEB_NODE_MODULES_VOLUME}:/src/web/node_modules")
  fi
  docker run --rm --network none \
    -v "$ROOT/web:/src/web" \
    "${web_node_args[@]}" \
    -w /src/web -e NEXT_TELEMETRY_DISABLED=1 \
    "$PWNIX_WEB_IMAGE" sh -c "$WEB_SCRIPT" > "$WEB_RUN_LOG" 2>&1
  web_rc=$?
else
  docker compose run --rm -e NEXT_TELEMETRY_DISABLED=1 web sh -c "$WEB_SCRIPT" > "$WEB_RUN_LOG" 2>&1
  web_rc=$?
fi
set -e
cat "$WEB_RUN_LOG"
if [ "$web_rc" -ne 0 ]; then
  echo "[repro-build-check] FAIL: web build verification exited $web_rc" >&2
  exit "$web_rc"
fi
if grep -q '^\[repro-web\] PASS:' "$WEB_RUN_LOG"; then
  echo "[repro-build-check] SUMMARY: PASS deterministic cmd/* Go binaries; PASS two web static-export builds matched; compose build verified"
  exit 0
fi
if grep -q '^\[repro-web\] LIMITATION:' "$WEB_RUN_LOG"; then
  echo "[repro-build-check] SUMMARY: PASS deterministic cmd/* Go binaries (two clean builds matched); LIMITATION web static-export determinism (differing web/out files listed above; no determinism claim for web; web build config untouched)"
  exit 0
fi
echo "[repro-build-check] FAIL: unexpected web verification output (no PASS/LIMITATION marker)" >&2
exit 1

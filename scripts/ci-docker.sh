#!/usr/bin/env bash
# Docker-only CI entrypoint. Runs every gate through Docker Compose using the
# pinned toolchain images — no host Go/Node/npm, no secrets, no deploy. This is
# the command GitHub Actions (.github/workflows/ci.yml) invokes, and it is
# runnable locally with the same result.
#
# Usage:
#   scripts/ci-docker.sh [all|go|race|web|images]
#
# Subcommands (default: all, which preserves the original single-shot behavior
# for local runs). GitHub Actions splits these into parallel jobs:
#   all     build toolchain + run every gate sequentially (local convenience)
#   go      build gotool, then go build / gofmt / vet / go test ./... + the
#           offline security inventory (co-located so it reuses the module cache)
#   race    build gotool-race, then the race-detector suite
#   web     web: npm ci / npm test / npm run build
#   images  build rtw + rtd app images
#
# Cross-run cache (CI only): the workflow redirects the Go build/module caches
# and npm's download cache to host dirs by prepending a compose override via the
# COMPOSE_FILE env var (compose.ci-cache.yaml). No effect on local runs.
#
# Environment:
#   CI_GO_FULL=1   run `go test` with -count=1 (authoritative full run, no
#                  test-result cache). Unset/0 lets Go reuse cached results for
#                  unchanged packages — used for light PR runs.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix-ci}"

cleanup() {
  docker compose down --remove-orphans --volumes >/dev/null 2>&1 || true
}
trap cleanup EXIT

run_go() {
  echo "[ci] building toolchain image: gotool"
  docker compose build gotool

  # -count=1 forces a full re-run (no test-result cache). Light PR runs omit it
  # so Go reuses cached results for packages whose inputs are unchanged.
  local gotest
  if [ "${CI_GO_FULL:-0}" = "1" ]; then
    gotest='go test ./... -count=1 -timeout 25m'
  else
    gotest='go test ./... -timeout 25m'
  fi

  echo "[ci] go build / gofmt / vet / test (full=${CI_GO_FULL:-0})"
  docker compose run --rm -e GOFLAGS=-buildvcs=false gotool sh -c \
    "go build ./... && test -z \"\$(gofmt -l .)\" && go vet ./... && ${gotest}"

  # Offline security inventory lives here (not in the images job) so it reuses
  # the Go module cache the gate just populated.
  echo "[ci] security inventory (offline, no vuln scan by default)"
  ./scripts/security-scan.sh
}

run_race() {
  echo "[ci] building toolchain image: gotool-race"
  docker compose --profile race build gotool-race

  echo "[ci] race suite"
  ./scripts/race-tests.sh
}

run_web() {
  echo "[ci] web: install / test / build"
  docker compose run --rm --no-deps web npm ci
  docker compose run --rm --no-deps web npm test
  docker compose run --rm --no-deps web npm run build
  # Restore files the Next.js build rewrites so the tree stays clean. Use a
  # safe.directory-scoped checkout (never a bare `git checkout`). Skipped in the
  # split CI web job (ephemeral runner, nothing to keep clean, and the gotool
  # image is not built there) via CI_NO_TREE_RESTORE=1.
  if [ "${CI_NO_TREE_RESTORE:-0}" != "1" ]; then
    docker compose run --rm --no-deps gotool sh -c \
      'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'
  fi
}

run_images() {
  echo "[ci] building app images: rtw rtd"
  docker compose build rtw rtd
}

run_all() {
  echo "[ci] building toolchain and app images"
  docker compose build gotool gotool-race rtw rtd

  CI_GO_FULL=1 run_go
  run_race
  run_web
}

case "${1:-all}" in
  all)    run_all ;;
  go)     run_go ;;
  race)   run_race ;;
  web)    run_web ;;
  images) run_images ;;
  *) echo "ci-docker: unknown subcommand: $1" >&2
     echo "usage: ci-docker.sh [all|go|race|web|images]" >&2
     exit 2 ;;
esac

echo "[ci] PASS: ${1:-all} gates completed"

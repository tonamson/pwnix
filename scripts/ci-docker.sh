#!/usr/bin/env bash
# Docker-only CI entrypoint. Runs every gate through Docker Compose using the
# pinned toolchain images — no host Go/Node/npm, no secrets, no deploy. This is
# the single command GitHub Actions (.github/workflows/ci.yml) invokes, and it
# is runnable locally with the same result.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix-ci}"

cleanup() {
  docker compose down --remove-orphans --volumes >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[ci] building toolchain and app images"
docker compose build gotool gotool-race rtw rtd

echo "[ci] go build / gofmt / vet / test"
docker compose run --rm -e GOFLAGS=-buildvcs=false gotool sh -c \
  'go build ./... && test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 25m'

echo "[ci] race suite"
./scripts/race-tests.sh

echo "[ci] web: install / test / build"
docker compose run --rm --no-deps web npm ci
docker compose run --rm --no-deps web npm test
docker compose run --rm --no-deps web npm run build
# Restore files the Next.js build rewrites so the tree stays clean. Use a
# safe.directory-scoped checkout (never a bare `git checkout`).
docker compose run --rm --no-deps gotool sh -c \
  'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'

echo "[ci] security inventory (offline, no vuln scan by default)"
./scripts/security-scan.sh

echo "[ci] rebuild rtd after web build"
docker compose build rtd

echo "[ci] PASS: all Docker-only gates completed"

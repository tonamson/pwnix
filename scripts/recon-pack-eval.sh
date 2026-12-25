#!/usr/bin/env bash
# M8 Task 12 recon evaluation harness wrapper (Docker-only).
#
# Always runs the deterministic fixture evaluation:
#   docker compose run --rm gotool go test ./internal/research -run 'TestReconEvalFixtures' -count=1
#
# When PWNIX_LAB_WEB is unset the live lab-web evaluation is skipped explicitly
# and the script exits 0 after the deterministic pass. When PWNIX_LAB_WEB=1 the
# script requires the U5 lab-web profile/scripts and runs the guarded live test:
#   docker compose run --rm -e PWNIX_LAB_WEB=1 gotool go test ./internal/research -run 'TestReconEvalLabWeb' -count=1
# If set but lab-web is unavailable the script fails non-zero; it never claims a
# live pass without an actual run.
#
# Environment:
#   PWNIX_LAB_WEB=1                  enable the guarded live lab-web evaluation
#   PWNIX_RECON_EVAL_LAB_TARGETS     optional comma-separated private lab-web URLs (172.31.240.0/24 only)
#   COMPOSE_PROJECT_NAME             compose project (default pwnix)

set -euo pipefail

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
SELF="${SELF_DIR}/$(basename "$0")"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"

usage() {
  cat <<'EOF'
Usage: scripts/recon-pack-eval.sh [--help]

Always runs the deterministic recon evaluation test (TestReconEvalFixtures) in
the gotool container. Live lab-web evaluation only with PWNIX_LAB_WEB=1; unset
prints an explicit SKIP and exits 0 after the deterministic pass.
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) echo "[recon-pack-eval] unknown argument: $1 (use --help)" >&2; exit 2 ;;
esac

fail() {
  echo "[recon-pack-eval] FAIL: $*" >&2
  exit 1
}

if command -v bash >/dev/null 2>&1; then
  bash -n "$SELF" || fail "bash -n syntax check failed for $SELF"
else
  sh -n "$SELF" || fail "sh -n syntax check failed for $SELF"
fi

command -v docker >/dev/null 2>&1 || fail "docker is required (Docker-only harness)"
docker compose version >/dev/null 2>&1 || fail "docker compose is required"
docker info >/dev/null 2>&1 || fail "Docker daemon is not running"
docker compose config >/dev/null || fail "docker compose config failed"

echo "[recon-pack-eval] deterministic fixture evaluation"
docker compose run --rm gotool \
  go test ./internal/research -run 'TestReconEvalFixtures' -count=1
echo "[recon-pack-eval] PASS: deterministic fixture evaluation (TestReconEvalFixtures)"

if [ "${PWNIX_LAB_WEB:-0}" != "1" ]; then
  echo "[recon-pack-eval] SKIP: PWNIX_LAB_WEB not set; live lab-web recon eval skipped (deterministic passed)"
  exit 0
fi

[ -f "${ROOT}/scripts/pwnix-lab-web.sh" ] || fail "PWNIX_LAB_WEB=1 requires scripts/pwnix-lab-web.sh"
[ -x "${ROOT}/scripts/pwnix-lab-web.sh" ] || fail "scripts/pwnix-lab-web.sh must be executable"
docker compose --profile lab-web config >/dev/null || fail "docker compose --profile lab-web config failed"
running="$(docker compose --profile lab-web ps --status running -q 2>/dev/null || true)"
if [ -z "$running" ]; then
  fail "PWNIX_LAB_WEB=1 requires running lab-web services (start them with scripts/pwnix-lab-web.sh up)"
fi

echo "[recon-pack-eval] live lab-web evaluation"
docker compose run --rm -e PWNIX_LAB_WEB=1 gotool \
  go test ./internal/research -run 'TestReconEvalLabWeb' -count=1
echo "[recon-pack-eval] PASS: live lab-web evaluation (TestReconEvalLabWeb)"
echo "[recon-pack-eval] SUMMARY: deterministic=PASS live=PASS"

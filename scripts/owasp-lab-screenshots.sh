#!/usr/bin/env bash
# Capture live-stack OWASP Phase 2 UI evidence with Playwright.
#
# Requires the real stack (dind/rtd/rtw) and lab to be up. Uses the pinned
# web-e2e Playwright image and the existing /data/auth.token volume (read-only);
# never mocks API routes, never prints the token or operator secrets.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
STACK_SERVICES=(rtd rtw)
UTC_TS="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_DIR="${PWNIX_OWASP_EVIDENCE_DIR:-$ROOT/.superpowers/validation/owasp-phase2/screenshots/$UTC_TS}"
mkdir -p "$EVIDENCE_DIR"
EVIDENCE_DIR="$(cd "$EVIDENCE_DIR" && pwd)"

HOST_DATA_DIR="${PWNIX_HOST_DATA_DIR:-./data}"
case "$HOST_DATA_DIR" in
  /*) ;;
  *) HOST_DATA_DIR="$ROOT/${HOST_DATA_DIR#./}" ;;
esac

for svc in "${STACK_SERVICES[@]}"; do
  if [ -z "$(docker compose ps -q "$svc" 2>/dev/null | head -n1 || true)" ]; then
    echo "owasp-lab-screenshots: ${svc} is not running; start the stack first" >&2
    exit 1
  fi
done
if [ ! -s "$HOST_DATA_DIR/auth.token" ]; then
  echo "owasp-lab-screenshots: operator token file is missing" >&2
  exit 1
fi
if ! docker compose exec -T rtd sh -c 'test -n "$PWNIX_ALLOWED_HOSTS"' >/dev/null 2>&1; then
  echo "owasp-lab-screenshots: rtd must allow the internal hostname rtd; restart stack with -f compose.yaml -f docker/owasp-acceptance.compose.yaml" >&2
  exit 1
fi

docker compose --profile e2e run --rm --no-deps \
  -v "$ROOT/web/tests/browser/owasp-phase2.spec.ts:/src/web/tests/browser/owasp-phase2.spec.ts:ro" \
  -v "$HOST_DATA_DIR:/data:ro" \
  -v "$EVIDENCE_DIR:/evidence" \
  -e "PWNIX_OWASP_ACCEPTANCE=1" \
  -e "PWNIX_API_URL=http://rtd:8787" \
  -e "PWNIX_TOKEN_FILE=/data/auth.token" \
  -e "PWNIX_EVIDENCE_DIR=/evidence" \
  -e "PWNIX_LOCALE=${PWNIX_LOCALE:-en,vi}" \
  web-e2e npx playwright test tests/browser/owasp-phase2.spec.ts --reporter=list

echo "owasp-lab-screenshots: evidence=${EVIDENCE_DIR}"

#!/bin/sh
# M10 assigned-sandbox smoke runner. Docker-only; never starts a lab/mock service.
set -eu
PLATFORM=all
if [ "${1:-}" = "--platform" ]; then
  PLATFORM="${2:-all}"
fi
case "$PLATFORM" in mobile|identity|kubernetes|endpoint|all) ;; *) echo "usage: $0 [--platform mobile|identity|kubernetes|endpoint|all]" >&2; exit 2 ;; esac
bash -n scripts/*.sh
if [ "$PLATFORM" = "all" ]; then
  docker compose config >/dev/null
fi
run_skip() {
  echo "SKIP: $1 not configured; no operator-assigned target supplied for platform $2"
}
need() { eval "val=\${$1:-}"; [ -n "$val" ]; }
case "$PLATFORM" in
  mobile)
    if ! need PWNIX_ASSIGNED_MOBILE_LIVE; then run_skip "PWNIX_ASSIGNED_MOBILE_LIVE" mobile; exit 0; fi
    docker compose run --rm -e PWNIX_ASSIGNED_MOBILE_LIVE -e PWNIX_ASSIGNED_MOBILE_ENDPOINT -e PWNIX_ASSIGNED_MOBILE_PORT -e PWNIX_ASSIGNED_MOBILE_SERIAL -e PWNIX_ASSIGNED_MOBILE_PACKAGE -e PWNIX_ASSIGNED_MOBILE_APP_ARTIFACT gotool go test ./internal/mobile -run TestM10AssignedSmoke -count=1
    ;;
  identity)
    if ! need PWNIX_ASSIGNED_SAAS_LIVE; then run_skip "PWNIX_ASSIGNED_SAAS_LIVE" identity; exit 0; fi
    docker compose run --rm -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_SAAS_LIVE -e PWNIX_ASSIGNED_SAAS_ENDPOINT -e PWNIX_ASSIGNED_SAAS_TENANT -e PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF -e PWNIX_ASSIGNED_SAAS_PROVIDER gotool go test ./internal/identitytools -run TestM10AssignedSmoke -count=1
    ;;
  kubernetes)
    if ! need PWNIX_ASSIGNED_K8S_LIVE; then run_skip "PWNIX_ASSIGNED_K8S_LIVE" kubernetes; exit 0; fi
    docker compose run --rm -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_K8S_LIVE -e PWNIX_ASSIGNED_K8S_ENDPOINT -e PWNIX_ASSIGNED_K8S_CREDENTIAL_REF gotool go test ./internal/k8stools -run TestM10AssignedSmoke -count=1
    ;;
  endpoint)
    if ! need PWNIX_ASSIGNED_ENDPOINT_LIVE; then run_skip "PWNIX_ASSIGNED_ENDPOINT_LIVE" endpoint; exit 0; fi
    docker compose run --rm -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_ENDPOINT_LIVE -e PWNIX_ASSIGNED_ENDPOINT_HOST -e PWNIX_ASSIGNED_ENDPOINT_PORT -e PWNIX_ASSIGNED_ENDPOINT_CREDENTIAL_REF gotool go test ./internal/endpointtarget -run TestM10AssignedSmoke -count=1
    ;;
  all)
    for p in mobile identity kubernetes endpoint; do "$0" --platform "$p"; done
    ;;
esac

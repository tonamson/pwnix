#!/bin/sh
# V5 lazy crypto lab smoke helper.
#
# Static checks (always, when docker compose is available):
#   - docker compose config --services
#   - docker compose --profile crypto-lab config
#   - docker compose --profile crypto-tools config
# These verify the lazy profile-gated isolated lab definitions without starting
# any chain container and without host mounts, a Docker socket or privileged
# services.
#
# Gated live smoke (PWNIX_CRYPTO_LAB=1 only):
#   - runs the default crypto lab unit tests through the dev gotool service
#     with fixed argv and no shell interpolation of caller input.
#   - gated chain provision/inspect tests require the nested dind runner:
#       PWNIX_CRYPTO_LAB=1 docker compose --profile dev run --rm gotool-dind \
#         sh -c 'go test ./internal/cryptoproof/lab -count=1 -v'
#     and are skipped with an exact capability_unavailable reason when the
#     gated environment/images are unavailable.
#
# Usage: scripts/v5-crypto-lab-smoke.sh [--help]
# Environment:
#   PWNIX_CRYPTO_LAB   set to 1 to enable the gated live smoke (default: skip)
set -eu

usage() {
  cat <<'EOF'
Usage: scripts/v5-crypto-lab-smoke.sh [--help]

Runs static compose profile checks for the lazy V5 crypto lab and, when
PWNIX_CRYPTO_LAB=1, runs the default crypto lab unit tests through gotool.
Gated chain tests run separately via gotool-dind with the nested dind service.

Environment:
  PWNIX_CRYPTO_LAB=1   enable the gated live smoke (default: skip)
  PWNIX_CRYPTO_LAB_EVM_IMAGE / PWNIX_CRYPTO_LAB_SOLANA_IMAGE /
  PWNIX_CRYPTO_LAB_BITCOIN_IMAGE / PWNIX_CRYPTO_LAB_FIXTURE_IMAGE /
  PWNIX_CRYPTO_LAB_TIMEOUT  optional digest-pinned lab image/timeout config

The script never mounts the host filesystem or Docker socket, never starts a
privileged container, and never enables mainnet or public RPC endpoints.
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
  "")
    ;;
  *)
    echo "[v5-crypto-lab-smoke] unknown argument: $1" >&2
    usage >&2
    exit 2
    ;;
esac

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  docker compose config --services >/dev/null
  echo "[v5-crypto-lab-smoke] OK: default compose config valid"
  docker compose --profile crypto-lab config >/dev/null
  echo "[v5-crypto-lab-smoke] OK: crypto-lab profile config valid (lazy)"
  docker compose --profile crypto-tools config >/dev/null
  echo "[v5-crypto-lab-smoke] OK: crypto-tools profile config valid (lazy)"
else
  echo "[v5-crypto-lab-smoke] SKIP: docker compose unavailable; static compose config checks skipped"
fi

if [ "${PWNIX_CRYPTO_LAB:-0}" != "1" ]; then
  echo "[v5-crypto-lab-smoke] SKIP: PWNIX_CRYPTO_LAB not set to 1; gated crypto lab smoke disabled"
  exit 0
fi

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "[v5-crypto-lab-smoke] ERROR: PWNIX_CRYPTO_LAB=1 requires docker and docker compose" >&2
  exit 1
fi

docker compose --profile dev run --rm gotool \
  sh -c 'go test ./internal/cryptoproof/lab -count=1'
echo "[v5-crypto-lab-smoke] PASS: default crypto lab tests passed (gated dind tests run separately with gotool-dind)"

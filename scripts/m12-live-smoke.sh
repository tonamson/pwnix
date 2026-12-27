#!/usr/bin/env bash
# M12 L4/L5 live/assigned-target smoke runner.
#
# Always performs script syntax validation. Live smoke is strictly opt-in via
# PWNIX_M12_LIVE=1 and requires an operator-authorized assigned target profile;
# when unset the script prints an explicit truthful SKIP and exits 0. No fake
# pass is ever printed and no external host is contacted without explicit env.
set -euo pipefail

SELF="${BASH_SOURCE[0]}"
ROOT="$(CDPATH= cd -- "$(dirname -- "$SELF")/.." && pwd)"
cd "$ROOT"

bash -n "$SELF"
echo "[m12-live-smoke] syntax check OK"

if [ "${PWNIX_M12_LIVE:-0}" != "1" ]; then
  echo "SKIP: PWNIX_M12_LIVE is not 1; live assigned-target M12 smoke not executed (implant install/reconnect, Tor C2 relay, encrypted exfil, persistence, stealth, campaign, exploit verification, report, kill switch)"
  exit 0
fi

for required in PWNIX_M12_TARGET_ID PWNIX_M12_TARGET_SESSION PWNIX_M12_PROFILE_ARTIFACT; do
  if [ -z "${!required:-}" ]; then
    echo "m12-live-smoke: PWNIX_M12_LIVE=1 requires $required (assigned target/session/confirmed profile artifact)" >&2
    exit 2
  fi
done

echo "[m12-live-smoke] live env detected target=${PWNIX_M12_TARGET_ID}"
if ! command -v docker >/dev/null 2>&1; then
  echo "m12-live-smoke: docker is required for live smoke" >&2
  exit 3
fi

# Run the env-gated Go live smoke hooks inside the pinned gotool container.
# These hooks fail closed unless live target/session/profile artifacts are
# actually present; a missing live fixture must never be reported as PASS.
docker compose run --rm \
  -e PWNIX_M12_LIVE=1 \
  -e PWNIX_M12_TARGET_ID \
  -e PWNIX_M12_TARGET_SESSION \
  -e PWNIX_M12_PROFILE_ARTIFACT \
  gotool sh -c 'go test ./internal/implant ./internal/autocampaign ./internal/engine -run TestM12LiveSmoke -count=1 -v'

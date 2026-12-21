#!/bin/sh
# V5 Task 9 lazy crypto image pin/skip verification.
#
# Default (static, no network): verifies that the three crypto-tools
# Dockerfiles pin the exact digest-resolved Task 6 base images, contain no
# :latest or Docker socket usage, and that compose builds the local lazy
# images in the crypto-tools profile. Also prints the documented capability
# skips for unresolved tooling. Optional --build builds the local images with
# fixed Dockerfile/tag arguments (requires Docker and network/base pull).
#
# Usage: scripts/verify-crypto-images.sh [--help] [--build]
set -eu

EVMLAB_REF="ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b"
SOLANALAB_REF="solanalabs/solana:v1.18.26@sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6"
BITCOINLAB_REF="bitcoin/bitcoin:28.0@sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b"

SKIP_HARDHAT="capability_unavailable:hardhat_image_unavailable"
SKIP_VERIFIER_IMAGE="capability_unavailable:verifier_tool_image_unavailable"

BUILD=0
usage() {
  cat <<'EOF'
Usage: scripts/verify-crypto-images.sh [--help] [--build]

Checks the V5 lazy crypto-tools image pins/skips (default: static only).
  --build   also run docker build for pwnix-tools-crypto-{evm,solana,btc}:local
Documented skips:
  capability_unavailable:hardhat_image_unavailable
  capability_unavailable:verifier_tool_image_unavailable
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
  --build)
    BUILD=1
    ;;
  "")
    ;;
  *)
    echo "[verify-crypto-images] unknown argument: $1" >&2
    usage >&2
    exit 2
    ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT"

check_dockerfile() {
  df="$1"
  want="$2"
  test -f "$df" || { echo "[verify-crypto-images] ERROR: missing $df" >&2; exit 1; }
  if grep -qi ':latest' "$df"; then
    echo "[verify-crypto-images] ERROR: $df contains :latest" >&2
    exit 1
  fi
  if grep -q 'docker.sock' "$df"; then
    echo "[verify-crypto-images] ERROR: $df references docker.sock" >&2
    exit 1
  fi
  grep -Fq "$want" "$df" || { echo "[verify-crypto-images] ERROR: $df does not pin $want" >&2; exit 1; }
  # Every FROM line must be digest-pinned (@sha256:<64 lowercase hex>).
  from_refs=$(awk 'tolower($1)=="from" {print $2}' "$df")
  [ -n "$from_refs" ] || { echo "[verify-crypto-images] ERROR: $df has no FROM" >&2; exit 1; }
  printf '%s\n' "$from_refs" | while IFS= read -r ref; do
    printf '%s\n' "$ref" | grep -Eq '^[^@]+@sha256:[0-9a-f]{64}$' || {
      echo "[verify-crypto-images] ERROR: $df has unpinned FROM $ref" >&2
      exit 1
    }
  done
}

check_dockerfile docker/crypto-evm.Dockerfile "$EVMLAB_REF"
check_dockerfile docker/crypto-solana.Dockerfile "$SOLANALAB_REF"
check_dockerfile docker/crypto-btc.Dockerfile "$BITCOINLAB_REF"
echo "[verify-crypto-images] OK: Dockerfile pins verified (foundry v1.4.1, solana v1.18.26, bitcoin 28.0)"

if grep -qi ':latest' compose.yaml; then
  echo "[verify-crypto-images] ERROR: compose.yaml contains :latest" >&2
  exit 1
fi
grep -q 'docker/crypto-evm.Dockerfile' compose.yaml || { echo "[verify-crypto-images] ERROR: compose missing evm Dockerfile" >&2; exit 1; }
grep -q 'docker/crypto-solana.Dockerfile' compose.yaml || { echo "[verify-crypto-images] ERROR: compose missing solana Dockerfile" >&2; exit 1; }
grep -q 'docker/crypto-btc.Dockerfile' compose.yaml || { echo "[verify-crypto-images] ERROR: compose missing btc Dockerfile" >&2; exit 1; }
grep -q 'pwnix-tools-crypto-evm:local' compose.yaml || { echo "[verify-crypto-images] ERROR: compose missing local evm tag" >&2; exit 1; }
grep -q 'pwnix-tools-crypto-solana:local' compose.yaml || { echo "[verify-crypto-images] ERROR: compose missing local solana tag" >&2; exit 1; }
grep -q 'pwnix-tools-crypto-btc:local' compose.yaml || { echo "[verify-crypto-images] ERROR: compose missing local btc tag" >&2; exit 1; }
echo "[verify-crypto-images] OK: compose crypto-tools profile builds local pinned images"

grep -q "$SKIP_HARDHAT" docker/crypto-evm.Dockerfile || { echo "[verify-crypto-images] ERROR: missing hardhat documented skip" >&2; exit 1; }
grep -q "$SKIP_VERIFIER_IMAGE" docker/crypto-evm.Dockerfile || { echo "[verify-crypto-images] ERROR: missing verifier documented skip" >&2; exit 1; }
echo "[verify-crypto-images] SKIP: hardhat -> $SKIP_HARDHAT"
echo "[verify-crypto-images] SKIP: verifier-tool -> $SKIP_VERIFIER_IMAGE"

if [ "$BUILD" = "1" ]; then
  command -v docker >/dev/null 2>&1 || { echo "[verify-crypto-images] ERROR: --build requires docker" >&2; exit 1; }
  docker build --platform linux/amd64 -t pwnix-tools-crypto-evm:local -f docker/crypto-evm.Dockerfile .
  docker build --platform linux/amd64 -t pwnix-tools-crypto-solana:local -f docker/crypto-solana.Dockerfile .
  docker build --platform linux/amd64 -t pwnix-tools-crypto-btc:local -f docker/crypto-btc.Dockerfile .
  echo "[verify-crypto-images] OK: built local lazy crypto images"
fi

echo "[verify-crypto-images] PASS: lazy crypto image pins and skips verified"

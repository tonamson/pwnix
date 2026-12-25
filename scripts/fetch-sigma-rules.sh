#!/usr/bin/env bash
# Fetch and ingest pinned SigmaHQ detection rules into the knowledge base.
#
# This is a defensive (blue-team) step: it loads detection rules only. It
# performs no target-facing action and no direct Internet download. The pinned
# SigmaHQ archive is fetched out of band through the operator's approved egress
# and passed to cmd/pwnixsigmafetch with --archive; the command verifies it
# against PWNIX_SIGMA_ARCHIVE_SHA256 before extracting and ingesting.
#
# By default this script only runs static checks and prints an explicit SKIP for
# the live ingest. The live ingest runs only when PWNIX_SIGMA_PACK_LIVE=1 and the
# pin + archive are provided; otherwise it exits 0 without ingesting.
#
# Environment:
#   PWNIX_SIGMA_PACK_LIVE     set to 1 to run the live extract+ingest
#   PWNIX_SIGMA_PACKS_DIR     absolute output directory for extracted rules
#   PWNIX_SIGMA_ARCHIVE_URL   pinned SigmaHQ archive URL (provenance only)
#   PWNIX_SIGMA_ARCHIVE_SHA256 pinned SHA-256 of the archive (required to extract)
#   PWNIX_SIGMA_ARCHIVE       path to the pre-fetched archive (.tar.gz)
#   PWNIX_DATA_DIR            data directory holding rt.db
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

echo "[sigma] building command (compile check)"
docker compose run --rm -e GOFLAGS=-buildvcs=false gotool go build ./cmd/pwnixsigmafetch

if [ "${PWNIX_SIGMA_PACK_LIVE:-}" != "1" ]; then
  echo "[sigma] SKIP live ingest (set PWNIX_SIGMA_PACK_LIVE=1 with a pinned archive to run)"
  exit 0
fi

: "${PWNIX_SIGMA_PACKS_DIR:?PWNIX_SIGMA_PACKS_DIR is required for live ingest}"
: "${PWNIX_SIGMA_ARCHIVE:?PWNIX_SIGMA_ARCHIVE (path to the pre-fetched archive) is required}"
: "${PWNIX_SIGMA_ARCHIVE_SHA256:?PWNIX_SIGMA_ARCHIVE_SHA256 (pinned digest) is required}"

echo "[sigma] extracting + ingesting pinned SigmaHQ rules"
docker compose run --rm \
  -e PWNIX_SIGMA_PACKS_DIR \
  -e PWNIX_SIGMA_ARCHIVE_URL \
  -e PWNIX_SIGMA_ARCHIVE_SHA256 \
  -e PWNIX_DATA_DIR \
  gotool go run ./cmd/pwnixsigmafetch \
  --archive "$PWNIX_SIGMA_ARCHIVE" \
  --ingest

echo "[sigma] done"

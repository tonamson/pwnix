#!/usr/bin/env bash
# Deterministically regenerate internal/sandbox/iapbuild/context.tar.gz from the
# IAP lazy-build closure roots (no _test.go), GNU tar: sorted entries, uid/gid 0,
# mtime 0, gzip mtime 0. Mirrors the procedure documented in the handoff notes.
set -euo pipefail
cd "$(dirname "$0")"

OUT=internal/sandbox/iapbuild/context.tar.gz
LIST=$(mktemp)
trap 'rm -f "$LIST"' EXIT

for root in internal/agents internal/approval internal/artifacts internal/domain \
            internal/evidence internal/gateway internal/iaplab internal/l3policy \
            internal/platform internal/policy internal/providers internal/rtnet \
            internal/scope internal/secrets internal/store internal/vault internal/verify; do
  find "$root" -type f ! -name '*_test.go' -print
done | LC_ALL=C sort > "$LIST"
printf '%s\n' go.mod go.sum docker/lab-iap/main.go docker/lab-iap/seed.sql >> "$LIST"
LC_ALL=C sort -o "$LIST" "$LIST"

COPYFILE_DISABLE=1 tar --format=gnu --no-acls --no-xattrs --no-mac-metadata \
  --uid 0 --gid 0 --uname root --gname root --mtime='@0' \
  -cf - -T "$LIST" | gzip -n -9 > "$OUT.new"
mv "$OUT.new" "$OUT"
echo "wrote $OUT with $(wc -l < "$LIST") entries"

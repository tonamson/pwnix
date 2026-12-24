#!/bin/sh
# Curate a pinned nuclei-templates tree into group directories.
#
# Usage: curate-nuclei-templates.sh <allowlist.json> <archive-root> <output-root>
#
# POSIX sh + busybox awk/sed/grep/sha256sum only (no jq, no python). Copies
# only allowlisted relative .yaml paths into <output-root>/<group>/<path>,
# rejects duplicate/unsafe paths, missing files, top-level forbidden protocol
# keys (code:, file:, headless:, javascript:) and any interactsh reference,
# requires all four groups non-empty, and writes <output-root>/checksums.sha256
# (one "<sha256>  <group>/<path>" line per copied template).
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <allowlist.json> <archive-root> <output-root>" >&2
  exit 2
fi

ALLOWLIST="$1"
ARCHIVE_ROOT="$2"
OUT_ROOT="$3"

if [ ! -f "$ALLOWLIST" ]; then
  echo "curate: allowlist not found: $ALLOWLIST" >&2
  exit 1
fi
if [ ! -d "$ARCHIVE_ROOT" ]; then
  echo "curate: archive root not found: $ARCHIVE_ROOT" >&2
  exit 1
fi

PAIRS_FILE="$(mktemp)"
GROUPS_FILE="$(mktemp)"
SEEN_FILE="$(mktemp)"
trap 'rm -f "$PAIRS_FILE" "$GROUPS_FILE" "$SEEN_FILE"' EXIT

# The allowlist JSON is generated deterministically with one quoted path per
# line inside each group array, so busybox awk can parse it without jq.
awk '
  /^[[:space:]]*"[a-z0-9_-]+"[[:space:]]*:[[:space:]]*\[[[:space:]]*$/ {
    line=$0
    sub(/^[[:space:]]*"/, "", line)
    sub(/".*$/, "", line)
    group=line
    next
  }
  /^[[:space:]]*\]/ { group=""; next }
  group != "" && /^[[:space:]]*"[^"]*"[[:space:]]*,?[[:space:]]*$/ {
    line=$0
    sub(/^[[:space:]]*"/, "", line)
    sub(/"[[:space:]]*,?[[:space:]]*$/, "", line)
    printf "%s\t%s\n", group, line
  }
' "$ALLOWLIST" > "$PAIRS_FILE"

if [ ! -s "$PAIRS_FILE" ]; then
  echo "curate: allowlist contains no template paths" >&2
  exit 1
fi

# Every declared group must carry at least one path.
for g in takeover exposures misconfig cves; do
  n="$(awk -F'\t' -v g="$g" '$1==g{c++} END{print c+0}' "$PAIRS_FILE")"
  if [ "$n" -eq 0 ]; then
    echo "curate: allowlist group $g is empty" >&2
    exit 1
  fi
done

# Paths must be unique across the whole allowlist.
cut -f2 "$PAIRS_FILE" > "$SEEN_FILE"
DUPES="$(sort "$SEEN_FILE" | uniq -d | head -1)"
if [ -n "$DUPES" ]; then
  echo "curate: duplicate allowlist path: $DUPES" >&2
  exit 1
fi

mkdir -p "$OUT_ROOT"
MANIFEST="$OUT_ROOT/checksums.sha256"
: > "$MANIFEST"

TAB="$(printf '\t')"
while IFS="$TAB" read -r group rel; do
  [ -n "$group" ] || continue
  case "$group" in
    takeover|exposures|misconfig|cves) ;;
    *) echo "curate: unknown allowlist group: $group" >&2; exit 1 ;;
  esac
  # Relative path only, no .., no backslash/quote/whitespace, .yaml suffix.
  case "$rel" in
    ""|/*|*..*|*\\*|*'"'*|*' '*) echo "curate: invalid allowlist path: $rel" >&2; exit 1 ;;
    *.yaml) ;;
    *) echo "curate: allowlist path must end .yaml: $rel" >&2; exit 1 ;;
  esac
  src="$ARCHIVE_ROOT/$rel"
  if [ ! -f "$src" ]; then
    echo "curate: allowlisted template missing from archive: $rel" >&2
    exit 1
  fi
  if grep -qE '^(code|file|headless|javascript):' "$src"; then
    echo "curate: forbidden protocol key in template: $rel" >&2
    exit 1
  fi
  if grep -qi 'interactsh' "$src"; then
    echo "curate: interactsh reference in template: $rel" >&2
    exit 1
  fi
  dst="$OUT_ROOT/$group/$rel"
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
  sum="$(sha256sum "$dst" | awk '{print $1}')"
  printf '%s  %s/%s\n' "$sum" "$group" "$rel" >> "$MANIFEST"
done < "$PAIRS_FILE"

# Every group must have copied output and a manifest entry.
for g in takeover exposures misconfig cves; do
  n="$(awk -F'\t' -v g="$g" '$1==g{c++} END{print c+0}' "$PAIRS_FILE")"
  m="$(grep -c "^[0-9a-f]\{64\}  $g/" "$MANIFEST" || true)"
  if [ "$n" -le 0 ] || [ "$m" -ne "$n" ]; then
    echo "curate: group $g manifest mismatch (allowlist=$n manifest=$m)" >&2
    exit 1
  fi
done

echo "curate: curated $(wc -l < "$MANIFEST" | tr -d ' ') templates into $OUT_ROOT"

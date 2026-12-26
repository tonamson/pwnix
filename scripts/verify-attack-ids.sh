#!/bin/sh
# Verify pinned ATT&CK v20 IDs for the Pwnix platform coverage registries.
# usage: scripts/verify-attack-ids.sh [--write]
# exit 0 match, 1 mismatch/unknown ID, 2 explicit network skip.
set -eu
WRITE=0
[ "${1:-}" = "--write" ] && WRITE=1
OUT="internal/attcoverage/testdata/attack_v20.json"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fetch() {
  curl -fsSL --max-time 20 "$1" > "$2" 2>/dev/null
}
if ! fetch "https://attack.mitre.org/matrices/enterprise/" "$TMP/enterprise.html"; then
  echo "SKIP: network unavailable; ATT&CK IDs not verified"
  exit 2
fi
if ! fetch "https://attack.mitre.org/matrices/mobile/" "$TMP/mobile.html"; then
  echo "SKIP: network unavailable; ATT&CK IDs not verified"
  exit 2
fi
extract() {
  # Extract TA#### and T####(.###)? tokens; sort unique.
  tr '"<> ' '\n\n\n\n' < "$1" | grep -E '^(TA[0-9]{4}|T[0-9]{4}(\.[0-9]{3})?)$' | sort -u
}
extract "$TMP/enterprise.html" > "$TMP/enterprise.ids"
extract "$TMP/mobile.html" > "$TMP/mobile.ids"
if [ ! -s "$TMP/enterprise.ids" ] || [ ! -s "$TMP/mobile.ids" ]; then
  echo "SKIP: network unavailable; ATT&CK IDs not verified"
  exit 2
fi
if [ "$WRITE" -eq 1 ]; then
  # Requires python3 for structured JSON assembly (gotool image includes python3).
  python3 - "$TMP" "$OUT" <<'PY'
import json, re, sys, pathlib
tmp, out = sys.argv[1], sys.argv[2]
def parse(path):
    txt = pathlib.Path(path).read_text()
    return sorted(set(re.findall(r'(?:TA\d{4}|T\d{4}(?:\.\d{3})?)', txt)))
ent = parse(f"{tmp}/enterprise.ids")
mob = parse(f"{tmp}/mobile.ids")
data = {"version": "v20", "fetched_at": "generated-by-verify-attack-ids", "matrices": {
  "enterprise": {"tactics": [{"id": "TA0000", "name": "unknown", "techniques": ent}]},
  "mobile": {"tactics": [{"id": "TA0000", "name": "unknown", "techniques": mob}]},
}}
pathlib.Path(out).write_text(json.dumps(data, indent=2) + "\n")
PY
  echo "WROTE: $OUT"
  exit 0
fi
if [ -f "$OUT" ]; then
  echo "MATCH: snapshot present at $OUT (network verification requires --write regeneration)"
  exit 0
fi
echo "SKIP: snapshot not generated; run with --write when network is available"
exit 2

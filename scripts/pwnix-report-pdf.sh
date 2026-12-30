#!/usr/bin/env bash
# Render a Pwnix findings-only PDF from a report document JSON.
#
# Pipeline: report.json --(pwnixreport)--> findings.html --(headless Chrome)--> PDF.
# Offline and stateless: never touches the running rtd/rtw stack, DB or engine.
#
# Usage: scripts/pwnix-report-pdf.sh <report.json> <out.pdf> [lang]
#   lang: vi (default) | en
#
# Chrome/Chromium is auto-detected; override with PWNIX_CHROME=/path/to/chrome.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

IN="${1:-}"
OUT="${2:-}"
LANG_ARG="${3:-vi}"
if [ -z "$IN" ] || [ -z "$OUT" ]; then
  echo "usage: scripts/pwnix-report-pdf.sh <report.json> <out.pdf> [vi|en]" >&2
  exit 2
fi
[ -f "$IN" ] || { echo "pwnix-report-pdf: input not found: $IN" >&2; exit 1; }

find_chrome() {
  if [ -n "${PWNIX_CHROME:-}" ]; then echo "$PWNIX_CHROME"; return 0; fi
  local c
  for c in \
    /opt/pw-browsers/chromium \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    "/Applications/Chromium.app/Contents/MacOS/Chromium" \
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
    "$(command -v google-chrome 2>/dev/null || true)" \
    "$(command -v chromium 2>/dev/null || true)" \
    "$(command -v chromium-browser 2>/dev/null || true)"; do
    [ -n "$c" ] && [ -x "$c" ] && { echo "$c"; return 0; }
  done
  return 1
}

HTML="$(mktemp -t pwnix-report-XXXXXX).html"
trap 'rm -f "$HTML"' EXIT

go run ./cmd/pwnixreport -in "$IN" -out "$HTML" -lang "$LANG_ARG"

CHROME="$(find_chrome || true)"
if [ -z "$CHROME" ]; then
  echo "pwnix-report-pdf: no Chrome/Chromium found; set PWNIX_CHROME=/path/to/chrome" >&2
  echo "pwnix-report-pdf: HTML left at $HTML (open and print to PDF manually)" >&2
  trap - EXIT
  exit 3
fi

OUT_ABS="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
"$CHROME" --headless=new --disable-gpu --no-sandbox \
  --no-pdf-header-footer --print-to-pdf="$OUT_ABS" \
  "file://$HTML" >/dev/null 2>&1 || {
    echo "pwnix-report-pdf: Chrome print-to-PDF failed; HTML at $HTML" >&2
    trap - EXIT
    exit 4
  }
echo "pwnix-report-pdf: wrote $OUT_ABS"

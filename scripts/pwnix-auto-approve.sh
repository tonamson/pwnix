#!/usr/bin/env bash
# pwnix-auto-approve.sh — benchmark-only auto-approver for a single engagement.
# Polls /api/v1/approvals?status=pending every N seconds, approves every
# request whose engagement_id matches, and resumes the run so the engine
# stops idling. Intended for lab benchmark runs where a human standing by at
# every tool call defeats the point of measuring automation.
#
# NEVER point this at a production engagement: it approves EVERY pending
# decision unconditionally, including high-risk and destructive actions.
#
# Required env:
#   PWNIX_API_URL         default http://127.0.0.1:8787
#   PWNIX_TOKEN_FILE      default data/auth.token
#   PWNIX_ENG_ID          engagement whose approvals should auto-approve
#   PWNIX_RUN_ID          run to resume after each approval batch (optional)
#   PWNIX_POLL_INTERVAL   default 5 (seconds)
#   PWNIX_DEADLINE        epoch seconds; exit when reached (optional)

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

API="${PWNIX_API_URL:-http://127.0.0.1:8787}"
TOKEN_FILE="${PWNIX_TOKEN_FILE:-data/auth.token}"
ENG="${PWNIX_ENG_ID:-}"
RUN="${PWNIX_RUN_ID:-}"
INTERVAL="${PWNIX_POLL_INTERVAL:-5}"
DEADLINE="${PWNIX_DEADLINE:-0}"

[[ -n "$ENG" ]] || { echo "PWNIX_ENG_ID required" >&2; exit 2; }
TOKEN=$(tr -d '[:space:]' < "$TOKEN_FILE")
AUTH=(-H "Authorization: Bearer ${TOKEN}")

while :; do
  if (( DEADLINE > 0 )) && (( $(date +%s) > DEADLINE )); then
    echo "deadline reached, exiting"
    exit 0
  fi
  body=$(curl -fsS "${AUTH[@]}" "${API}/api/v1/approvals?status=pending" || echo '{"data":[]}')
  ids=$(jq -r --arg eng "$ENG" '.data[]? | select(.engagement_id==$eng) | .id' <<<"$body")
  if [[ -n "$ids" ]]; then
    while IFS= read -r id; do
      [[ -z "$id" ]] && continue
      desc=$(jq -r --arg id "$id" '.data[]? | select(.id==$id) | "\(.risk) \(.approval_kind) \(.description[0:90])"' <<<"$body")
      if curl -fsS -X POST "${AUTH[@]}" -H 'Content-Type: application/json' \
        -d '{"reason":"auto-approve: juice-shop benchmark"}' \
        "${API}/api/v1/approvals/${id}/approve" >/dev/null; then
        printf '[%s] approved %s  %s\n' "$(date -u +%H:%M:%S)" "$id" "$desc"
      else
        printf '[%s] FAILED  %s\n' "$(date -u +%H:%M:%S)" "$id"
      fi
    done <<<"$ids"
  fi
  # Always kick resume when run is paused — policy auto-approval may have
  # cleared the gate without this script deciding anything, and a paused run
  # never drains the node queue on its own.
  if [[ -n "$RUN" ]]; then
    rstatus=$(curl -fsS "${AUTH[@]}" "${API}/api/v1/runs/${RUN}" 2>/dev/null | jq -r '.status // empty')
    if [[ "$rstatus" == "paused" ]]; then
      curl -fsS -X POST "${AUTH[@]}" "${API}/api/v1/runs/${RUN}/resume" >/dev/null || true
      printf '[%s] kicked resume (was paused)\n' "$(date -u +%H:%M:%S)"
    fi
    case "$rstatus" in
      completed|succeeded|failed|stopped|cancelled|canceled|error)
        printf '[%s] run terminal: %s\n' "$(date -u +%H:%M:%S)" "$rstatus"; exit 0 ;;
    esac
  fi
  sleep "$INTERVAL"
done

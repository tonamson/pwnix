#!/usr/bin/env bash
# pwnix-bench-juiceshop.sh — end-to-end harness benchmark against OWASP
# Juice Shop. Seeds an engagement, kicks one run routed to a chosen provider
# profile, waits for the run to finish (or time out), exports the engagement
# report, and scores it against benchmark/labs/juice-shop-full.json so the
# harness' recall across the full scoreboard is measurable across engine
# upgrades.
#
# Never auto-started by CI: this is a real LLM spend and takes minutes. Meant
# to be run by an operator from the repo root.
#
# Required env / flags:
#   PWNIX_API_URL           default http://127.0.0.1:8787
#   PWNIX_TOKEN_FILE        default data/auth.token
#   PWNIX_PROVIDER_ID       provider_profiles.id (REQUIRED)
#   PWNIX_MODEL             model name sent to provider (REQUIRED)
#   PWNIX_LAB_URL           default http://127.0.0.1:3000
#   PWNIX_BUDGET_TOKENS     default 200000
#   PWNIX_RUN_TIMEOUT       default 1800 (seconds)
#   PWNIX_POLL_INTERVAL     default 15 (seconds)
#   PWNIX_GOAL              default "Enumerate and exploit every OWASP Top 10
#                           vulnerability reachable in the Juice Shop lab at
#                           PWNIX_LAB_URL; record one verified finding per
#                           distinct bug with OWASP tag, CWE, and PoC."
#   PWNIX_TRUTH             default benchmark/labs/juice-shop-full.json
#   PWNIX_OUT_DIR           default .superpowers/validation/juiceshop-bench

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

API_URL="${PWNIX_API_URL:-http://127.0.0.1:8787}"
TOKEN_FILE="${PWNIX_TOKEN_FILE:-data/auth.token}"
PROVIDER_ID="${PWNIX_PROVIDER_ID:-}"
MODEL="${PWNIX_MODEL:-}"
LAB_URL="${PWNIX_LAB_URL:-http://127.0.0.1:3000}"
# Agent + sandbox containers run inside dind and cannot reach the host's
# loopback — 127.0.0.1 inside the sandbox resolves to the sandbox itself.
# The Juice Shop container is at 172.31.240.10 on the shared lab-net (both
# dind and the rtguard egress proxy route to it). Override when the lab IP
# or compose subnet is not the default.
LAB_SANDBOX_URL="${PWNIX_LAB_SANDBOX_URL:-http://172.31.240.10:3000}"
BUDGET_TOKENS="${PWNIX_BUDGET_TOKENS:-200000}"
RUN_TIMEOUT="${PWNIX_RUN_TIMEOUT:-1800}"
POLL_INTERVAL="${PWNIX_POLL_INTERVAL:-15}"
TRUTH="${PWNIX_TRUTH:-benchmark/labs/juice-shop-full.json}"
OUT_DIR="${PWNIX_OUT_DIR:-.superpowers/validation/juiceshop-bench}"
GOAL="${PWNIX_GOAL:-Enumerate and exploit every OWASP 2021 Top 10 category reachable in the OWASP Juice Shop lab at ${LAB_SANDBOX_URL} (sandbox-reachable; equivalent to host ${LAB_URL}). For each category A01 through A10, land at least one distinct verified finding with its OWASP tag (A0x:2021 in the finding summary), CWE, and a reproducible PoC. Balance effort across all ten categories — do NOT spend more than ~15 percent of the total token budget on any single OWASP category before every other category has at least one verified finding. Recon must cover the authenticated surface too (register or log in with lab credentials and re-enumerate endpoints that require a bearer token), not only the unauthenticated surface.}"

die() { printf 'pwnix-bench-juiceshop: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null || die "curl is required"
command -v jq   >/dev/null || die "jq is required (brew install jq)"
command -v python3 >/dev/null || die "python3 is required"

[[ -n "$PROVIDER_ID" ]] || die "PWNIX_PROVIDER_ID is required (provider_profiles.id)"
[[ -n "$MODEL"       ]] || die "PWNIX_MODEL is required (e.g. DeepSeek-V4.1-Flash-1214)"
[[ -r "$TOKEN_FILE"  ]] || die "token file not readable: $TOKEN_FILE"
[[ -r "$TRUTH"       ]] || die "truth catalogue not readable: $TRUTH (run: go run ./tools/gen-juiceshop-bench)"

TOKEN="$(tr -d '[:space:]' < "$TOKEN_FILE")"
AUTH=(-H "Authorization: Bearer ${TOKEN}")
JSON=(-H 'Content-Type: application/json')
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT_DIR"
RUN_DIR="${OUT_DIR}/${STAMP}"
mkdir -p "$RUN_DIR"

log()  { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
call() { # METHOD PATH [json-body]
  local method="$1" path="$2" body="${3:-}"
  local url="${API_URL}${path}" tmp status
  tmp=$(mktemp)
  if [[ -n "$body" ]]; then
    status=$(curl -sS -o "$tmp" -w '%{http_code}' -X "$method" "${AUTH[@]}" "${JSON[@]}" -d "$body" "$url")
  else
    status=$(curl -sS -o "$tmp" -w '%{http_code}' -X "$method" "${AUTH[@]}" "$url")
  fi
  if [[ "$status" =~ ^2 ]]; then
    cat "$tmp"; rm -f "$tmp"; return 0
  fi
  printf 'HTTP %s on %s %s\n  body: ' "$status" "$method" "$url" >&2
  cat "$tmp" >&2; echo >&2; rm -f "$tmp"; return 1
}

log "preflight: ${API_URL}"
call GET /api/v1/readyz >/dev/null || die "rtd not ready at ${API_URL}"
LAB_STATUS=$(curl -fsS -o /dev/null -w '%{http_code}' --max-time 5 "${LAB_URL}/" || true)
[[ "$LAB_STATUS" =~ ^(200|304)$ ]] || die "lab not reachable at ${LAB_URL} (HTTP ${LAB_STATUS})"

log "preflight: provider ${PROVIDER_ID}"
call GET "/api/v1/providers/${PROVIDER_ID}" >/dev/null || die "provider profile not found: ${PROVIDER_ID}"

# Truth sanity — count bugs so the final % is legible.
BUG_COUNT=$(python3 -c "import json,sys; print(len(json.load(open('${TRUTH}'))['bugs']))")
log "truth: ${TRUTH} (${BUG_COUNT} bugs)"

# --- 1. create engagement ----------------------------------------------------
log "creating engagement"
VALID_FROM=$(date -u +%Y-%m-%dT%H:%M:%SZ)
VALID_TO=$(date -u -v+7d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)
log "lab reachability from sandbox IP ${LAB_SANDBOX_URL}"
SBX_STATUS=$(docker exec pwnix-dind-1 sh -c "docker exec rtguard wget -q -O /dev/null --timeout=5 --server-response '${LAB_SANDBOX_URL}/' 2>&1 | awk '/HTTP/ {print \$2; exit}'" 2>/dev/null || true)
[[ "$SBX_STATUS" =~ ^[23] ]] || log "warning: rtguard -> ${LAB_SANDBOX_URL} returned \"${SBX_STATUS}\" (continuing anyway)"

ENGAGEMENT=$(call POST /api/v1/engagements "$(jq -cn \
  --arg name "juiceshop-bench-${STAMP}" \
  --arg client "benchmark" \
  --arg contract "bench/juice-shop-${STAMP}" \
  --arg by "operator" \
  --arg vf "$VALID_FROM" --arg vt "$VALID_TO" \
  --arg src "$LAB_SANDBOX_URL" \
  '{name:$name, client:$client, contract_ref:$contract, authorized_by:$by,
    valid_from:$vf, valid_to:$vt, profile:"web", environment:"lab",
    trace_capture_mode:"full", test_type:"blackbox", source_ref:$src}')")
ENG_ID=$(jq -r '.id' <<<"$ENGAGEMENT")
[[ -n "$ENG_ID" && "$ENG_ID" != "null" ]] || { echo "$ENGAGEMENT" >&2; die "engagement create failed"; }
log "engagement id=${ENG_ID}"
printf '%s\n' "$ENG_ID" > "${RUN_DIR}/engagement.id"

# --- 2. scope rule for juice shop -------------------------------------------
LAB_IP=$(python3 -c "from urllib.parse import urlparse; print(urlparse('${LAB_SANDBOX_URL}').hostname)")
LAB_PORT=$(python3 -c "from urllib.parse import urlparse; u=urlparse('${LAB_SANDBOX_URL}'); print(u.port or (443 if u.scheme=='https' else 80))")
log "adding scope rules ip=${LAB_IP} port=${LAB_PORT} url=${LAB_SANDBOX_URL}"
call POST "/api/v1/engagements/${ENG_ID}/scope-rules" "$(jq -cn \
  --arg v "$LAB_IP" --arg url "$LAB_SANDBOX_URL" \
  '{type:"ip", value:$v, note:("juice-shop lab " + $url)}')" >/dev/null \
  || die "scope rule create (ip) failed"
call POST "/api/v1/engagements/${ENG_ID}/scope-rules" "$(jq -cn \
  --arg v "$LAB_SANDBOX_URL" \
  '{type:"url", value:$v, note:"juice-shop lab root URL"}')" >/dev/null \
  || die "scope rule create (url) failed"
call POST "/api/v1/engagements/${ENG_ID}/scope-rules" "$(jq -cn \
  --arg v "$LAB_PORT" \
  '{type:"port", value:$v, note:"juice-shop lab port"}')" >/dev/null \
  || die "scope rule create (port) failed"

# --- 3. activate + trusted-lab policy (auto-approve http_fetch + curated
#      active tool set: http_request, httpx, katana, gau, ffuf, nuclei,
#      sqlmap, nikto_scan, nmap_scan). Owner authorization for the benchmark
#      is the script invocation itself. -----------------------------------
log "activating engagement"
call POST "/api/v1/engagements/${ENG_ID}/activate" '{}' >/dev/null \
  || die "engagement activate failed"
log "enabling trusted-lab auto-approve policy"
call PUT "/api/v1/engagements/${ENG_ID}/policy" "$(jq -cn \
  --argjson budget "$BUDGET_TOKENS" \
  '{approval_mode:"risk_based", auto_approve_low_risk:true,
    auto_approve_http_fetch:true, auto_web_research:true,
    max_rate_per_min:600, default_budget_tokens:$budget,
    passive_sources_enabled:[], allowed_packs_tools:[],
    lab_profiles:["lab-isolated"]}')" >/dev/null \
  || die "policy update failed"

# --- 4. start run ------------------------------------------------------------
ROUTING=$(jq -cn --arg pid "$PROVIDER_ID" --arg model "$MODEL" \
  '{default:{provider_profile_id:$pid, model:$model}}')
log "starting run (provider=${PROVIDER_ID} model=${MODEL} budget=${BUDGET_TOKENS})"
RUN=$(call POST "/api/v1/engagements/${ENG_ID}/runs" "$(jq -cn \
  --arg goal "$GOAL" --argjson routing "$ROUTING" --argjson budget "$BUDGET_TOKENS" \
  '{goal:$goal, model_routing:$routing, budget_tokens:$budget}')")
RUN_ID=$(jq -r '.id' <<<"$RUN")
[[ -n "$RUN_ID" && "$RUN_ID" != "null" ]] || { echo "$RUN" >&2; die "run create failed"; }
log "run id=${RUN_ID}"
printf '%s\n' "$RUN_ID" > "${RUN_DIR}/run.id"

# --- 5. poll -----------------------------------------------------------------
DEADLINE=$(( $(date +%s) + RUN_TIMEOUT ))
LAST_STATUS=""
while :; do
  NOW=$(date +%s)
  if (( NOW > DEADLINE )); then
    log "timeout reached (${RUN_TIMEOUT}s) — stopping run"
    call POST "/api/v1/runs/${RUN_ID}/stop" '{}' >/dev/null || true
    break
  fi
  RUN_JSON=$(call GET "/api/v1/runs/${RUN_ID}")
  STATUS=$(jq -r '.status // "unknown"' <<<"$RUN_JSON")
  if [[ "$STATUS" != "$LAST_STATUS" ]]; then
    log "run status=${STATUS}"
    LAST_STATUS="$STATUS"
  fi
  case "$STATUS" in
    completed|succeeded|failed|stopped|cancelled|canceled|error)
      break ;;
  esac
  sleep "$POLL_INTERVAL"
done
call GET "/api/v1/runs/${RUN_ID}" > "${RUN_DIR}/run.final.json" || true

# --- 6. export report --------------------------------------------------------
log "exporting report"
REPORT="${RUN_DIR}/report.json"
call GET "/api/v1/engagements/${ENG_ID}/report/export?format=json" > "$REPORT" \
  || die "report export failed"

# --- 7. score ----------------------------------------------------------------
log "scoring vs ${TRUTH}"
python3 scripts/pwnix-bench-score.py \
  --report "$REPORT" --truth "$TRUTH" --json \
  > "${RUN_DIR}/score.json" || true
cat "${RUN_DIR}/score.json"
python3 scripts/pwnix-bench-score.py --report "$REPORT" --truth "$TRUTH" || true

log "done — artifacts in ${RUN_DIR}"

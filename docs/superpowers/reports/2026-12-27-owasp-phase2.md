# OWASP Top 10 Phase 2 acceptance report (2026-12-27)

## Status

**Phase 2 implementation: complete. Quick real-provider local-lab acceptance: GREEN (2026-12-27 17:27 UTC). Full A01–A10 × app live matrix: still not individually executed / not run with real target/operator sentinels.**

The acceptance runner, orchestrator, orchestrator script, live Playwright
evidence spec, capture/knowledge/dataset checks and supporting fixes are
implemented and verified with Docker-only tests. Earlier in this session the
local quick orchestrator passed all substantive checks that do not require a
real LLM provider or synthetic target-evidence sentinels; the full live matrix
was attempted and failed truthfully on `non_acceptance` (no configured provider
/ fake LLM mode) and on missing `PWNIX_OWASP_TARGET_SENTINEL` (ATEC dataset
boundary), and the A01–A10 per-category rows were not individually executed. No
required live gate was weakened or fabricated to make the matrix green.

**Final quick real-provider acceptance (fresh project, FPT provider profile,
20261227T170801Z): PASS.** See the final section below for the exact command,
evidence path, run result, live UI/worker audit and remaining truthful skips.

Environment: macOS host, Docker-only Go/web gates, workspace
`/Volumes/Code/Opensource/rt-research`, date 2026-12-27 (UTC evidence
timestamps 2026-12-27T06:xxZ), tested commits up to `6aa5756` plus the
Task 11 report/assets commit. Lab layout: pinned
`bkimminich/juice-shop@sha256:4ad6595d...`, `webgoat/webgoat@sha256:95c23e70...`,
`jeroenwillemsen/wrongsecrets@sha256:5ab30e8d...`, profile `lab-owasp10`,
localhost-only ports. Lab subnet override used in this host because
`viags-new-demo_internal` occupied the default pool:
`PWNIX_LAB_SUBNET=172.36.240.0/24`, `PWNIX_LAB_IP=172.36.240.10`,
`PWNIX_OWASP_WEBGOAT_IP=172.36.240.11`, `PWNIX_OWASP_WRONGSECRETS_IP=172.36.240.12`.

## Exact commands and results

### Preflight/isolation (Task 2, verified again by orchestrator)

```bash
PWNIX_LAB_SUBNET=172.36.240.0/24 PWNIX_LAB_IP=172.36.240.10 \
PWNIX_OWASP_WEBGOAT_IP=172.36.240.11 PWNIX_OWASP_WRONGSECRETS_IP=172.36.240.12 \
./scripts/owasp-lab-verify.sh --json
```

- Result: `status=pass`, 26 checks; pinned image digests, 127.0.0.1-only
  bindings, isolated `lab-net`/`lab-web-net`, all three health checks passed.
- In the orchestrator preflight, `dind_reachability` was a truthful skip
  because `dind` was not yet started at preflight time; `cleanup=skip` because
  `PWNIX_OWASP_KEEP_LAB=1` kept the lab for the run.

### Quick acceptance (Juice Shop, no live provider)

```bash
PWNIX_LAB_SUBNET=172.36.240.0/24 PWNIX_LAB_IP=172.36.240.10 \
PWNIX_OWASP_WEBGOAT_IP=172.36.240.11 PWNIX_OWASP_WRONGSECRETS_IP=172.36.240.12 \
./scripts/owasp-lab-acceptance.sh --quick --app juice-shop --json
```

- Exit code: `0` (`status=pass`, `non_acceptance=true`).
- Evidence: `.superpowers/validation/owasp-phase2/20261227T065403Z/`.
- Workflows: `lab=pass`, `tools=pass`, `harness=pass`, `agent=pass`,
  `negatives=pass`, `poc=pass`, `report=pass`, `runtime=pass`,
  `chain_map=pass`, `capture=pass`, `knowledge=pass`, `datasets=skip`,
  `atec=skip`, `cleanup=pass`.
- Key checks:
  - `tools_juice-shop`: catalog entries=145, required=19, available.
  - `harness`: truthful skip `dind_unavailable` (no rtguard/L3 operator probe
    configured); no host Docker socket and no host-network escape.
  - `agent`: lab engagement/scope/policy/run created with
    `trace_capture_mode=full`; auth missing/wrong token 401; unknown
    engagement/run/finding 404; scope-only lab rules; wrong approval hash and
    unknown approval fail closed with no invocation/execution.
  - `poc`: truthful skip `poc_not_available` (fake/unconfigured run produced
    no finding/PoC); no verification claimed.
  - `report`: all 4 profiles × EN/VI created via U4 API, freshness true,
    approved ZIP export manifest/file hashes verified, `report.md/html/json`,
    `graph.json/mmd`, `attack-navigator.json` validated (empty technique layer
    accepted for a run without TTPs), and direct MD/JSON/HTML exports checked.
  - `runtime`: `session provider=dind container=true actions=1 status=cleaned`;
    script upload+exec `actions=2 status=cleaned`; no host execution;
    `labmap_query` matched CLI/map for categories=10, apps=3, chains=4 and was
    registered in `/api/v1/tools`.
  - `capture`: `trace_capture_mode=full`, trajectories=1, llm_calls=3,
    steps=6, blobs=6 with `RTENC1` header/decrypt/hash verification;
    `reasoning_unavailable=3` recorded truthfully (fake/provider returned no
    reasoning); operator sentinel absent from DB/blobs.
  - `knowledge`: ingest/get/FTS round-trip, provenance/license/trust retained,
    FTS injection query sanitized, operator sentinel absent, synthetic item
    deleted for idempotence.
  - `cleanup`: `NONE` lab leftovers.

### Full live acceptance attempt (all apps, require-live)

```bash
PWNIX_LAB_SUBNET=172.36.240.0/24 PWNIX_LAB_IP=172.36.240.10 \
PWNIX_OWASP_WEBGOAT_IP=172.36.240.11 PWNIX_OWASP_WRONGSECRETS_IP=172.36.240.12 \
./scripts/owasp-lab-acceptance.sh --full --app all --require-live \
  --include-target-evidence --json
```

- Exit code: `1` (`status=fail`, `non_acceptance=true`).
- Evidence: `.superpowers/validation/owasp-phase2/20261227T065626Z/`.
- Failure reasons (truthful):
  - Every `--require-live` phase records
    `acceptance_provider: non_acceptance: fake LLM run
    (PWNIX_OWASP_LLM_FAKE=1) cannot satisfy require-live acceptance` because no
    real provider key/profile was available (existing local
    `host.docker.internal:20128` provider endpoint was down).
  - `datasets=skip/fail`: `sentinel_unavailable:
    PWNIX_OWASP_TARGET_SENTINEL and PWNIX_OWASP_OPERATOR_SENTINEL are required
    to verify the ATEC dataset boundary`; no synthetic target proof was
    present in the fake run.
  - `categories`: A01–A10 recorded `skip` with limitation "category not
    individually executed in this invocation" — the orchestrator does not
    invent pass rows for categories without executed evidence.
- Substantive checks that still ran and passed: report creation/export,
  runtime session/script/chain-map, capture RTENC1 verification, knowledge
  FTS, and cleanup (`NO_LAB_CONTAINERS`).

### Live Playwright UI evidence (Task 10)

```bash
PWNIX_OWASP_EVIDENCE_DIR="$PWD/.superpowers/validation/owasp-phase2/20261227T065626Z/screenshots" \
  ./scripts/owasp-lab-screenshots.sh
```

- Stack was started with the acceptance override
  `-f compose.yaml -f docker/owasp-acceptance.compose.yaml` so `rtd` allows its
  internal hostname while keeping the loopback DNS-rebinding guard.
- Result: exit 0; `npx playwright test tests/browser/owasp-phase2.spec.ts` —
  1 passed (9.5s), real stack (no mocked routes), token loaded from
  `/data/auth.token`, never logged; API readiness/engagements/reports asserted
  through authenticated requests.
- Captured 12 PNGs (EN/VI: system, runs, approvals, findings, reports,
  attack-coverage) under `.superpowers/validation/owasp-phase2/20261227T065626Z/screenshots/`
  with `screenshot-manifest.json` (hashes/bytes). Six selected synthetic
  screenshots committed under `docs/superpowers/reports/assets/owasp-phase2-2026-12-27/`:
  - `en-system.png` sha256 `e8bf760d919218be8b0f064291e668b58a107cf0d1d358e6d07a3ba7aa620a12`
  - `en-reports.png` sha256 `e4b990074c5a1da0eab9a6ffeb581eead756c938d3f70f8756308cfc86e04137`
  - `en-approvals.png` sha256 `d7347152d75b316c5a605ff8bddfca4a906b04b52b4e28b664935b49947009c0`
  - `vi-system.png` sha256 `49c50ff07d5fc5d1fea30394701a95bc6a273383af5530e4b2f06aed98d42b6b`
  - `vi-reports.png` sha256 `e9bafc981fe161d22b797cfcb37f7258100080d5441109e2f80b00e33f6ca1b3`
  - `vi-approvals.png` sha256 `661351e12005eb364bb49e6ad4d3470b3b5243ac5841102f7fe16a3d7bda1f97`

### Docker verification and bugs fixed during acceptance

- Go tests: `docker compose run --rm gotool go test ./cmd/rtaccept
  ./internal/owasplab ./internal/emulation ./cmd/pwnixw ./cmd/pwnixlabmap`
  passed; focused report tests passed.
- `docker compose build rtd rtw` succeeded; rtd image includes
  `rtaccept`/`rtexport` and the live rtw starts with the pinned atomic catalog.
- Real bugs exposed by the live run and fixed with tests:
  1. `fix(emulation): allow metadata reference URLs in atomic catalog` —
     upstream T1016 description reference URLs no longer block catalog load.
  2. `fix(emulation): skip unsafe tests and platforms in pinned atomic catalog`
     — download-bearing/unsupported-platform tests are skipped while unsafe
     single-test catalogs still fail; pinned rtw starts.
  3. `fix(emulation): skip atomic tests with invalid input defaults` —
     multi-line upstream defaults are skipped safely.
  4. `fix(report): include partner source in report freshness check` and
     `fix(report): preserve partner source in profile ZIP exports` — live rtd
     always configures `PartnerSource`; freshness/ZIP manifest now match.
  5. `fix(owasp): allow rtd hostname and stabilize acceptance orchestration` —
     acceptance override allows `rtd` through HostGuard; policy no longer
     exceeds global L3 burst defaults; latest lab engagement resolution fixed;
     phase timeout raised to 5m.
  6. `fix(owasp): wait for terminal run before report and PoC checks`,
     `fix(owasp): accept empty navigator layers and reflect phase skips` —
     prevents report staleness race with the worker and truthful workflow rows.
- No M9/M10/M11 target modes were added; all work stays in the local
  `lab-owasp10` profile. Map/capture/export code was reused, not duplicated.

## Limitations / residual risks

- Full A01–A10 × app matrix is not green: requires a real provider profile,
  actual lab target-evidence proof sentinel, and per-category execution with
  verified findings/PoCs. The current quick evidence only proves the workflow
  harness and synthetic checks.
- PoC replay/verification was truthfully skipped in quick evidence
  (`poc_not_available`); no POC replay pass is claimed. Negative
  wrong-approval/missing-PoC probe fails closed.
- Dataset/ATEC boundary tests are covered by unit test
  `TestExportTargetEvidenceBoundary` (default excludes target proof/operator
  sentinel; include preserves target proof; operator sentinel always absent),
  and `CheckDatasets` wiring is implemented, but the live export boundary was
  not green because no target sentinel/proof ran.
- Local provider endpoint (`http://host.docker.internal:20128`) was unavailable;
  `non_acceptance=true` is recorded on all quick/full evidence.
- `harness` dind/rtguard/L3 probe and preflight dind reachability were truthful
  skips; no operator probe env was configured for acceptance.
- Lab subnet/ports required local overrides due existing Docker networks on
  this host; defaults remain unchanged for clean hosts.

## Sign-off

Phase 2 runner/orchestrator/UI-evidence implementation and Docker verification
complete; full live acceptance remains **blocked/not green** with exact reasons
above. No fabricated passes, no weakened security/approval/scope/redaction
tests, no `.superpowers` artifacts staged.

## Final verification (Task 12, clean detached worktree at `b404ae0`)

- `git worktree add --detach <tmp>/owasp-final-gate b404ae0` (clean HEAD
  without unrelated workspace changes), then inside the worktree:
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 -timeout 900s && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
    → **RC=0** (full Go test/vet/gofmt/build gate; log
    `/tmp/owasp_final_go_gate2.log`). First attempt failed only because Docker
    VM disk was full (`no space left on device`); `docker builder prune -af`
    freed 25.5 GiB and the gate passed cleanly.
  - `COMPOSE_PROJECT_NAME=owasp-final-gate ./scripts/race-tests.sh ./internal/owasplab ./cmd/rtaccept ./cmd/pwnixlabmap`
    → **RESULT: PASS (packages=3, tests=96, exit=0)**; per-package:
    owasplab 69 pass, rtaccept 21 pass, pwnixlabmap 6 pass.
  - `docker compose run --rm web npm test` → **RC=0** (402 pass, 0 fail,
    3 skipped).
  - `docker compose run --rm web npm run build` → **RC=0**.
- `git diff --check` on all touched tracked files → clean.
- No `.superpowers` artifacts staged; only selected synthetic screenshots and
  the report are tracked. No provider key/token/master key appears in the
  report/assets (the literal `/data/auth.token` path appears only as
  documentation).
- Cleanup: lab containers removed (`NONE`); pwnix `dind/rtd/rtw/web-e2e`
  containers stopped/removed; no `owasp-final-gate` containers/networks remain;
  temporary detached worktree removed. Existing shared networks
  `pwnix_control`, `pwnix_dind-net`, `pwnix_lab-net`, `pwnix_lab-web-net`,
  `pwnix_lab-v4-iap`, `pwnix_lab-v4-xenforo` remain as pre-existing stack
  infrastructure and were not deleted.
- Roadmap status: left unchanged (not marked complete) because full live
  acceptance (`--full --app all --require-live --include-target-evidence`) is
  not green: no real provider (`non_acceptance=true`), missing target-evidence
  sentinel, and category rows skipped rather than fabricated.

## Local host lab re-test after fixes (2026-12-27, real provider configured)

After the earlier full-live attempt, the local OWASP lab was found installed on
the Docker host (`bkimminich/juice-shop:latest`, pinned lab profile images).
The acceptance path was re-run against the real local lab with the existing DB
provider profile (`localhost` -> `http://host.docker.internal:20128/v1`, key
never printed), using the host-required lab subnet override
`PWNIX_LAB_SUBNET=172.36.240.0/24`, `PWNIX_LAB_IP=172.36.240.10`,
`PWNIX_OWASP_WEBGOAT_IP=172.36.240.11`,
`PWNIX_OWASP_WRONGSECRETS_IP=172.36.240.12`.

Command:

```bash
PWNIX_LAB_SUBNET=172.36.240.0/24 PWNIX_LAB_IP=172.36.240.10 \
PWNIX_OWASP_WEBGOAT_IP=172.36.240.11 PWNIX_OWASP_WRONGSECRETS_IP=172.36.240.12 \
PWNIX_OWASP_PROVIDER_ID=<existing-local-provider-profile> \
./scripts/owasp-lab-acceptance.sh --quick --app juice-shop --json
```

Result: **RC=0**, `status=pass`, `non_acceptance=false`, mode=`quick`,
app=`juice-shop`; evidence directory
`.superpowers/validation/owasp-phase2/20261227T104124Z/`.

Workflow rows:

- `lab=pass` (pinned digests, 127.0.0.1-only ports, isolated lab networks,
  all three lab health checks healthy)
- `tools=pass` (catalog entries=145, required=19 available)
- `harness=pass` with truthful skip `dind_unavailable` (no operator dind probe
  configured)
- `agent=pass` / `negatives=pass` (lab engagement + scope + policy + run
  created; auth/unknown/scope/approval negatives fail closed)
- `poc=pass` with truthful skip `poc_not_available` (no finding/PoC)
- `report=pass` (4 profiles x EN/VI, ZIP manifest hashes, MD/JSON/HTML,
  Navigator validated; ZIP hashes in `report.json`)
- `runtime=pass` (dind session + script execution cleaned, no host execution;
  `labmap_query` matches CLI/map)
- `capture=pass` (`trace_capture_mode=full`, RTENC1 blobs verified, operator
  sentinel absent), `knowledge=pass` (FTS ingest/search/injection sanitized)
- `datasets=skip` (`sentinel_unavailable`: target/operator sentinels absent),
  `atec=skip`, A01–A10 category rows recorded `skip` (not individually
  executed)
- `cleanup=pass` (`NONE` lab containers left)

Real agent-run outcome in this invocation: the planner model returned a
non-schema JSON response (`planner: parse response JSON ... unknown field
"edges"`), so the run terminal status was `failed` before worker tool
execution; no target interaction, finding, or PoC is claimed. The acceptance
result above validates the orchestrator/lab/report/capture/knowledge/runtime
paths with a real provider configured; full A01–A10 live matrix remains
**not green** for the same provider-output/sentinel/category reasons recorded
above.

Full Go gate after these fixes: `docker compose run --rm gotool sh -c
'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` →
`FULL_GO_FINAL2_RC=0` (`/tmp/full_go_gate_final2.log`), with the committed
IAP context refreshed to 242 entries. Live target worker interaction was not
achieved in this run because the planner model returned invalid schema JSON
(`unknown field "edges"`); full A01–A10 live acceptance therefore remains not
green.

Real fixes made during this re-test (all with Go tests or script contract
tests, Docker-only verification):

1. `fix(rtaccept): activate lab engagement before starting run` (`e0ddebc`) —
   created lab engagements were left `draft`; activate through the normal API
   before adding scope/policy/run (`409 engagement_not_authorized` removed).
2. `chore(iap): refresh build context for evidence classify` (`e29f903`) and
   `chore(iap): refresh build context for planner prompt` (`8279e73`) — full
   Go gate IAP sync remained byte-for-byte consistent.
3. `fix(owasp): bound raw-provider phase waits by phase timeout` (`aa6aa21`) —
   poll deadline now follows the phase timeout; acceptance passes `-timeout
   10m` (configurable) so real provider calls are not cut at 30s.
4. `fix(agents): require planner tool intent to match node role` (`a825a2c`) —
   planner prompt explicitly requires each node's `tool_intent` to be allowed
   for its `agent_role`.
5. `fix(owasp): raise lab budget and approve lab run actions explicitly`
   (`b136187`) — real planner used ~15.7k tokens vs 10k default budget; lab
   policy budget raised to 250000 and opt-in
   `PWNIX_OWASP_APPROVE_LAB_ACTIONS=1` approves only pending
   `tool_invocation` approvals for the acceptance-created run through the
   normal approval API (recorded/audited; set 0 for manual review).
6. `fix(owasp): honor lab IP overrides in scope and map` (`864fd0f`) —
   `PWNIX_LAB_IP` / `PWNIX_OWASP_WEBGOAT_IP` / `PWNIX_OWASP_WRONGSECRETS_IP`
   now apply to lab scope/map internal URLs and are passed to rtd/rtw.
7. `fix(owasp): allow local internal tools and disable Wine build in
   acceptance` (`2bcee71`) — lab local control tools (`labmap_query`,
   `list_available_tools`, network_mode `local`) no longer hit
   `tor_profile_required`; the acceptance override points `PWNIX_LAB_WINE_IMAGE`
   at an unregistered local ref so rtw starts healthy without an uncontrolled
   Wine image build.

---

## Final real-provider quick acceptance, UI audit and worker visibility (2026-12-27 17:27 UTC)

After cleaning the accumulated local test data and rebuilding the final images,
a fresh OWASP quick acceptance was run with the real configured FPT provider
profile `ac86c3a5-3424-438a-9b1a-ab35899c5a83` (key never printed):

```bash
PWNIX_LAB_SUBNET=172.36.240.0/24 PWNIX_LAB_IP=172.36.240.10 \
PWNIX_OWASP_WEBGOAT_IP=172.36.240.11 PWNIX_OWASP_WRONGSECRETS_IP=172.36.240.12 \
PWNIX_OWASP_PROVIDER_ID=ac86c3a5-3424-438a-9b1a-ab35899c5a83 \
PWNIX_OWASP_PHASE_TIMEOUT=60m \
./scripts/owasp-lab-acceptance.sh --quick --app juice-shop --json
```

Result: **RC=0**, `status=pass`, `non_acceptance=false`, mode=`quick`,
app=`juice-shop`; evidence directory
`.superpowers/validation/owasp-phase2/20261227T170801Z/`.
Fresh project `09eb7e85-c141-4f29-b847-68cef534aea7`; run
`2548d5ff-8eb7-41c0-909d-3dfa7aed99ee` ended `completed` with all 7 nodes `done`
(planner, recon, analyst, exploit, 2 verifiers, reporter), 5 canonical findings,
9 canonical draft PoCs, 92 evidence rows and 41 LLM calls.

Workflow rows:

- `lab=pass` (pinned digests, isolated lab network, localhost-only ports, health
  checks).
- `tools=pass` (145 catalog entries, 19 required available).
- `harness=pass` (truthful skip `dind_unavailable`: no operator dind probe env
  configured; no host socket/network escape).
- `agent=pass` / `negatives=pass` (lab engagement/scope/policy/run created via
  normal API; auth, unknown-id, scope and wrong-approval negatives fail closed).
- `poc=pass` with truthful skip detail `poc_not_executed: poc packages=5 but no
  sandbox replay recorded` — all 5 agent-authored draft PoCs successfully built
  packages; quick mode does not execute a sandbox replay.
- `report=pass` — 4 profiles × EN/VI created via U4 API, fresh input hashes,
  approved ZIP/MD/JSON/HTML exports, manifest hashes and Navigator validated.
- `runtime=pass` — dind session/script runtime cleaned, no host execution;
  `labmap_query` matches CLI map.
- `capture=pass` — `trace_capture_mode=full`, trajectories=1, llm_calls=41,
  steps=605, blobs=122 with RTENC1 verified; `reasoning_unavailable=1`;
  operator sentinel absent from DB and blobs.
- `knowledge=pass` — ingest/get/FTS, sanitized injection, operator sentinel
  absent.
- `datasets=skip` / `atec=skip` — truthful sentinel requirement
  (`PWNIX_OWASP_TARGET_SENTINEL` / `PWNIX_OWASP_OPERATOR_SENTINEL`); A01–A10
  category rows remain truthful skips in this quick invocation.
- `cleanup=pass` — no lab containers left.

### Fixes committed for this pass

- `fix(toolexec): enforce fail-closed Tor anonymity for production tools`
  (`ee63178`) — production internet-facing tool runs require sealed Tor
  credentials + endpoint and pin rtguard `require_anonymity` before container
  execution; anonymity header stripping expanded.
- `feat(ui): live worker visibility, chat-first campaigns, clearer translations`
  (`a46efc7`, plus follow-ups `d7acb0a`, `552e384`) — added
  `GET /api/v1/runs/{id}/workers` and live UI panels on engagement overview,
  engagement Runs tab and run page (`RunWorkersPanel` / `EngagementWorkersCard`)
  showing worker counts, sanitized node input/output, assistant narration,
  tool calls and tool results with 1-second polling while active; new-campaign
  page is chat-first (first message creates draft campaign, shows campaign ID,
  posts to Supervisor thread, keeps chat open above tabs), deleted/unknown
  campaign IDs show a clear not-found state, fixed blackbox engagement edit
  validation, allowed candidate/unverified PoC packaging in the API (rejected
  still fails closed), and rewrote confusing VI/EN trust/confidence/evidence/
  authorization terminology.
- `fix(agents): normalize malformed optional PoC expected checks before report
  validation` (`2eb69fe`) — common model drift in `expected_check` (JSON path in
  `value`, http_status with explanatory value, missing `$.` prefix) is coerced
  to the strict contract; unrecoverable optional PoC blocks are dropped instead
  of failing the whole worker report. IAP build context refreshed deterministically
  (243 entries) and `TestIAP*` passed.
- `test(api): cover workers route in U6 authz matrix` (`ef9dc75`).
- Translation wording fixes include `Suy luận (chưa xác minh)` (not bare
  `Suy ra`), `Mức độ xác minh` / `Mức độ chắc chắn`, and
  `Bằng chứng từ mục tiêu được cấp phép` (not `Bằng chứng được ủy quyền`),
  plus human-readable worker field labels/roles.

### Live Playwright UI audit and worker visibility checks

Real stack (no mocked API routes) against the rebuilt final images:

- `web/tests/browser/live-ui-audit.spec.ts` (run via `pwnix-web-e2e` with
  `/data/auth.token` and `rt_token` localStorage): **6/6 passed** — route sweep
  over 38 routes × EN/VI with no page/runtime/console/API failures and no raw
  translation keys; engagement create/edit/scope/policy/run-validation/
  activate/delete; settings forms validation/save; **156 visible form inputs
  interacted with no runtime errors**; provider form validation/create/delete
  without touching existing profiles; chat-first campaign creation with visible
  campaign ID and continued Supervisor conversation plus clear deleted-campaign
  not-found state.
- `web/tests/browser/workers-live.spec.ts`: **passed repeatedly** against live
  active acceptance runs (e.g. 26.2s and 6.0s), verifying live worker count
  summary, input/output detail blocks, assistant/tool-call messages visible,
  real-time panel refresh while running, no token leakage and no raw keys.
- `npm test`: **474 pass, 0 fail, 3 skipped**; `npm run build` RC=0 (83 static
  pages); `npx tsc --noEmit` RC=0 after fixing test typing.
- Final full Go gate (Docker gotool): `go test ./... -count=1 -timeout 900s &&
  go vet ./... && test -z "$(gofmt -l .)" && go build ./...` →
  **FINAL_GO_RC=0** (150 ok packages; `/tmp/full_go_final5.log`).
- Rebuilt final `pwnix-rtd` / `pwnix-rtw` images used by the passing
  acceptance and live UI runs; IAP context tar refreshed (243 entries) and
  `TestIAP*` passed.

Remaining truthful limitation: the full live A01–A10 matrix and real
target/operator sentinel ATEC proof still require the dedicated live run with
sentinels; quick acceptance skips `datasets`/`atec` rather than fabricating a
pass. The local data directory retains only the fresh final acceptance project
(provider profile, `master.key`, `auth.token`, settings preserved).

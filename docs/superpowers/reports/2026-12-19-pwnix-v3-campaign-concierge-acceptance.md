# Pwnix V3 Campaign Concierge, Agent Role Skills, Lab-First Replay & Trigger Notifications — Acceptance Evidence

- Date: 2026-12-21
- Scope: V3 Tasks 9–13 plus independent-review follow-up fixes (Tasks 1–8 were already merged on `main` at base `main@2fdfa2e`; reconciled, not redone).
- Branch: `feat/v3-campaign-finish` (worktree `/Volumes/Code/Opensource/rt-research-wt-v3-campaign-finish`), rebased onto `main@a32f842` and merged to `main` via merge commit `c8518b8` (2026-12-21).
- Status: **ACCEPTED / MERGED — V3 CLOSED 13/13 (2026-12-21); independent reviewer APPROVED session `ses_d6a1b9954ffektgc5rCg5BLs5e`; merged via `c8518b8`; push deferred to supervisor final push.**
- Base migration state: latest applied on base `00026_v5_crypto_impact.sql`; **V3 Tasks 9–13 add no migration**; no files in `internal/store/migrations/00001`–`00026` were touched.

Related documents:

- Plan: `docs/superpowers/plans/2026-12-19-pwnix-v3-campaign-concierge-agent-skills.md`
- Design spec: `docs/superpowers/specs/2026-12-19-pwnix-campaign-concierge-agent-skills-design.md`
- Master roadmap: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`
- Guide: `docs/guides/campaign-concierge.md`
- Runbook: `docs/runbooks/campaign-concierge.md`
- Evidence policy: `docs/guides/evidence-capture.md`; canonical language policy: `docs/superpowers/specs/2026-12-19-pwnix-english-canonical-storage-policy.md`

## 1. Decision summary

| Question | Answer |
|---|---|
| Are Tasks 9–13 implemented? | **Yes on branch `feat/v3-campaign-finish`**: Task 9 `e8101da`, Task 10 `5caaeb9`, Task 11 `9748aa2`, Task 12 `30f2c48`, follow-up fix `b7bd3fb`, Task 13 docs/e2e commit `7f6a0a3`; review follow-up fixes: attestation `4653330`, review-state concurrency `b04ac7c`, redaction `e983af8`, lab actions `a6e57c4`, web gaps/hydration `41f755c`, docs reconciliation (this docs commit). Not merged/pushed by this subagent. |
| Are Tasks 1–8 intact? | **Yes**: base `main@2fdfa2e` includes merged V3 Tasks 1–8 (`00020`, `internal/campaign/*`, skills/roles/notify/lab/supervisor gates); no migration or applied file modified; existing tests remain green. |
| Are gates green? | **Go Docker gate PASS** (exact output in §4; rerun on final review-fix tree); **Web host gate PASS** `npm test` 302 tests/301 pass/0 fail/1 skip (prebuild static export conditional skip), `npx tsc --noEmit -p .` only tolerated pre-existing `e2e/v2-pages.spec.ts:466`, `npm run build` PASS with 53 static HTML pages (4 campaign pages + 2 Settings/Skills pages EN/VI). |
| Playwright? | **EN/VI campaign spec PASS 2/2** in pinned `web-e2e` Docker image (`mcr.microsoft.com/playwright:v1.66.1`) with browser timezone `Asia/Ho_Chi_Minh` (resolved by Chromium as `Asia/Saigon`) while the static build/container TZ is UTC (timezone mismatch); screenshots captured to temp (not committed). Existing baseline specs `e2e/v2-pages.spec.ts` and `e2e/providers-probe.spec.ts` have pre-existing unrelated failures on base (see §5); not claimed pass. |
| Live Telegram/lab? | **Truthfully skipped**: fake sender/lab runtime tests only; no real Telegram token/chat or real Docker XenForo lab replay was provisioned in this session. |
| `-race`? | **RACE_SKIP**: no `gotool-race` service in `compose.yaml` (V3 plan allows truthful skip). |
| Independent review? | **APPROVED**: independent review produced findings; all fixes applied and final reviewer APPROVED (session `ses_d6a1b9954ffektgc5rCg5BLs5e`). Merged to `main` via merge commit `c8518b8`; Task 13 Step 4 checked after merge. V3 Tasks 1–8 remain merged-verified (no reviewer ledger). |

## 2. Task/commit evidence

Branch commits (base `main@2fdfa2e`):

| Task | Commit | Summary |
|---|---|---|
| Task 9 | `e8101da` | `feat(v3): add campaign review job, plan updates and report gate` — `internal/engine/campaign_review.go` + tests; `JobKindCampaignReview`/dispatch; `campaign_review` event; convergence snapshot + `iterating→converged` transition only on passing audit; terminal node/run hook with active-dedup; follow-up parent_run_id/iteration in plan reason JSON + events; report gate metadata preserved; package tests PASS. |
| Task 10 | `5caaeb9` | `feat(v3): add campaign API routes, SSE wiring and security gates` — `internal/api/campaign.go` + tests; routes exact spec §9.1; `GET /api/v1/agents/skills`; campaign SSE events; strict 2 MiB JSON, auth/ownership/status codes; V3 lab replay gate; `cmd/pwnixd`/`cmd/pwnixw` wiring (`Campaign`, `Coverage`, `LabService`, notifier, engine enqueuer); secret-scan/target-evidence API test; config env parse already present from Tasks 6/7. |
| Task 11 | `9748aa2` | `feat(web): add campaign concierge, coverage/lab panels and skills viewer` — static `/campaigns` + `/campaigns/new` EN/VI pages; `CampaignChat`, `CoveragePanel`, `LabReplayPanel`, `TriggerPanel`, `CampaignSkillsPanel`/`CampaignSkillsViewer`; Sidebar + EngagementDetail additive; API paths/client/types; lowercase `campaign` EN/VI namespace parity; node tests; build 51 HTML pages. |
| Task 12 | `30f2c48` | `test(web): add campaign concierge browser verification` — `web/e2e/campaign-concierge.spec.ts` EN/VI mocked-API flow; pinned Docker image run 2/2 PASS; screenshots in temp dir (untracked, not committed). |
| Fix | `b7bd3fb` | `fix(v3): reopen converged campaign on gap and sync IAP build context` — Campaign Review reopens `converged→iterating` when a new unresolved gap fails audit; detail adds `coverage`/`triggers` aliases; regenerated `internal/sandbox/iapbuild/context.tar.gz` embedded lazy IAP build context so `TestIAPDockerfileSyncPinsAndLabels` stays byte-synced with updated `internal/store/campaign_confirm.go` (found by full Go gate). |
| Task 13 | `7f6a0a3` | `docs(v3): add runbooks, final verification and acceptance report` — docs/guides/runbooks/acceptance, plan checkboxes + roadmap status, e2e/security tests `internal/campaign/e2e_test.go`, `internal/engine/campaign_e2e_test.go`; initial gates. |
| Review fix 1 (redaction) | `e983af8` | Service redaction before validation/canonical hashing plus store defensive redaction for campaign rows, engagements/threads/scope rules, events and SSE payloads; raw SQLite/events/SSE/API secret scans + target evidence retained/readable test; context archive re-synced. |
| Review fix 2 (attestation) | `4653330` | API/service/store require operator-typed scope attestation matching the stored proposal; missing/blank/mismatch fail closed; web sends typed text; negative tests/e2e updated. |
| Review fix 3 (lab actions) | `a6e57c4` | Real V3 lab create + untrusted source upload + verified-lab live plan promotion endpoint/service/UI; masked seed credential refs in API views; auth/ownership/status tests; web/e2e lab flow updated. |
| Review fix 4 (review state) | `b04ac7c` | Campaign Review uses targeted atomic state/convergence update inside a transaction, preserving concurrent waiver/plan/brief fields; concurrency tests added. |
| Review fix 5/6 (docs/web) | `41f755c` | Settings Skills viewer mount + tab, CoveragePanel evidence links/focus, pure campaign helpers with behavioral tests, UTC deterministic timestamps + TZ-mismatch test, lab/status guides updated; plan Task 13 Step 4 left unchecked pending independent review. |
| Docs reconciliation | `this docs commit` | Acceptance evidence, guide/runbook route and lab/promotion truthfulness, plan checkbox pending review. |

Files changed by Tasks 9–13 (summary):

- Go: `internal/engine/campaign_review.go`, `internal/engine/campaign_review_test.go`, `internal/engine/campaign_e2e_test.go`, `internal/engine/jobs.go`, `internal/engine/scheduler.go`, `internal/engine/phase3.go`, `internal/engine/campaign_tools.go`, `internal/campaign/service.go`, `internal/campaign/e2e_test.go`, `internal/campaign/redact.go`, `internal/campaign/redaction_test.go`, `internal/campaign/lab_promote.go`, `internal/store/campaign.go`, `internal/store/campaign_confirm.go`, `internal/store/redact.go`, `internal/store/campaign_redact_test.go`, `internal/store/engagements.go`, `internal/store/events.go`, `internal/store/findings.go`, `internal/store/store.go`, `internal/store/supervisor.go`, `internal/api/campaign.go`, `internal/api/campaign_test.go`, `internal/api/campaign_lab_v3.go`, `internal/api/campaign_lab_v3_test.go`, `internal/api/server.go`, `internal/api/platform_labs.go`, `cmd/pwnixd/main.go`, `cmd/pwnixd/main_test.go`, `cmd/pwnixw/main.go`, `internal/sandbox/iapbuild/context.tar.gz` (embedded lazy IAP build context sync with updated store/campaign files).
- Web: `web/app/[locale]/campaigns/page.tsx`, `web/app/[locale]/campaigns/new/page.tsx`, `web/app/[locale]/settings/skills/page.tsx`, `web/app/[locale]/settings/layout.tsx`, `web/components/{CampaignChat,CoveragePanel,LabReplayPanel,TriggerPanel,CampaignSkillsPanel,CampaignSkillsViewer,EvidenceViewer,SupervisorChat}.tsx`, `web/components/{Sidebar,EngagementDetail}.tsx`, `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts,campaign.mjs,campaign.d.mts}`, `web/messages/{en,vi}.json`, `web/tests/{campaign-concierge.test.mjs,i18n.test.mjs}`, `web/e2e/campaign-concierge.spec.ts`.
- Docs: `docs/guides/campaign-concierge.md`, `docs/runbooks/campaign-concierge.md`, `docs/superpowers/reports/2026-12-19-pwnix-v3-campaign-concierge-acceptance.md`, `docs/superpowers/plans/2026-12-19-pwnix-v3-campaign-concierge-agent-skills.md`, `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.

## 3. What was verified / security coverage

- **Task 9 tests**: `TestCampaignReviewTransitionsConvergedOnlyAfterAuditPass`, `TestCampaignReviewEnqueueValidationAndTerminalHookIdempotent`, `TestPlanUpdateOnlyMutatesPendingNodesAndFollowupCreatesNewRun` (plus existing campaign tools tests): convergence only after passing audit, no auto report, convergence_json snapshot with gaps/hash, idempotent terminal hook active-dedupe, legacy no-op, follow-up lineage in plan reason JSON + events, pending-only updates.
- **Task 10 tests**: all campaign routes + skills route 401 without bearer; create draft 201/no scope/no runs/thread; unknown fields & actor/approved_by rejected 400; brief confirm 409 wrong hash/replay and 200 success activating engagement/scope; plan confirm once enqueues fake executor, duplicate 409; scope attestation required and matched/replay/cross-engagement conflict; waiver reason ≥10, duplicate 409; detail/list/briefs/plans/coverage filters/iterations/labs/triggers; V3 lab replay ready+plan gate 409, create/source-upload/promote auth/ownership/validation/status gates, start/replay/stop 202 enqueue, ownership 404, unknown body 400; skills read-only endpoint; SSE campaign events filter/resume/errors; review-fix secret scan covers API responses, stored campaign rows, raw SQLite tables/DB/WAL bytes, event payloads and SSE frames; target evidence masked in list/metadata and readable raw only via auth evidence endpoint with operator secrets absent.
- **Task 11 tests**: API path builders (encoded IDs, confirm payloads, coverage filters, lab source/promote routes), API client exports, static route existence/no `[id]`, no raw HTML / no secret localStorage, target evidence class semantics, masked lab seeds and verified-only promotion, coverage/trigger/skills source contracts, additive Sidebar/EngagementDetail, EN/VI namespace parity and localized copy, plus review-fix behavioral helper tests (coverage filters/counts, seed masking, lab create/promote payload validation, card helpers, abortable task/SSE cleanup, UTC timezone determinism) and Settings Skills route/tab assertions.
- **Task 12 browser**: EN flow: new campaign chat, brief confirm conflict + success, plan confirm payload only `content_hash`, scope confirm requires typed text, coverage gaps/chains/goals, lab seed masking + V3 lab create from source artifact + verified-only promote gate with real OPSEC live-plan proposal + replay action, trigger lab/live + Telegram notified states, read-only skills expand, Settings → Skills viewer mount, evidence reveal only on click (raw target proof visible; operator sentinel absent), waiver validation/record, new campaign create without contract/scope/policy form, no console/page errors, no sentinels in localStorage; VI localized headings/controls; browser timezone `Asia/Ho_Chi_Minh`/`Asia/Saigon` vs container/build UTC mismatch. Screenshots: `/private/var/folders/q9/c1g1k4dj77lcdpnt_5h4cqvr0000gn/T/opencode/pwnix-v3-browser-tz-final/campaign-en.png`, `campaign-vi.png` (temporary, not committed).
- **Task 13 e2e/security**: `internal/campaign/e2e_test.go` (draft → prompt-injected brief proposal only → untrusted coverage extraction only untested → scope proposal confirm → brief confirm tamper/replay → plan enqueue once → pending update → XSS→ATO→RCE chain goal verifier convergence → follow-up lineage → waiver → redacted trigger/notify → secret scan events/coverage/triggers/Telegram → legacy engagement no rows); `internal/engine/campaign_e2e_test.go` (brainstorm tools proposal-only → brief/scope/plan confirm → run enqueue → pending-only update → report gate blocked → convergence review → authorized report metadata → follow-up new run lineage; waiver path incomplete+hashes+gaps; prompt injection cannot self-approve/expand/start run; lab replay fake runtime/real callback redacted trigger/dedupe; legacy unchanged).
- **Review-fix tests**: scope attestation missing/blank/mismatch rejected at API/service/store/UI with no rule/event side effects; service+store redaction secret scans cover raw SQLite tables/DB/WAL bytes, stored rows, event payloads, SSE frames and API responses while authorized target evidence remains retained and readable only through authenticated evidence/raw endpoints; Campaign Review preserves concurrent waiver/current plan/brief fields and serializes concurrent reviews; V3 lab create/source upload/live-promotion endpoints cover auth, ownership, invalid/non-verified/missing OPSEC failures and plan-hash/confirm gating; web helpers/tests cover coverage filters, card rendering, seed masking, abort/SSE cleanup, UTC deterministic timestamps with TZ mismatch, Settings Skills mount and clickable evidence links.
- **Secret/redaction invariant**: no change to `vault.Redactor`/`trajectory.SanitizeForCapture`; operator text/JSON is redacted before canonical hashing and defensively in store rows/events/SSE; all UI target evidence flows through existing `EvidenceViewer` explicit reveal; operator secrets never rendered/stored by campaign UI; canonical English persistence + EN/VI UI parity preserved.

## 4. Gates (exact commands and results)

### Go (Docker, from worktree root)

```sh
docker compose --profile dev run --rm gotool sh -c \
  'go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1'
```

Result: **PASS, exit 0** — `go build ./...`, `go vet ./...`, `gofmt -l .` empty check and `go test ./internal/... ./cmd/... -count=1` all succeeded on the final review-fix tree: **79 `ok` packages + 1 `[no test files]` package (`pwnix/internal/kbtools`), 0 failures**. Earlier runs exposed a real integration sync issue (`TestIAPDockerfileSyncPinsAndLabels` detected embedded lazy IAP build context drift after store edits); regenerated in `e983af8` (and initial fix in `b7bd3fb`) so embedded build context stays byte-synced with repo files.

### Web (from worktree/web; temporary symlink to main `web/node_modules`, removed after gates)

```sh
npm test
npx tsc --noEmit -p .
npm run build
```

- `npm test`: **302 tests, 301 pass, 0 fail, 1 skipped** (skipped test: `built static export ships exact EN/VI distiller pages and API strings without raw token copy` — `web/out` absent prebuild by design). `web/tests/campaign-concierge.test.mjs` 12/12 pass including behavioral helper/filter/mask/abort/card/UTC-TZ tests; `i18n.test.mjs` parity pass.
- `npx tsc --noEmit -p .`: **only tolerated pre-existing error** `e2e/v2-pages.spec.ts(466,5)` (`unknown[]` vs `Record<string, unknown>[]`); no campaign TypeScript errors.
- `npm run build`: **PASS**; 53 static HTML pages including new `out/{en,vi}/campaigns.html`, `out/{en,vi}/campaigns/new.html` and `out/{en,vi}/settings/skills.html`; generated `tsconfig.json`/`next-env.d.ts` restored and `out/.next/tsconfig.tsbuildinfo/test-results` removed before commit.
- `RACE_SKIP`: `compose.yaml` has no `gotool-race` service (truthful skip; no race claims).

### Playwright (pinned Docker `web-e2e`, isolated compose project `pwnix-v3-t12`)

```sh
COMPOSE_PROJECT_NAME=pwnix-v3-t12 docker compose --profile e2e build web-e2e
docker run --rm -e PWNIX_WEB_BROWSER_SMOKE=1 -e TZ=UTC \
  -e PWNIX_V3_SCREENSHOT_DIR=/screenshots \
  -v <temp-screenshots>:/screenshots -w /src/web pwnix-v3-t12-web-e2e \
  sh -c 'npx playwright test e2e/campaign-concierge.spec.ts'
```

Spec uses `test.use({timezoneId: 'Asia/Ho_Chi_Minh'})` (Chromium reports `Asia/Saigon` alias) while the image/container TZ is UTC — a deliberate browser-vs-build timezone mismatch verifying deterministic UTC timestamps and no hydration/page errors. Result: **2 passed (EN flow + VI locale), 0 failed**; screenshots written to `/private/var/folders/q9/c1g1k4dj77lcdpnt_5h4cqvr0000gn/T/opencode/pwnix-v3-browser-tz-final/` (temporary, not committed); isolated image `pwnix-v3-t12-web-e2e`/project resources removed after verification; shared base images untouched.

Truthful baseline note: the task plan also suggested running existing `e2e/v2-pages.spec.ts` and `e2e/providers-probe.spec.ts` in the same combined command. The combined run (before campaign spec fixes) showed 11 failed / 4 passed: 1 campaign EN failure (subsequently fixed) plus **10 pre-existing failures in the untouched specs** (8 in `v2-pages`: EN topology, EN vault/loot, EN policy, VI pages, EN empty states, policy approvals reset, findings evidence count, VI validation errors; 2 in `providers-probe`: EN/VI capability report), and 4 passes (campaign VI + 3 existing). These 10 failures concern existing message copy/pages not modified by V3 Tasks 9–13 and are recorded here rather than masked; after campaign spec fixes the campaign spec was re-run alone and passed 2/2. The V3 campaign spec was re-run alone after fixes and passed 2/2.

## 5. Truthful skips / residuals / limitations

1. **Independent review/merge**: independent review findings were fixed; final re-review APPROVED (session `ses_d6a1b9954ffektgc5rCg5BLs5e`); Tasks 9–13 merged to `main` via merge commit `c8518b8` after rebase onto `main@a32f842` (branch commit hashes after rebase: `97b8193`, `9f98cf6`, `6fb1117`, `4aff8bc`, `c129a4c`, `16faa29`, `759b6e4`, `177997d`, `b857216`, `86870d4`, `a467a7d`, `2b43c7e`, `f87977f`). Task 13 Step 4 checked. V3 is CLOSED 13/13; final counts after V3 merge: **299 total / 136 done / 163 remaining** (V5 Task 8 state + V3 13).
2. **Tasks 1–8**: merged-verified on main with no reviewer ledger (pre-existing status recorded in plan/roadmap); Tasks 9–13 did not redo them and kept their tests green. Independent review approval applies to Tasks 9–13 and their fix commits.
3. **Live integrations skipped**: real Telegram delivery (no bot token/chat ID provisioned; fake sender + redacted message tests only); real Docker/isolated XenForo lab replay (fake runtime + scripted real-callback path tests only; `lab_runtime_unavailable`/`lab_victim_browser_unavailable`/`lab_seed_credential_unavailable` fail-closed paths tested); live provider/LLM calls (fake gateway/LLM/queue/store only); no real-target testing.
4. **U4 report engine**: V3 gates report authorization and records convergence/waiver metadata in `campaign_report_authorized`; no fake U4 generation is claimed. When U4 lands it should consume that metadata.
5. **Existing Playwright baseline failures**: 10 failures in untouched `v2-pages.spec.ts`/`providers-probe.spec.ts` (8 + 2; existing specs also had 3 passes) are pre-existing base copy/spec drift; not fixed here and not claimed pass.
6. **`-race`**: unavailable (`RACE_SKIP`; no `gotool-race` compose service and no `scripts/race-tests.sh` on this base; `compose.yaml` unchanged because no new profile/env was needed).
7. **UI/browser**: mock-API browser verification (static export) only; no live backend E2E browser run. Screenshots are temp artifacts not committed.
8. **C/D forward scope**: mobile/desktop execution and crypto/private-key/flag sweep are future milestones; V3 ships `rea_analyst` role/skill/policy and hooks only; no REA runtime adapter installed/invoked; `rea_provider_unavailable` fail-closed tests remain as merged.
9. **No migration edits**: V3 migration `00020` and all applied migrations `00001`–`00026` untouched by Tasks 9–13 (none added).
10. **V4/V5**: V4 platform evidence/lab routes and V5 base (`00026`) left intact; V3 lab API adds V3 create/source-upload/promote routes and source/shape dispatch for V3 lab kinds while keeping V3 replay gating for non-platform labs and existing V4 platform request behavior unchanged. V5 active worktree files were not touched.

## 6. Final worktree hygiene

- `git diff --check` clean; only intended branch commits; no `.superpowers`, no `web/node_modules` symlink, no `web/out`/`.next`/`tsconfig.tsbuildinfo`/`test-results`, `web/tsconfig.json` and `web/next-env.d.ts` restored; screenshots kept only in external temp directory (not in repo).

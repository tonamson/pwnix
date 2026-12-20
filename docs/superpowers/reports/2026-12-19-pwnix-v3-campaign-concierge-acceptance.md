# Pwnix V3 Campaign Concierge, Agent Role Skills, Lab-First Replay & Trigger Notifications — Acceptance Evidence

- Date: 2026-12-21
- Scope: V3 Tasks 9–13 (Tasks 1–8 were already merged on `main` at base `main@2fdfa2e`; reconciled, not redone).
- Branch: `feat/v3-campaign-finish` (worktree `/Volumes/Code/Opensource/rt-research-wt-v3-campaign-finish`), based on `main@2fdfa2e`.
- Status: **Implemented and locally gated on branch; branch-only — NOT merged, NOT pushed, NOT independently reviewed/CLOSED.**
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
| Are Tasks 9–13 implemented? | **Yes on branch `feat/v3-campaign-finish`**: Task 9 `e8101da`, Task 10 `5caaeb9`, Task 11 `9748aa2`, Task 12 `30f2c48`, follow-up fix `b7bd3fb`, Task 13 docs/e2e commit follows this file (`docs(v3): ...`). Not merged/pushed by this subagent. |
| Are Tasks 1–8 intact? | **Yes**: base `main@2fdfa2e` includes merged V3 Tasks 1–8 (`00020`, `internal/campaign/*`, skills/roles/notify/lab/supervisor gates); no migration or applied file modified; existing tests remain green. |
| Are gates green? | **Go Docker gate PASS** (exact output in §4); **Web host gate PASS** `npm test` 297 tests/296 pass/0 fail/1 skip (prebuild static export conditional skip), `npx tsc --noEmit -p .` only tolerated pre-existing `e2e/v2-pages.spec.ts:466`, `npm run build` PASS with 51 static HTML pages (4 new campaign pages EN/VI). |
| Playwright? | **EN/VI campaign spec PASS 2/2** in pinned `web-e2e` Docker image (`mcr.microsoft.com/playwright:v1.66.1`); two screenshots captured to temp (not committed). Existing baseline specs `e2e/v2-pages.spec.ts` and `e2e/providers-probe.spec.ts` have pre-existing unrelated failures on base (see §5); not claimed pass. |
| Live Telegram/lab? | **Truthfully skipped**: fake sender/lab runtime tests only; no real Telegram token/chat or real Docker XenForo lab replay was provisioned in this session. |
| `-race`? | **RACE_SKIP**: no `gotool-race` service in `compose.yaml` (V3 plan allows truthful skip). |
| Independent review? | **Pending / not claimed**: no reviewer ledger was created in this subagent session; V3 Tasks 1–8 are merged-verified (no reviewer ledger per existing plan status), Tasks 9–13 are branch-only pending independent review + merge. |

## 2. Task/commit evidence

Branch commits (base `main@2fdfa2e`):

| Task | Commit | Summary |
|---|---|---|
| Task 9 | `e8101da` | `feat(v3): add campaign review job, plan updates and report gate` — `internal/engine/campaign_review.go` + tests; `JobKindCampaignReview`/dispatch; `campaign_review` event; convergence snapshot + `iterating→converged` transition only on passing audit; terminal node/run hook with active-dedup; follow-up parent_run_id/iteration in plan reason JSON + events; report gate metadata preserved; package tests PASS. |
| Task 10 | `5caaeb9` | `feat(v3): add campaign API routes, SSE wiring and security gates` — `internal/api/campaign.go` + tests; routes exact spec §9.1; `GET /api/v1/agents/skills`; campaign SSE events; strict 2 MiB JSON, auth/ownership/status codes; V3 lab replay gate; `cmd/pwnixd`/`cmd/pwnixw` wiring (`Campaign`, `Coverage`, `LabService`, notifier, engine enqueuer); secret-scan/target-evidence API test; config env parse already present from Tasks 6/7. |
| Task 11 | `9748aa2` | `feat(web): add campaign concierge, coverage/lab panels and skills viewer` — static `/campaigns` + `/campaigns/new` EN/VI pages; `CampaignChat`, `CoveragePanel`, `LabReplayPanel`, `TriggerPanel`, `CampaignSkillsPanel`/`CampaignSkillsViewer`; Sidebar + EngagementDetail additive; API paths/client/types; lowercase `campaign` EN/VI namespace parity; node tests; build 51 HTML pages. |
| Task 12 | `30f2c48` | `test(web): add campaign concierge browser verification` — `web/e2e/campaign-concierge.spec.ts` EN/VI mocked-API flow; pinned Docker image run 2/2 PASS; screenshots in temp dir (untracked, not committed). |
| Fix | `b7bd3fb` | `fix(v3): reopen converged campaign on gap and sync IAP build context` — Campaign Review reopens `converged→iterating` when a new unresolved gap fails audit; detail adds `coverage`/`triggers` aliases; regenerated `internal/sandbox/iapbuild/context.tar.gz` embedded lazy IAP build context so `TestIAPDockerfileSyncPinsAndLabels` stays byte-synced with updated `internal/store/campaign_confirm.go` (found by full Go gate). |
| Task 13 | this docs commit | Docs/guides/runbooks/acceptance, plan checkboxes + roadmap status, e2e/security tests `internal/campaign/e2e_test.go`, `internal/engine/campaign_e2e_test.go`; final gates. |

Files changed by Tasks 9–13 (summary):

- Go: `internal/engine/campaign_review.go`, `internal/engine/campaign_review_test.go`, `internal/engine/campaign_e2e_test.go`, `internal/engine/jobs.go`, `internal/engine/scheduler.go`, `internal/engine/phase3.go`, `internal/engine/campaign_tools.go`, `internal/campaign/service.go`, `internal/campaign/e2e_test.go`, `internal/store/campaign_confirm.go`, `internal/api/campaign.go`, `internal/api/campaign_test.go`, `internal/api/server.go`, `internal/api/platform_labs.go`, `cmd/pwnixd/main.go`, `cmd/pwnixd/main_test.go`, `cmd/pwnixw/main.go`, `internal/sandbox/iapbuild/context.tar.gz` (embedded lazy IAP build context sync with updated `internal/store/campaign_confirm.go`).
- Web: `web/app/[locale]/campaigns/page.tsx`, `web/app/[locale]/campaigns/new/page.tsx`, `web/components/{CampaignChat,CoveragePanel,LabReplayPanel,TriggerPanel,CampaignSkillsPanel,CampaignSkillsViewer}.tsx`, `web/components/{Sidebar,EngagementDetail}.tsx`, `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json`, `web/tests/{campaign-concierge.test.mjs,i18n.test.mjs}`, `web/e2e/campaign-concierge.spec.ts`.
- Docs: `docs/guides/campaign-concierge.md`, `docs/runbooks/campaign-concierge.md`, `docs/superpowers/reports/2026-12-19-pwnix-v3-campaign-concierge-acceptance.md`, `docs/superpowers/plans/2026-12-19-pwnix-v3-campaign-concierge-agent-skills.md`, `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.

## 3. What was verified / security coverage

- **Task 9 tests**: `TestCampaignReviewTransitionsConvergedOnlyAfterAuditPass`, `TestCampaignReviewEnqueueValidationAndTerminalHookIdempotent`, `TestPlanUpdateOnlyMutatesPendingNodesAndFollowupCreatesNewRun` (plus existing campaign tools tests): convergence only after passing audit, no auto report, convergence_json snapshot with gaps/hash, idempotent terminal hook active-dedupe, legacy no-op, follow-up lineage in plan reason JSON + events, pending-only updates.
- **Task 10 tests**: all campaign routes + skills route 401 without bearer; create draft 201/no scope/no runs/thread; unknown fields & actor/approved_by rejected 400; brief confirm 409 wrong hash/replay and 200 success activating engagement/scope; plan confirm once enqueues fake executor, duplicate 409; scope attestation check/replay/cross-engagement conflict; waiver reason ≥10, duplicate 409; detail/list/briefs/plans/coverage filters/iterations/labs/triggers; V3 lab replay ready+plan gate 409, start/replay/stop 202 enqueue, ownership 404, unknown body 400; skills read-only endpoint; SSE campaign events filter/resume/errors; secret scan across campaign responses, events, coverage, labs, triggers, skills; target evidence masked in list/metadata and readable raw only via auth evidence endpoint with operator secrets absent.
- **Task 11 tests**: API path builders (encoded IDs, confirm payloads, coverage filters), API client exports, static route existence/no `[id]`, no raw HTML / no secret localStorage, target evidence class semantics, masked lab seeds and verified-only promotion, coverage/trigger/skills source contracts, additive Sidebar/EngagementDetail, EN/VI namespace parity and localized copy.
- **Task 12 browser**: EN flow: new campaign chat, brief confirm conflict + success, plan confirm payload only `content_hash`, scope confirm, coverage gaps/chains/goals, lab seed masking + verified-only promote gate + replay action, trigger lab/live + Telegram notified states, read-only skills expand, evidence reveal only on click (raw target proof visible; operator sentinel absent), waiver validation/record, new campaign create without contract/scope/policy form, no console/page errors, no sentinels in localStorage; VI localized headings/controls. Screenshots: `/private/var/folders/q9/c1g1k4dj77lcdpnt_5h4cqvr0000gn/T/opencode/pwnix-v3-browser/campaign-en.png`, `campaign-vi.png` (temporary, not committed).
- **Task 13 e2e/security**: `internal/campaign/e2e_test.go` (draft → prompt-injected brief proposal only → untrusted coverage extraction only untested → scope proposal confirm → brief confirm tamper/replay → plan enqueue once → pending update → XSS→ATO→RCE chain goal verifier convergence → follow-up lineage → waiver → redacted trigger/notify → secret scan events/coverage/triggers/Telegram → legacy engagement no rows); `internal/engine/campaign_e2e_test.go` (brainstorm tools proposal-only → brief/scope/plan confirm → run enqueue → pending-only update → report gate blocked → convergence review → authorized report metadata → follow-up new run lineage; waiver path incomplete+hashes+gaps; prompt injection cannot self-approve/expand/start run; lab replay fake runtime/real callback redacted trigger/dedupe; legacy unchanged).
- **Secret/redaction invariant**: no change to `vault.Redactor`/`trajectory.SanitizeForCapture`; new API/client code redacts with operator redactor; all UI target evidence flows through existing `EvidenceViewer` explicit reveal; operator secrets never rendered/stored by campaign UI; canonical English persistence + EN/VI UI parity preserved.

## 4. Gates (exact commands and results)

### Go (Docker, from worktree root)

```sh
docker compose --profile dev run --rm gotool sh -c \
  'go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1'
```

Result: **PASS, exit 0** — `go build ./...`, `go vet ./...`, `gofmt -l .` empty check and `go test ./internal/... ./cmd/... -count=1` all succeeded: **79 `ok` packages + 1 `[no test files]` package (`pwnix/internal/kbtools`), 0 failures**. An earlier run of the same gate exposed a real integration sync issue: `TestIAPDockerfileSyncPinsAndLabels` detected that the embedded lazy IAP build context (`internal/sandbox/iapbuild/context.tar.gz`) still held the pre-Task-9 `internal/store/campaign_confirm.go`; fixed by regenerating the context archive in `b7bd3fb`, then the full gate was rerun from scratch and passed as recorded here.

### Web (from worktree/web; temporary symlink to main `web/node_modules`, removed after gates)

```sh
npm test
npx tsc --noEmit -p .
npm run build
```

- `npm test`: **297 tests, 296 pass, 0 fail, 1 skipped** (skipped test: `built static export ships exact EN/VI distiller pages and API strings without raw token copy` — `web/out` absent prebuild by design). New `web/tests/campaign-concierge.test.mjs` 7/7 pass; `i18n.test.mjs` parity pass.
- `npx tsc --noEmit -p .`: **only tolerated pre-existing error** `e2e/v2-pages.spec.ts(466,5)` (`unknown[]` vs `Record<string, unknown>[]`); no campaign TypeScript errors.
- `npm run build`: **PASS**; 51 static HTML pages including new `out/{en,vi}/campaigns.html` and `out/{en,vi}/campaigns/new.html`; generated `tsconfig.json`/`next-env.d.ts` restored and `out/.next/tsconfig.tsbuildinfo/test-results` removed before commit.
- `RACE_SKIP`: `compose.yaml` has no `gotool-race` service (truthful skip; no race claims).

### Playwright (pinned Docker `web-e2e`, isolated compose project `pwnix-v3-t12`)

```sh
COMPOSE_PROJECT_NAME=pwnix-v3-t12 docker compose --profile e2e build web-e2e
docker run --rm -e PWNIX_WEB_BROWSER_SMOKE=1 \
  -e PWNIX_V3_SCREENSHOT_DIR=/screenshots \
  -v <temp-screenshots>:/screenshots -w /src/web pwnix-v3-t12-web-e2e \
  sh -c 'npx playwright test e2e/campaign-concierge.spec.ts'
```

Result: **2 passed (EN flow + VI locale), 0 failed**; screenshots written to temp paths above; isolated image `pwnix-v3-t12-web-e2e` removed after verification; no containers/volumes left; shared base images untouched.

Truthful baseline note: the task plan also suggested running existing `e2e/v2-pages.spec.ts` and `e2e/providers-probe.spec.ts` in the same combined command. The combined run (before campaign spec fixes) showed 11 failed / 4 passed: 1 campaign EN failure (subsequently fixed) plus **10 pre-existing failures in the untouched specs** (8 in `v2-pages`: EN topology, EN vault/loot, EN policy, VI pages, EN empty states, policy approvals reset, findings evidence count, VI validation errors; 2 in `providers-probe`: EN/VI capability report), and 4 passes (campaign VI + 3 existing). These 10 failures concern existing message copy/pages not modified by V3 Tasks 9–13 and are recorded here rather than masked; after campaign spec fixes the campaign spec was re-run alone and passed 2/2. The V3 campaign spec was re-run alone after fixes and passed 2/2.

## 5. Truthful skips / residuals / limitations

1. **Independent reviewer**: not performed in this subagent run; Tasks 9–13 are branch-only pending independent review and cherry-pick/merge to `main`. V3 remains IN PROGRESS (not CLOSED). Roadmap counts on base remain unchanged (`main@2fdfa2e`: 299 total/129 done/170 remaining in V5 state); merging after review would make 134 done/165 remaining.
2. **Tasks 1–8**: merged-verified on main with no reviewer ledger (pre-existing status recorded in plan/roadmap); Tasks 9–13 did not redo them and kept their tests green.
3. **Live integrations skipped**: real Telegram delivery (no bot token/chat ID provisioned; fake sender + redacted message tests only); real Docker/isolated XenForo lab replay (fake runtime + scripted real-callback path tests only; `lab_runtime_unavailable`/`lab_victim_browser_unavailable`/`lab_seed_credential_unavailable` fail-closed paths tested); live provider/LLM calls (fake gateway/LLM/queue/store only); no real-target testing.
4. **U4 report engine**: V3 gates report authorization and records convergence/waiver metadata in `campaign_report_authorized`; no fake U4 generation is claimed. When U4 lands it should consume that metadata.
5. **Existing Playwright baseline failures**: 10 failures in untouched `v2-pages.spec.ts`/`providers-probe.spec.ts` (8 + 2; existing specs also had 3 passes) are pre-existing base copy/spec drift; not fixed here and not claimed pass.
6. **`-race`**: unavailable (`RACE_SKIP`; no `gotool-race` compose service and no `scripts/race-tests.sh` on this base; `compose.yaml` unchanged because no new profile/env was needed).
7. **UI/browser**: mock-API browser verification (static export) only; no live backend E2E browser run. Screenshots are temp artifacts not committed.
8. **C/D forward scope**: mobile/desktop execution and crypto/private-key/flag sweep are future milestones; V3 ships `rea_analyst` role/skill/policy and hooks only; no REA runtime adapter installed/invoked; `rea_provider_unavailable` fail-closed tests remain as merged.
9. **No migration edits**: V3 migration `00020` and all applied migrations `00001`–`00026` untouched by Tasks 9–13 (none added).
10. **V4/V5**: V4 platform evidence/lab routes and V5 base (`00026`) left intact; V3 lab API handler adds V3 replay gate only for non-platform labs, keeping V4 platform behavior unchanged. V5 active worktree files were not touched.

## 6. Final worktree hygiene

- `git diff --check` clean; only intended branch commits; no `.superpowers`, no `web/node_modules` symlink, no `web/out`/`.next`/`tsconfig.tsbuildinfo`/`test-results`, `web/tsconfig.json` and `web/next-env.d.ts` restored; screenshots kept only in external temp directory (not in repo).

# Pwnix Lát 1 + 1b — Chat-first UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the operator UI into a 2-column chat-first product: Chat (left) to give a target + receive brief/plan/report, Graph (right) showing surface→CVE→finding live, with coarse progress/liveness, safety brakes, an Advanced menu hiding ops pages, and finding review with Retest/Rescan/export.

**Architecture:** Wire existing pieces, build almost nothing new. `CampaignChat` is already the main page (`web/app/[locale]/page.tsx` → `<CampaignChat mode="new"/>`) and already has `tick`/`refresh` refetch. Add a live hook over the existing `subscribeSSE(campaignEvents(id))` that debounce-calls `refresh` + tracks liveness. Reuse `CoveragePanel`, `EngagementAttackGraph`, `ScopePolicyPanel`, `FindingsClient`, `stopRun`. Backend Retest/Rescan endpoints already shipped (Plan 1A).

**Tech Stack:** Next.js (app router) + React + TypeScript, `next-intl`, existing `web/lib/sse.ts` (`subscribeSSE`), `web/lib/api.ts`, `web/components/ui`.

**Spec:** `docs/superpowers/specs/2026-12-31-realtime-ui-sse-design.md` (Lát 1 ĐÃ DUYỆT, Lát 1b).

## Global Constraints

- **Realtime = progress + liveness ONLY, never LLM transcript.** Coarse one-line-per-worker ("role: tool @ target"), coverage counts, liveness (age of last event). LLM content stays persisted in DB; UI must not render it in the live panel.
- **Approach B:** SSE is a signal only — on any event, debounce then refetch REST snapshots. Never build UI state from SSE payloads directly.
- **Scope = per-campaign** (engagement id). No global/multi-engagement stream.
- **Reuse over build.** If a component/helper exists (`CoveragePanel`, `EngagementAttackGraph`, `ScopePolicyPanel`, `subscribeSSE`, `stopRun`, `listCampaignCoverage`, `listRunWorkers`), use it. No new SSE client, no new graph lib.
- **Plain-language writeups** — finding review shows the short PoC + a plain-language writeup, no jargon dumps.
- Bearer-token fetch via existing `web/lib/api.ts` helpers; never `EventSource` (use `subscribeSSE`).
- Node click on graph → opens finding detail in a NEW TAB.

## Review Focus

- **Stale/stalled campaign:** no events for a while — liveness badge must show "đứng im Ns" from last-event age, not look live. (T2/T3 test: lastEventAt age formatting.)
- **SSE drop/reconnect:** stream dies mid-run — hook must reconnect (subscribeSSE already backs off) and keep refetching; no infinite refetch loop on reconnect. (T2 test: debounce coalesces a burst into one refetch.)
- **No prior run on Rescan / no PoC on Retest:** backend returns 409/422 — UI shows the message, doesn't crash. (T7 test: error surfaced from 422 retest_no_poc / 409 rescan_no_prior_run.)
- **Unauthorized / inactive engagement:** safety-brake gate — actions (start/retest/rescan/stop) disabled or gated when engagement not active. (T5 test.)
- **Empty graph / zero findings:** graph panel shows EmptyState, not error. (T4 — EngagementAttackGraph already handles; verify path.)

---

### Task 1: API client — retest + rescan

**Files:**
- Modify: `web/lib/apiPaths.mjs` (add `findingRetest`, `campaignRescan`)
- Modify: `web/lib/api.ts` (add `retestFinding`, `rescanCampaign`)

**Interfaces:**
- Produces: `retestFinding(findingId: string): Promise<{approval_id: string; replay_request_id: string; pending: boolean}>`; `rescanCampaign(engagementId: string): Promise<{run_id: string}>`.
- Consumes (backend, already live): `POST /api/v1/findings/{id}/retest` → 202 `{approval_id, replay_request_id, pending}`; `POST /api/v1/campaigns/{id}/rescan` → 201 `{run_id}`.

- [ ] **Step 1: Add paths.** In `apiPaths.mjs`, mirror an existing POST path helper: `findingRetest: (id) => \`/api/v1/findings/${encodeId(id)}/retest\``, `campaignRescan: (id) => \`/api/v1/campaigns/${encodeId(id)}/rescan\``.
- [ ] **Step 2: Add client fns.** In `api.ts`, mirror the nearest existing mutation (e.g. `pauseRun`/`stopRun` for POST-returns-json). Both POST with no body, return parsed JSON typed as above.
- [ ] **Step 3: Verify build.** Run `cd web && npm run typecheck` (or the project's tsc script). Expected: PASS. (Thin wrappers matching existing pattern — no unit test; `ponytail:` trivial.)
- [ ] **Step 4: Commit.** `feat(web): api client retestFinding + rescanCampaign`

---

### Task 2: useLiveRefetch hook

**Files:**
- Create: `web/lib/useLiveRefetch.mjs` (pure: `debounceSignal`, `livenessLabel`)
- Create: `web/lib/useLiveRefetch.ts` (the React hook; imports the `.mjs`)
- Create test: `web/tests/useLiveRefetch.test.mjs` (imports `../lib/useLiveRefetch.mjs`)

**Interfaces:**
- Produces: `useLiveRefetch(path: string | null, onSignal: () => void, opts?: {debounceMs?: number}): {lastEventAt: number | null; connected: boolean}`. Opens `subscribeSSE(path, handlers)` when path non-null; on each event, updates `lastEventAt=Date.now()` and schedules a single debounced `onSignal` (default 600ms). Cleans up subscription + timer on unmount/path change.
- Consumes: `subscribeSSE(path, handlers)` from `web/lib/sse.ts` (handlers: inspect its `SSEHandlers` type — use `onEvent`/`onError`/`onOpen` as defined there).
- Produces (pure, exported for test): `debounceSignal(fn, ms)` returning `{trigger, cancel}`; `livenessLabel(lastEventAt: number | null, now: number): string` → e.g. `"vừa xong"`, `"đứng im 12s"`, `"—"` when null.

- [ ] **Step 1: Write failing test** `useLiveRefetch.test.mjs`: (a) `debounceSignal` — 5 rapid `trigger()` within window → `fn` called once; after `ms` passes a later `trigger` fires again. (b) `livenessLabel(null, now)==="—"`; `livenessLabel(now-12000, now)` contains `"12"`; fresh (<2s) → "vừa xong".
- [ ] **Step 2: Run test, verify fail.** `cd web && node --test lib/useLiveRefetch.test.mjs`. Expected: FAIL (functions undefined).
- [ ] **Step 3: Implement** the pure helpers + the React hook in `useLiveRefetch.ts`. Hook uses `useEffect` keyed on `path`, `useRef` for timer, `useState` for `lastEventAt`/`connected`. Read `web/lib/sse.ts` `subscribeSSE` + `SSEHandlers` first for exact handler names and the returned subscription's close method.
- [ ] **Step 4: Run test, verify pass.** Expected: PASS. Run typecheck.
- [ ] **Step 5: Commit.** `feat(web): useLiveRefetch hook (SSE signal → debounced refetch + liveness)`

---

### Task 3: Live progress panel in CampaignChat

**Files:**
- Create: `web/lib/liveProgress.mjs` (pure: `workerLines`)
- Create: `web/components/LiveProgressPanel.tsx` (imports the `.mjs`)
- Modify: `web/components/CampaignChat.tsx` (mount panel + wire `useLiveRefetch` to `refresh`)
- Create test: `web/tests/liveProgress.test.mjs`

**Interfaces:**
- Consumes: `useLiveRefetch` (T2), `apiPaths.campaignEvents(id)`, existing `refresh`/`tick` in CampaignChat, `listRunWorkers`/`listCampaignCoverage` (api.ts), `CoveragePanel`.
- Produces (pure, exported for test): `workerLines(workers): {role: string; label: string; status: string}[]` → one coarse line per active worker: `"{role}: {tool} @ {target}"` from the worker's latest node/tool/target; idle/stopped labeled plainly. NO LLM text.

- [ ] **Step 1: Write failing test** `liveProgress.test.mjs`: `workerLines` maps a fake worker list (role, latest tool, target, status) to one line each; a worker with no tool yet → `"{role}: đang chuẩn bị"`; omits any transcript/content field even if present on input.
- [ ] **Step 2: Run test, verify fail.**
- [ ] **Step 3: Implement** `workerLines` + `LiveProgressPanel` (renders: liveness badge from `useLiveRefetch.lastEventAt` via `livenessLabel`, worker lines, `<CoveragePanel/>`). Panel takes `engagementId` + the live `{lastEventAt, connected}`.
- [ ] **Step 4: Wire into CampaignChat:** call `useLiveRefetch(selectedId ? apiPaths.campaignEvents(selectedId) : null, refresh)`; render `<LiveProgressPanel/>` in the concierge view. Reuse the existing `refresh`/`tick` — do not add a second refetch path.
- [ ] **Step 5: Run test + typecheck, verify pass.**
- [ ] **Step 6: Commit.** `feat(web): live progress panel (coarse worker lines + coverage + liveness)`

---

### Task 4: Two-column layout + live graph

**Files:**
- Modify: `web/components/CampaignChat.tsx` (2-col: chat/concierge left, graph+progress right)
- Reuse: `web/components/EngagementAttackGraph.tsx` (already tints nodes by worst finding, click→finding link)

**Interfaces:**
- Consumes: `EngagementAttackGraph` (needs `runs: Run[]` — source from campaign detail's runs; if detail lacks runs, fetch via `listRunsByEngagement`/existing api). Node→finding link must open NEW TAB (`target="_blank"` / `rel="noopener"`).

- [ ] **Step 1:** Restructure CampaignChat concierge render into a responsive 2-column grid (chat left, right column = `<EngagementAttackGraph/>` over `<LiveProgressPanel/>`). Keep single-column stack on narrow width.
- [ ] **Step 2:** Ensure graph refetches on live signal (it reads `runs`; refetch runs in the same `refresh`/`tick` already driving detail). Confirm node→finding uses a new tab; if `EngagementAttackGraph`'s `Link` opens same tab, pass/adjust to open new tab.
- [ ] **Step 3:** Empty state — zero runs/findings shows the component's EmptyState, not an error.
- [ ] **Step 4: Verify** `npm run typecheck` + manual: load `/`, pick a campaign, graph + progress render right, chat left.
- [ ] **Step 5: Commit.** `feat(web): 2-column chat + live graph layout`

---

### Task 5: Safety brakes

**Files:**
- Modify: `web/components/CampaignChat.tsx` (Stop button + gate)
- Reuse: `web/components/ScopePolicyPanel.tsx` (scope/rate/budget + env), `stopRun`/`pauseRun` (api.ts)

**Interfaces:**
- Consumes: `stopRun(runId)`, the campaign's active run id (from detail/runs), engagement status + environment (lab/production) from detail.

- [ ] **Step 1: Write failing test** (`web/tests/safetyGate.test.mjs`, imports `../lib/safetyGate.mjs`): `canRunActions(engagement)` → false when `status !== 'active'`; `isLab(engagement)` → `engagement.environment === 'lab'`.
- [ ] **Step 2: Run test, verify fail.**
- [ ] **Step 3: Implement** `canRunActions`/`isLab` helpers; add a prominent **Stop** button (calls `stopRun` on the active run, confirm dialog) visible while a run is active; show env (lab/production) + scope/rate summary by surfacing the existing `ScopePolicyPanel` (or a compact read-only summary of it) in the Advanced area or a collapsible. Disable start/retest/rescan/stop when `!canRunActions`.
- [ ] **Step 4:** Tor note — Tor egress is backend fail-closed already; UI only shows env (lab skips Tor). No Tor toggle logic in UI beyond showing environment. (`ponytail:` backend owns Tor; UI display-only.)
- [ ] **Step 5: Run test + typecheck, verify pass.**
- [ ] **Step 6: Commit.** `feat(web): safety brakes — stop button + action gate + env/scope summary`

---

### Task 6: Advanced menu (hide ops pages)

**Files:**
- Modify: `web/components/Sidebar.tsx`

**Interfaces:** nav-only change.

- [ ] **Step 1:** Read `Sidebar.tsx` nav structure. Top-level nav keeps the chat-first entries (home/Chat, and whatever is the campaign/graph entry). Group the operational entries (runs, workers, findings, topology, reports, settings/policy as applicable) under a collapsible **"Nâng cao" (Advanced)** section, collapsed by default.
- [ ] **Step 2:** Keep all routes working (just reorganize nav, don't delete pages).
- [ ] **Step 3: Verify** typecheck + manual: sidebar shows Chat up top, Advanced collapses the rest.
- [ ] **Step 4: Commit.** `feat(web): Advanced menu groups operational pages`

---

### Task 7: Finding review — Retest/Rescan buttons + plain writeup + export

**Files:**
- Modify: finding detail component (find via `FindingsClient.tsx`/`FindingDetail`; the node-click target page) + campaign view for Rescan.
- Reuse: `retestFinding`/`rescanCampaign` (T1), existing report export (`GET /api/v1/engagements/{id}/report/export` + any existing export button).

**Interfaces:** Consumes T1 client fns + existing finding detail data (PoC script, writeup).

- [ ] **Step 1:** On finding detail: ensure the short PoC script + plain-language writeup render (reuse existing fields). Add a **Retest** button → `retestFinding(id)`; show result: `pending ? "chờ duyệt" : "đã chạy lại"`; on 422 show the backend message (`retest_no_poc`/`retest_poc_not_http`/`retest_no_target`) in plain Vietnamese.
- [ ] **Step 2:** On campaign/concierge view: add **Scan lại** button → `rescanCampaign(engagementId)`; on 409 `rescan_no_prior_run` show "chưa có lượt chạy nào để quét lại". Refetch after success.
- [ ] **Step 3:** Export — wire/confirm the existing **Export PDF/report** button points at the engagement report export; if a button already exists, leave it; if not, add one calling the export path. (`ponytail:` don't rebuild export, reuse backend.)
- [ ] **Step 4:** Error handling — buttons disabled while in-flight; errors shown, no crash.
- [ ] **Step 5: Verify** typecheck + manual: Retest fires, Rescan fires, errors surface.
- [ ] **Step 6: Commit.** `feat(web): finding review — retest/rescan buttons + plain writeup + export`

---

## Notes for executor

- Order matters: T1→T2→T3→T4 build on each other; T5/T6/T7 are more independent.
- **Test convention (pre-flight ruling):** Node tests live in `web/tests/<name>.test.mjs` and run via `cd web && node --test tests/<name>.test.mjs`; they import pure logic from `../lib/*.mjs`. React `.tsx` cannot be imported by `node --test`, so **every testable pure helper lives in a `.mjs` file** (e.g. `web/lib/useLiveRefetch.mjs` for `debounceSignal`/`livenessLabel`, `web/lib/liveProgress.mjs` for `workerLines`, `web/lib/safetyGate.mjs` for `canRunActions`/`isLab`); the `.tsx` hook/component imports from the `.mjs`. Mirror the existing `sse-core.mjs` (pure) / `sse.ts` (React) split.
- **Typecheck:** `cd web && npx tsc --noEmit` (no `typecheck` npm script exists). Each task ends green on that + its Node test.
- **Engagement env field** is `environment?: 'lab' | 'production'` (`web/lib/types.ts`).
- **SSEHandlers** (`web/lib/sse.ts`): `onEvent(data: string, id?: string)`, optional `onOpen`/`onError`/`onReconnect`; subscription has `.close()`.
- Frontend tasks are not cyber-sensitive; dispatch subagents. If a subagent is blocked by a safeguard, the controller implements that task natively inline (per operator instruction).

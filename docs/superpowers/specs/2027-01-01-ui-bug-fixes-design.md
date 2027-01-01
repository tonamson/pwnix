# Design — Pwnix UI bug fixes (Juice Shop QA pass)

Bug report + fix spec from a Playwright QA pass of the dev UI at `http://localhost:3100/`, driving the primary flow "create a pentest project by chat" against the OWASP Juice Shop lab (`http://127.0.0.1:3000`). All bugs are in the CURRENT main codebase (not the in-flight map-UI branch). Evidence captured live (network log, console, backend container logs).

## Program roadmap (owner-stated end goal)
1. Finish map-UI SDD (11 tasks) + fix all 9 UI bugs (B1-B9).
2. Then a deep Playwright UI/UX audit: every button/control actually reachable + clickable, no dead controls, no broken interactions (buttons that render but do nothing, flows that dead-end).
3. Then the real mission: run an actual pentest against the Juice Shop lab (http://127.0.0.1:3000) end to end, to evaluate agent depth + planner/worker/supervisor coordination + tool-call coverage.

## Intent
The create-project-by-chat onboarding is the first thing a user touches. This pass found it does not complete in the current environment, plus several cross-cutting UI defects. This doc lists every bug with evidence and proposes a fix approach; the two HIGH items need root-cause before a blind fix.

## Bugs found (most severe first)

### B1 [HIGH] Supervisor chat reply never arrives — onboarding flow dead-ends
- Repro: home `/` → type a brief → "Create project & chat". Project is created (`POST /api/v1/campaigns` 201), the user message is accepted (`POST /api/v1/supervisor/threads/{tid}/messages` 202), but no assistant reply ever renders. After ~60s the UI shows "Live updates error: Supervisor is taking longer than expected. The reply will appear here when it is ready." Observed 90s+ with no reply.
- The "Send" box is left DISABLED after the timeout -> no retry, no recovery. Dead-end.
- Backend `rtd` logs over the whole window show ONLY the client poll GETs — no provider call, no supervisor processing, no error. The job was accepted but never produced a reply.
- Likely downstream of B2 (worker unhealthy). Needs root-cause (is the supervisor reply generated in rtd or dispatched to rtw? why no provider call logged?).

### B2 [LOW, was HIGH] `rtw` unhealthy in dev — by design, should degrade gracefully (NOT a blocker, does NOT cause B1)
- `docker ps`: `pwnix-rtw-1 Up (unhealthy)`; startup `ERROR build atomic experiment runner ... lstat /opt/pwnix-atomic: no such file or directory`.
- ROOT CAUSE (confirmed): the atomic-red-team catalog is baked ONLY into the PROD rtw image (`docker/pwnixw.Dockerfile` COPYs it + a build-time `test -f /opt/pwnix-atomic/atomics/T1016/T1016.yaml`). DEV rtw runs the `docker/dev/Dockerfile.gowatch` image, which does NOT contain it — `compose.dev.yaml:12` literally notes "Worker atomic-red-team assets are baked only into the prod rtw image". So the missing catalog in dev is EXPECTED; only emulation/atomic features are unavailable in dev.
- The defect is cosmetic: rtw logs an ERROR and reports UNHEALTHY instead of degrading gracefully (log INFO "atomic catalog absent — emulation disabled in dev", stay healthy). It does NOT block the supervisor reply (B1) — B1 is independent.
- Fix: when the atomic catalog is absent AND we are in a dev/non-prod build, log at INFO and do not fail the experiment-runner build / health check; keep atomic features disabled. Do not change prod behavior (prod must still require the catalog).

### B3 [MED] Polling storm instead of SSE-driven refetch
- After project open, the client polls `GET .../supervisor/threads/{tid}/messages`, `GET .../runs?engagement_id=`, and `GET .../approvals?status=pending&engagement_id=` every ~3s indefinitely — dozens of identical requests — even though the SSE endpoints `.../threads/{tid}/events` and `.../threads/{tid}/stream` return 200.
- Violates the project's own "realtime = signal, not state; SSE -> debounce -> refetch" constraint. Wasteful, scales badly with open tabs. Root-cause: the SSE stream is connected but not driving the refetch (so the client falls back to a fixed-interval poll), or a poll was left in unconditionally.

### B4 [MED] Dead endpoint: `GET /api/v1/engagements/{id}/assistant-thread` -> 404
- On every project open the UI fetches `assistant-thread` and gets 404, while the sibling `GET .../engagements/{id}/threads` returns 200. A renamed/removed endpoint still called by the web — console error each open, and any behavior keyed on that response silently degrades.

### B5 [MED] Mixed EN/VI on the English locale
- On `/en`, many strings render in Vietnamese: "không có lượt chạy", "Scan lại", "Xuất báo cáo", "Tiến độ", "Chưa có worker nào chạy". Breaks EN/VI parity (hardcoded VI or missing EN keys). Project constraint is EN/VI parity, no dashes.

### B6 [LOW] Terminology inconsistency: Project vs Engagement vs Campaign
- The same object is labeled three ways: sidebar "Projects" -> `/engagements`, breadcrumb "Engagements", "All projects" -> `/campaigns`. Confusing; pick one user-facing noun ("Project") and map the rest to it in copy.

### B7 [LOW] Expected 403 on `/api/v1/auth/bootstrap` logged as a console error (x2 per load)
- The cross-origin dev split (3100 vs 8787) makes bootstrap 403 by design (DNS-rebind defense — do NOT weaken it). But it surfaces as a red console error on every load, masking real errors. Swallow/annotate it in the dev token path so the console stays clean.

### B8 [LOW] "Send" stuck disabled after reply timeout (sub-issue of B1)
- Distinct UX gap: once the reply times out, the composer stays disabled with no retry/resend affordance. Even if B1's root cause is latency, the UI must let the user recover.

### B9 [MED] A read creates server state — `campaignEvents` ensures a draft campaign_states row
- Opening the engagement detail view (and, after the map-UI list change, merely viewing the Projects list for up to 3 active rows) hits `GET /campaigns/{id}/events` -> `loadCampaignTarget` -> `ensureCampaignState`, which INSERTS a draft `campaign_states` row when none exists. No event is appended. A GET should be side-effect free.
- Fix: `campaignEvents` should only verify the engagement exists, not ensure/insert state. (Found via the map-UI project-list review; pre-existing behavior, surfaced more widely by the list.)

## Fix approach (proposed)

- **B1 + B2 together, root-cause first (systematic-debugging):** instrument the supervisor-message path (rtd handler -> job dispatch -> provider call) and the rtw atomic-catalog load. Confirm whether B2 causes B1. Fix the atomic-catalog provisioning (build COPY or compose mount) so rtw is healthy; fix whatever drops the supervisor job. Add a health signal the UI can show instead of an indefinite spinner. This is its own investigation — NOT a blind code edit.
- **B3:** make the SSE stream drive the refetch and remove the fixed-interval fallback poll (or gate it to only when SSE is disconnected). Frontend, plus verify the stream emits the expected events.
- **B4:** delete the dead `assistant-thread` fetch or repoint it to `/threads`. Frontend (and confirm no backend route regressed).
- **B5:** add the missing EN keys / replace hardcoded VI; add a parity check (keys present in both locales).
- **B6:** settle one user-facing noun; sweep copy. Pure i18n/copy.
- **B7:** swallow the known bootstrap 403 in the dev token bootstrap path.
- **B8:** re-enable the composer + add a "resend" on reply timeout.

## Scope / sequencing note
B1/B2 are a backend+infra investigation (own workstream, needs the stack). B3-B8 are mostly frontend/i18n and can be a separate quick-fix plan. These are independent of the in-flight pentest-map UI work.

## Not verified / out of scope here
- Whether B1 is purely B2, purely provider latency, or a third cause — needs the instrumented root-cause pass.
- Deeper pages (Settings, Approvals, Reports) beyond a smoke check.
- Mobile / desktop / network (owner excluded).

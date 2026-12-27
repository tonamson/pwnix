# Pwnix — Completion Goal Prompt

Paste the block below as a goal/prompt to drive the project to completion. It is an
orchestration driver: it works the master roadmap in order, one plan (then one task)
at a time, with gates and reviews, and keeps the roadmap honest.

Keep the deferred items deferred unless told otherwise. Never fake pass counts.

## CURRENT STATUS (M12 update 2026-12-27 UTC)

- **M12 15/15 COMPLETE (2026-12-27):** Tasks 1–15 executed/merged on `main`; guide `docs/guides/autonomous-apt-l4-l5.md`, runbook `docs/runbooks/autonomous-apt-l4-l5.md`, acceptance `docs/superpowers/reports/2026-12-25-pwnix-m12-l4-l5-acceptance.md`. Remaining broader roadmap items outside M12: OWASP Phase 2 (12), UI/UX overhaul (13, Tasks 1–13 done with reviewer key blocker recorded), M10 truthful skips, and full ci/race evidence. **V5 cryptoimpact verified complete/reconciled 2026-12-27** (`internal/impactproof`/`internal/cryptoproof`/`internal/cryptotools` canonical; additive `internal/cryptoimpact` facade; see `docs/superpowers/reports/2026-12-27-pwnix-v5-cryptoimpact-reconciliation.md`).

- **M12 Task 14 DONE:** implant/autocampaign/engine M12 E2E tests, env-gated live-smoke hooks with truthful SKIP, `scripts/m12-live-smoke.sh` explicit SKIP/syntax check, race default package set extended with M12 packages; focused tests RC=0, bash -n OK. Task 15 docs/acceptance remains.

- **M12 Task 13 DONE:** authenticated M12 APIs (`internal/api/m12.go`), telemetry bridge (`internal/telemetrybridge`), report M12 section/Navigator (`internal/report/m12.go`), notify M12 events, operator-only/U6 route matrices, web `implants` + `autonomous-apt` pages/clients with EN/VI messages + node test; Go focused tests RC=0; Docker web `npm test` 402 pass and `npm run build` RC=0. Tasks 14–15 remain.

- **M12 Task 12 DONE:** custom payload/stager builder (`internal/payload`) deterministic profiles/encoders/obfuscation, sealed config + stager fake-C2 handshake, artifact/event metadata, pinned `docker/payload-builder.Dockerfile` + sandbox image registry/context/hardening pins; Docker build RC=0; focused `go test ./internal/payload ./internal/implant ./internal/sandbox ./internal/hardening -count=1` RC=0. Tasks 13–15 remain.

- **M12 Task 11 DONE:** L5 exploit/PoC synthesis and verification (`internal/exploitgen`) with mitigation detection/strategy templates, bounded sandbox reliability attempts, artifacts/hashes/attempt rows, review-queue journal fallback, no-host-exec scan + `apt_exploitgen` engine job wiring; focused `go test ./internal/exploitgen ./internal/vulnresearch ./internal/research -count=1` RC=0. Tasks 12–15 remain.

- **M12 Task 10 DONE:** L5 autonomous vulnerability research orchestrator (`internal/vulnresearch`) with durable state/resume, sink analysis, harness synthesis (5 U5 engines), fake-sandbox fuzz/minimize loop, crash dedup/classification, hypotheses, candidate handoff, budgets/timeout/cancel, redaction/events + `apt_vulnresearch` engine job wiring; focused `go test ./internal/vulnresearch ./internal/research -count=1` RC=0. Tasks 11–15 remain.

- **M12 Task 9 DONE:** L4/L5 agent roles/skills (`apt_operator`, `exploit_researcher`, `autonomous_supervisor`), planner/worker/tool-matrix role wiring, M12 `stealth_action` gated internal tool registration with fail-closed M12 service/profile resolver, policy/toolcatalog M12 pack validation; focused `go test ./internal/agents ./internal/engine ./internal/toolcatalog ./internal/toolexec -count=1` RC=0. Tasks 10–15 remain.

- **M12 Task 8 DONE:** autonomous APT campaign engine (`internal/autocampaign`: confirmed profile, persistent plan/act/verify/replan loop, auto-approval/two-key, budgets, crash resume, kill switch/pause, no-progress stall, audit) + engine queue job wiring (`internal/engine/autocampaign_job.go`), additive `chaingraph.VerifiedProgressHash` and `campaign` profile hooks; focused `go test ./internal/autocampaign ./internal/campaign ./internal/chaingraph ./internal/engine -count=1` RC=0. Tasks 9–15 remain.

- **M12 Task 7 DONE:** defense-evasion/stealth action pack (`internal/stealth`) + M12 stealth_action tool metadata/executor (`internal/stealthtools` additive to M9 defense_impairment); focused `go test ./internal/stealth ./internal/stealthtools ./internal/emulation -count=1` RC=0. Tasks 8–15 remain.


- **M12 Task 6 DONE:** stealth real-exfil transports (HTTP/DNS/SMB/C2) + destination profile + pacing/padding/order/retry/resume (`internal/exfil`); focused `go test ./internal/exfil ./internal/exfittools -count=1` RC=0. Tasks 7–15 remain.


- **M12 Task 5 DONE:** real data collection + encrypted staging/chunk manifests (`internal/exfil`), vault sealed job keys (`internal/vault/exfilkeys.go`), collection M12 real-path policy (`internal/collection/m12_real.go`), store exfil job/chunk progress; focused `go test ./internal/exfil ./internal/collection ./internal/vault -count=1` RC=0. Tasks 6–15 remain.


- **M12 Task 4 DONE:** cross-platform persistence modules/self-heal (`internal/persistence`) + attack cleanup adapter (`internal/attack/m12_persistence.go`) + durable store persistence records; focused `go test ./internal/persistence ./internal/implant ./internal/attack -count=1` RC=0. Tasks 5–15 remain.


- **M12 Task 3 DONE:** Tor-only C2 relay/listener/session registry/dispatcher/fallback (`internal/c2relay`); focused `go test ./internal/implant ./internal/c2relay -count=1` and `go vet` RC=0. Tasks 4–15 remain.


- **M12 Task 2 DONE:** persistent implant agent core + secure protocol (`internal/implant`), pinned multi-platform builder Dockerfile/agent/sandbox registry (`internal/sandbox/implantbuilder.go`), hardening pin manifest entry; focused `go test ./internal/implant ./internal/sandbox -run ...` and `go test ./internal/hardening` RC=0. Tasks 3–15 remain.


- **M12 L4/L5 Autonomous APT Task 1 DONE:** domain profile/budget validation (`internal/domain/aptl4l5.go`), policy pack/classes/approval mapping + auto-approval rules (`internal/policy/policy_m12.go`), migration `00033_m12_apt_l4l5.sql` (12 tables, Up/Down/CHECK/FK), store CRUD (`internal/store/m12.go`), attcoverage M12 names. Verified targeted `go test ./internal/domain ./internal/policy ./internal/store ./internal/attcoverage -count=1` RC=0. Tasks 2–15 remain.

## CURRENT STATUS (updated 2026-12-25 UTC)

- **Baseline: 231 / 299 done — 68 remaining.** Combined scope with addenda A1–A8 + H1–H10: **317 total / 249 done / 68 remaining**.
- **Completed phases:** M6 13/13, M7 12/12, V2 U1 16/16, U7 9/9, U2 15/15, D1b 12/12, V3 13/13, V4 16/16, V5 14/14, U3 13/13, U4 11/11, U5 13/13, U8 9/9, H1–H10 10/10, A1–A8 8/8, and **U6 Hardening/Certification 12/12 COMPLETE** (main `ce3994a`; evidence `docs/superpowers/reports/2026-12-24-pwnix-v2-u6-certification.md`; checklist `docs/guides/certification.md`).
- **U6 sign-off limit / residual blocker:** mandatory Tor-only Internet target egress is **not implemented** (audit `docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`); U6 sign-off is limited to private/internal lab and fixture use until M11 remediation + re-certification. No production/Internet-target Tor compliance claim.
- **Remaining baseline (68):** Production Hardening 0 — COMPLETE (PH 14/14), M8 0 — COMPLETE (14/14; acceptance report `docs/superpowers/reports/2026-12-25-pwnix-m8-recon-acceptance.md`), M9 12 (T1–T3 DONE; T4–T13 + T14 + T15 assigned to CLAUDE by operator override), M10 17, M11 14 (includes implementing fail-closed Tor-only egress per policy/audit), OWASP Phase 2 12, UI/UX 13.
- **Execution order from here:** Production Hardening → M8 → M9 → M10 → M11 (Tor-only egress wiring + re-certification) → OWASP Phase 2 → UI/UX.
- **Parallelization/model directive:** run 2–3 independent tasks per wave when file scopes are disjoint; serialize Docker lock, migrations, shared hot files, review/merge. OpenCode Go weekly limit reached — subagents use `fpt-ai/DeepSeek-V4.1-Flash-1214#high`.
- **Migrations:** latest applied on main `00030_v2_notifications_chains.sql`; next free `00031` (always re-check `ls internal/store/migrations`; U6 added none).
- **Agent handoff prompts:** Claude CLI `docs/superpowers/prompts/claude-cli-handoff-prompt.md`; DeepSeek OpenCode `docs/superpowers/prompts/deepseek-handoff-prompt.md` (dependency-safe wave queue, push main + update goal per task, audit/takeover fallback).
- **M8 ASSESSMENT / SPLIT (2026-12-25 operator clarified):** Claude supports non-offensive coding-harness/repo work only; DeepSeek owns all recon/scan/OSINT/attack/exploit/Tor/egress tests and implementation.
  - Claude M8 tasks: T5 planner/worker spec sync, T8 OSINT settings UI, T10 race harness runner, T13 recon docs. M8 T11 Docker CI already DONE by Claude.
  - DeepSeek M8 tasks: T1 recon foundation/contract gate, T2 pinned recon images/templates, T3/T4 web recon tool manifests/builders/parsers/scope, T6 OSINT providers, T7 osint_lookup tool, T9 integration/security/e2e/guarded lab smoke, T12 recon eval harness, T14 final acceptance/eval/closeout.
  - M9 T14 + M10 T17 docs, OWASP T10–T12 UI/report/cleanup, UI/UX T1–T13 are Claude; all M9/M10 offensive tasks, M11 T1–T14 and OWASP T1–T9 are DeepSeek.
- **HANDOFF STATE (2026-12-25, OPERATOR OVERRIDE — ALL REMAINING WORK ASSIGNED TO CLAUDE):** `last_owner=DEEPSEEK`; `wave_done=W6`; `W7 partial: M9 T1–T3 DONE`; M8 COMPLETE 14/14; M9 T1 DONE (`8bed93b`/`e8b3c9c`), T2 DONE (`3aa340b`/`c678586`), T3 DONE (`5cd0e26`/`ba899d5`; full main gate 107 ok/0 fail); `DEEPSEEK_TAKEOVER: task=M8 T5 reason=embedded planner skill still advertised stale cve_bin_scan (partial T5 claim inaccurate) commit=db43096`; `blocked=none`; **operator override 2026-12-25: Claude takes over ALL remaining tasks including the remaining [D] offensive waves so the work can run on Claude cloud and free the local machine; DeepSeek stops here**; `next_owner=CLAUDE`; `next_wave=W7`; `next_tasks=M9 T4–T15, M10 T1–T17, M11 T1–T14, OWASP Phase 2 T1–T12, UI/UX Overhaul T1–T13 (all remaining baseline 68 tasks; combined 317/249/68)`; `CLAUDE_REMAINING_PROGRESS=4/22`; `claude_blocked=none`; `baseline=231/299 (68 remaining)`; `combined=317/249 (68 remaining)`.

---

```
GOAL: Drive Pwnix to completion by executing the remaining roadmap, one plan at a
time, in order, with real gates and honest status — never claim work that did not run.

SOURCE OF TRUTH
- Master roadmap: docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md
  (see its "RECONCILE (2026-12-20)" note for what is already merged).
  Execution order (skip/reconcile what is already merged on main):
  V3 (reconcile only — code merged) → V4 → V5 → U3 → U4 → U5 → U8 →
  TOOLCALL COVERAGE ADDENDUM (H1–H10) → AUTONOMOUS-MAX ADDENDUM (A1–A8) → U6 →
  Production Hardening → M8 → M9 → M10 → M11 → OWASP Top 10 Validation Lab Phase 2 →
  UI/UX Clean & Clear Overhaul.
- Each item names its own plan file under docs/superpowers/plans/. Read that plan and
  its spec/addendum before touching code. Follow the plan's own task list and gates.

ALREADY MERGED (do NOT redo; reconcile status only):
- Rebrand → Pwnix complete: Go module `pwnix`; binaries `pwnixd/pwnixw/pwnixguard/
  pwnixnet/pwnixexport/pwnixval/pwnixlabmap/pwnix-fetch`; scripts `pwnix-*.sh`; env vars
  `PWNIX_*` with legacy `RT_*` fallback (internal/envx); internal image tags `pwnix-*`;
  compose project `pwnix`, network prefix `pwnix-`, labels `org.pwnix.*`. KEPT on purpose:
  in-cluster service DNS (rtguard, rtnet, dind, service names rtd/rtw), tool-wrapper
  filenames (docker/*/rt-*), program-internal id strings, GitHub repo + local dir path.
  Plan snippets already use the new names — if one still shows an old name, use the new one.
- Chat training capture & feedback: migrations 00022/00023 applied. AI training capture is
  now ALWAYS-ON (default full, UI toggle removed); operators may still lower it to off/metadata
  via env PWNIX_TRACE_CAPTURE or the settings API. Redaction safety floor (vault.Redactor,
  trajectory.SanitizeForCapture) unchanged — never weaken. Global assistant chat history is
  paginated (cursor: limit+before / next_before).
- Simple campaign form + test_type: migration 00024 applied (engagements.test_type
  blackbox|whitebox + source_ref). Create form asks "what to test": blackbox target (auto scope
  rule) or whitebox source_ref (git URL/path); advanced fields collapsed. AI tool
  propose_create_engagement carries test_type/source_ref. Latest migration on main is now
  00024 was the historical snapshot; current migration list includes 00029_v2_u5_research.sql (U5 Task 1) and next free at planning is 00030 — always re-check `ls internal/store/migrations` at execution and assign the next free number; never edit applied ones.
- Settings end-user simplification: rate-limits/cve-research/cloud/lab pages lead with
  plain-language defaults; low-level knobs moved behind Advanced <details>. No capability removed.
- Brand loading effects + skeletons: shared ui/Spinner + ui/Skeleton primitives on brand tokens.
- V3 Campaign Concierge: code merged (migration 00020, internal/campaign/*). Reconcile its
  13 tasks against reviewer evidence and the roadmap counts before marking CLOSED.

PARTIALLY DONE (finish the rest, don't restart):
- D1b CVE auto-research/verification (plan 2026-12-20-cve-auto-research-verification.md):
  Task 1 merged (migration 00021, cveauto domain/store, commit 0d8ff12). Do Tasks 2+.
- UI/UX Overhaul: Dashboard §8.1 action-queue rewrite already landed (commit 142ce42);
  verify it against the plan's criteria and restyle in the plan's visual task, don't redo §8.1.

BEFORE STARTING ANY PLAN
1. Reconcile status first: for the next item, check what is ALREADY on main (git log,
   ls internal/..., migrations present) vs what the plan/roadmap claim. V3 in particular
   is largely merged (migration 00020, internal/campaign/*) while its plan boxes are
   unchecked — update the plan checkboxes and roadmap counts to match reality before
   doing new work. Do not re-implement merged work.
2. Confirm the baseline: Go module is `pwnix` (imports pwnix/internal/...). If a plan
   snippet still says rtresearch, treat it as pwnix.

INVARIANTS (apply to every task)
- Migrations: latest applied on main is `00030_v2_notifications_chains.sql`; next free is `00031` (re-check `ls internal/store/migrations` at execution; never edit an already-applied migration, keep goose Up/Down, respect internal/store/migrations_guard_test.go, only one agent allocates a number at a time).
- Canonical storage is English (docs/superpowers/specs/2026-12-19-pwnix-english-canonical-
  storage-policy.md): persist canonical content in English only; render Vietnamese on
  demand. UI message strings stay bilingual with en/vi key parity (web/tests/i18n.test.mjs).
- Naming is already Pwnix (item 16 DONE). Use `pwnix`/`PWNIX_*` names: binaries `pwnix*`,
  scripts `pwnix-*.sh`, env `PWNIX_*` (via internal/envx, which still honors legacy `RT_*`).
  Do NOT reintroduce `rt-research`/`RT_*`/`rtd`-style names. Leave the intentionally-kept
  identifiers alone (service DNS rtguard/rtnet/dind, tool-wrapper filenames, program-internal
  id strings, repo/dir path) unless a task is explicitly that deeper rename.
- Security tooling is authorized lab/pentest work; keep the existing safety gates
  (approval/risk policy, scope checks, fail-closed, redaction) — never weaken them.
- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`. Code audit (2026-12-24, main@481cfb5): `docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md` — no Tor implementation yet; fail closed `tor_unavailable` on all Internet-target paths until Tor wiring.

RUN IT THE SUPERPOWERS WAY: start by invoking superpowers:using-superpowers, then drive
each plan with superpowers:subagent-driven-development (fan out independent tasks to
subagents) — fall back to superpowers:executing-plans only for a plan whose tasks are not
parallelizable. Use superpowers:using-git-worktrees for isolation, test-driven-development
per task, and requesting-code-review before every merge. Each plan file also names its own
REQUIRED sub-skill — honor it.

PER-TASK LOOP (superpowers:subagent-driven-development + test-driven-development)
1. Work in an isolated git worktree branched from latest main.
2. Write the failing test first, then the minimum code to pass it (the plan usually
   specifies the test and expected-FAIL step).
3. Gates must pass from repo root: `go build ./... && go vet ./... &&
   test -z "$(gofmt -l .)" && git diff --check && go test -count=1 ./...`; from web/:
   `npm test && npm run build` (and `npx tsc --noEmit -p .`; the only tolerated
   pre-existing tsc error is e2e/v2-pages.spec.ts:466 — delete web/tsconfig.tsbuildinfo
   if created). Run `go test -race` only if a gotool-race service exists, else record
   `RACE_SKIP`.
4. Request an independent code review (superpowers:requesting-code-review). Fix real
   findings. Only then commit with a conventional message. Do NOT merge unreviewed.
5. Rebase onto latest main before merge; if the branch predates the module rename,
   run `perl -pi -e 's#rtresearch/(internal|cmd)/#pwnix/$1/#g' $(git grep -l rtresearch/ -- '*.go')`
   and set `module pwnix` in go.mod.
6. Merge to main, push, then update the plan's checkboxes and the roadmap counts/status
   with the real commit hashes. If a gate was skipped, record the skip truthfully — never
   invent a pass.

CADENCE & PARALLELISM (spawn agents in parallel wherever work is independent)
- Plans run in roadmap order, but DO NOT serialize blindly. Before starting an item,
  build a quick dependency map of its tasks and fan out:
  - INDEPENDENT = different files, no shared migration, no ordering dependency → spawn a
    separate background subagent per task, each in its own git worktree, running at once.
  - DEPENDENT = shares a migration number, edits the same hot file
    (internal/engine/jobs.go, internal/agents/supervisor.go, internal/agents/assistant.go,
    cmd/pwnixexport, internal/trajectory/capture.go, web/messages/*.json,
    web/components/GeneralClient.tsx), or needs another task's output → run in sequence.
  - Across plans: if the next plan's early tasks are fully independent of the current
    plan's unfinished tasks, start them in parallel too; only the final merge is ordered.
  Use superpowers:subagent-driven-development to orchestrate and superpowers:dispatching-parallel-agents
  to launch the wave. Give each agent a narrow scope, its own
  worktree, and the exact files it owns, so two agents never edit the same file. Each agent
  self-tests and requests its own review; the orchestrator merges them one at a time
  (rebase, resolve, gate, push) in a stable order.
- Only one agent at a time may: pick the next migration number, edit the roadmap counts,
  or edit a shared hot file. Hand those out like a lock.
- Right-size the fan-out (a few agents per wave, not dozens) and prefer worktree isolation
  so parallel branches don't collide.
- After each plan completes and is merged, re-read the roadmap, reconcile counts, and
  report: what merged (hashes), what ran in parallel, what gates passed/skipped, what is next.
- Stop and ask the operator before: any destructive data/volume action (e.g. renaming the
  compose project again, which orphans named volumes), the GitHub repo / local dir rename,
  or any real-world egress/purchase a plan marks as operator-only.

START: all prior phases through U6 are complete (see CURRENT STATUS at top). Continue with Production Hardening (Task 1 review/merge + Task 2+), then M8, M9, M10, M11 (implement mandatory Tor-only Internet target egress + re-certify U6), OWASP Phase 2, UI/UX Overhaul. Do not redo completed phases; use `fpt-ai/DeepSeek-V4.1-Flash-1214#high` for subagents.
```

---

## ADDENDUM (2026-12-22) — Autonomous Maximum-Damage Impact Goal

Add to the active goal (outside the 299-task baseline; track separately):

- **Plan:** `docs/superpowers/plans/2026-12-22-pwnix-autonomous-impact-maximization.md` (Tasks A1–A8 = 8 tasks COMPLETE, 8 done / 0 remaining (A1 `2929f17`, A2 `aaee30a`, A3 `27fe7a3`, A4 `c82dba0`, A5 `5e8f794`, A6 `ecf447e`, A7 `0da17f2`, A8 `402d64f`)). Tool-call coverage addendum `docs/superpowers/plans/2026-12-22-pwnix-harness-toolcall-coverage.md` (H1–H10 = 10 tasks COMPLETE, 10 done / 0 remaining; H1 `3e03eec`, H2 `711295e`, H3 `a1bacfc`, H4 `8de69d4`, H5 `463b4e4`, H6 `3788360`, H7 `ee4e68d`, H8 `2fd8c27`, H9 `631f660`, H10 `6583eea`) executes before A1–A8. Combined scope: **317 tracked tasks (299 baseline + 8 A + 10 H) / 222 done / 95 remaining**; ARTEX P2 separate.
- **Global mandatory Tor-only egress:** all Internet target/victim requests in every plan/task must use Tor proxy and fail closed on Tor loss; see `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.
- **Execution order:** insert **after U8 Tasks 1–9 and before U6/Production Hardening**: `... U5 → U8 (1–9) → H1–H10 → A1–A8 → U6 → Production Hardening → M8–M11 → OWASP Phase 2 → UI/UX`. H1–H10 implement ToolMatrix/filtered catalog/internal-tool gate adapter/single approval bridge/result protocol/evidence provenance/U3/U5/U8 tool coverage/operator-only matrix; A3 depends on H1/H5 ToolMatrix, A4 on H6 result/gate protocol; A1 may start once U8 Task 6 `chaingraph` contract lands; H task dependency matrix in the plan: H2 after U3 Task 12, H3 after U5 Task 11+Tasks4–12, H4 after U8 Tasks1–7, H8 after P2 Tasks1–6+operator approval, H1/H5 unblocked now. A1 depends on U8 Task 6 `internal/chaingraph`; A2 depends on A1+V3/V4/V5; A3 depends on A2+H1+H5 ToolMatrix+registries; A4–A6 depend on A1–A3+U5 Task 11 verification policy+U8 Task 5+V5 impactproof; A7–A8 after A4–A6. Addendum counts tracked separately from 299 baseline.
- **Canonical reuse (no duplicates):** extend U8 `internal/chaingraph` (single impact/attack graph + canonical state hash); reuse V3 `campaign.ImpactGoalLadder`/`ValidImpactGoal`/`CoverageService`/`ConvergenceAudit` + V4 `domain.ImpactGoalV4`/`RequireProof`/`platformGoalProofState`; consume V5 `impactproof` verified proof records (no re-verification/duplicate asset/transfer tables); `impactverify` is evaluation-only and delegates all verified transitions to `verify.Service`/U8 `verify.ChainService`/V5 verifier; Action Registry adapts existing registries incl. V4/V5 and consumes H5 ToolMatrix: operator-only = approvals/confirmations/destination/mainnet enablement/settings/waiver; existing V5 `crypto_sweep_execute` stays agent-callable approval-gated critical with PlannerSelectable=false; destructive/two-key PlannerSelectable=false.
- **Anti-hallucination invariants (no fake bugs):** candidate ≠ verified; LLM never verifies/approves; every finding/impact claim binds sealed evidence/artifact hashes and reproducible PoC/replay (use `evidence.ErrEvidenceHashMismatch`/`ErrEvidenceScopeRequired`/`ErrEvidencePurged` or explicit new `impactverify` sentinels); deterministic tool-output cross-check rejects wrong target/URL/file-line/exit/hash/engagement/forged artifact; required claim fields missing → reject (only optional narrative stripped); strict schema + cited graph/evidence IDs + registry-only actions; nonce-wrapped untrusted content; dedupe fingerprint includes `engagement_id`; no tx hash without broadcast, no receipt/balance from model text; honest capability skips; API/UI/report separate candidate vs verified.
- **Anti-loop invariants:** operator-confirmed fixed goal set (planner cannot create goals/subgoals); **campaign aggregate budget across all goals** (iterations/actions/time_box_minutes/tokens/caps/timeouts) fail-closed pause with `campaign_budget_exhausted`; progress resets ONLY on sealed-evidence-backed verified finding/chain upgrade/approved impact proof/new evidenced credential-access — candidate graph/claim additions and LLM proposals never reset; canonical state hash includes `engagement_id`+node/edge verified/evidence hashes, excludes volatile timestamps/random IDs, stable across restart; state-hash dedupe/retry cap; no-progress threshold → `campaign_stalled`; cycle/oscillation prune; U8 exact bounds (depth 2–5, ≤10 members, ≤20 candidates) + utility pruning; bounded advisory LLM calls (strict schema/cited IDs/registry/policy/max calls/aggregate cap/repeat reject); approval pauses/operator checkpoints/kill switch; stop/stall invokes cleanup orchestrator and refuses completion if cleanup pending; iteration ledger via existing events/run checkpoints (no new schema unless explicit approval); no secrets in traces/events.
- **U6/Production Hardening handoff:** A8 + U6 must include all durable addendum refs in U6 artifact-reference registry/schema audit (graph/ledger/plan/result/claim/evidence/verification/scorecard refs), metrics/SLOs, backup/restore/DR refs, ATEC/security scan, certification tests, docs/runbooks; any unmapped ref fails U6 audit.
- **Safety:** authorized scope/approval/caps/ATEC/cleanup/rollback unchanged; "maximum damage" means maximum verified evidenced impact, never uncontrolled destructive behavior or out-of-scope targets; ARTEX no code/deps.

### Tool-Call Coverage Addendum (2026-12-22, H1–H10)

- **Plan:** `docs/superpowers/plans/2026-12-22-pwnix-harness-toolcall-coverage.md` (H1–H10 = 10 tasks COMPLETE, 10 done / 0 remaining (H1 `3e03eec`, H2 `711295e`, H3 `a1bacfc`, H4 `8de69d4`, H5 `463b4e4`, H6 `3788360`, H7 `ee4e68d`, H8 `2fd8c27`, H9 `631f660`, H10 `6583eea`); outside 299 baseline).
- **Why:** current tool-call surface lacks filtered discovery, U3 session/service/pivot/cloud/cleanup action tools, U5 research tool registration, U8 chain tools, U4/V4/V5 coverage matrix/operator-only exclusions, uniform structured result/error envelope + worker duplicate-loop guard, uniform tool-result evidence/ATEC binding, operator-approved gated-bash rule-pack extension, and role tool guidance/coverage evaluation.
- **Invariants:** every tool call uses existing scope/policy/approval pause/caps/rate/L3/credential/ATEC/cleanup; declarative OperatorOnly/PlannerSelectable matrix (approvals/confirmations/destination registration/mainnet enablement/settings/waiver never agent-callable; existing V5 `crypto_sweep_execute` stays agent-callable approval-gated critical with PlannerSelectable=false); structured untrusted result envelope + nonce + bounded output/artifact refs; worker loop max turns/duplicate-call guard/retry classification/timeout; tool result artifact/evidence hash binding; no secrets/raw operator values; no migration by default; truthful unavailable/skips; no ARTEX code/deps.

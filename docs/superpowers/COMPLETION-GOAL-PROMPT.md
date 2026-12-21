# Pwnix — Completion Goal Prompt

Paste the block below as a goal/prompt to drive the project to completion. It is an
orchestration driver: it works the master roadmap in order, one plan (then one task)
at a time, with gates and reviews, and keeps the roadmap honest.

Keep the deferred items deferred unless told otherwise. Never fake pass counts.

---

```
GOAL: Drive Pwnix to completion by executing the remaining roadmap, one plan at a
time, in order, with real gates and honest status — never claim work that did not run.

SOURCE OF TRUTH
- Master roadmap: docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md
  (see its "RECONCILE (2026-12-20)" note for what is already merged).
  Execution order (skip/reconcile what is already merged on main):
  V3 (reconcile only — code merged) → V4 → V5 → U3 → U4 → U5 → U8 → U6 →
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
  00024 → the NEXT free number is 00025 (assign at execution; never edit applied ones).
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
- Migrations: latest applied on main is 00024 (engagement test_type); the NEXT free number is
  00025. Assign the next free number AT EXECUTION, never edit an already-applied
  migration, keep goose Up/Down, and respect internal/store/migrations_guard_test.go.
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

START: reconcile V3 against main (close its task/count status), then proceed in order to
the next unstarted work — D1b CVE auto-verify Tasks 2+, then V4, V5, U3, U4, U5, U8, U6,
Production Hardening, M8–M11, OWASP Phase 2, UI/UX Overhaul.
```

---

## ADDENDUM (2026-12-22) — Autonomous Maximum-Damage Impact Goal

Add to the active goal (outside the 299-task baseline; track separately):

- **Plan:** `docs/superpowers/plans/2026-12-22-pwnix-autonomous-impact-maximization.md` (Tasks A1–A8).
- **Objective:** evolve Pwnix from impact-proof harness to autonomous maximum-impact actor inside authorized scope: live impact/attack graph, explicit engagement impact goals, bounded goal planner + action registry (preconditions/effects/policy), execute/observe/re-plan, verified-only impact scorecard, evidence bundle + cleanup attestation.
- **Anti-hallucination invariants (no fake bugs):** candidate ≠ verified; LLM never verifies; every finding/impact claim must bind sealed evidence/artifact hashes and reproducible PoC/replay; claims cross-checked against deterministic tool output; strict schemas + cited graph/evidence IDs + actions only from registry; untrusted content nonce-wrapped; dedupe fingerprints; missing/mismatch/tampered evidence rejected fail-closed; no tx hash without broadcast, no receipt/balance from model text; honest capability skips; reports/UI separate candidate vs verified.
- **Anti-loop invariants:** bounded budget per goal (iterations, actions, time_box_minutes, tokens, caps, timeouts) fail-closed pause on exhaustion; canonical state-hash dedupe refuses identical action+args on unchanged state; no-progress counter pauses with `campaign_stalled`; cycle/oscillation detector prunes looped branches; bounded search depth/members/utility pruning; bounded advisory LLM planner calls (strict schema/allowlist/policy validation, repeated proposals rejected); approval pauses and operator checkpoints/kill switch; iteration ledger/traces no secrets; regression simulations for fake findings/loops/budget exhaustion.
- **Execution order:** after U3 Task 13, U5 core/verification (Tasks 3–13), U8 chain tasks (1–9); A1–A3 may run in parallel once schemas/verification interfaces stable; A4–A6 depend on A1–A3; A7–A8 after A4–A6. Addendum task counts are tracked separately from 299 baseline.
- **Safety:** authorized scope/approval/caps/ATEC/cleanup/rollback unchanged; "maximum damage" means maximum verified evidenced impact, never uncontrolled destructive behavior or out-of-scope targets.

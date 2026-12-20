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
  Execution order (skip what is already merged on main):
  V3 (reconcile) → V4 → V5 → U3 → U4 → U5 → U8 → U6 → Production Hardening →
  M8 → M9 → M10 → M11 → OWASP Top 10 Validation Lab Phase 2 → UI/UX Clean & Clear Overhaul.
- Each item names its own plan file under docs/superpowers/plans/. Read that plan and
  its spec/addendum before touching code. Follow the plan's own task list and gates.
- Also finish the in-progress item: Chat training capture & feedback (migrations
  00022/00023) if not yet merged.

BEFORE STARTING ANY PLAN
1. Reconcile status first: for the next item, check what is ALREADY on main (git log,
   ls internal/..., migrations present) vs what the plan/roadmap claim. V3 in particular
   is largely merged (migration 00020, internal/campaign/*) while its plan boxes are
   unchecked — update the plan checkboxes and roadmap counts to match reality before
   doing new work. Do not re-implement merged work.
2. Confirm the baseline: Go module is `pwnix` (imports pwnix/internal/...). If a plan
   snippet still says rtresearch, treat it as pwnix.

INVARIANTS (apply to every task)
- Migrations: latest applied on main is the max 000NN present; 00022 and 00023 are
  reserved for chat capture/feedback. Assign the next free number AT EXECUTION, never
  edit an already-applied migration, keep goose Up/Down, and respect
  internal/store/migrations_guard_test.go.
- Canonical storage is English (docs/superpowers/specs/2026-12-19-pwnix-english-canonical-
  storage-policy.md): persist canonical content in English only; render Vietnamese on
  demand. UI message strings stay bilingual with en/vi key parity (web/tests/i18n.test.mjs).
- DO NOT touch Docker identifiers — compose project `rt-research`, network prefix
  `rt-research-`, image labels `org.rtresearch.*`, scripts rt-*.sh, env vars RT_*. These
  are roadmap item 16 (deferred), out of scope unless a task is explicitly that rename.
- Security tooling is authorized lab/pentest work; keep the existing safety gates
  (approval/risk policy, scope checks, fail-closed, redaction) — never weaken them.

PER-TASK LOOP (use the superpowers:executing-plans and test-driven-development skills)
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
  Use superpowers:dispatching-parallel-agents. Give each agent a narrow scope, its own
  worktree, and the exact files it owns, so two agents never edit the same file. Each agent
  self-tests and requests its own review; the orchestrator merges them one at a time
  (rebase, resolve, gate, push) in a stable order.
- Only one agent at a time may: pick the next migration number, edit the roadmap counts,
  or edit a shared hot file. Hand those out like a lock.
- Right-size the fan-out (a few agents per wave, not dozens) and prefer worktree isolation
  so parallel branches don't collide.
- After each plan completes and is merged, re-read the roadmap, reconcile counts, and
  report: what merged (hashes), what ran in parallel, what gates passed/skipped, what is next.
- Stop and ask the operator before: the Docker identifier rename (item 16), any
  destructive data/volume action, or any real-world egress/purchase a plan marks as
  operator-only.

START: reconcile V3 against main, then proceed to the next unstarted roadmap item.
```

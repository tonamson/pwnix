# Lát 2 — Adaptive Orchestration (d1–d3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When a run hits an engine valve (per-node turn cap, discovered breadth), it re-plans and keeps going instead of failing the run, and an operator can set the per-run token budget when starting a run.

**Architecture:** Reuse the existing re-plan mechanism (`maybeAutoReplanForDepth`, which injects a planner node at scheduler convergence) rather than adding a new control path. Two changes drive everything: (1) a worker node that exhausts its turn cap becomes a *terminal* node instead of a run-fatal error, so the scheduler's existing convergence path runs; (2) the re-plan trigger widens from "pending findings remain" to also "unexplored surfaces remain". Budget is already plumbed (`run.BudgetTokens`, `effectiveRunBudget`, `markBudgetExceeded` already *pause* — not kill — on exceed); d1 only exposes it on the create-run API.

**Tech Stack:** Go (chi, SQLite), existing engine scheduler/worker, `internal/api`.

**Spec:** `docs/BRAINSTORM-handoff.md` section D(d) (owner-approved "việc chính sau benchmark"). This plan implements d1–d3 only; honeypot-resistance / destructive-guard / action-log are a later slice.

## Global Constraints

- Production per-node caps (recon 28, exploit/verifier 22, default 10) and lab cap (`workerLabNodeIterations = 200`) are UNCHANGED — this plan changes what happens *when a cap is hit*, not the cap values.
- Re-plan is bounded: reuse `maxDepthReplans = 3` (count of injected planner nodes via `depthReplanTitle`). Never add an unbounded re-plan loop.
- Budget semantics unchanged: `budget > 0 && used >= budget` still pauses via `markBudgetExceeded` (keeps findings). 0 = use `policy.DefaultBudgetTokens`.
- The anti-loop guards (identical-call, unchanged-output, honeypot stall watchdog `checkStallBoundary`) stay in force and remain the real ceiling.
- No new SSE event-kinds; use `appendEvent` with new string kinds, matching the existing `depth_replan_injected` / `depth_replan_exhausted` style.

## Review Focus

- A capped node with NO pending findings and NO unexplored surfaces must still converge to a report (not loop, not fail). → Task 3 test.
- Re-plan budget exhausted (3 planner nodes already injected) must converge to a report, not keep re-planning. → Task 3 test (reuses `maxDepthReplans`).
- `budget_tokens` from the API: negative or absurd values must be rejected or clamped, not written raw. → Task 1 test.
- A capped node in the PARALLEL scheduler path must also become terminal (not fail the run). → Task 2 test covers both paths.
- Existing callers of `StartRun` (rescan, assistant actions) must keep compiling and behave as before (budget 0 → default). → Task 1 step.

---

### Task 1: Operator-set per-run token budget on create-run

**Files:**
- Modify: `internal/api/runs.go:63` (`createRunRequest`), `internal/api/runs.go:104` (`createRun`)
- Modify: `internal/engine/run.go:48` (`StartRun` signature + `run.BudgetTokens` assignment at `:91`)
- Modify callers: `internal/api/campaign.go:140`, `internal/engine/assistant_actions.go:584` and `:629` (pass budget `0`)
- Test: `internal/api/runs_budget_test.go` (new), `internal/engine/run_budget_test.go` (new)

**Interfaces:**
- Produces: `StartRun(ctx, engagementID, goal, origin, modelRouting string, budgetTokens int) (*domain.Run, error)` — `budgetTokens <= 0` means "use `policy.DefaultBudgetTokens`"; `> 0` overrides `run.BudgetTokens`.
- Consumes: existing `createRunRequest` JSON; adds `budget_tokens` (optional int).

- [ ] **Step 1: Write the failing engine test** — `TestStartRunBudgetOverride`: with a policy default of e.g. 50000, `StartRun(..., 123456)` yields `run.BudgetTokens == 123456`; `StartRun(..., 0)` yields `run.BudgetTokens == 50000`.
- [ ] **Step 2: Run it, confirm FAIL** (signature mismatch / field wrong). `go test ./internal/engine/ -run TestStartRunBudget`.
- [ ] **Step 3: Add `budgetTokens int` as the last `StartRun` param**; set `run.BudgetTokens = policy.DefaultBudgetTokens` then `if budgetTokens > 0 { run.BudgetTokens = budgetTokens }`. Update the 3 non-create callers to pass `0`.
- [ ] **Step 4: Run engine test, confirm PASS.**
- [ ] **Step 5: Write the failing API test** — `TestCreateRunAcceptsBudget`: POST create-run with `{"goal":"x","budget_tokens":200000}` → 201 and the created run has `BudgetTokens == 200000`; a negative `budget_tokens` → 400 `bad_request`.
- [ ] **Step 6: Run it, confirm FAIL.**
- [ ] **Step 7: Add `BudgetTokens int \`json:"budget_tokens"\`` to `createRunRequest`**; in `createRun` reject `< 0` with 400, then pass `req.BudgetTokens` to `StartRun`.
- [ ] **Step 8: Run API test, confirm PASS.** Then `go build ./...`.
- [ ] **Step 9: Commit** `feat(engine): operator-set per-run token budget on create-run`.

---

### Task 2: A turn-cap-exhausted worker node becomes terminal, not run-fatal

**Files:**
- Modify: the worker-exhaustion path. Step 1 locates it: where a node hitting `MaxIterations` surfaces as an error that `executeNode` returns and the scheduler turns into `finish(err)` (serial: `internal/engine/scheduler.go:441`/`:453`-`:455`; parallel: `executeParallelNodes` via `scheduler.go:402`-`:406`). Likely in `internal/agents/worker.go` (around `maxIterations` at `:805`) or where the engine maps the worker result.
- Test: `internal/engine/replan_on_cap_test.go` (new)

**Interfaces:**
- Produces: a capped node ends in a terminal status (`NodeFailed` or a dedicated reason) and execution returns `nil` (or an error the scheduler treats as non-fatal), so the convergence branch at `scheduler.go:466`-`:498` runs.
- Consumes: existing `maybeAutoReplanForDepth` (unchanged in this task).

- [ ] **Step 1: Investigate** — trace how a node that reaches `MaxIterations` currently fails the run. Write one sentence in the commit body naming the exact function + line. Confirm whether both the serial loop and `executeParallelNodes` propagate it to `finish(err)`.
- [ ] **Step 2: Write the failing test** — `TestCapExhaustionDoesNotFailRun`: a run whose single worker node is forced to hit its turn cap (fake worker returns the exhaustion signal) ends with the run NOT in `RunFailed`; the node is terminal; the scheduler proceeds to convergence (a report node is created, or a replan is injected if pending findings exist). Use the existing engine test harness/fakes.
- [ ] **Step 3: Run it, confirm FAIL** (run currently goes `RunFailed`).
- [ ] **Step 4: Change the exhaustion path** so a capped node is marked terminal with a recorded reason (emit `node_cap_exhausted` via `appendEvent`) and execution does NOT return a run-fatal error. Apply the same treatment in the parallel path so a capped sibling does not fail the run.
- [ ] **Step 5: Run the test, confirm PASS.** Run `go test ./internal/engine/ -run 'Stall|Worker|Replan|Cap|Schedul' -count=1` to catch regressions. `go build ./...`.
- [ ] **Step 6: Commit** `fix(engine): turn-cap-exhausted node is terminal, run re-plans instead of failing`.

---

### Task 3: Widen the re-plan trigger to unexplored surfaces (auto-breadth)

**Files:**
- Modify: `internal/engine/depth_replan.go` (`maybeAutoReplanForDepth` at `:82`, or add a sibling `pendingBreadth` check it calls)
- Test: `internal/engine/replan_breadth_test.go` (new)

**Interfaces:**
- Consumes: the engagement's surface inventory (the coverage source used by `campaignCoverageSummary` / `CoverageService`) to count surfaces with no worker node yet. Step 1 identifies the exact store query.
- Produces: `maybeAutoReplanForDepth` injects a planner node when `pendingFindings OR unexploredSurfaces` is non-empty AND injected planner count `< maxDepthReplans`; the injected-count cap and the `depth_replan_exhausted` convergence are unchanged.

- [ ] **Step 1: Investigate** — identify the store call that lists surfaces/assets for a run's engagement and how to tell a surface has no worker node yet (join against nodes, or a coverage "processed" flag). One sentence in the commit body.
- [ ] **Step 2: Write the failing test** — `TestReplanInjectedForUnexploredSurface`: a run with terminal worker nodes, NO pending findings, but an unexplored surface, and replan budget remaining → `maybeAutoReplanForDepth` returns `true` and creates one planner node. A second test `TestNoReplanWhenNothingLeft`: no findings, no unexplored surface → returns `false` (converges to report).
- [ ] **Step 3: Run them, confirm FAIL.**
- [ ] **Step 4: Add the unexplored-surface count** and OR it into the existing early-return guard (keep the `injected >= maxDepthReplans` cap and the exhausted-event path exactly as they are). Emit the surface count in the `depth_replan_injected` event payload.
- [ ] **Step 5: Run the tests, confirm PASS.** `go test ./internal/engine/ -run 'Replan|Depth|Cap|Stall' -count=1`. `go build ./...`.
- [ ] **Step 6: Commit** `feat(engine): re-plan on unexplored surfaces (auto-breadth), bounded by maxDepthReplans`.

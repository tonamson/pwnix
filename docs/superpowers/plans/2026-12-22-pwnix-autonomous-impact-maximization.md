# Pwnix Autonomous Maximum-Damage Impact Goal Addendum

> **Status: PLANNED — addendum beyond the 299-task baseline. Execute after U3 Task 13, U5 core/verification and U8 chain tasks (or in parallel where independent), before final U6/Production Hardening acceptance.**
>
> **Constraint:** authorized pentest/red-team harness only. "Maximum damage" means maximum **verified, evidenced impact** inside an authorized engagement/lab with rollback/cleanup and audit — never uncontrolled destructive behavior, never out-of-scope targets. ARTEX remains AGPL: no copied code/deps.

## 1. Goal

Turn Pwnix from an impact-proof harness (strong at crypto + post-exploitation) into an **autonomous maximum-impact actor**:

1. Maintain a live **impact/attack graph** of the engagement.
2. Accept explicit **engagement impact goals** (domain admin, cloud admin, data access, persistence, crypto/funds sweep proof, code exec, etc.).
3. Use a bounded **goal planner** to choose next actions from an **action registry** with preconditions/effects and policy metadata.
4. Execute, observe, update the graph, pause for approvals, re-plan, and stop when the goal is achieved, budget is exhausted, or the run is stuck.
5. Only count **verified, evidence-backed** findings/chains/impact; LLM claims are advisory and can never mark verified.
6. Produce a clear **impact scorecard + evidence bundle + cleanup attestation**.

## 2. Non-negotiable anti-hallucination invariants ("no fake bugs")

These are hard product/security invariants, not prompt suggestions:

- **Candidate ≠ Verified.** LLM/planner may create `candidate` hypotheses only. `verified` requires deterministic evidence: bound artifact/request-response hash (P1 traffic binding), reproducible PoC/replay, expected-vs-actual observation, and the existing verification gate.
- **LLM never verifies.** `verify.Service`/verification handlers own state transitions. Severity/impact escalation for chains uses U8 Task 5 evidence-gated rules (all member findings verified + end-to-end `lab_replica` replay from clean state + impact record + shared approval consumed). Research-origin findings/chains with `verification_policy=research_repro` require ≥2 matching `lab_replica` replays; `in_scope_target` passes never verify a research finding.
- **No evidence, no finding.** Every finding/impact claim must link to a sealed evidence artifact or tool output artifact with SHA-256 binding; missing/hash-mismatch/tampered evidence is rejected fail-closed (`ErrEvidenceMissing`/`ErrEvidenceMismatch`). No transaction hash without broadcast; no receipt/balance/tx proof from model text; `TestNoFakeEvidenceOrTransaction` pattern applies to all impact types.
- **Claims must match deterministic tool output.** Verifier cross-checks planner/LLM claim fields (target, file/line, URL, credential ref, hash, exit code, parsed JSON) against actual tool result artifacts/schema. Unsupported/free-text assertions are stripped; contradictions reject the candidate.
- **Strict schemas & grounded references.** Planner/LLM output must be strict JSON matching schema, cite existing graph node IDs/finding IDs/evidence IDs, and name actions only from the Action Registry. Unknown action/target/out-of-scope or uncited claim → reject before any side effect.
- **Untrusted content isolation.** Tool outputs, source files, HTTP pages, crash logs, KB text and model outputs are wrapped in per-run nonce delimiters in prompts; never placed in system prompts; prompt injection cannot change scope/approval/destination or mark verified (existing P1/V5 tests + new planner tests).
- **Dedupe & corroboration.** Findings are fingerprinted (e.g., target+class+location+normalized evidence hash) so duplicates merge rather than inflate counts. Repeating the same claim without new evidence is rejected; independent verification is required for impact claims.
- **Honest capability skips.** Missing tool/image/lab/chain adapter returns typed unavailable/skip with reason and is never counted as a finding or success. Lab-gated tests report truthful skip reasons.
- **Reporting honesty.** Reports/UI/API always show candidate/unverified vs verified and evidence provenance; no "critical" label without the verified chain record.

## 3. Non-negotiable anti-loop / anti-tangent invariants

- **Bounded budget per goal:** max planner iterations, max actions, wall-clock `time_box_minutes`, `max_tokens`/model cost budget, caps (`actions|hosts|accounts|sessions|vms|cloud_resources`), per-action timeout. Enforced fail-closed via existing `policy.CapTracker`/research Caps; exhausted budget pauses the campaign with `campaign_budget_exhausted`, no runaway loop.
- **Action-plan state hash & dedupe:** canonical hash of `(action, canonical args, target, relevant graph state, approval/policy context)`. Same action/args attempted against unchanged state is refused after 1 retry; a changed state requires new evidence/precondition proof.
- **No-progress detector:** per-goal counter of consecutive iterations that add no new verified evidence, graph node/edge, credential/access, finding status upgrade, or impact metric. At threshold (default 5, configurable bounded) emit `campaign_stalled`, stop and surface candidate next steps/operator question instead of looping.
- **Loop/oscillation detection:** detect repeated state cycles (A→B→A) and repeated identical tool outputs; abort the branch, mark it `pruned`, and require a materially different plan/hypothesis to re-enter.
- **Bounded search:** planner frontier/search depth bounded (e.g., chain depth ≤5 members, ≤10 members U8, candidate cap), utility/pruning threshold (expected impact gain vs cost/risk); deterministic tie-breaking; no unbounded recursive self-call.
- **LLM planner is bounded and advisory:** max planning calls per iteration/goal, strict schema validation, action allowlist filter, policy filter, timeout; repeated identical proposals are rejected; LLM cannot self-approve or skip verification. Planner failure falls back to deterministic playbook/graph planner or stops with clear error.
- **Human checkpoints, not infinite autonomy:** approval pauses (existing U1 flow), operator input needed for ambiguity/contradiction/stall; kill switch / run stop cancels in-flight work; no automatic external submission/payment/mainnet broadcast without the existing two-key gates.
- **Observability:** every iteration records plan, action chosen, reason, budget remaining, result hash, progress delta, stop reason; trace/events no secrets; dashboard shows stuck/looping/budget states.
- **Regression tests:** simulated hallucinated finding, repeated failing action, cycle state, token-budget exhaustion, prompt injection, fake evidence all prove the system stops/rejects instead of looping.

## 4. Architecture / Files (proposed)

- Create `internal/impactgraph/{graph.go,store.go,statehash.go,query.go,graph_test.go}` — engagement-scoped impact/attack graph nodes/edges (assets, identities, credentials, sessions, services, routes, findings, cloud resources, crypto assets, data stores) and canonical state hashes; reuses existing stores/events where possible; additive migration only if truly unavoidable (next free at execution).
- Create `internal/impactgoals/{goal.go,score.go,policy.go,goal_test.go}` — goal definitions, impact value model (asset criticality/sensitivity/financial value/blast radius), verified-impact scoring, gap analysis, bounded utility/pruning.
- Create `internal/impactplanner/{registry.go,planner.go,loop.go,budget.go,planner_test.go}` — Action Registry with preconditions/effects/policy metadata (wraps existing manifests/playbooks/internal tools), bounded deterministic planner + LLM proposal adapter, dedupe/state hash, no-progress/cycle/stall detectors, budget and pause/resume.
- Create `internal/impactverify/{claim.go,crosscheck.go,verify_test.go}` — strict claim schema, evidence/hash binding, tool-output cross-check, dedupe fingerprint, contradiction rejection, verified-only state transitions; integrates `internal/verify` + U8 `verify.ChainService`.
- Modify `internal/engine/{jobs.go,worker.go,engine.go,scheduler.go}` — goal campaign nodes/jobs, iteration ledger, pause/resume/checkpoint, budget/cap enforcement, cancellation/kill switch; integrate U8 `chain_analysis` experiment node.
- Modify `internal/campaign/*` and U4 report/API/UI — goal/impact scorecard, candidate vs verified display, planner progress/stall/budget UI, evidence bundle links; EN/VI parity, static export safe.
- Create fixtures/benchmarks under `internal/impactmax/testdata` + lab fixtures reuse (U3/U4/V5/U5 labs) and gated live acceptance tests.
- Docs: `docs/guides/autonomous-impact-planner.md`, `docs/runbooks/impact-campaign.md`, acceptance report.

## 5. Task list (addendum)

### Task A1: Impact graph and canonical state hash
- Define node/edge types, engagement isolation, incremental update hooks from findings/assets/credentials/sessions/cloud/crypto events; query/gap primitives; canonical state hash deterministic; tests for cross-engagement denial, stale update, deterministic hash.
- No fake data: graph nodes only from persisted evidence/objects; tests prove no node created from LLM text without evidence.

### Task A2: Goal model, impact scoring and verified-impact accounting
- Goal definitions + value model + scorecard; only `verified` findings/chains/impact count; candidates listed separately; caps/budget fields; gap analysis returns ranked missing capabilities.
- Tests: candidate never counts as impact; fake tx/hash/balance claims rejected; severity escalation requires U8 verification record; deterministic scoring; unknown goal rejected.

### Task A3: Action Registry with preconditions/effects and policy metadata
- Map existing manifest tools, playbooks, U3 service actions, U5 research actions, U8 chain analysis, and P2 gated bash rules into registry entries with preconditions/effects, risk/approval class, caps, network/L3, credential rules; unknown action/out-of-scope denied before planner/approval.
- Tests: precondition/effect validation, policy filter, no action outside registry, scope target derivation fail-closed, secret-free metadata.

### Task A4: Bounded planner loop + anti-loop guards
- Deterministic planner + optional LLM proposal adapter (strict JSON, cited graph/evidence IDs, max calls); iteration ledger; state-hash dedupe; retry cap; no-progress/cycle/stall detectors; budget/time/token/caps enforcement; pause/resume/kill switch; checkpoint persistence.
- Tests (simulated): repeated failing tool triggers stalled after threshold; A→B→A cycle pruned; same action+args rejected on unchanged state; budget exhaustion pauses; LLM repeated proposals rejected; restart resume preserves budget/iteration state; no fake progress.

### Task A5: Claim/evidence verifier and no-fake-bug gate
- Strict claim schema + cross-check against tool result artifacts/hashes; evidence missing/mismatch/contradiction rejects; dedupe fingerprints; candidate→verified only via existing verify/U8 gates; prompt-injection and forged-output tests; reports/UI cannot mark verified from LLM.
- Tests: hallucinated finding rejected; evidence hash tamper rejected; fake tx/receipt/balance rejected; duplicate claims merge; research-origin requires ≥2 lab_replica replays; in_scope_target cannot verify research finding.

### Task A6: Chain composition + impact maximization integration
- Integrate U8 graph-aware `chain_analysis`, chain proposal/verification, severity escalation and impact score; planner selects chains/goals using verified-only impact; bounded member/depth/candidate limits; approval flow reuse; cleanup/retention/attestation.
- Tests: low/medium findings compose to verified high/critical chain only with replays+impact record+approval; unverified/partial chain never escalates; cross-engagement graph rejection; cleanup attestation.

### Task A7: Benchmark lab + autonomous scorecard + gated live acceptance
- Lab campaign fixtures/scorecard (time to impact, ATT&CK coverage, verified impact value, cleanup, intervention count, hallucination/loop counters); run live when labs available; honest skip reasons; regression thresholds.
- Tests: benchmark deterministic scoring; fake evidence/loop attempts fail benchmark; live gated tests skip honestly if dind/localstack/QEMU/crypto lab unavailable.

### Task A8: API/UI/observability/docs/acceptance
- API/UI for goals, campaign progress, budget, candidate/verified separation, stall/loop alerts, evidence links; EN/VI parity, static export; docs/runbook; final acceptance report; update roadmap counts (addendum separate from 299 baseline) and ledger.
- Full Docker gates (Go/web, race where relevant, live gated honest); independent security review (no secret/raw leaks, scope/approval/caps/ATEC preserved, no test weakening).

## 6. Execution order / dependencies

- After U3 Task 13 + U5 Tasks 3–13 (verification policy) + U8 Tasks 1–9 (chain/verification), U6/Production Hardening dependencies as applicable.
- A1–A3 can start in parallel with late U5/U8 tasks once schemas/verification interfaces are stable; A4–A6 depend on A1–A3; A7–A8 after A4–A6.
- Addendum tasks are **outside** the 299-task baseline; track separately in roadmap/ledger, never inflate existing plan counts.

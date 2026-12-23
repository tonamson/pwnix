# Pwnix Autonomous Maximum-Damage Impact Goal Addendum

> **Status: COMPLETE — A1–A8 DONE & reviewer APPROVED/verified; original plan REVIEWED & APPROVED (round 2, session `ses_d651b6bebffebrlwnAd79P3xkp`, commit `f247548`) — addendum beyond the 299-task baseline (A1–A8 = 8 tasks COMPLETE, 8 done / 0 remaining (A1 `2929f17`, A2 `aaee30a`, A3 `27fe7a3`, A4 `c82dba0`, A5 `5e8f794`, A6 `ecf447e`, A7 `0da17f2`, A8 `402d64f`); combined with H1–H10: 317 tasks / 206 done / 111 remaining). Execute after U8 Tasks 1–9 and H1–H10 (tool-call coverage), before U6/Production Hardening (see §2); A1 may start once the U8 Task 6 `internal/chaingraph` contract lands; A3 additionally depends on H5 ToolMatrix/H1.**
>
> **Constraint:** authorized pentest/red-team harness only. "Maximum damage" means maximum **verified, evidenced impact** inside an authorized engagement/lab with rollback/cleanup and audit — never uncontrolled destructive behavior, never out-of-scope targets. ARTEX is AGPL-3.0: no copied code/deps/schemas/tests. Do not duplicate existing V3/V4/V5/U8 tables, types, graphs, verification state machines, or migration files. Never edit applied migrations; only one agent allocates a migration number at a time.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

## 1. Goal

Evolve Pwnix from an impact-proof harness into an **autonomous maximum-impact actor** inside authorized scope:

1. Maintain one live **impact/attack graph** (extending U8 `internal/chaingraph`, not a second graph).
2. Consume **operator-confirmed engagement impact goals** from existing V3 brief/coverage and V4 `ImpactGoalV4` contracts (no new goal enum; planner cannot create goals/subgoals).
3. Choose next actions only from an **Action Registry** built from existing shared registries (manifests, M6 internal tools, U3/U5/U8/V4/V5 actions, P2 gated-bash when merged) with explicit operator-only exclusions.
4. Run a bounded **plan/execute/observe/re-plan loop** with durable iteration ledger (derived from existing events/run state, no new schema), budget/caps/timeouts, anti-loop detectors, approval pauses, and kill switch/cleanup.
5. Count only **verified, evidence-backed** findings/chains/impact from existing verification/impactproof sources; LLM proposals are advisory and can never mark verified.
6. Produce **impact scorecard + evidence refs + cleanup attestation**, and hand off durable refs to U6/Production Hardening.

## 2. Execution order, ownership, U6/PH handoff

### Order (update all roadmap/goal execution-order lines)

`M6 → M7 → U1 → U7 → U2 → GA → D1 → V3 → V4 → V5 → U3 → U4 → U5 → U8 (Tasks 1–9) → TOOLCALL COVERAGE (H1–H10) → AUTONOMOUS-MAX ADDENDUM (A1–A8) → U6 → Production Hardening → M8 → M9 → M10 → M11 → OWASP Phase 2 → UI/UX`.

- **Execution order:** `... U5 → U8 (1–9) → H1–H10 → A1–A8 → U6 → Production Hardening ...`. A1 depends on U8 Task 6 (`internal/chaingraph` graph build/traversal contract); A2 depends on A1 + V3/V4/V5 contracts; A3 depends on A2 + H1 filtered catalog + H5 ToolMatrix (fields aligned: OperatorOnly/PlannerSelectable/roles/schema/approval) + existing registries; A4–A6 depend on A1–A3 + H6 result/gate protocol + U5 Task 11 verification policy + U8 Task 5 chain verification + V5 impactproof; A7 depends on A4–A6 + lab fixtures; A8 after A7.
- A2–A3 may run in parallel with late U8 tasks only if they reuse the fixed U8 Task 6 `chaingraph` types and do not edit `internal/chaingraph` concurrently with U8; merge order is stable (U8 first, then addendum).
- Addendum tasks are tracked **outside** the 299-task baseline (combined with H1–H10 counts: 317/206/111); never inflate existing plan counts.

### U6/Production Hardening handoff checklist (must be implemented in A8 + verified by U6/PH)

- U6 artifact-reference registry/schema audit must include every durable reference created/reused by addendum: graph node/edge source refs, iteration ledger event/artifact refs, plan/result hashes, claim/evidence refs, verification record/approval refs, scorecard/impact proof refs. If the addendum introduces zero new tables, still register all event/artifact refs in U6's existing registry; any unmapped ref fails U6 audit.
- Metrics/SLOs: planner iterations, actions, no-progress/cycle stalls, budget exhaustion, fake-claim rejects, verified-impact count, cleanup attestation.
- Backup/restore/DR: addendum durable event/checkpoint/artifact refs included; restore test proves budget/iteration state and verified refs survive.
- ATEC/security scan: raw target evidence only via existing scoped evidence reader/audit; operator-class secrets absent; no raw in graph/ledger/prompts/events/UI.
- U6 certification task list + docs/runbook references updated; acceptance report records actual commands/results/honest skips.

## 3. Canonical data model & reuse (no duplicates)

| Concern | Canonical owner (reuse) | Addendum rule |
|---|---|---|
| Same-engagement finding/prereq/impact graph + bounded search | U8 Task 6 `internal/chaingraph` | A1 **extends** `internal/chaingraph` (add files/types in same package); no second graph package or parallel state hash; A4 uses `chaingraph` state hash including chain graph edits |
| Impact goal vocabulary/ladder | V3 `campaign.ImpactGoalLadder()`, `campaign.ValidImpactGoal`, `domain.CampaignBrief`, `CoverageService`, `ConvergenceAudit`; V4 `domain.ImpactGoalV4`, `campaign.ImpactGoalV4`, `CoverageService.AddPlatformGoals`/`RequireProof`, `platformGoalProofState` | A2 adds additive scoring/gap read-model only; no new goal enum; operator-confirmed goals only |
| Crypto proof state | V5 `internal/impactproof` (`CryptoProofRun`/`CryptoTxEvidence`/verified transfer records, `Campaign.CryptoSink`) | A2/A5 read verified proof records as source of truth; do not re-verify tx/receipts or duplicate asset/transfer tables |
| Finding/chain verification state transitions | `verify.Service` (standard/research policy: standard `lab_replica` ≥1; `research_repro` ≥2; `in_scope_target` never verifies research), U8 `verify.ChainService`, V5 impactproof verifier | A5 `impactverify` is **evaluation-only**; never writes verified status; delegates all transitions to these services |
| Evidence/ATEC | `internal/evidence` (`EvidenceCapture`, `OpenRaw` scoped reader/audit, actual sentinels `ErrEvidenceHashMismatch`, `ErrEvidenceScopeRequired`, `ErrEvidencePurged`) | Graph/ledger/claim store refs/hashes/masked metadata only; raw only via scoped audited reader; operator-class secrets never; define new `impactverify` sentinels only for new claim errors |
| Actions | Existing toolcatalog manifests, M6 shared `InternalToolSpec` registry, V3/V4/V5/U3/U5/U8 action surfaces, P2 gated-bash | A3 registry is a read-model adapter over these; never re-declares tools; operator-only/planner_selectable=false entries excluded; future M8–M11 register through adapter interface |

## 4. Non-negotiable anti-hallucination invariants ("no fake bugs")

- **Candidate ≠ Verified.** Planner/LLM may create candidate hypotheses/chains only. `verified` transitions occur only through existing `verify.Service`, U8 `verify.ChainService`, and V5 `impactproof` verifier. Research-origin requires ≥2 matching `lab_replica` replays; standard requires ≥1; `in_scope_target` never verifies a research finding; U8 chain severity requires all members verified + end-to-end `lab_replica` replay + impact record + shared approval consumed.
- **LLM never verifies/approves.** No model output can mark verified, escalate severity, approve, or bypass policy/scope. Verification is deterministic replay/verification gate, not a new second-model verifier.
- **Evidence required, fail-closed.** Every finding/impact claim must reference sealed evidence/artifact hash (`internal/evidence` sentinels `ErrEvidenceHashMismatch`, `ErrEvidenceScopeRequired`, `ErrEvidencePurged`, or explicit `impactverify` sentinels for missing claim/evidence). Missing/hash-mismatch/tampered/expired evidence rejects. No tx hash without broadcast; receipt/balance/tx proof from model text rejected; consume V5 verified proof records instead of re-verifying.
- **Cross-check deterministic tool output.** Verifier checks claim fields (engagement_id, target, URL, file/line, exit code, parsed JSON, artifact hash) against actual tool result artifacts/schema; wrong target/URL/file-line/exit/hash or forged tool artifact or wrong engagement rejects. Required claim fields missing → **reject** (only optional narrative fields may be stripped).
- **Strict schemas & grounded IDs.** Planner/LLM output strict JSON with schema version; must cite existing graph node/finding/evidence IDs; action only from Action Registry; unknown/out-of-scope/uncited/operator-only rejects before side effects.
- **Dedupe includes engagement.** Fingerprint `sha256(engagement_id|target|class|location|normalized-evidence-hash)`; duplicates merge within engagement; cross-engagement findings cannot merge.
- **Untrusted isolation.** Tool output/source/HTTP/crash/KB/model text wrapped in per-run nonce delimiters; never in system prompts; prompt injection cannot change scope/approval/destination, close nonce delimiters, cite cross-engagement IDs, or mark verified.
- **Honest skips & reporting.** Missing capability/image/lab returns typed unavailable/skip reason and never counts as finding/success. API/UI/report/scorecard always separate candidate vs verified with evidence provenance; no "critical" without verified record.

## 5. Non-negotiable anti-loop / anti-tangent invariants

- **Operator-confirmed fixed goal set:** goals come from existing V3/V4 brief/coverage; planner cannot create goals/subgoals or switch goals outside operator-confirmed set. Multiple goals bounded by **campaign aggregate budget** across all goals (iterations/actions/wall-clock/tokens/caps), not per-goal only; aggregate exhaustion pauses campaign with `campaign_budget_exhausted`.
- **Budget fail-closed:** max iterations, actions, `time_box_minutes`, `max_tokens`/model cost, caps `actions|hosts|accounts|sessions|vms|cloud_resources`, per-action timeout via existing `policy.CapTracker`/research Caps; approval-wait time counted separately/does not grant infinite loop; exhaustion pauses with no side effect.
- **Canonical state hash:** preimage = sorted `engagement_id`, goal-set IDs, verified state only? No — graph snapshot fields: node IDs/kinds/source refs/verified flags/evidence hashes + edge IDs/from/to/kind/verified/evidence hashes + verified impact/chain/credential/access refs. **Excludes** volatile timestamps/random IDs/updated_at. Stable across restart. Candidate-only graph/claim additions do **not** count as progress.
- **Progress definition:** no-progress resets ONLY on new sealed-evidence-backed verified finding/chain upgrade, approved impact proof (V4 `RequireProof`/V5 verified proof), new evidenced credential/access, or new verified graph node/edge. Candidate additions and LLM proposals never reset counter. Threshold default 5 → `campaign_stalled`, stop and surface gaps/operator question.
- **State-hash dedupe/retry:** canonical `(action, canonical args, target, state hash, policy/approval context)`; same action+args unchanged state refused after 1 retry; changed state needs new evidence/precondition.
- **Cycle/oscillation pruning:** repeated state cycles A→B→A or identical tool output prune branch; require materially different hypothesis/plan to re-enter.
- **Bounds:** cite U8 exact bounds: chain depth 2–5, ≤10 members, ≤20 candidate chains; additional planner frontier/depth caps configurable bounded; deterministic tie-break; utility pruning expected verified impact gain vs cost/risk.
- **Bounded advisory LLM planner:** strict schema, max calls per iteration/goal + campaign aggregate cap, cited IDs/registry filter/policy filter, timeout, repeated identical proposal rejected; failure falls back to deterministic planner or stops.
- **Control/kill/cleanup:** approval pauses use U1; operator checkpoints; run stop/kill switch cancels in-flight; budget-stall/stop invokes existing cleanup orchestrator and refuses completion if cleanup pending; state survives restart.
- **Observability:** iteration ledger records plan hash, action, reason, result hash, progress delta, budget remaining, stop reason, evidence refs, no secrets; tests simulate candidate-spam, repeated failing action, cycle, budget exhaustion, self-approval/operator-only attempts, prompt-injection/nonce close, cross-engagement IDs.

## 6. Tasks (implementation-ready)

### Task A1: Extend `internal/chaingraph` with impact graph + canonical state hash

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `2929f17` (branch `task/a1-ir-graph`: `6081208`+`a2fa95e`+`6ef2de7`, rebased on `068a1f2`; reviewer `ses_d61048fcaffezZO5EsxQONL0Vx` rounds 1–2 blockers fixed: all content-derived refs redacted before IDs/RefIDs, nil redactor/Now rejected, cross-namespace redaction collision owner tracking fail-closed, canonical goal validation, strict explicit evidence refs + verified requires evidence, wallet-proof edge verified, seeded secret tests; supervisor targeted regression pass). `BuildImpactGraph` deterministic engagement-scoped read-model + `CanonicalStateHash` stable verified-progress preimage; targeted/package/build/full gate pass; no migration/context/ARTEX changes.**


**Files:** Modify `internal/chaingraph/*.go` (U8 Task 6 owns base) + add `internal/chaingraph/impact.go`, `statehash.go`, `impact_test.go`, `statehash_test.go`; no new package.

**Interfaces (concrete):**
```go
type NodeKind string // asset,host,identity,credential,session,service,route,segment,finding,chain,cloud_resource,crypto_asset,data_store,impact_goal
type EdgeKind string // can_access,trusts,pivot_to,exploitable_by,has_credential,controls,impacts,member_of,requires,verifies
type ImpactNode struct { ID, EngagementID string; Kind NodeKind; RefID, Label string; Verified bool; EvidenceRefs []string; MetadataJSON string }
type ImpactEdge struct { ID, EngagementID, FromNodeID, ToNodeID string; Kind EdgeKind; Verified bool; EvidenceRefs []string; MetadataJSON string }
type GraphDeps struct { Store *store.Store; Evidence *evidence.Service; Now func() time.Time }
type GraphView struct { EngagementID string; Nodes []ImpactNode; Edges []ImpactEdge }
type StateHashInput struct { EngagementID string; Nodes []ImpactNode; Edges []ImpactEdge; VerifiedImpactRefs []string }
func BuildImpactGraph(ctx context.Context, deps GraphDeps, engagementID string) (GraphView, error)
func CanonicalStateHash(in StateHashInput) (string, error)
```
- **Consumes:** U8 `internal/chaingraph`; V3/V4/V5/U8 store records; evidence refs/hashes only. Derived read-model from existing tables/events/artifacts — **no migration**; if implementation finds a required durable cursor, stop and request explicit migration approval (one named migration Up/Down/guard/next-free at execution; no applied edits).
- **Rules:** engagement filter on every query; cross-engagement IDs reject; candidate nodes excluded from verified refs; deterministic sorted IDs; hash preimage spec documented; no raw evidence/secret in nodes/edges; ATEC refs only.
- **Tests (Docker):** `TestImpactGraphCrossEngagementDenied`, `TestImpactGraphDeterministicAndRestartStable`, `TestStateHashIgnoresVolatileAndCandidateSpamChanges` (candidate-only changes keep verified impact/progress hash behavior documented), `TestImpactGraphNoRawOperatorSecrets`; targeted `go test ./internal/chaingraph -count=1`; build/vet/gofmt.
- **Commit:** `feat(impact): extend chaingraph with impact graph and canonical state hash`.

### Task A2: Goal/impact scoring read-model reusing V3/V4/V5

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `aaee30a` (branch `task/a2-impact-score`: `6bdd404`+fix `0409143`, rebased on `aee97ab`; reviewer `ses_d604c1847ffef8NxGGp0o7F9Pl` blockers fixed: V5 verified run requires non-empty validated evidence refs/hashes, proof_run_id binding only matching crypto goal/kind+local evidence, full foreign ID index across all entity types reject generic, platform goal canonical marker survives candidate refresh; notes/tests). `ComputeImpactScore`/`GoalGaps` verified-only scoring V3/V4/V5/U8, candidate excluded, V5 proof not re-verified, brief-only goals; targeted/package/build/full gate pass; no migration/context/ARTEX changes.**


**Files:** Add `internal/campaign/impact_score.go`, `internal/campaign/impact_score_test.go`; optionally additive `internal/domain/campaign.go` types if needed (no new goal enum, no migration).

**Interfaces:**
```go
type ImpactValueModel struct { AssetCriticality map[string]float64; DataSensitivity map[string]float64; FinancialValue map[string]float64 }
type ImpactComponent struct { RefID, Kind, Source string; Verified bool; Weight float64; EvidenceRefs []string }
type ImpactScore struct { EngagementID string; Goals []string; VerifiedImpact, CandidateImpact float64; Components []ImpactComponent; Missing []GoalGap; ComputedAt time.Time }
type GoalGap struct { Goal, Reason string; BackingRefs []string }
func (s *CoverageService) ComputeImpactScore(ctx context.Context, engagementID string, model ImpactValueModel) (ImpactScore, error)
func (s *CoverageService) GoalGaps(ctx context.Context, engagementID string, model ImpactValueModel) ([]GoalGap, error)
```
- **Consumes:** `campaign.ImpactGoalLadder`/`ValidImpactGoal`, `domain.CampaignBrief`, `CoverageService`, `ConvergenceAudit`, V4 `ImpactGoalV4`/`RequireProof`/`platformGoalProofState`, V5 `impactproof` verified proof records, U8 verified `FindingChain` records; candidate items listed separately, never in VerifiedImpact. A3 consumes H5 ToolMatrix (`ToolMatrixEntry` roles/schema/risk/approval/OperatorOnly/PlannerSelectable) + H1 filtered catalog; no second matrix/registry.
- **Tests:** `TestImpactScoreCountsOnlyVerifiedAndRequiresProof`, `TestImpactScoreV5VerifiedProofNotReverified`, `TestGoalGapsMatchOperatorBriefOnly`, `TestImpactScoreCrossEngagementAndCandidateExcluded`; candidate/fake/proposed never count; deterministic.
- **Gates:** `go test ./internal/campaign -count=1`; build/vet/gofmt; commit `feat(campaign): add verified-impact scoring and goal gap read model`.

### Task A3: Action Registry read-model with operator-only exclusions

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `27fe7a3` (branch `task/a3-action-registry`: `9fe7726`+`9656506`+`e204692`, rebased on `def99a3`; reviewer `ses_d605cabe0ffe3P4766PVSPRMMd` rounds 1–2 blockers fixed: protected/case-fold/duplicate ToolName/extension-provider bypasses rejected, provider V4/V5 parity guard, gated_bash exact default curl+openssl, operator_confirmation metadata, U3 AllowedCapabilitiesJSON/runtime validation, legitimate worker internal tools kb_search/kb_get/knowledge_attack_* preserved; supervisor targeted pass). Action Registry read-model adapters toolcatalog/U3/U5/U8/V4/V5 provider/P2 gated-bash, operator-only/planner_selectable exclusions, V5 crypto_sweep_execute preserved; targeted/package/build/full gate pass; no migration/context/ARTEX changes.**


**Files:** Create `internal/impactplanner/{registry.go,registry_adapters.go,registry_test.go}` (or U8-approved package if shared); no duplicate tool definitions.

**Interfaces:**
```go
type ActionEntry struct { ID, Source, ToolName, ActionClass string; Preconditions []Precondition; Effects []Effect; Risk, ApprovalClass string; RequiresApproval, LabOnly bool; Caps []string; NetworkMode string; PlannerSelectable, OperatorOnly bool; ApprovalKind string }
type Precondition struct { Kind, RefID string; Required bool; Description string }
type Effect struct { Kind string; NodeKind NodeKind; TargetRef string; VerifiedOnly bool }
type ActionSourceAdapter interface { Source() string; List(ctx context.Context, engagementID string) ([]ActionEntry, error) }
type Registry struct { /* adapters + policy/scope read deps */ }
func (r *Registry) ListForEngagement(ctx context.Context, engagementID string) ([]ActionEntry, error)
func (r *Registry) Get(ctx context.Context, engagementID, actionID string) (ActionEntry, error)
```
- **Adapters (reuse only):** toolcatalog manifests, M6 shared `InternalToolSpec`, U3 service actions, U5 research actions, U8 `chain_analysis`, V4 platform/REA tools, V5 `cryptotools`/`impactproof`, P2 gated-bash rules only if P2 merged (else typed unavailable/skip). `RegisterSourceAdapter` extension path for M8–M11.
- **Operator-only/planner_selectable=false:** approvals/decisions, V3 brief/plan/scope confirmations, V5 approve/execute/destination/mainnet/waiver, destructive/critical/two-key actions, any `OperatorOnly`/approval-required-only surfaces; registry wrapping must never re-expose internal tool surfaces; tests planner/LLM proposal for them fails before side effects/approval.
- **Tests:** unknown/out-of-scope/unlisted denied; operator-only excluded; gated-bash conditional; adapter precedence; no secret metadata; policy filter.
- **Gates:** targeted `go test ./internal/impactplanner -count=1`; build/vet/gofmt; commit `feat(impact): add planner action registry adapters`.

### Task A4: Bounded planner loop, durable iteration ledger, anti-loop guards

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `c82dba0` (branch `task/a4-bounded-planner`: `dc7fc6f`+`e72550e`, rebased on `22fe689`; reviewer `ses_d5f652767ffeDsUbAn5y4eYJo9` blockers fixed: stop/cancel approval-pause race terminal+cleanup durable, withdrawn platform goals derived A2 canonical Goals, caps reserved before approval consume with rollback, ledger/ListIterations pagination >10k events; notes: negative LLM tokens reject, full actionKey tuple, post-action cleanup/terminal ledger, real CleanupOrchestrator adapter tests, adversarial tests). Bounded planner loop + durable `impact_planner_iteration` event ledger/restart derivation, aggregate budget/policy caps, canonical state hash, anti-loop/cycle/LLM bounds, stop/kill cleanup orchestration; targeted/package/build/full gate pass; official Docker race gate skipped honestly (no gotool-race image); no migration/context/ARTEX changes.**


**Files:** Create `internal/impactplanner/{planner.go,loop.go,budget.go,ledger.go,llm.go,planner_test.go,loop_test.go}`; modify `internal/engine/{jobs.go,worker.go,engine.go}` if campaign node/job wiring needed.

**Interfaces:**
```go
type PlanStep struct { ID, ActionID string; Params map[string]string; ExpectedEffects []string; Rationale string; CitedNodeIDs, CitedEvidenceIDs []string }
type Plan struct { Goal string; Steps []PlanStep; Hash, Source string } // Source deterministic|llm
type Iteration struct { ID, CampaignID, Goal, StateHashBefore, StateHashAfter, PlanHash, ActionID, ResultHash, ProgressDelta, BudgetAfterJSON, StopReason string; EvidenceRefs []string; CreatedAt time.Time }
type PlannerConfig struct { MaxIterations, MaxActions, MaxNoProgress, MaxLLMCallsPerIteration, MaxLLMCallsPerGoal, MaxLLMCallsPerCampaign int; MaxWallClockSeconds, MaxTokens int64; UtilityThreshold float64 }
type RunGoalRequest struct { EngagementID, RunID, NodeID string; Goals []string /* subset of operator-confirmed */; ApprovalID string }
type RunSummary struct { CampaignID string; Iterations int; VerifiedImpact float64; StopReason string; CleanupAttestationRef string }
func (p *Planner) RunGoal(ctx context.Context, req RunGoalRequest) (RunSummary, error)
func (p *Planner) Stop(ctx context.Context, campaignID, reason string) error
```
- **Storage:** durable iteration ledger as existing `events` append (`impact_planner_iteration` payload refs/hashes only, no secrets) + existing run state/checkpoint; derive budget/iteration/no-progress state on restart. **No new migration**; if existing event/checkpoint cannot provide restart-safe aggregates, stop and request explicit migration approval rather than inventing schema.
- **Loop rules:** operator-confirmed goal subset only (reject new/subgoal); aggregate campaign budget/day/tokens/wall-clock; state hash dedupe; no-progress only verified-state progress; cycle prune; bounded search (U8 bounds depth 2–5, ≤10 members, ≤20 candidates); ULID/time excludes from hash; approval wait accounting; stop/kill calls cleanup orchestrator and refuses completion if pending; LLM schema/cited IDs/registry/policy/max calls/repeat reject.
- **Tests:** candidate-spam never resets no-progress; repeated failing action stalls; cycle pruned; multi-goal aggregate budget exhaustion; restart state stable; approval wait counted; self-approval/operator-only rejected; kill/stop cleanup attestation; prompt injection/nonce/cross-engagement IDs; no secrets in ledger/events.
- **Gates:** targeted `go test ./internal/impactplanner ./internal/engine -count=1`; `gotool-race` focused concurrency/ledger tests; build/vet/gofmt; commit `feat(impact): add bounded planner loop and anti-loop ledger`.

### Task A5: Evaluation-only claim/evidence verifier (no fake bugs)

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `5e8f794` (branch `task/a5-impact-verify`: `9cacd4c`+`56f5dc3`, rebased on `001c0b4`; reviewer `ses_d5f9e4bf3ffeuFb304QjZIFD0s` blockers fixed: top-level TargetRef always cross-checked structured tool result, all substring/cross-product fallbacks removed with same-object file/line, balance/amount numeric decimal + recognized stored numeric fields, Redactor required/ID sanitized, proof evidence retention/scope, dedupe pipe reject; targeted/package/build/full gate pass). Evaluation-only `Evaluate`/`DedupeKey`, real evidence hash/scope/tamper/purged/expired checks, tool-result crosscheck, V5 stored proof consume no re-verify, delegated verify, no verified writes; no migration/context/ARTEX changes.**


**Files:** Create `internal/impactverify/{claim.go,crosscheck.go,dedupe.go,errors.go,verify_test.go}`.

**Interfaces:**
```go
type Claim struct { ID, EngagementID, Kind string; TargetRef, FindingRef, ChainRef, EvidenceRef, ToolResultRef, ArtifactSHA256 string; Fields map[string]string; RequiredFields []string; Status string } // Status candidate only; never writes verified
type Verdict struct { ClaimID string; Accepted bool; Verified bool; Reasons []string; DedupeKey string; DelegatedTo string }
func Evaluate(ctx context.Context, deps Deps, claim Claim) (Verdict, error)
func DedupeKey(engagementID, target, class, location, normalizedEvidenceHash string) string
```
- **Evaluation-only:** `Evaluate` verifies schema/required fields/evidence hash + scope/engagement + tool-output cross-check + dedupe; returns verdict/reasons; any transition to verified is delegated to existing `verify.Service`/U8 `verify.ChainService`/V5 verifier with their policy (standard lab_replica ≥1, research_repro ≥2, in_scope never research, U8 chain rules).
- **Errors:** new impactverify sentinels for claim errors; reuse evidence sentinels `evidence.ErrEvidenceHashMismatch`/`ErrEvidenceScopeRequired`/`ErrEvidencePurged` where applicable; wrap errors so `errors.Is` works; no secrets in errors.
- **Rules:** missing required fields reject; optional narrative only stripped; evidence missing/mismatch/tamper/purged/expired reject; wrong target/URL/file-line/exit-code/hash/engagement reject; forged tool artifact reject; cross-engagement dedupe isolated; ATEC refs/hashes/masked metadata only; operator secret absent.
- **Tests:** `TestEvaluateRejectsHallucinatedClaim`, `TestEvaluateEvidenceHashTamper/Missing/WrongEngagement`, `TestEvaluateWrongTargetURLLineExit`, `TestEvaluateForgedToolArtifact`, `TestDedupeIncludesEngagement`, `TestEvaluateNeverWritesVerifiedAndDelegatesToVerify`, `TestFakeTxReceiptBalanceRejected`; prompt-injection claim tests.
- **Gates:** `go test ./internal/impactverify ./internal/verify -count=1`; build/vet/gofmt; commit `feat(impact): add evaluation-only claim evidence verifier`.

### Task A6: Chain/severity/impact integration (U8 + V5)

**Status: DONE & reviewer APPROVED — merged `main` `ecf447e` (branch `task/a6-chain-impact` commit `53f0340`, rebased on `ac3cfae`; reviewer `ses_d5e8ab640ffe7fuvEIemsdKF8D` APPROVED no blockers). Candidate-only `chain_analysis` registry action + `CandidateChainAnalysisRunner`/`ChainProposer` reusing U8 chaingraph/verify.ChainService.ProposeChain; verified chain/severity exclusively via U8 Task5 gate (members verified + end-to-end lab_replica replay + impact record + shared approval consumed; research_repro >=2+research_action; in_scope never research), candidate chains never escalate/change state hash/count progress, ChainProgress/A2 score/summary verified vs candidate separation, cross-engagement generic errors, V5 verified proof consumed/operator exclusions, A5 candidate-only, cleanup attestation; context tar 215 refreshed; targeted/packages/IAP/build/full gate pass; no migration/ARTEX changes.**


**Files:** Modify `internal/impactplanner/*` integration + `internal/engine/jobs.go` as needed; reuse U8 `internal/chaingraph`/`verify.ChainService`/chain API; tests `internal/impactplanner/chain_integration_test.go`, `internal/campaign/impact_chain_test.go`.

- Planner actions include U8 `chain_analysis` as registry action (bounded U8 bounds); chain proposals only candidate; verified chain/severity only via U8 Task 5 gate (all member verified + end-to-end lab_replica replay + impact record + approval consumed); research_repro ≥2; `in_scope_target` never verifies research; V5 verified proof records consumed for crypto impact, operator-only mainnet/approve/execute never planner-selectable.
- Tests: low/medium findings → verified high/critical only with evidence/approval; candidate/partial chain never escalates or counts; cross-engagement chain rejected; cleanup attestation; no duplicate tables/state machines.
- Gates: targeted `go test ./internal/impactplanner ./internal/verify ./internal/campaign ./internal/impactproof -count=1`; build/vet/gofmt; commit `feat(impact): integrate chain verification and impact scoring`.

### Task A7: Benchmark lab + autonomous scorecard + gated live acceptance

**Status: DONE & reviewer APPROVED — merged `main` `0da17f2` (branch `task/a7-impact-benchmark` commit `70724b2`, rebased on `db48373`; reviewer `ses_d5d935af9ffeQhtJZzl29cZ7IX` APPROVED no blockers). New `internal/impactmax` scorecard fields/validation/thresholds, real-store benchmark runner over A4 planner/A2 score/A5 verifier/A6 chain progress/A1 graph, candidate never counted verified, fake-claim/tx/evidence/loop/budget/cross-engagement/secret/cleanup gates, gated live acceptance truthful skips exact reasons/no fake executor, report `docs/superpowers/reports/2026-12-23-pwnix-impact-max-benchmark.md`; targeted/packages/build/full gate pass; no migration/context/ARTEX changes.**


**Files:** `internal/impactmax/{benchmark.go,scorecard.go,benchmark_test.go}` (name avoids conflict) + reuse existing labs/fixtures; docs report.

- **Scorecard fields:** `iterations`, `actions`, `verified_impact`, `candidate_impact` (must not count), `verified_chains`, `attack_coverage`, `time_to_impact`, `interventions`, `cleanup_attestation_complete`, `fake_claim_rejects`, `loop_stalls`, `budget_exhausted`, `live_skips[]`.
- **Measurable acceptance thresholds:** 0 candidate counted as verified; 0 fake findings/tx/receipt verified; 0 operator-secret leaks in graph/ledger/prompts/events/UI; 100% simulated fake/loop/budget/cross-engagement tests stop/reject; cleanup attestation complete for executed lab run; gated live tests truthfully skip with exact reason if dind/localstack/QEMU/crypto lab unavailable (no fake pass). Thresholds documented and asserted as regression gates (no arbitrary numeric score claim without run).
- **Tests:** deterministic scoring; fake evidence/loop attempts fail benchmark; live gated skip honest; no migration; context tar only if embedded roots changed.
- **Gates:** targeted `go test ./internal/impactmax -count=1`; build/vet/gofmt; commit `feat(impact): add autonomous impact benchmark scorecard`.

### Task A8: API/UI/observability/docs/acceptance + U6/PH handoff

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `402d64f` (branch `task/a8-impact-api-ui`: `c94b1f4`+`e6b6074`+`11abcb1`+`36c22d0`, rebased on `2ca5ca2`; reviewer `ses_d5d11a21dffexXLGjFWG8qpOKz` rounds 1–2 blockers fixed: shared plannerRuntime/atomic claims concurrent start 409 no side effects, gated action approval creates/reuses shared U1 approval canonical binding exposed/pause/resume single-consume/replay/tamper/expired reject, budget_config durable reused on resume/reject change/UI restore, repeated stop audit once, phase kind rejected; supervisor targeted verification pass). API impact goals/campaigns/iterations/scorecard/stop + shared approval/operator-only matrix, readmodel/wiring/impactmax scorecard/rtd fail-closed adapter, UI `/impact` EN/VI static export + Playwright 4 pass, U6/PH handoff mapping/tests, guides/runbook/acceptance report; Go targeted/packages/full 94 ok/6 no-test + build/vet/gofmt, web 359 pass/tsc/build; no migration/context/ARTEX changes.**


**Files:** Create `internal/api/impact.go`, `internal/api/impact_security_test.go`; web `web/app/[locale]/impact/page.tsx`, `web/components/ImpactCampaignClient.tsx`, `web/components/ImpactScorecard.tsx`, `web/lib/*`, `web/messages/{en,vi}.json`, `web/tests/impact.test.mjs`, `web/tests/browser/impact.spec.mjs`; docs `docs/guides/autonomous-impact-planner.md`, `docs/runbooks/impact-campaign.md`, acceptance report `docs/superpowers/reports/<date>-pwnix-impact-max-acceptance.md` (actual UTC date); modify roadmap/ledger.

- **API routes (auth Bearer, strict JSON, ownership/engagement):** `GET /api/v1/engagements/{id}/impact-goals` (operator-confirmed goals/gaps), `POST /api/v1/engagements/{id}/impact-campaigns` (start with goal subset + approval id/hash where policy requires; request->approve->consume->replay/expired/tamper tests), `GET /api/v1/impact-campaigns/{id}` (progress/budget/stop reason/scorecard), `GET /api/v1/impact-campaigns/{id}/iterations` (paged refs/hashes only), `GET /api/v1/impact-campaigns/{id}/scorecard`, `POST /api/v1/impact-campaigns/{id}/stop` (kill switch/cleanup attestation); no secrets/raw evidence in responses; cross-engagement 403/404.
- **UI:** operator goal selection/confirmation, campaign progress/budget/stop/loop-stall alerts, candidate vs verified separation, evidence refs only (raw via existing evidence UI scoped reveal), scorecard; EN/VI parity, static export safe query params, no raw HTML/localStorage/console/URL leaks; no fake controls.
- **U6/PH handoff:** implement §2 checklist (artifact-ref registry mapping, metrics, backup/restore/DR refs, ATEC scan, docs/runbook, certification tests), update roadmap §18 counts only after gates + review; addendum task counts separate.
- **Verification:** targeted Go packages; full Go gate `go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1` once (record ok/no-test/fails/skips honest); web `npm test` with repo-root ro mount, `npx tsc --noEmit -p .` only tolerated `e2e/v2-pages.ts:466`, `npm run build`, Playwright if feasible; `git diff --check`; clean status; if embedded IAP roots change refresh context tar + IAP tests; no migration edits.
- **Commit:** `feat(impact): add autonomous impact campaign API UI and acceptance docs`.

## 7. Counts / tracking

- Addendum A1–A8: 8 tasks outside 299 baseline COMPLETE (8 done / 0 remaining; A1 `2929f17`, A2 `aaee30a`, A3 `27fe7a3`, A4 `c82dba0`, A5 `5e8f794`, A6 `ecf447e`, A7 `0da17f2`, A8 `402d64f`).
- Combined tracked progress (with H1–H10): 317 tasks / 206 done / 111 remaining; A1 `2929f17`, A2 `aaee30a`, A3 `27fe7a3`, A4 `c82dba0`, A5 `5e8f794`, A6 `ecf447e`, A7 `0da17f2`, A8 `402d64f`.
- ARTEX Priority 2 (6 tasks) tracked separately; Priority 3 Landlock optional/deferred.
- Update counts only after independent review + gates + merge; never fake pass.

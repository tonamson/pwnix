# Autonomous Impact Planner (A1–A8)

Authorized pentest/red-team harness only. "Maximum impact" means maximum **verified, evidenced impact** inside an authorized engagement/lab with rollback/cleanup and audit — never uncontrolled destructive behavior and never out-of-scope targets.

## Components and canonical reuse

- **A1 `internal/chaingraph`**: one same-engagement impact graph (`BuildImpactGraph`) and canonical state hash (`CanonicalStateHash`) extending the existing U8 chain graph; derived read-model, no second graph.
- **A2 `internal/campaign/impact_score.go`**: `ComputeImpactScore` / `GoalGaps` verified-only scoring and goal gaps over operator-confirmed V3/V4 brief goals, U8 verified chains and V5 verified crypto proof records. Candidate components are reported separately and never added to verified impact.
- **A3 `internal/impactplanner` registry**: action registry read-model adapting existing manifests, M6 internal tools, U3/U5/U8/V4/V5 surfaces and P2 gated-bash. Operator-only and `planner_selectable=false` actions are excluded before any approval or side effect.
- **A4 bounded planner**: plan/execute/observe/re-plan loop with aggregate campaign budget (iterations/actions/no-progress/wall-clock/tokens/caps), LLM call caps, state-hash dedupe, cycle pruning, durable `impact_planner_iteration` event ledger, run checkpoints, approval pauses and kill switch/cleanup. No new schema.
- **A5 `internal/impactverify`**: evaluation-only claim/evidence verifier (strict required fields, sealed evidence hash/scope/tamper/expired checks, deterministic tool-result cross-check, engagement-scoped dedupe). It never writes verified state; transitions are delegated to `verify.Service`, `verify.ChainService` or the V5 verifier.
- **A6 chain/impact integration**: candidate-only `chain_analysis` action; verified chains/severity only through the U8 gate (all members verified + end-to-end `lab_replica` replay + impact record + consumed shared approval).
- **A7 `internal/impactmax`**: benchmark runner, A7 scorecard thresholds and gated live acceptance with honest `live_skips`.
- **A8 API/UI/observability/docs**: authenticated impact routes, `/impact` UI, EN/VI messages, this guide, runbook and acceptance report.

## Operator-confirmed goals and candidate vs verified

Goals come only from the latest operator-approved V3 campaign brief and trusted V4 platform goal coverage. `GET /api/v1/engagements/{id}/impact-goals` returns the confirmed goal set, goal gaps/backing refs, and separate `verified_components` / `candidate_components` with separate `verified_impact` / `candidate_impact` totals. The planner cannot create goals or subgoals; a start request with an unknown, unconfirmed or operator-only action name as a goal is rejected.

- Verified impact requires existing canonical verified records plus sealed evidence (A2 rules); candidate hypotheses/chains/findings appear only as candidates.
- `verified` transitions happen only in existing verification services; LLM output is advisory and can never verify, escalate severity, approve or bypass policy/scope.
- Evidence references are IDs only in graph/ledger/API/UI; raw target evidence stays behind the existing scoped evidence reader/audit and is never returned by impact routes.

## Shared approvals and campaign start

Campaign start is an operator-only route (`POST /api/v1/engagements/{id}/impact-campaigns`) and is classified in the H5 operator-only matrix together with `POST /api/v1/impact-campaigns/{id}/stop`. The route uses strict JSON (`DisallowUnknownFields` plus trailing-content rejection) and authenticates with the operator Bearer token.

Policy is evaluated with the existing `policy.EvaluateV2` action context (`impact_campaign`, risk `medium`): deny rules/archived engagements deny with 403; strict mode and risk-based production require step-up; risk-based lab auto-allows (per-action approvals still pause the planner for operator approval).

When step-up is required and no approval is supplied, the server creates or reuses a pending shared U1 `phase` approval and returns `409 {"error":"step_up_required","approval_id":...,"approval_hash":...,"approval_kind":"phase","required_classes":["impact_campaign","phase"],"reason":...}`. The operator approves/denies through the existing U1 routes (`POST /api/v1/approvals/{id}/approve|deny`). Retrying the exact request with `approval_id` and `approval_hash` pre-validates kind/engagement/run/node/hash/canonical proposed action and then consumes the approval atomically once with `consumed_ref=impact_campaign:<run_id>`. Replay returns 409 `approval_consumed`, expiry returns 409, wrong/tampered hash or proposed action is rejected without consuming, and cross-engagement approvals are denied generically. The canonical hash (`policy.CanonicalApprovalHash("phase", binding)`) binds kind, engagement ID, run ID, node ID, operator-confirmed goal subset and normalized bounded budget. No model-supplied or self-approval field is accepted (strict JSON rejects unknown `approved`/`approved_by` fields).

### Planner action approvals, atomic start claims and concurrency

When the bounded loop reaches an action whose registry entry sets `requires_approval`, the planner creates or reuses exactly one pending shared U1 approval via the existing `approval.Service`/`approvals` table (no duplicate table or route) and pauses before reserving/consuming caps or calling the action executor. Planner action entries with `approval_kind=phase` are rejected at registry validation and action-approval validation because `phase` is reserved for campaign-start step-up. The canonical action approval binding (`impact-action-approval-v2`, `policy.CanonicalApprovalHash(kind, binding)`) is stored in `proposed_action_json`/`invocation_hash` and binds approval kind, engagement ID, run/campaign ID, node ID, goal, action ID, tool name, action class, approval class, risk, canonical action params, plan hash, verified-state hash, action key and the normalized effective campaign budget bounds (`PlannerConfig`). The pause ledger/checkpoint records `approval_id`, `approval_hash`, `approval_kind`, `action_id`, `required_approval_class` and `budget_config`; campaign responses expose `status=approval_wait`, top-level `approval_id`/`approval_hash`/`approval_kind`/`approval_action_id`/`required_approval_class`/`required_classes`/`budget_config`, and nested `pending_approval` (`id`, `hash`, `kind`, `action_id`, `required_class`, `required_classes`, `budget_config`, engagement/run/campaign/node IDs; no secrets or raw evidence).

Effective campaign budget bounds are durable planner state: every ledger record/checkpoint carries `budget_config`, `CampaignState` exposes the persisted bounds, and resume reuses them. Presenting a retry without `budget` preserves the original bounds (for example a 1/1 campaign still stops budget-exhausted with zero remaining iterations/actions); presenting changed budget bounds on an existing campaign is rejected with 409 `conflict` (`campaign budget cannot change`) before any approval consume or planner run, and no duplicate pending approval is created. The UI restores its budget draft and hidden normalized config from `budget_config`/`pending_approval.budget_config` after reload so action-approval retry sends the original effective bounds.

After the operator approves that shared U1 row through `/api/v1/approvals/{id}/approve`, the operator retries the same start/resume request with `approval_id` and `approval_hash` (budget may be omitted to reuse durable bounds). The API distinguishes a phase start approval from a bound action approval; planner action approvals never accept `approval_kind=phase`. The planner validates kind/engagement/run/node/status/expiry/hash/canonical binding including the budget bounds and consumes the action approval atomically once before executing the action, with `consumed_ref=impact_action:<iteration_id>` and the `ActionRequest` carrying the validated ID/hash/kind. Replays return 409 `approval_consumed`, expiry returns 409, and wrong kind/hash/tampered canonical payload/wrong action/goal/run/node is rejected without consuming or executing; cross-engagement approvals are denied generically. A pending action approval cannot satisfy or bypass initial strict-mode/production campaign-start step-up; the phase start approval is still required first. Repeating start while the same pending action approval still matches reuses it without creating duplicate approval rows.

Same-run start/resume requests are serialized by an atomic per-run claim in the API plus a shared planner runtime (`WithConfig` clones share per-campaign locks, active cancellation and claims). The claim happens before approval creation/consumption, ledger writes or action side effects: exactly one concurrent request may run, and an overlapping start/resume for the same run returns 409 `conflict` (`impact campaign is already running`) with no approval, ledger or action side effects, while independent campaigns still run concurrently. Stop cancels the actual active planner instance across clones through the shared runtime and requires cleanup attestation. A terminal campaign with complete cleanup (`completed`, `stopped`, `stalled`, `budget_exhausted`) treats stop as an idempotent no-op; stopping an already completed/terminal or already-stopped campaign does not append a misleading `impact_campaign_stopped` audit event.

Budget request fields (`max_iterations`, `max_actions`, `max_no_progress`, `max_llm_calls_per_iteration`, `max_llm_calls_per_goal`, `max_llm_calls_per_campaign`, `max_wall_clock_seconds`, `max_tokens`, `utility_threshold`) are normalized with the planner defaults and bounded server-side (max iterations 200, actions 500, no-progress 50, wall clock 3600s, tokens 1,000,000, utility threshold 100). Negative, non-integer or out-of-bound values fail closed with 400.

## API routes

All routes require operator auth, are engagement/ownership scoped and fail closed with 503 when the planner/evidence dependencies are not wired:

- `GET /api/v1/engagements/{id}/impact-goals` — operator-confirmed goals/gaps/score read-model (separate verified/candidate components; no raw evidence/secrets; unknown engagement 404).
- `POST /api/v1/engagements/{id}/impact-campaigns` — start/resume a bounded campaign on an existing engagement run with a confirmed goal subset and optional bounded budget; phase step-up and bound action approvals as above; one atomic run claim per campaign (overlapping requests return 409 `conflict` with no side effects); returns `campaign_id`, `run_id`, `status`, `stop_reason`, budget, cleanup attestation, scorecard and, while paused, `pending_approval` ID/hash/kind/action/required-class fields. Synchronous bounded execution through the existing A4 planner/ledger; no duplicate job system.
- `GET /api/v1/impact-campaigns/{id}` — campaign progress, budget, status/stop reason, cleanup attestation and nested A7 scorecard; optional `engagement_id` query must match or returns generic 404.
- `GET /api/v1/impact-campaigns/{id}/iterations?limit=&cursor=` — deterministic bounded pagination (default 50, max 200, opaque cursor) returning only refs/hashes (goal, action, state/plan/result hashes, progress delta, budget snapshot, evidence refs, stop reason, timestamp). Raw prompts/evidence bytes/secrets are never present.
- `GET /api/v1/impact-campaigns/{id}/scorecard` — A7 scorecard fields (`iterations`, `actions`, `verified_impact`, `candidate_impact`, `verified_chains`, `attack_coverage`, `time_to_impact`, `interventions`, `cleanup_attestation_complete`, `fake_claim_rejects`, `loop_stalls`, `budget_exhausted`, `live_skips`) plus campaign metadata and documented thresholds. For live campaigns `fake_claim_rejects` counts durable `llm_reject` records; `live_skips` is `[]` for live campaigns unless a live acceptance run recorded skips.
- `POST /api/v1/impact-campaigns/{id}/stop` — operator kill switch; strict optional `{"reason": "..."}` (sanitized + redacted, max 128 chars); cancels any in-flight planner for the campaign, persists a durable stop record and invokes the existing cleanup orchestrator. Cleanup pending/failed returns 409 `cleanup_pending` and the campaign remains cleanup-incomplete; retrying is idempotent and completes once cleanup succeeds. Auth/ownership/validation denials cause no side effect.

Audit events `impact_campaign_approval_requested`, `impact_campaign_started` and `impact_campaign_stopped` are appended to the existing hash-chained events table with redacted payloads (IDs, goal enums, budget counters, sanitized reason, cleanup ref; no secrets/raw evidence).

## UI (`/impact`)

`web/app/[locale]/impact/page.tsx` renders `ImpactCampaignClient` + `ImpactScorecard` as a static-export route (EN/VI messages with identical keys). Operators select an engagement and existing run, review operator-confirmed goals/gaps, choose a goal subset, explicitly confirm it, set optional budget bounds and start. A step-up error reuses the shared `StepUpNotice` to approve in the Approvals inbox and retry with the prefilled approval ID/hash (never placed in the URL). An action approval pause renders a pending approval panel with the shared approval ID/hash/kind/action/required class, a link to `/approvals?engagement_id=<id>&id=<approval_id>`, and a retry button that sends the prefilled `approval_id`/`approval_hash` with the request (staying client-side and out of the URL); the UI restores the original normalized budget draft from campaign `budget_config`/`pending_approval.budget_config` after reload so retries preserve the approved bounds. The page shows progress/budget, approval-wait/stalled/budget-exhausted/cleanup alerts, candidate vs verified separation, scorecard cards/thresholds/live skips, iteration ledger refs/hashes only, and a confirm-gated stop control with cleanup status; Stop is disabled for a completed/terminal campaign whose cleanup attestation is complete so no misleading stopped action is sent. `?campaign=<id>&engagement=<id>` query parameters are supported; approval credentials, tokens and raw evidence never appear in URLs or UI; no `dangerouslySetInnerHTML`, console logging or direct localStorage use is added.

## U6/PH handoff

## U6/Production Hardening handoff checklist

The addendum adds zero tables and zero migrations (latest applied migration remains `00030_v2_notifications_chains.sql`; next free is `00031`). U6 must register every durable reference, event kind and metric below in its existing artifact-reference registry/audit, metrics/SLOs and backup/restore/DR certification. No fake U6 tables or duplicate registries are introduced here; `internal/impactmax/handoff.go` is the machine-readable contract and `internal/impactmax/handoff_test.go` asserts every item below is documented in the guide, runbook and dated acceptance report.

### Durable references (artifact-reference registry/schema audit)

| Ref kind | Canonical owner | Persistence | U6 registry key | Backup/restore | Description |
|---|---|---|---|---|---|
| `graph_node_source_ref` | internal/chaingraph.ImpactNode.RefID | derived_read_model_no_table | `chaingraph:impact_node.source_ref` | yes | Same-engagement source entity ref (finding/chain/evidence/asset/impact goal) on each impact graph node; rebuilt from canonical rows after restore. |
| `graph_node_evidence_refs` | internal/chaingraph.ImpactNode.EvidenceRefs | derived_read_model_no_table | `chaingraph:impact_node.evidence_refs` | yes | Sealed evidence capture/target-evidence IDs backing a node; raw bytes remain only in the scoped evidence store. |
| `graph_node_metadata_json` | internal/chaingraph.ImpactNode.MetadataJSON | derived_read_model_no_table | `chaingraph:impact_node.metadata_json` | no | Bounded redacted node metadata (IDs/status only, no raw evidence or secrets). |
| `graph_edge_source_refs` | internal/chaingraph.ImpactEdge.FromNodeID/ToNodeID/Kind | derived_read_model_no_table | `chaingraph:impact_edge.source_refs` | yes | Deterministic edge endpoint node IDs and closed edge kind derived from canonical same-engagement records. |
| `graph_edge_evidence_refs` | internal/chaingraph.ImpactEdge.EvidenceRefs | derived_read_model_no_table | `chaingraph:impact_edge.evidence_refs` | yes | Sealed evidence IDs backing an edge; evidence rows/artifacts are preserved by retention/backup. |
| `graph_edge_metadata_json` | internal/chaingraph.ImpactEdge.MetadataJSON | derived_read_model_no_table | `chaingraph:impact_edge.metadata_json` | no | Bounded redacted edge metadata (no raw evidence or secrets). |
| `iteration_ledger_event` | internal/impactplanner.EventKindImpactPlannerIteration (events table) | events.payload_json | `events:impact_planner_iteration` | yes | Durable append-only A4 ledger event (iteration/pause/stop/llm_call/llm_reject) identified by actor_id=campaign_id; never pruned by retention. |
| `iteration_ledger_evidence_refs` | internal/impactplanner.ledgerRecord.EvidenceRefs | events.payload_json | `events:impact_planner_iteration.evidence_refs` | yes | Validated in-engagement evidence IDs recorded per iteration; IDs only, never raw bytes or secrets. |
| `iteration_checkpoint` | internal/impactplanner.saveCheckpoint (checkpoints table, phase=impact_planner) | checkpoints.state_json | `checkpoints:impact_planner` | yes | Durable restart checkpoint carrying campaign ID, goal set, state/plan/result hashes, budget_after, normalized budget_config bounds, stop reason and cleanup attestation ref. |
| `plan_hash` | internal/impactplanner.Plan.Hash / ledgerRecord.PlanHash | events.payload_json+checkpoints.state_json | `events:impact_planner_iteration.plan_hash` | yes | Canonical SHA-256 plan digest (rt-impact-plan-v1) bound into the iteration ledger; no plan text/raw evidence required for restore. |
| `result_hash` | internal/impactplanner.Iteration.ResultHash | events.payload_json+checkpoints.state_json | `events:impact_planner_iteration.result_hash` | yes | Canonical action result hash recorded per iteration; artifact/evidence bytes live in their canonical scoped stores. |
| `state_hash` | internal/chaingraph.CanonicalStateHash / ledgerRecord.StateHashBefore/After | events.payload_json | `events:impact_planner_iteration.state_hash` | yes | Canonical verified-progress state hash; recomputed deterministically after restore from canonical records. |
| `action_key` | internal/impactplanner.ledgerRecord.ActionKey | events.payload_json | `events:impact_planner_iteration.action_key` | yes | Canonical dedupe key (action, args, target, state hash, policy/approval context); supports restart-safe anti-loop guards. |
| `cleanup_attestation_ref` | engine.ImpactPlannerCleanupRunner -> ledgerRecord.CleanupAttestationRef / cleanup_attestation event | events.payload_json+checkpoints.state_json+events(cleanup_attestation) | `events:impact_planner_iteration.cleanup_attestation_ref` | yes | Cleanup attestation hash/ref required before terminal completion; pending/failed cleanup refuses completion. |
| `claim_evidence_ref` | internal/impactverify.Claim EvidenceRef/ToolResultRef/ArtifactSHA256 + internal/evidence | evaluation_only_referenced_existing_rows | `evidence:impactverify_claim_refs` | yes | Evaluation-only claim bindings reference existing sealed evidence captures/target evidence/artifact hashes; evidence rows and artifacts must be preserved. |
| `verification_record_ref` | findings.verification_record_json / finding_chains.verification_record_json + verification_artifact_id | existing_tables | `verify:finding_chain_verification_record` | yes | Existing verify.Service / verify.ChainService verification records, evidence IDs and approval refs consumed by A2/A6; never re-verified or duplicated by the addendum. |
| `approval_ref` | internal/approval.Service (approvals table) campaign-start phase approval and planner action approvals | approvals.proposed_action_json/invocation_hash/consumed_ref | `approvals:impact_campaign_and_action_refs` | yes | Shared U1 approval rows: campaign start uses approval_kind=phase bound to engagement/run/node/goals/budget with consumed_ref impact_campaign:<run_id>; action approvals use impact_action:<iteration_id>. |
| `impact_proof_ref` | internal/impactproof CryptoProofRun/Transfer/TxEvidence + domain.ImpactProof (V4/V5 existing tables) | existing_tables | `impactproof:verified_proof_refs` | yes | Existing V4/V5 verified impact proof records/evidence refs consumed by A2 scoring; never re-verified by the addendum. |
| `scorecard_ref` | internal/impactmax.Scorecard / BuildCampaignScorecard | derived_read_model_no_table | `impactmax:scorecard_derived_refs` | yes | A7 scorecard is derived from the durable ledger/score/chain/graph/cleanup state; no separate table exists and it is rebuilt after restore. |
| `audit_event_ref` | internal/api impact campaign audit events (events table) | events.payload_json | `events:impact_campaign_audit` | yes | Redacted operator audit events impact_campaign_approval_requested/impact_campaign_started/impact_campaign_stopped; never pruned and included in event hash-chain verification. |

### Event kinds (retention/audit/backup coverage)

| Event kind | Canonical owner | Reused | Description |
|---|---|---|---|
| `impact_planner_iteration` | internal/impactplanner | no | A4 durable iteration/pause/stop/LLM ledger event kind. |
| `impact_campaign_approval_requested` | internal/api | no | A8 redacted audit event when a step-up approval is requested for campaign start. |
| `impact_campaign_started` | internal/api | no | A8 redacted audit event after an approved/authorized campaign start. |
| `impact_campaign_stopped` | internal/api | no | A8 redacted audit event after operator stop/kill or idempotent stop retry. |
| `approval_decided` | internal/api + internal/approval | yes | Existing U1 approval decision audit event reused by campaign-start approvals. |
| `cleanup_attestation` | internal/engine cleanup orchestrator | yes | Existing cleanup attestation event referenced by the planner cleanup attestation ref. |
| `cleanup_action` | internal/engine cleanup orchestrator | yes | Existing cleanup action event emitted while draining cleanup rows. |
| `cleanup_failed` | internal/engine cleanup orchestrator | yes | Existing failed cleanup event; keeps completion refused until resolved. |
| `finding_chain_created` | internal/verify.ChainService | yes | Existing U8 candidate chain event consumed by A6 candidate chain analysis. |
| `finding_chain_verified` | internal/verify.ChainService | yes | Existing U8 verified chain event consumed by A2/A6 verified chain progress. |
| `finding_chain_rejected` | internal/verify.ChainService | yes | Existing U8 rejected chain event; rejected chains never count verified. |
| `finding_chain_deduped` | internal/verify.ChainService | yes | Existing U8 dedupe event for same-engagement candidate chains. |

### Metrics and SLOs

| Metric | Type | SLO | Description |
|---|---|---|---|
| `impact_planner_iterations_total` | counter | 100% of durable iteration records accounted for; no secret/raw evidence labels | Planner iterations executed per campaign/engagement from impact_planner_iteration ledger records. |
| `impact_planner_actions_total` | counter | 100% of executed planner actions accounted for | Planner actions executed (ledger iteration records with action_id). |
| `impact_planner_no_progress_stalls_total` | counter | candidate-only additions never reset no-progress | Campaigns stopped with campaign_stalled after MaxNoProgress verified-state non-progress. |
| `impact_planner_cycle_prunes_total` | counter | cycles prune repeated state branches deterministically | Cycle/oscillation action-key prunes recorded by anti-loop guards. |
| `impact_planner_budget_exhausted_total` | counter | aggregate budget exhaustion pauses with no further side effects | Campaigns stopped with campaign_budget_exhausted. |
| `impact_fake_claim_rejects_total` | counter | 0 fake claims/tx/receipts/balances verified | Rejected A5 fake-claim evaluations (benchmark/live acceptance) plus rejected advisory planner proposals/claims recorded as llm_reject. |
| `impact_verified_impact` | gauge | candidate impact never counted as verified (candidate_impact_separate == true) | Verified-only A2 impact score value; candidate impact is reported separately by impact_candidate_impact. |
| `impact_candidate_impact` | gauge | never folded into verified impact | Candidate-only A2 impact score value. |
| `impact_verified_chains_total` | gauge | verified chains require all members verified + end-to-end replay + approval consumed | Count of verified U8 finding chains from A6 ChainProgress. |
| `impact_cleanup_attestation_ratio` | gauge | 1.0 complete cleanup attestation for terminal campaigns; pending/failed refuses completion | Ratio of terminal campaigns with a complete cleanup attestation to terminal campaigns. |
| `impact_operator_secret_leaks_total` | counter | 0 operator-class secret occurrences in graph/ledger/prompts/events/UI/responses | Sentinel/CI scan count of operator-secret leaks across addendum surfaces. |
| `impact_candidate_counted_as_verified_total` | counter | 0 candidate components counted as verified | Regression counter asserted by A2/A7 scorecard separation checks. |

### Backup/restore/DR and restore drill mapping

- Backup/restore must include all durable refs marked Backup/restore = yes: `impact_planner_iteration` ledger events, `impact_planner` checkpoints, shared U1 `approvals` rows, evidence/artifact refs, finding/chain verification records and V4/V5 impact proof refs.
- The restore drill must prove budget/iteration state (iterations/actions/no-progress/budget_after/stop reason/cleanup attestation ref) and verified refs survive by rebuilding `BuildCampaignScorecard` deterministically after restore and comparing the A7 scorecard values; candidate impact must remain separated from verified impact.
- Restore must preserve the event hash chain and never prune `impact_planner_iteration`/impact audit events; no raw evidence is copied into the scorecard or ledger.

### ATEC/security scan handoff

- Raw target evidence is stored only in the existing encrypted evidence store and read through the existing scoped evidence reader/audit (`internal/evidence`); the impact graph, iteration ledger, checkpoints, prompts, events, API responses and UI carry only evidence IDs, hashes and masked metadata.
- Operator secrets must be absent from graph, ledger, prompts, events, API responses, UI and audit. A2/A5/A7 tests plus A8 API/UI tests scan sentinel secrets and raw-evidence sentinels; U6/PH's ATEC/security scan must include these surfaces and fail on any operator secret leak.
- Evidence references shown in the API/UI are IDs only; raw bytes open only through the existing scoped evidence UI/endpoint with audit.

### U6 certification task list and docs/runbook references

1. U6 Task 3 retention artifact-reference registry/schema audit: register the durable reference kinds and event kinds above; unmapped refs fail the audit.
2. U6 Task 4 metrics: expose the metrics/SLO table above and assert the zero-leak / candidate-not-verified / cleanup-attestation SLOs.
3. U6 Task 2 backup/restore/drill: include the backup/restore refs above and verify scorecard/budget reconstruction after restore.
4. U6 Task 5-6 soak/security scans: include the ATEC boundary and operator-secret sentinel checks above.
5. Production Hardening observability/DR/certification tasks: consume the same metric names, backup refs and restore-drill proof; keep `docs/guides/autonomous-impact-planner.md`, `docs/runbooks/impact-campaign.md` and this acceptance report linked from the U6/PH certification docs.

## Honest limitations

- The rtd production wiring constructs the planner with the existing store/A2/A4/A6/A7 services, chain-analysis candidate runner and cleanup adapter, but the rtd-side action executor fails closed for real sandbox/tool actions because rtd does not own the worker tool runtime; bounded iterations record failure/stall and cleanup rather than fabricating success. Real tool execution remains with the existing engine worker protocol.
- Gated live lab acceptance is never claimed by default; A7's `LiveAcceptanceRunner` records exact skip reasons when dind/localstack/QEMU/crypto lab are unavailable.
- No U6/PH packages exist on main yet; the handoff mapping above is the certification contract for U6/PH to register, and no fake U6 tables were added.

# Runbook — Autonomous Impact Campaign

Authorized pentest/red-team harness only. Run impact campaigns only inside an active, authorized engagement with an approved campaign brief and confirmed impact goals. Never use this to target out-of-scope systems or to perform uncontrolled destructive actions.

## Preconditions

1. Engagement is active and within its authorized validity window; its policy has valid approval mode/allowed packs and caps.
2. An approved campaign brief version exists with the impact goals you intend to use (V3/V4 goals). The planner cannot invent goals; `GET /api/v1/engagements/{id}/impact-goals` shows confirmed goals and gaps.
3. An existing run in the engagement is available (`POST /api/v1/engagements/{id}/runs` or the UI) because campaign ID equals run ID and the canonical start approval binds engagement/run/node/goals/budget.
4. Operator auth token is available locally (never paste tokens or approval hashes into URLs, tickets or docs).
5. For strict mode or risk-based production policy, expect step-up approval on campaign start. When the planner reaches an action that requires approval, it creates/reuses a pending shared U1 action approval and pauses (`approval_wait`) before any action side effect; approve it in Approvals and retry the exact request with that action approval's `approval_id`/`approval_hash`.

## Start from UI

1. Open `/{locale}/impact` (static export) and select the engagement and run.
2. Review confirmed goals/gaps and verified vs candidate components. Raw evidence is not shown here; use the existing scoped evidence viewer/audit when raw bytes are required.
3. Select a goal subset, tick the explicit confirmation checkbox, optionally set bounded budget fields, and click **Start impact campaign**.
4. If `step_up_required` appears, approve the U1 `phase` approval in Approvals, then click **Retry with approved credentials** with the prefilled approval ID/hash. Expired, tampered or replayed approvals are rejected.
5. If the campaign pauses with `approval_wait` and shows a pending action approval, open the linked approval in Approvals and approve it, then click **Retry with action approval** with the prefilled action approval ID/hash. The UI restores the original normalized budget draft (`budget_config`) after reload, so retrying without budget changes preserves the approved bounds; changed budget bounds are rejected with 409 `conflict`. The startup phase approval cannot be substituted for a bound action approval (planner actions with `approval_kind=phase` are rejected at validation); expired, tampered, wrong-binding or replayed approvals are rejected without executing the action.

## Start from API (operator shell)

```sh
# List confirmed goals first.
curl -sS -H "Authorization: Bearer $PWNIX_TOKEN" \
  "$API/api/v1/engagements/$ENGAGEMENT_ID/impact-goals"

# Start (first call may return 409 step_up_required with approval_id/hash).
curl -sS -X POST -H "Authorization: Bearer $PWNIX_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"run_id":"'$RUN_ID'","goals":["info_exposure"],"budget":{"max_iterations":10,"max_actions":20}}' \
  "$API/api/v1/engagements/$ENGAGEMENT_ID/impact-campaigns"

# Approve the shared U1 approval, then retry the exact request with:
# "approval_id":"<id>","approval_hash":"<hash>"
curl -sS -X POST -H "Authorization: Bearer $PWNIX_TOKEN" \
  -H 'Content-Type: application/json' -d '{"reason":"operator approved bounded impact campaign"}' \
  "$API/api/v1/approvals/$APPROVAL_ID/approve"

# If the start response is 201 with status=approval_wait, read the pending action
# approval fields (approval_id, approval_hash, approval_kind, approval_action_id,
# required_approval_class, budget_config, pending_approval), approve that shared
# U1 row, then retry the same request with those approval_id/approval_hash values.
# Omitting budget reuses the durable effective budget bounds (budget_config); a
# different budget is rejected with 409 conflict before consuming the approval.
# The action approval is single-use (consumed_ref=impact_action:<iteration_id>).
# The phase start approval cannot substitute for it, and a concurrent start/resume
# for the same run returns 409 conflict (impact campaign is already running) with
# no side effects.
```

## Monitor progress and scorecard

- `GET /api/v1/impact-campaigns/{id}`: status (`running`, `approval_wait`, `completed`, `stalled`, `budget_exhausted`, `stopped`), stop reason, budget counters, durable `budget_config` bounds, pending approval fields (`approval_id`/`approval_hash`/`approval_kind`/`approval_action_id`/`required_approval_class`/`required_classes`/`pending_approval`), cleanup attestation ref/complete and nested scorecard.
- `GET /api/v1/impact-campaigns/{id}/iterations?limit=50&cursor=...`: deterministic refs/hashes only (plan/result/state hashes, action, goal, progress delta, evidence IDs). Raw prompts/evidence/secrets are never returned.
- `GET /api/v1/impact-campaigns/{id}/scorecard`: A7 fields and thresholds. Always read `verified_impact` separately from `candidate_impact`; verified chains/impact require existing verification records and evidence, never advisory planner output. `fake_claim_rejects` counts durable rejected advisory proposal/claim records for live campaigns; `live_skips` is `[]` for live campaigns unless a live acceptance run recorded skips.
- Alerts: `approval_wait` (open the linked Approvals row using `pending_approval.id`/`approval_id` and retry with `approval_id`/`approval_hash`), `campaign_stalled` (no verified-state progress/cycles; review goal gaps), `campaign_budget_exhausted` (aggregate budget/cap), cleanup pending (completion refused). A terminal campaign (`completed`, `stopped`, `stalled`, `budget_exhausted`) with complete cleanup treats stop as an idempotent no-op; repeated stop on an already completed/terminal/stopped campaign appends no misleading stopped audit event.

## Stop / kill switch and cleanup

- UI: click **Stop campaign**, optionally enter a sanitized reason, confirm. API: `POST /api/v1/impact-campaigns/{id}/stop` with `{"reason":"..."}` (strict JSON, max 128 chars; reason is sanitized/redacted in responses/audit).
- Stop cancels any in-flight planner, writes a durable stop record and calls the existing cleanup orchestrator.
- If cleanup is pending or failed, the API returns `409 cleanup_pending` and `cleanup_attestation_complete=false`; completion is refused. Resolve cleanup and retry stop; retry is idempotent and records the complete attestation ref.
- Verify the cleanup attestation ref and `cleanup_attestation_complete=true` before closing the engagement. Audit events `impact_campaign_started` / `impact_campaign_stopped` contain redacted metadata only.

## Common errors

| Status / code | Meaning / action |
|---|---|
| 401 `unauthorized` | Missing/expired operator token; reconnect via local bootstrap. |
| 403 `forbidden` / `policy_denied` | Cross-engagement run/node/approval or engagement policy deny/archived engagement; no side effect occurred. |
| 404 `not_found` | Unknown engagement/run/node/campaign or mismatched `engagement_id` query. |
| 409 `step_up_required` | Approve shared U1 approval then retry exact body with `approval_id`/`approval_hash`. |
| 409 `approval_consumed` / expired / 400 `approval_hash_mismatch` | Single-use approval replay, expiry or tampered goal/budget/approval; request a new approval; do not reuse. |
| 409 `conflict` (already running) | Another start/resume for the same run is in flight; wait for it to finish or stop it; rejected concurrent request has no side effects. |
| 409 `conflict` (`campaign budget cannot change`) | Action-approval resume presented different budget bounds; omit `budget` to reuse `budget_config` or use the original bounds. No approval consumed/side effect. |
| 409 `cleanup_pending` | Cleanup incomplete/failed; fix cleanup and retry stop. |
| 400 `bad_request` | Strict JSON unknown/trailing fields, invalid goal subset, invalid budget bounds or oversized stop reason. |
| 503 `unavailable` | Impact planner/evidence dependency not wired; check rtd startup configuration. |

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

## Verification checklist

- Run targeted Go tests, full package gates and web tests/build/Playwright as documented in `docs/superpowers/reports/2026-12-23-pwnix-impact-max-acceptance.md` (using the shared Docker lock).
- Confirm no raw evidence/operator secret sentinel appears in API/UI/events/ledger; confirm candidate impact is never counted as verified; confirm cleanup attestation is required for stop completion.
- Record honest skips/limitations; never claim a live lab run that was skipped.

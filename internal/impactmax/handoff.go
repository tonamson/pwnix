package impactmax

// Autonomous Impact Maximization Task A8: U6/Production Hardening handoff
// registry. The addendum introduces no new database table, so this package
// does not invent U6 retention/backup/metrics tables. Instead it publishes the
// complete durable reference, event-kind, metric/SLO and backup/restore
// mapping that U6's existing artifact-reference registry, operational metrics
// and backup/restore certification must cover. The A8 acceptance test asserts
// that docs/guides/autonomous-impact-planner.md,
// docs/runbooks/impact-campaign.md and the dated acceptance report document
// every item below.

// DurableRefSpec documents one durable reference created or reused by the
// Autonomous Impact Maximization addendum and how U6 must register it.
type DurableRefSpec struct {
	Kind           string `json:"kind"`
	CanonicalOwner string `json:"canonical_owner"`
	Persistence    string `json:"persistence"`
	U6RegistryKey  string `json:"u6_registry_key"`
	BackupRestore  bool   `json:"backup_restore"`
	Description    string `json:"description"`
}

// EventKindSpec documents one event kind created or reused by the addendum.
type EventKindSpec struct {
	Kind           string `json:"kind"`
	CanonicalOwner string `json:"canonical_owner"`
	Reused         bool   `json:"reused"`
	Description    string `json:"description"`
}

// MetricSpec documents one operational metric/SLO required for the U6 and
// Production Hardening observability handoff.
type MetricSpec struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	SLO         string `json:"slo"`
	Description string `json:"description"`
}

// AddendumDurableRefs returns the complete U6 artifact-reference registry
// mapping for durable references created/reused by A1-A8.
func AddendumDurableRefs() []DurableRefSpec {
	return []DurableRefSpec{
		{
			Kind:           "graph_node_source_ref",
			CanonicalOwner: "internal/chaingraph.ImpactNode.RefID",
			Persistence:    "derived_read_model_no_table",
			U6RegistryKey:  "chaingraph:impact_node.source_ref",
			BackupRestore:  true,
			Description:    "Same-engagement source entity ref (finding/chain/evidence/asset/impact goal) on each impact graph node; rebuilt from canonical rows after restore.",
		},
		{
			Kind:           "graph_node_evidence_refs",
			CanonicalOwner: "internal/chaingraph.ImpactNode.EvidenceRefs",
			Persistence:    "derived_read_model_no_table",
			U6RegistryKey:  "chaingraph:impact_node.evidence_refs",
			BackupRestore:  true,
			Description:    "Sealed evidence capture/target-evidence IDs backing a node; raw bytes remain only in the scoped evidence store.",
		},
		{
			Kind:           "graph_node_metadata_json",
			CanonicalOwner: "internal/chaingraph.ImpactNode.MetadataJSON",
			Persistence:    "derived_read_model_no_table",
			U6RegistryKey:  "chaingraph:impact_node.metadata_json",
			BackupRestore:  false,
			Description:    "Bounded redacted node metadata (IDs/status only, no raw evidence or secrets).",
		},
		{
			Kind:           "graph_edge_source_refs",
			CanonicalOwner: "internal/chaingraph.ImpactEdge.FromNodeID/ToNodeID/Kind",
			Persistence:    "derived_read_model_no_table",
			U6RegistryKey:  "chaingraph:impact_edge.source_refs",
			BackupRestore:  true,
			Description:    "Deterministic edge endpoint node IDs and closed edge kind derived from canonical same-engagement records.",
		},
		{
			Kind:           "graph_edge_evidence_refs",
			CanonicalOwner: "internal/chaingraph.ImpactEdge.EvidenceRefs",
			Persistence:    "derived_read_model_no_table",
			U6RegistryKey:  "chaingraph:impact_edge.evidence_refs",
			BackupRestore:  true,
			Description:    "Sealed evidence IDs backing an edge; evidence rows/artifacts are preserved by retention/backup.",
		},
		{
			Kind:           "graph_edge_metadata_json",
			CanonicalOwner: "internal/chaingraph.ImpactEdge.MetadataJSON",
			Persistence:    "derived_read_model_no_table",
			U6RegistryKey:  "chaingraph:impact_edge.metadata_json",
			BackupRestore:  false,
			Description:    "Bounded redacted edge metadata (no raw evidence or secrets).",
		},
		{
			Kind:           "iteration_ledger_event",
			CanonicalOwner: "internal/impactplanner.EventKindImpactPlannerIteration (events table)",
			Persistence:    "events.payload_json",
			U6RegistryKey:  "events:impact_planner_iteration",
			BackupRestore:  true,
			Description:    "Durable append-only A4 ledger event (iteration/pause/stop/llm_call/llm_reject) identified by actor_id=campaign_id; never pruned by retention.",
		},
		{
			Kind:           "iteration_ledger_evidence_refs",
			CanonicalOwner: "internal/impactplanner.ledgerRecord.EvidenceRefs",
			Persistence:    "events.payload_json",
			U6RegistryKey:  "events:impact_planner_iteration.evidence_refs",
			BackupRestore:  true,
			Description:    "Validated in-engagement evidence IDs recorded per iteration; IDs only, never raw bytes or secrets.",
		},
		{
			Kind:           "iteration_checkpoint",
			CanonicalOwner: "internal/impactplanner.saveCheckpoint (checkpoints table, phase=impact_planner)",
			Persistence:    "checkpoints.state_json",
			U6RegistryKey:  "checkpoints:impact_planner",
			BackupRestore:  true,
			Description:    "Durable restart checkpoint carrying campaign ID, goal set, state/plan/result hashes, budget_after, stop reason and cleanup attestation ref.",
		},
		{
			Kind:           "plan_hash",
			CanonicalOwner: "internal/impactplanner.Plan.Hash / ledgerRecord.PlanHash",
			Persistence:    "events.payload_json+checkpoints.state_json",
			U6RegistryKey:  "events:impact_planner_iteration.plan_hash",
			BackupRestore:  true,
			Description:    "Canonical SHA-256 plan digest (rt-impact-plan-v1) bound into the iteration ledger; no plan text/raw evidence required for restore.",
		},
		{
			Kind:           "result_hash",
			CanonicalOwner: "internal/impactplanner.Iteration.ResultHash",
			Persistence:    "events.payload_json+checkpoints.state_json",
			U6RegistryKey:  "events:impact_planner_iteration.result_hash",
			BackupRestore:  true,
			Description:    "Canonical action result hash recorded per iteration; artifact/evidence bytes live in their canonical scoped stores.",
		},
		{
			Kind:           "state_hash",
			CanonicalOwner: "internal/chaingraph.CanonicalStateHash / ledgerRecord.StateHashBefore/After",
			Persistence:    "events.payload_json",
			U6RegistryKey:  "events:impact_planner_iteration.state_hash",
			BackupRestore:  true,
			Description:    "Canonical verified-progress state hash; recomputed deterministically after restore from canonical records.",
		},
		{
			Kind:           "action_key",
			CanonicalOwner: "internal/impactplanner.ledgerRecord.ActionKey",
			Persistence:    "events.payload_json",
			U6RegistryKey:  "events:impact_planner_iteration.action_key",
			BackupRestore:  true,
			Description:    "Canonical dedupe key (action, args, target, state hash, policy/approval context); supports restart-safe anti-loop guards.",
		},
		{
			Kind:           "cleanup_attestation_ref",
			CanonicalOwner: "engine.ImpactPlannerCleanupRunner -> ledgerRecord.CleanupAttestationRef / cleanup_attestation event",
			Persistence:    "events.payload_json+checkpoints.state_json+events(cleanup_attestation)",
			U6RegistryKey:  "events:impact_planner_iteration.cleanup_attestation_ref",
			BackupRestore:  true,
			Description:    "Cleanup attestation hash/ref required before terminal completion; pending/failed cleanup refuses completion.",
		},
		{
			Kind:           "claim_evidence_ref",
			CanonicalOwner: "internal/impactverify.Claim EvidenceRef/ToolResultRef/ArtifactSHA256 + internal/evidence",
			Persistence:    "evaluation_only_referenced_existing_rows",
			U6RegistryKey:  "evidence:impactverify_claim_refs",
			BackupRestore:  true,
			Description:    "Evaluation-only claim bindings reference existing sealed evidence captures/target evidence/artifact hashes; evidence rows and artifacts must be preserved.",
		},
		{
			Kind:           "verification_record_ref",
			CanonicalOwner: "findings.verification_record_json / finding_chains.verification_record_json + verification_artifact_id",
			Persistence:    "existing_tables",
			U6RegistryKey:  "verify:finding_chain_verification_record",
			BackupRestore:  true,
			Description:    "Existing verify.Service / verify.ChainService verification records, evidence IDs and approval refs consumed by A2/A6; never re-verified or duplicated by the addendum.",
		},
		{
			Kind:           "approval_ref",
			CanonicalOwner: "internal/approval.Service (approvals table) campaign-start phase approval and planner action approvals",
			Persistence:    "approvals.proposed_action_json/invocation_hash/consumed_ref",
			U6RegistryKey:  "approvals:impact_campaign_and_action_refs",
			BackupRestore:  true,
			Description:    "Shared U1 approval rows: campaign start uses approval_kind=phase bound to engagement/run/node/goals/budget with consumed_ref impact_campaign:<run_id>; action approvals use impact_action:<iteration_id>.",
		},
		{
			Kind:           "impact_proof_ref",
			CanonicalOwner: "internal/impactproof CryptoProofRun/Transfer/TxEvidence + domain.ImpactProof (V4/V5 existing tables)",
			Persistence:    "existing_tables",
			U6RegistryKey:  "impactproof:verified_proof_refs",
			BackupRestore:  true,
			Description:    "Existing V4/V5 verified impact proof records/evidence refs consumed by A2 scoring; never re-verified by the addendum.",
		},
		{
			Kind:           "scorecard_ref",
			CanonicalOwner: "internal/impactmax.Scorecard / BuildCampaignScorecard",
			Persistence:    "derived_read_model_no_table",
			U6RegistryKey:  "impactmax:scorecard_derived_refs",
			BackupRestore:  true,
			Description:    "A7 scorecard is derived from the durable ledger/score/chain/graph/cleanup state; no separate table exists and it is rebuilt after restore.",
		},
		{
			Kind:           "audit_event_ref",
			CanonicalOwner: "internal/api impact campaign audit events (events table)",
			Persistence:    "events.payload_json",
			U6RegistryKey:  "events:impact_campaign_audit",
			BackupRestore:  true,
			Description:    "Redacted operator audit events impact_campaign_approval_requested/impact_campaign_started/impact_campaign_stopped; never pruned and included in event hash-chain verification.",
		},
	}
}

// AddendumEventKinds returns every event kind created or reused by the
// addendum for the U6 retention/backup/audit schema audit.
func AddendumEventKinds() []EventKindSpec {
	return []EventKindSpec{
		{Kind: "impact_planner_iteration", CanonicalOwner: "internal/impactplanner", Reused: false, Description: "A4 durable iteration/pause/stop/LLM ledger event kind."},
		{Kind: "impact_campaign_approval_requested", CanonicalOwner: "internal/api", Reused: false, Description: "A8 redacted audit event when a step-up approval is requested for campaign start."},
		{Kind: "impact_campaign_started", CanonicalOwner: "internal/api", Reused: false, Description: "A8 redacted audit event after an approved/authorized campaign start."},
		{Kind: "impact_campaign_stopped", CanonicalOwner: "internal/api", Reused: false, Description: "A8 redacted audit event after operator stop/kill or idempotent stop retry."},
		{Kind: "approval_decided", CanonicalOwner: "internal/api + internal/approval", Reused: true, Description: "Existing U1 approval decision audit event reused by campaign-start approvals."},
		{Kind: "cleanup_attestation", CanonicalOwner: "internal/engine cleanup orchestrator", Reused: true, Description: "Existing cleanup attestation event referenced by the planner cleanup attestation ref."},
		{Kind: "cleanup_action", CanonicalOwner: "internal/engine cleanup orchestrator", Reused: true, Description: "Existing cleanup action event emitted while draining cleanup rows."},
		{Kind: "cleanup_failed", CanonicalOwner: "internal/engine cleanup orchestrator", Reused: true, Description: "Existing failed cleanup event; keeps completion refused until resolved."},
		{Kind: "finding_chain_created", CanonicalOwner: "internal/verify.ChainService", Reused: true, Description: "Existing U8 candidate chain event consumed by A6 candidate chain analysis."},
		{Kind: "finding_chain_verified", CanonicalOwner: "internal/verify.ChainService", Reused: true, Description: "Existing U8 verified chain event consumed by A2/A6 verified chain progress."},
		{Kind: "finding_chain_rejected", CanonicalOwner: "internal/verify.ChainService", Reused: true, Description: "Existing U8 rejected chain event; rejected chains never count verified."},
		{Kind: "finding_chain_deduped", CanonicalOwner: "internal/verify.ChainService", Reused: true, Description: "Existing U8 dedupe event for same-engagement candidate chains."},
	}
}

// AddendumMetricSpecs returns the metrics/SLOs required for the U6/Production
// Hardening observability handoff. Names and SLOs are fixed contract strings;
// no numbers are fabricated.
func AddendumMetricSpecs() []MetricSpec {
	return []MetricSpec{
		{Name: "impact_planner_iterations_total", Type: "counter", SLO: "100% of durable iteration records accounted for; no secret/raw evidence labels", Description: "Planner iterations executed per campaign/engagement from impact_planner_iteration ledger records."},
		{Name: "impact_planner_actions_total", Type: "counter", SLO: "100% of executed planner actions accounted for", Description: "Planner actions executed (ledger iteration records with action_id)."},
		{Name: "impact_planner_no_progress_stalls_total", Type: "counter", SLO: "candidate-only additions never reset no-progress", Description: "Campaigns stopped with campaign_stalled after MaxNoProgress verified-state non-progress."},
		{Name: "impact_planner_cycle_prunes_total", Type: "counter", SLO: "cycles prune repeated state branches deterministically", Description: "Cycle/oscillation action-key prunes recorded by anti-loop guards."},
		{Name: "impact_planner_budget_exhausted_total", Type: "counter", SLO: "aggregate budget exhaustion pauses with no further side effects", Description: "Campaigns stopped with campaign_budget_exhausted."},
		{Name: "impact_fake_claim_rejects_total", Type: "counter", SLO: "0 fake claims/tx/receipts/balances verified", Description: "Rejected A5 fake-claim evaluations (benchmark/live acceptance) plus rejected advisory planner proposals/claims recorded as llm_reject."},
		{Name: "impact_verified_impact", Type: "gauge", SLO: "candidate impact never counted as verified (candidate_impact_separate == true)", Description: "Verified-only A2 impact score value; candidate impact is reported separately by impact_candidate_impact."},
		{Name: "impact_candidate_impact", Type: "gauge", SLO: "never folded into verified impact", Description: "Candidate-only A2 impact score value."},
		{Name: "impact_verified_chains_total", Type: "gauge", SLO: "verified chains require all members verified + end-to-end replay + approval consumed", Description: "Count of verified U8 finding chains from A6 ChainProgress."},
		{Name: "impact_cleanup_attestation_ratio", Type: "gauge", SLO: "1.0 complete cleanup attestation for terminal campaigns; pending/failed refuses completion", Description: "Ratio of terminal campaigns with a complete cleanup attestation to terminal campaigns."},
		{Name: "impact_operator_secret_leaks_total", Type: "counter", SLO: "0 operator-class secret occurrences in graph/ledger/prompts/events/UI/responses", Description: "Sentinel/CI scan count of operator-secret leaks across addendum surfaces."},
		{Name: "impact_candidate_counted_as_verified_total", Type: "counter", SLO: "0 candidate components counted as verified", Description: "Regression counter asserted by A2/A7 scorecard separation checks."},
	}
}

// AddendumBackupRestoreRefs returns the durable reference kinds whose rows
// must survive backup/restore and be validated by the U6/PH restore drill.
func AddendumBackupRestoreRefs() []string {
	out := make([]string, 0, len(AddendumDurableRefs()))
	for _, spec := range AddendumDurableRefs() {
		if spec.BackupRestore {
			out = append(out, spec.Kind)
		}
	}
	return out
}

package operatorsurface

import "strings"

// OperatorOnlyCategory classifies an operator-only surface. These surfaces are
// never exposed as agent tool specs, never planner-selectable and never
// proposed as agent actions.
type OperatorOnlyCategory string

const (
	OperatorOnlyCategoryApprovalDecision        OperatorOnlyCategory = "approval_decision"
	OperatorOnlyCategoryEngagementConfirmation  OperatorOnlyCategory = "engagement_confirmation"
	OperatorOnlyCategoryEngagementControl       OperatorOnlyCategory = "engagement_control"
	OperatorOnlyCategoryScopeControl            OperatorOnlyCategory = "scope_control"
	OperatorOnlyCategoryBriefConfirmation       OperatorOnlyCategory = "brief_confirmation"
	OperatorOnlyCategoryPlanConfirmation        OperatorOnlyCategory = "plan_confirmation"
	OperatorOnlyCategoryDestinationRegistration OperatorOnlyCategory = "destination_registration"
	OperatorOnlyCategoryMainnetSettings         OperatorOnlyCategory = "mainnet_settings"
	OperatorOnlyCategoryWaiver                  OperatorOnlyCategory = "waiver"
	OperatorOnlyCategoryProviderAuthSettings    OperatorOnlyCategory = "provider_auth_settings"
	OperatorOnlyCategoryRawEvidenceRead         OperatorOnlyCategory = "raw_evidence_read"
	OperatorOnlyCategoryOperatorSettings        OperatorOnlyCategory = "operator_settings"
	OperatorOnlyCategoryOperatorAction          OperatorOnlyCategory = "operator_action"
	OperatorOnlyCategoryPOCExecution            OperatorOnlyCategory = "poc_execution"
	OperatorOnlyCategoryReportExport            OperatorOnlyCategory = "report_export"
)

// OperatorOnlySurface is one declarative operator-only action/API route row.
// Action (and every alias) must never appear as an agent tool spec name.
// Method/Path use the exact chi route pattern registered by internal/api.
type OperatorOnlySurface struct {
	Action   string               `json:"action"`
	Category OperatorOnlyCategory `json:"category"`
	Summary  string               `json:"summary"`
	Method   string               `json:"method,omitempty"`
	Path     string               `json:"path,omitempty"`
	Aliases  []string             `json:"aliases,omitempty"`
}

var operatorOnlyMatrix = []OperatorOnlySurface{
	// --- approvals / decisions / confirmations -----------------------------
	{Action: "create_approval", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator creates or requests a shared approval record", Method: "POST", Path: "/api/v1/approvals"},
	{Action: "clear_approvals", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator bulk-clears decided approval records", Method: "POST", Path: "/api/v1/approvals/clear"},
	{Action: "approve_approval", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator approves a shared approval record", Method: "POST", Path: "/api/v1/approvals/{id}/approve", Aliases: []string{"approve_action", "confirm_approval", "confirm_action"}},
	{Action: "deny_approval", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator denies a shared approval record", Method: "POST", Path: "/api/v1/approvals/{id}/deny", Aliases: []string{"deny_action"}},
	{Action: "confirm_assistant_action", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator confirms a pending assistant proposal action", Method: "POST", Path: "/api/v1/assistant/actions/{id}/confirm", Aliases: []string{"confirm_assistant_proposal"}},
	{Action: "reject_assistant_action", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator rejects a pending assistant proposal action", Method: "POST", Path: "/api/v1/assistant/actions/{id}/reject", Aliases: []string{"reject_action", "reject_assistant_proposal"}},
	{Action: "verify_finding_chain", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator verifies a finding chain", Method: "POST", Path: "/api/v1/chains/{id}/verify", Aliases: []string{"approve_finding_chain"}},
	{Action: "reject_finding_chain", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator rejects a finding chain", Method: "POST", Path: "/api/v1/chains/{id}/reject"},
	{Action: "verify_evidence", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator verifies or rejects target evidence", Method: "POST", Path: "/api/v1/evidence/{id}/verify", Aliases: []string{"approve_evidence"}},
	{Action: "request_crypto_proof_approvals", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator requests tool and impact approvals for a crypto proof", Method: "POST", Path: "/api/v1/crypto-proofs/{proofID}/approvals", Aliases: []string{"request_proof_approvals"}},
	{Action: "approve_crypto_proof", Category: OperatorOnlyCategoryApprovalDecision, Summary: "Operator approves a crypto proof transfer", Method: "POST", Path: "/api/v1/crypto-proofs/{proofID}/approve"},

	{Action: "run_coverage_validation", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator enqueues an attack coverage validation job", Method: "POST", Path: "/api/v1/attack-coverage/validate"},
	{Action: "create_platform_target", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates an assigned-sandbox platform target", Method: "POST", Path: "/api/v1/engagements/{id}/platform-targets"},
	{Action: "set_platform_target_status", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator disables or revokes an assigned-sandbox platform target", Method: "POST", Path: "/api/v1/engagements/{id}/platform-targets/{targetID}/status"},
	{Action: "authorize_mobile_device", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator authorizes an assigned mobile device", Method: "POST", Path: "/api/v1/engagements/{id}/mobile/devices"},
	{Action: "revoke_mobile_device", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator revokes an assigned mobile device", Method: "POST", Path: "/api/v1/engagements/{id}/mobile/devices/{deviceID}/revoke"},
	{Action: "authorize_mobile_app", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator authorizes a provided mobile app artifact", Method: "POST", Path: "/api/v1/engagements/{id}/mobile/apps"},
	{Action: "revoke_mobile_app", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator revokes a mobile app authorization", Method: "POST", Path: "/api/v1/engagements/{id}/mobile/apps/{appID}/revoke"},
	{Action: "bootstrap_k8s_kubeconfig", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator bootstraps and seals the assigned-cluster kubeconfig", Method: "POST", Path: "/api/v1/engagements/{id}/k8s/bootstrap"},

	// --- engagement / scope / brief / plan confirmations -------------------
	{Action: "create_engagement", Category: OperatorOnlyCategoryEngagementControl, Summary: "Operator creates an engagement", Method: "POST", Path: "/api/v1/engagements", Aliases: []string{"confirm_engagement"}},
	{Action: "update_engagement", Category: OperatorOnlyCategoryEngagementControl, Summary: "Operator updates engagement metadata", Method: "PUT", Path: "/api/v1/engagements/{id}"},
	{Action: "delete_engagement", Category: OperatorOnlyCategoryEngagementControl, Summary: "Operator deletes an engagement", Method: "DELETE", Path: "/api/v1/engagements/{id}"},
	{Action: "activate_engagement", Category: OperatorOnlyCategoryEngagementConfirmation, Summary: "Operator activates an engagement", Method: "POST", Path: "/api/v1/engagements/{id}/activate", Aliases: []string{"confirm_engagement_activation"}},
	{Action: "archive_engagement", Category: OperatorOnlyCategoryEngagementConfirmation, Summary: "Operator archives an engagement", Method: "POST", Path: "/api/v1/engagements/{id}/archive"},
	{Action: "verify_lab_targets", Category: OperatorOnlyCategoryEngagementConfirmation, Summary: "Operator re-runs lab target onboarding for a declared-lab engagement", Method: "POST", Path: "/api/v1/engagements/{id}/verify-lab-targets"},
	{Action: "create_scope_rule", Category: OperatorOnlyCategoryScopeControl, Summary: "Operator creates a scope rule", Method: "POST", Path: "/api/v1/engagements/{id}/scope-rules", Aliases: []string{"apply_scope"}},
	{Action: "delete_scope_rule", Category: OperatorOnlyCategoryScopeControl, Summary: "Operator deletes a scope rule", Method: "DELETE", Path: "/api/v1/engagements/{id}/scope-rules/{ruleID}"},
	{Action: "map_merge_nodes", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator merges two map nodes into one identity", Method: "POST", Path: "/api/v1/engagements/{id}/map/merge"},
	{Action: "map_split_node", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator splits a merged map node identity", Method: "POST", Path: "/api/v1/engagements/{id}/map/split"},
	{Action: "delete_map_override", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator undoes a map identity override", Method: "DELETE", Path: "/api/v1/engagements/{id}/map/override/{overrideID}"},
	{Action: "update_policy", Category: OperatorOnlyCategoryScopeControl, Summary: "Operator updates engagement policy", Method: "PUT", Path: "/api/v1/engagements/{id}/policy", Aliases: []string{"update_engagement_policy"}},
	{Action: "update_campaign_policy", Category: OperatorOnlyCategoryScopeControl, Summary: "Operator updates campaign policy", Method: "PUT", Path: "/api/v1/engagements/{id}/policy/campaign"},
	{Action: "authorize_app", Category: OperatorOnlyCategoryEngagementConfirmation, Summary: "Operator authorizes an app target", Method: "POST", Path: "/api/v1/campaigns/{id}/app-authorizations"},
	{Action: "create_asset", Category: OperatorOnlyCategoryEngagementControl, Summary: "Operator creates a topology asset", Method: "POST", Path: "/api/v1/engagements/{id}/assets"},
	{Action: "create_segment", Category: OperatorOnlyCategoryEngagementControl, Summary: "Operator creates a network segment", Method: "POST", Path: "/api/v1/engagements/{id}/segments"},
	{Action: "create_campaign", Category: OperatorOnlyCategoryEngagementControl, Summary: "Operator creates a campaign", Method: "POST", Path: "/api/v1/campaigns"},
	{Action: "confirm_campaign_brief", Category: OperatorOnlyCategoryBriefConfirmation, Summary: "Operator confirms a campaign brief version", Method: "POST", Path: "/api/v1/campaigns/{id}/briefs/{version}/confirm", Aliases: []string{"confirm_brief", "approve_campaign_brief"}},
	{Action: "confirm_campaign_plan", Category: OperatorOnlyCategoryPlanConfirmation, Summary: "Operator confirms a campaign plan", Method: "POST", Path: "/api/v1/campaigns/{id}/plans/{plan_id}/confirm", Aliases: []string{"confirm_plan", "approve_campaign_plan"}},
	{Action: "confirm_campaign_scope_proposal", Category: OperatorOnlyCategoryScopeControl, Summary: "Operator confirms a campaign scope proposal", Method: "POST", Path: "/api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm", Aliases: []string{"confirm_scope_proposal", "approve_scope_proposal"}},
	{Action: "start_impact_campaign", Category: OperatorOnlyCategoryEngagementControl, Summary: "Operator starts a bounded autonomous impact campaign", Method: "POST", Path: "/api/v1/engagements/{id}/impact-campaigns", Aliases: []string{"start_autonomous_impact_campaign"}},
	{Action: "stop_impact_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops an autonomous impact campaign and requires cleanup attestation", Method: "POST", Path: "/api/v1/impact-campaigns/{id}/stop", Aliases: []string{"kill_impact_campaign"}},

	// --- waivers ------------------------------------------------------------
	{Action: "waive_campaign_report", Category: OperatorOnlyCategoryWaiver, Summary: "Operator waives a campaign report requirement", Method: "POST", Path: "/api/v1/campaigns/{id}/report-waiver", Aliases: []string{"waive_report"}},
	{Action: "waive_crypto_proof", Category: OperatorOnlyCategoryWaiver, Summary: "Operator waives a crypto proof requirement", Method: "POST", Path: "/api/v1/crypto-proofs/{proofID}/waiver", Aliases: []string{"waive_crypto"}},

	// --- destination registration / mainnet settings ------------------------
	{Action: "list_crypto_destinations", Category: OperatorOnlyCategoryDestinationRegistration, Summary: "Operator lists registered crypto destinations", Method: "GET", Path: "/api/v1/engagements/{id}/crypto-destinations", Aliases: []string{"list_destinations"}},
	{Action: "register_crypto_destination", Category: OperatorOnlyCategoryDestinationRegistration, Summary: "Operator registers a crypto destination", Method: "POST", Path: "/api/v1/engagements/{id}/crypto-destinations", Aliases: []string{"register_destination", "create_crypto_destination"}},
	{Action: "delete_crypto_destination", Category: OperatorOnlyCategoryDestinationRegistration, Summary: "Operator revokes a crypto destination", Method: "DELETE", Path: "/api/v1/engagements/{id}/crypto-destinations", Aliases: []string{"revoke_crypto_destination"}},
	{Action: "delete_crypto_destination_by_id", Category: OperatorOnlyCategoryDestinationRegistration, Summary: "Operator revokes a crypto destination by id", Method: "DELETE", Path: "/api/v1/engagements/{id}/crypto-destinations/{destID}", Aliases: []string{"revoke_crypto_destination_by_id"}},
	{Action: "get_crypto_config", Category: OperatorOnlyCategoryMainnetSettings, Summary: "Operator reads engagement crypto/mainnet configuration", Method: "GET", Path: "/api/v1/engagements/{id}/crypto-config", Aliases: []string{"get_mainnet_settings"}},
	{Action: "update_crypto_config", Category: OperatorOnlyCategoryMainnetSettings, Summary: "Operator updates engagement crypto/mainnet configuration", Method: "PUT", Path: "/api/v1/engagements/{id}/crypto-config", Aliases: []string{"enable_mainnet", "update_mainnet_settings"}},
	{Action: "get_crypto_settings", Category: OperatorOnlyCategoryMainnetSettings, Summary: "Operator reads global crypto/mainnet settings", Method: "GET", Path: "/api/v1/settings/crypto", Aliases: []string{"get_crypto_global_settings"}},
	{Action: "update_crypto_settings", Category: OperatorOnlyCategoryMainnetSettings, Summary: "Operator updates global crypto/mainnet settings", Method: "PUT", Path: "/api/v1/settings/crypto", Aliases: []string{"update_crypto_global_settings", "enable_mainnet_global"}},

	// --- crypto proof operator actions --------------------------------------
	{Action: "create_crypto_proof", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates a crypto proof run", Method: "POST", Path: "/api/v1/engagements/{id}/crypto-proofs", Aliases: []string{"create_proof"}},
	{Action: "preview_crypto_proof", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator previews a crypto sweep", Method: "POST", Path: "/api/v1/crypto-proofs/{proofID}/preview"},
	{Action: "sign_crypto_proof_preview", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator signs a crypto sweep preview", Method: "POST", Path: "/api/v1/crypto-proofs/{proofID}/preview/sign", Aliases: []string{"sign_preview"}},
	{Action: "execute_crypto_proof", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator executes a crypto sweep proof", Method: "POST", Path: "/api/v1/crypto-proofs/{proofID}/execute", Aliases: []string{"execute_crypto_sweep"}},
	{Action: "verify_crypto_proof", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator verifies a crypto proof", Method: "POST", Path: "/api/v1/crypto-proofs/{proofID}/verify", Aliases: []string{"verify_crypto_sweep"}},
	{Action: "list_crypto_capabilities", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads crypto capability status", Method: "GET", Path: "/api/v1/crypto/capabilities"},

	// --- U4 PoC execution / report export -----------------------------------
	{Action: "build_poc_package", Category: OperatorOnlyCategoryPOCExecution, Summary: "Operator builds a redacted PoC package", Method: "POST", Path: "/api/v1/pocs/{id}/package", Aliases: []string{"create_poc_package"}},
	{Action: "submit_poc_replay", Category: OperatorOnlyCategoryPOCExecution, Summary: "Operator submits an approved PoC replay", Method: "POST", Path: "/api/v1/pocs/{id}/replays", Aliases: []string{"execute_poc_replay", "run_poc_replay"}},
	{Action: "retest_finding", Category: OperatorOnlyCategoryPOCExecution, Summary: "Operator re-runs a finding's http PoC against the target to check whether it is fixed", Method: "POST", Path: "/api/v1/findings/{id}/retest"},
	{Action: "export_report", Category: OperatorOnlyCategoryReportExport, Summary: "Operator exports an approved profile report", Method: "GET", Path: "/api/v1/reports/{id}/export", Aliases: []string{"export_profile_report"}},
	{Action: "export_run_report", Category: OperatorOnlyCategoryReportExport, Summary: "Operator exports a run report", Method: "GET", Path: "/api/v1/runs/{id}/report/export"},
	{Action: "export_engagement_report", Category: OperatorOnlyCategoryReportExport, Summary: "Operator exports an engagement report", Method: "GET", Path: "/api/v1/engagements/{id}/report/export"},

	// --- raw evidence reads -------------------------------------------------
	{Action: "read_raw_evidence", Category: OperatorOnlyCategoryRawEvidenceRead, Summary: "Operator reads raw target evidence bytes", Method: "GET", Path: "/api/v1/evidence/{id}/raw", Aliases: []string{"get_evidence_raw", "read_evidence_raw"}},
	{Action: "read_raw_artifact", Category: OperatorOnlyCategoryRawEvidenceRead, Summary: "Operator reads raw artifact content", Method: "GET", Path: "/api/v1/artifacts/{id}/content", Aliases: []string{"get_artifact_content"}},
	{Action: "audit_artifact_copy_access", Category: OperatorOnlyCategoryRawEvidenceRead, Summary: "Operator records a copy access audit for authorized target evidence", Method: "POST", Path: "/api/v1/artifacts/{id}/access", Aliases: []string{"record_artifact_copy_access"}},

	// --- provider/auth/secret settings --------------------------------------
	{Action: "bootstrap_auth", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator bootstraps the operator auth token", Method: "POST", Path: "/api/v1/auth/bootstrap", Aliases: []string{"create_operator_token"}},
	{Action: "create_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator creates a provider profile with secrets", Method: "POST", Path: "/api/v1/providers"},
	{Action: "update_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator updates a provider profile with secrets", Method: "PUT", Path: "/api/v1/providers/{id}"},
	{Action: "delete_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator deletes a provider profile", Method: "DELETE", Path: "/api/v1/providers/{id}"},
	{Action: "test_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator tests provider credentials", Method: "POST", Path: "/api/v1/providers/{id}/test"},
	{Action: "probe_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator probes provider connectivity", Method: "POST", Path: "/api/v1/providers/{id}/probe"},
	{Action: "probe_provider_cyber", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator audits whether a provider/model will answer offensive-security prompts", Method: "POST", Path: "/api/v1/providers/{id}/probe-cyber"},
	{Action: "create_credential", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator creates an engagement credential", Method: "POST", Path: "/api/v1/engagements/{id}/credentials"},
	{Action: "revoke_credential", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator revokes an engagement credential", Method: "POST", Path: "/api/v1/credentials/{id}/revoke"},
	{Action: "create_cloud_account", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator registers a cloud account", Method: "POST", Path: "/api/v1/engagements/{id}/cloud/accounts"},
	{Action: "delete_cloud_account", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator deletes a cloud account", Method: "DELETE", Path: "/api/v1/engagements/{id}/cloud/accounts/{accountID}"},
	{Action: "create_cloud_credential", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator stores a cloud credential", Method: "POST", Path: "/api/v1/engagements/{id}/cloud/credentials"},
	{Action: "revoke_cloud_credential", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator revokes a cloud credential", Method: "POST", Path: "/api/v1/engagements/{id}/cloud/credentials/{credID}/revoke"},

	// --- V4 platform operator actions ---------------------------------------
	{Action: "upload_app_artifact", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator uploads an app artifact for REA", Method: "POST", Path: "/api/v1/app-artifacts"},
	{Action: "create_rea_analysis", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates an REA analysis job", Method: "POST", Path: "/api/v1/campaigns/{id}/rea-analyses"},
	{Action: "create_app_target", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator registers an app target", Method: "POST", Path: "/api/v1/campaigns/{id}/app-targets"},
	{Action: "register_device", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator registers a mobile device", Method: "POST", Path: "/api/v1/campaigns/{id}/devices"},
	{Action: "create_platform_lab", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates a platform lab", Method: "POST", Path: "/api/v1/campaigns/{id}/labs"},
	{Action: "create_campaign_lab_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator imports a campaign lab source", Method: "POST", Path: "/api/v1/campaigns/{id}/labs/source"},
	{Action: "promote_campaign_lab_live", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator promotes a campaign lab live", Method: "POST", Path: "/api/v1/campaigns/{id}/labs/{lab_id}/promote", Aliases: []string{"promote_lab_live"}},
	{Action: "rescan_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts a new scan run for a campaign (manual rescan)", Method: "POST", Path: "/api/v1/campaigns/{id}/rescan"},
	{Action: "start_platform_lab", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts a platform lab", Method: "POST", Path: "/api/v1/campaigns/{id}/labs/{lab_id}/start"},
	{Action: "stop_platform_lab", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops a platform lab", Method: "POST", Path: "/api/v1/campaigns/{id}/labs/{lab_id}/stop"},
	{Action: "replay_platform_lab", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator replays a platform lab", Method: "POST", Path: "/api/v1/campaigns/{id}/labs/{lab_id}/replay"},
	{Action: "start_mitm_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts a MITM lab session", Method: "POST", Path: "/api/v1/campaigns/{id}/mitm-sessions"},
	{Action: "stop_mitm_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops a MITM lab session", Method: "POST", Path: "/api/v1/mitm-sessions/{id}/stop"},
	{Action: "stop_lab_service", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops a lab service", Method: "POST", Path: "/api/v1/engagements/{id}/lab/services/{serviceID}/stop"},

	// --- supervisor / assistant chat and operator workflow actions ----------
	{Action: "create_supervisor_thread", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator opens an engagement-scoped supervisor thread", Method: "POST", Path: "/api/v1/engagements/{id}/threads"},
	{Action: "create_supervisor_thread_from_body", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates a supervisor thread via the global thread endpoint", Method: "POST", Path: "/api/v1/supervisor/threads"},
	{Action: "post_supervisor_message", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator posts a message to a supervisor thread", Method: "POST", Path: "/api/v1/supervisor/threads/{id}/messages"},
	{Action: "set_supervisor_message_feedback", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator rates a supervisor message", Method: "PUT", Path: "/api/v1/supervisor/threads/{id}/messages/{messageId}/feedback"},
	{Action: "clear_supervisor_message_feedback", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator clears supervisor message feedback", Method: "DELETE", Path: "/api/v1/supervisor/threads/{id}/messages/{messageId}/feedback"},
	{Action: "create_assistant_thread", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator opens a global assistant thread", Method: "POST", Path: "/api/v1/assistant/threads"},
	{Action: "post_assistant_message", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator posts a message to an assistant thread", Method: "POST", Path: "/api/v1/assistant/threads/{id}/messages"},
	{Action: "delete_assistant_message", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator permanently deletes an assistant message", Method: "DELETE", Path: "/api/v1/assistant/threads/{id}/messages/{messageId}"},
	{Action: "delete_assistant_thread", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator permanently deletes an entire assistant conversation", Method: "DELETE", Path: "/api/v1/assistant/threads/{id}"},
	{Action: "set_assistant_message_feedback", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator rates an assistant message", Method: "PUT", Path: "/api/v1/assistant/threads/{id}/messages/{messageId}/feedback"},
	{Action: "clear_assistant_message_feedback", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator clears assistant message feedback", Method: "DELETE", Path: "/api/v1/assistant/threads/{id}/messages/{messageId}/feedback"},
	{Action: "update_case_item_status", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator updates a run case item status", Method: "PATCH", Path: "/api/v1/runs/{id}/case-items/{itemID}"},

	// --- profiles / playbooks / run / findings / loot / sessions ------------
	{Action: "start_playbook_run", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts a playbook run", Method: "POST", Path: "/api/v1/engagements/{id}/playbook-runs"},
	{Action: "set_playbook_enabled", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator enables or disables a playbook", Method: "PUT", Path: "/api/v1/playbooks/{id}/enabled"},
	{Action: "run_cve_watch", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator triggers CVE watch", Method: "POST", Path: "/api/v1/engagements/{id}/cve-watch/run"},
	{Action: "create_run", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates a run", Method: "POST", Path: "/api/v1/engagements/{id}/runs"},
	{Action: "pause_run", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator pauses a run", Method: "POST", Path: "/api/v1/runs/{id}/pause"},
	{Action: "resume_run", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator resumes a run", Method: "POST", Path: "/api/v1/runs/{id}/resume"},
	{Action: "stop_run", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops a run", Method: "POST", Path: "/api/v1/runs/{id}/stop"},
	{Action: "rebuild_run_report", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator rebuilds a run report", Method: "POST", Path: "/api/v1/runs/{id}/report/rebuild"},
	{Action: "create_finding", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates a canonical finding", Method: "POST", Path: "/api/v1/findings"},
	{Action: "bind_finding_evidence", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator binds evidence to a finding", Method: "POST", Path: "/api/v1/findings/{id}/evidence"},
	{Action: "create_finding_chain", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates a finding chain", Method: "POST", Path: "/api/v1/findings/{id}/chains"},
	{Action: "create_loot", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stores loot", Method: "POST", Path: "/api/v1/loot"},
	{Action: "update_loot", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator updates loot", Method: "PUT", Path: "/api/v1/loot/{id}"},
	{Action: "create_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator creates a session", Method: "POST", Path: "/api/v1/sessions"},
	{Action: "stop_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops a session", Method: "POST", Path: "/api/v1/sessions/{id}/stop"},
	{Action: "rotate_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator rotates a session", Method: "POST", Path: "/api/v1/sessions/{id}/rotate"},
	{Action: "create_session_action", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator records a session action", Method: "POST", Path: "/api/v1/sessions/{id}/actions"},

	// --- operator settings --------------------------------------------------
	{Action: "get_rate_limit_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads rate-limit settings", Method: "GET", Path: "/api/v1/settings/rate-limits"},
	{Action: "update_rate_limit_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates rate-limit settings", Method: "PUT", Path: "/api/v1/settings/rate-limits"},
	{Action: "get_operational_metrics", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads the read-only operational health metrics snapshot", Method: "GET", Path: "/api/v1/metrics/operational"},
	{Action: "get_retention_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads retention policy and last run summary", Method: "GET", Path: "/api/v1/settings/retention"},
	{Action: "update_retention_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates retention policy", Method: "PUT", Path: "/api/v1/settings/retention"},
	{Action: "get_llm_prompt_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads the global LLM system-prompt setting", Method: "GET", Path: "/api/v1/settings/llm-prompt"},
	{Action: "update_llm_prompt_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates the global LLM system-prompt override", Method: "PUT", Path: "/api/v1/settings/llm-prompt"},
	{Action: "reset_llm_prompt_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator resets the global LLM system prompt to the config default", Method: "DELETE", Path: "/api/v1/settings/llm-prompt"},
	{Action: "run_retention", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests a retention dry-run or apply job", Method: "POST", Path: "/api/v1/retention/run"},
	{Action: "get_effective_l3_rate", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads effective L3 rate settings", Method: "GET", Path: "/api/v1/settings/rate-limits/effective-l3"},
	{Action: "list_command_rules", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator lists dangerous-command rules", Method: "GET", Path: "/api/v1/settings/command-guard"},
	{Action: "create_command_rule", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator creates a dangerous-command rule", Method: "POST", Path: "/api/v1/settings/command-guard"},
	{Action: "update_command_rule", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates a dangerous-command rule", Method: "PUT", Path: "/api/v1/settings/command-guard/{id}"},
	{Action: "delete_command_rule", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator deletes a dangerous-command rule", Method: "DELETE", Path: "/api/v1/settings/command-guard/{id}"},
	{Action: "list_rate_limit_rules", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator lists rate-limit rules", Method: "GET", Path: "/api/v1/settings/rate-limits/rules"},
	{Action: "create_rate_limit_rule", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator creates a rate-limit rule", Method: "POST", Path: "/api/v1/settings/rate-limits/rules"},
	{Action: "update_rate_limit_rule", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates a rate-limit rule", Method: "PUT", Path: "/api/v1/settings/rate-limits/rules/{id}"},
	{Action: "delete_rate_limit_rule", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator deletes a rate-limit rule", Method: "DELETE", Path: "/api/v1/settings/rate-limits/rules/{id}"},
	{Action: "get_cloud_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads cloud settings", Method: "GET", Path: "/api/v1/settings/cloud", Aliases: []string{"get_cloud_global_settings"}},
	{Action: "update_cloud_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates cloud settings", Method: "PUT", Path: "/api/v1/settings/cloud"},
	{Action: "get_lab_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads lab settings", Method: "GET", Path: "/api/v1/settings/lab", Aliases: []string{"get_lab_global_settings"}},
	{Action: "update_lab_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates lab settings", Method: "PUT", Path: "/api/v1/settings/lab"},
	{Action: "get_intel_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads intel settings", Method: "GET", Path: "/api/v1/settings/cve-research"},
	{Action: "update_intel_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates intel settings", Method: "PUT", Path: "/api/v1/settings/cve-research"},
	{Action: "get_curator_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads curator settings", Method: "GET", Path: "/api/v1/settings/cve-research/curator"},
	{Action: "update_curator_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates curator settings", Method: "PUT", Path: "/api/v1/settings/cve-research/curator"},
	{Action: "list_intel_providers", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator lists intel provider settings", Method: "GET", Path: "/api/v1/settings/cve-research/providers"},
	{Action: "create_intel_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator creates an intel provider", Method: "POST", Path: "/api/v1/settings/cve-research/providers"},
	{Action: "update_intel_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator updates an intel provider", Method: "PUT", Path: "/api/v1/settings/cve-research/providers/{id}"},
	{Action: "delete_intel_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator deletes an intel provider", Method: "DELETE", Path: "/api/v1/settings/cve-research/providers/{id}"},
	{Action: "test_intel_provider", Category: OperatorOnlyCategoryProviderAuthSettings, Summary: "Operator tests an intel provider", Method: "POST", Path: "/api/v1/settings/cve-research/providers/{id}/test"},
	{Action: "get_training_capture_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads training capture settings", Method: "GET", Path: "/api/v1/settings/training-capture"},
	{Action: "update_training_capture_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates training capture settings", Method: "PUT", Path: "/api/v1/settings/training-capture"},
	{Action: "get_oast_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads OAST settings", Method: "GET", Path: "/api/v1/settings/oast"},
	{Action: "update_oast_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates OAST settings", Method: "PUT", Path: "/api/v1/settings/oast"},
	{Action: "get_anonymity_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads masked Tor anonymity settings", Method: "GET", Path: "/api/v1/settings/anonymity"},
	{Action: "update_anonymity_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates Tor anonymity settings and reapplies OAST policy", Method: "PUT", Path: "/api/v1/settings/anonymity"},
	{Action: "test_anonymity_tor", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator runs the Tor health/bootstrap check", Method: "POST", Path: "/api/v1/settings/anonymity/test"},
	{Action: "configure_partner_engagement", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator configures an M11 partner engagement", Method: "PUT", Path: "/api/v1/engagements/{id}/partner"},
	{Action: "add_partner_target", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator adds a partner target", Method: "POST", Path: "/api/v1/engagements/{id}/partner/targets"},
	{Action: "delete_partner_target", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator removes a partner target", Method: "DELETE", Path: "/api/v1/engagements/{id}/partner/targets/{targetID}"},
	{Action: "rotate_partner_anonymity", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator rotates the partner Tor circuit/profile", Method: "POST", Path: "/api/v1/engagements/{id}/partner/anonymity/rotate"},
	{Action: "ack_partner_notification", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator acknowledges a local partner notification", Method: "POST", Path: "/api/v1/partner/notifications/{id}/ack"},
	{Action: "build_partner_flag_manifest", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator builds and persists the partner flag manifest for an operation", Method: "POST", Path: "/api/v1/partner/operations/{id}/flag-manifest"},
	{Action: "request_partner_asset_approval", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests V5 approvals for a partner flag asset sweep", Method: "POST", Path: "/api/v1/partner/operations/{id}/asset-approval"},
	{Action: "update_partner_collection_custody", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator appends a custody transition to a partner collection", Method: "POST", Path: "/api/v1/partner/collections/{id}/custody"},
	{Action: "purge_partner_retention", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator runs partner retention purge for expired raw flags", Method: "POST", Path: "/api/v1/partner/retention/purge"},
	{Action: "partner_confirm_anonymity", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator attaches partner confirmation to an anonymity proof", Method: "POST", Path: "/api/v1/partner/operations/{id}/anonymity/partner-confirmation"},
	{Action: "generate_partner_dev_report", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator generates a partner developer fix report", Method: "POST", Path: "/api/v1/engagements/{id}/partner/reports/dev"},
	{Action: "build_partner_scorecard", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator builds a blue-team detection scorecard", Method: "POST", Path: "/api/v1/partner/operations/{id}/scorecard"},
	{Action: "capture_partner_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts a partner source capture over an approved U1 session", Method: "POST", Path: "/api/v1/engagements/{id}/partner/source/capture"},
	{Action: "resume_partner_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator resumes a partner source transfer", Method: "POST", Path: "/api/v1/engagements/{id}/partner/source/{transferID}/resume"},
	{Action: "handoff_partner_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator hands off a finalized partner source archive to U5 whitebox", Method: "POST", Path: "/api/v1/engagements/{id}/partner/source/{transferID}/handoff"},
	{Action: "list_notification_channels", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator lists notification channels", Method: "GET", Path: "/api/v1/settings/notifications"},
	{Action: "create_notification_channel", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator creates a notification channel", Method: "POST", Path: "/api/v1/settings/notifications"},
	{Action: "update_notification_channel", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates a notification channel", Method: "PUT", Path: "/api/v1/settings/notifications/{id}"},
	{Action: "delete_notification_channel", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator deletes a notification channel", Method: "DELETE", Path: "/api/v1/settings/notifications/{id}"},
	{Action: "test_notification_channel", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator tests a notification channel", Method: "POST", Path: "/api/v1/settings/notifications/{id}/test"},
	{Action: "list_notification_deliveries", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator lists notification deliveries", Method: "GET", Path: "/api/v1/settings/notifications/{id}/deliveries"},
	{Action: "get_distill_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads knowledge distiller settings", Method: "GET", Path: "/api/v1/settings/cve-knowledge-distiller"},
	{Action: "update_distill_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates knowledge distiller settings", Method: "PUT", Path: "/api/v1/settings/cve-knowledge-distiller"},
	{Action: "get_auto_verify_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads CVE auto-verify settings", Method: "GET", Path: "/api/v1/settings/cve-auto-verify"},
	{Action: "update_auto_verify_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates CVE auto-verify settings", Method: "PUT", Path: "/api/v1/settings/cve-auto-verify"},
	{Action: "get_rea_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator reads REA settings", Method: "GET", Path: "/api/v1/settings/rea"},
	{Action: "update_rea_settings", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator updates REA settings", Method: "PUT", Path: "/api/v1/settings/rea"},
	{Action: "probe_rea_provider", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator probes an REA provider", Method: "POST", Path: "/api/v1/settings/rea/{provider_id}/probe"},
	{Action: "list_capabilities", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator lists platform capabilities", Method: "GET", Path: "/api/v1/settings/capabilities"},
	{Action: "probe_capability", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator probes a platform capability", Method: "POST", Path: "/api/v1/settings/capabilities/{name}/probe"},
	{Action: "list_tool_profiles", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator lists lazy tool profiles", Method: "GET", Path: "/api/v1/settings/tool-profiles"},
	{Action: "verify_tool_profile", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator verifies a lazy tool profile", Method: "POST", Path: "/api/v1/settings/tool-profiles/{name}/verify"},

	// --- operator control actions -------------------------------------------
	{Action: "start_auto_verify_research", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts CVE auto-verify research", Method: "POST", Path: "/api/v1/cve-auto-verify/research"},
	{Action: "start_auto_verify_batch", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts a CVE auto-verify batch", Method: "POST", Path: "/api/v1/cve-auto-verify/batch"},
	{Action: "pause_auto_verify", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator pauses CVE auto-verify", Method: "POST", Path: "/api/v1/cve-auto-verify/pause"},
	{Action: "resume_auto_verify", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator resumes CVE auto-verify", Method: "POST", Path: "/api/v1/cve-auto-verify/resume"},
	{Action: "compile_cve_distill", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator compiles a CVE distiller doc", Method: "POST", Path: "/api/v1/cve-distill/compile"},
	{Action: "batch_cve_distill", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts a CVE distiller batch", Method: "POST", Path: "/api/v1/cve-distill/batch"},
	{Action: "pause_cve_distill", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator pauses CVE distiller", Method: "POST", Path: "/api/v1/cve-distill/pause"},
	{Action: "resume_cve_distill", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator resumes CVE distiller", Method: "POST", Path: "/api/v1/cve-distill/resume"},
	{Action: "delete_distill_doc", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator deletes a distiller doc", Method: "DELETE", Path: "/api/v1/cve-distill/docs/{cve_id}"},
	{Action: "promote_distill_doc", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator promotes a distiller doc", Method: "POST", Path: "/api/v1/cve-distill/docs/{cve_id}/promote"},
	{Action: "run_curator", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator runs curator", Method: "POST", Path: "/api/v1/curator/run"},
	{Action: "pause_curator", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator pauses curator", Method: "POST", Path: "/api/v1/curator/pause"},
	{Action: "resume_curator", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator resumes curator", Method: "POST", Path: "/api/v1/curator/resume"},
	{Action: "stop_curator", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops curator", Method: "POST", Path: "/api/v1/curator/stop"},
	{Action: "rebuild_kb_fts", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator rebuilds KB FTS index", Method: "POST", Path: "/api/v1/kb/rebuild-fts"},
	{Action: "ingest_kb_pack", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator ingests an offline KB pack", Method: "POST", Path: "/api/v1/kb/packs/ingest"},
	{Action: "refresh_kb_packs", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator refreshes KB packs", Method: "POST", Path: "/api/v1/kb/packs/refresh"},
	{Action: "delete_kb_cve", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator deletes a KB CVE", Method: "DELETE", Path: "/api/v1/kb/{cve_id}"},
	{Action: "reset_iap_fixture", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator resets an IAP fixture", Method: "POST", Path: "/api/v1/iap/fixtures/{id}/reset"},

	// --- V2 U5 zero-day research operator actions ---------------------------
	{Action: "upload_research_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator uploads an archive or registers an allowlisted repo source", Method: "POST", Path: "/api/v1/sources"},
	{Action: "index_research_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator enqueues source indexing", Method: "POST", Path: "/api/v1/sources/{id}/index"},
	{Action: "build_research_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests an approval-gated sandboxed source build", Method: "POST", Path: "/api/v1/sources/{id}/build"},
	{Action: "scan_research_source", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests an approval-gated static scan", Method: "POST", Path: "/api/v1/sources/{id}/static-scan"},
	{Action: "compare_research_source_variants", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator runs local patch variant analysis", Method: "POST", Path: "/api/v1/sources/{id}/patch-variants"},
	{Action: "diff_research_sources", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator computes a bounded source diff", Method: "POST", Path: "/api/v1/sources/{id}/diff"},
	{Action: "import_research_patch", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator imports an advisory patch record", Method: "POST", Path: "/api/v1/research/patches"},
	{Action: "refresh_research_patches", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator enqueues offline patch pack refresh", Method: "POST", Path: "/api/v1/research/patches/refresh"},
	{Action: "generate_fuzz_harness", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator generates a local fuzz harness artifact", Method: "POST", Path: "/api/v1/fuzz-harnesses"},
	{Action: "start_fuzz_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests an approval-gated fuzz campaign", Method: "POST", Path: "/api/v1/fuzz-campaigns"},
	{Action: "stop_fuzz_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops a fuzz campaign", Method: "POST", Path: "/api/v1/fuzz-campaigns/{id}/stop"},
	{Action: "minimize_fuzz_crash", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator enqueues bounded crash minimization", Method: "POST", Path: "/api/v1/fuzz-crashes/{id}/minimize"},
	{Action: "convert_fuzz_crash", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator converts a crash into a candidate research finding", Method: "POST", Path: "/api/v1/fuzz-crashes/{id}/convert"},
	{Action: "start_research_experiment", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts an approval-gated research experiment", Method: "POST", Path: "/api/v1/research/experiments"},
	{Action: "start_research_replica", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests an approval-gated lab replica", Method: "POST", Path: "/api/v1/research/replicas"},
	{Action: "stop_research_replica", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops a lab replica", Method: "POST", Path: "/api/v1/research/replicas/{id}/stop"},
	{Action: "start_oast_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests an approval-gated self-hosted OAST session", Method: "POST", Path: "/api/v1/research/oast/sessions"},
	{Action: "poll_oast_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator polls OAST interactions", Method: "POST", Path: "/api/v1/research/oast/sessions/{id}/poll"},
	{Action: "stop_oast_session", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops an OAST session", Method: "POST", Path: "/api/v1/research/oast/sessions/{id}/stop"},
	{Action: "verify_research_finding", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests research verification replay", Method: "POST", Path: "/api/v1/research/findings/{id}/verify"},
	{Action: "request_research_cve_candidate", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator requests a CVE candidate report", Method: "POST", Path: "/api/v1/research/findings/{id}/cve-candidate"},

	// --- M12 L4/L5 autonomous APT operator actions -------------------------
	{Action: "m12_start_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts an operator-confirmed M12 autonomous APT campaign", Method: "POST", Path: "/api/v1/engagements/{id}/m12/campaigns"},
	{Action: "m12_pause_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator pauses an M12 autonomous APT campaign", Method: "POST", Path: "/api/v1/m12/campaigns/{id}/pause"},
	{Action: "m12_resume_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator resumes an M12 autonomous APT campaign", Method: "POST", Path: "/api/v1/m12/campaigns/{id}/resume"},
	{Action: "m12_stop_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator stops an M12 autonomous APT campaign", Method: "POST", Path: "/api/v1/m12/campaigns/{id}/stop"},
	{Action: "m12_kill_campaign", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator activates the M12 kill switch for a campaign", Method: "POST", Path: "/api/v1/m12/campaigns/{id}/kill"},
	{Action: "m12_start_vulnresearch", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts M12 L5 vulnerability research", Method: "POST", Path: "/api/v1/engagements/{id}/m12/vulnresearch"},
	{Action: "m12_start_exploit_generation", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator starts M12 L5 exploit/PoC synthesis and verification", Method: "POST", Path: "/api/v1/engagements/{id}/m12/exploit-candidates"},
	{Action: "m12_create_telemetry_source", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator registers an M12 telemetry source", Method: "POST", Path: "/api/v1/engagements/{id}/m12/telemetry-sources"},
	{Action: "m12_set_telemetry_enabled", Category: OperatorOnlyCategoryOperatorSettings, Summary: "Operator enables or disables an M12 telemetry source", Method: "PUT", Path: "/api/v1/engagements/{id}/m12/telemetry-sources/{sourceID}/enabled"},
	{Action: "m12_collect_telemetry", Category: OperatorOnlyCategoryOperatorAction, Summary: "Operator collects and normalizes M12 telemetry", Method: "POST", Path: "/api/v1/engagements/{id}/m12/telemetry-sources/{sourceID}/collect"},
	{Action: "m12_decrypt_exfil_job", Category: OperatorOnlyCategoryRawEvidenceRead, Summary: "Operator decrypts a completed M12 exfil job (operator-only raw data access)", Method: "POST", Path: "/api/v1/m12/exfil-jobs/{id}/decrypt"},
}

// OperatorOnlyMatrix returns a deep copy of the declarative operator-only
// surface matrix. It is intentionally data-only: operator-only surfaces never
// become ToolMatrix entries or agent tool specs.
func OperatorOnlyMatrix() []OperatorOnlySurface {
	out := make([]OperatorOnlySurface, len(operatorOnlyMatrix))
	for i, surface := range operatorOnlyMatrix {
		out[i] = surface
		out[i].Aliases = append([]string(nil), surface.Aliases...)
	}
	return out
}

func normalizeOperatorOnlyPath(path string) string {
	path = strings.TrimSpace(path)
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

// IsOperatorOnlyAction reports whether name is a declared operator-only action
// or alias. Matching is exact after trimming whitespace.
func IsOperatorOnlyAction(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for _, surface := range operatorOnlyMatrix {
		if surface.Action == name {
			return true
		}
		for _, alias := range surface.Aliases {
			if alias == name {
				return true
			}
		}
	}
	return false
}

// OperatorOnlyAPIRoute returns the declared operator-only surface for an exact
// HTTP method + chi route pattern. Paths are compared trailing-slash-insensitively.
func OperatorOnlyAPIRoute(method, path string) (OperatorOnlySurface, bool) {
	method = strings.ToUpper(strings.TrimSpace(method))
	path = normalizeOperatorOnlyPath(path)
	for _, surface := range operatorOnlyMatrix {
		if surface.Method != "" && surface.Method == method && normalizeOperatorOnlyPath(surface.Path) == path {
			cp := surface
			cp.Aliases = append([]string(nil), surface.Aliases...)
			return cp, true
		}
	}
	return OperatorOnlySurface{}, false
}

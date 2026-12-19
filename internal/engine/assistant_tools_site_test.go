package engine

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/playbooks"
)

func TestAssistantToolsSiteFiltersAndReaders(t *testing.T) {
	h := newHarness(t)
	now := seedAssistantSite(t, h)
	tools := newAssistantTools(t, h)

	// Engagement summary carries safe scope and policy state.
	payload, isErr := invokeAssistantTool(t, tools, "get_engagement", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	scope := payload["scope_rules"].([]any)
	require.Len(t, scope, 1)
	require.Equal(t, "example.com", scope[0].(map[string]any)["value"])
	policy := payload["policy"].(map[string]any)
	require.Equal(t, "risk_based", policy["approval_mode"])
	require.Equal(t, true, payload["engagement"].(map[string]any)["authorized"])

	// Missing IDs are stable not_found results.
	for _, tc := range []struct{ name, args string }{
		{"get_engagement", `{"engagement_id":"missing"}`},
		{"get_run", `{"run_id":"missing"}`},
		{"get_finding", `{"finding_id":"missing"}`},
		{"get_topology", `{"engagement_id":"eng-1","asset_id":"missing"}`},
	} {
		body, ierr := invokeAssistantTool(t, tools, tc.name, tc.args)
		require.True(t, ierr, tc.name)
		require.Equal(t, "not_found", body["error"], tc.name)
	}

	// Findings filters are applied exactly.
	require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
		ID: "finding-low", EngagementID: testEngagementID, RunID: "run-1",
		Title: "Information leak", Severity: domain.SeverityLow, VulnClass: "info",
		Status: domain.FindingStatusVerified, CWEIDsJSON: `[]`, CVEIDsJSON: `[]`,
		AttackTechniqueIDsJSON: `[]`, AffectedAssetIDsJSON: `[]`, Summary: "minor", Impact: "",
		Remediation: "", Confidence: 0.5, VerificationPolicy: domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	payload, isErr = invokeAssistantTool(t, tools, "list_findings", `{"run_id":"run-1","severity":"high"}`)
	require.False(t, isErr)
	data := payload["data"].([]any)
	require.Len(t, data, 1)
	require.Equal(t, "finding-1", data[0].(map[string]any)["id"])
	payload, isErr = invokeAssistantTool(t, tools, "list_findings", `{"run_id":"run-1","status":"verified"}`)
	require.False(t, isErr)
	data = payload["data"].([]any)
	require.Len(t, data, 1)
	require.Equal(t, "finding-low", data[0].(map[string]any)["id"])

	// Topology asset selection returns only that asset.
	payload, isErr = invokeAssistantTool(t, tools, "get_topology", `{"engagement_id":"eng-1","asset_id":"asset-dc"}`)
	require.False(t, isErr)
	assets := payload["assets"].([]any)
	require.Len(t, assets, 1)
	require.Equal(t, "asset-dc", assets[0].(map[string]any)["id"])
	require.NotEmpty(t, payload["services"].(map[string]any)["asset-dc"])

	// Attack steps filter by technique and by bare engagement scope.
	require.NoError(t, h.st.CreateAttackStep(h.ctx, domain.AttackStep{
		ID: "step-1", EngagementID: testEngagementID, RunID: "run-1", NodeID: "node-1",
		Tactic: "execution", TechniqueID: "T1059", TechniqueName: "Command and Scripting Interpreter",
		Platform: "linux", Target: "example.com", Outcome: "success",
		Timestamp: now, EvidenceRefJSON: "[]",
	}))
	payload, isErr = invokeAssistantTool(t, tools, "list_attack_steps", `{"engagement_id":"eng-1","technique_id":"T1059"}`)
	require.False(t, isErr)
	require.Len(t, payload["data"].([]any), 1)
	payload, isErr = invokeAssistantTool(t, tools, "list_attack_steps", `{}`)
	require.False(t, isErr)
	require.Len(t, payload["data"].([]any), 1)

	// Run graph and run details never include node inputs/outputs.
	require.NoError(t, h.st.CreateNodeEdge(h.ctx, domain.NodeEdge{FromNode: "node-1", ToNode: "node-1", Kind: domain.EdgeDependsOn}))
	payload, isErr = invokeAssistantTool(t, tools, "get_run_graph", `{"run_id":"run-1"}`)
	require.False(t, isErr)
	require.NotContains(t, payload, "input_json")
	runBody, isErr := invokeAssistantTool(t, tools, "get_run", `{"run_id":"run-1"}`)
	require.False(t, isErr)
	require.NotContains(t, runBody, "input_json")
	require.Contains(t, runBody, "node_counts")

	// Execution attrs have the expected caps.
	for _, name := range []string{"get_site_overview", "get_usage_stats", "list_tools"} {
		body, ierr := invokeAssistantTool(t, tools, name, "{}")
		require.False(t, ierr, name)
		require.LessOrEqual(t, len(mustJSON(t, body)), assistantToolHardBytes, name)
		if name == "list_tools" {
			require.LessOrEqual(t, len(body["data"].([]any)), 50)
			require.Equal(t, body["count"], float64(len(body["data"].([]any))))
		}
	}
}

func TestAssistantToolsRunFiltersAndGraphSnapshot(t *testing.T) {
	h := newHarness(t)
	now := seedAssistantSite(t, h)
	tools := newAssistantTools(t, h)
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-2", EngagementID: testEngagementID, Goal: "queued", Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now.Add(time.Minute),
	}))
	payload, isErr := invokeAssistantTool(t, tools, "list_runs", `{"engagement_id":"eng-1","status":"queued"}`)
	require.False(t, isErr)
	data := payload["data"].([]any)
	require.Len(t, data, 1)
	require.Equal(t, "run-2", data[0].(map[string]any)["run_id"])

	require.NoError(t, h.st.CreateGraphSnapshot(h.ctx, domain.GraphSnapshot{
		ID: "snap-1", RunID: "run-1", Seq: 2, Label: "after recon",
		NodesJSON: `[]`, EdgesJSON: `[]`, CreatedAt: now,
	}))
	payload, isErr = invokeAssistantTool(t, tools, "get_run_graph", `{"run_id":"run-1"}`)
	require.False(t, isErr)
	snapshot := payload["latest_snapshot"].(map[string]any)
	require.Equal(t, "after recon", snapshot["label"])
	require.NotContains(t, snapshot, "nodes_json")
}

func TestAssistantToolsIDFilterMatrix(t *testing.T) {
	h := newHarness(t)
	now := seedAssistantSite(t, h)
	tools := newAssistantTools(t, h)

	pb := upsertTestPlaybook(t, h, "matrix-playbook", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Scan")})
	require.NoError(t, h.st.CreateLabService(h.ctx, domain.LabService{
		ID: "lab-1", EngagementID: testEngagementID, RunID: "run-1", NodeID: "node-1",
		ServiceName: "ssh", ImageRef: "lab/ssh:latest", Status: domain.LabServiceStatusRunning,
		Health: domain.LabServiceHealthHealthy, LabProfile: domain.LabProfileIsolated,
		LimitsJSON: []byte(`{}`), CleanupSpecJSON: []byte(`{}`), MetadataJSON: []byte(`{"note":"lab"}`),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.UpsertLabSettings(h.ctx, domain.LabSettings{
		AllowedLabProfiles: []string{string(domain.LabProfileIsolated)},
		EnabledServices:    []string{"ssh"},
		UpdatedAt:          now,
	}))
	require.NoError(t, h.st.CreateSession(h.ctx, domain.Session{
		ID: "session-1", EngagementID: testEngagementID, RunID: "run-1", NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell, Status: domain.SessionStatusRunning,
		ImageRef: "kali:latest", MetadataJSON: `{"token":"supersecretvalue"}`,
		CleanupSpecJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}))

	for _, tc := range []struct {
		name   string
		args   string
		expect int
	}{
		{"list_approvals", `{"approval_id":"approval-1"}`, 1},
		{"list_approvals", `{"run_id":"run-1"}`, 1},
		{"list_playbooks", `{"playbook_id":"` + pb.ID + `"}`, 1},
		{"list_loot", `{"engagement_id":"eng-1","loot_id":"loot-1"}`, 1},
		{"list_sessions", `{"engagement_id":"eng-1","session_id":"session-1"}`, 1},
		{"list_sessions", `{"engagement_id":"eng-1","run_id":"run-1"}`, 1},
		{"list_case_items", `{"run_id":"run-1","kind":"observation"}`, 1},
		{"list_case_items", `{"run_id":"run-1","kind":"note"}`, 1},
		{"list_loot", `{"engagement_id":"eng-1","loot_id":"missing"}`, 0},
		{"list_playbooks", `{"playbook_id":"missing"}`, 0},
		{"list_approvals", `{"approval_id":"missing"}`, 0},
		{"list_sessions", `{"engagement_id":"eng-1","session_id":"missing"}`, 0},
	} {
		body, isErr := invokeAssistantTool(t, tools, tc.name, tc.args)
		require.False(t, isErr, "%s %s: %v", tc.name, tc.args, body)
		require.Equal(t, float64(tc.expect), body["count"], "%s %s", tc.name, tc.args)
	}

	sessionBody, isErr := invokeAssistantTool(t, tools, "list_sessions", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	encoded := mustJSONString(t, sessionBody)
	require.NotContains(t, encoded, "supersecretvalue")
	require.NotContains(t, encoded, "metadata_json")
	require.NotContains(t, encoded, "cleanup_spec_json")
	require.NotContains(t, encoded, "container_id")

	labBody, isErr := invokeAssistantTool(t, tools, "list_lab_services", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	require.NotContains(t, mustJSONString(t, labBody), "supersecretvalue")
	require.NotContains(t, mustJSONString(t, labBody), "metadata_json")
	labSettings, isErr := invokeAssistantTool(t, tools, "list_lab_settings", `{}`)
	require.False(t, isErr)
	require.Equal(t, []any{"lab-isolated"}, labSettings["allowed_lab_profiles"])

	for _, tc := range []struct{ name, args string }{
		{"get_engagement", `{"engagement_id":"eng-1","url":"https://evil"}`},
		{"list_runs", `{"status":"completed","raw_json":{}}`},
		{"get_report_summary", `{"run_id":null,"raw":1}`},
	} {
		body, ierr := invokeAssistantTool(t, tools, tc.name, tc.args)
		require.True(t, ierr, "%s %s", tc.name, tc.args)
		require.Equal(t, "invalid_argument", body["error"], "%s %s", tc.name, tc.args)
	}
}

func TestAssistantToolsEngagementCountsExact(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := *h.now
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-counts", EngagementID: testEngagementID, Goal: "counts", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	for i := 0; i < 205; i++ {
		require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
			ID: "approval-count-" + strconv.Itoa(i), EngagementID: testEngagementID,
			ApprovalKind: domain.ApprovalKindToolInvocation, RunID: "run-counts",
			Description: "approval", Risk: "low", ProposedActionJSON: `{}`,
			Status: domain.ApprovalPending, RequestedAt: now.Add(time.Duration(i) * time.Second),
			ExpiresAt: now.Add(time.Hour),
		}))
		require.NoError(t, h.st.CreateSession(h.ctx, domain.Session{
			ID: "session-count-" + strconv.Itoa(i), EngagementID: testEngagementID,
			RunID: "run-counts", Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
			Status: domain.SessionStatusRunning, ImageRef: "kali:latest",
			MetadataJSON: `{}`, CleanupSpecJSON: `{}`, CreatedAt: now.Add(time.Duration(i) * time.Second),
			UpdatedAt: now,
		}))
		key := []string{"report_kind", "Report_Kind", "reportKind", "report-kind"}[i%4]
		require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
			ID: "report-count-" + strconv.Itoa(i), RunID: "run-counts", Kind: domain.CaseNote,
			Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report",
			ContentJSON: `{"` + key + `":"report","summary":"report"}`, ProvenanceAgent: "reporter",
			ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(time.Duration(i) * time.Second), UpdatedAt: now,
		}))
	}
	tools := newAssistantTools(t, h)
	body, isErr := invokeAssistantTool(t, tools, "get_engagement", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	counts := body["counts"].(map[string]any)
	require.Equal(t, float64(205), counts["approvals"])
	require.Equal(t, float64(205), counts["sessions"])
	require.Equal(t, float64(205), counts["reports"])

	overview, isErr := invokeAssistantTool(t, tools, "get_site_overview", `{}`)
	require.False(t, isErr)
	siteCounts := overview["counts"].(map[string]any)
	require.Equal(t, float64(205), siteCounts["reports_total"])
}

func TestAssistantToolsNormalizedReportVariants(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := *h.now
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-reports", EngagementID: testEngagementID, Goal: "reports", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	for i, key := range []string{"report_kind", "Report_Kind", "reportKind", "report-kind"} {
		require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
			ID: "report-variant-" + strconv.Itoa(i), RunID: "run-reports", Kind: domain.CaseNote,
			Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report " + key,
			ContentJSON:     `{"` + key + `":"report","summary":"normalized"}`,
			ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(time.Duration(i) * time.Second), UpdatedAt: now,
		}))
	}
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: "not-report", RunID: "run-reports", Kind: domain.CaseNote,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Plain note",
		ContentJSON: `{"Report_Kind":"note"}`, ProvenanceAgent: "reporter",
		ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
		CreatedAt: now.Add(time.Hour), UpdatedAt: now,
	}))
	tools := newAssistantTools(t, h)
	body, isErr := invokeAssistantTool(t, tools, "list_reports", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	require.Equal(t, float64(4), body["count"])
	for _, item := range body["data"].([]any) {
		require.NotEqual(t, "not-report", item.(map[string]any)["report_id"])
		require.Equal(t, "/reports?report_id="+item.(map[string]any)["report_id"].(string), item.(map[string]any)["ui_path"])
	}
	summary, isErr := invokeAssistantTool(t, tools, "get_report_summary", `{"run_id":"run-reports"}`)
	require.False(t, isErr)
	require.Equal(t, "report-variant-3", summary["report_id"])
	require.Equal(t, "/reports?report_id=report-variant-3", summary["ui_path"])
	engagement, isErr := invokeAssistantTool(t, tools, "get_engagement", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	require.Equal(t, float64(4), engagement["counts"].(map[string]any)["reports"])
	overview, isErr := invokeAssistantTool(t, tools, "get_site_overview", `{}`)
	require.False(t, isErr)
	require.Equal(t, float64(4), overview["counts"].(map[string]any)["reports_total"])
}

func TestAssistantToolsKBLargeCompaction(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := *h.now
	_, err := h.st.UpsertKBCVE(h.ctx, domain.KBCVE{
		CVEID: "CVE-2026-9999", Title: "Large", Summary: "summary", Description: "description",
		CVSSScore: 9.0, Severity: "critical", Status: domain.KBStatusReady, VulnClass: "rce",
		TagsJSON: `[]`, PrerequisitesJSON: `[]`, ExploitationStepsJSON: `[]`,
		ReferencesJSON: `["` + strings.Repeat("x", 50000) + `"]`, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	tools := newAssistantTools(t, h)
	body, isErr := invokeAssistantTool(t, tools, "kb_get", `{"cve_id":"CVE-2026-9999"}`)
	require.False(t, isErr)
	require.Equal(t, true, body["truncated"])
	require.NotContains(t, body, "references")
	require.NotContains(t, body, "products")
	require.LessOrEqual(t, len(mustJSON(t, body)), assistantToolHardBytes)
}

func TestAssistantToolsAttackStepsNewestFirst(t *testing.T) {
	h := newHarness(t)
	now := seedAssistantSite(t, h)
	for i := 0; i < 5; i++ {
		require.NoError(t, h.st.CreateAttackStep(h.ctx, domain.AttackStep{
			ID: "step-new-" + strconv.Itoa(i), EngagementID: testEngagementID, RunID: "run-1",
			Tactic: "execution", TechniqueID: "T1059", TechniqueName: "Command",
			Platform: "linux", Target: "example.com", Outcome: "success",
			Timestamp: now.Add(time.Duration(i) * time.Hour), EvidenceRefJSON: "[]",
		}))
	}
	tools := newAssistantTools(t, h)
	body, isErr := invokeAssistantTool(t, tools, "list_attack_steps", `{"limit":3}`)
	require.False(t, isErr)
	data := body["data"].([]any)
	require.Len(t, data, 3)
	require.Equal(t, "step-new-4", data[0].(map[string]any)["id"])
	require.Equal(t, "step-new-3", data[1].(map[string]any)["id"])
	require.Equal(t, "step-new-2", data[2].(map[string]any)["id"])
}

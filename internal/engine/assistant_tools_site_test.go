package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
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

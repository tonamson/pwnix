package engine

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/vault"
)

func newAssistantTools(t *testing.T, h *harness) *assistantTools {
	t.Helper()
	return &assistantTools{
		engine:           h.eng,
		threadID:         "thread-1",
		requestMessageID: "message-1",
		redactor:         h.eng.redactor().Clone(),
	}
}

func invokeAssistantTool(t *testing.T, tools *assistantTools, name, args string) (map[string]any, bool) {
	t.Helper()
	result, err := tools.Invoke(hCtx(t), agents.AssistantToolRequest{Name: name, Args: json.RawMessage(args)})
	require.NoError(t, err)
	require.True(t, json.Valid(result.Payload), "tool %s payload must be JSON: %s", name, result.Payload)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(result.Payload, &decoded), "tool %s payload: %s", name, result.Payload)
	return decoded, result.IsError
}

func hCtx(t *testing.T) context.Context {
	t.Helper()
	return context.Background()
}

func seedAssistantSite(t *testing.T, h *harness) time.Time {
	t.Helper()
	h.seedAll(0)
	now := *h.now
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-1", EngagementID: testEngagementID, Goal: "assess example.com",
		Origin: domain.OriginAPI, Status: domain.RunCompleted,
		ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now, EndedAt: now.Add(time.Minute),
	}))
	require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
		ID: "node-1", RunID: "run-1", Type: domain.NodeAgent, AgentRole: "recon",
		Status: domain.NodeDone, Title: "Recon", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: "case-1", RunID: "run-1", Kind: domain.CaseObservation,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Observation",
		ContentJSON:     `{"text":"example.com exposes a login page"}`,
		ProvenanceAgent: "recon", ProvenanceNode: "node-1", ProvenanceSource: "agent",
		ArtifactRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: "report-1", RunID: "run-1", Kind: domain.CaseNote,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report",
		ContentJSON:     `{"report_kind":"report","summary":"one finding","verified_findings":1,"unverified_findings":0,"rejected_findings":0,"persistence":"not_performed","markdown_en":"# Report","markdown_vi":"# Bao cao","language":"en"}`,
		ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
		ID: "finding-1", EngagementID: testEngagementID, RunID: "run-1", NodeID: "node-1",
		Title: "SQL injection", Severity: domain.SeverityHigh, VulnClass: "sqli",
		Status: domain.FindingStatusCandidate, CWEIDsJSON: `["CWE-89"]`, CVEIDsJSON: `[]`,
		AttackTechniqueIDsJSON: `[]`, AffectedAssetIDsJSON: `[]`, Summary: "Login form is injectable",
		Impact: "Database read", Remediation: "Parameterize queries", Confidence: 0.9,
		ProvenanceAgent: "recon", ProvenanceNode: "node-1", VerificationPolicy: domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
		ID: "approval-1", EngagementID: testEngagementID, ApprovalKind: domain.ApprovalKindToolInvocation,
		RunID: "run-1", NodeID: "node-1", Description: "Run nmap", Risk: "low",
		ProposedActionJSON: `{}`, Status: domain.ApprovalPending, Reason: "",
		RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	require.NoError(t, h.st.CreateProviderProfile(h.ctx, domain.ProviderProfile{
		ID: "provider-1", Name: "fake", Protocol: domain.ProtocolOpenAIChat,
		BaseURL: "https://api.example.com/v1", APIKeyEncrypted: []byte("sk-testsecret12345678"),
		AuthStyle: domain.AuthXAPIKey, DefaultModel: "fake-model", Models: []string{"fake-model"},
		PriceTableJSON: "{}", Status: "active", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateCredential(h.ctx, domain.Credential{
		ID: "cred-1", EngagementID: testEngagementID, Kind: domain.CredentialPassword,
		Principal: "alice", Domain: "example.com", Target: "example.com",
		SecretEncrypted: []byte("password=supersecretvalue"), MetadataJSON: "{}",
		ProvenanceInvocationID: "inv-1", ProvenanceArtifactID: "art-1", SourceHost: "example.com",
		Confidence: 0.8, Status: domain.CredentialStatusActive, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateLootItem(h.ctx, domain.LootItem{
		ID: "loot-1", EngagementID: testEngagementID, Kind: "file", Title: "Config file",
		AssetID: "asset-dc", ArtifactID: "art-1", ProvenanceInvocationID: "inv-1",
		MetadataJSON: "{}", SecretKind: "password", SecretEncrypted: []byte("token=supersecretvalue"),
		CreatedAt: now, UpdatedAt: now,
	}))
	seedTopologyAsset(t, h, "dc", "10.0.0.10")
	require.NoError(t, h.st.CreateService(h.ctx, domain.Service{
		ID: "svc-1", AssetID: "asset-dc", Port: 443, Protocol: "tcp",
		Banner: "nginx", Tech: "nginx", TLSJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	_, err := h.st.UpsertKBCVE(h.ctx, domain.KBCVE{
		CVEID: "CVE-2026-0001", Title: "Example RCE", Summary: "An example vulnerability",
		Description: "Long description", CVSSScore: 9.8, CVSSVector: "CVSS:3.1/AV:N",
		Severity: "critical", CISAKEV: true, EPSSScore: 0.5, Status: domain.KBStatusReady,
		Confidence: 0.9, VulnClass: "rce", TagsJSON: `["rce"]`, PrerequisitesJSON: `["network access"]`,
		ExploitationStepsJSON: `["send payload"]`, POCSummary: "curl example", Detection: "check logs",
		Remediation: "patch", ReferencesJSON: `["https://example.com/advisory"]`,
		HasPOC: true, HasWriteup: true, SourcePrimary: "nvd", CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	return now
}

func TestAssistantToolsDispatchCatalog(t *testing.T) {
	h := newHarness(t)
	now := seedAssistantSite(t, h)
	logDir := t.TempDir()
	h.eng.LogDir = logDir
	require.NoError(t, osWriteFile(t, logDir+"/rtd.jsonl", `{"ts":"2026-12-19T00:00:00Z","level":"INFO","msg":"started"}`+"\n"))
	tools := newAssistantTools(t, h)

	readNames := []string{
		"get_site_overview", "get_usage_stats", "list_engagements", "get_engagement",
		"list_runs", "get_run", "get_run_graph", "list_case_items", "list_findings",
		"get_finding", "list_reports", "get_report_summary", "list_approvals",
		"list_playbooks", "list_attack_steps", "get_topology", "list_tools", "kb_search",
		"kb_get", "kb_stats", "cve_curator_status", "list_curator_runs",
		"cve_research_status", "list_audit_events", "list_system_logs", "list_vault_entries",
		"list_loot", "list_providers", "list_lab_services", "list_lab_settings",
		"list_cloud_settings", "list_cloud_accounts", "list_cloud_credentials",
		"list_sessions", "get_policy_summary", "list_rate_limits",
	}
	require.Len(t, readNames, 36)
	args := map[string]string{
		"get_usage_stats":        `{"group_by":"agent_role"}`,
		"get_engagement":         `{"engagement_id":"eng-1"}`,
		"get_run":                `{"run_id":"run-1"}`,
		"get_run_graph":          `{"run_id":"run-1"}`,
		"list_case_items":        `{"run_id":"run-1"}`,
		"list_findings":          `{"run_id":"run-1"}`,
		"get_finding":            `{"finding_id":"finding-1"}`,
		"get_report_summary":     `{"run_id":"run-1"}`,
		"list_attack_steps":      `{"engagement_id":"eng-1"}`,
		"get_topology":           `{"engagement_id":"eng-1"}`,
		"list_tools":             `{"limit":50}`,
		"kb_search":              `{"query":"example"}`,
		"kb_get":                 `{"cve_id":"CVE-2026-0001"}`,
		"list_vault_entries":     `{"engagement_id":"eng-1"}`,
		"list_loot":              `{"engagement_id":"eng-1"}`,
		"list_lab_services":      `{"engagement_id":"eng-1"}`,
		"list_cloud_accounts":    `{"engagement_id":"eng-1"}`,
		"list_cloud_credentials": `{"engagement_id":"eng-1"}`,
		"list_sessions":          `{"engagement_id":"eng-1"}`,
		"get_policy_summary":     `{"engagement_id":"eng-1"}`,
		"list_system_logs":       `{"file":"rtd.jsonl"}`,
	}
	for _, name := range readNames {
		body := args[name]
		if body == "" {
			body = "{}"
		}
		payload, isErr := invokeAssistantTool(t, tools, name, body)
		require.False(t, isErr, "%s returned %v", name, payload)
	}
	_ = now

	for _, name := range []string{"propose_create_engagement", "get_assistant_action", "unknown_tool"} {
		payload, isErr := invokeAssistantTool(t, tools, name, "{}")
		require.True(t, isErr)
		require.Equal(t, "invalid_argument", payload["error"], name)
	}
}

func TestAssistantToolsNoSecretsInLists(t *testing.T) {
	h := newHarness(t)
	seedAssistantSite(t, h)
	redactor := vault.NewRedactor()
	redactor.AddSecret("supersecretvalue")
	h.eng.Redactor = redactor
	tools := newAssistantTools(t, h)

	_, err := h.st.AppendEvent(h.ctx, domain.Event{
		Ts: *h.now, Kind: "tool.result", ActorType: "agent", ActorID: "recon",
		PayloadJSON: `{"token":"supersecretvalue","key":"sk-testsecret12345678","auth":"Bearer abcdefghijklmnop","password=supersecretvalue","note":"password=letmein"}`,
	})
	require.NoError(t, err)

	for _, tc := range []struct{ name, args string }{
		{"list_vault_entries", `{"engagement_id":"eng-1"}`},
		{"list_loot", `{"engagement_id":"eng-1"}`},
		{"list_providers", `{}`},
		{"list_audit_events", `{"limit":50}`},
	} {
		result, ierr := tools.Invoke(h.ctx, agents.AssistantToolRequest{Name: tc.name, Args: json.RawMessage(tc.args)})
		require.NoError(t, ierr)
		body := string(result.Payload)
		for _, secret := range []string{"supersecretvalue", "sk-testsecret12345678", "Bearer abcdefghijklmnop", "letmein"} {
			require.NotContains(t, body, secret, "%s leaked %s: %s", tc.name, secret, body)
		}
		if tc.name == "list_audit_events" {
			require.Contains(t, body, "[REDACTED]")
		}
	}
}

func TestAssistantToolsListCapAndTruncation(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	tools := newAssistantTools(t, h)
	now := *h.now
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-1", EngagementID: testEngagementID, Goal: "cap", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	long := strings.Repeat("x", 2048)
	for i := 0; i < 60; i++ {
		require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
			ID: "case-" + strconv.Itoa(i), RunID: "run-1", Kind: domain.CaseObservation,
			Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Observation",
			ContentJSON: `{"text":"` + long + `"}`, ProvenanceAgent: "recon",
			ArtifactRefsJSON: "[]", CreatedAt: now.Add(time.Duration(i) * time.Second), UpdatedAt: now,
		}))
	}
	payload, isErr := invokeAssistantTool(t, tools, "list_case_items", `{"run_id":"run-1","limit":50}`)
	require.False(t, isErr)
	require.Equal(t, true, payload["truncated"])
	require.Greater(t, payload["omitted_count"].(float64), 0.0)
	data := payload["data"].([]any)
	require.Less(t, len(data), 60)
	require.LessOrEqual(t, len(mustJSON(t, payload)), assistantToolHardBytes)
}

func TestAssistantToolsReportSelectorAndExcerpt(t *testing.T) {
	h := newHarness(t)
	now := seedAssistantSite(t, h)
	tools := newAssistantTools(t, h)

	payload, isErr := invokeAssistantTool(t, tools, "get_report_summary", `{}`)
	require.True(t, isErr)
	require.Equal(t, "invalid_argument", payload["error"])
	payload, isErr = invokeAssistantTool(t, tools, "get_report_summary", `{"run_id":"run-1","report_id":"report-1"}`)
	require.True(t, isErr)
	require.Equal(t, "invalid_argument", payload["error"])
	payload, isErr = invokeAssistantTool(t, tools, "get_report_summary", `{"run_id":"missing"}`)
	require.True(t, isErr)
	require.Equal(t, "not_found", payload["error"])

	longMarkdown := strings.Repeat("a", 9000)
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: "report-long", RunID: "run-1", Kind: domain.CaseNote,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report long",
		ContentJSON:     `{"report_kind":"report","markdown_en":"` + longMarkdown + `","summary":"long"}`,
		ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
		CreatedAt: now.Add(time.Hour), UpdatedAt: now.Add(time.Hour),
	}))
	payload, isErr = invokeAssistantTool(t, tools, "get_report_summary", `{"run_id":"run-1","include_excerpt":true}`)
	require.False(t, isErr)
	require.Equal(t, true, payload["truncated"])
	require.LessOrEqual(t, len(payload["excerpt"].(string)), 8192)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func osWriteFile(t *testing.T, path, content string) error {
	t.Helper()
	return os.WriteFile(path, []byte(content), 0o600)
}

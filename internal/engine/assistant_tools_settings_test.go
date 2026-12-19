package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestAssistantToolsSystemLogsAllowlistAndSymlinks(t *testing.T) {
	h := newHarness(t)
	seedAssistantSite(t, h)
	logDir := t.TempDir()
	h.eng.LogDir = logDir
	tools := newAssistantTools(t, h)
	redactor := h.eng.redactor()
	redactor.AddSecret("supersecretvalue")
	redactor.AddSecret("keysecretvalue")
	h.eng.Redactor = redactor
	tools.redactor = redactor.Clone()

	require.NoError(t, os.WriteFile(filepath.Join(logDir, "rtd.jsonl"),
		[]byte(`{"level":"INFO","msg":"normal"}`+"\n"+`{"level":"ERROR","msg":"boom","token":"supersecretvalue"}`+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "rtd.jsonl.1"),
		[]byte(`{"level":"WARN","msg":"rotated"}`+"\n"+`{"level":"INFO","keysecretvalue":"value"}`+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "secret.txt"), []byte("SHOULD_NOT_APPEAR"), 0o600))
	outside := filepath.Join(t.TempDir(), "outside.jsonl")
	require.NoError(t, os.WriteFile(outside, []byte(`{"level":"INFO","msg":"outside"}`+"\n"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(logDir, "rtw.jsonl.9")))

	payload, isErr := invokeAssistantTool(t, tools, "list_system_logs", `{"file":"rtd.jsonl","level":"info"}`)
	require.False(t, isErr)
	require.Len(t, payload["data"].([]any), 1)
	require.Equal(t, "rtd.jsonl", payload["file"])

	payload, isErr = invokeAssistantTool(t, tools, "list_system_logs", `{"file":"rtd.jsonl","rotation":1}`)
	require.False(t, isErr)
	require.Contains(t, mustJSONString(t, payload), "rotated")
	require.NotContains(t, mustJSONString(t, payload), "keysecretvalue")
	require.Contains(t, mustJSONString(t, payload), "[REDACTED]")

	payload, isErr = invokeAssistantTool(t, tools, "list_system_logs", `{"file":"rtd.jsonl","limit":1}`)
	require.False(t, isErr)
	require.Len(t, payload["data"].([]any), 1)

	for _, args := range []string{
		`{"file":"../rtd.jsonl"}`,
		`{"file":"secret.txt"}`,
		`{"file":"rtd.jsonl.0"}`,
		`{"file":"rtd.jsonl","rotation":10}`,
		`{"file":"rtw.jsonl","rotation":9}`,
	} {
		body, ierr := invokeAssistantTool(t, tools, "list_system_logs", args)
		require.True(t, ierr, args)
		require.Equal(t, "invalid_argument", body["error"], args)
	}

	_, err := h.st.AppendEvent(h.ctx, domain.Event{
		Ts: *h.now, Kind: "tool.result", ActorType: "agent", ActorID: "recon",
		PayloadJSON: `{"token":"supersecretvalue"}`,
	})
	require.NoError(t, err)
	body, isErr := invokeAssistantTool(t, tools, "list_system_logs", `{"file":"rtd.jsonl","level":"error"}`)
	require.False(t, isErr)
	encoded := mustJSONString(t, body)
	require.NotContains(t, encoded, "supersecretvalue")
	require.Contains(t, encoded, "[REDACTED]")

	h.eng.LogDir = ""
	body, isErr = invokeAssistantTool(t, tools, "list_system_logs", `{}`)
	require.True(t, isErr)
	require.Equal(t, "unavailable", body["error"])

	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(notDir, []byte("x"), 0o600))
	h.eng.LogDir = notDir
	body, isErr = invokeAssistantTool(t, tools, "list_system_logs", `{}`)
	require.True(t, isErr)
	require.Equal(t, "unavailable", body["error"])
}

func TestAssistantToolsAuditStoreErrorIsUnavailable(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	tools := newAssistantTools(t, h)
	require.NoError(t, h.st.Close())
	body, isErr := invokeAssistantTool(t, tools, "list_audit_events", `{}`)
	require.True(t, isErr)
	require.Equal(t, "unavailable", body["error"])
}

func TestAssistantToolsAuditInvalidQueryIsInvalidArgument(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	tools := newAssistantTools(t, h)
	body, isErr := invokeAssistantTool(t, tools, "list_audit_events", `{"after_seq":-1}`)
	require.True(t, isErr)
	require.Equal(t, "invalid_argument", body["error"])
}

func TestAssistantToolsSettingsAndMaskedMetadata(t *testing.T) {
	h := newHarness(t)
	now := seedAssistantSite(t, h)
	tools := newAssistantTools(t, h)

	// Provider, vault, loot and cloud metadata never expose dedicated secret
	// fields even when fake ciphertext is present.
	require.NoError(t, h.st.CreateCloudAccount(h.ctx, domain.CloudAccount{
		ID: "cloud-1", EngagementID: testEngagementID, Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", DisplayName: "AWS lab", Regions: []string{"us-east-1"},
		Labels: map[string]string{"env": "lab"}, Enabled: true, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateCloudCredential(h.ctx, domain.CloudCredential{
		ID: "cloud-cred-1", EngagementID: testEngagementID, CloudAccountID: "cloud-1",
		Provider: domain.CloudProviderAWS, Label: "broker", CredentialType: "sts",
		SecretEncrypted: []byte("supersecretvalue"), MetadataJSON: []byte(`{"note":"lab"}`),
		Status: domain.CloudCredentialStatusActive, CreatedAt: now, UpdatedAt: now,
	}))

	payload, isErr := invokeAssistantTool(t, tools, "list_cloud_accounts", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	require.Len(t, payload["data"].([]any), 1)
	payload, isErr = invokeAssistantTool(t, tools, "list_cloud_credentials", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	encoded := mustJSONString(t, payload)
	require.NotContains(t, encoded, "supersecretvalue")
	require.NotContains(t, encoded, "secret_encrypted")
	require.NotContains(t, encoded, "metadata_json")

	payload, isErr = invokeAssistantTool(t, tools, "list_cloud_settings", `{}`)
	require.False(t, isErr)
	require.Contains(t, payload, "credential_ttl_seconds")
	require.NotContains(t, payload, "broker")

	payload, isErr = invokeAssistantTool(t, tools, "list_lab_settings", `{}`)
	require.False(t, isErr)
	require.NotContains(t, payload, "secret")

	payload, isErr = invokeAssistantTool(t, tools, "get_policy_summary", `{"engagement_id":"eng-1"}`)
	require.False(t, isErr)
	require.Equal(t, "risk_based", payload["approval_mode"])
	require.NotContains(t, mustJSONString(t, payload), "supersecretvalue")

	payload, isErr = invokeAssistantTool(t, tools, "list_rate_limits", `{}`)
	require.False(t, isErr)
	defaults := payload["defaults"].(map[string]any)
	require.Equal(t, float64(30), defaults["requests_per_minute"])
	require.Len(t, payload["rules"].([]any), 1)

	// Curator runs honor status/trigger/id filters and omit cursor JSON.
	run, err := h.st.CreateKBCurationRun(h.ctx, domain.KBCurationRun{
		ID: "curate-1", Trigger: domain.KBCurationTriggerManual, Status: domain.KBCurationStatusCompleted,
		CountersJSON: `{"processed":2}`, UsageJSON: `{"tokens":10}`, CursorJSON: `{"secret":"supersecretvalue"}`,
		StartedAt: now, EndedAt: now,
	})
	require.NoError(t, err)
	require.NotNil(t, run)
	payload, isErr = invokeAssistantTool(t, tools, "list_curator_runs", `{"trigger":"manual","curator_run_id":"curate-1"}`)
	require.False(t, isErr)
	require.Len(t, payload["data"].([]any), 1)
	require.NotContains(t, mustJSONString(t, payload), "supersecretvalue")
	body, ierr := invokeAssistantTool(t, tools, "list_curator_runs", `{"curator_run_id":"missing"}`)
	require.False(t, ierr)
	require.Equal(t, float64(0), body["count"])

	// KB stats and statuses omit TTP/detection/playbook counts.
	payload, isErr = invokeAssistantTool(t, tools, "kb_stats", `{}`)
	require.False(t, isErr)
	for _, forbidden := range []string{"ttp", "detection", "playbook"} {
		require.NotContains(t, strings.ToLower(mustJSONString(t, payload)), forbidden)
	}
	require.NotContains(t, payload, "rejected")
	for _, falseOnly := range []string{`{"kev_only":false}`, `{"has_poc":false}`, `{"cvss_min":0}`} {
		body, ierr := invokeAssistantTool(t, tools, "kb_search", falseOnly)
		require.True(t, ierr, falseOnly)
		require.Equal(t, "invalid_argument", body["error"], falseOnly)
	}
	payload, isErr = invokeAssistantTool(t, tools, "cve_curator_status", `{}`)
	require.False(t, isErr)
	require.Contains(t, payload, "kb_stats")
}

func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	return string(mustJSON(t, v))
}

func TestAssistantToolsStructuralKeysStayStable(t *testing.T) {
	h := newHarness(t)
	seedAssistantSite(t, h)
	redactor := h.eng.redactor()
	for _, secret := range []string{"data", "id", "truncated", "secretkey"} {
		redactor.AddSecret(secret)
	}
	h.eng.Redactor = redactor
	tools := newAssistantTools(t, h)
	tools.redactor = redactor.Clone()

	raw, err := tools.redactPayload([]byte(`{"data":[{"id":"value"}],"count":0,"truncated":true}`))
	require.NoError(t, err)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(raw, &payload))
	require.Contains(t, payload, "data")
	require.Contains(t, payload, "count")
	require.Contains(t, payload, "truncated")
	item := payload["data"].([]any)[0].(map[string]any)
	require.Contains(t, item, "id")

	body, isErr := invokeAssistantTool(t, tools, "list_case_items", `{"run_id":"run-1"}`)
	require.False(t, isErr)
	require.Contains(t, body, "data")
	require.Contains(t, body, "count")
	require.NotContains(t, body, "[REDACTED]")
	caseItem := body["data"].([]any)[0].(map[string]any)
	require.Contains(t, caseItem, "id")
	require.NotContains(t, caseItem, "[REDACTED]")

	logDir := t.TempDir()
	h.eng.LogDir = logDir
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "rtd.jsonl"),
		[]byte(`{"level":"INFO","data":"value","id":"value","secretkey":"one","[REDACTED]":"two"}`+"\n"), 0o600))
	logBody, isErr := invokeAssistantTool(t, tools, "list_system_logs", `{}`)
	require.False(t, isErr)
	require.Contains(t, logBody, "data")
	require.Contains(t, logBody, "count")
	entry := logBody["data"].([]any)[0].(map[string]any)
	require.NotContains(t, entry, "data")
	require.NotContains(t, entry, "id")
	require.NotContains(t, entry, "secretkey")
	require.Equal(t, 4, countRedactedKeys(entry))
}

func countRedactedKeys(entry map[string]any) int {
	n := 0
	for k := range entry {
		if strings.HasPrefix(k, "[REDACTED]") {
			n++
		}
	}
	return n
}

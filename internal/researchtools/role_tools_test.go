package researchtools

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func (e *toolsEnv) seedRoleRun(id string) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateRun(e.ctx, domain.Run{
		ID: id, EngagementID: e.engID, Goal: "role tool test",
		Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: e.now,
	}))
}

func newRoleToolsEnv(t *testing.T) *toolsEnv {
	t.Helper()
	env := newToolsEnv(t)
	env.exec.Artifacts = env.arts
	env.seedRoleRun("run-1")
	return env
}

func TestResearchRoleSpecsSchemasAndAllowlists(t *testing.T) {
	wantRoles := map[string][]string{
		ToolExperimentRecord: {RoleVulnResearcher},
		ToolExperimentStatus: {RoleVulnResearcher},
		ToolHarnessWrite:     {RoleExploitDev},
		ToolVerificationRead: {RolePOCVerifier},
		ToolReportRead:       {RolePOCVerifier, RoleReporter},
		ToolCaseRead:         {RoleReporter},
	}
	for name, roles := range wantRoles {
		spec, ok := Get(name)
		require.True(t, ok, name)
		require.Equal(t, roles, spec.AllowedRoles, name)
		require.Equal(t, "research", spec.Pack, name)
		require.Equal(t, "internal", spec.Class, name)
		require.Equal(t, "low", spec.Risk, name)
		require.Equal(t, "local", spec.NetworkMode, name)
		require.False(t, spec.RequiresApproval, name)
		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.InputSchema, &schema), name)
		require.Equal(t, "object", schema["type"], name)
		require.Equal(t, false, schema["additionalProperties"], name)
		require.Equal(t, name, spec.PolicyMeta().Name)
	}

	valid := map[string]json.RawMessage{
		ToolExperimentRecord: json.RawMessage(`{"engagement_id":"eng-u5-tools","status":"completed","summary":"bounded summary","result":{"k":"v"},"evidence_ids":["ev-1"]}`),
		ToolExperimentStatus: json.RawMessage(`{"engagement_id":"eng-u5-tools","limit":5}`),
		ToolHarnessWrite:     json.RawMessage(`{"engagement_id":"eng-u5-tools","name":"harness/fuzz.go","content":"package harness\nfunc Fuzz(x []byte) {}\n","engine":"go_fuzz","language":"go"}`),
		ToolVerificationRead: json.RawMessage(`{"engagement_id":"eng-u5-tools","finding_id":"f-1","limit":5}`),
		ToolReportRead:       json.RawMessage(`{"engagement_id":"eng-u5-tools","report_run_id":"rr-1","limit":5}`),
		ToolCaseRead:         json.RawMessage(`{"engagement_id":"eng-u5-tools","case_id":"c-1","limit":5}`),
	}
	for name, raw := range valid {
		canon, err := ValidateArgs(name, raw)
		require.NoError(t, err, name)
		again, err := ValidateArgs(name, canon)
		require.NoError(t, err, name)
		require.Equal(t, string(canon), string(again), name)
	}
	bad := []struct {
		name string
		raw  string
	}{
		{ToolExperimentRecord, `{}`},
		{ToolExperimentRecord, `{"status":"bogus"}`},
		{ToolExperimentRecord, `{"status":"completed","extra":1}`},
		{ToolHarnessWrite, `{"name":"../escape.go","content":"x"}`},
		{ToolHarnessWrite, `{"name":"/etc/passwd","content":"x"}`},
		{ToolHarnessWrite, `{"name":"ok.go","content":"` + strings.Repeat("a", MaxHarnessWriteBytes+1) + `"}`},
		{ToolHarnessWrite, `{"name":"ok.go","content":"x","extra":1}`},
		{ToolExperimentStatus, `{"limit":0}`},
		{ToolExperimentStatus, `{"limit":51}`},
		{ToolVerificationRead, `{"finding_id":""}`},
		{ToolReportRead, `{"report_run_id":"` + strings.Repeat("r", 129) + `"}`},
		{ToolCaseRead, `{"case_id":"x","extra":1}`},
	}
	for _, tc := range bad {
		_, err := ValidateArgs(tc.name, json.RawMessage(tc.raw))
		require.Error(t, err, "%s %s", tc.name, tc.raw)
	}

	// Harness content keeps newlines while redacting secret-shaped values.
	canon, err := ValidateArgs(ToolHarnessWrite, json.RawMessage(`{"name":"harness/fuzz.go","content":"line1\npassword=HARNESSSECRET123\nline3"}`))
	require.NoError(t, err)
	sanitized, err := SanitizeArgsForExecution(ToolHarnessWrite, canon, vault.NewRedactor())
	require.NoError(t, err)
	require.NotContains(t, string(sanitized), "HARNESSSECRET123")
	require.Contains(t, string(sanitized), `\n`)
}

func TestResearchRoleToolsExecuteScopedBoundedRedacted(t *testing.T) {
	env := newRoleToolsEnv(t)
	sentinel := "RoleToolSecret123!"

	// Experiment record/status: vuln_researcher writes redacted bounded record.
	res, err := env.call(ToolExperimentRecord, RoleVulnResearcher, map[string]any{
		"status":  "completed",
		"summary": "observed token=" + sentinel,
		"result":  map[string]any{"note": "password=" + sentinel, "supported": true},
	})
	require.NoError(t, err)
	require.NotContains(t, res.Output, sentinel)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var recordData struct {
		Experiment struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"experiment"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &recordData))
	require.NotEmpty(t, recordData.Experiment.ID)
	require.Equal(t, "completed", recordData.Experiment.Status)
	stored, err := env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.NotContains(t, stored[0].ResultJSON, sentinel)

	res, err = env.call(ToolExperimentStatus, RoleVulnResearcher, map[string]any{"limit": 5})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var statusData struct {
		Experiments []map[string]any `json:"experiments"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &statusData))
	require.Len(t, statusData.Experiments, 1)
	require.Equal(t, recordData.Experiment.ID, statusData.Experiments[0]["id"])
	require.NotContains(t, res.Output, sentinel)

	// Cross-role denial: exploit_dev cannot record experiments.
	_, err = env.call(ToolExperimentRecord, RoleExploitDev, map[string]any{"status": "completed"})
	require.ErrorIs(t, err, ErrRoleDenied)

	// Harness write: exploit_dev writes a safe untrusted artifact, never executes.
	harnessContent := "package harness\n// password=" + sentinel + "\nfunc Fuzz(x []byte) {}\n"
	res, err = env.call(ToolHarnessWrite, RoleExploitDev, map[string]any{"name": "harness/fuzz.go", "content": harnessContent, "engine": "go_fuzz", "language": "go"})
	require.NoError(t, err)
	require.NotContains(t, res.Output, sentinel)
	require.Len(t, res.ArtifactIDs, 1)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var harnessData struct {
		ArtifactID string `json:"artifact_id"`
		Trust      string `json:"trust"`
		Name       string `json:"name"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &harnessData))
	require.Equal(t, res.ArtifactIDs[0], harnessData.ArtifactID)
	require.Equal(t, string(domain.ArtifactUntrusted), harnessData.Trust)
	require.Equal(t, "harness/fuzz.go", harnessData.Name)
	art, err := env.st.GetArtifact(env.ctx, res.ArtifactIDs[0])
	require.NoError(t, err)
	require.Equal(t, "run-1", art.RunID)
	data, _, err := env.arts.Read(env.ctx, art.ID, MaxHarnessWriteBytes)
	require.NoError(t, err)
	require.Contains(t, string(data), "package harness\n")
	require.NotContains(t, string(data), sentinel)
	require.Contains(t, string(data), "[REDACTED]")
	_, err = env.call(ToolHarnessWrite, RoleCodeAnalyst, map[string]any{"name": "x.go", "content": "x"})
	require.ErrorIs(t, err, ErrRoleDenied)

	// Verification read: poc_verifier reads finding/verification state redacted.
	findingID := uuid.NewString()
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: findingID, EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Title: "Candidate finding token=" + sentinel, Severity: domain.SeverityHigh,
		Status: domain.FindingStatusCandidate, Summary: "summary", Impact: "impact",
		Remediation: "fix", VerificationPolicy: domain.VerificationPolicyResearchRepro,
		VerificationRecordJSON: `{"verification_policy":"research_repro","reason":"token=` + sentinel + `"}`,
		CWEIDsJSON:             "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]", AffectedAssetIDsJSON: "[]",
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	res, err = env.call(ToolVerificationRead, RolePOCVerifier, map[string]any{"finding_id": findingID})
	require.NoError(t, err)
	require.NotContains(t, res.Output, sentinel)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var verifyData struct {
		Findings []map[string]any `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &verifyData))
	require.Len(t, verifyData.Findings, 1)
	require.Equal(t, findingID, verifyData.Findings[0]["finding_id"])
	require.Equal(t, "research_repro", verifyData.Findings[0]["verification_policy"])
	_, err = env.call(ToolVerificationRead, RoleReporter, map[string]any{"finding_id": findingID})
	require.ErrorIs(t, err, ErrRoleDenied)

	// Report read: reporter reads persisted report metadata/markdown.
	reportSvc, err := report.NewService(report.ServiceDeps{
		Store: env.st, Artifacts: env.arts, Redactor: vault.NewRedactor(),
		Verify:    &verify.Service{Store: env.st, Now: func() time.Time { return env.now }},
		Approvals: &approval.Service{Store: env.st, Now: func() time.Time { return env.now }},
		Now:       func() time.Time { return env.now },
	})
	require.NoError(t, err)
	rendered, err := reportSvc.RenderProfileReport(env.ctx, report.RenderRequest{
		EngagementID: env.engID, RunID: "run-1", Profile: domain.ReportProfileTechnicalWriteup, Language: "en", Persist: true,
	})
	require.NoError(t, err)
	require.NotNil(t, rendered.ReportRun)
	res, err = env.call(ToolReportRead, RoleReporter, map[string]any{"report_run_id": rendered.ReportRun.ID})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var reportData struct {
		ReportRun map[string]any `json:"report_run"`
		Markdown  string         `json:"markdown"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &reportData))
	require.Equal(t, rendered.ReportRun.ID, reportData.ReportRun["report_run_id"])
	require.NotEmpty(t, reportData.Markdown)
	res, err = env.call(ToolReportRead, RolePOCVerifier, map[string]any{"limit": 5})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var reportList struct {
		Reports []map[string]any `json:"reports"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &reportList))
	require.Len(t, reportList.Reports, 1)
	_, err = env.call(ToolReportRead, RoleSupervisor, map[string]any{})
	require.ErrorIs(t, err, ErrRoleDenied)

	// Case read: reporter reads bounded redacted case items; other roles denied.
	caseID := uuid.NewString()
	require.NoError(t, env.st.CreateCaseItem(env.ctx, domain.CaseItem{
		ID: caseID, RunID: "run-1", Kind: domain.CaseObservation, Trust: domain.CaseTrustUntrusted,
		Status: domain.CaseStatusOpen, Title: "Case title token=" + sentinel,
		ContentJSON: `{"note":"password=` + sentinel + `"}`,
		CreatedAt:   env.now, UpdatedAt: env.now,
	}))
	res, err = env.call(ToolCaseRead, RoleReporter, map[string]any{"case_id": caseID})
	require.NoError(t, err)
	require.NotContains(t, res.Output, sentinel)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var caseData struct {
		CaseItem map[string]any `json:"case_item"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &caseData))
	require.Equal(t, caseID, caseData.CaseItem["case_id"])
	_, err = env.call(ToolCaseRead, RoleExploitDev, map[string]any{"case_id": caseID})
	require.ErrorIs(t, err, ErrRoleDenied)

	// Scope: wrong engagement / missing run / cross-engagement finding denied.
	_, err = env.callWith(env.exec, ToolExperimentStatus, env.otherEng, RoleVulnResearcher, map[string]any{})
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrScopeDenied), err)
	// reportRun lookup is scoped by engagement; create an other-engagement engagement-scoped report run to prove denial.
	otherEngID := "eng-u5-tools-other"
	require.NoError(t, env.st.CreateReportRun(env.ctx, domain.ReportRun{
		ID: "rr-other", EngagementID: otherEngID, RunID: "run-other", Profile: domain.ReportProfileTechnicalWriteup,
		Language: "en", InputHash: "hash-other", Status: domain.ReportRunStatusRendered, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, err = env.callWith(env.exec, ToolReportRead, env.engID, RoleReporter, map[string]any{"report_run_id": "rr-other"})
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrScopeDenied), err)

	// Harness write does not call any sandbox/runner; no sandbox exists in this executor.
	// Unknown tool still denied.
	_, err = env.call("research_unknown", RoleVulnResearcher, map[string]any{})
	require.ErrorIs(t, err, ErrUnknownTool)
}

func TestResearchRoleToolsObjectKeyRedactionAndCollisions(t *testing.T) {
	env := newRoleToolsEnv(t)
	const (
		secretA = "Sup3rSecret123"
		secretB = "LeakSecret456"
	)
	rawA := "password=" + secretA
	rawB := "token=" + secretB
	assertNoRaw := func(label string, data []byte, secrets ...string) {
		t.Helper()
		text := string(data)
		for _, secret := range secrets {
			require.NotContains(t, text, secret, label)
		}
	}

	// Secret-shaped object keys in experiment record args are rejected fail
	// closed with a generic error (no key/secret echo) and never persisted.
	badCalls := []map[string]any{
		{"status": "completed", "result": map[string]any{rawA: "x"}},
		{"status": "completed", "setup": map[string]any{rawB: "x"}},
		{"status": "completed", "result": map[string]any{"safe": []any{map[string]any{rawB: "x"}}}},
		{"status": "completed", "result": map[string]any{"safe": map[string]any{"nested": map[string]any{rawA: "x"}}}},
	}
	for _, args := range badCalls {
		_, err := env.call(ToolExperimentRecord, RoleVulnResearcher, args)
		require.Error(t, err)
		assertNoRaw("error", []byte(err.Error()), secretA, secretB, rawA, rawB)
	}
	experiments, err := env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, experiments, "rejected secret-key calls must not persist experiments")
	events, err := env.st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		assertNoRaw("event", []byte(ev.PayloadJSON), secretA, secretB, rawA, rawB)
	}
	dbBytes, err := os.ReadFile(filepath.Join(env.root, "rt.db"))
	require.NoError(t, err)
	assertNoRaw("db", dbBytes, secretA, secretB, rawA, rawB)

	// Safe keys are preserved unchanged, including nested objects.
	res, err := env.call(ToolExperimentRecord, RoleVulnResearcher, map[string]any{
		"status": "completed",
		"result": map[string]any{
			"safe_key": "value-1",
			"nested":   map[string]any{"inner_key": "value-2"},
		},
	})
	require.NoError(t, err)
	require.NotContains(t, res.Output, secretA)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var created struct {
		Experiment map[string]any `json:"experiment"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &created))
	experimentID, _ := created.Experiment["id"].(string)
	require.NotEmpty(t, experimentID)
	experiments, err = env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, experiments, 1)
	var storedResult map[string]any
	require.NoError(t, json.Unmarshal([]byte(experiments[0].ResultJSON), &storedResult))
	require.Equal(t, "value-1", storedResult["safe_key"])
	nested, ok := storedResult["nested"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "value-2", nested["inner_key"])

	// Updating an existing experiment with a secret-shaped key rejects without
	// mutating the previously stored safe result.
	_, err = env.call(ToolExperimentRecord, RoleVulnResearcher, map[string]any{
		"experiment_id": experimentID,
		"status":        "completed",
		"result":        map[string]any{rawA: "evil"},
	})
	require.Error(t, err)
	assertNoRaw("update error", []byte(err.Error()), secretA, rawA)
	experiments, err = env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, experiments, 1)
	require.Contains(t, experiments[0].ResultJSON, `"safe_key"`)
	assertNoRaw("stored result", []byte(experiments[0].ResultJSON), secretA, rawA)

	// Case reads return parsed content with redacted keys and collision-safe
	// deterministic suffixing (no overwrite/merge, safe keys unchanged).
	caseID := uuid.NewString()
	require.NoError(t, env.st.CreateCaseItem(env.ctx, domain.CaseItem{
		ID: caseID, RunID: "run-1", Kind: domain.CaseObservation, Trust: domain.CaseTrustUntrusted,
		Status:      domain.CaseStatusOpen,
		Title:       "Object key redaction case",
		ContentJSON: `{"` + rawB + `":"v1","[REDACTED]":"v2","safe_key":"v3","nested":{"inner_key":"v4"}}`,
		CreatedAt:   env.now, UpdatedAt: env.now,
	}))
	res, err = env.call(ToolCaseRead, RoleReporter, map[string]any{"case_id": caseID})
	require.NoError(t, err)
	assertNoRaw("case read output", []byte(res.Output), secretB, rawB)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var caseData struct {
		CaseItem map[string]any `json:"case_item"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &caseData))
	content, ok := caseData.CaseItem["content"].(map[string]any)
	require.True(t, ok, "parsed content map must be present")
	require.Len(t, content, 4, "colliding redacted keys must not overwrite or merge")
	require.Equal(t, "v2", content["[REDACTED]"], "safe existing key remains unchanged")
	require.Equal(t, "v1", content["[REDACTED]#2"], "secret-shaped key gets deterministic suffix")
	require.Equal(t, "v3", content["safe_key"])
	nestedCase, ok := content["nested"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "v4", nestedCase["inner_key"])

	// encodeEnvelope directly applies the same collision-safe key redaction
	// for nested maps/arrays and preserves safe keys.
	encoded, err := env.exec.encodeEnvelope(map[string]any{
		rawB:         "first",
		"[REDACTED]": "second",
		"safe":       "third",
		"nested":     []any{map[string]any{rawA: "nested-value"}},
	})
	require.NoError(t, err)
	assertNoRaw("direct envelope", []byte(encoded.Output), secretA, secretB, rawA, rawB)
	var direct map[string]any
	require.NoError(t, json.Unmarshal([]byte(encoded.Output), &direct))
	directData, ok := direct["data"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "second", directData["[REDACTED]"])
	require.Equal(t, "first", directData["[REDACTED]#2"])
	require.Equal(t, "third", directData["safe"])
	nestedArr, ok := directData["nested"].([]any)
	require.True(t, ok)
	require.Len(t, nestedArr, 1)
	nestedMap, ok := nestedArr[0].(map[string]any)
	require.True(t, ok)
	require.NotEmpty(t, nestedMap)
	require.Equal(t, "nested-value", nestedMap["[REDACTED]"])
}

func TestResearchRoleToolsFilesystemSafetyAndBound(t *testing.T) {
	env := newRoleToolsEnv(t)
	// Path traversal/absolute rejected before artifact write.
	_, err := env.call(ToolHarnessWrite, RoleExploitDev, map[string]any{"name": "../escape.go", "content": "x"})
	require.Error(t, err)
	_, err = env.call(ToolHarnessWrite, RoleExploitDev, map[string]any{"name": "/etc/passwd", "content": "x"})
	require.Error(t, err)
	// Content bound enforced before artifact write.
	_, err = env.call(ToolHarnessWrite, RoleExploitDev, map[string]any{"name": "ok.go", "content": strings.Repeat("a", MaxHarnessWriteBytes+1)})
	require.Error(t, err)
	// No artifact was written for rejected calls.
	arts, err := env.st.ListArtifactsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, arts)
	// Invalid UTF-8/control content rejected.
	_, err = env.call(ToolHarnessWrite, RoleExploitDev, map[string]any{"name": "ok.go", "content": "bad\x00value"})
	require.Error(t, err)
	// Artifacts store unconfigured fails closed.
	broken := &Default{Store: env.st, Now: func() time.Time { return env.now }, Query: &research.QueryService{Store: env.st, Redactor: vault.NewRedactor(), Now: func() time.Time { return env.now }}}
	raw, _ := json.Marshal(map[string]any{"name": "ok.go", "content": "package p\n"})
	_, err = broken.Execute(env.ctx, Request{ToolName: ToolHarnessWrite, EngagementID: env.engID, RunID: "run-1", Role: RoleExploitDev, Args: raw})
	require.Error(t, err)
}

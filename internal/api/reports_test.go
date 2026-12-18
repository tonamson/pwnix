package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/report"
	"rtresearch/internal/store"
)

const apiReportSecret = "sk-ant-API-REPORT-SECRET-DO-NOT-EMIT"

type apiStoredReportContent struct {
	ReportKind         string       `json:"report_kind"`
	SchemaVersion      int          `json:"schema_version"`
	Language           string       `json:"language"`
	Markdown           string       `json:"markdown"`
	MarkdownEN         string       `json:"markdown_en"`
	MarkdownVI         string       `json:"markdown_vi"`
	Summary            string       `json:"summary"`
	VerifiedFindings   int          `json:"verified_findings"`
	UnverifiedFindings int          `json:"unverified_findings"`
	RejectedFindings   int          `json:"rejected_findings"`
	Persistence        string       `json:"persistence"`
	GraphMMD           string       `json:"graph_mmd"`
	Model              report.Model `json:"model"`
}

func TestReportAndCaseVerificationRoutesRequireAuth(t *testing.T) {
	ts, _, _ := newM3Env(t, nil)
	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/runs/some-id/case-items/some-item", nil},
		{http.MethodPatch, "/api/v1/runs/some-id/case-items/some-item", map[string]any{"status": "verified"}},
		{http.MethodGet, "/api/v1/runs/some-id/report/model", nil},
		{http.MethodPost, "/api/v1/runs/some-id/report/rebuild", nil},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", tc.body)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestCaseItemStatusUpdateRoutes(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	otherRun := seedRunRecord(t, st, eng.ID, nil)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	originalContent := `{"title":"XSS","severity":"high","evidence":"payload ` + apiReportSecret + `"}`
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "item-finding", RunID: run.ID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "XSS", ContentJSON: originalContent,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-verify", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: `["art-1"]`, CreatedAt: t0, UpdatedAt: t0,
	}))
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "item-observation", RunID: run.ID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Observation", ContentJSON: `{"text":"observed"}`,
		ProvenanceAgent: "recon", ProvenanceNode: "node-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
	}))
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "item-other-run", RunID: otherRun.ID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Other", ContentJSON: `{"title":"Other"}`,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-other", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(2 * time.Second), UpdatedAt: t0.Add(2 * time.Second),
	}))

	// GET single item works; cross-run or missing item/run returns 404.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/case-items/item-finding", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	single := decodeObject(t, data)
	require.Equal(t, "item-finding", single["id"])
	require.Equal(t, "open", single["status"])
	require.Equal(t, map[string]any{"title": "XSS", "severity": "high", "evidence": "payload " + apiReportSecret}, single["content_json"])

	for _, path := range []string{
		"/api/v1/runs/" + run.ID + "/case-items/item-other-run",
		"/api/v1/runs/" + run.ID + "/case-items/missing",
		"/api/v1/runs/missing/case-items/item-finding",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "not_found", errorCode(t, data))
	}

	// Invalid bodies are rejected strictly: missing/blank/unknown status,
	// uppercase status, unknown fields, null/empty body.
	badBodies := []any{
		nil,
		map[string]any{},
		map[string]any{"status": ""},
		map[string]any{"status": "bogus"},
		map[string]any{"status": "VERIFIED"},
		map[string]any{"status": " verified "},
		map[string]any{"status": "verified", "extra": true},
		map[string]any{"status": 123},
	}
	for i, body := range badBodies {
		resp, data := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/runs/"+run.ID+"/case-items/item-finding", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "case %d: %s", i, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	// Trailing JSON is rejected.
	req, err := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/runs/"+run.ID+"/case-items/item-finding", strings.NewReader(`{"status":"verified"} {"status":"open"}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	trailingResp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	trailingBody, err := io.ReadAll(trailingResp.Body)
	require.NoError(t, err)
	require.NoError(t, trailingResp.Body.Close())
	require.Equal(t, http.StatusBadRequest, trailingResp.StatusCode, string(trailingBody))

	// No failed request changed the item.
	item, err := st.GetCaseItem(ctx, "item-finding")
	require.NoError(t, err)
	require.Equal(t, domain.CaseStatusOpen, item.Status)
	require.Equal(t, originalContent, item.ContentJSON)

	// Cross-run PATCH and unknown run/item are 404.
	for _, path := range []string{
		"/api/v1/runs/" + run.ID + "/case-items/item-other-run",
		"/api/v1/runs/" + run.ID + "/case-items/missing",
		"/api/v1/runs/missing/case-items/item-finding",
	} {
		resp, data := doJSON(t, http.MethodPatch, ts.URL+path, token, map[string]any{"status": "verified"})
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "not_found", errorCode(t, data))
	}

	// Valid update: status changes, content/provenance unchanged, response is
	// the updated case item, audit event carries IDs/status only.
	resp, data = doJSON(t, http.MethodPatch, ts.URL+"/api/v1/runs/"+run.ID+"/case-items/item-finding", token, map[string]any{"status": "verified"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, "item-finding", updated["id"])
	require.Equal(t, "verified", updated["status"])
	require.Equal(t, "finding", updated["kind"])
	require.Equal(t, "verifier", updated["provenance_agent"])
	require.Equal(t, "node-verify", updated["provenance_node"])
	require.JSONEq(t, originalContent, mustJSONString(t, updated["content_json"]))
	require.Equal(t, []any{"art-1"}, updated["artifact_refs_json"])

	stored, err := st.GetCaseItem(ctx, "item-finding")
	require.NoError(t, err)
	require.Equal(t, domain.CaseStatusVerified, stored.Status)
	require.Equal(t, originalContent, stored.ContentJSON)
	require.Equal(t, "XSS", stored.Title)

	evs, err := st.ListEvents(ctx, &run.ID, 0, 100)
	require.NoError(t, err)
	var audit *domain.Event
	for i := range evs {
		if evs[i].Kind == "case_item_status_updated" {
			require.Nil(t, audit, "expected exactly one audit event")
			audit = &evs[i]
		}
	}
	require.NotNil(t, audit)
	require.Equal(t, domain.EventActorOperator, audit.ActorType)
	require.NotContains(t, audit.PayloadJSON, apiReportSecret)
	require.NotContains(t, audit.PayloadJSON, "XSS")
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(audit.PayloadJSON), &payload))
	require.Equal(t, run.ID, payload["run_id"])
	require.Equal(t, "item-finding", payload["item_id"])
	require.Equal(t, "open", payload["from_status"])
	require.Equal(t, "verified", payload["to_status"])

	// Rejected/closed/open transitions are allowed; non-finding case items
	// can also have their workflow status updated.
	resp, data = doJSON(t, http.MethodPatch, ts.URL+"/api/v1/runs/"+run.ID+"/case-items/item-finding", token, map[string]any{"status": "rejected"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "rejected", decodeObject(t, data)["status"])
	resp, data = doJSON(t, http.MethodPatch, ts.URL+"/api/v1/runs/"+run.ID+"/case-items/item-observation", token, map[string]any{"status": "closed"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "closed", decodeObject(t, data)["status"])
	require.NoError(t, st.VerifyEventChain(ctx))
}

func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func apiTestReportContent(t *testing.T, ctx context.Context, st *store.Store, art *artifacts.Store, runID, narrative string) (string, report.Model) {
	t.Helper()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	model, err := report.BuildRunReport(ctx, report.Deps{
		Store: st, Artifacts: art, Now: func() time.Time { return now },
	}, runID)
	require.NoError(t, err)
	ledger, err := report.BuildLedger(ctx, st, runID)
	require.NoError(t, err)
	require.Empty(t, report.ValidateModel(model, *ledger))
	if strings.TrimSpace(narrative) != "" {
		require.Empty(t, report.ValidateNarrative(narrative))
		model.Narrative = narrative
		require.Empty(t, report.ValidateModel(model, *ledger))
	}
	enMD, err := report.RenderMarkdown(model, "en")
	require.NoError(t, err)
	viMD, err := report.RenderMarkdown(model, "vi")
	require.NoError(t, err)
	require.Empty(t, report.ValidateMarkdown(enMD, model, "en"))
	require.Empty(t, report.ValidateMarkdown(viMD, model, "vi"))
	persistence := "not_performed"
	if !model.PersistenceNotPerformed {
		persistence = "present"
	}
	b, err := json.Marshal(map[string]any{
		"report_kind":         "report",
		"schema_version":      report.ModelVersion,
		"language":            "en",
		"markdown":            enMD,
		"markdown_en":         enMD,
		"markdown_vi":         viMD,
		"summary":             report.DeriveSummary(model),
		"verified_findings":   len(model.VerifiedFindings),
		"unverified_findings": len(model.UnverifiedFindings),
		"rejected_findings":   len(model.RejectedFindings),
		"persistence":         persistence,
		"graph_mmd":           model.Graph.Mermaid,
		"model":               model,
	})
	require.NoError(t, err)
	return string(b), *model
}

func apiSeedFinding(t *testing.T, ctx context.Context, st *store.Store, id, runID string, status domain.CaseStatus, title string, at time.Time) {
	t.Helper()
	content := `{"title":"` + title + `","severity":"high","affected_asset":"app.example.test","summary":"` + title + ` summary","evidence":"evidence","impact":"impact","remediation":"remediation","confidence":"high","unused_secret":"` + apiReportSecret + `"}`
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: id, RunID: runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: status, Title: title, ContentJSON: content,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-verify", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: at, UpdatedAt: at,
	}))
}

func TestReportModelRouteAndLegacyReport(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	runNoReport := seedRunRecord(t, st, eng.ID, nil)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	// Legacy report content without a model: GET report works, report/model
	// returns 404.
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-legacy", RunID: run.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report",
		ContentJSON:     `{"report_kind":"report","markdown":"# Legacy","summary":"legacy"}`,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-report", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0,
	}))
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/report/model", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Current report content with model: GET report returns new fields and
	// report/model matches content model.
	apiSeedFinding(t, ctx, st, "finding-1", run.ID, domain.CaseStatusVerified, "Verified issue", t0.Add(time.Second))
	contentJSON, model := apiTestReportContent(t, ctx, st, art, run.ID, "A verified issue was recorded.")
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-model", RunID: run.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: contentJSON,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-report-2", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(2 * time.Second), UpdatedAt: t0.Add(2 * time.Second),
	}))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/report", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	envelope := decodeObject(t, data)
	require.ElementsMatch(t, []string{"report"}, mapKeys(envelope))
	reportObj := envelope["report"].(map[string]any)
	require.Equal(t, "report-model", reportObj["id"])
	content := reportObj["content_json"].(map[string]any)
	require.Equal(t, "report", content["report_kind"])
	require.Equal(t, float64(report.ModelVersion), content["schema_version"])
	require.NotEmpty(t, content["markdown"])
	require.Equal(t, content["markdown"], content["markdown_en"])
	require.NotEmpty(t, content["markdown_vi"])
	require.Equal(t, float64(1), content["verified_findings"])
	require.Equal(t, float64(0), content["unverified_findings"])
	require.Equal(t, "not_performed", content["persistence"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/report/model", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	modelResp := decodeObject(t, data)
	require.ElementsMatch(t, []string{"run_id", "case_item_id", "model"}, mapKeys(modelResp))
	require.Equal(t, run.ID, modelResp["run_id"])
	require.Equal(t, "report-model", modelResp["case_item_id"])
	var returned report.Model
	require.NoError(t, json.Unmarshal(mustJSONBytes(t, modelResp["model"]), &returned))
	require.Equal(t, model.RunID, returned.RunID)
	require.Equal(t, model.Version, returned.Version)
	require.Equal(t, len(model.VerifiedFindings), len(returned.VerifiedFindings))
	require.Equal(t, "finding-1", returned.VerifiedFindings[0].ID)
	require.Equal(t, model.Narrative, returned.Narrative)

	// Missing report/run are 404 for report/model.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+runNoReport.ID+"/report/model", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing/report/model", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	// Legacy-only run still returns report model 404.
	legacyRun := seedRunRecord(t, st, eng.ID, nil)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-legacy-only", RunID: legacyRun.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report",
		ContentJSON:     `{"report_kind":"report","markdown":"legacy","summary":"legacy"}`,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-r", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0,
	}))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+legacyRun.ID+"/report/model", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func mustJSONBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestReportRebuildUpdatesVerificationGatingAndAudit(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	rebuildNow := t0.Add(time.Hour)
	ts, st, token, art := newM2EnvWithClock(t, func() time.Time { return rebuildNow })
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	ctx := context.Background()

	apiSeedFinding(t, ctx, st, "finding-a", run.ID, domain.CaseStatusOpen, "Finding A", t0.Add(time.Second))
	apiSeedFinding(t, ctx, st, "finding-b", run.ID, domain.CaseStatusOpen, "Finding B", t0.Add(2*time.Second))
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "obs-1", RunID: run.ID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Observed nginx",
		ContentJSON:     `{"text":"Observed nginx 1.24","asset":"app.example.test","product":"nginx","version":"1.24"}`,
		ProvenanceAgent: "recon", ProvenanceNode: "node-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(3 * time.Second), UpdatedAt: t0.Add(3 * time.Second),
	}))

	const initialNarrative = "Two candidate findings were recorded for review."
	contentJSON, _ := apiTestReportContent(t, ctx, st, art, run.ID, initialNarrative)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-rebuild", RunID: run.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: contentJSON,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-report", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(4 * time.Second), UpdatedAt: t0.Add(4 * time.Second),
	}))

	decodeReport := func(t *testing.T, data []byte) (map[string]any, apiStoredReportContent) {
		t.Helper()
		env := decodeObject(t, data)
		reportObj := env["report"].(map[string]any)
		content := reportObj["content_json"].(map[string]any)
		var parsed apiStoredReportContent
		require.NoError(t, json.Unmarshal(mustJSONBytes(t, content), &parsed))
		return reportObj, parsed
	}
	rebuild := func() (map[string]any, apiStoredReportContent) {
		resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/report/rebuild", token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		return decodeReport(t, data)
	}
	patchStatus := func(itemID, status string) {
		resp, data := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/runs/"+run.ID+"/case-items/"+itemID, token, map[string]any{"status": status})
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	}
	requireGating := func(content apiStoredReportContent, verified, unverified, rejected int) {
		t.Helper()
		require.Equal(t, verified, content.VerifiedFindings)
		require.Equal(t, unverified, content.UnverifiedFindings)
		require.Equal(t, rejected, content.RejectedFindings)
		require.Equal(t, len(content.Model.VerifiedFindings), verified)
		require.Equal(t, len(content.Model.UnverifiedFindings), unverified)
		require.Equal(t, len(content.Model.RejectedFindings), rejected)
		require.Equal(t, "not_performed", content.Persistence)
		require.True(t, content.Model.PersistenceNotPerformed)
		require.Empty(t, report.ValidateMarkdown(content.MarkdownEN, &content.Model, "en"))
		require.Empty(t, report.ValidateMarkdown(content.MarkdownVI, &content.Model, "vi"))
		// Report case items must never be interpreted as recon/persistence data.
		require.Len(t, content.Model.Recon, 1)
		require.Equal(t, "Observed nginx 1.24", content.Model.Recon[0].Summary)
		require.NotEqual(t, "reporter", content.Model.Recon[0].Source)
	}

	// Initial report: both findings unverified.
	initialItem, err := st.GetCaseItem(ctx, "report-rebuild")
	require.NoError(t, err)
	initialCreatedAt := initialItem.CreatedAt

	// Verify finding A -> rebuild moves it into main Findings.
	patchStatus("finding-a", "verified")
	reportObj, content := rebuild()
	require.Equal(t, "report-rebuild", reportObj["id"])
	requireGating(content, 1, 1, 0)
	require.Equal(t, initialCreatedAt, mustParseTime(t, reportObj["created_at"]))
	// Rebuild unconditionally drops the old Reporter narrative so it cannot
	// contradict rebuilt verification facts; a deterministic warning records it.
	require.Empty(t, content.Model.Narrative)
	require.NotContains(t, content.MarkdownEN, initialNarrative)
	require.NotContains(t, content.MarkdownVI, initialNarrative)
	require.Contains(t, content.Model.Warnings, reportRebuildNarrativeDroppedWarning)
	require.Contains(t, content.MarkdownEN, reportRebuildNarrativeDroppedWarning)
	enAppendix := strings.Index(content.MarkdownEN, "## Appendix\n")
	viAppendix := strings.Index(content.MarkdownVI, "## Phụ lục\n")
	require.Greater(t, strings.Index(content.MarkdownEN, "finding-a"), -1)
	require.Less(t, strings.Index(content.MarkdownEN, "finding-a"), enAppendix)
	require.Greater(t, strings.Index(content.MarkdownEN, "finding-b"), enAppendix)
	require.Less(t, strings.Index(content.MarkdownVI, "finding-a"), viAppendix)
	require.Greater(t, strings.Index(content.MarkdownVI, "finding-b"), viAppendix)
	require.Equal(t, content.MarkdownEN, content.Markdown)
	require.Equal(t, content.Model.Graph.Mermaid, content.GraphMMD)

	// Reject finding B and reopen finding A -> rebuild reflects rejected +
	// unverified gating with no stale verified finding.
	patchStatus("finding-b", "rejected")
	patchStatus("finding-a", "open")
	_, content = rebuild()
	requireGating(content, 0, 1, 1)
	enAppendix = strings.Index(content.MarkdownEN, "## Appendix\n")
	require.Greater(t, strings.Index(content.MarkdownEN, "finding-a"), enAppendix)
	require.Greater(t, strings.Index(content.MarkdownEN, "finding-b"), enAppendix)

	// Rebuild is deterministic/stable (fixed server clock) and preserves the
	// case item ID. The dropped-narrative warning is not re-added once gone.
	reportObj, content2 := rebuild()
	require.Equal(t, "report-rebuild", reportObj["id"])
	require.Equal(t, content.MarkdownEN, content2.MarkdownEN)
	require.Equal(t, content.MarkdownVI, content2.MarkdownVI)
	require.Empty(t, content2.Model.Narrative)
	require.NotContains(t, content2.Model.Warnings, reportRebuildNarrativeDroppedWarning)

	// Rebuilt model endpoint reflects the latest report.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/report/model", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var modelResp struct {
		RunID      string       `json:"run_id"`
		CaseItemID string       `json:"case_item_id"`
		Model      report.Model `json:"model"`
	}
	require.NoError(t, json.Unmarshal(data, &modelResp))
	require.Equal(t, "report-rebuild", modelResp.CaseItemID)
	require.Len(t, modelResp.Model.UnverifiedFindings, 1)
	require.Len(t, modelResp.Model.RejectedFindings, 1)

	// Audit events for each rebuild contain IDs/counts only, no finding
	// content or secrets.
	evs, err := st.ListEvents(ctx, &run.ID, 0, 1000)
	require.NoError(t, err)
	rebuildCount := 0
	narrativeDroppedFlags := []bool{}
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, apiReportSecret)
		if ev.Kind == "report_rebuilt" {
			rebuildCount++
			require.Equal(t, domain.EventActorOperator, ev.ActorType)
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Equal(t, run.ID, payload["run_id"])
			require.Equal(t, "report-rebuild", payload["report_case_item_id"])
			require.Contains(t, payload, "verified_findings")
			require.Contains(t, payload, "unverified_findings")
			require.Contains(t, payload, "rejected_findings")
			require.Equal(t, "not_performed", payload["persistence"])
			require.NotContains(t, ev.PayloadJSON, initialNarrative)
			dropped, ok := payload["narrative_dropped"].(bool)
			require.True(t, ok, "narrative_dropped must be a bool")
			narrativeDroppedFlags = append(narrativeDroppedFlags, dropped)
		}
	}
	require.Equal(t, 3, rebuildCount)
	require.Equal(t, []bool{true, false, false}, narrativeDroppedFlags)

	// Missing report/run are 404 for rebuild.
	noReportRun := seedRunRecord(t, st, eng.ID, nil)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+noReportRun.ID+"/report/rebuild", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/missing/report/rebuild", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.NoError(t, st.VerifyEventChain(ctx))
}

func mustParseTime(t *testing.T, v any) time.Time {
	t.Helper()
	s, ok := v.(string)
	require.True(t, ok, "time value is not a string: %v", v)
	parsed, err := time.Parse(time.RFC3339Nano, s)
	require.NoError(t, err)
	return parsed.UTC()
}

func TestReportRebuildDiscardsInvalidStoredNarrativeAndSanitizesValidationFailure(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	apiSeedFinding(t, ctx, st, "finding-1", run.ID, domain.CaseStatusVerified, "Verified issue", t0.Add(time.Second))
	contentJSON, _ := apiTestReportContent(t, ctx, st, art, run.ID, "")
	// Inject an ungrounded narrative into stored content model; rebuild must
	// drop it instead of preserving fabricated references.
	var contentMap map[string]any
	require.NoError(t, json.Unmarshal([]byte(contentJSON), &contentMap))
	modelMap := contentMap["model"].(map[string]any)
	modelMap["narrative"] = "See https://evil.example and CVE-2099-9999."
	b, err := json.Marshal(contentMap)
	require.NoError(t, err)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-bad-narrative", RunID: run.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: string(b),
		ProvenanceAgent: "reporter", ProvenanceNode: "node-report", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(2 * time.Second), UpdatedAt: t0.Add(2 * time.Second),
	}))
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/report/rebuild", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	env := decodeObject(t, data)
	reportContent := env["report"].(map[string]any)["content_json"].(map[string]any)
	require.NotContains(t, mustJSONString(t, reportContent), "evil.example")
	require.NotContains(t, mustJSONString(t, reportContent), "CVE-2099-9999")
	var parsed apiStoredReportContent
	require.NoError(t, json.Unmarshal(mustJSONBytes(t, reportContent), &parsed))
	require.Empty(t, parsed.Model.Narrative)
	require.Contains(t, parsed.Model.Warnings, reportRebuildNarrativeDroppedWarning)
	for _, ev := range mustEvents(t, ctx, st, &run.ID) {
		if ev.Kind == "report_rebuilt" {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Equal(t, true, payload["narrative_dropped"])
			require.NotContains(t, ev.PayloadJSON, "evil.example")
		}
	}

	// Validation failure: a finding with an unsanitizable control ID fails
	// model validation and returns a sanitized 500 with no raw details or
	// secrets; the stored report item is left unchanged.
	badRun := seedRunRecord(t, st, eng.ID, nil)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "bad\nid-" + apiReportSecret, RunID: badRun.ID, Kind: domain.CaseFinding,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Malformed",
		ContentJSON:     `{"title":"Malformed","severity":"high","evidence":"e","summary":"s"}`,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-v", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
	}))
	legacy := `{"report_kind":"report","markdown":"old","summary":"old"}`
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-bad-run", RunID: badRun.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: legacy,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-report", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(2 * time.Second), UpdatedAt: t0.Add(2 * time.Second),
	}))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+badRun.ID+"/report/rebuild", token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Contains(t, string(data), "failed to validate rebuilt report")
	require.NotContains(t, string(data), apiReportSecret)
	require.NotContains(t, string(data), "bad\nid")
	require.NotContains(t, string(data), "malformed")
	stored, err := st.GetCaseItem(ctx, "report-bad-run")
	require.NoError(t, err)
	require.Equal(t, legacy, stored.ContentJSON)
	for _, ev := range mustEvents(t, ctx, st, &badRun.ID) {
		if ev.Kind == "report_rebuilt" {
			t.Fatalf("unexpected report_rebuilt audit event on validation failure")
		}
	}
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestReportRebuildPreservesPersistencePresent(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	apiSeedFinding(t, ctx, st, "finding-1", run.ID, domain.CaseStatusVerified, "Verified issue", t0.Add(time.Second))
	_, err := st.AppendEvent(ctx, domain.Event{
		RunID: &run.ID, Ts: t0.Add(2 * time.Second), Kind: "persistence_established",
		ActorType: domain.EventActorAgent, ActorID: "exploit", NodeID: "node-exploit",
		PayloadJSON: `{"summary":"Installed cron persistence","attack_techniques":["T1053"],"cleanup":"cron removed","detection_guidance":"monitor cron"}`,
	})
	require.NoError(t, err)
	contentJSON, _ := apiTestReportContent(t, ctx, st, art, run.ID, "")
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-persist", RunID: run.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: contentJSON,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-report", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(3 * time.Second), UpdatedAt: t0.Add(3 * time.Second),
	}))
	for i := 0; i < 2; i++ {
		resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/report/rebuild", token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		content := decodeObject(t, data)["report"].(map[string]any)["content_json"].(map[string]any)
		var parsed apiStoredReportContent
		require.NoError(t, json.Unmarshal(mustJSONBytes(t, content), &parsed))
		require.Equal(t, "present", parsed.Persistence)
		require.False(t, parsed.Model.PersistenceNotPerformed)
		require.Len(t, parsed.Model.PersistenceTimeline, 1)
		require.Equal(t, "Installed cron persistence", parsed.Model.PersistenceTimeline[0].Summary)
		require.Contains(t, parsed.MarkdownEN, "Installed cron persistence")
		require.Contains(t, parsed.MarkdownVI, "Installed cron persistence")
		require.Empty(t, report.ValidateMarkdown(parsed.MarkdownEN, &parsed.Model, "en"))
		require.Empty(t, report.ValidateMarkdown(parsed.MarkdownVI, &parsed.Model, "vi"))
	}
}

func mustEvents(t *testing.T, ctx context.Context, st *store.Store, runID *string) []domain.Event {
	t.Helper()
	evs, err := st.ListEvents(ctx, runID, 0, 1000)
	require.NoError(t, err)
	return evs
}

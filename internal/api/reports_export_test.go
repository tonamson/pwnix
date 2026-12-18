package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/report"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

type apiZipContents struct {
	names []string
	files map[string][]byte
	dirs  map[string]bool
}

func readAPIExportZip(t *testing.T, data []byte) apiZipContents {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	out := apiZipContents{files: map[string][]byte{}, dirs: map[string]bool{}}
	for _, f := range zr.File {
		out.names = append(out.names, f.Name)
		require.False(t, strings.HasPrefix(f.Name, "/"), f.Name)
		require.NotContains(t, f.Name, "..")
		if strings.HasSuffix(f.Name, "/") {
			out.dirs[f.Name] = true
			continue
		}
		rc, err := f.Open()
		require.NoError(t, err)
		var buf bytes.Buffer
		_, err = buf.ReadFrom(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		out.files[f.Name] = buf.Bytes()
	}
	return out
}

func TestReportExportAndEngagementReportRoutesRequireAuth(t *testing.T) {
	ts, _, _ := newM3Env(t, nil)
	for _, path := range []string{
		"/api/v1/runs/some-id/report/export?lang=en",
		"/api/v1/engagements/some-id/report",
		"/api/v1/engagements/some-id/report/export?lang=en",
		"/api/v1/reports",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

type runExportFixture struct {
	run   domain.Run
	eng   domain.Engagement
	proof *domain.Artifact
	poc   *domain.Artifact
}

func seedRunExportFixture(t *testing.T, st *store.Store, art interface {
	Put(ctx context.Context, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error)
}) runExportFixture {
	t.Helper()
	ctx := context.Background()
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, func(r *domain.Run) {
		r.Goal = "Assess export target"
		r.Status = domain.RunCompleted
	})
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	apiSeedFinding(t, ctx, st, "finding-export", run.ID, domain.CaseStatusVerified, "Verified export issue", t0.Add(time.Second))
	apiSeedFinding(t, ctx, st, "finding-export-open", run.ID, domain.CaseStatusOpen, "Unverified export issue", t0.Add(2*time.Second))

	proof, err := art.Put(ctx, run.ID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("HTTP/1.1 200 OK\nproof body"))
	require.NoError(t, err)
	poc, err := art.Put(ctx, run.ID, "poc:script", domain.ArtifactUntrusted, "text/x-python", []byte("print('api-poc')\n"))
	require.NoError(t, err)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "obs-export-artifacts", RunID: run.ID, Kind: domain.CaseObservation,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Observed artifacts",
		ContentJSON: mustJSONString(t, map[string]any{
			"text": "Observed artifacts", "asset": "app.example.test", "poc_artifact_id": poc.ID,
		}),
		ProvenanceAgent: "recon", ProvenanceNode: "node-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: mustJSONString(t, []string{proof.ID, poc.ID}),
		CreatedAt:        t0.Add(3 * time.Second), UpdatedAt: t0.Add(3 * time.Second),
	}))
	return runExportFixture{run: run, eng: eng, proof: proof, poc: poc}
}

func seedReportCaseItem(t *testing.T, st *store.Store, id, runID, content string, createdAt, updatedAt time.Time, provenanceAgent, provenanceSource string) {
	t.Helper()
	require.NoError(t, st.CreateCaseItem(context.Background(), domain.CaseItem{
		ID: id, RunID: runID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: content,
		ProvenanceAgent: provenanceAgent, ProvenanceNode: "node-report", ProvenanceSource: provenanceSource,
		ArtifactRefsJSON: "[]", CreatedAt: createdAt, UpdatedAt: updatedAt,
	}))
}

func TestRunReportExportRouteHeadersManifestAndAudit(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	ts, st, token, art := newM2EnvWithClock(t, func() time.Time { return t0 })
	fx := seedRunExportFixture(t, st, art)
	ctx := context.Background()
	contentJSON, _ := apiTestReportContent(t, ctx, st, art, fx.run.ID, "A verified export issue was recorded.")
	seedReportCaseItem(t, st, "report-export", fx.run.ID, contentJSON, t0.Add(10*time.Second), t0.Add(10*time.Second), "reporter", "reporter")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-API-EXPORT-ENV-SECRET")

	// Invalid lang is 400 before any work.
	for _, bad := range []string{"fr", "EN", "en,vi"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+fx.run.ID+"/report/export?lang="+bad, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+fx.run.ID+"/report/export", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "application/zip", resp.Header.Get("Content-Type"))
	require.Equal(t, `attachment; filename="report-`+fx.run.ID+`.zip"`, resp.Header.Get("Content-Disposition"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, strconv.Itoa(len(data)), resp.Header.Get("Content-Length"))

	z := readAPIExportZip(t, data)
	for _, required := range []string{"report.md", "report.json", "graph.json", "graph.mmd", "manifest.json"} {
		require.Contains(t, z.files, required)
	}
	require.True(t, z.dirs["poc/"])
	require.True(t, z.dirs["evidence/"])
	require.Contains(t, string(z.files["report.md"]), "## Executive Summary\n")
	require.True(t, sort.StringsAreSorted(z.names))

	var manifest report.ExportManifest
	require.NoError(t, json.Unmarshal(z.files["manifest.json"], &manifest))
	require.Equal(t, "run_report", manifest.Kind)
	require.Equal(t, fx.run.ID, manifest.RunID)
	require.Equal(t, fx.eng.ID, manifest.EngagementID)
	require.Equal(t, "en", manifest.Language)
	require.Equal(t, t0, manifest.GeneratedAt)
	listed := map[string]bool{}
	pocListed, evidenceListed := false, false
	for _, mf := range manifest.Files {
		listed[mf.Path] = true
		fileData, ok := z.files[mf.Path]
		require.True(t, ok, mf.Path)
		require.Equal(t, int64(len(fileData)), mf.Size)
		sum := sha256.Sum256(fileData)
		require.Equal(t, hex.EncodeToString(sum[:]), mf.SHA256)
		if mf.Kind == report.ExportKindPOC {
			pocListed = true
			require.True(t, strings.HasPrefix(mf.Path, "poc/"))
			require.Equal(t, "print('api-poc')\n", string(fileData))
		}
		if mf.Kind == report.ExportKindEvidence {
			evidenceListed = true
			require.True(t, strings.HasPrefix(mf.Path, "evidence/"))
			require.Equal(t, "HTTP/1.1 200 OK\nproof body", string(fileData))
		}
	}
	require.True(t, listed["report.md"])
	require.True(t, listed["report.json"])
	require.True(t, listed["graph.json"])
	require.True(t, listed["graph.mmd"])
	require.True(t, pocListed)
	require.True(t, evidenceListed)

	// VI export renders Vietnamese headings.
	respVI, dataVI := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+fx.run.ID+"/report/export?lang=vi", token, nil)
	require.Equal(t, http.StatusOK, respVI.StatusCode, string(dataVI))
	zVI := readAPIExportZip(t, dataVI)
	require.Contains(t, string(zVI.files["report.md"]), "## Tóm tắt điều hành\n")
	var viManifest report.ExportManifest
	require.NoError(t, json.Unmarshal(zVI.files["manifest.json"], &viManifest))
	require.Equal(t, "vi", viManifest.Language)

	// No secret (stored unused finding secret, env provider key) in any entry
	// or audit payload.
	for _, raw := range append([][]byte{data}, mapValues(z.files)...) {
		require.NotContains(t, string(raw), apiReportSecret)
		require.NotContains(t, string(raw), "sk-ant-API-EXPORT-ENV-SECRET")
	}

	// Audit event recorded for EN export, payload counts/IDs only.
	evs := mustEvents(t, ctx, st, &fx.run.ID)
	var audits []domain.Event
	for _, ev := range evs {
		if ev.Kind == "report_exported" {
			audits = append(audits, ev)
		}
	}
	require.Len(t, audits, 2)
	foundEN := false
	for _, ev := range audits {
		require.Equal(t, domain.EventActorOperator, ev.ActorType)
		require.NotContains(t, ev.PayloadJSON, apiReportSecret)
		require.NotContains(t, ev.PayloadJSON, "Verified export issue")
		require.NotContains(t, ev.PayloadJSON, "A verified export issue was recorded.")
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, fx.run.ID, payload["run_id"])
		require.Contains(t, payload, "lang")
		require.Contains(t, payload, "file_count")
		require.Contains(t, payload, "size_bytes")
		require.Contains(t, payload, "skipped_count")
		if payload["lang"] == "en" {
			foundEN = true
			require.Equal(t, float64(len(data)), payload["size_bytes"])
			require.Equal(t, float64(len(manifest.Files)), payload["file_count"])
			require.Equal(t, float64(0), payload["skipped_count"])
		}
	}
	require.True(t, foundEN)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Missing report / missing run are 404; non-report notes are not reports.
	noReportRun := seedRunRecord(t, st, fx.eng.ID, nil)
	seedReportCaseItem(t, st, "analyst-report-like", noReportRun.ID, `{"report_kind":"report","markdown":"# nope"}`, t0, t0, "analyst", "agent_report")
	seedReportCaseItem(t, st, "reporter-note-other", noReportRun.ID, `{"report_kind":"note"}`, t0, t0, "reporter", "reporter")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+noReportRun.ID+"/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Sanitized validation failure: malformed case item ID fails model
	// validation and returns a fixed 500 without content/secrets.
	badRun := seedRunRecord(t, st, fx.eng.ID, nil)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "bad\nid-" + apiReportSecret, RunID: badRun.ID, Kind: domain.CaseFinding,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Malformed finding",
		ContentJSON:     `{"title":"Malformed","severity":"high","evidence":"e","summary":"s"}`,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-v", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
	}))
	seedReportCaseItem(t, st, "report-bad-run", badRun.ID, `{"report_kind":"report","markdown":"old"}`, t0.Add(2*time.Second), t0.Add(2*time.Second), "reporter", "reporter")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+badRun.ID+"/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Contains(t, string(data), "failed to export report")
	require.NotContains(t, string(data), apiReportSecret)
	require.NotContains(t, string(data), "Malformed")
}

func mapValues(m map[string][]byte) [][]byte {
	out := make([][]byte, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestLatestReportItemRequiresStrictPredicate(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	apiSeedFinding(t, ctx, st, "finding-1", run.ID, domain.CaseStatusVerified, "Verified issue", t0)
	contentJSON, _ := apiTestReportContent(t, ctx, st, art, run.ID, "")
	seedReportCaseItem(t, st, "report-genuine", run.ID, contentJSON, t0.Add(time.Second), t0.Add(time.Second), "reporter", "reporter")
	// Later case notes/observations with the report_kind marker but wrong
	// kind/provenance must NOT shadow the genuine report.
	seedReportCaseItem(t, st, "note-analyst", run.ID, `{"report_kind":"report","markdown":"# analyst"}`, t0.Add(2*time.Second), t0.Add(2*time.Second), "analyst", "agent_report")
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "obs-reporter", RunID: run.ID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Observation", ContentJSON: `{"report_kind":"report","markdown":"# obs"}`,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-x", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(3 * time.Second), UpdatedAt: t0.Add(3 * time.Second),
	}))

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/report", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	env := decodeObject(t, data)
	require.Equal(t, "report-genuine", env["report"].(map[string]any)["id"])

	// Run with only a report_kind-marked analyst note or observation is 404.
	onlyFakeRun := seedRunRecord(t, st, eng.ID, nil)
	seedReportCaseItem(t, st, "note-only-fake", onlyFakeRun.ID, `{"report_kind":"report"}`, t0, t0, "analyst", "agent_report")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+onlyFakeRun.ID+"/report", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+onlyFakeRun.ID+"/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestEngagementReportAndExportRoutes(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	ts, st, token, _ := newM2EnvWithClock(t, func() time.Time { return t0 })
	ctx := context.Background()
	eng := seedActiveEngagement(t, st)
	run1 := seedRunRecord(t, st, eng.ID, nil)
	run2 := seedRunRecord(t, st, eng.ID, nil)
	apiSeedFinding(t, ctx, st, "finding-eng-1", run1.ID, domain.CaseStatusVerified, "Engagement issue", t0.Add(time.Second))
	apiSeedFinding(t, ctx, st, "finding-eng-2", run2.ID, domain.CaseStatusOpen, "Open engagement issue", t0.Add(2*time.Second))

	// Engagement report JSON returns rollup model and both markdown languages.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/report", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	require.ElementsMatch(t, []string{"engagement_id", "generated_at", "model", "markdown_en", "markdown_vi"}, mapKeys(obj))
	require.Equal(t, eng.ID, obj["engagement_id"])
	require.Equal(t, t0.Format(time.RFC3339Nano), mustParseTime(t, obj["generated_at"]).Format(time.RFC3339Nano))
	enMD := obj["markdown_en"].(string)
	viMD := obj["markdown_vi"].(string)
	require.Equal(t, report.SectionHeadings("en"), headingOrderAPI(enMD))
	require.Equal(t, report.SectionHeadings("vi"), headingOrderAPI(viMD))
	require.Contains(t, enMD, "not performed")
	require.Contains(t, viMD, "not performed")
	var rollup report.EngagementRollup
	require.NoError(t, json.Unmarshal(mustJSONBytes(t, obj["model"]), &rollup))
	require.Equal(t, eng.ID, rollup.EngagementID)
	require.True(t, rollup.GeneratedAt.Equal(mustParseTime(t, obj["generated_at"])))
	require.Len(t, rollup.Runs, 2)
	require.Len(t, rollup.VerifiedFindings, 1)
	require.Len(t, rollup.UnverifiedFindings, 1)
	ledger, err := report.BuildEngagementLedger(ctx, st, eng.ID)
	require.NoError(t, err)
	require.Empty(t, report.ValidateRollup(&rollup, *ledger))
	require.Empty(t, report.ValidateRollupMarkdown(enMD, &rollup, "en", *ledger))
	require.Empty(t, report.ValidateRollupMarkdown(viMD, &rollup, "vi", *ledger))

	// Empty engagement is valid: empty model, both languages, not performed.
	emptyEng := seedEmptyEngagementAPI(t, st, t0)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+emptyEng.ID+"/report", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	emptyObj := decodeObject(t, data)
	require.Equal(t, emptyEng.ID, emptyObj["engagement_id"])
	require.Contains(t, emptyObj["markdown_en"].(string), "not performed")
	require.Contains(t, emptyObj["markdown_vi"].(string), "not performed")
	var emptyRollup report.EngagementRollup
	require.NoError(t, json.Unmarshal(mustJSONBytes(t, emptyObj["model"]), &emptyRollup))
	require.NotNil(t, emptyRollup.Runs)
	require.Empty(t, emptyRollup.Runs)
	require.True(t, emptyRollup.PersistenceNotPerformed)

	// Missing engagement is 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing-eng/report", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Engagement export headers, manifest, audit.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "application/zip", resp.Header.Get("Content-Type"))
	require.Equal(t, `attachment; filename="engagement-report-`+eng.ID+`.zip"`, resp.Header.Get("Content-Disposition"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, strconv.Itoa(len(data)), resp.Header.Get("Content-Length"))
	z := readAPIExportZip(t, data)
	for _, required := range []string{"report.md", "report.json", "graph.json", "graph.mmd", "manifest.json"} {
		require.Contains(t, z.files, required)
	}
	require.True(t, z.dirs["poc/"])
	require.True(t, z.dirs["evidence/"])
	var manifest report.ExportManifest
	require.NoError(t, json.Unmarshal(z.files["manifest.json"], &manifest))
	require.Equal(t, "engagement_report", manifest.Kind)
	require.Equal(t, eng.ID, manifest.EngagementID)
	require.Empty(t, manifest.RunID)
	require.Equal(t, "en", manifest.Language)
	// No stored finding secret appears in raw ZIP bytes, entry names, or entries.
	for _, raw := range append([][]byte{data, []byte(strings.Join(z.names, "\n"))}, mapValues(z.files)...) {
		require.NotContains(t, string(raw), apiReportSecret)
	}

	evs, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	foundAudit := false
	for _, ev := range evs {
		if ev.Kind != "engagement_report_exported" {
			continue
		}
		foundAudit = true
		require.Nil(t, ev.RunID)
		require.Equal(t, domain.EventActorOperator, ev.ActorType)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, eng.ID, payload["engagement_id"])
		require.Equal(t, "en", payload["lang"])
		require.Equal(t, float64(len(manifest.Files)), payload["file_count"])
		require.Equal(t, float64(len(data)), payload["size_bytes"])
		require.Contains(t, payload, "skipped_count")
		require.NotContains(t, ev.PayloadJSON, apiReportSecret)
		require.NotContains(t, ev.PayloadJSON, "Engagement issue")
	}
	require.True(t, foundAudit)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Invalid lang 400; missing engagement 404.
	for _, bad := range []string{"fr", "EN"} {
		resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/report/export?lang="+bad, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing-eng/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Sanitized failures for bad stored finding IDs (report + export).
	badEng := seedEmptyEngagementAPI(t, st, t0)
	badRun := seedRunRecord(t, st, badEng.ID, nil)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "bad\nid-" + apiReportSecret, RunID: badRun.ID, Kind: domain.CaseFinding,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Malformed finding",
		ContentJSON:     `{"title":"Malformed","severity":"high","evidence":"e","summary":"s"}`,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-v", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
	}))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+badEng.ID+"/report", token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Contains(t, string(data), "failed to validate engagement report")
	require.NotContains(t, string(data), apiReportSecret)
	require.NotContains(t, string(data), "Malformed")

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+badEng.ID+"/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Contains(t, string(data), "failed to export engagement report")
	require.NotContains(t, string(data), apiReportSecret)
	require.NotContains(t, string(data), "Malformed")
}

func seedEmptyEngagementAPI(t *testing.T, st *store.Store, now time.Time) domain.Engagement {
	t.Helper()
	eng := domain.Engagement{
		ID:        uuidStringForTest(t),
		Name:      "Empty engagement",
		Client:    "Client",
		Status:    domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour),
		ValidTo:   now.Add(time.Hour),
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), eng))
	return eng
}

func headingOrderAPI(md string) []string {
	headings := []string{}
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "## ") {
			headings = append(headings, strings.TrimPrefix(line, "## "))
		}
	}
	return headings
}

func uuidStringForTest(t *testing.T) string {
	t.Helper()
	// Avoid importing uuid just for tests: use unique timestamp+counter-ish ID
	// derived from testing name; any non-empty unique ID works for store rows.
	return "eng-" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
}

func TestReportsListRouteFiltersPaginationLegacyAndPredicate(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-a", Name: "Alpha Engagement", Status: domain.EngagementActive, CreatedAt: t0, UpdatedAt: t0}))
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-b", Name: "Beta Engagement", Status: domain.EngagementActive, CreatedAt: t0, UpdatedAt: t0}))
	createRun := func(id, engID string, status domain.RunStatus, goal string) {
		require.NoError(t, st.CreateRun(ctx, domain.Run{
			ID: id, EngagementID: engID, Goal: goal, Origin: domain.OriginAPI,
			Status: status, ModelRoutingJSON: "{}", CreatedAt: t0,
		}))
	}
	createRun("run-a1", "eng-a", domain.RunCompleted, "Run A1 goal")
	createRun("run-a2", "eng-a", domain.RunFailed, "Run A2 goal")
	createRun("run-a3", "eng-a", domain.RunQueued, "Run A3 goal")
	createRun("run-b1", "eng-b", domain.RunCompleted, "Run B1 goal")

	// run-a1: two report items; latest wins.
	seedReportCaseItem(t, st, "report-a1-old", "run-a1",
		`{"report_kind":"report","summary":"old summary","verified_findings":9,"markdown":"# old","markdown_en":"# old"}`,
		t0.Add(1*time.Minute), t0.Add(10*time.Minute), "reporter", "reporter")
	fullContent := `{"report_kind":"report","summary":"two verified findings","verified_findings":2,"unverified_findings":1,"rejected_findings":3,"persistence":"present","markdown":"# EN","markdown_en":"# EN","markdown_vi":"# VI","unused_secret":"` + apiReportSecret + `"}`
	seedReportCaseItem(t, st, "report-a1-new", "run-a1", fullContent,
		t0.Add(2*time.Minute), t0.Add(2*time.Minute), "reporter", "reporter")
	// run-a2: legacy report content (markdown/summary only; counts default 0).
	seedReportCaseItem(t, st, "report-a2-legacy", "run-a2",
		`{"report_kind":"report","markdown":"# Legacy","summary":"legacy summary"}`,
		t0.Add(1*time.Minute), t0.Add(30*time.Second), "reporter", "reporter")
	// Later non-report items on run-a2 must be excluded.
	seedReportCaseItem(t, st, "report-a2-analyst", "run-a2",
		`{"report_kind":"report","summary":"analyst shadow"}`,
		t0.Add(3*time.Minute), t0.Add(3*time.Minute), "analyst", "agent_report")
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-a2-observation", RunID: "run-a2", Kind: domain.CaseObservation,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Obs",
		ContentJSON:     `{"report_kind":"report","summary":"obs shadow"}`,
		ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
		CreatedAt: t0.Add(4 * time.Minute), UpdatedAt: t0.Add(4 * time.Minute),
	}))
	// run-b1: VI-only content.
	seedReportCaseItem(t, st, "report-b1", "run-b1",
		`{"report_kind":"report","summary":"vi only summary","verified_findings":5,"persistence":"not_performed","markdown_vi":"# VI"}`,
		t0.Add(1*time.Minute), t0.Add(1*time.Minute), "reporter", "reporter")

	// Default list: all engagements, sorted updated_at desc then run_id asc.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data   []map[string]any `json:"data"`
		Total  int              `json:"total"`
		Limit  int              `json:"limit"`
		Offset int              `json:"offset"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Equal(t, 3, list.Total)
	require.Equal(t, 20, list.Limit)
	require.Equal(t, 0, list.Offset)
	require.Len(t, list.Data, 3)
	require.Equal(t, []string{"run-a1", "run-b1", "run-a2"}, []string{
		list.Data[0]["run_id"].(string), list.Data[1]["run_id"].(string), list.Data[2]["run_id"].(string),
	})
	require.ElementsMatch(t, []string{
		"run_id", "engagement_id", "engagement_name", "run_status", "run_goal",
		"report_case_item_id", "title", "summary", "verified_findings", "unverified_findings",
		"rejected_findings", "persistence", "languages", "created_at", "updated_at",
	}, mapKeys(list.Data[0]))

	a1 := list.Data[0]
	require.Equal(t, "eng-a", a1["engagement_id"])
	require.Equal(t, "Alpha Engagement", a1["engagement_name"])
	require.Equal(t, "completed", a1["run_status"])
	require.Equal(t, "Run A1 goal", a1["run_goal"])
	require.Equal(t, "report-a1-new", a1["report_case_item_id"])
	require.Equal(t, "Report", a1["title"])
	require.Equal(t, "two verified findings", a1["summary"])
	require.Equal(t, float64(2), a1["verified_findings"])
	require.Equal(t, float64(1), a1["unverified_findings"])
	require.Equal(t, float64(3), a1["rejected_findings"])
	require.Equal(t, "present", a1["persistence"])
	require.Equal(t, []any{"en", "vi"}, a1["languages"])
	require.Equal(t, t0.Add(2*time.Minute), mustParseTime(t, a1["updated_at"]))
	require.Equal(t, t0.Add(2*time.Minute), mustParseTime(t, a1["created_at"]))
	require.NotContains(t, string(data), apiReportSecret)
	require.NotContains(t, string(data), "old summary")
	require.NotContains(t, string(data), "analyst shadow")
	require.NotContains(t, string(data), "obs shadow")

	a2 := list.Data[2]
	require.Equal(t, "report-a2-legacy", a2["report_case_item_id"])
	require.Equal(t, "legacy summary", a2["summary"])
	require.Equal(t, float64(0), a2["verified_findings"])
	require.Equal(t, float64(0), a2["unverified_findings"])
	require.Equal(t, float64(0), a2["rejected_findings"])
	require.Equal(t, "", a2["persistence"])
	require.Equal(t, []any{"en"}, a2["languages"])

	b1 := list.Data[1]
	require.Equal(t, "eng-b", b1["engagement_id"])
	require.Equal(t, "Beta Engagement", b1["engagement_name"])
	require.Equal(t, []any{"vi"}, b1["languages"])
	require.Equal(t, "not_performed", b1["persistence"])
	require.Equal(t, "failed", list.Data[2]["run_status"])

	// Engagement filter (also validates pagination on filtered set).
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?engagement_id=eng-a&limit=1&offset=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list.Data = nil
	require.NoError(t, json.Unmarshal(data, &list))
	require.Equal(t, 2, list.Total)
	require.Equal(t, 1, list.Limit)
	require.Equal(t, 1, list.Offset)
	require.Len(t, list.Data, 1)
	require.Equal(t, "run-a2", list.Data[0]["run_id"])

	// Offset beyond total returns empty array (not null).
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?limit=2&offset=10", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var rawResp struct {
		Data json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &rawResp))
	require.Equal(t, "[]", strings.TrimSpace(string(rawResp.Data)))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Equal(t, 3, list.Total)
	require.Empty(t, list.Data)

	// Unknown engagement -> 404; invalid pagination -> 400.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?engagement_id=missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	for _, query := range []string{"limit=0", "limit=101", "limit=abc", "offset=-1", "offset=abc", "offset=1000001"} {
		resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	// Limit boundary 100 accepted.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?limit=100", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
}

func TestReportsListNormalizedReportKindAndBoundedTitle(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-norm", Name: "Normalized", Status: domain.EngagementActive, CreatedAt: t0, UpdatedAt: t0}))
	for _, id := range []string{"run-norm", "run-other", "run-fallback"} {
		require.NoError(t, st.CreateRun(ctx, domain.Run{
			ID: id, EngagementID: "eng-norm", Goal: "goal " + id, Origin: domain.OriginAPI,
			Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: t0,
		}))
	}
	longTitle := strings.Repeat("T", 250) + "\u0007\n<script>alert(1)</script>"
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-norm", RunID: "run-norm", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: longTitle,
		ContentJSON:     `{"Report_Kind":"report","summary":"normalized summary","markdown":"# EN"}`,
		ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
		CreatedAt: t0.Add(2 * time.Minute), UpdatedAt: t0.Add(2 * time.Minute),
	}))
	// Normalized key with a non-report value must be excluded.
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-other", RunID: "run-other", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Other",
		ContentJSON:     `{"reportKind":"other","summary":"should not list","markdown":"# EN"}`,
		ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
		CreatedAt: t0.Add(3 * time.Minute), UpdatedAt: t0.Add(3 * time.Minute),
	}))
	// Empty case item title falls back to the bounded sanitized summary.
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "report-fallback", RunID: "run-fallback", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "",
		ContentJSON:     `{"report_kind":"report","summary":"fallback summary","markdown":"# EN"}`,
		ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]",
		CreatedAt: t0.Add(1 * time.Minute), UpdatedAt: t0.Add(1 * time.Minute),
	}))

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?engagement_id=eng-norm", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data   []map[string]any `json:"data"`
		Total  int              `json:"total"`
		Limit  int              `json:"limit"`
		Offset int              `json:"offset"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Equal(t, 2, list.Total)
	require.Len(t, list.Data, 2)
	require.Equal(t, "run-norm", list.Data[0]["run_id"])
	require.Equal(t, "report-norm", list.Data[0]["report_case_item_id"])
	require.Equal(t, "normalized summary", list.Data[0]["summary"])
	title, _ := list.Data[0]["title"].(string)
	require.NotEmpty(t, title)
	require.LessOrEqual(t, len([]rune(title)), 200)
	require.NotContains(t, title, "\u0007")
	require.NotContains(t, title, "\n")
	require.Equal(t, "fallback summary", list.Data[1]["title"])
	require.NotContains(t, string(data), "should not list")
}

func TestSanitizeFilenamePartStrictAndExportHeaderInjection(t *testing.T) {
	require.Equal(t, "safe-id_1", sanitizeFilenamePart("safe-id_1"))
	require.Equal(t, "etc_passwd", sanitizeFilenamePart("../../etc/passwd"))
	require.Equal(t, "unknown", sanitizeFilenamePart(""))
	require.Equal(t, "unknown", sanitizeFilenamePart(".."))
	require.Equal(t, "evil_x_1_X-Injected_yes", sanitizeFilenamePart("evil\";x=1\r\nX-Injected: yes"))
	long := sanitizeFilenamePart(strings.Repeat("a", 200))
	require.Len(t, long, maxReportFilenamePart)
	require.Regexp(t, `^[A-Za-z0-9_-]+$`, sanitizeFilenamePart("evil\"\r\n;../x"))

	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Now: func() time.Time { return t0 }})
	handler := srv.Handler()

	eng := seedActiveEngagement(t, st)
	evilRunID := `evil";x=1`
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: evilRunID, EngagementID: eng.ID, Goal: "evil run", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: t0,
	}))
	seedReportCaseItem(t, st, "report-evil-run", evilRunID,
		`{"report_kind":"report","summary":"evil run report","markdown":"# EN","markdown_en":"# EN"}`,
		t0.Add(time.Second), t0.Add(time.Second), "reporter", "reporter")

	do := func(rawPath string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/health", nil)
		req.URL.Path = rawPath
		req.URL.RawPath = ""
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := do("/api/v1/runs/" + evilRunID + "/report/export")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	cd := rec.Header().Get("Content-Disposition")
	require.Equal(t, `attachment; filename="report-evil_x_1.zip"`, cd)
	require.NotContains(t, cd, "\r")
	require.NotContains(t, cd, "\n")
	require.NotContains(t, cd, `evil"`)

	evilEngID := `eng";x=1`
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: evilEngID, Name: "Evil Engagement", Status: domain.EngagementActive, CreatedAt: t0, UpdatedAt: t0,
	}))
	rec = do("/api/v1/engagements/" + evilEngID + "/report/export")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	cd = rec.Header().Get("Content-Disposition")
	require.Equal(t, `attachment; filename="engagement-report-eng_x_1.zip"`, cd)
	require.NotContains(t, cd, "\r")
	require.NotContains(t, cd, "\n")
	require.NotContains(t, cd, `eng"`)
}

func TestExportAuditContextSurvivesCanceledRequest(t *testing.T) {
	_, st, _, _ := newM2Env(t)
	parent, cancelParent := context.WithCancel(context.Background())
	cancelParent()
	auditCtx, done := exportAuditContext(parent)
	defer done()
	require.NoError(t, auditCtx.Err())
	_, hasDeadline := auditCtx.Deadline()
	require.True(t, hasDeadline)

	srv := &Server{deps: Deps{Store: st}}
	srv.recordReportExportEvent(auditCtx, "engagement_report_exported", "", "eng-audit", "en", report.ExportManifest{
		Files: []report.ExportFile{{Path: "report.md", Size: 4}},
	}, 123)
	evs, err := st.ListEvents(context.Background(), nil, 0, 50)
	require.NoError(t, err)
	found := false
	for _, ev := range evs {
		if ev.Kind != "engagement_report_exported" {
			continue
		}
		found = true
		require.Nil(t, ev.RunID)
		require.Equal(t, domain.EventActorOperator, ev.ActorType)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, "eng-audit", payload["engagement_id"])
		require.Equal(t, "en", payload["lang"])
		require.Equal(t, float64(1), payload["file_count"])
		require.Equal(t, float64(123), payload["size_bytes"])
	}
	require.True(t, found)
}

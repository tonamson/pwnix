package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/report"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type u4APIEnv struct {
	t           *testing.T
	ctx         context.Context
	ts          *httptest.Server
	st          *store.Store
	art         *artifacts.Store
	token       string
	now         *time.Time
	nowFn       func() time.Time
	fake        *fakeRunController
	verifySvc   *verify.Service
	approvalSvc *approval.Service
	reportSvc   *report.Service
	pocSvc      *poc.Service
	redactor    *vault.Redactor
	sealer      *secrets.Sealer
	engID       string
	runID       string
	findingID   string
	pocID       string
	unvPOCID    string
}

func newU4APIEnv(t *testing.T, narrator report.NarrativeFunc) *u4APIEnv {
	t.Helper()
	ctx := context.Background()
	fixed := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	now := &fixed
	nowFn := func() time.Time { return *now }
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "u4-api.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	redactor := vault.NewRedactor()
	redactor.AddSecret("Sup3rSecret!")
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	approvalSvc := &approval.Service{Store: st, Now: nowFn}
	reportSvc, err := report.NewService(report.ServiceDeps{Store: st, Artifacts: art, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc, Now: nowFn, Narrator: narrator, MaxTimeout: 30 * time.Second})
	require.NoError(t, err)
	fake := &fakeRunController{}
	scopeVal := &poc.StoreScopeValidator{Store: st, Now: nowFn}
	pocSvc, err := poc.NewService(poc.ServiceDeps{Store: st, Artifacts: art, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc, Executor: nil, Scope: scopeVal, Now: nowFn, DefaultTimeout: 120 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local"})
	require.NoError(t, err)
	token := "u4-api-test-token-0123456789abcdef"
	playbookSvc := playbooks.NewService(st, nowFn)
	_, err = playbookSvc.SyncCatalog(ctx)
	require.NoError(t, err)
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Engine: fake, Now: nowFn,
		Vault: vaultSvc, Verify: verifySvc, Approvals: approvalSvc, Caps: &policy.CapTracker{Store: st, Now: nowFn},
		Playbooks: playbookSvc, Reports: reportSvc, POC: pocSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	env := &u4APIEnv{t: t, ctx: ctx, ts: ts, st: st, art: art, token: token, now: now, nowFn: nowFn, fake: fake,
		verifySvc: verifySvc, approvalSvc: approvalSvc, reportSvc: reportSvc, pocSvc: pocSvc, redactor: redactor, sealer: sealer}
	env.seed()
	return env
}

func (e *u4APIEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.token, body)
}

func (e *u4APIEnv) doHeaders(method, path string, body any, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(e.t, err)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rdr)
	require.NoError(e.t, err)
	req.Header.Set("Authorization", "Bearer "+e.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	data, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	require.NoError(e.t, resp.Body.Close())
	return resp, data
}

func (e *u4APIEnv) seed() {
	e.t.Helper()
	now := *e.now
	e.engID = seedV2APIEngagement(e.t, e.st, now, domain.EngagementProfileWeb, domain.EnvironmentLab)
	e.t.Setenv("X", "y")
	require.NoError(e.t, e.st.AddScopeRule(e.ctx, domain.ScopeRule{ID: "scope-u4", EngagementID: e.engID, Type: domain.ScopeDomain, Value: "example.test", CreatedAt: now}))
	e.runID = "run-u4-api"
	require.NoError(e.t, e.st.CreateRun(e.ctx, domain.Run{ID: e.runID, EngagementID: e.engID, Goal: "assess", Origin: domain.OriginAPI, Status: domain.RunCompleted, CreatedAt: now}))
	scriptArt, err := e.art.Put(e.ctx, e.runID, "poc_script", domain.ArtifactUntrusted, "text/x-python", []byte("print('PWNED')\n"))
	require.NoError(e.t, err)
	evArt, err := e.art.Put(e.ctx, e.runID, "http_response", domain.ArtifactUntrusted, "text/plain", []byte("HTTP/1.1 200 OK\nSup3rSecret! user@example.com\n"))
	require.NoError(e.t, err)
	e.findingID = "f-api"
	finding := domain.Finding{ID: e.findingID, EngagementID: e.engID, RunID: e.runID, NodeID: "n1", Title: "Verified API finding", Severity: domain.SeverityHigh, VulnClass: "web", Status: domain.FindingStatusVerified, CWEIDsJSON: `["CWE-79"]`, CVEIDsJSON: `["CVE-2026-0001"]`, AttackTechniqueIDsJSON: `["T1059"]`, AffectedAssetIDsJSON: `["app.example.test"]`, Summary: "summary", Impact: "impact", Remediation: "remediation", Confidence: 0.9, ProvenanceAgent: "analyst", ProvenanceNode: "n1", MetadataJSON: `{"reproduction_steps":["Open page","Observe marker"]}`, CreatedAt: now, UpdatedAt: now}
	require.NoError(e.t, e.st.CreateFinding(e.ctx, finding))
	require.NoError(e.t, e.st.CreateEvidence(e.ctx, domain.Evidence{ID: "ev-api", EngagementID: e.engID, RunID: e.runID, FindingID: finding.ID, Kind: domain.EvidenceKindArtifact, Title: "evidence", ArtifactID: evArt.ID, SHA256: evArt.SHA256, ProvenanceJSON: `{}`, Trust: domain.EvidenceTrustDerived, CreatedAt: now}))
	e.pocID = "poc-api"
	require.NoError(e.t, e.st.CreatePOC(e.ctx, domain.POC{ID: e.pocID, FindingID: finding.ID, Title: "PoC API", Language: domain.POCLanguagePython, ScriptArtifactID: scriptArt.ID, Entrypoint: "poc.py", ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`, Status: domain.POCStatusDraft, LicenseNote: "MIT", CreatedAt: now, UpdatedAt: now}))
	_, err = e.verifySvc.RecordPOCRun(e.ctx, domain.POCRun{POCID: e.pocID, FindingID: finding.ID, RunID: e.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: now, EndedAt: now})
	require.NoError(e.t, err)
	// Rejected finding + PoC for rejection paths. Candidate/unverified
	// findings remain packageable for approved replay verification.
	unv := domain.Finding{ID: "f-unverified-api", EngagementID: e.engID, RunID: e.runID, NodeID: "n1", Title: "Rejected", Severity: domain.SeverityLow, Status: domain.FindingStatusRejected, Summary: "s", Impact: "i", Remediation: "r", MetadataJSON: `{}`, CreatedAt: now, UpdatedAt: now}
	require.NoError(e.t, e.st.CreateFinding(e.ctx, unv))
	e.unvPOCID = "poc-unverified-api"
	require.NoError(e.t, e.st.CreatePOC(e.ctx, domain.POC{ID: e.unvPOCID, FindingID: unv.ID, Title: "Unverified PoC", Language: domain.POCLanguagePython, ScriptArtifactID: scriptArt.ID, Entrypoint: "poc.py", ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`, Status: domain.POCStatusDraft, CreatedAt: now, UpdatedAt: now}))
}

func TestProfileReportAPIValidationPreviewExportApproval(t *testing.T) {
	env := newU4APIEnv(t, nil)
	// 401 no auth on all new routes.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/reports"},
		{http.MethodGet, "/api/v1/reports/x"},
		{http.MethodGet, "/api/v1/reports/x/export?format=zip"},
		{http.MethodPost, "/api/v1/pocs/" + env.pocID + "/package"},
		{http.MethodGet, "/api/v1/pocs/" + env.pocID + "/package"},
		{http.MethodPost, "/api/v1/pocs/" + env.pocID + "/replays"},
		{http.MethodGet, "/api/v1/poc-runs?poc_id=" + env.pocID},
		{http.MethodGet, "/api/v1/pocs?finding_id=" + env.findingID},
	} {
		req, err := http.NewRequest(tc.method, env.ts.URL+tc.path, nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%s %s", tc.method, tc.path)
	}
	// Invalid bodies/fields.
	for _, body := range []map[string]any{
		{"engagement_id": env.engID, "profile": "pdf"},
		{"engagement_id": env.engID, "language": "fr"},
		{"engagement_id": env.engID, "bogus": true},
		{"profile": "bug_bounty"},
	} {
		resp, data := env.do(http.MethodPost, "/api/v1/reports", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	}
	resp, data := env.do(http.MethodPost, "/api/v1/reports", map[string]any{"engagement_id": "missing"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/reports", map[string]any{"engagement_id": env.engID, "run_id": "missing"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/reports", map[string]any{"engagement_id": env.engID, "run_id": env.runID, "profile": "bug_bounty", "language": "en", "require_narrative": true})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "narrative_unavailable_in_rtd", errorCode(t, data))
	// Valid create -> 201 report_run + preview.
	resp, data = env.do(http.MethodPost, "/api/v1/reports", map[string]any{"engagement_id": env.engID, "run_id": env.runID, "profile": "bug_bounty", "language": "en"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	rr := created["report_run"].(map[string]any)
	reportRunID := rr["id"].(string)
	require.NotEmpty(t, reportRunID)
	require.Equal(t, "bug_bounty", rr["profile"])
	preview := created["preview"].(map[string]any)
	require.NotEmpty(t, preview["headings"])
	require.NotEmpty(t, preview["blocks"])
	require.Equal(t, "deterministic_only", preview["narrative_status"])
	require.NotEmpty(t, created["summary"])
	// GET persisted report with input_fresh.
	resp, data = env.do(http.MethodGet, "/api/v1/reports/"+reportRunID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeObject(t, data)
	require.Equal(t, reportRunID, got["report_run"].(map[string]any)["id"])
	require.Equal(t, true, got["input_fresh"])
	require.Contains(t, got, "exports")
	require.Contains(t, got, "narrative_status")
	resp, _ = env.do(http.MethodGet, "/api/v1/reports/missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	// Request report_export approval, approve, export each format.
	for _, format := range []string{"zip", "md", "json", "html"} {
		resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "report_export", "report_run_id": reportRunID, "format": format, "language": "en", "include_evidence": true, "redact_pii": true})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		appr := decodeObject(t, data)
		require.Equal(t, "report_export", appr["approval_kind"])
		require.Equal(t, "pending", appr["status"])
		require.Equal(t, []any{"report_export"}, appr["required_classes"])
		apprID := appr["approval_id"].(string)
		apprHash := appr["approval_hash"].(string)
		// Without approval -> 403 approval_required.
		resp, data = env.do(http.MethodGet, "/api/v1/reports/"+reportRunID+"/export?format="+format, nil)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.Equal(t, "approval_required", errorCode(t, data))
		// Pending approval -> 403 approval_denied.
		resp, data = env.doHeaders(http.MethodGet, "/api/v1/reports/"+reportRunID+"/export?format="+format, nil, map[string]string{"X-RT-Approval-Id": apprID, "X-RT-Approval-Hash": apprHash})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		// Approve via existing decide route.
		resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+apprID+"/approve", map[string]any{"reason": "ok"})
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		// Wrong hash -> 409 approval_hash_mismatch.
		resp, data = env.doHeaders(http.MethodGet, "/api/v1/reports/"+reportRunID+"/export?format="+format, nil, map[string]string{"X-RT-Approval-Id": apprID, "X-RT-Approval-Hash": strings.Repeat("0", 64)})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
		// Approved export -> 200 headers + redacted bytes.
		resp, data = env.doHeaders(http.MethodGet, "/api/v1/reports/"+reportRunID+"/export?format="+format+"&lang=en&include_evidence=true&redact_pii=true", nil, map[string]string{"X-RT-Approval-Id": apprID, "X-RT-Approval-Hash": apprHash})
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Contains(t, resp.Header.Get("Content-Disposition"), "report-bug_bounty-")
		require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		require.NotContains(t, string(data), "Sup3rSecret!")
		require.NotContains(t, string(data), "user@example.com")
		switch format {
		case "zip":
			require.Equal(t, "application/zip", resp.Header.Get("Content-Type"))
		case "md":
			require.Contains(t, resp.Header.Get("Content-Type"), "text/markdown")
		case "json":
			require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		case "html":
			require.Contains(t, resp.Header.Get("Content-Type"), "text/html")
		}
		// Reuse approval -> 409 approval_consumed.
		resp, data = env.doHeaders(http.MethodGet, "/api/v1/reports/"+reportRunID+"/export?format="+format, nil, map[string]string{"X-RT-Approval-Id": apprID, "X-RT-Approval-Hash": apprHash})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
	}
	// Invalid format/lang query.
	resp, _ = env.do(http.MethodGet, "/api/v1/reports/"+reportRunID+"/export?format=pdf", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	// Legacy M5 GET /api/v1/reports shape unchanged (no params).
	resp, data = env.do(http.MethodGet, "/api/v1/reports", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	legacy := decodeObject(t, data)
	for _, key := range []string{"data", "total", "limit", "offset"} {
		require.Contains(t, legacy, key)
	}
	// Profile list filter/pagination.
	resp, data = env.do(http.MethodGet, "/api/v1/reports?source=profile&engagement_id="+env.engID+"&profile=bug_bounty&language=en&limit=1&offset=0", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list := decodeObject(t, data)
	require.Equal(t, float64(1), list["limit"])
	require.Contains(t, list, "total")
	require.NotEmpty(t, list["data"])
	resp, data = env.do(http.MethodGet, "/api/v1/reports?source=profile&profile=pdf", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/reports?source=unknown", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	// Audit events no content/secrets.
	evs, err := env.st.ListEvents(env.ctx, nil, 0, 2000)
	require.NoError(t, err)
	foundRendered, foundExported := false, false
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		require.NotContains(t, ev.PayloadJSON, "user@example.com")
		if ev.Kind == "report_rendered" {
			foundRendered = true
		}
		if ev.Kind == "report_exported" {
			foundExported = true
		}
	}
	require.True(t, foundRendered)
	require.True(t, foundExported)
}

func TestPOCPackageAndReplayAPIGating(t *testing.T) {
	env := newU4APIEnv(t, nil)
	// Rejected finding package -> 409; candidate/unverified packages are
	// allowed so approved replay can verify them.
	resp, data := env.do(http.MethodPost, "/api/v1/pocs/"+env.unvPOCID+"/package", map[string]any{"redact_pii": true})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "finding_not_verified", errorCode(t, data))
	// Unknown POC -> 404.
	resp, _ = env.do(http.MethodPost, "/api/v1/pocs/missing/package", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	// Verified package preview redacted, manifest metadata, no execution.
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/"+env.pocID+"/package", map[string]any{"redact_pii": true})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	pkgResp := decodeObject(t, data)
	prev := pkgResp["preview"].(map[string]any)
	require.Equal(t, env.pocID, prev["poc_id"])
	for _, pf := range prev["files"].([]any) {
		m := pf.(map[string]any)
		require.NotContains(t, m["excerpt"].(string), "Sup3rSecret!")
		require.NotContains(t, m["excerpt"].(string), "user@example.com")
	}
	meta := pkgResp["manifest_metadata"].(map[string]any)
	require.NotEmpty(t, meta["manifest_sha256"])
	require.Equal(t, "poc.py", meta["entrypoint"])
	require.Equal(t, "python", meta["language"])
	require.NotEmpty(t, meta["verification_hash"])
	require.NotEmpty(t, meta["files"])
	pkgRow := pkgResp["package"].(map[string]any)
	require.Equal(t, "packaged", pkgRow["status"])
	require.Equal(t, 0, len(env.fake.pocReplayCalls), "package build must not execute PoC")
	// GET latest package.
	resp, data = env.do(http.MethodGet, "/api/v1/pocs/"+env.pocID+"/package", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	gotPkg := decodeObject(t, data)
	require.Equal(t, env.pocID, gotPkg["poc_id"])
	require.Equal(t, pkgRow["id"], gotPkg["package_id"])
	resp, _ = env.do(http.MethodGet, "/api/v1/pocs/missing/package", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	// Replay without approval -> 403 approval_required.
	replayBody := map[string]any{"mode": "lab_replica", "interpreter": "python3", "args": []string{"--check"}}
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/"+env.pocID+"/replays", replayBody)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "approval_required", errorCode(t, data))
	// Request poc_replay approval via shared approvals route and approve.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "poc_replay", "finding_id": env.findingID, "poc_id": env.pocID, "mode": "lab_replica", "interpreter": "python3", "args": []string{"--check"}})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	appr := decodeObject(t, data)
	require.Equal(t, "poc_replay", appr["approval_kind"])
	require.Equal(t, []any{"poc_replay"}, appr["required_classes"])
	apprID := appr["approval_id"].(string)
	apprHash := appr["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+apprID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	// Wrong hash -> 409 approval_hash_mismatch.
	badBody := map[string]any{"mode": "lab_replica", "interpreter": "python3", "args": []string{"--check"}, "approval_id": apprID, "approval_hash": strings.Repeat("0", 64)}
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/"+env.pocID+"/replays", badBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	// Valid replay -> 202 and only IDs in queued payload/events.
	validBody := map[string]any{"mode": "lab_replica", "interpreter": "python3", "args": []string{"--check"}, "approval_id": apprID, "approval_hash": apprHash}
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/"+env.pocID+"/replays", validBody)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	queued := decodeObject(t, data)
	require.NotEmpty(t, queued["job_id"])
	require.NotEmpty(t, queued["replay_request_id"])
	require.Equal(t, true, queued["poc_run_pending"])
	require.Len(t, env.fake.pocReplayCalls, 1)
	call := env.fake.pocReplayCalls[0]
	require.Equal(t, apprID, call.ApprovalID)
	require.Equal(t, apprHash, call.ApprovalHash)
	require.Equal(t, queued["replay_request_id"], call.ReplayRequestID)
	require.NotEmpty(t, call.PackageID)
	// Second same approval -> 409 approval_consumed no extra enqueue.
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/"+env.pocID+"/replays", validBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_consumed", errorCode(t, data))
	require.Len(t, env.fake.pocReplayCalls, 1)
	// Different package? report_export approval kind rejected for replay.
	resp2, data2 := env.do(http.MethodPost, "/api/v1/reports", map[string]any{"engagement_id": env.engID, "run_id": env.runID, "profile": "bug_bounty", "language": "en"})
	require.Equal(t, http.StatusCreated, resp2.StatusCode, string(data2))
	repRunID := decodeObject(t, data2)["report_run"].(map[string]any)["id"].(string)
	resp2, data2 = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "report_export", "report_run_id": repRunID, "format": "md"})
	require.Equal(t, http.StatusCreated, resp2.StatusCode, string(data2))
	repAppr := decodeObject(t, data2)
	resp2, data2 = env.do(http.MethodPost, "/api/v1/approvals/"+repAppr["approval_id"].(string)+"/approve", nil)
	require.Equal(t, http.StatusOK, resp2.StatusCode, string(data2))
	wrongKind := map[string]any{"mode": "lab_replica", "interpreter": "python3", "approval_id": repAppr["approval_id"], "approval_hash": repAppr["approval_hash"]}
	resp2, data2 = env.do(http.MethodPost, "/api/v1/pocs/"+env.pocID+"/replays", wrongKind)
	require.True(t, resp2.StatusCode == http.StatusConflict || resp2.StatusCode == http.StatusForbidden, string(data2))
	require.Len(t, env.fake.pocReplayCalls, 1)
	// Concurrent duplicate replay submissions -> exactly one 202 and one 409.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "poc_replay", "finding_id": env.findingID, "poc_id": env.pocID, "mode": "lab_replica", "interpreter": "python3"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	appr2 := decodeObject(t, data)
	appr2ID := appr2["approval_id"].(string)
	appr2Hash := appr2["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+appr2ID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	raceBody := map[string]any{"mode": "lab_replica", "interpreter": "python3", "approval_id": appr2ID, "approval_hash": appr2Hash}
	raw, _ := json.Marshal(raceBody)
	statuses := make([]int, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/pocs/"+env.pocID+"/replays", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+env.token)
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
			statuses[idx] = r.StatusCode
		}(i)
	}
	close(start)
	wg.Wait()
	require.ElementsMatch(t, []int{http.StatusAccepted, http.StatusConflict}, statuses)
	require.Len(t, env.fake.pocReplayCalls, 2)
	// Out-of-scope target denied before enqueue: seed HTTP PoC package/finding.
	httpArt, err := env.art.Put(env.ctx, env.runID, "poc_http", domain.ArtifactUntrusted, "text/plain", []byte("url = \"{{PWNIX_POC_TARGET}}\"\n"))
	require.NoError(t, err)
	hf := domain.Finding{ID: "f-http-api", EngagementID: env.engID, RunID: env.runID, NodeID: "n1", Title: "HTTP finding", Severity: domain.SeverityMedium, Status: domain.FindingStatusVerified, Summary: "s", Impact: "i", Remediation: "r", AffectedAssetIDsJSON: `["app.example.test"]`, MetadataJSON: `{}`, CreatedAt: *env.now, UpdatedAt: *env.now}
	require.NoError(t, env.st.CreateFinding(env.ctx, hf))
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{ID: "ev-http", EngagementID: env.engID, RunID: env.runID, FindingID: hf.ID, Kind: domain.EvidenceKindArtifact, Title: "http evidence", ArtifactID: httpArt.ID, SHA256: httpArt.SHA256, ProvenanceJSON: `{}`, Trust: domain.EvidenceTrustDerived, CreatedAt: *env.now}))
	require.NoError(t, env.st.CreatePOC(env.ctx, domain.POC{ID: "poc-http-api", FindingID: hf.ID, Title: "HTTP PoC", Language: domain.POCLanguageHTTP, ScriptArtifactID: httpArt.ID, Entrypoint: "poc.http", ExpectedCheckJSON: `{"kind":"http_status","status_code":200}`, Status: domain.POCStatusDraft, CreatedAt: *env.now, UpdatedAt: *env.now}))
	_, err = env.verifySvc.RecordPOCRun(env.ctx, domain.POCRun{POCID: "poc-http-api", FindingID: hf.ID, RunID: env.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: *env.now, EndedAt: *env.now})
	require.NoError(t, err)
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/poc-http-api/package", map[string]any{"redact_pii": true})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "poc_replay", "finding_id": hf.ID, "poc_id": "poc-http-api", "mode": "in_scope_target", "interpreter": "curl", "target_ref": "https://out.example/x"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "scope_denied", errorCode(t, data))
	// In-scope HTTP target enqueues with in_scope_target.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "poc_replay", "finding_id": hf.ID, "poc_id": "poc-http-api", "mode": "in_scope_target", "interpreter": "curl", "target_ref": "https://example.test/x"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	hAppr := decodeObject(t, data)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+hAppr["approval_id"].(string)+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/poc-http-api/replays", map[string]any{"mode": "in_scope_target", "interpreter": "curl", "target_ref": "https://example.test/x", "approval_id": hAppr["approval_id"], "approval_hash": hAppr["approval_hash"]})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	// Lists auth/filter/400/404.
	resp, _ = env.do(http.MethodGet, "/api/v1/poc-runs", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, data = env.do(http.MethodGet, "/api/v1/poc-runs?poc_id="+env.pocID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotEmpty(t, decodeObject(t, data)["data"])
	resp, data = env.do(http.MethodGet, "/api/v1/poc-runs?finding_id="+env.findingID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, _ = env.do(http.MethodGet, "/api/v1/pocs", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, data = env.do(http.MethodGet, "/api/v1/pocs?finding_id="+env.findingID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotEmpty(t, decodeObject(t, data)["data"])
	resp, _ = env.do(http.MethodGet, "/api/v1/pocs?finding_id=missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	// Audit events IDs only no secrets/content.
	evs, err := env.st.ListEvents(env.ctx, nil, 0, 2000)
	require.NoError(t, err)
	pkgEv, queueEv := false, false
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		require.NotContains(t, ev.PayloadJSON, "user@example.com")
		if ev.Kind == "poc_package_built" {
			pkgEv = true
		}
		if ev.Kind == "poc_replay_queued" {
			queueEv = true
			require.NotContains(t, ev.PayloadJSON, "--check")
		}
	}
	require.True(t, pkgEv)
	require.True(t, queueEv)
}

func TestApprovalsAPIExtendsPOCReplayAndReportExport(t *testing.T) {
	env := newU4APIEnv(t, nil)
	// report_export approval canonical hash.
	resp, data := env.do(http.MethodPost, "/api/v1/reports", map[string]any{"engagement_id": env.engID, "run_id": env.runID, "profile": "bug_bounty", "language": "en"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	runID := decodeObject(t, data)["report_run"].(map[string]any)["id"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "report_export", "report_run_id": runID, "format": "zip", "language": "en"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	ex := decodeObject(t, data)
	var payload report.ExportApprovalPayload
	require.NoError(t, json.Unmarshal([]byte(ex["proposed_action_json"].(string)), &payload))
	wantHash, err := report.ExportApprovalHash(payload)
	require.NoError(t, err)
	require.Equal(t, wantHash, ex["approval_hash"])
	// GET approvals list includes new fields.
	resp, data = env.do(http.MethodGet, "/api/v1/approvals?status=all&engagement_id="+env.engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list := decodeObject(t, data)
	require.NotEmpty(t, list["data"])
	// Approve report export works.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+ex["approval_id"].(string)+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	approved := decodeObject(t, data)
	require.Equal(t, "approved", approved["status"])
	require.Equal(t, "report_export", approved["approval_kind"])
	require.Equal(t, ex["approval_id"], approved["approval_id"])
	// Approval is approved but not yet consumed at decide time.
	if raw, ok := approved["consumed_at"].(string); ok && raw != "" {
		parsed, perr := time.Parse(time.RFC3339Nano, raw)
		require.NoError(t, perr)
		require.True(t, parsed.IsZero(), "approved-but-unconsumed approval must have zero consumed_at, got %s", raw)
	}
	require.Empty(t, approved["consumed_ref"])
	// Consume via the real export endpoint and verify the stored approval has
	// a real non-zero consumed_at and consumed_ref.
	resp, data = env.doHeaders(http.MethodGet, "/api/v1/reports/"+runID+"/export?format=zip&lang=en&include_evidence=true&redact_pii=true", nil, map[string]string{
		"X-RT-Approval-Id": ex["approval_id"].(string), "X-RT-Approval-Hash": ex["approval_hash"].(string),
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	storedApproval, err := env.st.GetApproval(env.ctx, ex["approval_id"].(string))
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, storedApproval.Status)
	require.False(t, storedApproval.ConsumedAt.IsZero(), "consumed_at must be non-zero after export")
	require.Equal(t, "report_export:"+runID+":zip:en", storedApproval.ConsumedRef)
	resp, data = env.do(http.MethodGet, "/api/v1/approvals?status=all&engagement_id="+env.engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var consumedAPI string
	var consumedRefAPI string
	for _, item := range decodeObject(t, data)["data"].([]any) {
		row := item.(map[string]any)
		if row["approval_id"] == ex["approval_id"] {
			consumedAPI, _ = row["consumed_at"].(string)
			consumedRefAPI, _ = row["consumed_ref"].(string)
		}
	}
	require.NotEmpty(t, consumedRefAPI)
	parsedConsumed, err := time.Parse(time.RFC3339Nano, consumedAPI)
	require.NoError(t, err)
	require.False(t, parsedConsumed.IsZero())
	require.Equal(t, "report_export:"+runID+":zip:en", consumedRefAPI)
	// Invalid report export approval language is a 400, not 500.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "report_export", "report_run_id": runID, "format": "zip", "language": "fr"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	// poc_replay approval canonical hash and approve.
	resp, data = env.do(http.MethodPost, "/api/v1/pocs/"+env.pocID+"/package", map[string]any{"redact_pii": true})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "poc_replay", "finding_id": env.findingID, "poc_id": env.pocID, "mode": "lab_replica", "interpreter": "python3"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	pr := decodeObject(t, data)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+pr["approval_id"].(string)+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "poc_replay", decodeObject(t, data)["approval_kind"])
	// Unsupported approval kind 400.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "bogus", "engagement_id": env.engID})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "unsupported_approval_kind", errorCode(t, data))
	// No new approval table introduced: approvals table still canonical.
	var approvalsTables int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE '%approval%'`).Scan(&approvalsTables))
	require.Equal(t, 1, approvalsTables)
}

func TestReportExportFilenameUsesEffectiveLanguageOverride(t *testing.T) {
	env := newU4APIEnv(t, nil)
	resp, data := env.do(http.MethodPost, "/api/v1/reports", map[string]any{"engagement_id": env.engID, "run_id": env.runID, "profile": "bug_bounty", "language": "en"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	runID := decodeObject(t, data)["report_run"].(map[string]any)["id"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{"approval_kind": "report_export", "report_run_id": runID, "format": "md", "language": "vi", "include_evidence": true, "redact_pii": true})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	appr := decodeObject(t, data)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+appr["approval_id"].(string)+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.doHeaders(http.MethodGet, "/api/v1/reports/"+runID+"/export?format=md&lang=vi&include_evidence=true&redact_pii=true", nil, map[string]string{
		"X-RT-Approval-Id": appr["approval_id"].(string), "X-RT-Approval-Hash": appr["approval_hash"].(string),
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cd := resp.Header.Get("Content-Disposition")
	require.Contains(t, cd, "-vi.md\"")
	require.NotContains(t, cd, "-en.md")
	require.Contains(t, string(data), "## "+report.ProfileHeadings(domain.ReportProfileBugBounty, "vi")[0])
}

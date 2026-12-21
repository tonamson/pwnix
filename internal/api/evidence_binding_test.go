package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/report"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	apiBindingOperatorSecret = "API_BINDING_OPERATOR_SENTINEL_5c1d"
	apiBindingTargetSentinel = "API_BINDING_TARGET_PROOF_SENTINEL_9e2f"
)

type evidenceBindingAPIEnv struct {
	t           *testing.T
	ctx         context.Context
	now         time.Time
	nowFn       func() time.Time
	dir         string
	st          *store.Store
	art         *artifacts.Store
	sealer      *secrets.Sealer
	redactor    *vault.Redactor
	verifySvc   *verify.Service
	evidenceSvc *evidence.Service
	reports     *report.Service
	approvals   *approval.Service
	auth        *Auth
	token       string
	noRawToken  string
	rawToken    string
	ts          *httptest.Server
	engID       string
	runID       string
}

func newEvidenceBindingAPIEnv(t *testing.T) *evidenceBindingAPIEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x37}, 32))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	redactor := vault.NewRedactor()
	redactor.AddSecret(apiBindingOperatorSecret)
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	approvals := &approval.Service{Store: st, Now: nowFn}
	evidenceSvc := &evidence.Service{
		Store: st, Artifacts: art, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Now: nowFn,
	}
	reportSvc, err := report.NewService(report.ServiceDeps{
		Store: st, Artifacts: art, Verify: verifySvc, Redactor: redactor,
		Evidence: evidenceSvc, Approvals: approvals, Now: nowFn, MaxTimeout: 30 * time.Second,
	})
	require.NoError(t, err)
	engID := "eng-binding-api"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "Binding API Engagement", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-binding", EngagementID: engID, Type: domain.ScopeDomain,
		Value: "app.example", CreatedAt: now,
	}))
	runID := "run-binding-api"
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "bind traffic", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	token := "binding-api-primary-token-0123456789abcdef"
	auth := NewAuth(token)
	noRawToken := "binding-api-scoped-no-raw-0123456789abcdef"
	require.NoError(t, auth.AddScopedTokenFor(noRawToken, "operator-no-raw"))
	rawToken := "binding-api-scoped-raw-0123456789abcdef"
	require.NoError(t, auth.AddScopedTokenFor(rawToken, "scoped-raw", PermissionEvidenceRawRead))
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: auth, Artifacts: art, Now: nowFn,
		Vault:  &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn},
		Verify: verifySvc, Approvals: approvals, Evidence: evidenceSvc, Reports: reportSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &evidenceBindingAPIEnv{
		t: t, ctx: ctx, now: now, nowFn: nowFn, dir: dir, st: st, art: art, sealer: sealer,
		redactor: redactor, verifySvc: verifySvc, evidenceSvc: evidenceSvc, reports: reportSvc,
		approvals: approvals, auth: auth, token: token, noRawToken: noRawToken, rawToken: rawToken,
		ts: ts, engID: engID, runID: runID,
	}
}

func (e *evidenceBindingAPIEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.token, body)
}

func (e *evidenceBindingAPIEnv) doToken(token, method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, token, body)
}

func (e *evidenceBindingAPIEnv) doHeaders(method, path string, body any, headers map[string]string) (*http.Response, []byte) {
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

func readBindingAPIZip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	out := map[string][]byte{}
	for _, f := range zr.File {
		require.False(t, strings.HasPrefix(f.Name, "/"))
		require.NotContains(t, f.Name, "..")
		require.NotContains(t, f.Name, "\\")
		require.NotContains(t, f.Name, "\x00")
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		rc, err := f.Open()
		require.NoError(t, err)
		b, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		out[f.Name] = b
	}
	return out
}

func sha256RefAPI(t *testing.T, raw string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestFindingTrafficEvidenceAPIBindingRawAndReportExportATEC(t *testing.T) {
	env := newEvidenceBindingAPIEnv(t)
	reqPayload := "POST /api/redeem HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer target-api-token-123\r\nContent-Type: application/json\r\n\r\n{\"receipt\":\"" + apiBindingTargetSentinel + "\"}"
	respPayload := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"proof\":\"" + apiBindingTargetSentinel + "\"}"

	// Strict JSON rejects unknown nested traffic fields before creating a finding.
	resp, data := env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "title": "Bad nested traffic",
		"severity": "high", "traffic_evidence": map[string]any{
			"request":  map[string]any{"method": "GET", "url": "https://app.example/x", "bogus": true},
			"response": map[string]any{"status": 200, "body": "ok"},
		},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)

	resp, data = env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "node_id": "node-1",
		"title": "Bound traffic finding", "severity": "high", "vuln_class": "web",
		"summary": "captured request/response pair", "impact": "high", "remediation": "fix",
		"confidence": 0.9, "metadata_json": map[string]any{"custom": "kept"},
		"traffic_evidence": map[string]any{
			"request":        map[string]any{"payload": reqPayload},
			"response":       map[string]any{"payload": respPayload},
			"capture_source": "mitm_capture",
			"scope_ref":      "scope-ref-api",
			"approval_id":    "approval-ref-api",
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	findingID := created["id"].(string)
	require.NotEmpty(t, findingID)
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	require.NotContains(t, string(data), reqPayload)
	require.NotContains(t, string(data), respPayload)
	traffic, ok := created["traffic_evidence"].(map[string]any)
	require.True(t, ok, string(data))
	require.Equal(t, findingID, traffic["finding_id"])
	require.Equal(t, sha256RefAPI(t, reqPayload), traffic["request_sha256"])
	require.Equal(t, sha256RefAPI(t, respPayload), traffic["response_sha256"])
	reqRef := traffic["request"].(map[string]any)
	respRef := traffic["response"].(map[string]any)
	reqCapID := reqRef["evidence_id"].(string)
	respCapID := respRef["evidence_id"].(string)
	require.NotEmpty(t, reqCapID)
	require.NotEmpty(t, respCapID)
	require.NotEqual(t, reqCapID, respCapID)
	require.NotEmpty(t, reqRef["artifact_id"])
	require.NotEmpty(t, respRef["artifact_id"])
	require.Equal(t, sha256RefAPI(t, reqPayload), reqRef["sha256"])
	require.Equal(t, sha256RefAPI(t, respPayload), respRef["sha256"])
	require.Equal(t, float64(len(reqPayload)), reqRef["size_bytes"])
	require.NotEmpty(t, reqRef["masked_preview"])
	require.NotContains(t, reqRef["masked_preview"].(string), apiBindingTargetSentinel)
	require.True(t, reqRef["raw_available"].(bool))
	require.Equal(t, []any{reqCapID, respCapID}, traffic["evidence_ids"])

	// DB binding + metadata mask; no raw target proof in metadata/events/DB.
	storedFinding, err := env.st.GetFinding(env.ctx, findingID)
	require.NoError(t, err)
	require.Contains(t, storedFinding.MetadataJSON, `"custom":"kept"`)
	require.NotContains(t, storedFinding.MetadataJSON, apiBindingTargetSentinel)
	require.NotContains(t, storedFinding.MetadataJSON, reqPayload)
	captures, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, captures, 2)
	for _, cap := range captures {
		require.Equal(t, domain.SecretClassTargetEvidence, cap.Class)
		require.Equal(t, findingID, cap.FindingID)
		require.Equal(t, env.runID, cap.RunID)
		require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, cap.ID))
		require.NoError(t, cap.Validate())
	}
	allEvents, err := env.st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, apiBindingTargetSentinel, ev.Kind)
		require.NotContains(t, ev.PayloadJSON, apiBindingOperatorSecret, ev.Kind)
	}

	// List and detail expose masked preview + hashes + evidence IDs without raw.
	resp, data = env.do(http.MethodGet, "/api/v1/findings/"+findingID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detail := decodeObject(t, data)
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	require.NotContains(t, string(data), reqPayload)
	detailTraffic := detail["traffic_evidence"].(map[string]any)
	require.Equal(t, []any{reqCapID, respCapID}, detailTraffic["evidence_ids"])
	require.Equal(t, sha256RefAPI(t, reqPayload), detailTraffic["request_sha256"])

	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+env.runID+"/findings", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.NotEmpty(t, list.Data)
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	foundListTraffic := false
	for _, item := range list.Data {
		if item["id"] == findingID {
			tr, has := item["traffic_evidence"].(map[string]any)
			require.True(t, has)
			require.Equal(t, []any{reqCapID, respCapID}, tr["evidence_ids"])
			require.NotEmpty(t, tr["request_sha256"])
			require.NotEmpty(t, tr["response_sha256"])
			require.NotEmpty(t, tr["request"].(map[string]any)["masked_preview"])
			foundListTraffic = true
		}
	}
	require.True(t, foundListTraffic)

	// Evidence list/detail also expose masked preview + hashes, never raw.
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+env.engID+"/evidence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	var evList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &evList))
	require.Len(t, evList.Data, 2)
	for _, item := range evList.Data {
		require.NotEmpty(t, item["masked_preview"])
		require.NotEmpty(t, item["plaintext_sha256"])
		require.NotEmpty(t, item["artifact_id"])
		require.Equal(t, "target_evidence", item["class"])
	}
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+reqCapID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	evMeta := decodeObject(t, data)
	require.Equal(t, reqCapID, evMeta["id"])
	require.Equal(t, sha256RefAPI(t, reqPayload), evMeta["plaintext_sha256"])
	require.NotEmpty(t, evMeta["masked_preview"])

	// Raw access requires evidence_raw:read; denied attempts leak nothing; raw
	// reads are audited and returned with no-store.
	resp, data = env.doToken(env.noRawToken, http.MethodGet, "/api/v1/evidence/"+reqCapID+"/raw?purpose=ui_reveal", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "target_evidence_unauthorized", errorCode(t, data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	resp, data = env.doToken("", http.MethodGet, "/api/v1/evidence/"+reqCapID+"/raw?purpose=ui_reveal", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+reqCapID+"/raw?purpose=ui_reveal", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, reqPayload, string(data))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	// A scoped token with raw permission but an invalid purpose reaches the
	// evidence service and records a denied raw_read audit row.
	resp, data = env.doToken(env.rawToken, http.MethodGet, "/api/v1/evidence/"+reqCapID+"/raw?purpose=bogus", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	logs, err := env.st.ListEvidenceAccessLogs(env.ctx, reqCapID)
	require.NoError(t, err)
	allowedRaw := 0
	deniedRaw := 0
	for _, row := range logs {
		require.NotContains(t, row.RequestHash, apiBindingTargetSentinel)
		if row.Action == domain.EvidenceAccessRawRead && row.Allowed && row.Purpose == string(evidence.PurposeUIReveal) {
			allowedRaw++
		}
		if row.Action == domain.EvidenceAccessRawRead && !row.Allowed {
			deniedRaw++
		}
	}
	require.GreaterOrEqual(t, allowedRaw, 1)
	require.GreaterOrEqual(t, deniedRaw, 1)

	// Scoped raw token with permission can read target evidence with declared
	// purpose report, and actor is recorded in audit.
	resp, data = env.doToken(env.rawToken, http.MethodGet, "/api/v1/evidence/"+respCapID+"/raw?purpose=report", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, respPayload, string(data))

	// Invalid purpose fails closed with no raw leak.
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+reqCapID+"/raw?purpose=bogus", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)

	// Seed a regular scrubbed evidence artifact containing the operator secret
	// to prove per-class ATEC behavior within one exported ZIP.
	opArt, err := env.art.Put(env.ctx, env.runID, "http_response", domain.ArtifactUntrusted, "text/plain", []byte("HTTP/1.1 200 OK\n"+apiBindingOperatorSecret))
	require.NoError(t, err)
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{
		ID: "ev-api-operator-artifact", EngagementID: env.engID, RunID: env.runID,
		FindingID: findingID, Kind: domain.EvidenceKindArtifact, Title: "operator artifact",
		ArtifactID: opArt.ID, SHA256: opArt.SHA256, ProvenanceJSON: "{}",
		Trust: domain.EvidenceTrustDerived, CreatedAt: env.now,
	}))

	// Profile report export ZIP through real approval flow.
	resp, data = env.do(http.MethodPost, "/api/v1/reports", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "profile": "bug_bounty", "language": "en",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	reportRunID := decodeObject(t, data)["report_run"].(map[string]any)["id"].(string)
	require.NotEmpty(t, reportRunID)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind": "report_export", "report_run_id": reportRunID, "format": "zip",
		"language": "en", "include_evidence": true, "redact_pii": true,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	appr := decodeObject(t, data)
	apprID := appr["approval_id"].(string)
	apprHash := appr["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+apprID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.doHeaders(http.MethodGet, "/api/v1/reports/"+reportRunID+"/export?format=zip&lang=en&include_evidence=true&redact_pii=true", nil, map[string]string{
		"X-RT-Approval-Id": apprID, "X-RT-Approval-Hash": apprHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "application/zip", resp.Header.Get("Content-Type"))
	z := readBindingAPIZip(t, data)
	var manifest report.ExportManifest
	require.NoError(t, json.Unmarshal(z["manifest.json"], &manifest))
	require.Len(t, manifest.Evidence, 2)
	manifestRoles := map[string]report.ExportEvidenceRef{}
	for _, ev := range manifest.Evidence {
		manifestRoles[ev.Role] = ev
		require.True(t, strings.HasPrefix(ev.Path, "evidence/"))
		entryData, ok := z[ev.Path]
		require.True(t, ok, ev.Path)
		sum := sha256.Sum256(entryData)
		require.Equal(t, hex.EncodeToString(sum[:]), ev.SHA256)
	}
	require.Equal(t, reqPayload, string(z[manifestRoles["request"].Path]))
	require.Equal(t, respPayload, string(z[manifestRoles["response"].Path]))
	require.Contains(t, string(z[manifestRoles["request"].Path]), apiBindingTargetSentinel)
	require.Contains(t, string(z[manifestRoles["response"].Path]), apiBindingTargetSentinel)
	for _, mf := range manifest.Files {
		entryData, ok := z[mf.Path]
		require.True(t, ok, mf.Path)
		require.Equal(t, int64(len(entryData)), mf.Size)
		sum := sha256.Sum256(entryData)
		require.Equal(t, hex.EncodeToString(sum[:]), mf.SHA256)
	}
	for name, entryData := range z {
		require.NotContains(t, string(entryData), apiBindingOperatorSecret, name)
		require.NotContains(t, string(entryData), apiBindingTargetSentinel+"_wrong", name)
	}
	require.NotContains(t, string(z["manifest.json"]), apiBindingOperatorSecret)
	require.NotContains(t, string(z["manifest.json"]), apiBindingTargetSentinel)

	// Engagement report export ZIP also attaches the evidence bundle safely.
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+env.engID+"/report/export?lang=en", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	ez := readBindingAPIZip(t, data)
	var engManifest report.ExportManifest
	require.NoError(t, json.Unmarshal(ez["manifest.json"], &engManifest))
	require.Len(t, engManifest.Evidence, 2)
	foundEngTarget := false
	for _, ev := range engManifest.Evidence {
		entryData, ok := ez[ev.Path]
		require.True(t, ok, ev.Path)
		if strings.Contains(string(entryData), apiBindingTargetSentinel) {
			foundEngTarget = true
		}
	}
	require.True(t, foundEngTarget)
	for name, entryData := range ez {
		require.NotContains(t, string(entryData), apiBindingOperatorSecret, name)
	}

	// No raw target/operator secrets in any audit/event payload after export.
	allEvents, err = env.st.ListEvents(env.ctx, nil, 0, 2000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, apiBindingTargetSentinel, ev.Kind)
		require.NotContains(t, ev.PayloadJSON, apiBindingOperatorSecret, ev.Kind)
	}
}

func TestFindingTrafficEvidenceAPIArtifactBindingValidated(t *testing.T) {
	env := newEvidenceBindingAPIEnv(t)
	art, err := env.art.Put(env.ctx, env.runID, "mitm_capture", domain.ArtifactUntrusted, "text/plain", []byte("raw mitm capture artifact"))
	require.NoError(t, err)
	reqPayload := "GET /artifact HTTP/1.1\r\n\r\n" + apiBindingTargetSentinel
	respPayload := "HTTP/1.1 200 OK\r\n\r\n" + apiBindingTargetSentinel
	resp, data := env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "title": "Artifact bound traffic",
		"severity": "high", "traffic_evidence": map[string]any{
			"request":     map[string]any{"payload": reqPayload},
			"response":    map[string]any{"payload": respPayload},
			"artifact_id": art.ID,
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	traffic := decodeObject(t, data)["traffic_evidence"].(map[string]any)
	reqID := traffic["request"].(map[string]any)["evidence_id"].(string)
	cap, err := env.st.GetEvidenceCapture(env.ctx, reqID)
	require.NoError(t, err)
	var prov map[string]any
	require.NoError(t, json.Unmarshal([]byte(cap.ProvenanceJSON), &prov))
	require.Equal(t, art.ID, prov["source_artifact_id"])
	require.Equal(t, art.SHA256, prov["source_artifact_sha256"])

	// Unknown artifact_id is rejected fail-closed, finding rolled back, no
	// silent ignore and no new capture created.
	capturesBefore, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	resp, data = env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "title": "Unknown artifact traffic",
		"severity": "high", "traffic_evidence": map[string]any{
			"request":     map[string]any{"payload": "GET /bad HTTP/1.1\r\n\r\n"},
			"response":    map[string]any{"payload": "HTTP/1.1 200 OK\r\n\r\nok"},
			"artifact_id": "artifact-missing",
		},
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "target_evidence_unauthorized", errorCode(t, data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	findings, err := env.st.ListFindingsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	capturesAfter, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, capturesAfter, len(capturesBefore))
}

func TestFindingTrafficEvidenceAPIRollbackFailureRetainsFindingAndFailsClosed(t *testing.T) {
	env := newEvidenceBindingAPIEnv(t)
	_, err := env.st.DB().ExecContext(env.ctx, `CREATE TRIGGER fail_finding_metadata_update BEFORE UPDATE OF metadata_json ON findings BEGIN SELECT RAISE(ABORT, 'metadata update blocked'); END`)
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(env.ctx, `CREATE TRIGGER fail_target_evidence_rollback BEFORE DELETE ON target_evidence BEGIN SELECT RAISE(ABORT, 'rollback blocked'); END`)
	require.NoError(t, err)
	resp, data := env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "title": "Rollback failure traffic",
		"severity": "high", "traffic_evidence": map[string]any{
			"request":  map[string]any{"payload": "POST /rollback HTTP/1.1\r\n\r\n" + apiBindingTargetSentinel},
			"response": map[string]any{"payload": "HTTP/1.1 200 OK\r\n\r\n" + apiBindingTargetSentinel},
		},
	})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "traffic_evidence_rollback_failed", errorCode(t, data))
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	require.NotContains(t, string(data), apiBindingOperatorSecret)
	// Finding is retained so the evidence linkage is not silently lost.
	findings, err := env.st.ListFindingsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	// Raw target payload never appears in finding metadata or error/events.
	require.NotContains(t, findings[0].MetadataJSON, apiBindingTargetSentinel)
	events, err := env.st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, apiBindingTargetSentinel, ev.Kind)
		require.NotContains(t, ev.PayloadJSON, apiBindingOperatorSecret, ev.Kind)
	}
}

func TestFindingTrafficEvidenceAPIOperatorSecretRejectedAndRawAudit(t *testing.T) {
	env := newEvidenceBindingAPIEnv(t)
	resp, data := env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "title": "Operator leak attempt",
		"severity": "high", "traffic_evidence": map[string]any{
			"request":  map[string]any{"payload": "GET /x HTTP/1.1\r\nX-Operator: " + apiBindingOperatorSecret + "\r\n\r\n"},
			"response": map[string]any{"payload": "HTTP/1.1 200 OK\r\n\r\n" + apiBindingTargetSentinel},
		},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "operator_secret_detected", errorCode(t, data))
	require.NotContains(t, string(data), apiBindingOperatorSecret)
	require.NotContains(t, string(data), apiBindingTargetSentinel)
	findings, err := env.st.ListFindingsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Empty(t, findings, "failed traffic binding must roll back finding creation")
	captures, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Empty(t, captures, "operator secret must never create evidence captures")
	events, err := env.st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, apiBindingOperatorSecret)
		require.NotContains(t, ev.PayloadJSON, apiBindingTargetSentinel)
	}
}

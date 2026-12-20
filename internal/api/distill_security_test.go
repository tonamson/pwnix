package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/kb"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

func distillSecurityRawRequest(t *testing.T, method, url, token string, body []byte, cookie *http.Cookie) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, data
}

func TestDistillSecurityAuthzStrictBodiesAndCrossRoute(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillSettings(t, env.store, env.now, func(st *domain.DistillSettings) {
		st.Enabled = true
		st.ProviderProfileID = "p1"
		st.Model = "model-a"
	})
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	doc, ideas := seedDistillCorpus(t, env.store, "CVE-2026-1001", "p1", env.now)
	require.Len(t, ideas, 1)

	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/settings/cve-knowledge-distiller"},
		{http.MethodPut, "/api/v1/settings/cve-knowledge-distiller"},
		{http.MethodPost, "/api/v1/cve-distill/compile"},
		{http.MethodPost, "/api/v1/cve-distill/batch"},
		{http.MethodPost, "/api/v1/cve-distill/pause"},
		{http.MethodPost, "/api/v1/cve-distill/resume"},
		{http.MethodGet, "/api/v1/cve-distill/status"},
		{http.MethodGet, "/api/v1/cve-distill/runs"},
		{http.MethodGet, "/api/v1/cve-distill/runs/drun_x"},
		{http.MethodGet, "/api/v1/cve-distill/docs"},
		{http.MethodGet, "/api/v1/cve-distill/docs/CVE-2026-1001"},
		{http.MethodDelete, "/api/v1/cve-distill/docs/CVE-2026-1001"},
		{http.MethodPost, "/api/v1/cve-distill/docs/CVE-2026-1001/promote"},
		{http.MethodGet, "/api/v1/cve-distill/ideas"},
		{http.MethodGet, "/api/v1/cve-distill/ideas/idea_x"},
	}
	for _, tc := range routes {
		for _, token := range []string{"", "wrong-token", "Bearer"} {
			resp, data := distillSecurityRawRequest(t, tc.method, env.ts.URL+tc.path, token, nil, nil)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+" token=%q: %s", token, data)
			require.Equal(t, "unauthorized", errorCode(t, data))
		}
	}
	require.Empty(t, env.enqueuer.compileCalls, "unauthenticated routes must not enqueue")
	require.Empty(t, env.enqueuer.batchCalls)
	require.Zero(t, distillEventCount(t, env.store, distillAuditCompileRequested))

	// Cookie auth works alone, but an invalid Authorization header must not
	// fall back to a valid cookie.
	resp, data := distillSecurityRawRequest(t, http.MethodPost, env.ts.URL+"/api/v1/auth/login", "", []byte(`{"token":"`+env.token+`"}`), nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	cookies := resp.Cookies()
	require.NotEmpty(t, cookies)
	cookie := cookies[0]
	require.Equal(t, authCookieName, cookie.Name)
	require.True(t, cookie.HttpOnly)
	resp, data = distillSecurityRawRequest(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/status", "", nil, cookie)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = distillSecurityRawRequest(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/status", "invalid-header", nil, cookie)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	resp, data = distillSecurityRawRequest(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/status", env.token, nil, cookie)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Strict JSON: unknown fields, trailing objects and malformed bodies are
	// rejected before any queue or DB mutation.
	badBodies := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/api/v1/settings/cve-knowledge-distiller", `{"enabled":true,"unknown":1}`},
		{http.MethodPut, "/api/v1/settings/cve-knowledge-distiller", `{"enabled":true}{"enabled":false}`},
		{http.MethodPost, "/api/v1/cve-distill/compile", `{"cve_id":"CVE-2026-1001","unknown":true}`},
		{http.MethodPost, "/api/v1/cve-distill/compile", `{"cve_id":"CVE-2026-1001"} trailing`},
		{http.MethodPost, "/api/v1/cve-distill/batch", `{"cve_ids":["CVE-2026-1001"],"unknown":true}`},
		{http.MethodPost, "/api/v1/cve-distill/docs/CVE-2026-1001/promote", `{"trust":"verified","note":"verified by lab replay on the target","unknown":true}`},
	}
	for _, tc := range badBodies {
		resp, data := distillSecurityRawRequest(t, tc.method, env.ts.URL+tc.path, env.token, []byte(tc.body), nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.path+" "+tc.body+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), tc.path)
	}
	require.Empty(t, env.enqueuer.compileCalls)
	require.Empty(t, env.enqueuer.batchCalls)
	require.Zero(t, distillEventCount(t, env.store, distillAuditSettingsUpdated))
	require.Zero(t, distillEventCount(t, env.store, "cve_distill_trust_promoted"))

	// Batch bounds: exactly 51 unique CVEs with limit 50 enqueues 50 and reports
	// one skipped; a limit over the cap is rejected before reaching the queue.
	env.enqueuer.batchEnqueued = 50
	many := make([]string, 0, 51)
	for i := 0; i < 51; i++ {
		many = append(many, fmt.Sprintf("CVE-2026-%04d", 4000+i))
	}
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/batch", env.token,
		map[string]any{"cve_ids": many, "limit": 50})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	batch := decodeObject(t, data)
	require.Len(t, batch["cve_ids"].([]any), 50)
	require.EqualValues(t, 50, batch["enqueued"])
	require.EqualValues(t, 1, batch["skipped"])
	require.Len(t, env.enqueuer.batchCalls[len(env.enqueuer.batchCalls)-1].cveIDs, 50)
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/batch", env.token,
		map[string]any{"cve_ids": many, "limit": 51})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Len(t, env.enqueuer.batchCalls, 1, "rejected batch must not reach the queue")

	// Cross-route and path-confusion attempts do not resolve to another
	// resource or a successful mutation.
	for _, tc := range []struct {
		method string
		path   string
		body   any
		want   int
	}{
		{http.MethodGet, "/api/v1/cve-distill/docs/" + ideas[0].ID, nil, http.StatusBadRequest},
		{http.MethodDelete, "/api/v1/cve-distill/docs/" + ideas[0].ID, nil, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/cve-distill/docs/" + ideas[0].ID + "/promote", map[string]any{"trust": "verified", "note": "verified by lab replay on the target"}, http.StatusBadRequest},
		{http.MethodGet, "/api/v1/cve-distill/docs/CVE-2026-1001%2F..%2Fsettings", nil, http.StatusBadRequest},
		{http.MethodGet, "/api/v1/cve-distill/docs/CVE-2026-9999", nil, http.StatusNotFound},
		{http.MethodGet, "/api/v1/cve-distill/runs/drun_missing", nil, http.StatusNotFound},
		{http.MethodGet, "/api/v1/cve-distill/ideas/idea_missing", nil, http.StatusNotFound},
		{http.MethodDelete, "/api/v1/cve-distill/docs/CVE-2026-9999", nil, http.StatusNotFound},
		{http.MethodPost, "/api/v1/cve-distill/docs/CVE-2026-9999/promote", map[string]any{"trust": "verified", "note": "verified by lab replay on the target"}, http.StatusNotFound},
		{http.MethodGet, "/api/v1/cve-distill/runs?status=nope", nil, http.StatusBadRequest},
		{http.MethodGet, "/api/v1/cve-distill/docs?limit=51", nil, http.StatusBadRequest},
		{http.MethodGet, "/api/v1/cve-distill/ideas?query=x&limit=51", nil, http.StatusBadRequest},
	} {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, env.token, tc.body)
		require.Equal(t, tc.want, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
	}
	_, err := env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-1001")
	require.NoError(t, err, "cross-route probes must not delete the real document")
	require.Equal(t, doc.ID, "kdoc_CVE-2026-1001")
}

func TestDistillSecurityTrustNoteBoundsAndDeleteCleanupAbort(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	for _, cveID := range []string{"CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003"} {
		seedDistillKBEntry(t, env.store, cveID, domain.KBStatusReady, env.now)
		seedDistillCorpus(t, env.store, cveID, "p1", env.now)
	}

	// Rune-counted 10..500 note bound; rejects do not mutate trust or emit
	// promotion events.
	promote := func(cveID, note string) (*http.Response, []byte) {
		return doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/docs/"+cveID+"/promote", env.token,
			map[string]any{"trust": "verified", "note": note})
	}
	// 9 Unicode runes (18 bytes) is below the rune bound, so a byte-count
	// validator would incorrectly accept it.
	resp, data := promote("CVE-2026-2001", strings.Repeat("é", 9))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = promote("CVE-2026-2001", strings.Repeat("é", 501))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = promote("CVE-2026-2003", "derived")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Zero(t, distillEventCount(t, env.store, "cve_distill_trust_promoted"))
	unpromoted, err := env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-2001")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustDerived, unpromoted.Trust)

	// Exactly 10 Unicode runes is accepted; its 20 bytes prove rune counting.
	resp, data = promote("CVE-2026-2001", strings.Repeat("é", 10))
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	promotedResp := decodeObject(t, data)
	require.Equal(t, "verified", promotedResp["trust"])
	require.Equal(t, "operator", promotedResp["verified_by"])
	require.NotNil(t, promotedResp["verified_at"])
	require.Equal(t, "operator", promotedResp["doc"].(map[string]any)["verified_by"])
	promotedDoc, err := env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-2001")
	require.NoError(t, err)
	require.Equal(t, string(domain.VerifiedByOperator), promotedDoc.VerifiedBy)
	require.False(t, promotedDoc.VerifiedAt.IsZero())
	resp, data = promote("CVE-2026-2001", "verified by lab replay on the target")
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	// 500 multibyte runes (1000 bytes) must survive the full API, distiller and
	// knowledge trust-update path rather than tripping a byte-counted cap.
	resp, data = promote("CVE-2026-2002", strings.Repeat("é", 500))
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, 2, distillEventCount(t, env.store, "cve_distill_trust_promoted"))
	events, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "cve_distill_trust_promoted", Limit: 10})
	require.NoError(t, err)
	for _, event := range events {
		require.NotContains(t, event.PayloadJSON, strings.Repeat("é", 10))
		require.NotContains(t, event.PayloadJSON, "sk-")
		require.Contains(t, event.PayloadJSON, `"verified_by":"operator"`)
		require.NotContains(t, event.PayloadJSON, "verification_id")
	}

	// Delete aborts when the distiller cannot complete lake cleanup: no DB,
	// FTS or event mutation is left behind.
	abortEnv := newDistillAPIEnv(t, time.Time{}, func(deps *Deps) {
		deps.Distiller = &distill.Service{Store: deps.Store}
	})
	seedDistillKBEntry(t, abortEnv.store, "CVE-2026-3001", domain.KBStatusReady, abortEnv.now)
	abortDoc, _ := seedDistillCorpus(t, abortEnv.store, "CVE-2026-3001", "p1", abortEnv.now)
	resp, data = doJSON(t, http.MethodDelete, abortEnv.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-3001", abortEnv.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "distiller_unavailable", errorCode(t, data))
	_, err = abortEnv.store.GetDistillDocByCVE(context.Background(), "CVE-2026-3001")
	require.NoError(t, err)
	_, err = abortEnv.store.GetKnowledgeItem(context.Background(), abortDoc.KnowledgeItemID)
	require.NoError(t, err)
	require.Zero(t, distillEventCount(t, abortEnv.store, distillAuditDocDeleted))

	// A successful doc delete removes doc/ideas/FTS/lake rows but keeps the
	// source KB CVE (blobs and source metadata are retained).
	resp, data = doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-2001", env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-2001")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetKBCVE(context.Background(), "CVE-2026-2001")
	require.NoError(t, err, "source KB CVE must survive distilled doc deletion")
	require.Equal(t, 1, distillEventCount(t, env.store, distillAuditDocDeleted))
	resp, data = doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-2001", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestDistillSecurityNoSecretsInAPIJSONAndEvents(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	// Store a recognizable encrypted-key marker; the API must never return the
	// encrypted provider material.
	keyMarker := []byte("provider-encrypted-key-marker-do-not-return")
	_, err := env.store.DB().Exec(`UPDATE provider_profiles SET api_key_encrypted=? WHERE id=?`, keyMarker, "p1")
	require.NoError(t, err)
	seedDistillSettings(t, env.store, env.now, func(st *domain.DistillSettings) {
		st.Enabled = true
		st.ProviderProfileID = "p1"
		st.Model = "model-a"
	})
	seedDistillKBEntry(t, env.store, "CVE-2026-4001", domain.KBStatusReady, env.now)
	seedDistillCorpus(t, env.store, "CVE-2026-4001", "p1", env.now)

	apiPassword := "api-password-secret-123456"
	apiBearer := "api-bearer-secret-123456"
	apiCookie := "api-cookie-secret-123456"
	runError := "provider failure password=" + apiPassword + " Authorization: Bearer " + apiBearer +
		" Cookie: session=" + apiCookie + "\nsecond line"
	require.NoError(t, env.store.CreateDistillRun(context.Background(), domain.DistillRun{
		ID: "drun_secret", Trigger: domain.DistillTriggerManual, Status: domain.DistillRunFailed,
		RequestedBy: "operator", Model: "model-a", PromptVersion: domain.DistillPromptVersionV1,
		CVEIDsJSON: `["CVE-2026-4001"]`, Error: runError,
		CreatedAt: env.now.Add(-time.Minute), UpdatedAt: env.now,
	}))
	_, err = env.store.DB().Exec(`UPDATE cve_distill_docs SET last_error=? WHERE cve_id=?`, runError, "CVE-2026-4001")
	require.NoError(t, err)

	// Also exercise the compile error mapping with a transport-shaped error.
	env.enqueuer.compileErr = fmt.Errorf("queue failure password=%s Bearer %s Cookie: session=%s", apiPassword, apiBearer, apiCookie)

	paths := []string{
		"/api/v1/settings/cve-knowledge-distiller",
		"/api/v1/cve-distill/status",
		"/api/v1/cve-distill/runs",
		"/api/v1/cve-distill/runs/drun_secret",
		"/api/v1/cve-distill/docs",
		"/api/v1/cve-distill/docs/CVE-2026-4001",
		"/api/v1/cve-distill/ideas?cve_id=CVE-2026-4001",
	}
	for _, path := range paths {
		resp, data := doJSON(t, http.MethodGet, env.ts.URL+path, env.token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(data))
		if strings.HasPrefix(path, "/api/v1/cve-distill/docs") || strings.HasPrefix(path, "/api/v1/cve-distill/ideas") {
			require.Contains(t, string(data), `"verified_by"`)
		}
		assertNoDistillSecrets(t, data, keyMarker, apiPassword, apiBearer, apiCookie)
	}
	// Remove the deliberately raw fixture rows before exercising the production
	// failure path; direct SQL fixtures are not a storage contract.
	_, err = env.store.DB().Exec(`DELETE FROM cve_distill_runs WHERE id=?`, "drun_secret")
	require.NoError(t, err)
	_, err = env.store.DB().Exec(`UPDATE cve_distill_docs SET last_error='' WHERE cve_id=?`, "CVE-2026-4001")
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-4001"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	assertNoDistillSecrets(t, data, keyMarker, apiPassword, apiBearer, apiCookie)

	// Queue rejection persists a sanitized run error, not the raw transport
	// error.
	runs, _, err := env.store.ListDistillRuns(context.Background(), 50, 0)
	require.NoError(t, err)
	for _, run := range runs {
		for _, secret := range []string{apiPassword, apiBearer, apiCookie} {
			require.NotContains(t, run.Error, secret)
		}
		require.NotContains(t, run.Error, "\n")
	}

	// Operator audit events contain no provider material or raw error text.
	events, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Limit: 200})
	require.NoError(t, err)
	for _, event := range events {
		require.NotContains(t, event.PayloadJSON, string(keyMarker))
		for _, secret := range []string{apiPassword, apiBearer, apiCookie} {
			require.NotContains(t, event.PayloadJSON, secret)
		}
	}

}

type apiDistillCompileGateway struct {
	text string
}

func (g *apiDistillCompileGateway) Call(context.Context, gateway.CallRequest) (gateway.CallResult, error) {
	return gateway.CallResult{Text: g.text, UsageRecordID: 1, StopReason: "stop"}, nil
}

func apiNestedCookieOutput(cveID, secret string) agents.DistillerOutput {
	return agents.DistillerOutput{
		SchemaVersion:           domain.DistillSchemaVersion,
		CVEID:                   cveID,
		Title:                   "Nested JSON cookie redaction",
		VulnClass:               "path_traversal",
		CWE:                     []string{"CWE-22"},
		CAPEC:                   []string{"CAPEC-126"},
		RootCause:               "Archive entry names reach filepath.Join without confinement.",
		AffectedComponent:       "archive extractor",
		Preconditions:           []string{"attacker can upload an archive"},
		AttackPrimitive:         "encoded parent-directory traversal",
		DataFlow:                "archive entry name -> extraction root -> filesystem write",
		ExploitationMethodology: []string{"upload an entry whose name escapes the extraction root"},
		Constraints:             []string{"filesystem permissions"},
		FailureModes:            []string{"basename sanitization strips the traversal prefix"},
		Detection:               `request headers: {"Cookie":"session=` + secret + `"}`,
		Remediation:             "canonicalize entry paths and confine them to the extraction root",
		References:              []agents.DistillerReference{},
		Confidence:              0.8,
		UnresolvedGaps:          []string{"no live target"},
		FutureTargetHypotheses:  []string{"other archive import endpoints"},
		AttackIdeas: []agents.DistillerIdea{{
			Title:              "Archive traversal probe",
			PatternType:        "path_traversal",
			AppliesWhen:        []string{"archive extraction accepts attacker-controlled names"},
			TargetClues:        []string{"uploads ZIP/TAR"},
			SourceCodeSignals:  []string{"filepath.Join"},
			GrepHeuristics:     []string{`filepath.Join\(`},
			AttackHypothesis:   "An archive entry can escape the extraction root.",
			SuggestedProbes:    []agents.DistillerProbe{},
			Tools:              []string{},
			CWE:                []string{"CWE-22"},
			CAPEC:              []string{"CAPEC-126"},
			AttackTechniqueIDs: []string{},
			Confidence:         0.7,
			Citations:          []agents.DistillerCitation{},
		}},
	}
}

func TestDistillSecurityNestedCookieRedactedFromCompiledDocAPI(t *testing.T) {
	const (
		cveID  = "CVE-2026-4101"
		secret = "NESTEDLEAK9009"
	)
	raw, err := json.Marshal(apiNestedCookieOutput(cveID, secret))
	require.NoError(t, err)
	env := newDistillAPIEnv(t, time.Time{}, func(deps *Deps) {
		nowFn := deps.Now
		sealer, serr := secrets.New([]byte("01234567890123456789012345678901"))
		require.NoError(t, serr)
		blobs := &trajectory.BlobStore{Dir: filepath.Join(t.TempDir(), "blobs"), Sealer: sealer}
		redactor := vault.NewRedactor()
		deps.Distiller.KB = &kb.Service{Store: deps.Store, Now: nowFn}
		deps.Distiller.Artifacts = nil
		deps.Distiller.Redactor = redactor
		deps.Distiller.Sealer = sealer
		deps.Distiller.Agents = agents.NewSet(&apiDistillCompileGateway{text: string(raw)})
		deps.Distiller.ProbeTools = func() []string { return nil }
		deps.Distiller.Techniques = func(context.Context) ([]agents.DistillerTechnique, error) {
			return nil, nil
		}
		deps.Distiller.Lake.Knowledge.Blobs = blobs
		deps.Distiller.Lake.Knowledge.Redactor = redactor
	})
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillSettings(t, env.store, env.now, func(st *domain.DistillSettings) {
		st.Enabled = true
		st.ProviderProfileID = "p1"
		st.Model = "model-a"
	})
	seedDistillKBEntry(t, env.store, cveID, domain.KBStatusReady, env.now)

	compiled, err := env.distiller.Compile(context.Background(), cveID, distill.CompileOptions{})
	require.NoError(t, err)
	require.Equal(t, domain.DistillStatusReady, compiled.Status)

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs/"+cveID, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secret)
	var detail struct {
		Doc struct {
			Detection string `json:"detection"`
			DocJSON   string `json:"doc_json"`
		} `json:"doc"`
	}
	require.NoError(t, json.Unmarshal(data, &detail))
	require.NotContains(t, detail.Doc.Detection, secret)
	require.NotContains(t, detail.Doc.DocJSON, secret)
	require.Contains(t, detail.Doc.Detection, "[REDACTED]")
	require.True(t, json.Valid([]byte(detail.Doc.DocJSON)), detail.Doc.DocJSON)
	var docs, fts int
	require.NoError(t, env.store.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs WHERE detection LIKE ? OR doc_json LIKE ?`,
		"%"+secret+"%", "%"+secret+"%").Scan(&docs))
	require.NoError(t, env.store.DB().QueryRow(`SELECT COUNT(*) FROM cve_distill_docs_fts WHERE cve_distill_docs_fts MATCH ?`,
		`"`+secret+`"`).Scan(&fts))
	require.Zero(t, docs)
	require.Zero(t, fts)
}

func assertNoDistillSecrets(t *testing.T, data []byte, forbidden ...any) {
	t.Helper()
	text := string(data)
	for _, value := range forbidden {
		switch v := value.(type) {
		case []byte:
			require.NotContains(t, text, string(v))
		case string:
			require.NotContains(t, text, v)
		}
	}
}

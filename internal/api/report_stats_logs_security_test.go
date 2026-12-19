package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/scope"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

const (
	m5SecEnvKeyA      = "sk-ant-M5-SEC-ENV-ANTHROPIC-SECRET-DO-NOT-EMIT"
	m5SecEnvKeyB      = "sk-openai-M5-SEC-ENV-SECRET-DO-NOT-EMIT"
	m5SecProviderKey  = "sk-ant-M5-SEC-PROVIDER-SECRET-DO-NOT-EMIT"
	m5SecUsageReqID   = "sk-ant-M5-SEC-USAGE-REQUEST-ID-DO-NOT-EMIT"
	m5SecDBErrorToken = "sk-ant-M5-SEC-DB-ERROR-SECRET-DO-NOT-EMIT"
)

func m5SecRequireNoSecret(t *testing.T, data []byte, secrets ...string) {
	t.Helper()
	text := string(data)
	for _, s := range secrets {
		require.NotEmpty(t, s)
		require.NotContains(t, text, s)
	}
}

func m5SecSeedLogFiles(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "rtd.jsonl"),
		[]byte(`{"time":"2026-12-18T10:00:00Z","level":"INFO","msg":"security fixture"}`+"\n"), 0o600))
}

func TestM5SecurityNewRoutesRequireAuth(t *testing.T) {
	logDir := t.TempDir()
	m5SecSeedLogFiles(t, logDir)
	ts, _, token := newSystemLogsEnv(t, logDir, nil)
	t.Setenv("ANTHROPIC_API_KEY", m5SecEnvKeyA)
	t.Setenv("OPENAI_API_KEY", m5SecEnvKeyB)

	routes := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/runs/run-x/report", nil},
		{http.MethodGet, "/api/v1/runs/run-x/report/model", nil},
		{http.MethodPost, "/api/v1/runs/run-x/report/rebuild", nil},
		{http.MethodGet, "/api/v1/runs/run-x/report/export?lang=en", nil},
		{http.MethodGet, "/api/v1/engagements/eng-x/report", nil},
		{http.MethodGet, "/api/v1/engagements/eng-x/report/export?lang=en", nil},
		{http.MethodGet, "/api/v1/reports", nil},
		{http.MethodPatch, "/api/v1/runs/run-x/case-items/item-x", map[string]string{"status": "verified"}},
		{http.MethodGet, "/api/v1/runs/run-x/case-items/item-x", nil},
		{http.MethodGet, "/api/v1/stats/usage", nil},
		{http.MethodGet, "/api/v1/stats/usage?group_by=model", nil},
		{http.MethodGet, "/api/v1/stats/overview", nil},
		{http.MethodGet, "/api/v1/logs/events", nil},
		{http.MethodGet, "/api/v1/logs/audit/export", nil},
		{http.MethodGet, "/api/v1/logs/system", nil},
		{http.MethodGet, "/api/v1/logs/system/export?file=rtd.jsonl", nil},
	}
	for _, tc := range routes {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", tc.body)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB)
	}
	// Wrong bearer token is rejected too.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/overview", "wrong-token", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
}

func TestM5SecurityAPIValidationBoundsAndSanitizedErrors(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	logDir := t.TempDir()
	m5SecSeedLogFiles(t, logDir)
	t.Setenv("ANTHROPIC_API_KEY", m5SecEnvKeyA)
	t.Setenv("OPENAI_API_KEY", m5SecEnvKeyB)
	ts, st, token := newSystemLogsEnv(t, logDir, func() time.Time { return t0 })
	ctx := context.Background()

	// Seed legitimate rows so responses are non-empty and cannot leak secrets.
	_, err := st.InsertUsage(ctx, domain.UsageRecord{
		RunID: "sec-run", AgentRole: "supervisor", ProviderProfileID: "sec-profile",
		Protocol: domain.ProtocolOpenAIChat, Model: "sec-model",
		InputTokens: 10, OutputTokens: 5, TotalTokens: 15,
		ProviderRequestID: m5SecUsageReqID, CreatedAt: t0,
	})
	require.NoError(t, err)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "sec-eng", Name: "Security Engagement", Client: "Acme", ContractRef: "CTR-SEC",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		ValidFrom: t0.Add(-time.Hour), ValidTo: t0.Add(time.Hour), CreatedAt: t0, UpdatedAt: t0,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "sec-run", EngagementID: "sec-eng", Goal: "security validation", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: t0,
	}))
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "sec-item", RunID: "sec-run", Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Finding", ContentJSON: `{"title":"Finding"}`,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-v", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0,
	}))

	// --- Valid endpoints contain no env/provider/token secrets --------------
	idempotentChecks := []string{
		"/api/v1/stats/usage",
		"/api/v1/stats/usage?group_by=model",
		"/api/v1/stats/overview",
		"/api/v1/reports",
		"/api/v1/logs/events",
		"/api/v1/logs/audit/export",
		"/api/v1/logs/system",
		"/api/v1/logs/system/export?file=rtd.jsonl",
	}
	for _, path := range idempotentChecks {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(data))
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB, m5SecUsageReqID, m5SecProviderKey, m5SecDBErrorToken)
	}

	// --- Stats query validation, bounds and group_by injection rejection ----
	badStats := []string{
		"group_by=bogus",
		"group_by=MODEL",
		"group_by=provider_profile_id",
		"group_by=model%3BDROP+TABLE+usage_records",
		"group_by=agent_role%20OR%201=1",
		"group_by=model&limit=abc",
		"group_by=model&limit=-1",
		"group_by=model&offset=abc",
		"group_by=model&offset=-2",
		"since=bad-date",
		"until=bad-date",
		"since=2026-12-18T12:00:00Z&until=2026-12-18T11:00:00Z",
		"run_id=bad%20id",
		"run_id=bad%00id",
		"run_id=" + strings.Repeat("a", 129),
	}
	for _, query := range badStats {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), query)
		lower := strings.ToLower(string(data))
		require.NotContains(t, lower, "sql", query)
		require.NotContains(t, lower, "usage_records", query)
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB, m5SecUsageReqID)
	}

	// Bounds: limit=999 caps to 500, limit=0 falls back to default 100, offset beyond empty.
	for query, wantLimit := range map[string]int{
		"group_by=model&limit=999": 500,
		"group_by=model&limit=0":   100,
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?"+query, token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, query+": "+string(data))
		var parsed struct {
			Limit int `json:"limit"`
		}
		require.NoError(t, json.Unmarshal(data, &parsed))
		require.Equal(t, wantLimit, parsed.Limit, query)
	}
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=model&offset=50", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"data":[]`)

	// --- Report listing/query bounds, lang validation, case status 400 ------
	for _, query := range []string{"limit=0", "limit=101", "limit=abc", "offset=-1", "offset=abc", "offset=1000001"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB)
	}
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/reports?engagement_id=missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	for _, path := range []string{
		"/api/v1/runs/missing/report",
		"/api/v1/runs/missing/report/model",
		"/api/v1/runs/missing/report/export?lang=en",
		"/api/v1/runs/sec-run/report",
		"/api/v1/runs/sec-run/report/model",
		"/api/v1/runs/sec-run/report/export?lang=en",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "not_found", errorCode(t, data))
	}
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/missing/report/rebuild", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	for _, bad := range []string{"fr", "EN", "en,vi", "en%00vi"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/sec-run/report/export?lang="+bad, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/sec-eng/report/export?lang="+bad, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing/report", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing/report/export?lang=en", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Case item verification PATCH: invalid status/body is 400; unknown/cross-run 404.
	badPatchBodies := []any{
		nil,
		map[string]any{},
		map[string]any{"status": ""},
		map[string]any{"status": "bogus"},
		map[string]any{"status": "VERIFIED"},
		map[string]any{"status": "verified", "extra": true},
		map[string]any{"status": 123},
	}
	for i, body := range badPatchBodies {
		resp, data := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/runs/sec-run/case-items/sec-item", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "case %d: %s", i, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB)
	}
	for _, path := range []string{
		"/api/v1/runs/missing/case-items/sec-item",
		"/api/v1/runs/sec-run/case-items/missing",
	} {
		resp, data := doJSON(t, http.MethodPatch, ts.URL+path, token, map[string]any{"status": "verified"})
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "not_found", errorCode(t, data))
	}

	// --- Log query validation -------------------------------------------------
	invalidLogQueries := []string{
		"since=bad", "until=bad", "since=2026-12-18T12:00:00Z&until=2026-12-18T11:00:00Z",
		"after_seq=-1", "after_seq=abc", "limit=0", "limit=-1", "limit=501", "limit=abc",
	}
	for _, query := range invalidLogQueries {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB)
	}
	for _, query := range []string{
		"since=bad", "until=bad", "since=2026-12-18T12:00:00Z&until=2026-12-18T11:00:00Z",
		"after_seq=-1", "after_seq=abc", "limit=0", "limit=-1", "limit=10001", "limit=abc",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}

	// --- System logs: path traversal / absolute / symlink / limit bounds -----
	for _, query := range []string{
		"limit=0", "limit=501", "limit=abc", "level=trace",
		"file=../rtd.jsonl", "file=..%2F..%2Fetc%2Fpasswd", "file=/etc/passwd",
		"file=rtd.jsonl%00x", "file=secret.txt", "file=rtd.jsonl.0", "file=rtd.jsonl.1.2",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), query)
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB)
	}
	for _, query := range []string{
		"", "file=../rtd.jsonl", "file=..%2F..%2Fetc%2Fpasswd", "file=/etc/passwd",
		"file=rtd.jsonl%00x", "file=other.jsonl",
	} {
		path := "/api/v1/logs/system/export"
		if query != "" {
			path += "?" + query
		}
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), query)
	}
	outside := filepath.Join(t.TempDir(), "outside-secret.log")
	require.NoError(t, os.WriteFile(outside, []byte("SHRED_ME_OUTSIDE_LOG"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(logDir, "rtw.jsonl")))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file=rtw.jsonl", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtw.jsonl", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	// Symlink is not listed in the allowlisted files.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "rtw.jsonl")
	require.NotContains(t, string(data), "SHRED_ME_OUTSIDE_LOG")
	// Oversized export is rejected with 413 and a sanitized error.
	bigPath := filepath.Join(logDir, "rtd.jsonl.1")
	f, err := os.Create(bigPath)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxSystemLogExportBytes+1))
	require.NoError(t, f.Close())
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtd.jsonl.1", token, nil)
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, string(data))
	require.Equal(t, "too_large", errorCode(t, data))
	// Missable allowlisted file -> 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file=rtd.jsonl.9", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	// Unconfigured log dir -> export 503.
	tsEmpty, _, tokenEmpty := newSystemLogsEnv(t, "", nil)
	resp, data = doJSON(t, http.MethodGet, tsEmpty.URL+"/api/v1/logs/system/export?file=rtd.jsonl", tokenEmpty, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))

	// --- Rebuild/report/engagement errors are sanitized ----------------------
	badEng := domain.Engagement{
		ID: "sec-bad-eng", Name: "Bad Engagement", Client: "Acme", ContractRef: "CTR-BAD",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		ValidFrom: t0.Add(-time.Hour), ValidTo: t0.Add(time.Hour), CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateEngagement(ctx, badEng))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "sec-bad-run", EngagementID: badEng.ID, Goal: "bad run", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: t0,
	}))
	// A case item ID with a newline cannot be validly grounded by the deterministic
	// report model; validation fails closed with a sanitized error.
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "bad\nid-" + m5SecDBErrorToken, RunID: "sec-bad-run", Kind: domain.CaseFinding,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Malformed finding",
		ContentJSON:     `{"title":"Malformed","severity":"high","evidence":"e","summary":"s"}`,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-v", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0,
	}))
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "sec-bad-report", RunID: "sec-bad-run", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report",
		ContentJSON:     `{"report_kind":"report","markdown":"# Legacy","summary":"legacy"}`,
		ProvenanceAgent: "reporter", ProvenanceNode: "node-r", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
	}))
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/runs/sec-bad-run/report/rebuild"},
		{http.MethodGet, "/api/v1/runs/sec-bad-run/report/export?lang=en"},
		{http.MethodGet, "/api/v1/engagements/" + badEng.ID + "/report"},
		{http.MethodGet, "/api/v1/engagements/" + badEng.ID + "/report/export?lang=en"},
	} {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, token, nil)
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "internal_error", errorCode(t, data))
		m5SecRequireNoSecret(t, data, m5SecDBErrorToken, "Malformed", token, m5SecEnvKeyA, m5SecEnvKeyB, "bad\nid")
	}

	// --- Database errors are sanitized (no table names/SQL/secrets) ----------
	_, err = st.DB().ExecContext(ctx, `DROP TABLE usage_records`)
	require.NoError(t, err)
	for _, path := range []string{"/api/v1/stats/usage", "/api/v1/stats/usage?group_by=model", "/api/v1/stats/overview"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "internal_error", errorCode(t, data))
		require.NotContains(t, strings.ToLower(string(data)), "usage_records")
		require.NotContains(t, strings.ToLower(string(data)), "sql")
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB, m5SecDBErrorToken)
	}
	_, err = st.DB().ExecContext(ctx, `DROP TABLE events`)
	require.NoError(t, err)
	for _, path := range []string{"/api/v1/logs/events", "/api/v1/logs/audit/export"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "internal_error", errorCode(t, data))
		require.NotContains(t, strings.ToLower(string(data)), "events")
		m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB, m5SecDBErrorToken)
	}
}

func TestM5SecurityTamperedAuditChainAndSystemLogTraversal(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	logDir := t.TempDir()
	m5SecSeedLogFiles(t, logDir)
	t.Setenv("ANTHROPIC_API_KEY", m5SecEnvKeyA)
	ts, st, token := newSystemLogsEnv(t, logDir, func() time.Time { return t0 })

	// Chain valid before tamper.
	e1 := appendRunEvent(t, st, nil, "run_created", `{"step":1}`)
	e2 := appendRunEvent(t, st, nil, "tool_call", `{"step":2}`)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := decodeLogEvents(t, data)
	require.True(t, body.Verify.Ok)
	require.Len(t, body.Data, 2)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "true", resp.Header.Get("X-Audit-Verify-Ok"))
	lines := parseAuditJSONL(t, data)
	require.Len(t, lines, 2)
	require.Equal(t, e1.Seq, lines[0].Seq)
	require.Equal(t, e2.Seq, lines[1].Seq)
	require.Equal(t, lines[0].Hash, lines[1].PrevHash)
	require.NotEmpty(t, lines[0].Hash)
	require.NotEmpty(t, lines[1].Hash)

	// Tamper chain -> verify false header/API verify false; response sanitized.
	_, err := st.DB().ExecContext(context.Background(), `UPDATE events SET hash='tampered' WHERE seq=?`, e1.Seq)
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeLogEvents(t, data)
	require.False(t, body.Verify.Ok)
	require.NotEmpty(t, body.Verify.Error)
	require.NotContains(t, body.Verify.Error, "hash mismatch")
	require.NotContains(t, body.Verify.Error, "tampered")
	require.NotContains(t, string(data), m5SecEnvKeyA)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "false", resp.Header.Get("X-Audit-Verify-Ok"))
	tamperedLines := parseAuditJSONL(t, data)
	require.GreaterOrEqual(t, len(tamperedLines), 2)
	for i := 1; i < len(tamperedLines); i++ {
		require.Greater(t, tamperedLines[i].Seq, tamperedLines[i-1].Seq)
	}
	m5SecRequireNoSecret(t, data, token, m5SecEnvKeyA, m5SecEnvKeyB)

	// Path traversal / absolute / symlink system log requests are rejected.
	outside := filepath.Join(t.TempDir(), "outside.log")
	require.NoError(t, os.WriteFile(outside, []byte(`{"msg":"outside-secret"}`+"\n"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(logDir, "rtw.jsonl")))
	for _, path := range []string{
		"/api/v1/logs/system?file=../rtd.jsonl",
		"/api/v1/logs/system?file=..%2F..%2Fetc%2Fpasswd",
		"/api/v1/logs/system?file=/etc/passwd",
		"/api/v1/logs/system?file=rtw.jsonl",
		"/api/v1/logs/system/export?file=../rtd.jsonl",
		"/api/v1/logs/system/export?file=..%2F..%2Fetc%2Fpasswd",
		"/api/v1/logs/system/export?file=/etc/passwd",
		"/api/v1/logs/system/export?file=rtw.jsonl",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), path)
		require.NotContains(t, string(data), "outside-secret")
	}
	// Unconfigured LogDir returns controlled 503, not a filesystem error.
	tsEmpty, _, tokenEmpty := newSystemLogsEnv(t, "", func() time.Time { return t0 })
	resp, data = doJSON(t, http.MethodGet, tsEmpty.URL+"/api/v1/logs/system/export?file=rtd.jsonl", tokenEmpty, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
}

// --- scope / policy / approval hash regression checks -----------------------

type m5SecSandbox struct {
	mu       sync.Mutex
	runCalls int
}

func (s *m5SecSandbox) ImageID(context.Context, string) (string, error) {
	return "sha256:m5-sec-runtime", nil
}

func (s *m5SecSandbox) EnsureEngagementNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-eng-sec", ProxyURL: "http://proxy.local"}, nil
}

func (s *m5SecSandbox) EnsureResearchNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-research-sec", ProxyURL: "http://proxy.local"}, nil
}

func (s *m5SecSandbox) EnsureOfflineNetwork(context.Context, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-offline-sec"}, nil
}

func (s *m5SecSandbox) EnsureL3Network(context.Context, *store.Store, string, string) (sandbox.L3NetworkInfo, error) {
	return sandbox.L3NetworkInfo{}, nil
}

func (s *m5SecSandbox) ListL3Networks(context.Context) ([]sandbox.L3NetworkInfo, error) {
	return nil, nil
}

func (s *m5SecSandbox) RunTool(context.Context, sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	s.mu.Lock()
	s.runCalls++
	s.mu.Unlock()
	return sandbox.ToolRunResult{ContainerID: "should-never-run"}, nil
}

func (s *m5SecSandbox) runCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runCalls
}

type m5SecGuard struct{}

func (m5SecGuard) PushPolicy(context.Context, rtguard.PolicySnapshot) (int64, error) {
	return 1, nil
}

func TestM5SecurityScopePolicyApprovalHashRegression(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sec.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	art := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}

	engagement := domain.Engagement{
		ID: "sec-eng", Name: "Security Engagement", Client: "Acme", ContractRef: "CTR-SEC",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}
	policyCfg := domain.EngagementPolicy{
		EngagementID: engagement.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"web-mvp"}, UpdatedAt: now,
	}
	scopeRule := domain.ScopeRule{
		ID: "sec-scope", EngagementID: engagement.ID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "443", CreatedAt: now,
	}

	// Direct scope matcher: in-scope allowed, out-of-scope/denied targets fail closed.
	matcher, err := scope.Compile([]domain.ScopeRule{scopeRule})
	require.NoError(t, err)
	require.True(t, matcher.CheckURL("https://example.com/path").Allowed)
	require.False(t, matcher.CheckURL("https://out-of-scope.evil.test/").Allowed)
	require.False(t, matcher.CheckURL("https://example.com.evil.test/").Allowed)
	require.False(t, matcher.CheckURL("http://example.com/path").Allowed, "port 80 is outside the scope rule")
	// Direct policy evaluation: unknown/missing authorization window fails closed.
	deniedPolicy := policy.Evaluate(engagement, policyCfg, policy.ToolMeta{
		Name: "http_fetch", Risk: "medium", Pack: "web-mvp", Class: policy.ClassActive, RequiresApproval: true,
	}, now)
	require.Equal(t, policy.DecisionRequireApproval, deniedPolicy.Kind)
	expired := engagement
	expired.ValidTo = now.Add(-time.Minute)
	require.Equal(t, policy.DecisionDeny, policy.Evaluate(expired, policyCfg, policy.ToolMeta{
		Name: "http_fetch", Risk: "medium", Pack: "web-mvp", Class: policy.ClassActive,
	}, now).Kind)
	require.Equal(t, policy.DecisionDeny, policy.Evaluate(engagement, domain.EngagementPolicy{
		EngagementID: engagement.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"some-other-pack"}, UpdatedAt: now,
	}, policy.ToolMeta{Name: "http_fetch", Risk: "medium", Pack: "web-mvp", Class: policy.ClassActive}, now).Kind)

	sb := &m5SecSandbox{}
	ex := &toolexec.Executor{
		Store: st, Artifacts: art, Sandbox: sb, Guard: m5SecGuard{},
		Now:         func() time.Time { return now },
		ProxySecret: func(engagementID string) string { return "proxy-secret-" + engagementID },
	}
	baseReq := func() toolexec.ExecuteRequest {
		return toolexec.ExecuteRequest{
			Engagement: engagement, Policy: policyCfg, ScopeRules: []domain.ScopeRule{scopeRule},
			RunID: "sec-run", NodeID: "sec-node", ToolName: "http_fetch",
			Args: json.RawMessage(`{"url":"https://example.com/path","max_bytes":512}`),
		}
	}

	// Out-of-scope tool request is denied before any approval/invocation/sandbox call.
	outReq := baseReq()
	outReq.Args = json.RawMessage(`{"url":"https://out-of-scope.evil.test/","max_bytes":512}`)
	_, err = ex.Execute(ctx, outReq)
	require.ErrorIs(t, err, toolexec.ErrScopeDenied)
	require.Zero(t, sb.runCount(), "out-of-scope request must never reach sandbox")
	invs, err := st.ListToolInvocationsByRun(ctx, "sec-run")
	require.NoError(t, err)
	require.Empty(t, invs)

	// Disallowed pack and expired authorization are denied by policy.
	deniedPackReq := baseReq()
	deniedPackReq.Policy.AllowedPacksTools = []string{"other-pack"}
	_, err = ex.Execute(ctx, deniedPackReq)
	require.ErrorIs(t, err, toolexec.ErrDenied)
	require.Zero(t, sb.runCount())
	expiredReq := baseReq()
	expiredReq.Engagement.ValidTo = now.Add(-time.Minute)
	_, err = ex.Execute(ctx, expiredReq)
	require.ErrorIs(t, err, toolexec.ErrDenied)
	require.Zero(t, sb.runCount())

	// In-scope medium-risk tool requires approval with a bound invocation hash.
	_, err = ex.Execute(ctx, baseReq())
	var approvalErr *toolexec.ApprovalRequiredError
	require.ErrorAs(t, err, &approvalErr)
	require.NotEmpty(t, approvalErr.ApprovalID)
	require.Len(t, approvalErr.Approval.InvocationHash, 64)
	require.Equal(t, domain.ApprovalPending, approvalErr.Approval.Status)
	require.Zero(t, sb.runCount())

	// Approve the exact invocation; tampered args with the same approval id are rejected.
	require.NoError(t, st.DecideApproval(ctx, approvalErr.ApprovalID, domain.ApprovalApproved, "approved for regression test", now))
	tampered := baseReq()
	tampered.ApprovalID = approvalErr.ApprovalID
	tampered.Args = json.RawMessage(`{"url":"https://example.com/other","max_bytes":512}`)
	_, err = ex.Execute(ctx, tampered)
	require.ErrorIs(t, err, toolexec.ErrApprovalInvalid)
	require.Zero(t, sb.runCount(), "approval hash mismatch must never reach sandbox")

	// Tampering the stored approval invocation hash directly is also rejected.
	_, err = st.DB().ExecContext(ctx, `UPDATE approvals SET invocation_hash='tampered-hash' WHERE id=?`, approvalErr.ApprovalID)
	require.NoError(t, err)
	retry := baseReq()
	retry.ApprovalID = approvalErr.ApprovalID
	_, err = ex.Execute(ctx, retry)
	require.ErrorIs(t, err, toolexec.ErrApprovalInvalid)
	require.Zero(t, sb.runCount(), "tampered approval hash must never reach sandbox")

	// The linked invocation was never claimed/executed.
	inv, err := st.GetToolInvocation(ctx, approvalErr.Approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
	require.Empty(t, inv.ContainerID)
}

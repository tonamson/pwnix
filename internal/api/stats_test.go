package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func seedStatsUsageFixture(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 17, 23, 59, 59, 0, time.UTC)
	t1 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 18, 8, 0, 0, 0, time.FixedZone("ICT", 7*3600)) // 2026-12-18T01:00:00Z
	t3 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	rows := []domain.UsageRecord{
		{RunID: "run-1", AgentRole: "supervisor", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 100, OutputTokens: 20, CacheReadTokens: 10, CacheWriteTokens: 5, ReasoningTokens: 3, TotalTokens: 120,
			Estimated: true, LatencyMS: 1000, ProviderRequestID: "req-secret-supervisor", CreatedAt: t0},
		{RunID: "run-1", AgentRole: "planner", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 50, OutputTokens: 10, CacheReadTokens: 1, CacheWriteTokens: 2, ReasoningTokens: 4, TotalTokens: 60,
			LatencyMS: 400, CreatedAt: t1},
		{RunID: "run-2", AgentRole: "recon", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "model-b",
			InputTokens: 10, OutputTokens: 5, TotalTokens: 15, LatencyMS: 100, CreatedAt: t0},
		{RunID: "run-1", AgentRole: "analyst", ProviderProfileID: "p3", Protocol: domain.ProtocolAnthropicMessages, Model: "model-c",
			InputTokens: 40, OutputTokens: 10, TotalTokens: 50, Estimated: true, LatencyMS: 300, CreatedAt: t2},
		{RunID: "run-2", AgentRole: "exploit", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "model-b",
			InputTokens: 5, OutputTokens: 5, TotalTokens: 10, LatencyMS: 50, CreatedAt: t3},
		{RunID: "", AgentRole: "verifier", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 8, OutputTokens: 2, TotalTokens: 10, LatencyMS: 80, CreatedAt: t0},
		{RunID: "", AgentRole: "reporter", ProviderProfileID: "p1", Protocol: domain.ProtocolAnthropicMessages, Model: "model-a",
			InputTokens: 20, OutputTokens: 5, CacheReadTokens: 2, TotalTokens: 25, LatencyMS: 500, CreatedAt: t1},
		{RunID: "run-2", AgentRole: "curator", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "model-b",
			InputTokens: 30, OutputTokens: 5, CacheReadTokens: 3, CacheWriteTokens: 1, ReasoningTokens: 7, TotalTokens: 35,
			Estimated: true, LatencyMS: 700, CreatedAt: t1},
	}
	for _, r := range rows {
		_, err := st.InsertUsage(ctx, r)
		require.NoError(t, err)
	}
}

func seedStatsKB(t *testing.T, st *store.Store, now time.Time) {
	t.Helper()
	ctx := context.Background()
	entries := []domain.KBCVE{
		{CVEID: "CVE-2026-9001", Title: "Ready RCE", Summary: "ready", Description: "ready desc", Status: domain.KBStatusReady,
			CVSSScore: 9.8, Severity: "CRITICAL", CISAKEV: true, HasPOC: true, HasWriteup: true,
			UpdatedAt: now.Add(-time.Hour), LastCheckedAt: now.Add(-30 * time.Minute), CreatedAt: now.Add(-2 * time.Hour),
			ContentHash: "hash-9001", ReferencesJSON: `["https://example.com/a"]`},
		{CVEID: "CVE-2026-9002", Title: "Pending XSS", Summary: "pending", Description: "pending desc", Status: domain.KBStatusPending,
			CVSSScore: 5.0, Severity: "MEDIUM", UpdatedAt: now.Add(-3 * time.Hour), LastCheckedAt: now.Add(-4 * time.Hour),
			CreatedAt: now.Add(-5 * time.Hour), ContentHash: "hash-9002"},
		{CVEID: "CVE-2026-9003", Title: "Review SSRF", Summary: "review", Description: "review desc", Status: domain.KBStatusNeedsReview,
			UpdatedAt: now.Add(-6 * time.Hour), LastCheckedAt: now.Add(-7 * time.Hour), CreatedAt: now.Add(-8 * time.Hour),
			ContentHash: "hash-9003"},
		{CVEID: "CVE-2026-9004", Title: "Stale LFI", Summary: "stale", Description: "stale desc", Status: domain.KBStatusStale,
			UpdatedAt: now.Add(-9 * time.Hour), LastCheckedAt: now.Add(-10 * time.Hour), CreatedAt: now.Add(-11 * time.Hour),
			ContentHash: "hash-9004"},
	}
	for _, c := range entries {
		_, err := st.UpsertKBCVE(ctx, c)
		require.NoError(t, err)
	}
	_, err := st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-9001", Vendor: "Acme", Product: "Widget", Source: "nvd"})
	require.NoError(t, err)
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-9002", Vendor: "Beta", Product: "Panel", Source: "ghsa"})
	require.NoError(t, err)
	src, err := st.UpsertKBSource(ctx, domain.KBSource{
		CVEID: "CVE-2026-9001", Kind: "poc", URL: "https://example.com/poc", Title: "PoC", FetchedAt: now,
		LicenseNote: "MIT", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{
		CVEID: "CVE-2026-9001", SourceID: src.ID, Title: "Writeup", Summary: "summary", Language: "markdown",
		ExtractedStepsJSON: `["step"]`, CreatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{
		CVEID: "CVE-2026-9001", SourceID: src.ID, RepoURL: "https://example.com/repo", FileURL: "https://example.com/poc",
		Language: "python", LicenseNote: "MIT", Summary: "poc", CreatedAt: now,
	})
	require.NoError(t, err)
}

func seedStatsRuns(t *testing.T, st *store.Store, now time.Time) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-stats", Name: "Stats Engagement", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now,
	}))
	for i, status := range []domain.RunStatus{
		domain.RunQueued, domain.RunRunning, domain.RunCompleted, domain.RunCompleted, domain.RunFailed,
	} {
		require.NoError(t, st.CreateRun(ctx, domain.Run{
			ID: fmt.Sprintf("stats-run-%d", i), EngagementID: "eng-stats", Goal: "goal",
			Origin: domain.OriginAPI, Status: status, ModelRoutingJSON: "{}", CreatedAt: now,
		}))
	}
}

func TestStatsRoutesRequireAuth(t *testing.T) {
	ts, _, _, _, _ := newCuratorAPIEnv(t, nil)
	for _, path := range []string{"/api/v1/stats/usage", "/api/v1/stats/overview"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, path+": "+string(data))
		assert.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestStatsUsageLegacyCompatibility(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	ctx := context.Background()
	records := []domain.UsageRecord{
		{RunID: "run-1", AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "model-x",
			InputTokens: 100, OutputTokens: 20, TotalTokens: 120, CreatedAt: now.Add(-2 * time.Hour)},
		{RunID: "run-1", AgentRole: "supervisor", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "model-x",
			InputTokens: 30, OutputTokens: 10, TotalTokens: 40, CreatedAt: now.Add(-time.Hour)},
		{RunID: "run-2", AgentRole: "curator", ProviderProfileID: "p2", Protocol: domain.ProtocolOpenAIChat, Model: "model-y",
			InputTokens: 5, OutputTokens: 5, TotalTokens: 10, CreatedAt: now.Add(-30 * time.Minute)},
	}
	for _, r := range records {
		_, err := st.InsertUsage(ctx, r)
		require.NoError(t, err)
	}

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &raw))
	// Legacy response shape must stay exactly {"data": [...]}.
	require.Len(t, raw, 1)
	require.Contains(t, raw, "data")
	var payload struct {
		Data []domain.UsageAggregate `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &payload))
	require.Len(t, payload.Data, 3)
	require.Equal(t, "model-x", payload.Data[0].Model)
	require.Equal(t, "analyst", payload.Data[0].AgentRole)
	require.Equal(t, 120, payload.Data[0].TotalTokens)
	require.Equal(t, "supervisor", payload.Data[1].AgentRole)
	require.Equal(t, 40, payload.Data[1].TotalTokens)
	require.Equal(t, "model-y", payload.Data[2].Model)
	require.Equal(t, "curator", payload.Data[2].AgentRole)

	// Legacy row shape preserves the original seven JSON keys.
	var rows struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &rows))
	require.Len(t, rows.Data[0], 7)
	for _, key := range []string{"model", "provider_profile_id", "agent_role", "input_tokens", "output_tokens", "total_tokens", "requests"} {
		require.Contains(t, rows.Data[0], key)
	}

	// Existing filters still work, including the additive run_id filter.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?model=model-x&run_id=run-1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	payload.Data = nil
	require.NoError(t, json.Unmarshal(data, &payload))
	require.Len(t, payload.Data, 2)
	require.Equal(t, "analyst", payload.Data[0].AgentRole)
	require.Equal(t, "supervisor", payload.Data[1].AgentRole)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?agent_role=curator&provider_profile_id=p2", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	payload.Data = nil
	require.NoError(t, json.Unmarshal(data, &payload))
	require.Len(t, payload.Data, 1)
	require.Equal(t, 10, payload.Data[0].TotalTokens)

	since := now.Add(-time.Hour).Format(time.RFC3339)
	until := now.Format(time.RFC3339)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?since="+since+"&until="+until, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	payload.Data = nil
	require.NoError(t, json.Unmarshal(data, &payload))
	require.Len(t, payload.Data, 2)
	require.Equal(t, "supervisor", payload.Data[0].AgentRole)
	require.Equal(t, "curator", payload.Data[1].AgentRole)

	// Legacy empty result is [] (not null).
	emptyTS, _, _, emptyToken, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	resp, data = doJSON(t, http.MethodGet, emptyTS.URL+"/api/v1/stats/usage", emptyToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"data":[]`)

	// Invalid dates / reversed range are 400.
	for _, qs := range []string{
		"since=bad-date", "until=bad-date", "since=2026-12-18T12:00:00Z&until=2026-12-18T11:00:00Z",
		"run_id=bad%20id", "run_id=" + strings.Repeat("a", 129), "limit=-1", "offset=-1",
	} {
		resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?"+qs, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, qs+": "+string(data))
		assert.Equal(t, "bad_request", errorCode(t, data))
	}
}

func TestStatsUsageBreakdownGroupingFiltersAndPagination(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	seedStatsUsageFixture(t, st)

	// group_by=model includes totals and effective pagination defaults.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=model", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var breakdown struct {
		GroupBy string              `json:"group_by"`
		Data    []store.UsageBucket `json:"data"`
		Totals  store.UsageTotals   `json:"totals"`
		Limit   int                 `json:"limit"`
		Offset  int                 `json:"offset"`
	}
	require.NoError(t, json.Unmarshal(data, &breakdown))
	assert.Equal(t, "model", breakdown.GroupBy)
	assert.Equal(t, 100, breakdown.Limit)
	assert.Equal(t, 0, breakdown.Offset)
	require.Len(t, breakdown.Data, 3)
	assert.Equal(t, []string{"model-a", "model-b", "model-c"}, []string{breakdown.Data[0].Model, breakdown.Data[1].Model, breakdown.Data[2].Model})
	assert.EqualValues(t, 215, breakdown.Data[0].TotalTokens)
	assert.EqualValues(t, 4, breakdown.Data[0].Requests)
	assert.EqualValues(t, 1, breakdown.Data[0].EstimatedRequests)
	assert.EqualValues(t, 495, breakdown.Data[0].AvgLatencyMS)
	assert.EqualValues(t, 60, breakdown.Data[1].TotalTokens)
	assert.EqualValues(t, 50, breakdown.Data[2].TotalTokens)
	assert.EqualValues(t, 263, breakdown.Totals.InputTokens)
	assert.EqualValues(t, 62, breakdown.Totals.OutputTokens)
	assert.EqualValues(t, 16, breakdown.Totals.CacheReadTokens)
	assert.EqualValues(t, 8, breakdown.Totals.CacheWriteTokens)
	assert.EqualValues(t, 14, breakdown.Totals.ReasoningTokens)
	assert.EqualValues(t, 325, breakdown.Totals.TotalTokens)
	assert.EqualValues(t, 8, breakdown.Totals.Requests)
	assert.EqualValues(t, 3, breakdown.Totals.EstimatedRequests)
	assert.EqualValues(t, 3130, breakdown.Totals.LatencyMS)
	assert.EqualValues(t, 391, breakdown.Totals.AvgLatencyMS)
	assert.NotContains(t, string(data), "req-secret-supervisor")
	assert.NotContains(t, string(data), token)

	// group_by=provider.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=provider", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	require.Len(t, breakdown.Data, 3)
	assert.Equal(t, []string{"p1", "p2", "p3"}, []string{breakdown.Data[0].ProviderProfileID, breakdown.Data[1].ProviderProfileID, breakdown.Data[2].ProviderProfileID})
	for _, b := range breakdown.Data {
		assert.Empty(t, b.Model)
		assert.Empty(t, b.AgentRole)
	}

	// group_by=agent_role includes all roles (supervisor/planner/reporter/curator included).
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=agent_role", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	require.Len(t, breakdown.Data, 8)
	assert.Equal(t, []string{"supervisor", "planner", "analyst", "curator", "reporter", "recon", "exploit", "verifier"},
		[]string{breakdown.Data[0].AgentRole, breakdown.Data[1].AgentRole, breakdown.Data[2].AgentRole, breakdown.Data[3].AgentRole,
			breakdown.Data[4].AgentRole, breakdown.Data[5].AgentRole, breakdown.Data[6].AgentRole, breakdown.Data[7].AgentRole})
	assert.EqualValues(t, 120, breakdown.Data[0].TotalTokens)
	assert.EqualValues(t, 35, breakdown.Data[3].TotalTokens)
	assert.EqualValues(t, 25, breakdown.Data[4].TotalTokens)

	// group_by=run groups NULL run_id as empty key and omits it from JSON.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=run", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var runPayload struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &runPayload))
	require.Len(t, runPayload.Data, 3)
	assert.Equal(t, "run-1", runPayload.Data[0]["run_id"])
	assert.EqualValues(t, 230, runPayload.Data[0]["total_tokens"])
	assert.Equal(t, "run-2", runPayload.Data[1]["run_id"])
	assert.EqualValues(t, 60, runPayload.Data[1]["total_tokens"])
	_, hasRunID := runPayload.Data[2]["run_id"]
	assert.False(t, hasRunID)
	assert.EqualValues(t, 35, runPayload.Data[2]["total_tokens"])
	assert.EqualValues(t, 2, runPayload.Data[2]["requests"])

	// group_by=day uses UTC calendar days.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=day", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	require.Len(t, breakdown.Data, 2)
	assert.Equal(t, []string{"2026-12-18", "2026-12-17"}, []string{breakdown.Data[0].Day, breakdown.Data[1].Day})
	assert.EqualValues(t, 180, breakdown.Data[0].TotalTokens)
	assert.EqualValues(t, 145, breakdown.Data[1].TotalTokens)
	assert.EqualValues(t, 5, breakdown.Data[0].Requests)

	// Filters: run_id.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=model&run_id=run-1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	require.Len(t, breakdown.Data, 2)
	assert.Equal(t, "model-a", breakdown.Data[0].Model)
	assert.EqualValues(t, 180, breakdown.Data[0].TotalTokens)
	assert.Equal(t, "model-c", breakdown.Data[1].Model)
	assert.EqualValues(t, 50, breakdown.Data[1].TotalTokens)
	assert.EqualValues(t, 230, breakdown.Totals.TotalTokens)
	assert.EqualValues(t, 3, breakdown.Totals.Requests)
	assert.EqualValues(t, 2, breakdown.Totals.EstimatedRequests)

	// Filters: model + provider + run_id + role combination.
	resp, data = doJSON(t, http.MethodGet,
		ts.URL+"/api/v1/stats/usage?group_by=agent_role&model=model-b&provider_profile_id=p2&run_id=run-2", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	require.Len(t, breakdown.Data, 3)
	assert.Equal(t, []string{"curator", "recon", "exploit"}, []string{breakdown.Data[0].AgentRole, breakdown.Data[1].AgentRole, breakdown.Data[2].AgentRole})
	assert.EqualValues(t, 60, breakdown.Totals.TotalTokens)

	// Filters: since/until inclusive at an exact UTC boundary.
	resp, data = doJSON(t, http.MethodGet,
		ts.URL+"/api/v1/stats/usage?group_by=model&since=2026-12-18T00:00:00Z&until=2026-12-18T00:00:00Z", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	require.Len(t, breakdown.Data, 2)
	assert.Equal(t, "model-a", breakdown.Data[0].Model)
	assert.EqualValues(t, 85, breakdown.Data[0].TotalTokens)
	assert.Equal(t, "model-b", breakdown.Data[1].Model)
	assert.EqualValues(t, 35, breakdown.Data[1].TotalTokens)
	assert.EqualValues(t, 120, breakdown.Totals.TotalTokens)
	assert.EqualValues(t, 3, breakdown.Totals.Requests)

	// Pagination: limit/offset, cap 500, explicit 0 -> default 100.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=agent_role&limit=2&offset=2", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	assert.Equal(t, 2, breakdown.Limit)
	assert.Equal(t, 2, breakdown.Offset)
	require.Len(t, breakdown.Data, 2)
	assert.Equal(t, []string{"analyst", "curator"}, []string{breakdown.Data[0].AgentRole, breakdown.Data[1].AgentRole})
	// Totals always reflect the full filtered set, not just the page.
	assert.EqualValues(t, 325, breakdown.Totals.TotalTokens)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=model&limit=999", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	assert.Equal(t, 500, breakdown.Limit)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=model&limit=0", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	assert.Equal(t, 100, breakdown.Limit)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=model&offset=10", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"data":[]`)
	breakdown.Data = nil
	require.NoError(t, json.Unmarshal(data, &breakdown))
	assert.Empty(t, breakdown.Data)

	// Invalid query parameters -> 400 bad_request.
	badQueries := []string{
		"group_by=bogus",
		"group_by=MODEL",
		"group_by=provider_profile_id",
		"group_by=model&limit=abc",
		"group_by=model&limit=-1",
		"group_by=model&offset=abc",
		"group_by=model&offset=-2",
		"since=bad-date",
		"until=bad-date&group_by=model",
		"since=2026-12-18T12:00:00Z&until=2026-12-18T11:00:00Z&group_by=day",
		"run_id=" + strings.Repeat("a", 129),
		"run_id=bad%20id",
		"run_id=bad%00id",
	}
	for _, qs := range badQueries {
		resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?"+qs, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, qs+": "+string(data))
		assert.Equal(t, "bad_request", errorCode(t, data))
		assert.NotContains(t, string(data), "sql", qs)
	}
}

func TestStatsUsageEmptyBreakdown(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, _, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?group_by=day", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"data":[]`)
	var payload struct {
		GroupBy string              `json:"group_by"`
		Data    []store.UsageBucket `json:"data"`
		Totals  store.UsageTotals   `json:"totals"`
		Limit   int                 `json:"limit"`
		Offset  int                 `json:"offset"`
	}
	require.NoError(t, json.Unmarshal(data, &payload))
	assert.Equal(t, "day", payload.GroupBy)
	assert.NotNil(t, payload.Data)
	assert.Empty(t, payload.Data)
	assert.EqualValues(t, 0, payload.Totals.TotalTokens)
	assert.EqualValues(t, 0, payload.Totals.Requests)
	assert.Equal(t, 100, payload.Limit)
	assert.Equal(t, 0, payload.Offset)
}

func TestStatsOverview(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	seedStatsUsageFixture(t, st)
	seedStatsKB(t, st, now)
	seedStatsRuns(t, st, now)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/overview", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var overview struct {
		GeneratedAt string `json:"generated_at"`
		Usage       struct {
			Totals store.UsageTotals   `json:"totals"`
			ByRole []store.UsageBucket `json:"by_role"`
		} `json:"usage"`
		KB   kbStatsResponse `json:"kb"`
		Runs struct {
			Total    int64            `json:"total"`
			ByStatus map[string]int64 `json:"by_status"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(data, &overview))
	parsed, err := time.Parse(time.RFC3339, overview.GeneratedAt)
	require.NoError(t, err)
	assert.True(t, parsed.Equal(now))

	// Usage totals.
	assert.EqualValues(t, 263, overview.Usage.Totals.InputTokens)
	assert.EqualValues(t, 62, overview.Usage.Totals.OutputTokens)
	assert.EqualValues(t, 16, overview.Usage.Totals.CacheReadTokens)
	assert.EqualValues(t, 8, overview.Usage.Totals.CacheWriteTokens)
	assert.EqualValues(t, 14, overview.Usage.Totals.ReasoningTokens)
	assert.EqualValues(t, 325, overview.Usage.Totals.TotalTokens)
	assert.EqualValues(t, 8, overview.Usage.Totals.Requests)
	assert.EqualValues(t, 3, overview.Usage.Totals.EstimatedRequests)
	assert.EqualValues(t, 3130, overview.Usage.Totals.LatencyMS)
	assert.EqualValues(t, 391, overview.Usage.Totals.AvgLatencyMS)

	// Role breakdown includes every built-in role in canonical order.
	require.Len(t, overview.Usage.ByRole, 10)
	assert.Equal(t, []string{"supervisor", "planner", "recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst", "reporter", "curator"},
		[]string{overview.Usage.ByRole[0].AgentRole, overview.Usage.ByRole[1].AgentRole, overview.Usage.ByRole[2].AgentRole,
			overview.Usage.ByRole[3].AgentRole, overview.Usage.ByRole[4].AgentRole, overview.Usage.ByRole[5].AgentRole,
			overview.Usage.ByRole[6].AgentRole, overview.Usage.ByRole[7].AgentRole, overview.Usage.ByRole[8].AgentRole,
			overview.Usage.ByRole[9].AgentRole})
	roleTotals := map[string]int64{}
	for _, b := range overview.Usage.ByRole {
		roleTotals[b.AgentRole] = b.TotalTokens
	}
	assert.EqualValues(t, 120, roleTotals["supervisor"])
	assert.EqualValues(t, 60, roleTotals["planner"])
	assert.EqualValues(t, 15, roleTotals["recon"])
	assert.EqualValues(t, 50, roleTotals["analyst"])
	assert.EqualValues(t, 10, roleTotals["exploit"])
	assert.EqualValues(t, 10, roleTotals["verifier"])
	assert.EqualValues(t, 0, roleTotals["lab_replay"])
	assert.EqualValues(t, 0, roleTotals["rea_analyst"])
	assert.EqualValues(t, 25, roleTotals["reporter"])
	assert.EqualValues(t, 35, roleTotals["curator"])

	// KB dataset stats.
	assert.Equal(t, 4, overview.KB.Total)
	assert.Equal(t, 1, overview.KB.Ready)
	assert.Equal(t, 1, overview.KB.Pending)
	assert.Equal(t, 1, overview.KB.NeedsReview)
	assert.Equal(t, 1, overview.KB.Stale)
	assert.Equal(t, 1, overview.KB.KEV)
	assert.Equal(t, 1, overview.KB.HasPOC)
	assert.Equal(t, 1, overview.KB.HasWriteup)
	assert.Equal(t, 2, overview.KB.Products)
	assert.Equal(t, 1, overview.KB.Sources)
	assert.Equal(t, 1, overview.KB.Writeups)
	assert.Equal(t, 1, overview.KB.POCs)
	require.NotNil(t, overview.KB.LastUpdated)
	require.NotNil(t, overview.KB.LastCheckedAt)
	assert.True(t, overview.KB.LastUpdated.Equal(now.Add(-time.Hour)))
	assert.True(t, overview.KB.LastCheckedAt.Equal(now.Add(-30*time.Minute)))

	// Runs overview.
	assert.EqualValues(t, 5, overview.Runs.Total)
	assert.Equal(t, map[string]int64{"queued": 1, "running": 1, "completed": 2, "failed": 1}, overview.Runs.ByStatus)

	// Secrets and raw KB internals never appear.
	for _, leaked := range []string{"req-secret-supervisor", token, "sk-", "hash-9001", "tags_json"} {
		assert.NotContains(t, string(data), leaked)
	}
}

func TestStatsOverviewEmpty(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, _, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/overview", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"by_status":{}`)
	var overview struct {
		GeneratedAt string `json:"generated_at"`
		Usage       struct {
			Totals store.UsageTotals   `json:"totals"`
			ByRole []store.UsageBucket `json:"by_role"`
		} `json:"usage"`
		KB   kbStatsResponse `json:"kb"`
		Runs struct {
			Total    int64            `json:"total"`
			ByStatus map[string]int64 `json:"by_status"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(data, &overview))
	_, err := time.Parse(time.RFC3339, overview.GeneratedAt)
	require.NoError(t, err)
	assert.EqualValues(t, 0, overview.Usage.Totals.TotalTokens)
	assert.EqualValues(t, 0, overview.Usage.Totals.Requests)
	require.Len(t, overview.Usage.ByRole, 10)
	for _, b := range overview.Usage.ByRole {
		assert.NotEmpty(t, b.AgentRole)
		assert.EqualValues(t, 0, b.TotalTokens)
		assert.EqualValues(t, 0, b.Requests)
	}
	assert.Equal(t, 0, overview.KB.Total)
	assert.Equal(t, 0, overview.KB.Ready)
	assert.Equal(t, 0, overview.KB.HasPOC)
	assert.Nil(t, overview.KB.LastUpdated)
	assert.Nil(t, overview.KB.LastCheckedAt)
	assert.EqualValues(t, 0, overview.Runs.Total)
	require.NotNil(t, overview.Runs.ByStatus)
	assert.Empty(t, overview.Runs.ByStatus)
}

func TestStatsErrorsSanitized(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	_, err := st.DB().ExecContext(context.Background(), `DROP TABLE usage_records`)
	require.NoError(t, err)
	for _, path := range []string{
		"/api/v1/stats/usage",
		"/api/v1/stats/usage?group_by=model",
		"/api/v1/stats/overview",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode, path+": "+string(data))
		assert.Equal(t, "internal_error", errorCode(t, data))
		var envelope struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		require.NoError(t, json.Unmarshal(data, &envelope))
		assert.Equal(t, "internal server error", envelope.Error.Message)
		assert.NotContains(t, string(data), "usage_records")
		assert.NotContains(t, string(data), "SQL")
	}

	// KB failure on overview is also sanitized.
	ts2, st2, _, token2, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	_, err = st2.DB().ExecContext(context.Background(), `DROP TABLE kb_cves`)
	require.NoError(t, err)
	resp, data := doJSON(t, http.MethodGet, ts2.URL+"/api/v1/stats/overview", token2, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	assert.Equal(t, "internal_error", errorCode(t, data))
	assert.NotContains(t, string(data), "kb_cves")
}

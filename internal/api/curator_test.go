package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/engine"
	"rtresearch/internal/queue"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func newCuratorAPIEnv(t *testing.T, nowFn func() time.Time) (*httptest.Server, *store.Store, *artifacts.Store, string, *engine.Engine) {
	t.Helper()
	if nowFn == nil {
		fixed := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		nowFn = func() time.Time { return fixed }
	}
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	q := queue.NewSQLite(st.DB(), queue.WithClock(nowFn))
	eng := engine.New(engine.Config{Store: st, Queue: q, Now: nowFn, WorkerID: "rtd-test"})
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Engine: eng, Now: nowFn})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, art, token, eng
}

func upsertCuratorSettingsAPI(t *testing.T, st *store.Store, mutate func(*domain.CuratorSettings)) {
	t.Helper()
	settings := domain.CuratorSettings{
		Enabled:             true,
		IntervalMinutes:     60,
		InitialBackfillDays: 30,
		PendingRecheckDays:  30,
		MaxItemsPerRun:      100,
		TokenBudgetPerRun:   200000,
		ModelRoutingJSON:    "{}",
		EnabledSourcesJSON:  "[]",
	}
	if mutate != nil {
		mutate(&settings)
	}
	require.NoError(t, st.UpsertCuratorSettings(context.Background(), settings))
}

func TestCuratorRoutesRequireAuth(t *testing.T) {
	ts, _, _, _, _ := newCuratorAPIEnv(t, nil)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/cve-research/curator"},
		{http.MethodPut, "/api/v1/settings/cve-research/curator"},
		{http.MethodGet, "/api/v1/curator/status"},
		{http.MethodGet, "/api/v1/curator/runs"},
		{http.MethodGet, "/api/v1/curator/runs/some-id"},
		{http.MethodPost, "/api/v1/curator/run"},
		{http.MethodPost, "/api/v1/curator/pause"},
		{http.MethodPost, "/api/v1/curator/resume"},
		{http.MethodPost, "/api/v1/curator/stop"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestCuratorSettingsGetDefaultsAndUpdateValidationAudit(t *testing.T) {
	ts, st, _, token, _ := newCuratorAPIEnv(t, nil)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research/curator", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	settings := decodeObject(t, data)
	assert.Equal(t, false, settings["enabled"])
	assert.EqualValues(t, 360, settings["interval_minutes"])
	assert.EqualValues(t, 30, settings["initial_backfill_days"])
	assert.EqualValues(t, 30, settings["pending_recheck_days"])
	assert.EqualValues(t, 100, settings["max_items_per_run"])
	assert.EqualValues(t, 200000, settings["token_budget_per_run"])
	assert.Equal(t, map[string]any{}, settings["model_routing_json"])
	assert.Equal(t, map[string]any{}, settings["model_routing"])
	assert.Equal(t, []any{}, settings["enabled_sources"])
	assert.Equal(t, []any{}, settings["enabled_sources_json"])
	assert.Equal(t, false, settings["paused"])
	assert.Nil(t, settings["last_run_at"])

	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/curator", token, map[string]any{
		"enabled":               true,
		"interval_minutes":      60,
		"model_routing_json":    map[string]any{"curator": map[string]any{"provider_profile_id": "profile-p1", "model": "curator-model"}},
		"enabled_sources_json":  []string{"nvd", "github", "cisa_kev", "nvd"},
		"token_budget_per_run":  5000,
		"initial_backfill_days": 15,
		"pending_recheck_days":  7,
		"max_items_per_run":     25,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	assert.Equal(t, true, updated["enabled"])
	assert.EqualValues(t, 60, updated["interval_minutes"])
	assert.EqualValues(t, 15, updated["initial_backfill_days"])
	assert.EqualValues(t, 7, updated["pending_recheck_days"])
	assert.EqualValues(t, 25, updated["max_items_per_run"])
	assert.EqualValues(t, 5000, updated["token_budget_per_run"])
	routing := updated["model_routing_json"].(map[string]any)
	curatorEntry := routing["curator"].(map[string]any)
	assert.Equal(t, "profile-p1", curatorEntry["provider_profile_id"])
	assert.Equal(t, "curator-model", curatorEntry["model"])
	assert.Equal(t, updated["model_routing_json"], updated["model_routing"])
	assert.ElementsMatch(t, []any{"nvd", "ghsa", "kev"}, updated["enabled_sources_json"])
	assert.Equal(t, updated["enabled_sources_json"], updated["enabled_sources"])
	assert.Equal(t, "operator", updated["updated_by"])
	stored, err := st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.True(t, stored.Enabled)
	assert.Equal(t, `["nvd","ghsa","kev"]`, stored.EnabledSourcesJSON)
	assert.Contains(t, stored.ModelRoutingJSON, `"provider_profile_id":"profile-p1"`)

	// JSON-string form is accepted and partial update preserves other fields.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/curator", token, map[string]any{
		"model_routing": `{"curator":{"model":"model-2"}}`,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	partial := decodeObject(t, data)
	assert.Equal(t, true, partial["enabled"])
	assert.EqualValues(t, 60, partial["interval_minutes"])
	routing = partial["model_routing_json"].(map[string]any)
	assert.Equal(t, "model-2", routing["curator"].(map[string]any)["model"])

	// Validation failures return 400 and do not persist changes.
	badBodies := []map[string]any{
		{"bogus": 1},
		{"interval_minutes": 0},
		{"interval_minutes": 1441},
		{"initial_backfill_days": 0},
		{"initial_backfill_days": 366},
		{"pending_recheck_days": 0},
		{"pending_recheck_days": 366},
		{"max_items_per_run": 0},
		{"max_items_per_run": 501},
		{"token_budget_per_run": -1},
		{"model_routing_json": []string{"bad"}},
		{"model_routing_json": "not-json"},
		{"model_routing_json": map[string]any{"curator": map[string]any{"api_key": "sk-never-log"}}},
		{"model_routing_json": map[string]any{"curator": map[string]any{}}},
		{"model_routing_json": map[string]any{"": map[string]any{"model": "m"}}},
		{"model_routing_json": map[string]any{"curator": map[string]any{"model": "m"}}, "model_routing": map[string]any{"curator": map[string]any{"model": "m"}}},
		{"enabled_sources_json": []string{"unknown-source"}},
		{"enabled_sources_json": "nope"},
		{"enabled_sources_json": []string{"nvd"}, "enabled_sources": []string{"osv"}},
		{"paused": true},
		{"paused": false},
	}
	for _, body := range badBodies {
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/curator", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body %+v: %s", body, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		require.NotContains(t, string(data), "sk-never-log")
	}

	// Malformed JSON body.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/curator", token, "not-an-object")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// State remained at the last valid values.
	stored, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 60, stored.IntervalMinutes)
	assert.Equal(t, 25, stored.MaxItemsPerRun)
	assert.Equal(t, 5000, stored.TokenBudgetPerRun)
	assert.Contains(t, stored.ModelRoutingJSON, "model-2")

	// paused cannot be changed via settings PUT; pause/resume endpoints own it.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/curator", token, map[string]any{"paused": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	assert.Equal(t, "bad_request", errorCode(t, data))
	assert.Contains(t, string(data), "pause")
	stored, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.False(t, stored.Paused)

	// A settings edit must preserve concurrent engine LastRunAt updates and
	// paused state (only editable columns are written).
	lastRun := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.UpdateCuratorSettingsLastRun(context.Background(), lastRun))
	require.NoError(t, st.SetCuratorSettingsPaused(context.Background(), true, lastRun, "operator"))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/curator", token, map[string]any{"interval_minutes": 61})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated = decodeObject(t, data)
	assert.EqualValues(t, 61, updated["interval_minutes"])
	assert.Equal(t, true, updated["paused"])
	require.NotNil(t, updated["last_run_at"])
	stored, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, 61, stored.IntervalMinutes)
	assert.True(t, stored.Paused)
	assert.True(t, lastRun.Equal(stored.LastRunAt))
	require.NoError(t, st.SetCuratorSettingsPaused(context.Background(), false, lastRun, "operator"))

	events := eventsByKind(allEvents(t, st), curatorAuditSettingsUpdated)
	require.Len(t, events, 3)
	for _, ev := range events {
		assert.Equal(t, domain.EventActorOperator, ev.ActorType)
		assert.NotContains(t, ev.PayloadJSON, "sk-never-log")
		assert.NotContains(t, ev.PayloadJSON, "profile-p1")
	}
	var audit map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &audit))
	assert.Equal(t, []any{"curator"}, audit["model_routing_roles"])
	assert.Equal(t, true, audit["enabled"])
	assert.ElementsMatch(t, []any{"nvd", "ghsa", "kev"}, audit["enabled_sources"])
}

func TestCuratorManualRunStatusAndRuns(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, eng := newCuratorAPIEnv(t, func() time.Time { return now })
	upsertCuratorSettingsAPI(t, st, func(s *domain.CuratorSettings) {
		s.Enabled = false
	})
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	assert.Equal(t, "curator_disabled", errorCode(t, data))

	upsertCuratorSettingsAPI(t, st, func(s *domain.CuratorSettings) {
		s.Paused = true
	})
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	assert.Equal(t, "curator_paused", errorCode(t, data))

	upsertCuratorSettingsAPI(t, st, nil)
	// Validation.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, map[string]any{"max_items": 0})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, map[string]any{"max_items": 501})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, map[string]any{"trigger": "bogus"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, map[string]any{"bogus": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Empty body manual trigger.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	accepted := decodeObject(t, data)
	jobID, _ := accepted["job_id"].(string)
	require.NotEmpty(t, jobID)
	assert.Equal(t, "queued", accepted["status"])
	assert.Equal(t, "manual", accepted["trigger"])
	events := eventsByKind(allEvents(t, st), curatorAuditRunRequested)
	require.Len(t, events, 1)
	var audit map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &audit))
	assert.Equal(t, jobID, audit["job_id"])
	assert.Equal(t, "manual", audit["trigger"])

	// Active job blocks a second manual run.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, map[string]any{"trigger": "recheck", "max_items": 5})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	assert.Equal(t, "conflict", errorCode(t, data))

	// Complete queued job then request recheck with max_items.
	job, err := eng.Queue.Claim(context.Background(), "test-worker", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, jobID, job.ID)
	var payload engine.CVECurateJobPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	assert.Equal(t, "manual", payload.Trigger)
	require.NoError(t, eng.Queue.Complete(context.Background(), job.ID, "test-worker"))

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, map[string]any{"trigger": "recheck", "max_items": 5})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	accepted = decodeObject(t, data)
	jobID2 := accepted["job_id"].(string)
	require.NotEmpty(t, jobID2)
	require.NotEqual(t, jobID, jobID2)
	job2, err := eng.Queue.Claim(context.Background(), "test-worker", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job2)
	require.NoError(t, json.Unmarshal(job2.Payload, &payload))
	assert.Equal(t, "recheck", payload.Trigger)
	assert.Equal(t, 5, payload.MaxItems)
	require.NoError(t, eng.Queue.Complete(context.Background(), job2.ID, "test-worker"))

	// Running run blocks manual trigger.
	old := now.Add(-10 * 24 * time.Hour)
	_, err = st.CreateKBCurationRun(context.Background(), domain.KBCurationRun{
		ID: "run-running", Trigger: domain.KBCurationTriggerManual, Status: domain.KBCurationStatusRunning,
		StartedAt: now.Add(-3 * time.Hour), CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	// Paused run also blocks manual trigger.
	running, err := st.GetKBCurationRun(context.Background(), "run-running")
	require.NoError(t, err)
	running.Status = domain.KBCurationStatusPaused
	running.Error = "paused by operator"
	require.NoError(t, st.UpdateKBCurationRun(context.Background(), *running))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/run", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Mark the previously seeded run terminal so it does not shadow the
	// paused run seeded below, then seed KB entries and runs for status APIs.
	now = now.Add(time.Second)
	running.Status = domain.KBCurationStatusCompleted
	running.Error = ""
	running.EndedAt = now
	require.NoError(t, st.UpdateKBCurationRun(context.Background(), *running))
	old = now.Add(-40 * 24 * time.Hour)
	oldRunStarted := now.Add(-2 * time.Hour)
	_, err = st.UpsertKBCVE(context.Background(), domain.KBCVE{
		CVEID: "CVE-2026-0001", Title: "Ready CVE", Summary: "ready summary", Description: "ready description",
		Status: domain.KBStatusReady, HasPOC: true, HasWriteup: true, CVSSScore: 9.8, Severity: "CRITICAL",
		LastCheckedAt: now, UpdatedAt: now, CreatedAt: now, ContentHash: "ready-hash-api",
	})
	require.NoError(t, err)
	_, err = st.UpsertKBCVE(context.Background(), domain.KBCVE{
		CVEID: "CVE-2026-0002", Title: "Pending CVE", Summary: "pending summary", Description: "pending description",
		Status: domain.KBStatusPending, CVSSScore: 5.0, Severity: "MEDIUM",
		LastCheckedAt: old, UpdatedAt: old, CreatedAt: old, ContentHash: "pending-hash-api",
	})
	require.NoError(t, err)
	_, err = st.UpsertKBProduct(context.Background(), domain.KBProduct{
		CVEID: "CVE-2026-0001", Vendor: "Acme", Product: "Widget",
	})
	require.NoError(t, err)
	runCompleted := domain.KBCurationRun{
		ID: "run-completed", Trigger: domain.KBCurationTriggerScheduled, Status: domain.KBCurationStatusCompleted,
		CountersJSON: `{"discovered":2,"processed":2,"ready":1,"pending":1}`,
		UsageJSON:    `{"tokens":150,"extraction_attempts":2,"usage_record_ids":[1,2]}`,
		CursorJSON:   `{"nvd_published":{"watermark":"2026-12-18T00:00:00Z"}}`,
		Error:        "warning line\nsecond line",
		StartedAt:    now.Add(-time.Hour), EndedAt: now.Add(-30 * time.Minute),
	}
	_, err = st.CreateKBCurationRun(context.Background(), runCompleted)
	require.NoError(t, err)
	_, err = st.CreateKBCurationRun(context.Background(), domain.KBCurationRun{
		ID: "run-paused-status", Trigger: domain.KBCurationTriggerManual, Status: domain.KBCurationStatusPaused,
		Error: "token budget exceeded", StartedAt: oldRunStarted,
		CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)
	_, err = st.InsertUsage(context.Background(), domain.UsageRecord{
		AgentRole: "curator", ProviderProfileID: "p", Protocol: domain.ProtocolOpenAIChat, Model: "m",
		TotalTokens: 150, CreatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.InsertUsage(context.Background(), domain.UsageRecord{
		AgentRole: "curator", ProviderProfileID: "p", Protocol: domain.ProtocolOpenAIChat, Model: "m",
		TotalTokens: 50, CreatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.InsertUsage(context.Background(), domain.UsageRecord{
		AgentRole: "analyst", ProviderProfileID: "p", Protocol: domain.ProtocolOpenAIChat, Model: "m",
		TotalTokens: 999, CreatedAt: now,
	})
	require.NoError(t, err)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/status", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	status := decodeObject(t, data)
	assert.Equal(t, true, status["enabled"])
	assert.Equal(t, false, status["paused"])
	require.NotNil(t, status["settings"])
	counts := status["counts"].(map[string]any)
	assert.EqualValues(t, 2, counts["total"])
	assert.EqualValues(t, 1, counts["ready"])
	assert.EqualValues(t, 1, counts["pending"])
	assert.EqualValues(t, 0, counts["needs_review"])
	assert.EqualValues(t, 0, counts["stale"])
	assert.EqualValues(t, 1, counts["products"])
	lastRun := status["last_run"].(map[string]any)
	assert.Equal(t, "run-completed", lastRun["id"])
	assert.Equal(t, "completed", lastRun["status"])
	assert.NotContains(t, lastRun["error"].(string), "\n")
	lastCounters := lastRun["counters"].(map[string]any)
	assert.EqualValues(t, 2, lastCounters["discovered"])
	lastUsage := lastRun["usage"].(map[string]any)
	assert.EqualValues(t, 150, lastUsage["tokens"])
	pausedRun := status["paused_run"].(map[string]any)
	assert.Equal(t, "run-paused-status", pausedRun["id"])
	assert.Nil(t, status["active_job"])
	pendingList := status["pending_no_poc"].([]any)
	require.Len(t, pendingList, 1)
	pendingItem := pendingList[0].(map[string]any)
	assert.Equal(t, "CVE-2026-0002", pendingItem["cve_id"])
	assert.Equal(t, "Pending CVE", pendingItem["title"])
	assert.Equal(t, "MEDIUM", pendingItem["severity"])
	assert.Equal(t, true, pendingItem["recheck_due"])
	assert.NotEmpty(t, pendingItem["recheck_after"])
	assert.EqualValues(t, 200, status["tokens_total"])
	usageObj := status["usage"].(map[string]any)
	assert.EqualValues(t, 200, usageObj["tokens_total"])
	assert.EqualValues(t, 150, usageObj["last_run_tokens"])

	// Runs list + filtering + pagination + validation.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/runs?limit=1&status=paused", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list := decodeObject(t, data)
	rows := list["data"].([]any)
	require.Len(t, rows, 1)
	assert.Equal(t, "run-paused-status", rows[0].(map[string]any)["id"])
	assert.EqualValues(t, 1, list["total"])
	assert.EqualValues(t, 1, list["limit"])
	assert.EqualValues(t, 0, list["offset"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/runs?limit=1&offset=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, decodeObject(t, data)["data"].([]any), 1)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/runs?status=bogus", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/runs?limit=400", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/runs?limit=abc", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Run detail and 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/runs/run-completed", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detail := decodeObject(t, data)
	assert.Equal(t, "completed", detail["status"])
	assert.Equal(t, "scheduled", detail["trigger"])
	assert.NotContains(t, detail["error"].(string), "\n")
	assert.NotNil(t, detail["cursor"].(map[string]any)["nvd_published"])
	assert.EqualValues(t, 2, detail["usage"].(map[string]any)["extraction_attempts"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/runs/missing-run", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "not_found", errorCode(t, data))
}

func TestCuratorControlsPauseResumeStop(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, eng := newCuratorAPIEnv(t, func() time.Time { return now })
	upsertCuratorSettingsAPI(t, st, func(s *domain.CuratorSettings) {
		s.IntervalMinutes = 75
		s.MaxItemsPerRun = 42
	})
	oldLastRun := now.Add(-24 * time.Hour)
	require.NoError(t, st.UpdateCuratorSettingsLastRun(context.Background(), oldLastRun))
	_, err := st.CreateKBCurationRun(context.Background(), domain.KBCurationRun{
		ID: "run-controlled", Trigger: domain.KBCurationTriggerScheduled, Status: domain.KBCurationStatusRunning,
		StartedAt: now.Add(-time.Minute), CountersJSON: `{"processed":1}`, UsageJSON: `{"tokens":10}`, CursorJSON: "{}",
	})
	require.NoError(t, err)
	// Queue a scheduled job; pause must cancel queued jobs.
	jobID, err := eng.EnqueueCVECurate(context.Background(), engine.CVECurateJobPayload{Trigger: "scheduled"})
	require.NoError(t, err)
	require.NotEmpty(t, jobID)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/pause", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	pauseResp := decodeObject(t, data)
	assert.Equal(t, true, pauseResp["paused"])
	assert.Equal(t, "run-controlled", pauseResp["run_id"])
	assert.EqualValues(t, 1, pauseResp["canceled_jobs"])
	run := pauseResp["run"].(map[string]any)
	assert.Equal(t, "paused", run["status"])
	assert.Equal(t, "paused by operator", run["error"])
	assert.Equal(t, "0001-01-01T00:00:00Z", run["ended_at"])
	settings, err := st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.True(t, settings.Paused)
	assert.Equal(t, 75, settings.IntervalMinutes, "pause must not clobber settings")
	assert.Equal(t, 42, settings.MaxItemsPerRun, "pause must not clobber settings")
	assert.True(t, oldLastRun.Equal(settings.LastRunAt), "pause must not clobber last_run_at")
	storedRun, err := st.GetKBCurationRun(context.Background(), "run-controlled")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusPaused, storedRun.Status)
	assert.Equal(t, "paused by operator", storedRun.Error)
	assert.True(t, storedRun.EndedAt.IsZero())
	active, err := st.ListActiveJobsByKind(context.Background(), engine.JobKindCVECurate)
	require.NoError(t, err)
	assert.Empty(t, active)
	events := eventsByKind(allEvents(t, st), curatorAuditPaused)
	require.Len(t, events, 1)

	// Pause is idempotent.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/pause", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	pauseAgain := decodeObject(t, data)
	assert.Equal(t, "run-controlled", pauseAgain["run_id"])
	assert.EqualValues(t, 0, pauseAgain["canceled_jobs"])

	// Resume clears paused, enqueues a resume job for the paused run.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	resumeResp := decodeObject(t, data)
	assert.Equal(t, false, resumeResp["paused"])
	assert.Equal(t, "run-controlled", resumeResp["run_id"])
	resumeJobID := resumeResp["job_id"].(string)
	require.NotEmpty(t, resumeJobID)
	settings, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.False(t, settings.Paused)
	assert.Equal(t, 75, settings.IntervalMinutes, "resume must not clobber settings")
	assert.Equal(t, 42, settings.MaxItemsPerRun, "resume must not clobber settings")
	assert.True(t, oldLastRun.Equal(settings.LastRunAt), "resume must not clobber last_run_at")
	active, err = st.ListActiveJobsByKind(context.Background(), engine.JobKindCVECurate)
	require.NoError(t, err)
	require.Len(t, active, 1)
	var payload engine.CVECurateJobPayload
	require.NoError(t, json.Unmarshal(active[0].Payload, &payload))
	assert.Equal(t, "run-controlled", payload.RunID)
	assert.Equal(t, "manual", payload.Trigger)

	// Resume again with the same active job does not duplicate.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	resumeAgain := decodeObject(t, data)
	assert.Equal(t, resumeJobID, resumeAgain["job_id"])
	assert.Equal(t, true, resumeAgain["existing"])
	active, err = st.ListActiveJobsByKind(context.Background(), engine.JobKindCVECurate)
	require.NoError(t, err)
	require.Len(t, active, 1)
	// Resume conflict when a different job is active.
	_, err = st.CancelQueuedJobsByKind(context.Background(), engine.JobKindCVECurate, "test cleanup", now)
	require.NoError(t, err)
	otherJob, err := eng.EnqueueCVECurate(context.Background(), engine.CVECurateJobPayload{Trigger: "scheduled"})
	require.NoError(t, err)
	require.NotEmpty(t, otherJob)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	assert.Equal(t, "conflict", errorCode(t, data))
	// Cancel the active job via stop queued cleanup path: stop should also
	// cancel the queued job, stop the paused run, and clear settings paused.
	require.NoError(t, st.SetCuratorSettingsPaused(context.Background(), true, now, "operator"))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/stop", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stopResp := decodeObject(t, data)
	assert.Equal(t, true, stopResp["stopped"])
	assert.Equal(t, "run-controlled", stopResp["run_id"])
	assert.EqualValues(t, 1, stopResp["canceled_jobs"])
	storedRun, err = st.GetKBCurationRun(context.Background(), "run-controlled")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusStopped, storedRun.Status)
	assert.Equal(t, "stopped by operator", storedRun.Error)
	assert.Equal(t, now, storedRun.EndedAt)
	settings, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.Equal(t, now, settings.LastRunAt)
	assert.False(t, settings.Paused, "stop must clear settings paused")
	active, err = st.ListActiveJobsByKind(context.Background(), engine.JobKindCVECurate)
	require.NoError(t, err)
	assert.Empty(t, active)
	// Stop is idempotent and never clobbers terminal/completed runs.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/stop", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stopAgain := decodeObject(t, data)
	assert.Equal(t, false, stopAgain["stopped"])
	assert.Equal(t, "", stopAgain["run_id"])
	_, err = st.CreateKBCurationRun(context.Background(), domain.KBCurationRun{
		ID: "run-done", Trigger: domain.KBCurationTriggerScheduled, Status: domain.KBCurationStatusCompleted,
		StartedAt: now.Add(-time.Hour), EndedAt: now.Add(-time.Hour),
	})
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/stop", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	done, err := st.GetKBCurationRun(context.Background(), "run-done")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusCompleted, done.Status)

	// Resume with no paused run just clears the paused flag.
	upsertCuratorSettingsAPI(t, st, func(s *domain.CuratorSettings) { s.Paused = true })
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	idle := decodeObject(t, data)
	assert.Equal(t, false, idle["paused"])
	assert.Equal(t, "resumed", idle["status"])
	assert.Equal(t, "", idle["run_id"])
	assert.Equal(t, "", idle["job_id"])
	settings, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.False(t, settings.Paused)
	events = eventsByKind(allEvents(t, st), curatorAuditResumed)
	require.Len(t, events, 3)
	events = eventsByKind(allEvents(t, st), curatorAuditStopped)
	require.Len(t, events, 3)
}

func TestCuratorStatusPendingNoPOCCountMatchesList(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	upsertCuratorSettingsAPI(t, st, nil)
	old := now.Add(-40 * 24 * time.Hour)
	for _, tc := range []struct {
		cveID  string
		status domain.KBStatus
		hasPOC bool
		hash   string
	}{
		{"CVE-2026-0101", domain.KBStatusPending, false, "pending-nopoc"},
		{"CVE-2026-0102", domain.KBStatusPending, true, "pending-poc"},
		{"CVE-2026-0103", domain.KBStatusReady, false, "ready-nopoc"},
	} {
		_, err := st.UpsertKBCVE(context.Background(), domain.KBCVE{
			CVEID: tc.cveID, Title: tc.cveID, Summary: "summary", Description: "description",
			Status: tc.status, HasPOC: tc.hasPOC, ContentHash: tc.hash,
			LastCheckedAt: old, UpdatedAt: old, CreatedAt: old,
		})
		require.NoError(t, err)
	}
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/curator/status", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	status := decodeObject(t, data)
	counts := status["counts"].(map[string]any)
	assert.EqualValues(t, 2, counts["pending"])
	list := status["pending_no_poc"].([]any)
	require.Len(t, list, 1)
	assert.Equal(t, "CVE-2026-0101", list[0].(map[string]any)["cve_id"])
	assert.EqualValues(t, 1, status["pending_no_poc_count"])
}

type failingCuratorEnqueuer struct {
	*engine.Engine
	err error
}

func (f *failingCuratorEnqueuer) EnqueueCVECurate(ctx context.Context, payload engine.CVECurateJobPayload) (string, error) {
	return "", f.err
}

func TestCuratorResumeEnqueueFailureKeepsPausedAndPreservesSettings(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return now }}
	q := queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return now }))
	realEng := engine.New(engine.Config{Store: st, Queue: q, Now: func() time.Time { return now }, WorkerID: "rtd-test"})
	failing := &failingCuratorEnqueuer{Engine: realEng, err: errors.New("queue down")}
	ts := httptest.NewServer(New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Engine: failing,
		Now: func() time.Time { return now },
	}).Handler())
	t.Cleanup(ts.Close)

	upsertCuratorSettingsAPI(t, st, func(s *domain.CuratorSettings) {
		s.Paused = true
		s.IntervalMinutes = 75
		s.MaxItemsPerRun = 42
	})
	oldLastRun := now.Add(-2 * time.Hour)
	require.NoError(t, st.UpdateCuratorSettingsLastRun(context.Background(), oldLastRun))
	_, err = st.CreateKBCurationRun(context.Background(), domain.KBCurationRun{
		ID: "run-resume-fail", Trigger: domain.KBCurationTriggerManual, Status: domain.KBCurationStatusPaused,
		Error: "paused by operator", StartedAt: now.Add(-time.Hour),
		CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	assert.Equal(t, "internal_error", errorCode(t, data))
	settings, err := st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.True(t, settings.Paused, "failed enqueue must keep paused=true")
	assert.Equal(t, 75, settings.IntervalMinutes)
	assert.Equal(t, 42, settings.MaxItemsPerRun)
	assert.True(t, oldLastRun.Equal(settings.LastRunAt))
	assert.Empty(t, eventsByKind(allEvents(t, st), curatorAuditResumed))

	// Missing engine returns 503 and also leaves settings paused.
	tsNoEngine := httptest.NewServer(New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art,
		Now: func() time.Time { return now },
	}).Handler())
	t.Cleanup(tsNoEngine.Close)
	resp, data = doJSON(t, http.MethodPost, tsNoEngine.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	assert.Equal(t, "unavailable", errorCode(t, data))
	settings, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.True(t, settings.Paused, "503 resume must keep paused=true")
	assert.Empty(t, eventsByKind(allEvents(t, st), curatorAuditResumed))
}

type raceCurateRunner struct {
	st        *store.Store
	now       time.Time
	sawPaused bool
}

func (r *raceCurateRunner) Run(ctx context.Context, runID, trigger string) (domain.KBCurationRun, error) {
	settings, err := r.st.GetCuratorSettings(ctx)
	if err != nil {
		return domain.KBCurationRun{}, err
	}
	r.sawPaused = settings.Paused
	run, err := r.st.GetKBCurationRun(ctx, runID)
	if err != nil {
		return domain.KBCurationRun{}, err
	}
	if settings.Paused {
		run.Status = domain.KBCurationStatusPaused
		run.Error = "curator paused"
		run.EndedAt = time.Time{}
	} else {
		run.Status = domain.KBCurationStatusCompleted
		run.Error = ""
		run.EndedAt = r.now
	}
	if err := r.st.UpdateKBCurationRun(ctx, *run); err != nil {
		return domain.KBCurationRun{}, err
	}
	return *run, nil
}

// racingCuratorEnqueuer claims and executes the just-enqueued job immediately,
// simulating a worker that races the API call right after enqueue returns.
type racingCuratorEnqueuer struct {
	*engine.Engine
	q *queue.SQLiteQueue
}

func (r *racingCuratorEnqueuer) EnqueueCVECurate(ctx context.Context, payload engine.CVECurateJobPayload) (string, error) {
	id, err := r.Engine.EnqueueCVECurate(ctx, payload)
	if err != nil {
		return "", err
	}
	job, err := r.q.Claim(ctx, "race-worker", 30*time.Second)
	if err != nil {
		return "", err
	}
	if job == nil {
		return "", errors.New("expected a claimable curator job")
	}
	if err := r.Engine.HandleJob(ctx, *job); err != nil {
		_ = r.q.Fail(ctx, job.ID, "race-worker", err.Error())
		return id, err
	}
	if err := r.q.Complete(ctx, job.ID, "race-worker"); err != nil {
		return id, err
	}
	return id, nil
}

func TestCuratorResumeClearsPausedBeforeEnqueueSoWorkerDoesNotSelfPause(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return now }}
	q := queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return now }))
	runner := &raceCurateRunner{st: st, now: now}
	realEng := engine.New(engine.Config{
		Store: st, Queue: q, Now: func() time.Time { return now }, WorkerID: "rtd-test", Curator: runner,
	})
	enq := &racingCuratorEnqueuer{Engine: realEng, q: q}
	ts := httptest.NewServer(New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Engine: enq,
		Now: func() time.Time { return now },
	}).Handler())
	t.Cleanup(ts.Close)

	upsertCuratorSettingsAPI(t, st, func(s *domain.CuratorSettings) {
		s.Paused = true
	})
	_, err = st.CreateKBCurationRun(context.Background(), domain.KBCurationRun{
		ID: "run-resume-race", Trigger: domain.KBCurationTriggerManual, Status: domain.KBCurationStatusPaused,
		Error: "paused by operator", StartedAt: now.Add(-time.Hour),
		CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	assert.False(t, runner.sawPaused, "worker must observe paused=false immediately after enqueue")
	settings, err := st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.False(t, settings.Paused)
	run, err := st.GetKBCurationRun(context.Background(), "run-resume-race")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	assert.Empty(t, run.Error)
	assert.Equal(t, now, run.EndedAt)
	active, err := st.ListActiveJobsByKind(context.Background(), engine.JobKindCVECurate)
	require.NoError(t, err)
	assert.Empty(t, active)
	events := eventsByKind(allEvents(t, st), curatorAuditResumed)
	require.Len(t, events, 1)
}

func TestCuratorResumeSettingsWriteFailureDoesNotEnqueue(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts, st, _, token, _ := newCuratorAPIEnv(t, func() time.Time { return now })
	upsertCuratorSettingsAPI(t, st, func(s *domain.CuratorSettings) {
		s.Paused = true
		s.IntervalMinutes = 75
		s.MaxItemsPerRun = 42
	})
	oldLastRun := now.Add(-2 * time.Hour)
	require.NoError(t, st.UpdateCuratorSettingsLastRun(context.Background(), oldLastRun))
	_, err := st.CreateKBCurationRun(context.Background(), domain.KBCurationRun{
		ID: "run-resume-writefail", Trigger: domain.KBCurationTriggerManual, Status: domain.KBCurationStatusPaused,
		Error: "paused by operator", StartedAt: now.Add(-time.Hour),
		CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)
	_, err = st.DB().ExecContext(context.Background(), `CREATE TRIGGER block_curator_unpause
		BEFORE UPDATE OF paused ON curator_settings
		WHEN NEW.paused = 0
		BEGIN SELECT RAISE(ABORT, 'unpause blocked'); END`)
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	assert.Equal(t, "internal_error", errorCode(t, data))
	settings, err := st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.True(t, settings.Paused, "settings write failure must leave paused=true")
	assert.Equal(t, 75, settings.IntervalMinutes)
	assert.Equal(t, 42, settings.MaxItemsPerRun)
	assert.True(t, oldLastRun.Equal(settings.LastRunAt))
	active, err := st.ListActiveJobsByKind(context.Background(), engine.JobKindCVECurate)
	require.NoError(t, err)
	assert.Empty(t, active, "settings write failure must not enqueue a job")
	assert.Empty(t, eventsByKind(allEvents(t, st), curatorAuditResumed))

	// Retrying once the settings write succeeds resumes normally.
	_, err = st.DB().ExecContext(context.Background(), `DROP TRIGGER block_curator_unpause`)
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/curator/resume", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	settings, err = st.GetCuratorSettings(context.Background())
	require.NoError(t, err)
	assert.False(t, settings.Paused)
	active, err = st.ListActiveJobsByKind(context.Background(), engine.JobKindCVECurate)
	require.NoError(t, err)
	assert.Len(t, active, 1)
}

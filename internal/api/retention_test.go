package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/store"
)

func retentionPolicyBody(mutate func(map[string]any)) map[string]any {
	body := map[string]any{
		"artifacts_orphan_days": 30,
		"backup_keep_count":     7,
		"backup_max_age_days":   30,
		"logs_max_age_days":     30,
		"kb_pending_days":       0,
		"report_days":           0,
		"schedule_enabled":      true,
	}
	if mutate != nil {
		mutate(body)
	}
	return body
}

func TestRetentionSettingsAPIAuthValidationDefaultsAndAudit(t *testing.T) {
	env := newV4TestEnv(t)

	resp, _ := env.doToken("", http.MethodGet, "/api/v1/settings/retention", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp, _ = env.doToken("", http.MethodPut, "/api/v1/settings/retention", retentionPolicyBody(nil))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	resp, data := env.do(http.MethodGet, "/api/v1/settings/retention", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := mustJSONBody(t, data)
	require.EqualValues(t, 30, body["artifacts_orphan_days"])
	require.EqualValues(t, 7, body["backup_keep_count"])
	require.EqualValues(t, 30, body["backup_max_age_days"])
	require.EqualValues(t, 30, body["logs_max_age_days"])
	require.EqualValues(t, 0, body["kb_pending_days"])
	require.EqualValues(t, 0, body["report_days"])
	require.Equal(t, true, body["schedule_enabled"])
	require.Equal(t, "default", body["updated_by"])
	require.Contains(t, body, "updated_at")
	require.Contains(t, body, "last_run")
	require.Nil(t, body["last_run"])

	secret := "RETENTION_API_SECRET_SENTINEL_123"
	invalidBodies := []string{
		`{"report_days":5}`,
		`{}`,
		`null`,
		`[]`,
		`{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"unknown":"` + secret + `"}`,
		`{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"updated_at":"2026-01-01T00:00:00Z"}`,
		`{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"updated_by":"` + secret + `"}`,
		`{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"last_run":null}`,
		`{"artifacts_orphan_days":-1,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true}`,
		`{"artifacts_orphan_days":3651,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true}`,
		`{"artifacts_orphan_days":30,"backup_keep_count":101,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true}`,
		`{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":"yes"}`,
	}
	for _, raw := range invalidBodies {
		req, err := http.NewRequest(http.MethodPut, env.ts.URL+"/api/v1/settings/retention", bytes.NewBufferString(raw))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+env.token)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		_ = r.Body.Close()
		require.Equal(t, http.StatusBadRequest, r.StatusCode, "body %s response %s", raw, buf.String())
		require.NotContains(t, buf.String(), secret)
	}
	require.Empty(t, env.auditEvents("retention_settings_updated"), "invalid updates must not audit or mutate")

	valid := retentionPolicyBody(func(m map[string]any) {
		m["backup_keep_count"] = 4
		m["report_days"] = 14
		m["schedule_enabled"] = false
	})
	resp, data = env.do(http.MethodPut, "/api/v1/settings/retention", valid)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := mustJSONBody(t, data)
	require.EqualValues(t, 4, updated["backup_keep_count"])
	require.EqualValues(t, 14, updated["report_days"])
	require.Equal(t, false, updated["schedule_enabled"])
	require.Equal(t, "operator", updated["updated_by"])
	require.NotEmpty(t, updated["updated_at"])
	require.Nil(t, updated["last_run"])
	require.NotContains(t, string(data), secret)

	events := env.auditEvents("retention_settings_updated")
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.ElementsMatch(t, []any{"backup_keep_count", "report_days", "schedule_enabled"}, payload["changed_fields"])
	require.NotContains(t, events[0].PayloadJSON, secret)
	require.NotContains(t, events[0].PayloadJSON, env.dir)

	// Stored under generic settings key.
	raw, err := env.st.GetSetting(env.ctx, store.RetentionPolicySettingKey)
	require.NoError(t, err)
	require.Contains(t, raw, `"report_days":14`)

	resp, data = env.do(http.MethodGet, "/api/v1/settings/retention", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := mustJSONBody(t, data)
	require.EqualValues(t, 4, got["backup_keep_count"])
	require.EqualValues(t, 14, got["report_days"])
	require.Equal(t, false, got["schedule_enabled"])

	// last_run is serialized (raw JSON null before first run; sanitized
	// summary afterward).
	reportJSON := `{"dry_run":true,"artifacts_rows_deleted":2,"artifact_files_deleted":1,"artifact_bytes_deleted":10,"orphan_files_deleted":0,"orphan_bytes_deleted":0,"dataset_blob_files_deleted":0,"dataset_blob_bytes_deleted":0,"backups_deleted":0,"backups_kept":3,"logs_deleted":0,"kb_entries_deleted":0,"report_items_deleted":0,"skipped_referenced":1,"errors":0,"started_at":"2026-12-20T12:00:00Z","finished_at":"2026-12-20T12:00:01Z"}`
	require.NoError(t, env.st.PutRetentionLastRun(env.ctx, reportJSON, time.Date(2026, 12, 20, 12, 0, 1, 0, time.UTC)))
	resp, data = env.do(http.MethodGet, "/api/v1/settings/retention", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got = mustJSONBody(t, data)
	lastRun, ok := got["last_run"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, lastRun["dry_run"])
	require.EqualValues(t, 2, lastRun["artifacts_rows_deleted"])
	require.NotContains(t, string(data), env.dir)
}

func TestRetentionRunAPIAuthEnqueueCoalesceValidationAndAudit(t *testing.T) {
	// Unwired enqueuer fails closed 503.
	envNo := newV4TestEnv(t)
	resp, data := envNo.do(http.MethodPost, "/api/v1/retention/run", map[string]any{})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))

	env := newV4TestEnvWithMutate(t, func(deps *Deps) {
		deps.RetentionEnqueuer = deps.Engine.(*engine.Engine)
	})
	resp, _ = env.doToken("", http.MethodPost, "/api/v1/retention/run", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	resp, data = env.do(http.MethodPost, "/api/v1/retention/run", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	first := mustJSONBody(t, data)
	require.Equal(t, "queued", first["status"])
	require.Equal(t, false, first["dry_run"])
	jobID, ok := first["job_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, jobID)
	require.Equal(t, 1, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))

	resp, data = env.do(http.MethodPost, "/api/v1/retention/run", map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	second := mustJSONBody(t, data)
	require.Equal(t, jobID, second["job_id"])
	require.Equal(t, false, second["dry_run"])
	require.Equal(t, 1, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))

	resp, data = env.do(http.MethodPost, "/api/v1/retention/run", map[string]any{"dry_run": false})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, jobID, mustJSONBody(t, data)["job_id"])
	require.Equal(t, 1, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))

	resp, data = env.do(http.MethodPost, "/api/v1/retention/run", map[string]any{"dry_run": true})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	dry := mustJSONBody(t, data)
	require.Equal(t, true, dry["dry_run"])
	require.NotEqual(t, jobID, dry["job_id"])
	require.Equal(t, 2, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))
	dryID := dry["job_id"].(string)

	resp, data = env.do(http.MethodPost, "/api/v1/retention/run", map[string]any{"dry_run": true})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, dryID, mustJSONBody(t, data)["job_id"])
	require.Equal(t, 2, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))

	for _, raw := range []string{
		`{"dry_run":"yes"}`,
		`{"dry_run":null}`,
		`{"dry_run":0}`,
		`{"dry_run":true,"unknown":1}`,
		`{"dry_run":true}{}`,
		`null`,
		`[]`,
	} {
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/retention/run", bytes.NewBufferString(raw))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+env.token)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		_ = r.Body.Close()
		require.Equal(t, http.StatusBadRequest, r.StatusCode, "body %s response %s", raw, buf.String())
	}
	require.Equal(t, 2, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))

	events := env.auditEvents("retention_run_requested")
	require.GreaterOrEqual(t, len(events), 4)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, env.dir)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.NotEmpty(t, payload["job_id"])
		_, ok := payload["dry_run"]
		require.True(t, ok)
	}
}

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	pmetrics "pwnix/internal/metrics"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

var metricsAPIFixedNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func metricsAPITime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

type metricsAPIEnv struct {
	ts    *httptest.Server
	st    *store.Store
	token string
	dir   string
	svc   *pmetrics.Service
}

func newMetricsAPIEnv(t *testing.T) *metricsAPIEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{21}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	svc := &pmetrics.Service{
		Store: st, DataDir: dir,
		LogDir: filepath.Join(dir, "logs"), BackupDir: filepath.Join(dir, "backups"),
		ArtifactsDir: filepath.Join(dir, "artifacts"), DatasetDir: filepath.Join(dir, "datasets"),
		Now: func() time.Time { return metricsAPIFixedNow }, VerifyCacheTTL: 15 * time.Second,
	}
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Metrics: svc,
		Now: func() time.Time { return metricsAPIFixedNow },
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &metricsAPIEnv{ts: ts, st: st, token: token, dir: dir, svc: svc}
}

func (e *metricsAPIEnv) request(t *testing.T, method, rawURL, token string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, err = buf.ReadFrom(resp.Body)
	require.NoError(t, err)
	return resp, buf.Bytes()
}

func TestOperationalMetricsAPIAuthAndStrictQueryRejection(t *testing.T) {
	env := newMetricsAPIEnv(t)
	base := env.ts.URL + "/api/v1/metrics/operational"

	// Missing token.
	resp, data := env.request(t, http.MethodGet, base, "")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
	require.NotContains(t, string(data), env.token)
	require.NotContains(t, string(data), env.dir)

	// Wrong token (sentinel must not be echoed).
	const wrong = "WRONG_TOKEN_SENTINEL_0123456789"
	resp, data = env.request(t, http.MethodGet, base, wrong)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
	require.NotContains(t, string(data), wrong)
	require.NotContains(t, string(data), env.token)

	// No query params returns 200; an empty raw query also counts as no params.
	resp, data = env.request(t, http.MethodGet, base, env.token)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.request(t, http.MethodGet, base+"?", env.token)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Any non-empty raw query string is rejected, including duplicates.
	for _, rawQuery := range []string{"foo=bar", "limit=1", "foo=bar&foo=baz", "limit=1&limit=2", "a=1&b=2"} {
		resp, data := env.request(t, http.MethodGet, base+"?"+rawQuery, env.token)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, rawQuery+": "+string(data))
		var body struct {
			Error string `json:"error"`
		}
		require.NoError(t, json.Unmarshal(data, &body), string(data))
		require.Equal(t, "unknown query parameter", body.Error)
		require.NotContains(t, string(data), env.dir)
		require.NotContains(t, string(data), env.token)
		require.NotContains(t, string(data), rawQuery)
	}
}

func TestOperationalMetricsAPIResponseShapeSeededCountsAndNoSecrets(t *testing.T) {
	env := newMetricsAPIEnv(t)
	ctx := context.Background()
	now := metricsAPIFixedNow

	const (
		workerSentinel    = "WORKER_ID_API_SENTINEL"
		cloudNameSentinel = "CLOUD_ACCOUNT_NAME_API_SENTINEL"
		providerSentinel  = "PROVIDER_KEY_API_SENTINEL"
		telegramSentinel  = "TELEGRAM_TOKEN_API_SENTINEL"
		logSentinel       = "LOG_CONTENT_API_SENTINEL"
		artifactSentinel  = "ARTIFACT_CONTENT_API_SENTINEL"
		eventSentinel     = "EVENT_PAYLOAD_API_SENTINEL"
		cloudSecretSent   = "CLOUD_SECRET_API_SENTINEL"
		blobSentinel      = "DATASET_BLOB_API_SENTINEL"
	)
	t.Setenv("PWNIX_PROVIDER_KEY_API", providerSentinel)

	logDir := filepath.Join(env.dir, "logs")
	artifactsDir := filepath.Join(env.dir, "artifacts")
	backupDir := filepath.Join(env.dir, "backups")
	objectsDir := filepath.Join(env.dir, "datasets", "objects")
	for _, d := range []string{logDir, artifactsDir, backupDir, objectsDir} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "rtd.jsonl"), []byte(logSentinel+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(artifactsDir, strings.Repeat("1", 64)), []byte(artifactSentinel), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(backupDir, "rt-backup-20261220T120000Z.rtbak"), []byte("BACKUP_API_SENTINEL"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(objectsDir, strings.Repeat("2", 64)), []byte(blobSentinel), 0o600))

	require.NoError(t, env.st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-api-metrics", Name: cloudNameSentinel, Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	_, err := env.st.DB().ExecContext(ctx, `INSERT INTO runs (id, engagement_id, goal, origin, status, pause_requested, stop_requested, checkpoint_id, budget_tokens, model_routing, error, created_at, started_at, ended_at, execution_owner, execution_lease_expires_at)
		VALUES ('run-api-1', 'eng-api-metrics', 'goal', 'api', 'queued', 0, 0, '', 0, '{}', '', ?, '', '', '', '')`, metricsAPITime(now.Add(-time.Hour)))
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, lease_owner, lease_expires_at, created_at, updated_at)
		VALUES ('job-api-1', 'run', X'7B7D', 'leased', ?, ?, ?, ?, ?)`,
		metricsAPITime(now), workerSentinel, metricsAPITime(now.Add(time.Hour)), metricsAPITime(now), metricsAPITime(now))
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(ctx, `INSERT INTO approvals (id, run_id, node_id, tool_invocation_id, description, risk, proposed_action_json, invocation_hash, status, reason, requested_at, expires_at, decided_at)
		VALUES ('app-api-1', '', '', '', '', '', '{}', '', 'pending', '', ?, ?, '')`,
		metricsAPITime(now), metricsAPITime(now.Add(time.Minute)))
	require.NoError(t, err)
	_, err = env.st.InsertUsage(ctx, domain.UsageRecord{
		AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat,
		Model: "m1", InputTokens: 10, OutputTokens: 5, TotalTokens: 15, CreatedAt: now,
	})
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(ctx, `INSERT INTO provider_profiles (id, name, protocol, base_url, api_key_encrypted, status, created_at, updated_at)
		VALUES ('prov-api', 'prov', 'openai_chat', 'https://example.invalid', ?, 'active', ?, ?)`,
		[]byte(providerSentinel), metricsAPITime(now), metricsAPITime(now))
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(ctx, `INSERT INTO notification_channels (id, name, bot_token_encrypted, enabled, created_at, updated_at)
		VALUES ('ch-api', 'Ops', ?, 1, ?, ?)`, []byte(telegramSentinel), metricsAPITime(now), metricsAPITime(now))
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(ctx, `INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, display_name, enabled, created_at, updated_at)
		VALUES ('acct-api', 'eng-api-metrics', 'aws', '111111111111', ?, 1, ?, ?)`,
		cloudNameSentinel, metricsAPITime(now), metricsAPITime(now))
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(ctx, `INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, status, created_at, updated_at)
		VALUES ('cred-api', 'eng-api-metrics', 'acct-api', 'aws', 'access_key', ?, 'active', ?, ?)`,
		[]byte(cloudSecretSent), metricsAPITime(now), metricsAPITime(now))
	require.NoError(t, err)
	_, err = env.st.AppendEvent(ctx, domain.Event{
		Ts: now, Kind: "tool_denied", ActorType: domain.EventActorSystem,
		ActorID: "test", PayloadJSON: `{"secret":"` + eventSentinel + `"}`,
	})
	require.NoError(t, err)
	_, err = env.st.AppendEvent(ctx, domain.Event{
		Ts: now.Add(time.Second), Kind: "report_rendered", ActorType: domain.EventActorSystem,
		ActorID: "test", PayloadJSON: `{}`,
	})
	require.NoError(t, err)

	resp, data := env.request(t, http.MethodGet, env.ts.URL+"/api/v1/metrics/operational", env.token)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var body map[string]any
	require.NoError(t, json.Unmarshal(data, &body))
	for _, key := range []string{
		"generated_at", "runs", "jobs", "workers", "approvals", "usage", "kb", "curator",
		"reports", "research", "capture", "notifications", "l3", "cloud_lab", "events",
		"security", "storage",
	} {
		require.Contains(t, body, key)
	}
	runs := body["runs"].(map[string]any)
	require.EqualValues(t, 1, runs["total"])
	require.EqualValues(t, 1, runs["active"])
	jobs := body["jobs"].(map[string]any)
	require.EqualValues(t, 1, jobs["leased"])
	workers := body["workers"].(map[string]any)
	require.EqualValues(t, 1, workers["active_lease_owners"])
	require.EqualValues(t, 0, workers["expired_leases"])
	approvals := body["approvals"].(map[string]any)
	require.EqualValues(t, 1, approvals["pending"])
	require.EqualValues(t, 1, approvals["expiring_soon"])
	usage := body["usage"].(map[string]any)
	today := usage["today"].(map[string]any)
	require.EqualValues(t, 10, today["input_tokens"])
	require.EqualValues(t, 15, today["total_tokens"])
	events := body["events"].(map[string]any)
	require.EqualValues(t, 2, events["total"])
	require.EqualValues(t, 2, events["last_seq"])
	require.Equal(t, true, events["chain_ok"])
	require.Equal(t, "", events["chain_error"])
	security := body["security"].(map[string]any)
	require.EqualValues(t, 1, security["tool_denials"])
	require.EqualValues(t, 1, security["report_events"])
	storage := body["storage"].(map[string]any)
	require.EqualValues(t, 1, storage["artifacts_files"])
	require.EqualValues(t, 1, storage["backups_files"])
	require.EqualValues(t, 1, storage["dataset_blobs_files"])
	require.EqualValues(t, len(logSentinel)+1, storage["logs_bytes"])
	require.Contains(t, storage, "disk_supported")
	require.Contains(t, storage, "disk_total_bytes")
	require.Contains(t, storage, "disk_free_bytes")
	cloudLab := body["cloud_lab"].(map[string]any)
	require.EqualValues(t, 1, cloudLab["accounts"])
	notifications := body["notifications"].(map[string]any)
	channels := notifications["channels"].(map[string]any)
	require.EqualValues(t, 1, channels["enabled"])

	raw := string(data)
	for name, sentinel := range map[string]string{
		"worker id":        workerSentinel,
		"cloud name":       cloudNameSentinel,
		"provider key":     providerSentinel,
		"telegram token":   telegramSentinel,
		"log content":      logSentinel,
		"artifact content": artifactSentinel,
		"event payload":    eventSentinel,
		"cloud secret":     cloudSecretSent,
		"dataset blob":     blobSentinel,
		"auth token":       env.token,
		"absolute dir":     env.dir,
	} {
		require.NotContains(t, raw, sentinel, "%s leaked in API response", name)
	}
}

func TestOperationalMetricsAPISchemaMissingReturnsGeneric500(t *testing.T) {
	env := newMetricsAPIEnv(t)
	_, err := env.st.DB().ExecContext(context.Background(), `DROP TABLE rtnet_audit_cursors`)
	require.NoError(t, err)

	resp, data := env.request(t, http.MethodGet, env.ts.URL+"/api/v1/metrics/operational", env.token)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, "internal_error", errorCode(t, data))
	body := decodeObject(t, data)
	errObj := body["error"].(map[string]any)
	require.Equal(t, "internal server error", errObj["message"])
	raw := string(data)
	require.NotContains(t, raw, "rtnet_audit_cursors")
	require.NotContains(t, raw, "schema")
	require.NotContains(t, raw, "metrics: required")
	require.NotContains(t, raw, env.dir)
	require.NotContains(t, raw, env.token)
}

func TestOperationalMetricsAPINilServiceSanitizedAndExistingRoutesUnaffected(t *testing.T) {
	ts, st, token, _ := newM2Env(t)

	// Existing routes keep their behavior.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/health", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, `{"status":"ok"}`, strings.TrimSpace(string(data)))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/overview", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/retention", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Nil metrics service fails closed with a sanitized 503.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/metrics/operational", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	body := decodeObject(t, data)
	msg, _ := body["error"].(map[string]any)["message"].(string)
	require.Contains(t, msg, "metrics")
	require.NotContains(t, string(data), token)
	_ = st
}

func TestPrometheusMetricsAPIAuthAndExposition(t *testing.T) {
	env := newMetricsAPIEnv(t)
	base := env.ts.URL + "/api/v1/metrics/prometheus"

	// Unauthenticated requests are rejected.
	resp, data := env.request(t, http.MethodGet, base, "")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	// Strict query rejection.
	resp, data = env.request(t, http.MethodGet, base+"?x=1", env.token)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Authenticated request returns a text exposition with no-store caching.
	resp, data = env.request(t, http.MethodGet, base, env.token)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, resp.Header.Get("Content-Type"), "text/plain")
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	body := string(data)
	require.Contains(t, body, "# TYPE rt_db_bytes gauge")
	require.Contains(t, body, "rt_event_chain_ok")
	require.NotContains(t, body, env.token)
}

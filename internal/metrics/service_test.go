package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func openMetricsTestStore(t *testing.T, dir string) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func appendMetricsEvent(t *testing.T, st *store.Store, ts time.Time, kind, payload string) domain.Event {
	t.Helper()
	ev, err := st.AppendEvent(context.Background(), domain.Event{
		Ts: ts, Kind: kind, ActorType: domain.EventActorSystem,
		ActorID: "metrics-test", PayloadJSON: payload,
	})
	require.NoError(t, err)
	return ev
}

func snapshotJSON(t *testing.T, snap Snapshot) ([]byte, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body))
	return raw, body
}

func TestServiceSnapshotEmptyStoreZerosMapsAndChainOK(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openMetricsTestStore(t, dir)
	now := time.Date(2026, 12, 20, 12, 34, 56, 0, time.UTC)
	svc := &Service{
		Store: st, DataDir: dir,
		LogDir: filepath.Join(dir, "logs"), BackupDir: filepath.Join(dir, "backups"),
		ArtifactsDir: filepath.Join(dir, "artifacts"), DatasetDir: filepath.Join(dir, "datasets"),
		Now: func() time.Time { return now },
	}
	snap, err := svc.Snapshot(ctx)
	require.NoError(t, err)
	require.True(t, snap.GeneratedAt.Equal(now))
	require.Zero(t, snap.Runs.Total)
	require.Zero(t, snap.Jobs.Total)
	require.Zero(t, snap.Workers.ActiveLeaseOwners)
	require.Zero(t, snap.Workers.ExpiredLeases)
	require.Zero(t, snap.Approvals.Total)
	require.Zero(t, snap.Usage.Today.TotalTokens)
	require.Zero(t, snap.Usage.Last7Days.TotalTokens)
	require.Zero(t, snap.Usage.AllTime.TotalTokens)
	require.Zero(t, snap.KB.Total)
	require.Zero(t, snap.Reports.Runs.Total)
	require.Zero(t, snap.Research.Sources.Total)
	require.Zero(t, snap.Capture.LLMCalls.Total)
	require.Zero(t, snap.Capture.DatasetExports.Count)
	require.Zero(t, snap.Capture.DatasetBlobs.Files)
	require.Zero(t, snap.Notifications.Channels.Enabled)
	require.Zero(t, snap.L3.Cursors)
	require.Zero(t, snap.CloudLab.Accounts)
	require.Zero(t, snap.Events.Total)
	require.Zero(t, snap.Events.LastSeq)
	require.True(t, snap.Events.ChainOK)
	require.Empty(t, snap.Events.ChainError)
	for _, key := range []string{"tool_denials", "rate_limited", "cap_reached", "network_denied", "cleanup_failed", "report_events", "research_events", "capture_events", "notification_events", "l3_events", "cloud_events", "lab_events"} {
		require.Contains(t, snap.Security, key)
		require.Zero(t, snap.Security[key], key)
	}

	raw, body := snapshotJSON(t, snap)
	expectedTop := []string{
		"generated_at", "runs", "jobs", "workers", "approvals", "usage", "kb", "curator",
		"reports", "research", "capture", "notifications", "l3", "cloud_lab", "events",
		"security", "storage",
	}
	require.Len(t, body, len(expectedTop))
	for _, key := range expectedTop {
		require.Contains(t, body, key)
	}
	require.NotContains(t, string(raw), dir)
	require.NotContains(t, string(raw), filepath.Base(dir)+string(os.PathSeparator))

	// Empty maps serialize as objects, not null.
	require.IsType(t, map[string]any{}, body["security"])
	require.Contains(t, body, "storage")
	storage := body["storage"].(map[string]any)
	for _, key := range []string{
		"db_bytes", "wal_bytes", "shm_bytes", "logs_bytes", "log_files",
		"artifacts_bytes", "artifacts_files", "backups_bytes", "backups_files",
		"dataset_blobs_bytes", "dataset_blobs_files", "data_dir_bytes",
		"disk_total_bytes", "disk_free_bytes", "disk_supported", "truncated",
	} {
		require.Contains(t, storage, key)
	}
}

func TestServiceSnapshotCachesChainVerificationWithFakeClock(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openMetricsTestStore(t, dir)
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ev := appendMetricsEvent(t, st, t0, "report_rendered", `{"ok":true}`)
	now := t0
	svc := &Service{
		Store: st, DataDir: dir, Now: func() time.Time { return now },
		VerifyCacheTTL: 15 * time.Second,
	}

	snap, err := svc.Snapshot(ctx)
	require.NoError(t, err)
	require.True(t, snap.Events.ChainOK)
	require.Empty(t, snap.Events.ChainError)
	require.EqualValues(t, 1, snap.Events.Total)
	require.EqualValues(t, 1, snap.Events.LastSeq)

	// Tamper with the stored payload without touching the hash chain.
	tampered := `{"tampered":"EVENT_PAYLOAD_SENTINEL_CACHE_TEST"}`
	_, err = st.DB().ExecContext(ctx, `UPDATE events SET payload_json=? WHERE seq=?`, tampered, ev.Seq)
	require.NoError(t, err)

	// Within TTL the cached verification result is used (still OK).
	now = t0.Add(14 * time.Second)
	snap, err = svc.Snapshot(ctx)
	require.NoError(t, err)
	require.True(t, snap.Events.ChainOK)
	require.Empty(t, snap.Events.ChainError)

	// At/after TTL verification re-runs and reports a sanitized failure.
	now = t0.Add(15 * time.Second)
	snap, err = svc.Snapshot(ctx)
	require.NoError(t, err)
	require.False(t, snap.Events.ChainOK)
	require.Equal(t, "event chain verification failed", snap.Events.ChainError)
	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "EVENT_PAYLOAD_SENTINEL_CACHE_TEST")
	require.NotContains(t, string(raw), "hash mismatch")
	require.NotContains(t, string(raw), "event chain hash mismatch")
}

func TestServiceSnapshotTamperedChainSanitizedWithoutPayloadOrHashLeak(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openMetricsTestStore(t, dir)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	payload := `{"secret":"EVENT_PAYLOAD_SENTINEL_TAMPER"}`
	ev := appendMetricsEvent(t, st, now, "report_rendered", payload)
	originalHash := ev.Hash
	require.Len(t, originalHash, 64)

	// Change the payload so the stored hash no longer matches; the payload
	// sentinel remains in the DB and must never appear in the snapshot.
	_, err := st.DB().ExecContext(ctx, `UPDATE events SET payload_json=? WHERE seq=?`, payload+` `, ev.Seq)
	require.NoError(t, err)

	svc := &Service{Store: st, DataDir: dir, Now: func() time.Time { return now }}
	snap, err := svc.Snapshot(ctx)
	require.NoError(t, err)
	require.False(t, snap.Events.ChainOK)
	require.Equal(t, "event chain verification failed", snap.Events.ChainError)
	require.EqualValues(t, 1, snap.Events.Total)
	require.EqualValues(t, 1, snap.Events.LastSeq)

	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	body := string(raw)
	require.NotContains(t, body, "EVENT_PAYLOAD_SENTINEL_TAMPER")
	require.NotContains(t, body, originalHash)
	require.NotContains(t, body, "hash mismatch")
	require.NotContains(t, body, "event chain hash mismatch")
	require.NotContains(t, body, "seq 1")
}

func TestServiceSnapshotNeverLeaksSecretsPathsOrIdentifiers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	artifactsDir := filepath.Join(dir, "artifacts")
	backupDir := filepath.Join(dir, "backups")
	datasetDir := filepath.Join(dir, "datasets")
	require.NoError(t, os.MkdirAll(logDir, 0o700))
	require.NoError(t, os.MkdirAll(artifactsDir, 0o700))
	require.NoError(t, os.MkdirAll(backupDir, 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(datasetDir, "objects"), 0o700))

	st := openMetricsTestStore(t, dir)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	const (
		envSentinel        = "ENV_PROVIDER_KEY_SENTINEL_123"
		providerSentinel   = "PROVIDER_KEY_SENTINEL_456"
		telegramSentinel   = "TELEGRAM_BOT_TOKEN_SENTINEL_789"
		logSentinel        = "LOG_LINE_SENTINEL_ABC"
		artifactSentinel   = "ARTIFACT_CONTENT_SENTINEL_DEF"
		eventSentinel      = "EVENT_PAYLOAD_SENTINEL_GHI"
		cloudSecretSent    = "CLOUD_CREDENTIAL_SECRET_SENTINEL_JKL"
		cloudAccountName   = "CLOUD_ACCOUNT_NAME_SENTINEL_MNO"
		cloudAccountID     = "CLOUD_ACCOUNT_ID_SENTINEL_PQR"
		workerIDSentinel   = "WORKER_ID_SENTINEL_STU"
		labServiceSentinel = "LAB_SERVICE_SENTINEL_VWX"
		datasetSentinel    = "DATASET_BLOB_CONTENT_SENTINEL_YZ"
	)
	t.Setenv("PWNIX_PROVIDER_KEY_SENTINEL", envSentinel)
	t.Setenv("PWNIX_TELEGRAM_BOT_TOKEN", telegramSentinel)

	require.NoError(t, os.WriteFile(filepath.Join(logDir, "rtd.jsonl"), []byte(logSentinel+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(artifactsDir, strings.Repeat("e", 64)), []byte(artifactSentinel), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(backupDir, "rt-backup-20261220T120000Z.rtbak"), []byte("BACKUP_SENTINEL"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(datasetDir, "objects", strings.Repeat("f", 64)), []byte(datasetSentinel), 0o600))

	// Engagement parent for FK-constrained rows.
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-secret", Name: cloudAccountName, Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	_, err := st.DB().ExecContext(ctx, `INSERT INTO provider_profiles (id, name, protocol, base_url, api_key_encrypted, status, created_at, updated_at)
		VALUES ('prov-secret', 'provider-secret', 'openai_chat', 'https://example.invalid', ?, 'active', ?, ?)`,
		[]byte(providerSentinel), storeFormatTime(now), storeFormatTime(now))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, lease_owner, lease_expires_at, created_at, updated_at)
		VALUES ('job-secret', 'run', X'7B7D', 'leased', ?, ?, ?, ?, ?)`,
		storeFormatTime(now), workerIDSentinel, storeFormatTime(now.Add(time.Hour)), storeFormatTime(now), storeFormatTime(now))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO notification_channels (id, name, bot_token_encrypted, enabled, created_at, updated_at)
		VALUES ('ch-secret', ?, ?, 1, ?, ?)`, telegramSentinel, []byte(telegramSentinel), storeFormatTime(now), storeFormatTime(now))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO notification_deliveries (id, channel_id, dedupe_key, status, last_error, created_at, updated_at)
		VALUES ('del-secret', 'ch-secret', 'dedupe-secret', 'failed', ?, ?, ?)`, telegramSentinel, storeFormatTime(now), storeFormatTime(now))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, display_name, enabled, created_at, updated_at)
		VALUES ('acct-secret', 'eng-secret', 'aws', ?, ?, 1, ?, ?)`, cloudAccountID, cloudAccountName, storeFormatTime(now), storeFormatTime(now))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, status, created_at, updated_at)
		VALUES ('cred-secret', 'eng-secret', 'acct-secret', 'aws', 'access_key', ?, 'active', ?, ?)`,
		[]byte(cloudSecretSent), storeFormatTime(now), storeFormatTime(now))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO lab_services (id, engagement_id, service_name, image_ref, status, created_at, updated_at)
		VALUES ('ls-secret', 'eng-secret', ?, 'pwnix-lab-sliver:local', 'running', ?, ?)`,
		labServiceSentinel, storeFormatTime(now), storeFormatTime(now))
	require.NoError(t, err)
	appendMetricsEvent(t, st, now, "report_rendered", `{"secret":"`+eventSentinel+`"}`)

	svc := &Service{
		Store: st, DataDir: dir, LogDir: logDir, BackupDir: backupDir,
		ArtifactsDir: artifactsDir, DatasetDir: datasetDir,
		Now: func() time.Time { return now },
	}
	snap, err := svc.Snapshot(ctx)
	require.NoError(t, err)
	require.True(t, snap.Events.ChainOK)
	require.EqualValues(t, 1, snap.Workers.ActiveLeaseOwners)
	require.EqualValues(t, 0, snap.Workers.ExpiredLeases)
	require.EqualValues(t, 1, snap.Notifications.Channels.Enabled)
	require.EqualValues(t, 1, snap.CloudLab.Accounts)
	require.EqualValues(t, 1, snap.CloudLab.LabServices.Active)
	require.EqualValues(t, len(logSentinel)+1, snap.Storage.LogsBytes)
	require.EqualValues(t, int64(len(artifactSentinel)), snap.Storage.ArtifactsBytes)
	require.EqualValues(t, int64(len(datasetSentinel)), snap.Storage.DatasetBlobsBytes)

	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	body := string(raw)
	for name, sentinel := range map[string]string{
		"env provider key":  envSentinel,
		"provider key":      providerSentinel,
		"telegram token":    telegramSentinel,
		"log line":          logSentinel,
		"artifact content":  artifactSentinel,
		"event payload":     eventSentinel,
		"cloud credential":  cloudSecretSent,
		"cloud account":     cloudAccountName,
		"cloud account id":  cloudAccountID,
		"worker id":         workerIDSentinel,
		"lab service name":  labServiceSentinel,
		"dataset blob data": datasetSentinel,
		"absolute data dir": dir,
	} {
		require.NotContains(t, body, sentinel, "%s leaked in snapshot JSON", name)
	}
	require.NotContains(t, body, `"path"`)
	require.NotContains(t, body, "last_error")
	require.NotContains(t, body, "secret_encrypted")
	require.NotContains(t, body, "bot_token")
}

func TestServiceSnapshotMissingSchemaReturnsSanitizedError(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openMetricsTestStore(t, dir)
	_, err := st.DB().ExecContext(ctx, `DROP TABLE rtnet_audit_cursors`)
	require.NoError(t, err)
	svc := &Service{Store: st, DataDir: dir}
	snap, err := svc.Snapshot(ctx)
	require.True(t, errors.Is(err, store.ErrMetricsSchemaMissing))
	require.NotContains(t, err.Error(), "rtnet_audit_cursors")
	require.Equal(t, Snapshot{}, snap)

	var nilSvc *Service
	_, err = nilSvc.Snapshot(ctx)
	require.Error(t, err)
	_, err = (&Service{}).Snapshot(ctx)
	require.Error(t, err)
}

func storeFormatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

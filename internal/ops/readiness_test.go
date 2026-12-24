package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/store"
)

type readinessFixture struct {
	dir     string
	dataDir string
	dbPath  string
	keyPath string
	key     []byte
	deps    ReadinessDeps
}

func newReadinessFixture(t *testing.T) readinessFixture {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	keyPath := filepath.Join(dataDir, "master.key")
	require.NoError(t, os.WriteFile(keyPath, key, 0o600))
	return readinessFixture{
		dir:     dataDir,
		dataDir: dataDir,
		dbPath:  dbPath,
		keyPath: keyPath,
		key:     key,
		deps: ReadinessDeps{
			DataDir:       dataDir,
			DBPath:        dbPath,
			MasterKeyPath: keyPath,
		},
	}
}

func TestCheckReadinessOK(t *testing.T) {
	fx := newReadinessFixture(t)
	report, err := CheckReadiness(context.Background(), fx.deps)
	require.NoError(t, err)
	require.True(t, report.OK)
	require.Empty(t, report.Reason)
	require.Equal(t, store.ExpectedSchemaVersion(), report.SchemaVersion)
	require.Positive(t, report.SchemaVersion)
}

func TestCheckReadinessSanitizedFailures(t *testing.T) {
	t.Run("db_unavailable", func(t *testing.T) {
		fx := newReadinessFixture(t)
		missing := filepath.Join(fx.dataDir, "missing.db")
		fx.deps.DBPath = missing
		report, err := CheckReadiness(context.Background(), fx.deps)
		require.NoError(t, err)
		require.False(t, report.OK)
		require.Equal(t, ReasonDBUnavailable, report.Reason)
		require.Zero(t, report.SchemaVersion)
		assertNoReadinessLeak(t, report, fx.dataDir, "missing.db", "goose_db_version")
	})

	t.Run("schema_mismatch", func(t *testing.T) {
		fx := newReadinessFixture(t)
		badPath := filepath.Join(fx.dataDir, "bad-schema.db")
		db, err := sql.Open("sqlite", "file:"+badPath+"?mode=rwc")
		require.NoError(t, err)
		_, err = db.Exec(`CREATE TABLE goose_db_version (version_id INTEGER NOT NULL, is_applied INTEGER NOT NULL)`)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO goose_db_version(version_id, is_applied) VALUES (1, 1)`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		fx.deps.DBPath = badPath
		report, err := CheckReadiness(context.Background(), fx.deps)
		require.NoError(t, err)
		require.False(t, report.OK)
		require.Equal(t, ReasonSchemaMismatch, report.Reason)
		require.NotEqual(t, store.ExpectedSchemaVersion(), report.SchemaVersion)
		assertNoReadinessLeak(t, report, fx.dataDir, "bad-schema.db", "goose_db_version", "SELECT")

		// Readiness must inspect without running migrations.
		db, err = sql.Open("sqlite", "file:"+badPath+"?mode=ro")
		require.NoError(t, err)
		var maxVersion int64
		require.NoError(t, db.QueryRow(`SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&maxVersion))
		require.Equal(t, int64(1), maxVersion)
		require.NoError(t, db.Close())
	})

	t.Run("schema_missing_goose_table", func(t *testing.T) {
		fx := newReadinessFixture(t)
		emptyPath := filepath.Join(fx.dataDir, "empty.db")
		db, err := sql.Open("sqlite", "file:"+emptyPath+"?mode=rwc")
		require.NoError(t, err)
		_, err = db.Exec(`CREATE TABLE unrelated (id INTEGER)`)
		require.NoError(t, err)
		require.NoError(t, db.Close())
		fx.deps.DBPath = emptyPath
		report, err := CheckReadiness(context.Background(), fx.deps)
		require.NoError(t, err)
		require.False(t, report.OK)
		require.Equal(t, ReasonSchemaMismatch, report.Reason)
		assertNoReadinessLeak(t, report, fx.dataDir, "empty.db", "goose_db_version")
	})

	t.Run("data_dir_unwritable", func(t *testing.T) {
		fx := newReadinessFixture(t)
		notDir := filepath.Join(fx.dataDir, "not-a-dir")
		require.NoError(t, os.WriteFile(notDir, []byte("x"), 0o600))
		fx.deps.DataDir = notDir
		report, err := CheckReadiness(context.Background(), fx.deps)
		require.NoError(t, err)
		require.False(t, report.OK)
		require.Equal(t, ReasonDataDirUnwritable, report.Reason)
		require.False(t, report.OK)
		assertNoReadinessLeak(t, report, fx.dataDir, "not-a-dir", fx.dbPath)
	})

	t.Run("key_unreadable", func(t *testing.T) {
		for name, mutate := range map[string]func(t *testing.T, fx *readinessFixture){
			"missing": func(t *testing.T, fx *readinessFixture) {
				fx.deps.MasterKeyPath = filepath.Join(fx.dataDir, "absent.key")
			},
			"short": func(t *testing.T, fx *readinessFixture) {
				p := filepath.Join(fx.dataDir, "short.key")
				require.NoError(t, os.WriteFile(p, []byte("short"), 0o600))
				fx.deps.MasterKeyPath = p
			},
			"world_readable": func(t *testing.T, fx *readinessFixture) {
				p := filepath.Join(fx.dataDir, "wide.key")
				require.NoError(t, os.WriteFile(p, make([]byte, 32), 0o644))
				fx.deps.MasterKeyPath = p
			},
			"symlink": func(t *testing.T, fx *readinessFixture) {
				link := filepath.Join(fx.dataDir, "link.key")
				require.NoError(t, os.Symlink(fx.keyPath, link))
				fx.deps.MasterKeyPath = link
			},
		} {
			t.Run(name, func(t *testing.T) {
				fx := newReadinessFixture(t)
				mutate(t, &fx)
				report, err := CheckReadiness(context.Background(), fx.deps)
				require.NoError(t, err)
				require.False(t, report.OK)
				require.Equal(t, ReasonKeyUnreadable, report.Reason)
				assertNoReadinessLeak(t, report, fx.dataDir, "master.key", "absent.key")
			})
		}
	})
}

func TestCheckReadinessContextCanceled(t *testing.T) {
	fx := newReadinessFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report, err := CheckReadiness(ctx, fx.deps)
	require.False(t, report.OK)
	require.Equal(t, ReasonDBUnavailable, report.Reason)
	_ = err // context cancellation is reported as unavailable, never as internal text
}

func assertNoReadinessLeak(t *testing.T, report ReadyReport, forbidden ...string) {
	t.Helper()
	rendered := fmt.Sprintf("%+v", report)
	data, err := json.Marshal(report)
	require.NoError(t, err)
	combined := rendered + " " + string(data)
	for _, s := range forbidden {
		require.NotContains(t, combined, s, "readiness report leaked %q", s)
	}
	for _, bad := range []string{"sqlite", "SELECT", "goose_db_version", "rt.db"} {
		require.NotContains(t, combined, bad, "readiness report leaked internals %q", bad)
	}
}

func TestWriteWorkerReadyFileAtomicAndFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rtw.ready")
	started := time.Date(2026, 12, 24, 1, 2, 3, 0, time.UTC)
	beat := started.Add(15 * time.Second)
	state := WorkerReadyState{
		WorkerID:    "worker-1",
		StartedAt:   started,
		HeartbeatAt: beat,
		Version:     "v1.2.3",
	}
	require.NoError(t, WriteWorkerReadyFile(path, state))

	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Len(t, decoded, 4)
	require.Equal(t, "worker-1", decoded["worker_id"])
	require.Equal(t, "v1.2.3", decoded["version"])
	require.Equal(t, started.Format(time.RFC3339Nano), decoded["started_at"])
	require.Equal(t, beat.Format(time.RFC3339Nano), decoded["heartbeat_at"])

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "atomic write must not leave temp files")

	beat = beat.Add(15 * time.Second)
	state.HeartbeatAt = beat
	require.NoError(t, WriteWorkerReadyFile(path, state))
	raw, err = os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, beat.Format(time.RFC3339Nano), decoded["heartbeat_at"])
}

func TestWorkerHeartbeatDoesNotWriteBeforeStartOrAfterStop(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rtw.ready")

	// Never started: timeout/cancel must not create the file.
	hb := NewWorkerHeartbeat(path, "worker-1", "v1")
	hb.Interval = 5 * time.Millisecond
	started := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	err := hb.Run(ctx, started)
	cancel()
	require.NoError(t, err)
	_, statErr := os.Lstat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// Started: file appears after the signal, updates, then is removed on stop.
	var mu sync.Mutex
	now := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	hb = NewWorkerHeartbeat(path, "worker-2", "v2")
	hb.Interval = 5 * time.Millisecond
	hb.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(time.Second)
		return now
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	started = make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- hb.Run(runCtx, started) }()
	// Before the loop start signal the heartbeat must not write the file.
	time.Sleep(20 * time.Millisecond)
	_, statErr = os.Lstat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist, "heartbeat must not write before worker loop starts")
	close(started)
	require.Eventually(t, func() bool {
		_, err := os.Lstat(path)
		return err == nil
	}, time.Second, 2*time.Millisecond, "heartbeat writes after start signal")
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		var state WorkerReadyState
		if json.Unmarshal(raw, &state) != nil {
			return false
		}
		return state.WorkerID == "worker-2" && state.Version == "v2" && !state.HeartbeatAt.Equal(state.StartedAt)
	}, time.Second, 2*time.Millisecond, "heartbeat must update heartbeat_at")

	cancelRun()
	require.NoError(t, <-done)
	_, statErr = os.Lstat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist, "heartbeat file must be removed on stop")
}

func TestWorkerHeartbeatRunCancelsCleanlyAndConcurrentSafe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ready.json")
	hb := NewWorkerHeartbeat(path, "w", "v")
	hb.Interval = time.Millisecond
	started := make(chan struct{})
	close(started)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- hb.Run(ctx, started) }()
	require.Eventually(t, func() bool {
		_, err := os.Lstat(path)
		return err == nil
	}, time.Second, time.Millisecond)
	cancel()
	require.NoError(t, <-done)
	_, err := os.Lstat(path)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestConfigCheckEnvironmentReadOnlyProbe(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "master.key"), make([]byte, 32), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "auth.token"), []byte("token"), 0o600))
	cfg := config.Config{
		DataDir:       dir,
		DBPath:        filepath.Join(dir, "rt.db"),
		MasterKeyPath: filepath.Join(dir, "master.key"),
		AuthTokenPath: filepath.Join(dir, "auth.token"),
		LogDir:        filepath.Join(dir, "logs"),
		ReadyPath:     filepath.Join(dir, "rtw.ready"),
		HTTPAddr:      "127.0.0.1:8787",
		LogLevel:      "info",
	}
	result := CheckConfigEnvironmentWithOptions(cfg, ConfigCheckOptions{ReadOnlyProbe: true})
	require.True(t, result.OK, "%+v", result.Checks)

	// World-readable host secret is still rejected in read-only mode.
	require.NoError(t, os.Chmod(filepath.Join(dir, "master.key"), 0o644))
	result = CheckConfigEnvironmentWithOptions(cfg, ConfigCheckOptions{ReadOnlyProbe: true})
	require.False(t, result.OK)
}

func TestConfigCheckEnvironmentSanitized(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{
		DataDir:       dir,
		DBPath:        filepath.Join(dir, "rt.db"),
		MasterKeyPath: filepath.Join(dir, "master.key"),
		AuthTokenPath: filepath.Join(dir, "auth.token"),
		LogDir:        filepath.Join(dir, "logs"),
		ReadyPath:     filepath.Join(dir, "rtw.ready"),
		HTTPAddr:      "127.0.0.1:8787",
		LogLevel:      "info",
	}
	result := CheckConfigEnvironment(cfg)
	require.True(t, result.OK, "%+v", result.Checks)
	require.NotEmpty(t, result.Checks)

	// Symlinked data dir fails with a sanitized check.
	link := filepath.Join(t.TempDir(), "data-link")
	require.NoError(t, os.Symlink(dir, link))
	cfg.DataDir = link
	result = CheckConfigEnvironment(cfg)
	require.False(t, result.OK)
	names := make([]string, 0, len(result.Checks))
	failed := false
	for _, c := range result.Checks {
		names = append(names, c.Name)
		if !c.OK {
			failed = true
			require.NotContains(t, c.Message, link)
			require.NotContains(t, c.Message, dir)
		}
	}
	require.True(t, failed)
	require.True(t, slices.Contains(names, "data_dir"))
	require.NotContains(t, fmt.Sprintf("%+v", result), link)
	require.NotContains(t, fmt.Sprintf("%+v", result), "/tmp/")
	raw, err := json.Marshal(result)
	require.NoError(t, err)
	require.False(t, strings.Contains(string(raw), link))
}

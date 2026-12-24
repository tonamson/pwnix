package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type preflightTestFixture struct {
	dataDir   string
	dbPath    string
	keyPath   string
	tokenPath string
}

var preflightFixtures sync.Map // *store.Store -> *preflightTestFixture

func latestVersion() int64 { return store.ExpectedSchemaVersion() }

// newStoreAtLatest opens a real migrated store in a temporary data directory
// populated with 0600 master key and auth token files for preflight tests.
func newStoreAtLatest(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	keyPath := filepath.Join(dataDir, "master.key")
	require.NoError(t, os.WriteFile(keyPath, key, 0o600))
	require.NoError(t, os.Chmod(keyPath, 0o600))
	tokenPath := filepath.Join(dataDir, "auth.token")
	require.NoError(t, os.WriteFile(tokenPath, []byte("preflight-auth-token-0123456789abcdef"), 0o600))
	require.NoError(t, os.Chmod(tokenPath, 0o600))
	preflightFixtures.Store(st, &preflightTestFixture{
		dataDir: dataDir, dbPath: dbPath, keyPath: keyPath, tokenPath: tokenPath,
	})
	return st
}

func fixtureForStore(t *testing.T, st *store.Store) *preflightTestFixture {
	t.Helper()
	v, ok := preflightFixtures.Load(st)
	require.True(t, ok, "store was not created by newStoreAtLatest")
	return v.(*preflightTestFixture)
}

func setGooseVersion(t *testing.T, st *store.Store, version int64) {
	t.Helper()
	_, err := st.DB().Exec(`UPDATE goose_db_version SET version_id=? WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`, version)
	require.NoError(t, err)
}

func testPreflightOptions(st *store.Store) PreflightOptions {
	fx, ok := preflightFixtures.Load(st)
	if !ok {
		return PreflightOptions{}
	}
	f := fx.(*preflightTestFixture)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	return PreflightOptions{
		Config: config.Config{
			DataDir:             f.dataDir,
			DBPath:              f.dbPath,
			MasterKeyPath:       f.keyPath,
			AuthTokenPath:       f.tokenPath,
			LogDir:              filepath.Join(f.dataDir, "logs"),
			HTTPAddr:            "127.0.0.1:8787",
			LogLevel:            "info",
			DeploymentMode:      config.DeploymentLocal,
			ReadyPath:           filepath.Join(f.dataDir, "rtw.ready"),
			ShutdownTimeout:     config.DefaultShutdownTimeout,
			HTTPShutdownTimeout: config.DefaultHTTPShutdownTimeout,
		},
		Now:          func() time.Time { return now },
		MaxBackupAge: 24 * time.Hour,
		MinFreeBytes: 1,
		LookupEnv:    func(string) (string, bool) { return "", false },
	}
}

func checkByName(t *testing.T, rep PreflightReport, name string) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("preflight report missing check %q: %+v", name, rep.Checks)
	return Check{}
}

func assertPreflightSanitized(t *testing.T, rep PreflightReport, forbidden ...string) {
	t.Helper()
	data, err := json.Marshal(rep)
	require.NoError(t, err)
	combined := fmt.Sprintf("%+v %s", rep, string(data))
	for _, s := range forbidden {
		if s == "" {
			continue
		}
		require.NotContains(t, combined, s, "preflight report leaked %q", s)
	}
	for _, bad := range []string{"goose_db_version", "SELECT ", "rt.db", "sqlite"} {
		require.NotContains(t, combined, bad, "preflight report leaked internals %q", bad)
	}
}

func TestPreflightValidLatestOK(t *testing.T) {
	st := newStoreAtLatest(t)
	opts := testPreflightOptions(st)
	opts.PinVerification = &ImagePinVerification{Available: true, OK: true}
	rep, err := Preflight(context.Background(), opts)
	require.NoError(t, err)
	require.True(t, rep.OK, "checks=%+v", rep.Checks)
	require.Equal(t, latestVersion(), rep.SchemaVersion)
	require.Zero(t, rep.Pending)
	for _, name := range []string{
		"config", "data_dir", "db_dir", "log_dir", "master_key", "auth_token",
		"db_integrity", "schema_version", "migrations_pending", "active_runs",
		"active_jobs", "backup_age", "disk_free", "pinned_images", "lab_markers",
	} {
		_ = checkByName(t, rep, name)
	}
	require.Equal(t, "ok", checkByName(t, rep, "pinned_images").Status)
	require.Equal(t, "warn", checkByName(t, rep, "backup_age").Status)
	fx := fixtureForStore(t, st)
	assertPreflightSanitized(t, rep, fx.dataDir, fx.dbPath, fx.keyPath, fx.tokenPath, "preflight-auth-token")
}

func TestPreflightFailsClosedOnNewerSchema(t *testing.T) {
	st := newStoreAtLatest(t)
	setGooseVersion(t, st, latestVersion()+1)
	rep, err := Preflight(context.Background(), testPreflightOptions(st))
	if err == nil && rep.OK {
		t.Fatal("expected fail-closed preflight")
	}
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "schema_version").Status)
	require.Equal(t, latestVersion()+1, rep.SchemaVersion)
	assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
}

func TestPreflightFailsClosedOnUnknownSchema(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, st *store.Store){
		"missing_goose_table": func(t *testing.T, st *store.Store) {
			_, err := st.DB().Exec(`DROP TABLE goose_db_version`)
			require.NoError(t, err)
		},
		"missing_latest_applied_row": func(t *testing.T, st *store.Store) {
			_, err := st.DB().Exec(`UPDATE goose_db_version SET is_applied=0 WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`)
			require.NoError(t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			st := newStoreAtLatest(t)
			setup(t, st)
			rep, err := Preflight(context.Background(), testPreflightOptions(st))
			require.NoError(t, err)
			require.False(t, rep.OK)
			require.Equal(t, "fail", checkByName(t, rep, "schema_version").Status)
			assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
		})
	}
}

func TestPreflightPendingMigrationsAreNonFatal(t *testing.T) {
	st := newStoreAtLatest(t)
	_, err := st.DB().Exec(`DELETE FROM goose_db_version WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`)
	require.NoError(t, err)
	rep, err := Preflight(context.Background(), testPreflightOptions(st))
	require.NoError(t, err)
	require.True(t, rep.OK, "checks=%+v", rep.Checks)
	require.Equal(t, latestVersion()-1, rep.SchemaVersion)
	require.Equal(t, 1, rep.Pending)
	require.Equal(t, "warn", checkByName(t, rep, "schema_version").Status)
	require.Equal(t, "warn", checkByName(t, rep, "migrations_pending").Status)
}

func TestPreflightSecretFileChecks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, fx *preflightTestFixture, opts *PreflightOptions)
		check  string
	}{
		{"master_key_wide_mode", func(t *testing.T, fx *preflightTestFixture, _ *PreflightOptions) {
			require.NoError(t, os.Chmod(fx.keyPath, 0o644))
		}, "master_key"},
		{"auth_token_wide_mode", func(t *testing.T, fx *preflightTestFixture, _ *PreflightOptions) {
			require.NoError(t, os.Chmod(fx.tokenPath, 0o644))
		}, "auth_token"},
		{"master_key_missing", func(t *testing.T, fx *preflightTestFixture, opts *PreflightOptions) {
			require.NoError(t, os.Remove(fx.keyPath))
			opts.Config.MasterKeyPath = filepath.Join(fx.dataDir, "absent.key")
		}, "master_key"},
		{"master_key_short", func(t *testing.T, fx *preflightTestFixture, opts *PreflightOptions) {
			short := filepath.Join(fx.dataDir, "short.key")
			require.NoError(t, os.WriteFile(short, []byte("short-key-sentinel"), 0o600))
			opts.Config.MasterKeyPath = short
		}, "master_key"},
		{"master_key_symlink", func(t *testing.T, fx *preflightTestFixture, opts *PreflightOptions) {
			link := filepath.Join(fx.dataDir, "link.key")
			require.NoError(t, os.Symlink(fx.keyPath, link))
			opts.Config.MasterKeyPath = link
		}, "master_key"},
		{"auth_token_empty", func(t *testing.T, fx *preflightTestFixture, _ *PreflightOptions) {
			require.NoError(t, os.WriteFile(fx.tokenPath, nil, 0o600))
		}, "auth_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newStoreAtLatest(t)
			fx := fixtureForStore(t, st)
			opts := testPreflightOptions(st)
			tc.mutate(t, fx, &opts)
			rep, err := Preflight(context.Background(), opts)
			require.NoError(t, err)
			require.False(t, rep.OK)
			require.Equal(t, "fail", checkByName(t, rep, tc.check).Status)
			assertPreflightSanitized(t, rep, fx.dataDir, "short-key-sentinel")
		})
	}
}

func TestPreflightActiveRunsAndJobsFail(t *testing.T) {
	st := newStoreAtLatest(t)
	ts := "2026-12-24T00:00:00.000000000Z"
	_, err := st.DB().Exec(`INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-pf','PF','active',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().Exec(`INSERT INTO runs (id, engagement_id, goal, origin, status, created_at) VALUES ('run-pf','eng-pf','g','api','running',?)`, ts)
	require.NoError(t, err)
	// pausing is a valid non-terminal domain.RunStatus and must fail closed too.
	_, err = st.DB().Exec(`INSERT INTO runs (id, engagement_id, goal, origin, status, created_at) VALUES ('run-pf-pausing','eng-pf','g','api','pausing',?)`, ts)
	require.NoError(t, err)
	_, err = st.DB().Exec(`INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at) VALUES ('job-pf','fixture','{}','queued',?,?,?)`, ts, ts, ts)
	require.NoError(t, err)
	rep, err := Preflight(context.Background(), testPreflightOptions(st))
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "active_runs").Status)
	require.Equal(t, "fail", checkByName(t, rep, "active_jobs").Status)
	require.Contains(t, checkByName(t, rep, "active_runs").Detail, "2")
	require.Contains(t, checkByName(t, rep, "active_jobs").Detail, "1")
	assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
}

func TestPreflightBackupAge(t *testing.T) {
	st := newStoreAtLatest(t)
	fx := fixtureForStore(t, st)
	backupDir := filepath.Join(fx.dataDir, "backups")
	require.NoError(t, os.MkdirAll(backupDir, 0o700))
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	writeBackup := func(name string, mod time.Time) {
		p := filepath.Join(backupDir, name)
		require.NoError(t, os.WriteFile(p, []byte("synthetic-backup"), 0o600))
		require.NoError(t, os.Chtimes(p, mod, mod))
	}

	opts := testPreflightOptions(st)
	opts.Now = func() time.Time { return now }
	opts.RequireBackupFresh = true
	rep, err := Preflight(context.Background(), opts)
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "backup_age").Status)

	writeBackup("rt-backup-20261223T000000Z.rtbak", now.Add(-48*time.Hour))
	rep, err = Preflight(context.Background(), opts)
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "backup_age").Status)

	writeBackup("rt-backup-20261224T110000Z.rtbak", now.Add(-time.Hour))
	rep, err = Preflight(context.Background(), opts)
	require.NoError(t, err)
	require.True(t, rep.OK, "checks=%+v", rep.Checks)
	require.Equal(t, "ok", checkByName(t, rep, "backup_age").Status)
	assertPreflightSanitized(t, rep, backupDir, fx.dataDir)
}

func TestPreflightDiskFreePinnedImagesAndLabMarkers(t *testing.T) {
	t.Run("disk_low_fails", func(t *testing.T) {
		st := newStoreAtLatest(t)
		opts := testPreflightOptions(st)
		opts.MinFreeBytes = 1 << 62
		rep, err := Preflight(context.Background(), opts)
		require.NoError(t, err)
		require.False(t, rep.OK)
		require.Equal(t, "fail", checkByName(t, rep, "disk_free").Status)
		assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
	})

	t.Run("pins_failed", func(t *testing.T) {
		st := newStoreAtLatest(t)
		opts := testPreflightOptions(st)
		opts.PinVerification = &ImagePinVerification{Available: true, OK: false, Violations: 3}
		rep, err := Preflight(context.Background(), opts)
		require.NoError(t, err)
		require.False(t, rep.OK)
		c := checkByName(t, rep, "pinned_images")
		require.Equal(t, "fail", c.Status)
		require.Contains(t, c.Detail, "3")
	})

	t.Run("pins_unavailable_skipped", func(t *testing.T) {
		st := newStoreAtLatest(t)
		rep, err := Preflight(context.Background(), testPreflightOptions(st))
		require.NoError(t, err)
		require.True(t, rep.OK)
		require.Equal(t, "skipped", checkByName(t, rep, "pinned_images").Status)
	})

	t.Run("env_lab_marker", func(t *testing.T) {
		st := newStoreAtLatest(t)
		for _, env := range [][2]string{{"PWNIX_ENV", "lab"}, {"PWNIX_TEST_MODE", "1"}, {"PWNIX_ENV", "test"}} {
			opts := testPreflightOptions(st)
			opts.LookupEnv = func(key string) (string, bool) {
				if key == env[0] {
					return env[1], true
				}
				return "", false
			}
			rep, err := Preflight(context.Background(), opts)
			require.NoError(t, err)
			require.False(t, rep.OK, "%v", env)
			require.Equal(t, "fail", checkByName(t, rep, "lab_markers").Status)
			assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
		}
	})

	t.Run("db_lab_profile_marker", func(t *testing.T) {
		st := newStoreAtLatest(t)
		_, err := st.DB().Exec(`UPDATE lab_settings SET allowed_lab_profiles_json='["lab-isolated"]' WHERE id=1`)
		require.NoError(t, err)
		rep, err := Preflight(context.Background(), testPreflightOptions(st))
		require.NoError(t, err)
		require.False(t, rep.OK)
		require.Equal(t, "fail", checkByName(t, rep, "lab_markers").Status)
		assertPreflightSanitized(t, rep, "lab-isolated")
	})
}

func TestPreflightConfigProductionValidation(t *testing.T) {
	st := newStoreAtLatest(t)
	opts := testPreflightOptions(st)
	opts.Config.DeploymentMode = config.DeploymentProduction
	opts.Config.SingleOperatorAck = false
	rep, err := Preflight(context.Background(), opts)
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "config").Status)
	assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
	require.Contains(t, checkByName(t, rep, "config").Detail, "PWNIX_SINGLE_OPERATOR_ACK")
}

func TestPreflightDBIntegrityFailure(t *testing.T) {
	st := newStoreAtLatest(t)
	fx := fixtureForStore(t, st)
	// Replace the database with a corrupt regular file at the expected path.
	require.NoError(t, st.Close())
	require.NoError(t, os.WriteFile(fx.dbPath, []byte("not a sqlite database at all"), 0o600))
	rep, err := Preflight(context.Background(), testPreflightOptions(st))
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "db_integrity").Status)
	assertPreflightSanitized(t, rep, fx.dataDir, fx.dbPath)
}

func TestPreflightContextCanceledSanitized(t *testing.T) {
	st := newStoreAtLatest(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := Preflight(ctx, testPreflightOptions(st))
	require.Error(t, err)
	require.False(t, rep.OK)
	assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
}

func TestOpenReadOnlyDBMissingIsSanitized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	db, err := OpenReadOnlyDB(context.Background(), path)
	if db != nil {
		_ = db.Close()
	}
	require.Error(t, err)
	require.NotContains(t, err.Error(), "missing.db")
	require.NotContains(t, err.Error(), path)
	var _ *sql.DB
}

func TestPreflightEventChainAndEvidenceCustodyChecks(t *testing.T) {
	st := newStoreAtLatest(t)
	ts := "2026-12-24T00:00:00.000000000Z"
	_, err := st.DB().Exec(`INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-ev','EV','active',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().Exec(`INSERT INTO target_evidence (id, engagement_id, secret_class, kind, plaintext_sha256, ciphertext_sha256, created_at, updated_at)
		VALUES ('cap-pf','eng-ev','target_evidence','flag',?,?,?,?)`,
		strings.Repeat("a", 64), strings.Repeat("b", 64), ts, ts)
	require.NoError(t, err)
	created, err := time.Parse("2006-01-02T15:04:05.000000000Z", ts)
	require.NoError(t, err)
	hash := domain.EvidenceCustodyHash(domain.GenesisCustodyHash, domain.EvidenceCustodyCaptured, "cap-pf", "", created)
	_, err = st.DB().Exec(`INSERT INTO evidence_custody_entries (id, engagement_id, capture_id, action, actor, hash_prev, hash, created_at)
		VALUES ('cust-pf','eng-ev','cap-pf','captured','fixture',?,?,?)`, domain.GenesisCustodyHash, hash, ts)
	require.NoError(t, err)

	rep, err := Preflight(context.Background(), testPreflightOptions(st))
	require.NoError(t, err)
	require.True(t, rep.OK, "checks=%+v", rep.Checks)
	require.Equal(t, "ok", checkByName(t, rep, "evidence_custody").Status)

	// Tamper the custody hash: preflight must fail closed with sanitized detail.
	_, err = st.DB().Exec(`UPDATE evidence_custody_entries SET hash=? WHERE id='cust-pf'`, strings.Repeat("c", 64))
	require.NoError(t, err)
	rep, err = Preflight(context.Background(), testPreflightOptions(st))
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "evidence_custody").Status)
	assertPreflightSanitized(t, rep, "cap-pf", "cust-pf", fixtureForStore(t, st).dataDir)

	// Break the event hash chain: preflight must fail closed.
	_, err = st.DB().Exec(`INSERT INTO events (ts, kind, actor_type, actor_id, node_id, payload_json, prev_hash, hash)
		VALUES (?, 'fixture_event', 'test', 'fixture', '', '{}', '', ?)`, ts, strings.Repeat("d", 64))
	require.NoError(t, err)
	rep, err = Preflight(context.Background(), testPreflightOptions(st))
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, "fail", checkByName(t, rep, "event_chain").Status)
	assertPreflightSanitized(t, rep, fixtureForStore(t, st).dataDir)
}

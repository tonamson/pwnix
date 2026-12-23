package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
)

func testMasterKey(b byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = b + byte(i)
	}
	return key
}

func mustStoreSealer(t *testing.T, key []byte) *secrets.Sealer {
	t.Helper()
	s, err := secrets.New(key)
	require.NoError(t, err)
	return s
}

func openRawTestDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	require.NoError(t, db.Ping())
	return db
}

// newStoreBackupFixture creates a real migrated store with a sealed provider
// key, a sealed U8 channel token, an event chain and one encrypted U7 blob.
// It returns a consistent standalone snapshot DB plus the key material.
func newStoreBackupFixture(t *testing.T) (dir, snapshotPath string) {
	t.Helper()
	ctx := context.Background()
	dir = t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := Open(ctx, dbPath)
	require.NoError(t, err)
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

	sealer := mustStoreSealer(t, testMasterKey(1))
	origKey, err := sealer.Seal([]byte("provider-api-key-sentinel-0123456789"))
	require.NoError(t, err)
	extra, err := sealer.Seal([]byte(`{"X-Test":"value"}`))
	require.NoError(t, err)
	require.NoError(t, st.CreateProviderProfile(ctx, domain.ProviderProfile{
		ID: "p1", Name: "fixture-provider", Protocol: domain.ProtocolAnthropicMessages,
		BaseURL: "https://api.example.invalid/v1", APIKeyEncrypted: origKey,
		AuthStyle: domain.AuthXAPIKey, ExtraHeadersEncrypted: extra,
		DefaultModel: "model-x", Models: []string{"model-x"}, Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}))
	tokenPlain := []byte("123456:U8BotTokenSentinel-abcdefghij")
	sealedToken, err := sealer.Seal(tokenPlain)
	require.NoError(t, err)
	require.NoError(t, st.CreateNotificationChannel(ctx, domain.NotificationChannel{
		ID: "chan-1", Name: "Fixture Channel", Kind: "telegram",
		BotTokenEncrypted: sealedToken, ChatIDsJSON: `["12345"]`, Enabled: true,
		MinSeverity: domain.SeverityLow, NotifyOnJSON: domain.DefaultNotifyOnJSON,
		EngagementFilterJSON: `[]`, CreatedAt: now, UpdatedAt: now,
	}))
	_, err = st.AppendEvent(ctx, domain.Event{
		Ts: now, Kind: "fixture_event", ActorType: "test", ActorID: "fixture",
		PayloadJSON: `{"ok":true}`,
	})
	require.NoError(t, err)

	blobPlain := []byte("U7 encrypted blob plaintext sentinel 0123456789")
	sum := sha256.Sum256(blobPlain)
	blobID := hex.EncodeToString(sum[:])
	sealedBlob, err := sealer.Seal(blobPlain)
	require.NoError(t, err)
	blobDir := filepath.Join(dir, "blobs", "objects")
	require.NoError(t, os.MkdirAll(blobDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(blobDir, blobID), append([]byte("RTENC1"), sealedBlob...), 0o600))

	snapshotPath = filepath.Join(dir, "snapshot.db")
	require.NoError(t, st.SnapshotDB(ctx, snapshotPath))
	require.NoError(t, st.Close())
	return dir, snapshotPath
}

func TestExpectedSchemaVersionMatchesEmbeddedMigrations(t *testing.T) {
	expected := ExpectedSchemaVersion()
	require.Greater(t, expected, int64(0))
	st := newTestStore(t)
	var got int64
	require.NoError(t, st.DB().QueryRow(`SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&got))
	require.Equal(t, expected, got)
}

func TestSnapshotDBIncludesUncheckpointedWALRow(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	defer st.Close()

	_, err = st.DB().ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES('wal-sentinel','committed-in-wal','2026-12-24T10:00:00.000000000Z')`)
	require.NoError(t, err)
	// The live store stays open with WAL mode, so the committed row lives in
	// rt.db-wal and has not been merged into the main database file.
	var mode string
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode))
	require.Equal(t, "wal", mode)
	_, statErr := os.Stat(filepath.Join(dir, "rt.db-wal"))
	require.NoError(t, statErr, "expected an active WAL file")

	dest := filepath.Join(dir, "snapshot.db")
	require.NoError(t, st.SnapshotDB(ctx, dest))
	info, err := os.Stat(dest)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	raw := openRawTestDB(t, dest)
	defer raw.Close()
	var value string
	require.NoError(t, raw.QueryRow(`SELECT value FROM settings WHERE key='wal-sentinel'`).Scan(&value))
	require.Equal(t, "committed-in-wal", value)
	var integrity string
	require.NoError(t, raw.QueryRow(`PRAGMA integrity_check`).Scan(&integrity))
	require.Equal(t, "ok", integrity)

	// Snapshotting a live WAL-mode database may checkpoint the source WAL;
	// that is accepted. Committed data stays visible and writes continue.
	var liveValue string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT value FROM settings WHERE key='wal-sentinel'`).Scan(&liveValue))
	require.Equal(t, "committed-in-wal", liveValue)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES('post-snapshot','ok','2026-12-24T10:00:01.000000000Z')`)
	require.NoError(t, err)
	// The snapshot remains a point-in-time copy and does not include the later write.
	var postSnapshot int
	require.NoError(t, raw.QueryRow(`SELECT COUNT(*) FROM settings WHERE key='post-snapshot'`).Scan(&postSnapshot))
	require.Zero(t, postSnapshot)

	// Refuses to overwrite an existing snapshot destination.
	require.Error(t, st.SnapshotDB(ctx, dest))
}

func TestValidateRestoredDBValid(t *testing.T) {
	ctx := context.Background()
	dir, snapshot := newStoreBackupFixture(t)
	// Add a second encrypted dataset blob; DatasetBlobsVerified is explicitly a
	// sample count (one sample verified, not the total blob count).
	sealer := mustStoreSealer(t, testMasterKey(1))
	secondPlain := []byte("second U7 encrypted blob plaintext sentinel")
	secondSum := sha256.Sum256(secondPlain)
	secondID := hex.EncodeToString(secondSum[:])
	secondSealed, err := sealer.Seal(secondPlain)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "blobs", "objects", secondID), append([]byte("RTENC1"), secondSealed...), 0o600))

	validation, err := ValidateRestoredDB(ctx, snapshot, testMasterKey(1))
	require.NoError(t, err)
	require.Equal(t, ExpectedSchemaVersion(), validation.SchemaVersion)
	require.Equal(t, ExpectedSchemaVersion(), validation.ExpectedSchemaVersion)
	require.GreaterOrEqual(t, validation.EventCount, 1)
	require.GreaterOrEqual(t, validation.ProviderKeysVerified, 1)
	require.Equal(t, 1, validation.NotificationChannelsVerified)
	require.Equal(t, 1, validation.DatasetBlobsVerified, "dataset blob count is a sample count")
	require.Greater(t, validation.RequiredTables, 0)
}

func TestValidateRestoredDBEncryptionKeyMismatch(t *testing.T) {
	ctx := context.Background()
	_, snapshot := newStoreBackupFixture(t)
	_, err := ValidateRestoredDB(ctx, snapshot, testMasterKey(9))
	require.ErrorIs(t, err, ErrEncryptionKeyMismatch)
	// Not even a malformed key length is accepted.
	_, err = ValidateRestoredDB(ctx, snapshot, []byte("short"))
	require.ErrorIs(t, err, ErrEncryptionKeyMismatch)
}

func TestValidateRestoredDBSchemaMismatchFailsClosedWithoutMutation(t *testing.T) {
	ctx := context.Background()
	dir, snapshot := newStoreBackupFixture(t)

	cases := []struct {
		name   string
		mutate string
	}{
		{"newer_schema", fmt.Sprintf(`UPDATE goose_db_version SET version_id=%d WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`, ExpectedSchemaVersion()+1)},
		{"older_schema", `DELETE FROM goose_db_version WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`},
		{"missing_goose_table", `DROP TABLE goose_db_version`},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, fmt.Sprintf("schema-%d.db", i))
			data, err := os.ReadFile(snapshot)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, data, 0o600))
			raw := openRawTestDB(t, path)
			_, err = raw.Exec(tc.mutate)
			require.NoError(t, err)
			require.NoError(t, raw.Close())

			before, err := os.ReadFile(path)
			require.NoError(t, err)
			_, err = ValidateRestoredDB(ctx, path, testMasterKey(1))
			require.ErrorIs(t, err, ErrSchemaMismatch)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, before, after, "read-only validation must not mutate the staged DB")
		})
	}
}

func TestValidateRestoredDBDetectsTamperingAndMissingTable(t *testing.T) {
	ctx := context.Background()
	dir, snapshot := newStoreBackupFixture(t)

	t.Run("event_chain_tamper", func(t *testing.T) {
		path := filepath.Join(dir, "events.db")
		data, err := os.ReadFile(snapshot)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		raw := openRawTestDB(t, path)
		_, err = raw.Exec(`UPDATE events SET payload_json='{"tampered":true}' WHERE seq=1`)
		require.NoError(t, err)
		require.NoError(t, raw.Close())
		_, err = ValidateRestoredDB(ctx, path, testMasterKey(1))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrEventChainInvalid)
	})

	t.Run("missing_core_table", func(t *testing.T) {
		path := filepath.Join(dir, "missing-table.db")
		data, err := os.ReadFile(snapshot)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		raw := openRawTestDB(t, path)
		_, err = raw.Exec(`PRAGMA foreign_keys=OFF; DROP TABLE notification_channels`)
		require.NoError(t, err)
		require.NoError(t, raw.Close())
		_, err = ValidateRestoredDB(ctx, path, testMasterKey(1))
		require.ErrorIs(t, err, ErrSchemaMismatch)
	})

	t.Run("corrupt_database_file", func(t *testing.T) {
		path := filepath.Join(dir, "corrupt.db")
		require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte("not-sqlite"), 100), 0o600))
		_, err := ValidateRestoredDB(ctx, path, testMasterKey(1))
		require.Error(t, err)
	})
}

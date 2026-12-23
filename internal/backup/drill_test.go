package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
)

func liveTreeSnapshot(t *testing.T, dataDir string) map[string]treeFile {
	t.Helper()
	tree := snapshotTree(t, dataDir)
	// SQLite may refresh WAL/SHM bookkeeping while a reader opens the live DB;
	// these are explicitly excluded from backups and are not managed content.
	delete(tree, "rt.db-wal")
	delete(tree, "rt.db-shm")
	return tree
}

func TestDrillSucceedsAndCleansTemporaryDirs(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	workDir := filepath.Join(fx.Dir, "drill-work")
	// A second encrypted dataset blob proves DatasetBlobsDecrypted is a sample
	// count (one sample per objects directory), not the total blob count.
	secondPlain := []byte("second U7 drill blob plaintext sentinel")
	secondSealed, err := fx.Sealer.Seal(secondPlain)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(fx.DataDir, "blobs", "objects", shaHex(secondPlain)), append([]byte("RTENC1"), secondSealed...), 0o600))
	before := liveTreeSnapshot(t, fx.DataDir)

	summary, err := Drill(ctx, DrillOptions{
		DataDir: fx.DataDir, Passphrase: fx.Passphrase, WorkDir: workDir,
		Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	require.True(t, summary.Verified)
	require.True(t, summary.Restored)
	require.GreaterOrEqual(t, summary.Files, 10)
	require.Greater(t, summary.TotalBytes, int64(0))
	require.Equal(t, store.ExpectedSchemaVersion(), summary.SchemaVersion)
	require.GreaterOrEqual(t, summary.EventCount, 2)
	require.GreaterOrEqual(t, summary.ProviderKeysDecrypted, 1)
	require.Equal(t, 1, summary.NotificationChannelsDecrypted)
	require.Equal(t, 1, summary.DatasetBlobsDecrypted, "dataset blob count is a sample count")
	require.GreaterOrEqual(t, summary.Artifacts, 1)
	require.GreaterOrEqual(t, summary.Reports, 2)
	require.GreaterOrEqual(t, summary.Logs, 2)

	require.Equal(t, before, liveTreeSnapshot(t, fx.DataDir), "drill must not modify live data")
	entries, err := os.ReadDir(workDir)
	require.NoError(t, err)
	require.Empty(t, entries, "drill must remove its temporary work dirs")
}

func TestDrillFailsOnSchemaMismatch(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	_, err := fx.St.DB().ExecContext(ctx, `UPDATE goose_db_version SET version_id=? WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`, store.ExpectedSchemaVersion()+1)
	require.NoError(t, err)
	workDir := filepath.Join(fx.Dir, "drill-schema-work")
	_, err = Drill(ctx, DrillOptions{
		DataDir: fx.DataDir, Passphrase: fx.Passphrase, WorkDir: workDir,
		Now: func() time.Time { return fx.Now },
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrSchemaMismatch), "expected ErrSchemaMismatch, got %v", err)
	entries, readErr := os.ReadDir(workDir)
	require.NoError(t, readErr)
	require.Empty(t, entries)
}

func TestDrillFailsOnTamperedEncryptedBlob(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	blobPath := filepath.Join(fx.DataDir, "blobs", "objects", fx.BlobID)
	raw, err := os.ReadFile(blobPath)
	require.NoError(t, err)
	raw[len(raw)-1] ^= 0x01
	require.NoError(t, os.WriteFile(blobPath, raw, 0o600))
	workDir := filepath.Join(fx.Dir, "drill-blob-work")
	_, err = Drill(ctx, DrillOptions{
		DataDir: fx.DataDir, Passphrase: fx.Passphrase, WorkDir: workDir,
		Now: func() time.Time { return fx.Now },
	})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrEncryptionKeyMismatch)
	entries, readErr := os.ReadDir(workDir)
	require.NoError(t, readErr)
	require.Empty(t, entries)
}

func TestDrillFailsOnTamperedArtifactHash(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	require.NoError(t, os.WriteFile(filepath.Join(fx.DataDir, "artifacts", fx.ArtifactSHA), []byte("tampered artifact"), 0o600))
	workDir := filepath.Join(fx.Dir, "drill-artifact-work")
	_, err := Drill(ctx, DrillOptions{
		DataDir: fx.DataDir, Passphrase: fx.Passphrase, WorkDir: workDir,
		Now: func() time.Time { return fx.Now },
	})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrHashMismatch)
	entries, readErr := os.ReadDir(workDir)
	require.NoError(t, readErr)
	require.Empty(t, entries)
}

func TestDrillRejectsWeakPassphrase(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	_, err := Drill(ctx, DrillOptions{DataDir: fx.DataDir, Passphrase: []byte("short")})
	require.ErrorIs(t, err, ErrInvalidPassphrase)
}

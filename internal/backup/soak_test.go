package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
)

func soakBackupIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
	t.Helper()
	full := strings.TrimSpace(os.Getenv("PWNIX_SOAK_FULL")) == "1"
	def, max := defQuick, maxQuick
	if full {
		def, max = defFull, maxFull
	}
	if raw := strings.TrimSpace(os.Getenv("PWNIX_SOAK_ITER")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > max {
				n = max
			}
			return n
		}
	}
	return def
}

func TestSoakBackupWALActiveCreateRestoreAndDrill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	iter := soakBackupIterations(t, 3, 10, 10, 30)
	fx := newBackupFixture(t)
	var mode string
	require.NoError(t, fx.St.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode))
	require.Equal(t, "wal", mode)

	for i := 0; i < iter; i++ {
		key := fmt.Sprintf("soak-wal-key-%d", i)
		value := fmt.Sprintf("soak-wal-value-%d", i)
		require.NoError(t, fx.St.PutSetting(ctx, key, value, fx.Now.Add(time.Duration(i)*time.Second)))
		walPath := filepath.Join(fx.DataDir, "rt.db-wal")
		if info, err := os.Stat(walPath); err == nil {
			require.True(t, info.Mode().IsRegular())
		}

		archiveDir := filepath.Join(fx.Dir, fmt.Sprintf("soak-backups-%d", i))
		archive := filepath.Join(archiveDir, "soak.rtbak")
		manifest, err := Create(ctx, Options{
			DataDir: fx.DataDir, OutPath: archive, Passphrase: fx.Passphrase,
			KDFIterations: MinKDFIterations, IncludeLogs: true, Now: func() time.Time { return fx.Now },
		})
		require.NoError(t, err)
		require.Equal(t, store.ExpectedSchemaVersion(), manifest.DBSchemaVersion)
		require.Equal(t, fx.Now, manifest.CreatedAt)
		require.NotEmpty(t, manifest.Entries)

		require.NoError(t, Verify(ctx, archive, fx.Passphrase, VerifyOptions{}))
		inspected, err := Inspect(ctx, archive, fx.Passphrase)
		require.NoError(t, err)
		require.Equal(t, manifest, inspected)
		rawArchive, err := os.ReadFile(archive)
		require.NoError(t, err)
		require.NotContains(t, string(rawArchive), string(fx.Passphrase))
		require.NotContains(t, string(rawArchive), fx.ProviderPlain)
		require.NotContains(t, string(rawArchive), fx.BotTokenPlain)

		target := filepath.Join(fx.Dir, fmt.Sprintf("soak-restore-%d", i))
		summary, err := Restore(ctx, RestoreOptions{
			ArchivePath: archive, DataDir: target, Passphrase: fx.Passphrase,
			Now: func() time.Time { return fx.Now },
		})
		require.NoError(t, err)
		require.Equal(t, len(manifest.Entries), summary.Files)
		require.Equal(t, manifest.TotalBytes, summary.TotalBytes)
		require.Equal(t, store.ExpectedSchemaVersion(), summary.SchemaVersion)
		require.GreaterOrEqual(t, summary.EventCount, 2)

		restored, err := store.Open(ctx, filepath.Join(target, "rt.db"))
		require.NoError(t, err)
		require.NoError(t, restored.VerifyEventChain(ctx))
		for j := 0; j <= i; j++ {
			got, err := restored.GetSetting(ctx, fmt.Sprintf("soak-wal-key-%d", j))
			require.NoError(t, err, "restored WAL-committed setting %d", j)
			require.Equal(t, fmt.Sprintf("soak-wal-value-%d", j), got)
		}
		require.NoError(t, restored.Close())
	}

	// Full drill with the production KDF once; live data must stay untouched and
	// drill temporary directories must be removed.
	before := liveTreeSnapshot(t, fx.DataDir)
	workDir := filepath.Join(fx.Dir, "soak-drill-work")
	summary, err := Drill(ctx, DrillOptions{
		DataDir: fx.DataDir, Passphrase: fx.Passphrase, WorkDir: workDir,
		Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	require.True(t, summary.Verified)
	require.True(t, summary.Restored)
	require.Equal(t, store.ExpectedSchemaVersion(), summary.SchemaVersion)
	require.GreaterOrEqual(t, summary.EventCount, 2)
	require.Equal(t, before, liveTreeSnapshot(t, fx.DataDir))
	entries, err := os.ReadDir(workDir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestChaosBackupSchemaMismatchFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	fx := newBackupFixture(t)

	newTarget := func(name string) (string, string) {
		target := filepath.Join(fx.Dir, name)
		require.NoError(t, os.MkdirAll(target, 0o700))
		sentinel := filepath.Join(target, "unrelated-sentinel.txt")
		require.NoError(t, os.WriteFile(sentinel, []byte("keep-me"), 0o600))
		return target, sentinel
	}
	requireRestoreFailsClosed := func(archive, target string) {
		t.Helper()
		_, err := Restore(ctx, RestoreOptions{
			ArchivePath: archive, DataDir: target, Passphrase: fx.Passphrase,
			Now: func() time.Time { return fx.Now },
		})
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrSchemaMismatch), "expected ErrSchemaMismatch, got %v", err)
		entries, readErr := os.ReadDir(target)
		require.NoError(t, readErr)
		require.Len(t, entries, 1, "failed restore mutated target directory")
		require.Equal(t, "unrelated-sentinel.txt", entries[0].Name())
	}

	expected := store.ExpectedSchemaVersion()
	_, err := fx.St.DB().ExecContext(ctx, `UPDATE goose_db_version SET version_id=? WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`, expected+1)
	require.NoError(t, err)
	newerArchive := filepath.Join(fx.Dir, "newer-schema.rtbak")
	_, err = Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: newerArchive, Passphrase: fx.Passphrase,
		KDFIterations: MinKDFIterations, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	targetNewer, _ := newTarget("restore-newer-target")
	requireRestoreFailsClosed(newerArchive, targetNewer)

	_, err = fx.St.DB().ExecContext(ctx, `UPDATE goose_db_version SET version_id=? WHERE version_id=?`, expected, expected+1)
	require.NoError(t, err)
	_, err = fx.St.DB().ExecContext(ctx, `DELETE FROM goose_db_version WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`)
	require.NoError(t, err)
	olderArchive := filepath.Join(fx.Dir, "older-schema.rtbak")
	_, err = Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: olderArchive, Passphrase: fx.Passphrase,
		KDFIterations: MinKDFIterations, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	targetOlder, _ := newTarget("restore-older-target")
	requireRestoreFailsClosed(olderArchive, targetOlder)

	// Drill against the mismatched live schema must fail closed and clean up.
	workDir := filepath.Join(fx.Dir, "soak-schema-drill-work")
	_, err = Drill(ctx, DrillOptions{
		DataDir: fx.DataDir, Passphrase: fx.Passphrase, WorkDir: workDir,
		Now: func() time.Time { return fx.Now },
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrSchemaMismatch), "expected ErrSchemaMismatch from drill, got %v", err)
	entries, err := os.ReadDir(workDir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestSoakBackupManifestAndEntryCaps(t *testing.T) {
	sha := shaHex([]byte("soak-manifest-entry"))
	created := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	base := Manifest{
		SchemaVersion:   ManifestSchemaVersion,
		DBSchemaVersion: store.ExpectedSchemaVersion(),
		CreatedAt:       created,
		ToolVersion:     ToolVersion,
		Entries: []Entry{
			{Path: "rt.db", Size: 0, SHA256: sha, Kind: KindDatabase},
			{Path: "master.key", Size: 0, SHA256: sha, Kind: KindMasterKey},
			{Path: "auth.token", Size: 0, SHA256: sha, Kind: KindAuthToken},
		},
		TotalBytes: 0,
	}
	require.NoError(t, validateManifest(base))

	tooMany := base
	tooMany.Entries = make([]Entry, MaxArchiveEntries+1)
	err := validateManifest(tooMany)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrManifestInvalid), "expected entry-count ErrManifestInvalid, got %v", err)

	oversized := base
	oversized.Entries = append([]Entry(nil), base.Entries...)
	oversized.Entries[0].Size = MaxEntryBytes + 1
	oversized.TotalBytes = MaxEntryBytes + 1
	err = validateManifest(oversized)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrEntryTooLarge), "expected ErrEntryTooLarge, got %v", err)

	totalOverflow := base
	totalOverflow.Entries = append([]Entry(nil), base.Entries...)
	for i := 0; i < 9; i++ {
		totalOverflow.Entries = append(totalOverflow.Entries, Entry{
			Path: fmt.Sprintf("files/extra-%d", i), Size: MaxEntryBytes, SHA256: sha, Kind: KindFile,
		})
	}
	totalOverflow.TotalBytes = 9 * MaxEntryBytes
	err = validateManifest(totalOverflow)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrEntryTooLarge), "expected total archive cap ErrEntryTooLarge, got %v", err)

	traversal := base
	traversal.Entries = append(append([]Entry(nil), base.Entries...), Entry{
		Path: "../escape.txt", Size: 0, SHA256: sha, Kind: KindFile,
	})
	err = validateManifest(traversal)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrInvalidPath), "expected ErrInvalidPath, got %v", err)

	manifestTooLarge := make([]byte, MaxManifestBytes+1)
	_, err = parseManifestJSON(manifestTooLarge)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrEntryTooLarge), "expected manifest byte cap ErrEntryTooLarge, got %v", err)
}

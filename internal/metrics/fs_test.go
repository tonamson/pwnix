package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func writeMetricsFile(t *testing.T, path string, size int) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600))
}

func TestScanStorageCountsRegularFilesAndSkipsSymlinks(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	logDir := filepath.Join(dataDir, "logs")
	artifactsDir := filepath.Join(dataDir, "artifacts")
	backupDir := filepath.Join(dataDir, "backups")
	datasetDir := filepath.Join(dataDir, "datasets")
	objectsDir := filepath.Join(datasetDir, "objects")

	writeMetricsFile(t, filepath.Join(dataDir, "rt.db"), 100)
	writeMetricsFile(t, filepath.Join(dataDir, "rt.db-wal"), 20)
	writeMetricsFile(t, filepath.Join(dataDir, "rt.db-shm"), 10)
	writeMetricsFile(t, filepath.Join(dataDir, "other.bin"), 13)

	writeMetricsFile(t, filepath.Join(logDir, "rtd.jsonl"), 30)
	writeMetricsFile(t, filepath.Join(logDir, "rtw.jsonl.1"), 40)
	writeMetricsFile(t, filepath.Join(logDir, "ignored.jsonl"), 50)

	writeMetricsFile(t, filepath.Join(artifactsDir, "artifact-one"), 11)
	writeMetricsFile(t, filepath.Join(artifactsDir, "nested", "artifact-two"), 22)

	writeMetricsFile(t, filepath.Join(backupDir, "rt-backup-20260101T000000Z.rtbak"), 70)
	writeMetricsFile(t, filepath.Join(backupDir, "rt-backup-b.rtbak"), 5)
	writeMetricsFile(t, filepath.Join(backupDir, "ignored.rtbak"), 100)

	blobA := strings.Repeat("a", 64)
	blobB := strings.Repeat("b", 64)
	writeMetricsFile(t, filepath.Join(objectsDir, blobA), 7)
	writeMetricsFile(t, filepath.Join(objectsDir, blobB), 8)
	writeMetricsFile(t, filepath.Join(objectsDir, "not-a-blob"), 9)

	// Symlinks inside every managed directory must be skipped without
	// following them, including symlinked directories and allowlisted names.
	external := filepath.Join(base, "external")
	writeMetricsFile(t, filepath.Join(external, "secret.bin"), 1000)
	outsideFile := filepath.Join(external, "secret.bin")
	require.NoError(t, os.MkdirAll(external, 0o700))

	require.NoError(t, os.Symlink(outsideFile, filepath.Join(logDir, "rtd.jsonl.link")))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(artifactsDir, "symlink-artifact")))
	require.NoError(t, os.Symlink(external, filepath.Join(artifactsDir, "symlink-dir")))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(backupDir, "rt-backup-symlink.rtbak")))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(objectsDir, strings.Repeat("c", 64))))

	svc := &Service{
		DataDir:      dataDir,
		LogDir:       logDir,
		BackupDir:    backupDir,
		ArtifactsDir: artifactsDir,
		DatasetDir:   datasetDir,
	}
	storage, err := svc.scanStorage(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 100, storage.DBBytes)
	require.EqualValues(t, 20, storage.WALBytes)
	require.EqualValues(t, 10, storage.SHMBytes)
	require.EqualValues(t, 70, storage.LogsBytes)
	require.EqualValues(t, 2, storage.LogFiles)
	require.EqualValues(t, 33, storage.ArtifactsBytes)
	require.EqualValues(t, 2, storage.ArtifactsFiles)
	require.EqualValues(t, 75, storage.BackupsBytes)
	require.EqualValues(t, 2, storage.BackupsFiles)
	require.EqualValues(t, 15, storage.DatasetBlobsBytes)
	require.EqualValues(t, 2, storage.DatasetBlobsFiles)
	require.EqualValues(t, 495, storage.DataDirBytes)
	require.False(t, storage.Truncated)
	require.Equal(t, runtime.GOOS == "linux", storage.DiskSupported)
	if storage.DiskSupported {
		require.Positive(t, storage.DiskTotalBytes)
		require.GreaterOrEqual(t, storage.DiskFreeBytes, int64(0))
		require.LessOrEqual(t, storage.DiskFreeBytes, storage.DiskTotalBytes)
	} else {
		require.Zero(t, storage.DiskTotalBytes)
		require.Zero(t, storage.DiskFreeBytes)
	}

	raw, err := json.Marshal(storage)
	require.NoError(t, err)
	require.NotContains(t, string(raw), base)
	require.NotContains(t, string(raw), dataDir)
}

func TestScanStorageMissingDirsAndSymlinkRootsAreZero(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	svc := &Service{DataDir: missing}
	storage, err := svc.scanStorage(context.Background())
	require.NoError(t, err)
	require.Zero(t, storage.DBBytes)
	require.Zero(t, storage.LogsBytes)
	require.Zero(t, storage.ArtifactsBytes)
	require.Zero(t, storage.BackupsBytes)
	require.Zero(t, storage.DatasetBlobsBytes)
	require.Zero(t, storage.DataDirBytes)
	require.False(t, storage.Truncated)

	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	writeMetricsFile(t, filepath.Join(realDir, "blob"), 42)
	linkDir := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(realDir, linkDir))
	svc = &Service{
		DataDir:      base,
		LogDir:       linkDir,
		ArtifactsDir: linkDir,
		BackupDir:    linkDir,
		DatasetDir:   base, // objects dir missing
	}
	storage, err = svc.scanStorage(context.Background())
	require.NoError(t, err)
	require.Zero(t, storage.LogFiles)
	require.Zero(t, storage.ArtifactsFiles)
	require.Zero(t, storage.BackupsFiles)
	require.Zero(t, storage.DatasetBlobsFiles)
	// DataDir contains the real file and the symlinked directory's target is
	// outside DataDir in terms of traversal (the symlink itself is skipped).
	// Only the real regular file under base is counted.
	require.EqualValues(t, 42, storage.DataDirBytes)
}

func TestScanStorageMaxWalkEntriesTruncates(t *testing.T) {
	dataDir := t.TempDir()
	artifactsDir := filepath.Join(dataDir, "artifacts")
	for i := 1; i <= 5; i++ {
		writeMetricsFile(t, filepath.Join(artifactsDir, "file-"+string(rune('a'+i))), i)
	}
	svc := &Service{
		DataDir:        dataDir,
		ArtifactsDir:   artifactsDir,
		MaxWalkEntries: 2,
	}
	storage, err := svc.scanStorage(context.Background())
	require.NoError(t, err)
	require.True(t, storage.Truncated)
	require.EqualValues(t, 2, storage.ArtifactsFiles)
	require.EqualValues(t, 3, storage.ArtifactsBytes)
}

func TestScanStorageHonorsCanceledContext(t *testing.T) {
	dataDir := t.TempDir()
	writeMetricsFile(t, filepath.Join(dataDir, "artifacts", "file"), 10)
	svc := &Service{DataDir: dataDir, ArtifactsDir: filepath.Join(dataDir, "artifacts")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := svc.scanStorage(ctx)
	require.True(t, errors.Is(err, context.Canceled))
}

func TestScanStorageWorksWithArbitraryClockIndependentDirs(t *testing.T) {
	// Ensure scanStorage does not depend on Service.Now and applies default
	// subdirectories when only DataDir is supplied.
	dataDir := t.TempDir()
	writeMetricsFile(t, filepath.Join(dataDir, "logs", "rtd.jsonl"), 12)
	writeMetricsFile(t, filepath.Join(dataDir, "artifacts", "a"), 4)
	writeMetricsFile(t, filepath.Join(dataDir, "backups", "rt-backup-x.rtbak"), 6)
	writeMetricsFile(t, filepath.Join(dataDir, "datasets", "objects", strings.Repeat("d", 64)), 8)
	svc := &Service{DataDir: dataDir, Now: func() time.Time { return time.Time{} }}
	storage, err := svc.scanStorage(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 12, storage.LogsBytes)
	require.EqualValues(t, 4, storage.ArtifactsBytes)
	require.EqualValues(t, 6, storage.BackupsBytes)
	require.EqualValues(t, 8, storage.DatasetBlobsBytes)
	require.EqualValues(t, 30, storage.DataDirBytes)
}

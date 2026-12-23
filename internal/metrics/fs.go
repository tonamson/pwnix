package metrics

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	logFileNamePattern     = regexp.MustCompile(`^(rtd|rtw)\.jsonl(\.[1-9][0-9]*)?$`)
	backupFileNamePattern  = regexp.MustCompile(`^rt-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.rtbak$`)
	datasetBlobNamePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type walkBudget struct {
	max       int
	counted   int
	truncated bool
}

func (b *walkBudget) take() bool {
	if b == nil || b.max <= 0 {
		return true
	}
	if b.counted >= b.max {
		b.truncated = true
		return false
	}
	b.counted++
	return true
}

func cleanMetricsDir(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if abs, err := filepath.Abs(v); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(v)
}

func (s *Service) effectiveDirs() (dataDir, logDir, backupDir, artifactsDir, datasetDir string) {
	if s == nil {
		return "", "", "", "", ""
	}
	dataDir = cleanMetricsDir(s.DataDir)
	logDir = cleanMetricsDir(s.LogDir)
	backupDir = cleanMetricsDir(s.BackupDir)
	artifactsDir = cleanMetricsDir(s.ArtifactsDir)
	datasetDir = cleanMetricsDir(s.DatasetDir)
	if dataDir != "" {
		if logDir == "" {
			logDir = filepath.Join(dataDir, "logs")
		}
		if backupDir == "" {
			backupDir = filepath.Join(dataDir, "backups")
		}
		if artifactsDir == "" {
			artifactsDir = filepath.Join(dataDir, "artifacts")
		}
		if datasetDir == "" {
			datasetDir = filepath.Join(dataDir, "datasets")
		}
	}
	return dataDir, logDir, backupDir, artifactsDir, datasetDir
}

func regularFileSize(path string) (int64, error) {
	if strings.TrimSpace(path) == "" {
		return 0, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, nil
	}
	return info.Size(), nil
}

func scanFlatDir(ctx context.Context, dir string, match func(string) bool, budget *walkBudget) (files, bytes int64, err error) {
	if strings.TrimSpace(dir) == "" {
		return 0, 0, nil
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return files, bytes, err
		}
		name := entry.Name()
		if match != nil && !match(name) {
			continue
		}
		info, lerr := os.Lstat(filepath.Join(dir, name))
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return files, bytes, lerr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if !budget.take() {
			return files, bytes, nil
		}
		files++
		bytes += info.Size()
	}
	return files, bytes, nil
}

func scanTree(ctx context.Context, root string, match func(string) bool, budget *walkBudget) (files, bytes int64, err error) {
	if strings.TrimSpace(root) == "" {
		return 0, 0, nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, 0, nil
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if p == root {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if match != nil && !match(d.Name()) {
			return nil
		}
		finfo, ierr := d.Info()
		if ierr != nil {
			if errors.Is(ierr, os.ErrNotExist) {
				return nil
			}
			return ierr
		}
		if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() {
			return nil
		}
		if !budget.take() {
			return fs.SkipAll
		}
		files++
		bytes += finfo.Size()
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return files, bytes, err
	}
	return files, bytes, nil
}

// scanStorage walks only managed directories without following symlinks and
// reads metadata (never file contents). Missing or symlinked roots contribute
// zero. Total regular-file entries inspected are bounded by MaxWalkEntries;
// exceeding the cap sets Truncated and stops further counting.
func (s *Service) scanStorage(ctx context.Context) (StorageMetrics, error) {
	var out StorageMetrics
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	dataDir, logDir, backupDir, artifactsDir, datasetDir := s.effectiveDirs()
	var err error
	if dataDir != "" {
		if out.DBBytes, err = regularFileSize(filepath.Join(dataDir, "rt.db")); err != nil {
			return out, err
		}
		if out.WALBytes, err = regularFileSize(filepath.Join(dataDir, "rt.db-wal")); err != nil {
			return out, err
		}
		if out.SHMBytes, err = regularFileSize(filepath.Join(dataDir, "rt.db-shm")); err != nil {
			return out, err
		}
	}
	budget := &walkBudget{max: s.maxWalkEntries()}

	if out.LogFiles, out.LogsBytes, err = scanFlatDir(ctx, logDir, func(name string) bool {
		return logFileNamePattern.MatchString(name)
	}, budget); err != nil {
		return out, err
	}
	if out.ArtifactsFiles, out.ArtifactsBytes, err = scanTree(ctx, artifactsDir, nil, budget); err != nil {
		return out, err
	}
	if out.BackupsFiles, out.BackupsBytes, err = scanFlatDir(ctx, backupDir, func(name string) bool {
		return backupFileNamePattern.MatchString(name)
	}, budget); err != nil {
		return out, err
	}
	objectsDir := ""
	if datasetDir != "" {
		objectsDir = filepath.Join(datasetDir, "objects")
	}
	if out.DatasetBlobsFiles, out.DatasetBlobsBytes, err = scanFlatDir(ctx, objectsDir, func(name string) bool {
		return datasetBlobNamePattern.MatchString(name)
	}, budget); err != nil {
		return out, err
	}
	if _, out.DataDirBytes, err = scanTree(ctx, dataDir, nil, budget); err != nil {
		return out, err
	}
	out.Truncated = budget.truncated
	if err := ctx.Err(); err != nil {
		return out, err
	}
	diskPath := dataDir
	if diskPath == "" {
		diskPath = "."
	}
	out.DiskTotalBytes, out.DiskFreeBytes, out.DiskSupported = diskUsage(diskPath)
	return out, nil
}

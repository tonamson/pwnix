package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"pwnix/internal/store"
)

// Options configures archive creation.
type Options struct {
	DataDir       string
	OutPath       string
	BackupDir     string
	Passphrase    []byte
	KDFIterations int
	IncludeLogs   bool
	Now           func() time.Time
}

type collectedEntry struct {
	entry  Entry
	source string
}

type collector struct {
	ctx     context.Context
	entries map[string]collectedEntry
	seen    map[string]bool
}

func newCollector(ctx context.Context) *collector {
	return &collector{ctx: ctx, entries: map[string]collectedEntry{}, seen: map[string]bool{}}
}

func (c *collector) addFile(archivePath, sourcePath string, verifyArtifact, datasetObject bool) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if err := validateArchivePath(archivePath); err != nil {
		return err
	}
	if c.seen[archivePath] {
		return fmt.Errorf("%w: duplicate source path %s", ErrDuplicateEntry, archivePath)
	}
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return fmt.Errorf("backup: stat managed file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("backup: symlink rejected in managed data: %s", archivePath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("backup: non-regular file rejected in managed data: %s", archivePath)
	}
	if info.Size() < 0 || info.Size() > MaxEntryBytes {
		return fmt.Errorf("%w: %s", ErrEntryTooLarge, archivePath)
	}
	base := filepath.Base(archivePath)
	if datasetObject && !isLowerHex64(base) {
		return fmt.Errorf("%w: dataset object name must be 64 lowercase hex", ErrInvalidPath)
	}
	sum, err := hashFile(c.ctx, sourcePath)
	if err != nil {
		return err
	}
	if verifyArtifact && isHex64(base) && base != sum {
		return fmt.Errorf("%w: artifact %s does not match content hash", ErrHashMismatch, base)
	}
	e := Entry{Path: archivePath, Size: info.Size(), SHA256: sum, Kind: kindForPath(archivePath)}
	c.entries[archivePath] = collectedEntry{entry: e, source: sourcePath}
	c.seen[archivePath] = true
	return nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func hashFile(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("backup: open managed file: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("backup: hash managed file: %w", err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var logFilePattern = regexp.MustCompile(`^(rtd|rtw)\.jsonl.*$`)

func resolvedNow(now func() time.Time) time.Time {
	if now == nil {
		return time.Now().UTC()
	}
	t := now().UTC()
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t
}

// Create builds an encrypted .rtbak archive of the managed data directory.
func Create(ctx context.Context, opts Options) (Manifest, error) {
	var zero Manifest
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := validatePassphrase(opts.Passphrase); err != nil {
		return zero, err
	}
	iterations := opts.KDFIterations
	if iterations == 0 {
		iterations = DefaultKDFIterations
	}
	if err := validateKDFIterations(iterations); err != nil {
		return zero, fmt.Errorf("backup: invalid KDF iterations: %w", err)
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		return zero, errors.New("backup: data directory is required")
	}
	dataDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return zero, fmt.Errorf("backup: resolve data directory: %w", err)
	}
	dataInfo, err := os.Lstat(dataDir)
	if err != nil {
		return zero, fmt.Errorf("backup: stat data directory: %w", err)
	}
	if dataInfo.Mode()&os.ModeSymlink != 0 || !dataInfo.IsDir() {
		return zero, errors.New("backup: data directory must be a real directory")
	}
	now := resolvedNow(opts.Now)
	if strings.TrimSpace(opts.OutPath) == "" && strings.TrimSpace(opts.BackupDir) == "" {
		opts.BackupDir = filepath.Join(dataDir, "backups")
	}

	outPath, backupDirCreated, err := resolveCreateOutput(opts, now)
	if err != nil {
		return zero, err
	}
	_ = backupDirCreated
	outParent := filepath.Dir(outPath)
	if err := ensureOutputDir(outParent); err != nil {
		return zero, err
	}
	if _, err := os.Lstat(outPath); err == nil {
		return zero, ErrArchiveExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return zero, fmt.Errorf("backup: inspect output path: %w", err)
	}

	masterKey, err := readRequiredSecretFile(filepath.Join(dataDir, "master.key"), 32, 32)
	if err != nil {
		return zero, fmt.Errorf("backup: master.key: %w", err)
	}
	authToken, err := readRequiredSecretFile(filepath.Join(dataDir, "auth.token"), 1, 1<<20)
	if err != nil {
		return zero, fmt.Errorf("backup: auth.token: %w", err)
	}

	snapDir, err := os.MkdirTemp("", "rtbackup-snap-*")
	if err != nil {
		return zero, fmt.Errorf("backup: create snapshot temp dir: %w", err)
	}
	defer os.RemoveAll(snapDir)
	if err := os.Chmod(snapDir, 0o700); err != nil {
		return zero, fmt.Errorf("backup: secure snapshot temp dir: %w", err)
	}
	snapshotPath := filepath.Join(snapDir, "rt.db")
	if err := store.SnapshotDBFile(ctx, filepath.Join(dataDir, "rt.db"), snapshotPath); err != nil {
		return zero, fmt.Errorf("backup: snapshot database: %w", err)
	}
	if info, err := os.Stat(snapshotPath); err != nil || !info.Mode().IsRegular() {
		return zero, errors.New("backup: snapshot output invalid")
	}
	tmpMaster := filepath.Join(snapDir, "master.key")
	tmpAuth := filepath.Join(snapDir, "auth.token")
	if err := os.WriteFile(tmpMaster, masterKey, 0o600); err != nil {
		return zero, fmt.Errorf("backup: stage master key: %w", err)
	}
	if err := os.WriteFile(tmpAuth, authToken, 0o600); err != nil {
		return zero, fmt.Errorf("backup: stage auth token: %w", err)
	}

	col := newCollector(ctx)
	if err := col.addFile("rt.db", snapshotPath, false, false); err != nil {
		return zero, err
	}
	if err := col.addFile("master.key", tmpMaster, false, false); err != nil {
		return zero, err
	}
	if err := col.addFile("auth.token", tmpAuth, false, false); err != nil {
		return zero, err
	}

	if err := collectArtifacts(ctx, col, filepath.Join(dataDir, "artifacts")); err != nil {
		return zero, err
	}
	if err := collectReports(ctx, col, filepath.Join(dataDir, "reports")); err != nil {
		return zero, err
	}
	if opts.IncludeLogs {
		logSource := strings.TrimSpace(os.Getenv("PWNIX_LOG_DIR"))
		if logSource == "" {
			logSource = filepath.Join(dataDir, "logs")
		} else if !filepath.IsAbs(logSource) {
			return zero, errors.New("backup: PWNIX_LOG_DIR must be absolute")
		}
		if err := collectLogs(ctx, col, logSource); err != nil {
			return zero, err
		}
	}
	datasetDir, err := resolveManagedDirEnv("PWNIX_DATASET_DIR", filepath.Join(dataDir, "datasets"))
	if err != nil {
		return zero, err
	}
	if err := collectDatasetOrBlobRoot(ctx, col, datasetDir, "datasets"); err != nil {
		return zero, err
	}
	blobDir, err := resolveManagedDirEnv("PWNIX_TRAJECTORY_BLOB_DIR", filepath.Join(dataDir, "blobs"))
	if err != nil {
		return zero, err
	}
	if err := collectDatasetOrBlobRoot(ctx, col, blobDir, "blobs"); err != nil {
		return zero, err
	}
	if err := collectOtherManaged(ctx, col, dataDir); err != nil {
		return zero, err
	}

	entries := make([]collectedEntry, 0, len(col.entries))
	for _, ce := range col.entries {
		entries = append(entries, ce)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].entry.Path < entries[j].entry.Path })
	manifest := Manifest{
		SchemaVersion: ManifestSchemaVersion, DBSchemaVersion: store.ExpectedSchemaVersion(),
		CreatedAt: now, ToolVersion: ToolVersion,
	}
	sources := make(map[string]string, len(entries))
	for _, ce := range entries {
		manifest.Entries = append(manifest.Entries, ce.entry)
		manifest.TotalBytes += ce.entry.Size
		sources[ce.entry.Path] = ce.source
	}
	if err := validateManifest(manifest); err != nil {
		return zero, err
	}

	tmp, err := os.CreateTemp(outParent, "."+filepath.Base(outPath)+".tmp-*")
	if err != nil {
		return zero, fmt.Errorf("backup: create temp archive: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return zero, fmt.Errorf("backup: secure temp archive: %w", err)
	}
	if err := writeEncryptedArchive(ctx, tmp, opts.Passphrase, iterations, DefaultChunkSize, manifest, sources); err != nil {
		_ = tmp.Close()
		return zero, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return zero, fmt.Errorf("backup: sync archive: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return zero, fmt.Errorf("backup: close archive: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return zero, fmt.Errorf("backup: secure archive: %w", err)
	}
	if err := os.Link(tmpName, outPath); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return zero, ErrArchiveExists
		}
		return zero, fmt.Errorf("backup: publish archive: %w", err)
	}
	if err := os.Chmod(outPath, 0o600); err != nil {
		return zero, fmt.Errorf("backup: secure published archive: %w", err)
	}
	return manifest, nil
}

func resolveCreateOutput(opts Options, now time.Time) (string, bool, error) {
	if strings.TrimSpace(opts.OutPath) != "" {
		out, err := filepath.Abs(opts.OutPath)
		if err != nil {
			return "", false, fmt.Errorf("backup: resolve output path: %w", err)
		}
		return out, false, nil
	}
	if strings.TrimSpace(opts.BackupDir) == "" {
		return "", false, errors.New("backup: output path or backup directory is required")
	}
	backupDir, err := filepath.Abs(opts.BackupDir)
	if err != nil {
		return "", false, fmt.Errorf("backup: resolve backup directory: %w", err)
	}
	created := false
	info, err := os.Lstat(backupDir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			return "", false, fmt.Errorf("backup: create backup directory: %w", err)
		}
		if err := os.Chmod(backupDir, 0o700); err != nil {
			return "", false, fmt.Errorf("backup: secure backup directory: %w", err)
		}
		created = true
	case err != nil:
		return "", false, fmt.Errorf("backup: inspect backup directory: %w", err)
	default:
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", false, errors.New("backup: backup directory must be a real directory")
		}
	}
	name := "rt-backup-" + now.UTC().Format("20060102T150405Z") + ".rtbak"
	return filepath.Join(backupDir, name), created, nil
}

func ensureOutputDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("backup: output directory must be a real directory")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("backup: inspect output directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("backup: create output directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("backup: secure output directory: %w", err)
	}
	return nil
}

func readRequiredSecretFile(path string, minSize, maxSize int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("must be a regular file, not a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("has insecure permissions %o", info.Mode().Perm())
	}
	if info.Size() < minSize || info.Size() > maxSize {
		return nil, fmt.Errorf("size %d out of range", info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) < minSize || int64(len(data)) > maxSize {
		return nil, errors.New("size out of range")
	}
	if minSize == 1 && len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("is empty")
	}
	return data, nil
}

func resolveManagedDirEnv(envName, fallback string) (string, error) {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return fallback, nil
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("backup: %s must be an absolute path", envName)
	}
	return filepath.Clean(raw), nil
}

func walkRegularTree(ctx context.Context, root, archivePrefix string, skipTemp bool, add func(archivePath, sourcePath string) error) error {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("backup: inspect managed directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("backup: symlink rejected in managed data: %s", archivePrefix)
	}
	if !info.IsDir() {
		return fmt.Errorf("backup: managed root is not a directory: %s", archivePrefix)
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("backup: walk managed directory: %w", walkErr)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup: symlink rejected in managed data: %s", p)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("backup: non-regular file rejected in managed data: %s", p)
		}
		if skipTemp && isTempOrStagingName(d.Name()) {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		return add(archivePrefix+"/"+filepath.ToSlash(rel), p)
	})
}

func collectArtifacts(ctx context.Context, col *collector, root string) error {
	return walkRegularTree(ctx, root, "artifacts", true, func(archivePath, sourcePath string) error {
		return col.addFile(archivePath, sourcePath, true, false)
	})
}

func collectReports(ctx context.Context, col *collector, root string) error {
	return walkRegularTree(ctx, root, "reports", true, func(archivePath, sourcePath string) error {
		return col.addFile(archivePath, sourcePath, false, false)
	})
}

func collectLogs(ctx context.Context, col *collector, root string) error {
	return walkRegularTree(ctx, root, "logs", true, func(archivePath, sourcePath string) error {
		if !logFilePattern.MatchString(filepath.Base(archivePath)) {
			return nil
		}
		return col.addFile(archivePath, sourcePath, false, false)
	})
}

func collectObjectsDir(ctx context.Context, col *collector, objectsDir, archiveObjectsPrefix string) error {
	info, err := os.Lstat(objectsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("backup: inspect dataset objects directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("backup: symlink rejected in managed data: %s", archiveObjectsPrefix)
	}
	if !info.IsDir() {
		return fmt.Errorf("backup: dataset objects root is not a directory: %s", archiveObjectsPrefix)
	}
	entries, err := os.ReadDir(objectsDir)
	if err != nil {
		return fmt.Errorf("backup: read dataset objects directory: %w", err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup: symlink rejected in managed data: %s", filepath.Join(objectsDir, name))
		}
		if isTempOrStagingName(name) {
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("backup: non-regular entry rejected in dataset objects: %s", name)
		}
		if !isLowerHex64(name) {
			return fmt.Errorf("%w: dataset object name must be 64 lowercase hex", ErrInvalidPath)
		}
		if err := col.addFile(archiveObjectsPrefix+"/"+name, filepath.Join(objectsDir, name), false, true); err != nil {
			return err
		}
	}
	return nil
}

func collectDatasetOrBlobRoot(ctx context.Context, col *collector, root, archivePrefix string) error {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("backup: inspect managed directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("backup: symlink rejected in managed data: %s", archivePrefix)
	}
	if !info.IsDir() {
		return fmt.Errorf("backup: managed root is not a directory: %s", archivePrefix)
	}
	if err := collectObjectsDir(ctx, col, filepath.Join(root, "objects"), archivePrefix+"/objects"); err != nil {
		return err
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("backup: walk managed directory: %w", walkErr)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup: symlink rejected in managed data: %s", p)
		}
		if d.IsDir() {
			if filepath.ToSlash(rel) == "objects" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("backup: non-regular file rejected in managed data: %s", p)
		}
		if isTempOrStagingName(d.Name()) {
			return nil
		}
		archivePath := archivePrefix + "/" + filepath.ToSlash(rel)
		return col.addFile(archivePath, p, false, false)
	})
	return err
}

func collectOtherManaged(ctx context.Context, col *collector, dataDir string) error {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return fmt.Errorf("backup: read data directory: %w", err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		if skipTopLevelDataName(name) {
			continue
		}
		path := filepath.Join(dataDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("backup: stat managed entry: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup: symlink rejected in managed data: %s", name)
		}
		if info.IsDir() {
			if err := walkRegularTree(ctx, path, name, true, func(archivePath, sourcePath string) error {
				return col.addFile(archivePath, sourcePath, false, false)
			}); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("backup: non-regular file rejected in managed data: %s", name)
		}
		if isTempOrStagingName(name) {
			continue
		}
		if err := col.addFile(name, path, false, false); err != nil {
			return err
		}
	}
	return nil
}

func skipTopLevelDataName(name string) bool {
	switch name {
	case "rt.db", "rt.db-wal", "rt.db-shm", "rt.db-journal", "master.key", "auth.token",
		"artifacts", "reports", "logs", "datasets", "blobs", "backups", "tmp", ".tmp":
		return true
	}
	if isTempOrStagingName(name) {
		return true
	}
	return false
}

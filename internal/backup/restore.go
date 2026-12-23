package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pwnix/internal/store"
)

// Sentinels mirrored from store for restore callers.
var (
	ErrSchemaMismatch        = store.ErrSchemaMismatch
	ErrEncryptionKeyMismatch = store.ErrEncryptionKeyMismatch
	ErrEventChainInvalid     = store.ErrEventChainInvalid
	ErrIntegrityCheckFailed  = store.ErrIntegrityCheckFailed
)

// RestoreOptions configures restoring an archive into DataDir.
type RestoreOptions struct {
	ArchivePath string
	DataDir     string
	Passphrase  []byte
	Force       bool
	Now         func() time.Time
}

// RestoreSummary reports sanitized restore counts without paths or secrets.
type RestoreSummary struct {
	Files                        int   `json:"files"`
	TotalBytes                   int64 `json:"total_bytes"`
	SchemaVersion                int64 `json:"schema_version"`
	EventCount                   int   `json:"event_count"`
	ProviderKeysVerified         int   `json:"provider_keys_verified"`
	NotificationChannelsVerified int   `json:"notification_channels_verified"`
	// DatasetBlobsVerified is the number of U7 encrypted dataset blob samples
	// successfully decrypted with the restored master key (0 or 1 per restored
	// blobs/objects or datasets/objects directory). It is a sample count, not
	// the total number of dataset blobs in the archive.
	DatasetBlobsVerified int `json:"dataset_blobs_verified"`
	OldEntriesPreserved  int `json:"old_entries_preserved"`
}

// restoreStagingMkdirTemp is a test seam over os.MkdirTemp. Restore always
// stages inside DataDir so the staging tree shares DataDir's filesystem
// (uninterrupted rename during swap) and never needs write access to DataDir's
// parent (for example container /data whose parent / is unwritable and a
// different mount).
var restoreStagingMkdirTemp = os.MkdirTemp

func createRestoreStaging(dataDir string) (string, error) {
	dir, err := restoreStagingMkdirTemp(dataDir, ".restore-staging-*")
	if err != nil {
		return "", fmt.Errorf("backup: create staging directory inside restore data directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("backup: secure staging directory: %w", err)
	}
	return dir, nil
}

var managedCoreTopLevels = []string{
	"rt.db", "rt.db-wal", "rt.db-shm", "rt.db-journal",
	"master.key", "auth.token",
	"artifacts", "reports", "logs", "datasets", "blobs",
}

func stagingSink(ctx context.Context, stagingDir string) extractSink {
	return func(e Entry, content io.Reader) error {
		if err := validateArchivePath(e.Path); err != nil {
			return err
		}
		target := filepath.Join(stagingDir, filepath.FromSlash(e.Path))
		rel, err := filepath.Rel(stagingDir, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return fmt.Errorf("%w: %s", ErrInvalidPath, e.Path)
		}
		parent := filepath.Dir(target)
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("backup: create staging directory: %w", err)
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("backup: create staged file: %w", err)
		}
		buf := make([]byte, 32*1024)
		for {
			if err := ctx.Err(); err != nil {
				_ = f.Close()
				return err
			}
			n, rerr := content.Read(buf)
			if n > 0 {
				if _, werr := f.Write(buf[:n]); werr != nil {
					_ = f.Close()
					return fmt.Errorf("backup: write staged file: %w", werr)
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				_ = f.Close()
				return fmt.Errorf("backup: read staged entry: %w", rerr)
			}
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return fmt.Errorf("backup: secure staged file: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("backup: close staged file: %w", err)
		}
		return nil
	}
}

func tightenStagingModes(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink in staging", ErrSymlinkEntry)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.Chmod(p, 0o700)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: non-regular staged entry", ErrSymlinkEntry)
		}
		return os.Chmod(p, 0o600)
	})
}

func readStagedSecret(path string, exactSize int, requireNonEmpty bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("backup: staged secret missing: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("backup: staged secret must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("backup: staged secret has unsafe permissions %o", info.Mode().Perm())
	}
	if exactSize > 0 && info.Size() != int64(exactSize) {
		return nil, fmt.Errorf("backup: staged secret has unexpected size %d", info.Size())
	}
	if info.Size() > 1<<20 {
		return nil, errors.New("backup: staged secret too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("backup: read staged secret: %w", err)
	}
	if exactSize > 0 && len(data) != exactSize {
		return nil, fmt.Errorf("backup: staged secret has unexpected size %d", len(data))
	}
	if requireNonEmpty && (len(data) == 0 || len(bytes.TrimSpace(data)) == 0) {
		return nil, errors.New("backup: staged token is empty")
	}
	return data, nil
}

func topLevelsForManifest(m Manifest) []string {
	set := map[string]bool{}
	for _, e := range m.Entries {
		top := strings.SplitN(e.Path, "/", 2)[0]
		set[top] = true
	}
	out := make([]string, 0, len(set))
	for top := range set {
		out = append(out, top)
	}
	sort.Strings(out)
	return out
}

// Restore validates and extracts an archive into a staging directory created
// inside DataDir (same filesystem, writable without parent-directory access),
// performs read-only database/event/encryption validation before any store
// open or migration, then swaps staged files into place.
func Restore(ctx context.Context, opts RestoreOptions) (RestoreSummary, error) {
	var zero RestoreSummary
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := validatePassphrase(opts.Passphrase); err != nil {
		return zero, err
	}
	if strings.TrimSpace(opts.ArchivePath) == "" {
		return zero, errors.New("backup: archive path is required")
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		return zero, errors.New("backup: restore data directory is required")
	}
	absDataDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return zero, fmt.Errorf("backup: resolve restore data directory: %w", err)
	}
	dataDirCreated := false
	dataInfo, statErr := os.Lstat(absDataDir)
	switch {
	case errors.Is(statErr, os.ErrNotExist):
		if err := os.MkdirAll(absDataDir, 0o700); err != nil {
			return zero, fmt.Errorf("backup: create restore data directory: %w", err)
		}
		if err := os.Chmod(absDataDir, 0o700); err != nil {
			_ = os.Remove(absDataDir)
			return zero, fmt.Errorf("backup: secure restore data directory: %w", err)
		}
		dataDirCreated = true
	case statErr != nil:
		return zero, fmt.Errorf("backup: inspect restore data directory: %w", statErr)
	default:
		if dataInfo.Mode()&os.ModeSymlink != 0 || !dataInfo.IsDir() {
			return zero, errors.New("backup: restore target must be a real directory")
		}
	}
	staging, err := createRestoreStaging(absDataDir)
	if err != nil {
		if dataDirCreated {
			_ = os.Remove(absDataDir)
		}
		return zero, err
	}
	defer func() {
		_ = os.RemoveAll(staging)
		if dataDirCreated {
			_ = os.Remove(absDataDir)
		}
	}()

	expectedSchema := store.ExpectedSchemaVersion()
	manifest, err := walkArchive(ctx, opts.ArchivePath, opts.Passphrase, func(m Manifest) error {
		if m.DBSchemaVersion != expectedSchema {
			return fmt.Errorf("%w: archive database schema version %d, expected %d", ErrSchemaMismatch, m.DBSchemaVersion, expectedSchema)
		}
		return nil
	}, stagingSink(ctx, staging))
	if err != nil {
		return zero, err
	}
	if err := tightenStagingModes(staging); err != nil {
		return zero, err
	}
	masterKey, err := readStagedSecret(filepath.Join(staging, "master.key"), 32, false)
	if err != nil {
		return zero, err
	}
	if _, err := readStagedSecret(filepath.Join(staging, "auth.token"), 0, true); err != nil {
		return zero, err
	}
	stagedDB := filepath.Join(staging, "rt.db")
	dbInfo, err := os.Lstat(stagedDB)
	if err != nil || dbInfo.Mode()&os.ModeSymlink != 0 || !dbInfo.Mode().IsRegular() {
		return zero, errors.New("backup: staged database is missing or not a regular file")
	}
	validation, err := store.ValidateRestoredDB(ctx, stagedDB, masterKey)
	if err != nil {
		return zero, err
	}

	summary := RestoreSummary{
		Files:                        len(manifest.Entries),
		TotalBytes:                   manifest.TotalBytes,
		SchemaVersion:                validation.SchemaVersion,
		EventCount:                   validation.EventCount,
		ProviderKeysVerified:         validation.ProviderKeysVerified,
		NotificationChannelsVerified: validation.NotificationChannelsVerified,
		DatasetBlobsVerified:         validation.DatasetBlobsVerified,
	}
	now := resolvedNow(opts.Now)
	oldCount, err := swapRestore(ctx, staging, absDataDir, topLevelsForManifest(manifest), opts.Force, now, os.Rename)
	if err != nil {
		return zero, err
	}
	summary.OldEntriesPreserved = oldCount
	return summary, nil
}

func swapRestore(ctx context.Context, stagingDir, dataDir string, topLevels []string, force bool, now time.Time, rename func(string, string) error) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if rename == nil {
		rename = os.Rename
	}
	// Normalize and validate top-level names.
	topSet := map[string]bool{}
	var tops []string
	for _, name := range topLevels {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || isTempOrStagingName(name) {
			return 0, fmt.Errorf("%w: invalid top-level restore name", ErrInvalidPath)
		}
		if topSet[name] {
			continue
		}
		topSet[name] = true
		tops = append(tops, name)
	}
	sort.Strings(tops)

	// Staging must contain exactly the manifest top-level entries.
	stagedEntries, err := os.ReadDir(stagingDir)
	if err != nil {
		return 0, fmt.Errorf("backup: read staging directory: %w", err)
	}
	stagedNames := map[string]bool{}
	for _, e := range stagedEntries {
		stagedNames[e.Name()] = true
		if !topSet[e.Name()] {
			return 0, fmt.Errorf("%w: unexpected staged entry", ErrUnexpectedEntry)
		}
	}
	for _, top := range tops {
		if !stagedNames[top] {
			return 0, fmt.Errorf("%w: staged entry missing %s", ErrCorruptArchive, top)
		}
	}

	dataInfo, statErr := os.Lstat(dataDir)
	createdTarget := false
	switch {
	case errors.Is(statErr, os.ErrNotExist):
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return 0, fmt.Errorf("backup: create restore target: %w", err)
		}
		if err := os.Chmod(dataDir, 0o700); err != nil {
			return 0, fmt.Errorf("backup: secure restore target: %w", err)
		}
		createdTarget = true
	case statErr != nil:
		return 0, fmt.Errorf("backup: inspect restore target: %w", statErr)
	default:
		if dataInfo.Mode()&os.ModeSymlink != 0 || !dataInfo.IsDir() {
			return 0, errors.New("backup: restore target must be a real directory")
		}
	}

	cleanupCreatedTarget := func() {
		if createdTarget {
			_ = os.Remove(dataDir)
		}
	}

	candidateSet := map[string]bool{}
	for _, name := range managedCoreTopLevels {
		candidateSet[name] = true
	}
	for _, name := range tops {
		candidateSet[name] = true
	}
	var candidates []string
	for name := range candidateSet {
		candidates = append(candidates, name)
	}
	sort.Strings(candidates)

	var conflicts []string
	if !createdTarget {
		for _, name := range candidates {
			if _, err := os.Lstat(filepath.Join(dataDir, name)); err == nil {
				conflicts = append(conflicts, name)
			} else if !errors.Is(err, os.ErrNotExist) {
				cleanupCreatedTarget()
				return 0, fmt.Errorf("backup: inspect restore target entry: %w", err)
			}
		}
	}
	if len(conflicts) > 0 && !force {
		cleanupCreatedTarget()
		return 0, fmt.Errorf("%w: %s", ErrTargetExists, strings.Join(conflicts, ", "))
	}

	oldDir := ""
	movedOld := []string{}
	movedStaged := []string{}
	removeOldDirIfEmpty := func() {
		if oldDir != "" {
			_ = os.Remove(oldDir)
		}
	}
	rollback := func() error {
		var problems []string
		for i := len(movedStaged) - 1; i >= 0; i-- {
			name := movedStaged[i]
			if err := rename(filepath.Join(dataDir, name), filepath.Join(stagingDir, name)); err != nil {
				problems = append(problems, fmt.Sprintf("staged %s: %v", name, err))
			}
		}
		for i := len(movedOld) - 1; i >= 0; i-- {
			name := movedOld[i]
			if err := rename(filepath.Join(oldDir, name), filepath.Join(dataDir, name)); err != nil {
				problems = append(problems, fmt.Sprintf("old %s: %v", name, err))
			}
		}
		if len(problems) == 0 {
			removeOldDirIfEmpty()
			cleanupCreatedTarget()
			return nil
		}
		return errors.New(strings.Join(problems, "; "))
	}

	if force && len(conflicts) > 0 {
		stamp := now.UTC().Format("20060102T150405Z")
		base := filepath.Join(dataDir, ".restore-old-"+stamp)
		oldDir = base
		for suffix := 1; ; suffix++ {
			if _, err := os.Lstat(oldDir); errors.Is(err, os.ErrNotExist) {
				break
			} else if err != nil {
				cleanupCreatedTarget()
				return 0, fmt.Errorf("backup: inspect old restore directory: %w", err)
			}
			oldDir = fmt.Sprintf("%s.%d", base, suffix)
		}
		if err := os.Mkdir(oldDir, 0o700); err != nil {
			cleanupCreatedTarget()
			return 0, fmt.Errorf("backup: create old restore directory: %w", err)
		}
		if err := os.Chmod(oldDir, 0o700); err != nil {
			_ = os.Remove(oldDir)
			cleanupCreatedTarget()
			return 0, fmt.Errorf("backup: secure old restore directory: %w", err)
		}
		for _, name := range conflicts {
			if err := ctx.Err(); err != nil {
				if rbErr := rollback(); rbErr != nil {
					return 0, fmt.Errorf("%w; rollback: %v", err, rbErr)
				}
				return 0, err
			}
			if err := rename(filepath.Join(dataDir, name), filepath.Join(oldDir, name)); err != nil {
				if rbErr := rollback(); rbErr != nil {
					return 0, fmt.Errorf("backup: move old managed entry: %w; rollback: %v", err, rbErr)
				}
				return 0, fmt.Errorf("backup: move old managed entry: %w", err)
			}
			movedOld = append(movedOld, name)
		}
	}

	for _, top := range tops {
		if err := ctx.Err(); err != nil {
			if rbErr := rollback(); rbErr != nil {
				return 0, fmt.Errorf("%w; rollback: %v", err, rbErr)
			}
			return 0, err
		}
		dest := filepath.Join(dataDir, top)
		if _, err := os.Lstat(dest); err == nil {
			rbErr := rollback()
			if rbErr != nil {
				return 0, fmt.Errorf("backup: restore target path exists; rollback: %v", rbErr)
			}
			return 0, fmt.Errorf("backup: restore target path unexpectedly exists: %s", top)
		} else if !errors.Is(err, os.ErrNotExist) {
			rbErr := rollback()
			if rbErr != nil {
				return 0, fmt.Errorf("backup: inspect target path; rollback: %v", rbErr)
			}
			return 0, fmt.Errorf("backup: inspect target path: %w", err)
		}
		if err := rename(filepath.Join(stagingDir, top), dest); err != nil {
			rbErr := rollback()
			if rbErr != nil {
				return 0, fmt.Errorf("backup: move staged entry into place: %w; rollback: %v", err, rbErr)
			}
			return 0, fmt.Errorf("backup: move staged entry into place: %w", err)
		}
		movedStaged = append(movedStaged, top)
	}
	return len(movedOld), nil
}

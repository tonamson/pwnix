package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// DrillOptions configures a backup/verify/restore drill.
type DrillOptions struct {
	DataDir    string
	Passphrase []byte
	WorkDir    string
	Now        func() time.Time
}

// DrillSummary reports sanitized drill results without paths or secrets.
type DrillSummary struct {
	Verified                      bool  `json:"verified"`
	Restored                      bool  `json:"restored"`
	Files                         int   `json:"files"`
	TotalBytes                    int64 `json:"total_bytes"`
	SchemaVersion                 int64 `json:"schema_version"`
	EventCount                    int   `json:"event_count"`
	ProviderKeysDecrypted         int   `json:"provider_keys_decrypted"`
	NotificationChannelsDecrypted int   `json:"notification_channels_decrypted"`
	// DatasetBlobsDecrypted is the number of U7 encrypted dataset blob samples
	// decrypted during the drill (up to one sample per restored blobs/objects
	// and datasets/objects directory). It is a sample count, not the total
	// number of dataset blobs in the manifest.
	DatasetBlobsDecrypted int `json:"dataset_blobs_decrypted"`
	Artifacts             int `json:"artifacts"`
	Reports               int `json:"reports"`
	Logs                  int `json:"logs"`
}

// Drill performs a full create -> verify -> restore drill into temporary
// directories without modifying the live data directory.
func Drill(ctx context.Context, opts DrillOptions) (DrillSummary, error) {
	var zero DrillSummary
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := validatePassphrase(opts.Passphrase); err != nil {
		return zero, err
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		return zero, errors.New("backup: drill data directory is required")
	}
	dataDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return zero, fmt.Errorf("backup: resolve drill data directory: %w", err)
	}
	if info, err := os.Lstat(dataDir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		if err == nil {
			err = errors.New("not a real directory")
		}
		return zero, fmt.Errorf("backup: drill data directory: %w", err)
	}
	base := os.TempDir()
	if strings.TrimSpace(opts.WorkDir) != "" {
		base, err = filepath.Abs(opts.WorkDir)
		if err != nil {
			return zero, fmt.Errorf("backup: resolve drill work directory: %w", err)
		}
		if err := ensureOutputDir(base); err != nil {
			return zero, err
		}
	}
	root, err := os.MkdirTemp(base, "rtbackup-drill-*")
	if err != nil {
		return zero, fmt.Errorf("backup: create drill work directory: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return zero, fmt.Errorf("backup: secure drill work directory: %w", err)
	}
	defer os.RemoveAll(root)

	archivePath := filepath.Join(root, "drill.rtbak")
	manifest, err := Create(ctx, Options{
		DataDir: dataDir, OutPath: archivePath, Passphrase: opts.Passphrase,
		IncludeLogs: true, Now: opts.Now,
	})
	if err != nil {
		return zero, err
	}
	if err := Verify(ctx, archivePath, opts.Passphrase, VerifyOptions{}); err != nil {
		return zero, err
	}
	restoreDir, err := os.MkdirTemp(root, "rtbackup-drill-restore-*")
	if err != nil {
		return zero, fmt.Errorf("backup: create drill restore directory: %w", err)
	}
	if err := os.Chmod(restoreDir, 0o700); err != nil {
		return zero, fmt.Errorf("backup: secure drill restore directory: %w", err)
	}
	summary, err := Restore(ctx, RestoreOptions{
		ArchivePath: archivePath, DataDir: restoreDir, Passphrase: opts.Passphrase,
		Now: opts.Now,
	})
	if err != nil {
		return zero, err
	}
	if summary.Files != len(manifest.Entries) || summary.TotalBytes != manifest.TotalBytes {
		return zero, errors.New("backup: drill restore summary does not match manifest")
	}

	masterKey, err := readStagedSecret(filepath.Join(restoreDir, "master.key"), 32, false)
	if err != nil {
		return zero, err
	}
	if _, err := readStagedSecret(filepath.Join(restoreDir, "auth.token"), 0, true); err != nil {
		return zero, err
	}
	sealer, err := secrets.New(masterKey)
	if err != nil {
		return zero, fmt.Errorf("%w: rebuilt restored sealer failed", ErrEncryptionKeyMismatch)
	}

	st, err := store.Open(ctx, filepath.Join(restoreDir, "rt.db"))
	if err != nil {
		return zero, fmt.Errorf("backup: open restored store: %w", err)
	}
	defer st.Close()
	if err := st.VerifyEventChain(ctx); err != nil {
		return zero, fmt.Errorf("%w: %v", ErrEventChainInvalid, err)
	}

	out := DrillSummary{
		Verified: true, Restored: true,
		Files: len(manifest.Entries), TotalBytes: manifest.TotalBytes,
		SchemaVersion: summary.SchemaVersion, EventCount: summary.EventCount,
	}
	providers, err := st.ListProviderProfiles(ctx)
	if err != nil {
		return zero, fmt.Errorf("backup: list restored providers: %w", err)
	}
	for _, p := range providers {
		if len(p.APIKeyEncrypted) > 0 {
			if _, err := sealer.Open(p.APIKeyEncrypted); err != nil {
				return zero, fmt.Errorf("%w: restored provider key decryption failed", ErrEncryptionKeyMismatch)
			}
			out.ProviderKeysDecrypted++
		}
		if len(p.ExtraHeadersEncrypted) > 0 {
			if _, err := sealer.Open(p.ExtraHeadersEncrypted); err != nil {
				return zero, fmt.Errorf("%w: restored provider headers decryption failed", ErrEncryptionKeyMismatch)
			}
			out.ProviderKeysDecrypted++
		}
	}
	channels, err := st.ListNotificationChannels(ctx)
	if err != nil {
		return zero, fmt.Errorf("backup: list restored notification channels: %w", err)
	}
	for _, ch := range channels {
		if len(ch.BotTokenEncrypted) == 0 {
			return zero, fmt.Errorf("%w: restored channel token empty", ErrEncryptionKeyMismatch)
		}
		if _, err := sealer.Open(ch.BotTokenEncrypted); err != nil {
			return zero, fmt.Errorf("%w: restored channel token decryption failed", ErrEncryptionKeyMismatch)
		}
		out.NotificationChannelsDecrypted++
	}
	blobCount, err := decryptRestoredDatasetBlobSample(ctx, restoreDir, sealer)
	if err != nil {
		return zero, err
	}
	out.DatasetBlobsDecrypted = blobCount

	// Verify every manifest entry is present with the expected size, and that
	// the restored file count/total bytes match the manifest.
	expectedKinds := map[string]int{}
	datasetObjectEntries := 0
	for _, e := range manifest.Entries {
		p := filepath.Join(restoreDir, filepath.FromSlash(e.Path))
		info, err := os.Lstat(p)
		if err != nil {
			return zero, fmt.Errorf("backup: restored entry missing: %s", e.Path)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return zero, fmt.Errorf("backup: restored entry is not a regular file: %s", e.Path)
		}
		if info.Size() != e.Size {
			return zero, fmt.Errorf("%w: restored entry %s", ErrSizeMismatch, e.Path)
		}
		switch e.Kind {
		case KindArtifact:
			expectedKinds[KindArtifact]++
		case KindReport:
			expectedKinds[KindReport]++
		case KindLog:
			expectedKinds[KindLog]++
		case KindDataset:
			expectedKinds[KindDataset]++
			if strings.HasPrefix(e.Path, "datasets/objects/") || strings.HasPrefix(e.Path, "blobs/objects/") {
				datasetObjectEntries++
			}
		}
	}
	var restoredFiles int
	var restoredBytes int64
	err = filepath.WalkDir(restoreDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink found in restored drill tree")
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(restoreDir, p)
		if relErr != nil {
			return relErr
		}
		if rel == "rt.db-wal" || rel == "rt.db-shm" || rel == "rt.db-journal" {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("non-regular file found in restored drill tree")
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		restoredFiles++
		restoredBytes += info.Size()
		return nil
	})
	if err != nil {
		return zero, fmt.Errorf("backup: verify restored tree: %w", err)
	}
	if restoredFiles != len(manifest.Entries) || restoredBytes != manifest.TotalBytes {
		return zero, errors.New("backup: restored tree count/bytes differ from manifest")
	}
	if datasetObjectEntries == 0 && blobCount != 0 {
		return zero, errors.New("backup: dataset blob decrypted without manifest dataset entries")
	}
	if datasetObjectEntries > 0 && blobCount == 0 {
		return zero, errors.New("backup: manifest dataset blobs were not decrypted")
	}
	out.Artifacts = expectedKinds[KindArtifact]
	out.Reports = expectedKinds[KindReport]
	out.Logs = expectedKinds[KindLog]
	return out, nil
}

func decryptRestoredDatasetBlobSample(ctx context.Context, restoredRoot string, sealer *secrets.Sealer) (int, error) {
	count := 0
	for _, rel := range []string{filepath.Join("blobs", "objects"), filepath.Join("datasets", "objects")} {
		dir := filepath.Join(restoredRoot, rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return 0, fmt.Errorf("backup: read restored dataset blob directory: %w", err)
		}
		var names []string
		for _, entry := range entries {
			if entry.IsDir() || !isLowerHex64(entry.Name()) {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return 0, errors.New("backup: symlink in restored dataset blob directory")
			}
			names = append(names, entry.Name())
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		raw, err := os.ReadFile(filepath.Join(dir, names[0]))
		if err != nil {
			return 0, fmt.Errorf("backup: read restored dataset blob: %w", err)
		}
		if !bytes.HasPrefix(raw, []byte("RTENC1")) {
			return 0, fmt.Errorf("%w: restored dataset blob invalid header", ErrEncryptionKeyMismatch)
		}
		plain, err := sealer.Open(raw[len("RTENC1"):])
		if err != nil {
			return 0, fmt.Errorf("%w: restored dataset blob decryption failed", ErrEncryptionKeyMismatch)
		}
		sum := sha256.Sum256(plain)
		if hex.EncodeToString(sum[:]) != names[0] {
			return 0, errors.New("backup: restored dataset blob plaintext hash mismatch")
		}
		count++
	}
	return count, nil
}

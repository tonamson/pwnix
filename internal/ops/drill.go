package ops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/backup"
	"pwnix/internal/retention"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// maxDrillPassphraseBytes bounds how much is read from the passphrase reader so
// a bad file descriptor cannot exhaust memory. Passphrases are short.
const maxDrillPassphraseBytes = 4 << 10

// DrillOptions configures a backup or disaster-recovery drill. The drill never
// touches the live data directory: it reads DataDir, builds an archive in a
// temporary work directory, restores to a throwaway location and verifies the
// restored copy.
type DrillOptions struct {
	DataDir string
	WorkDir string
	// Passphrase supplies the archive passphrase. It is read once (bounded) and
	// never logged. Nil is rejected.
	Passphrase io.Reader
	// IncludeEvidence verifies ATEC target-evidence ciphertext decrypts. When
	// false the evidence check is skipped and noted in Limitations.
	IncludeEvidence bool
	Now             func() time.Time
}

// DrillReport is the sanitized drill result: counts and booleans only, never
// paths, secrets or raw evidence. OK is set only when every attempted check
// passed and no limitation blocked a required check.
type DrillReport struct {
	Kind          string           `json:"kind"`
	OK            bool             `json:"ok"`
	ArchiveSHA256 string           `json:"archive_sha256"`
	RestoredDB    bool             `json:"restored_db"`
	Counts        map[string]int64 `json:"counts"`
	ChainOK       bool             `json:"chain_ok"`
	ArtifactsOK   bool             `json:"artifacts_ok"`
	BlobsOK       bool             `json:"blobs_ok"`
	VaultOK       bool             `json:"vault_ok"`
	EvidenceOK    bool             `json:"evidence_ok"`
	RetentionSafe bool             `json:"retention_safe"`
	// RPONanos/RTONanos are measured from the drill's own timestamps: RPO is the
	// time to produce a consistent archive, RTO the time to restore and verify.
	RPONanos    int64    `json:"rpo_nanos"`
	RTONanos    int64    `json:"rto_nanos"`
	Limitations []string `json:"limitations,omitempty"`
}

// BackupDrill creates a U6 encrypted archive from DataDir (while any concurrent
// writer keeps committing), verifies it, restores it to a throwaway directory
// and checks schema, event chain, artifact hashes, vault/provider decryption,
// U7 dataset blobs, ATEC evidence ciphertext and a retention dry-run. It never
// modifies DataDir and cleans up its work directory.
func BackupDrill(ctx context.Context, opts DrillOptions) (DrillReport, error) {
	return runDrill(ctx, "backup", opts)
}

// DRDrill runs the same restore-and-verify as BackupDrill but is the Go half of
// the disaster-recovery drill; the live container volume swap is driven by
// scripts/ops-dr.sh. It records that limitation so a green Go report is not
// mistaken for a full stop/restore/start cycle.
func DRDrill(ctx context.Context, opts DrillOptions) (DrillReport, error) {
	rep, err := runDrill(ctx, "dr", opts)
	if err != nil {
		return rep, err
	}
	rep.Limitations = append(rep.Limitations,
		"go drill verifies archive+restore+integrity only; live container stop/volume-move/start/readiness is driven by scripts/ops-dr.sh")
	return rep, nil
}

func runDrill(ctx context.Context, kind string, opts DrillOptions) (DrillReport, error) {
	rep := DrillReport{Kind: kind, Counts: map[string]int64{}}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	if opts.Passphrase == nil {
		return rep, errors.New("ops: drill passphrase reader is required")
	}
	pass, err := io.ReadAll(io.LimitReader(opts.Passphrase, maxDrillPassphraseBytes))
	if err != nil {
		return rep, fmt.Errorf("ops: read drill passphrase: %w", err)
	}
	pass = bytes.TrimRight(pass, "\r\n")
	if len(pass) == 0 {
		return rep, errors.New("ops: drill passphrase is empty")
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		return rep, errors.New("ops: drill data directory is required")
	}
	dataDir, err = filepath.Abs(dataDir)
	if err != nil {
		return rep, fmt.Errorf("ops: resolve drill data directory: %w", err)
	}
	if info, err := os.Lstat(dataDir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		if err == nil {
			err = errors.New("not a real directory")
		}
		return rep, fmt.Errorf("ops: drill data directory: %w", err)
	}

	base := os.TempDir()
	if strings.TrimSpace(opts.WorkDir) != "" {
		base, err = filepath.Abs(opts.WorkDir)
		if err != nil {
			return rep, fmt.Errorf("ops: resolve drill work directory: %w", err)
		}
	}
	root, err := os.MkdirTemp(base, "ops-drill-*")
	if err != nil {
		return rep, fmt.Errorf("ops: create drill work directory: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return rep, fmt.Errorf("ops: secure drill work directory: %w", err)
	}
	defer os.RemoveAll(root)

	// Phase 1 (RPO): produce and verify a consistent archive.
	archivePath := filepath.Join(root, "drill.rtbak")
	createStart := time.Now()
	manifest, err := backup.Create(ctx, backup.Options{
		DataDir: dataDir, OutPath: archivePath, Passphrase: pass,
		IncludeLogs: true, Now: opts.Now,
	})
	if err != nil {
		return rep, err
	}
	if err := backup.Verify(ctx, archivePath, pass, backup.VerifyOptions{}); err != nil {
		return rep, err
	}
	rep.RPONanos = time.Since(createStart).Nanoseconds()
	sha, err := fileSHA256(archivePath)
	if err != nil {
		return rep, err
	}
	rep.ArchiveSHA256 = sha

	// Phase 2 (RTO): restore to a throwaway directory and verify it.
	restoreStart := time.Now()
	restoreDir := filepath.Join(root, "restore")
	if err := os.MkdirAll(restoreDir, 0o700); err != nil {
		return rep, fmt.Errorf("ops: create drill restore directory: %w", err)
	}
	rsum, err := backup.Restore(ctx, backup.RestoreOptions{
		ArchivePath: archivePath, DataDir: restoreDir, Passphrase: pass, Now: opts.Now,
	})
	if err != nil {
		return rep, err
	}
	if rsum.Files != len(manifest.Entries) || rsum.TotalBytes != manifest.TotalBytes {
		return rep, errors.New("ops: drill restore summary does not match manifest")
	}

	masterKeyPath := filepath.Join(restoreDir, "master.key")
	keyBytes, err := os.ReadFile(masterKeyPath)
	if err != nil {
		return rep, fmt.Errorf("ops: read restored master key: %w", err)
	}
	sealer, err := secrets.New(keyBytes)
	if err != nil {
		return rep, fmt.Errorf("ops: rebuild restored sealer: %w", err)
	}

	st, err := store.Open(ctx, filepath.Join(restoreDir, "rt.db"))
	if err != nil {
		return rep, fmt.Errorf("ops: open restored store: %w", err)
	}
	defer st.Close()
	rep.RestoredDB = true

	if err := st.VerifyEventChain(ctx); err != nil {
		rep.Limitations = append(rep.Limitations, "restored event chain verification failed")
	} else {
		rep.ChainOK = true
	}

	if err := countRestored(ctx, st.DB(), rep.Counts); err != nil {
		return rep, err
	}

	rep.VaultOK, err = verifyVaultDecrypt(ctx, st, sealer)
	if err != nil {
		return rep, err
	}

	artifactsDir := filepath.Join(restoreDir, "artifacts")
	rep.ArtifactsOK, err = verifyArtifactHashes(ctx, st.DB(), artifactsDir)
	if err != nil {
		return rep, err
	}

	rep.BlobsOK, err = verifyBlobSample(ctx, restoreDir, sealer)
	if err != nil {
		return rep, err
	}

	if opts.IncludeEvidence {
		ok, note, err := verifyEvidenceCiphertext(ctx, st.DB(), artifactsDir, sealer)
		if err != nil {
			return rep, err
		}
		rep.EvidenceOK = ok
		if note != "" {
			rep.Limitations = append(rep.Limitations, note)
		}
	} else {
		rep.Limitations = append(rep.Limitations, "ATEC evidence ciphertext check skipped (IncludeEvidence=false)")
	}

	artStore := &artifacts.Store{Records: st, Dir: artifactsDir, Now: opts.Now}
	rsvc := &retention.Service{Store: st, Artifacts: artStore,
		DataDir: restoreDir, LogDir: filepath.Join(restoreDir, "logs"),
		BackupDir: filepath.Join(restoreDir, "backups"), DatasetDir: filepath.Join(restoreDir, "datasets"),
		TrajectoryBlobDir: filepath.Join(restoreDir, "blobs"), Now: opts.Now}
	policy, err := retention.LoadPolicy(ctx, st)
	if err != nil {
		return rep, fmt.Errorf("ops: load restored retention policy: %w", err)
	}
	plan, err := rsvc.Plan(ctx, policy)
	if err != nil {
		rep.Limitations = append(rep.Limitations, "retention dry-run failed")
	} else {
		rep.RetentionSafe = plan.Errors == 0
		if plan.Errors != 0 {
			rep.Limitations = append(rep.Limitations, "retention dry-run reported errors")
		}
	}
	rep.RTONanos = time.Since(restoreStart).Nanoseconds()

	rep.OK = rep.RestoredDB && rep.ChainOK && rep.ArtifactsOK && rep.BlobsOK && rep.VaultOK && rep.RetentionSafe &&
		(!opts.IncludeEvidence || rep.EvidenceOK)
	return rep, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // path is a drill-owned temp file
	if err != nil {
		return "", fmt.Errorf("ops: open archive for hashing: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("ops: hash archive: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func countRestored(ctx context.Context, db *sql.DB, counts map[string]int64) error {
	for _, table := range []string{"engagements", "runs", "events", "findings", "artifacts", "target_evidence"} {
		var n int64
		// Table names are a fixed allowlist above, never user input.
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
			return fmt.Errorf("ops: count restored %s: %w", table, err)
		}
		counts[table] = n
	}
	return nil
}

func verifyVaultDecrypt(ctx context.Context, st *store.Store, sealer *secrets.Sealer) (bool, error) {
	providers, err := st.ListProviderProfiles(ctx)
	if err != nil {
		return false, fmt.Errorf("ops: list restored providers: %w", err)
	}
	for _, p := range providers {
		if len(p.APIKeyEncrypted) > 0 {
			if _, err := sealer.Open(p.APIKeyEncrypted); err != nil {
				return false, nil
			}
		}
		if len(p.ExtraHeadersEncrypted) > 0 {
			if _, err := sealer.Open(p.ExtraHeadersEncrypted); err != nil {
				return false, nil
			}
		}
	}
	channels, err := st.ListNotificationChannels(ctx)
	if err != nil {
		return false, fmt.Errorf("ops: list restored notification channels: %w", err)
	}
	for _, ch := range channels {
		if len(ch.BotTokenEncrypted) > 0 {
			if _, err := sealer.Open(ch.BotTokenEncrypted); err != nil {
				return false, nil
			}
		}
	}
	return true, nil
}

// readContentAddressed reads the restored artifact stored content-addressed by
// its hex SHA-256 filename under dir, rejecting anything but a regular file
// whose bytes hash to that name. Artifacts persist absolute paths, so the drill
// locates them by content address under the restored dir rather than by the
// stored (original-location) path.
func readContentAddressed(dir, shaHex string) ([]byte, bool, error) {
	shaHex = strings.ToLower(strings.TrimSpace(shaHex))
	if !isHex64(shaHex) {
		return nil, false, nil
	}
	path := filepath.Join(dir, shaHex)
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // content-addressed name under a drill-owned restore dir
	if err != nil {
		return nil, false, nil
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != shaHex {
		return nil, false, nil
	}
	return data, true, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func verifyArtifactHashes(ctx context.Context, db *sql.DB, artifactsDir string) (bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT sha256 FROM artifacts WHERE sha256 != '' ORDER BY id LIMIT 500`)
	if err != nil {
		return false, fmt.Errorf("ops: list restored artifacts: %w", err)
	}
	defer rows.Close()
	var shas []string
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return false, fmt.Errorf("ops: scan restored artifact: %w", err)
		}
		shas = append(shas, sha)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, sha := range shas {
		if _, ok, err := readContentAddressed(artifactsDir, strings.TrimPrefix(sha, "sha256:")); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func verifyBlobSample(ctx context.Context, restoreDir string, sealer *secrets.Sealer) (bool, error) {
	for _, rel := range []string{filepath.Join("blobs", "objects"), filepath.Join("datasets", "objects")} {
		dir := filepath.Join(restoreDir, rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, fmt.Errorf("ops: read restored blob directory: %w", err)
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 || len(e.Name()) != 64 {
				continue
			}
			names = append(names, e.Name())
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		raw, err := os.ReadFile(filepath.Join(dir, names[0]))
		if err != nil {
			return false, fmt.Errorf("ops: read restored blob: %w", err)
		}
		if !bytes.HasPrefix(raw, []byte("RTENC1")) {
			return false, nil
		}
		plain, err := sealer.Open(raw[len("RTENC1"):])
		if err != nil {
			return false, nil
		}
		sum := sha256.Sum256(plain)
		if hex.EncodeToString(sum[:]) != names[0] {
			return false, nil
		}
	}
	return true, nil
}

// verifyEvidenceCiphertext samples restored ATEC target-evidence rows, reads
// each sealed artifact, decrypts it and confirms the plaintext/ciphertext
// SHA-256 match the row. Returns (ok, note, err): note explains a skip (e.g. no
// evidence present) without failing the drill.
func verifyEvidenceCiphertext(ctx context.Context, db *sql.DB, artifactsDir string, sealer *secrets.Sealer) (bool, string, error) {
	rows, err := db.QueryContext(ctx, `SELECT plaintext_sha256, ciphertext_sha256 FROM target_evidence
		WHERE artifact_id != '' AND custody_status != 'purged' ORDER BY id LIMIT 200`)
	if err != nil {
		return false, "", fmt.Errorf("ops: list restored target evidence: %w", err)
	}
	defer rows.Close()
	type ev struct{ plainSHA, cipherSHA string }
	var evs []ev
	for rows.Next() {
		var e ev
		if err := rows.Scan(&e.plainSHA, &e.cipherSHA); err != nil {
			return false, "", fmt.Errorf("ops: scan restored target evidence: %w", err)
		}
		evs = append(evs, e)
	}
	if err := rows.Err(); err != nil {
		return false, "", err
	}
	if len(evs) == 0 {
		return true, "no ATEC target evidence present in restored data directory", nil
	}
	for _, e := range evs {
		cipherHex := strings.TrimPrefix(e.cipherSHA, "sha256:")
		sealed, ok, err := readContentAddressed(artifactsDir, cipherHex)
		if err != nil || !ok {
			return false, "", err
		}
		plain, err := sealer.Open(sealed)
		if err != nil {
			return false, "", nil
		}
		sum := sha256.Sum256(plain)
		if hex.EncodeToString(sum[:]) != strings.TrimPrefix(e.plainSHA, "sha256:") {
			return false, "", nil
		}
	}
	return true, "", nil
}

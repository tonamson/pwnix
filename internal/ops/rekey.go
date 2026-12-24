package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// blobHeader and blobObjectsDir mirror trajectory.BlobStore's on-disk layout
// (RTENC1 header + sealed bytes at <dir>/objects/<plaintext-sha256>). Rekey
// re-seals those files in place; because the id is the plaintext hash, the
// filename is unchanged by re-encryption.
// ponytail: duplicated from trajectory.BlobStore (unexported there); if that
// layout changes, update this and the contract test will still cover columns.
const (
	rekeyBlobHeader     = "RTENC1"
	rekeyBlobObjectsDir = "objects"
	rekeyMaxArtifact    = int64(64 << 20)
)

// RekeyOptions configures a master-key rotation.
type RekeyOptions struct {
	DataDir    string
	DBPath     string
	OldKeyPath string
	NewKeyPath string
	DryRun     bool
	Confirm    bool
	Now        func() time.Time
}

// RekeyReport summarizes a rotation. Counts are items re-encrypted (or, in a
// dry run, items that would be re-encrypted).
type RekeyReport struct {
	OK            bool `json:"ok"`
	DryRun        bool `json:"dry_run"`
	SealedColumns int  `json:"sealed_columns"`
	Blobs         int  `json:"blobs"`
	Evidence      int  `json:"evidence"`
	OldKeyRetired bool `json:"old_key_retired"`
}

func (o RekeyOptions) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

func (o RekeyOptions) dbPath() string {
	if o.DBPath != "" {
		return o.DBPath
	}
	return filepath.Join(o.DataDir, "rt.db")
}

func (o RekeyOptions) blobsDir() string {
	return filepath.Join(o.DataDir, "blobs")
}

func (o RekeyOptions) artifactsDir() string {
	return filepath.Join(o.DataDir, "artifacts")
}

// Rekey rotates the master key, re-encrypting every registered sealed column,
// every trajectory/dataset blob and every ATEC evidence artifact, then swaps
// the live master key as the final step. It fails closed if any sealed-looking
// column is not registered. Rekey assumes services are stopped and a fresh
// backup has been taken (see rt-rotate-keys.sh): on any error before the key
// swap it stops with the old key still live, and the pre-rekey backup is the
// rollback. No secret value is ever logged or returned.
func Rekey(ctx context.Context, opts RekeyOptions) (RekeyReport, error) {
	var zero RekeyReport
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.DataDir == "" {
		return zero, errors.New("rekey: DataDir is required")
	}
	if opts.OldKeyPath == "" {
		return zero, errors.New("rekey: OldKeyPath is required")
	}
	if !opts.DryRun && opts.NewKeyPath == "" {
		return zero, errors.New("rekey: NewKeyPath is required")
	}
	if !opts.DryRun && !opts.Confirm {
		return zero, errors.New("rekey: Confirm is required to re-encrypt (use DryRun to preview)")
	}

	oldKey, err := readKeyFile(opts.OldKeyPath)
	if err != nil {
		return zero, fmt.Errorf("rekey: read old key: %w", err)
	}
	oldSealer, err := secrets.New(oldKey)
	if err != nil {
		return zero, fmt.Errorf("rekey: old key: %w", err)
	}

	st, err := store.Open(ctx, opts.dbPath())
	if err != nil {
		return zero, fmt.Errorf("rekey: open store: %w", err)
	}
	defer st.Close()

	// Fail closed on any unregistered sealed column before touching anything.
	unregistered, err := ScanUnregisteredSealedColumns(ctx, st.DB())
	if err != nil {
		return zero, fmt.Errorf("rekey: scan sealed columns: %w", err)
	}
	if len(unregistered) > 0 {
		return zero, fmt.Errorf("rekey: %d unregistered sealed column(s), refusing to rotate: %s",
			len(unregistered), unregistered[0].Table+"."+unregistered[0].Column)
	}

	report := RekeyReport{DryRun: opts.DryRun}

	if opts.DryRun {
		// Count only; verify every sealed item decrypts with the old key so a
		// preview surfaces a bad/old key before an operator commits.
		cols, err := countSealedColumnRows(ctx, st, oldSealer, false)
		if err != nil {
			return zero, err
		}
		blobs, err := rekeyBlobs(ctx, opts.blobsDir(), oldSealer, nil, false)
		if err != nil {
			return zero, err
		}
		ev, err := countEvidence(ctx, st, oldSealer, opts.artifactsDir())
		if err != nil {
			return zero, err
		}
		report.SealedColumns, report.Blobs, report.Evidence = cols, blobs, ev
		report.OK = true
		return report, nil
	}

	newKey, err := loadOrCreateKey(opts.NewKeyPath)
	if err != nil {
		return zero, fmt.Errorf("rekey: new key: %w", err)
	}
	if bytes.Equal(oldKey, newKey) {
		return zero, errors.New("rekey: new key equals old key; nothing to rotate")
	}
	newSealer, err := secrets.New(newKey)
	if err != nil {
		return zero, fmt.Errorf("rekey: new key: %w", err)
	}

	// 1) DB sealed columns (atomic per column via re-encrypt helper).
	cols, err := rekeyColumns(ctx, st, oldSealer, newSealer)
	if err != nil {
		return zero, err
	}
	report.SealedColumns = cols

	// 2) Blob objects (trajectory + dataset manifests), re-sealed in place.
	blobs, err := rekeyBlobs(ctx, opts.blobsDir(), oldSealer, newSealer, true)
	if err != nil {
		return zero, err
	}
	report.Blobs = blobs

	// 3) ATEC evidence artifacts (new ciphertext artifact + rebind refs).
	ev, err := rekeyEvidence(ctx, st, oldSealer, newSealer, opts.artifactsDir())
	if err != nil {
		return zero, err
	}
	report.Evidence = ev

	// 4) Swap the live master key last. Until this succeeds the old key is
	// still live; a failure here leaves new-key data unreadable until the
	// operator restores the pre-rekey backup.
	if err := atomicWriteKey(opts.OldKeyPath, newKey); err != nil {
		return zero, fmt.Errorf("rekey: swap master key: %w", err)
	}
	report.OldKeyRetired = true
	report.OK = true
	return report, nil
}

// rekeyColumns re-encrypts every registered sealed DB column. Each column is
// processed in its own transaction so a mid-column failure does not leave that
// column half-rotated.
func rekeyColumns(ctx context.Context, st *store.Store, oldSealer, newSealer *secrets.Sealer) (int, error) {
	total := 0
	for _, col := range SealedColumns() {
		n, err := rekeyOneColumn(ctx, st, oldSealer, newSealer, col)
		if err != nil {
			return total, fmt.Errorf("rekey column %s.%s: %w", col.Table, col.Column, err)
		}
		total += n
	}
	return total, nil
}

func rekeyOneColumn(ctx context.Context, st *store.Store, oldSealer, newSealer *secrets.Sealer, col SealedColumn) (int, error) {
	db := st.DB()
	rows, err := db.QueryContext(ctx,
		fmt.Sprintf("SELECT %q, %q FROM %q WHERE %q IS NOT NULL AND length(%q) > 0",
			col.IDColumn, col.Column, col.Table, col.Column, col.Column))
	if err != nil {
		return 0, err
	}
	type item struct {
		id       string
		sealed   []byte
		resealed []byte
	}
	var items []item
	for rows.Next() {
		var id string
		var blob []byte
		if err := rows.Scan(&id, &blob); err != nil {
			rows.Close()
			return 0, err
		}
		plain, err := oldSealer.Open(blob)
		if err != nil {
			rows.Close()
			return 0, fmt.Errorf("decrypt row %s with old key: %w", id, err)
		}
		resealed, err := newSealer.Seal(plain)
		zeroize(plain)
		if err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, item{id: id, resealed: resealed})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(items) == 0 {
		return 0, nil
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx,
		fmt.Sprintf("UPDATE %q SET %q = ? WHERE %q = ?", col.Table, col.Column, col.IDColumn))
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	for _, it := range items {
		if _, err := stmt.ExecContext(ctx, it.resealed, it.id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(items), nil
}

// rekeyBlobs re-seals (or, when newSealer is nil, only counts and verifies)
// every blob object under dir. Files are addressed by plaintext hash, so the
// filename is unchanged; each is rewritten atomically (temp + rename).
func rekeyBlobs(ctx context.Context, blobsDir string, oldSealer, newSealer *secrets.Sealer, write bool) (int, error) {
	objDir := filepath.Join(blobsDir, rekeyBlobObjectsDir)
	entries, err := os.ReadDir(objDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || e.Name() == "" || e.Name()[0] == '.' {
			continue
		}
		if err := ctx.Err(); err != nil {
			return count, err
		}
		path := filepath.Join(objDir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return count, err
		}
		if len(raw) < len(rekeyBlobHeader) || string(raw[:len(rekeyBlobHeader)]) != rekeyBlobHeader {
			return count, fmt.Errorf("rekey blob %s: missing %s header", e.Name(), rekeyBlobHeader)
		}
		plain, err := oldSealer.Open(raw[len(rekeyBlobHeader):])
		if err != nil {
			return count, fmt.Errorf("rekey blob %s: decrypt with old key: %w", e.Name(), err)
		}
		if write && newSealer != nil {
			sealed, err := newSealer.Seal(plain)
			zeroize(plain)
			if err != nil {
				return count, err
			}
			payload := append([]byte(rekeyBlobHeader), sealed...)
			if err := atomicWriteFile(path, payload, 0o600); err != nil {
				return count, err
			}
		} else {
			zeroize(plain)
		}
		count++
	}
	return count, nil
}

// countEvidence counts readable ATEC captures and verifies each decrypts with
// the old key (dry-run preview).
func countEvidence(ctx context.Context, st *store.Store, oldSealer *secrets.Sealer, artifactsDir string) (int, error) {
	return walkEvidence(ctx, st, oldSealer, nil, artifactsDir)
}

// rekeyEvidence re-encrypts each readable ATEC capture to a new artifact and
// rebinds the capture + its exemptions to it.
func rekeyEvidence(ctx context.Context, st *store.Store, oldSealer, newSealer *secrets.Sealer, artifactsDir string) (int, error) {
	return walkEvidence(ctx, st, oldSealer, newSealer, artifactsDir)
}

func walkEvidence(ctx context.Context, st *store.Store, oldSealer, newSealer *secrets.Sealer, artifactsDir string) (int, error) {
	engagements, err := st.ListEngagements(ctx)
	if err != nil {
		return 0, err
	}
	art := &artifacts.Store{Records: st, Dir: artifactsDir}
	newKeyVersion := ""
	if newSealer != nil {
		newKeyVersion = newSealer.KeyVersion()
	}
	count := 0
	for _, eng := range engagements {
		caps, err := st.ListEvidenceCaptures(ctx, eng.ID)
		if err != nil {
			return count, err
		}
		for _, cap := range caps {
			if !cap.RawReadable || cap.ArtifactID == "" {
				continue
			}
			if cap.Class != domain.SecretClassTargetEvidence {
				continue
			}
			sealed, _, err := art.Read(ctx, cap.ArtifactID, rekeyMaxArtifact)
			if err != nil {
				return count, fmt.Errorf("rekey evidence %s: read artifact: %w", cap.ID, err)
			}
			if refHash(sealed) != cap.CiphertextSHA256 {
				return count, fmt.Errorf("rekey evidence %s: stored ciphertext hash mismatch", cap.ID)
			}
			plain, err := oldSealer.Open(sealed)
			if err != nil {
				return count, fmt.Errorf("rekey evidence %s: decrypt with old key: %w", cap.ID, err)
			}
			if refHash(plain) != cap.PlaintextSHA256 {
				zeroize(plain)
				return count, fmt.Errorf("rekey evidence %s: plaintext hash mismatch", cap.ID)
			}
			if newSealer == nil {
				zeroize(plain)
				count++
				continue
			}
			resealed, err := newSealer.Seal(plain)
			zeroize(plain)
			if err != nil {
				return count, err
			}
			newArtifact, err := art.Put(ctx, cap.RunID, "evidence_rekey:"+cap.ID, domain.ArtifactGenerated, evidence.SealedEvidenceMediaType, resealed)
			if err != nil {
				return count, fmt.Errorf("rekey evidence %s: put new artifact: %w", cap.ID, err)
			}
			newCipherSHA := refHash(resealed)
			oldArtifactID := cap.ArtifactID
			if err := rebindEvidenceArtifact(ctx, st, cap.ID, newArtifact.ID, newCipherSHA, newKeyVersion); err != nil {
				return count, fmt.Errorf("rekey evidence %s: rebind: %w", cap.ID, err)
			}
			// Best-effort removal of the old ciphertext; historical custody
			// entries may still reference it, which is fine (the old key is
			// retired at the end of Rekey, so the old ciphertext is not
			// decryptable).
			if oldArtifactID != newArtifact.ID {
				_, _ = art.DeleteIfUnreferenced(ctx, oldArtifactID)
			}
			count++
		}
	}
	return count, nil
}

// countSealedColumnRows counts (and, in a dry run, verifies) sealed column rows.
func countSealedColumnRows(ctx context.Context, st *store.Store, oldSealer *secrets.Sealer, _ bool) (int, error) {
	db := st.DB()
	total := 0
	for _, col := range SealedColumns() {
		rows, err := db.QueryContext(ctx,
			fmt.Sprintf("SELECT %q FROM %q WHERE %q IS NOT NULL AND length(%q) > 0",
				col.Column, col.Table, col.Column, col.Column))
		if err != nil {
			return total, err
		}
		for rows.Next() {
			var blob []byte
			if err := rows.Scan(&blob); err != nil {
				rows.Close()
				return total, err
			}
			plain, err := oldSealer.Open(blob)
			if err != nil {
				rows.Close()
				return total, fmt.Errorf("decrypt %s.%s with old key: %w", col.Table, col.Column, err)
			}
			zeroize(plain)
			total++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return total, err
		}
		rows.Close()
	}
	return total, nil
}

// rebindEvidenceArtifact atomically re-points one ATEC capture at a freshly
// re-encrypted artifact after rotation: it updates the capture's artifact_id,
// ciphertext_sha256 and key_version, and rebinds every exemption for that
// capture to the new artifact id so OpenRaw's artifact-binding check keeps
// matching. plaintext_sha256 and the append-only custody hash chain are left
// untouched (the plaintext is unchanged; custody entries remain a truthful
// record of the original sealing). Both writes happen in one transaction.
func rebindEvidenceArtifact(ctx context.Context, st *store.Store, captureID, newArtifactID, newCiphertextSHA256, newKeyVersion string) error {
	tx, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`UPDATE target_evidence SET artifact_id=?, ciphertext_sha256=?, key_version=? WHERE id=?`,
		newArtifactID, newCiphertextSHA256, newKeyVersion, captureID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE evidence_exemptions SET artifact_id=? WHERE capture_id=?`,
		newArtifactID, captureID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func refHash(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func readKeyFile(path string) ([]byte, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	return key, nil
}

// loadOrCreateKey reads a 32-byte key at path, or generates one (0600) if the
// file does not exist.
func loadOrCreateKey(path string) ([]byte, error) {
	if key, err := os.ReadFile(path); err == nil {
		if len(key) != 32 {
			return nil, fmt.Errorf("new key file %s must be 32 bytes, got %d", path, len(key))
		}
		info, serr := os.Stat(path)
		if serr != nil {
			return nil, serr
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("new key file %s has insecure permissions %o", path, info.Mode().Perm())
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := atomicWriteKey(path, key); err != nil {
		return nil, err
	}
	return key, nil
}

// atomicWriteKey writes a 32-byte key to path (0600) via temp + fsync + rename.
func atomicWriteKey(path string, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("refusing to write key of %d bytes", len(key))
	}
	return atomicWriteFile(path, key, 0o600)
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rekey-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

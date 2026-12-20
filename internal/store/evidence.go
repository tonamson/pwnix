package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
)

// V5 authorized target evidence persistence.
//
// Evidence captures map onto the canonical V4 target_evidence table extended
// with additive V5 metadata columns (00026). Exemptions and the hash-chained
// custody ledger use additive non-colliding tables. The existing V4
// evidence_access_log table is extended and reused (no second access table).
// Raw evidence bytes and raw key material are never stored in SQLite.

const evidenceCaptureSelectCols = `id, engagement_id, run_id, node_id, COALESCE(finding_id,''),
	lab_id, operation_id, secret_class, origin_class, kind, v5_kind, format, chain,
	address, CASE WHEN source='' THEN capture_source ELSE source END, source_ref,
	artifact_id, media_type, encoding, storage_ref,
	key_version, plaintext_sha256, ciphertext_sha256, size_bytes, masked_preview,
	key_fingerprint, vault_ref, raw_readable, provenance_json, custody_status,
	access_policy, exempt, retention_until, captured_by, captured_at, purged_at,
	created_at, updated_at`

const evidenceCaptureInsertCols = `id, engagement_id, run_id, node_id, finding_id,
	artifact_id, secret_class, kind, encoding, plaintext_sha256, ciphertext_sha256,
	size_bytes, storage_ref, key_version, capture_source, custody_status, access_policy,
	exempt, retention_until, created_at, updated_at, lab_id, operation_id, origin_class,
	v5_kind, format, chain, address, source, source_ref, media_type, masked_preview,
	key_fingerprint, vault_ref, raw_readable, provenance_json, captured_by, captured_at,
	purged_at`

func (s *Store) normalizeEvidenceCaptureForCreate(c domain.EvidenceCapture) domain.EvidenceCapture {
	if strings.TrimSpace(c.ID) == "" {
		c.ID = "cap_" + uuid.NewString()
	}
	if c.OriginClass == "" {
		c.OriginClass = c.Class
	}
	c.Kind = domain.CanonicalCryptoEvidenceKind(c.Kind)
	if c.Custody == "" {
		c.Custody = domain.CustodyCaptured
	}
	if strings.TrimSpace(c.Encoding) == "" {
		c.Encoding = "raw"
	}
	if strings.TrimSpace(c.ProvenanceJSON) == "" {
		c.ProvenanceJSON = "{}"
	}
	if c.AccessPolicy == "" {
		if c.Class == domain.SecretClassLabSeed {
			c.AccessPolicy = "masked"
		} else {
			c.AccessPolicy = "evidence_raw:read"
		}
	}
	switch c.Class {
	case domain.SecretClassLabSeed:
		c.AccessPolicy = "masked"
		c.Exempt = false
	case domain.SecretClassTargetEvidence:
		// The exempt flag tracks explicit active scoped exemptions only; it is
		// synced when evidence_exemptions rows are created/revoked or the
		// capture is purged/promoted.
		c.Exempt = false
	}
	if c.CapturedAt.IsZero() {
		c.CapturedAt = s.nowUTC()
	} else {
		c.CapturedAt = c.CapturedAt.UTC()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = c.CapturedAt
	} else {
		c.CreatedAt = c.CreatedAt.UTC()
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = c.CreatedAt
	} else {
		c.UpdatedAt = c.UpdatedAt.UTC()
	}
	if !c.RetentionUntil.IsZero() {
		c.RetentionUntil = c.RetentionUntil.UTC()
	}
	if !c.PurgedAt.IsZero() {
		c.PurgedAt = c.PurgedAt.UTC()
	}
	return c
}

func scanEvidenceCapture(sc scanner) (domain.EvidenceCapture, error) {
	var c domain.EvidenceCapture
	var secretClass, originClass, kind, v5Kind, chain, custody string
	var rawReadable, exempt int
	var retentionUntil, capturedAt, purgedAt, createdAt, updatedAt string
	if err := sc.Scan(
		&c.ID, &c.EngagementID, &c.RunID, &c.NodeID, &c.FindingID,
		&c.LabID, &c.OperationID, &secretClass, &originClass, &kind, &v5Kind,
		&c.Format, &chain, &c.Address, &c.Source, &c.SourceRef, &c.ArtifactID,
		&c.MediaType, &c.Encoding, &c.StorageRef, &c.KeyVersion,
		&c.PlaintextSHA256, &c.CiphertextSHA256, &c.SizeBytes, &c.MaskedPreview,
		&c.KeyFingerprint, &c.VaultRef, &rawReadable, &c.ProvenanceJSON, &custody,
		&c.AccessPolicy, &exempt, &retentionUntil, &c.CapturedBy, &capturedAt,
		&purgedAt, &createdAt, &updatedAt); err != nil {
		return c, err
	}
	c.Class = domain.SecretClass(secretClass)
	if originClass != "" {
		c.OriginClass = domain.SecretClass(originClass)
	} else {
		c.OriginClass = c.Class
	}
	if v5Kind != "" {
		c.Kind = domain.EvidenceKind(v5Kind)
	} else {
		c.Kind = domain.CryptoEvidenceKindForTarget(domain.EvidenceKind(kind))
	}
	c.Chain = domain.Chain(chain)
	c.RawReadable = rawReadable != 0
	c.Custody = domain.CustodyStatus(custody)
	c.Exempt = exempt != 0
	c.RetentionUntil = parseOptionalTime(retentionUntil)
	c.CapturedAt = parseOptionalTime(capturedAt)
	c.PurgedAt = parseOptionalTime(purgedAt)
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	if c.CapturedAt.IsZero() {
		c.CapturedAt = c.CreatedAt
	}
	return c, nil
}

// CreateEvidenceCapture persists a V5 capture into the canonical V4
// target_evidence table. The V4 kind column receives the V4-compatible mapped
// kind while target_evidence.v5_kind preserves the canonical V5 kind.
func (s *Store) CreateEvidenceCapture(ctx context.Context, c domain.EvidenceCapture) error {
	c = s.normalizeEvidenceCaptureForCreate(c)
	if err := c.Validate(); err != nil {
		return err
	}
	v4Kind := domain.TargetEvidenceKindForCrypto(c.Kind)
	if !v4Kind.ValidTargetEvidenceKind() {
		return fmt.Errorf("evidence kind %q has no V4 target_evidence mapping", c.Kind)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO target_evidence (`+evidenceCaptureInsertCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.EngagementID, c.RunID, c.NodeID, nullableID(c.FindingID),
		c.ArtifactID, string(c.Class), string(v4Kind), c.Encoding,
		c.PlaintextSHA256, c.CiphertextSHA256, c.SizeBytes, c.StorageRef,
		c.KeyVersion, c.Source, string(c.Custody), c.AccessPolicy, boolInt(c.Exempt),
		formatOptionalTime(c.RetentionUntil), formatTime(c.CreatedAt), formatTime(c.UpdatedAt),
		c.LabID, c.OperationID, string(c.OriginClass), string(c.Kind), c.Format,
		string(c.Chain), c.Address, c.Source, c.SourceRef, c.MediaType, c.MaskedPreview,
		c.KeyFingerprint, c.VaultRef, boolInt(c.RawReadable), c.ProvenanceJSON,
		c.CapturedBy, formatTime(c.CapturedAt), formatOptionalTime(c.PurgedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetEvidenceCapture(ctx context.Context, id string) (*domain.EvidenceCapture, error) {
	c, err := scanEvidenceCapture(s.db.QueryRowContext(ctx,
		`SELECT `+evidenceCaptureSelectCols+` FROM target_evidence WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListEvidenceCaptures(ctx context.Context, engagementID string) ([]domain.EvidenceCapture, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+evidenceCaptureSelectCols+` FROM target_evidence WHERE engagement_id=? ORDER BY created_at, id`,
		engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.EvidenceCapture{}
	for rows.Next() {
		c, err := scanEvidenceCapture(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateEvidenceCapturePurge marks a capture purged: raw_readable is cleared,
// purged_at is set, V4 storage/key references and vault_ref are cleared, and
// all non-revoked exemptions for the capture are closed in the same immediate
// transaction while metadata, hashes, custody chain and access audit are
// retained.
func (s *Store) UpdateEvidenceCapturePurge(ctx context.Context, id string, purgedAt ...time.Time) error {
	_, err := s.UpdateEvidenceCapturePurgeCounted(ctx, id, purgedAt...)
	return err
}

// UpdateEvidenceCapturePurgeCounted performs the same transactional purge
// update as UpdateEvidenceCapturePurge and returns the number of exemptions
// revoked by this purge so callers can report truthful audit counts.
func (s *Store) UpdateEvidenceCapturePurgeCounted(ctx context.Context, id string, purgedAt ...time.Time) (int, error) {
	now := s.nowUTC()
	if len(purgedAt) > 0 && !purgedAt[0].IsZero() {
		now = purgedAt[0].UTC()
	}
	revoked := 0
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`UPDATE target_evidence SET raw_readable=0, purged_at=?, custody_status='purged',
				storage_ref='', key_version='', vault_ref='', exempt=0, updated_at=? WHERE id=?`,
			formatTime(now), formatTime(now), id)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		exRes, err := conn.ExecContext(ctx,
			`UPDATE evidence_exemptions SET revoked_at=? WHERE capture_id=? AND revoked_at=''`,
			formatTime(now), id)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := exRes.RowsAffected(); n > 0 {
			revoked = int(n)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

// UpdateEvidenceCapturePromotion promotes a masked lab_seed capture to
// target_evidence while preserving origin_class=lab_seed. The additive V5
// metadata (provenance marker, raw_readable, exempt/access policy) is updated
// atomically under BEGIN IMMEDIATE; only lab_seed captures can be promoted.
func (s *Store) UpdateEvidenceCapturePromotion(ctx context.Context, id, provenanceJSON string, updatedAt time.Time) error {
	if strings.TrimSpace(id) == "" {
		return ErrNotFound
	}
	if strings.TrimSpace(provenanceJSON) == "" {
		provenanceJSON = "{}"
	}
	now := s.nowUTC()
	if !updatedAt.IsZero() {
		now = updatedAt.UTC()
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var class, origin, purgedAt string
		err := conn.QueryRowContext(ctx,
			`SELECT secret_class, origin_class, purged_at FROM target_evidence WHERE id=?`, id).
			Scan(&class, &origin, &purgedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if purgedAt != "" {
			return fmt.Errorf("%w: purged evidence capture %s cannot be promoted", ErrConflict, id)
		}
		if class != string(domain.SecretClassLabSeed) {
			return fmt.Errorf("%w: only lab_seed captures can be promoted (got %s)", ErrConflict, class)
		}
		if origin != "" && origin != string(domain.SecretClassLabSeed) {
			return fmt.Errorf("%w: lab_seed origin_class is required for promotion", ErrConflict)
		}
		_, err = conn.ExecContext(ctx,
			`UPDATE target_evidence SET secret_class='target_evidence', origin_class='lab_seed',
				raw_readable=1, exempt=0, access_policy='evidence_raw:read',
				provenance_json=?, updated_at=? WHERE id=?`,
			provenanceJSON, formatTime(now), id)
		if err != nil {
			return mapConstraintErr(err)
		}
		// Promotion itself is not an exemption: exempt remains 0 unless an
		// explicit active evidence_exemptions row already exists.
		return syncEvidenceExemptionFlagTx(ctx, conn, id, now)
	})
}

// syncEvidenceExemptionFlagTx recomputes target_evidence.exempt from active
// evidence_exemptions rows inside the caller's immediate transaction. A
// target_evidence capture is exempt only while at least one non-revoked,
// unexpired, approved exemption exists whose scope is an allowed raw-evidence
// scope (not prompt), whose content_sha256 matches the capture plaintext hash,
// and whose artifact_id strictly matches the capture artifact_id.
func syncEvidenceExemptionFlagTx(ctx context.Context, conn *sql.Conn, captureID string, now time.Time) error {
	var active int
	err := conn.QueryRowContext(ctx,
		`SELECT CASE WHEN EXISTS (
			SELECT 1 FROM evidence_exemptions e
			JOIN target_evidence te ON te.id = e.capture_id
			WHERE e.capture_id=? AND e.revoked_at=''
			  AND e.approved_at <= ?
			  AND (e.expires_at='' OR e.expires_at > ?)
			  AND e.artifact_id <> '' AND e.artifact_id = te.artifact_id
			  AND e.content_sha256 = te.plaintext_sha256
			  AND e.scope IN ('evidence_ui','verifier','report','export')
			  AND te.purged_at='' AND te.custody_status <> 'purged'
			  AND te.secret_class='target_evidence'
		) THEN 1 ELSE 0 END`,
		captureID, formatTime(now), formatTime(now)).Scan(&active)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `UPDATE target_evidence SET exempt=? WHERE id=?`, active, captureID)
	return mapConstraintErr(err)
}

// --- Exemptions ---

const evidenceExemptionCols = `id, capture_id, artifact_id, content_sha256, scope,
	reason, approved_by, approved_at, expires_at, revoked_at, created_at`

func scanEvidenceExemption(sc scanner) (domain.EvidenceExemption, error) {
	var e domain.EvidenceExemption
	var approvedAt, expiresAt, revokedAt, createdAt string
	if err := sc.Scan(&e.ID, &e.CaptureID, &e.ArtifactID, &e.ContentSHA256, &e.Scope,
		&e.Reason, &e.ApprovedBy, &approvedAt, &expiresAt, &revokedAt, &createdAt); err != nil {
		return e, err
	}
	e.ApprovedAt = parseTime(approvedAt)
	e.ExpiresAt = parseOptionalTime(expiresAt)
	e.RevokedAt = parseOptionalTime(revokedAt)
	e.CreatedAt = parseTime(createdAt)
	return e, nil
}

func (s *Store) CreateEvidenceExemption(ctx context.Context, ex domain.EvidenceExemption) error {
	if strings.TrimSpace(ex.ID) == "" {
		ex.ID = "ex_" + uuid.NewString()
	}
	now := s.nowUTC()
	if ex.ApprovedAt.IsZero() {
		ex.ApprovedAt = now
	} else {
		ex.ApprovedAt = ex.ApprovedAt.UTC()
	}
	if ex.CreatedAt.IsZero() {
		ex.CreatedAt = now
	} else {
		ex.CreatedAt = ex.CreatedAt.UTC()
	}
	if !ex.ExpiresAt.IsZero() {
		ex.ExpiresAt = ex.ExpiresAt.UTC()
	}
	if !ex.RevokedAt.IsZero() {
		ex.RevokedAt = ex.RevokedAt.UTC()
	}
	if err := ex.Validate(); err != nil {
		return err
	}
	activeAt := now
	if ex.ApprovedAt.After(activeAt) {
		activeAt = ex.ApprovedAt
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `INSERT INTO evidence_exemptions (`+evidenceExemptionCols+`)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			ex.ID, ex.CaptureID, ex.ArtifactID, ex.ContentSHA256, ex.Scope, ex.Reason,
			ex.ApprovedBy, formatTime(ex.ApprovedAt), formatOptionalTime(ex.ExpiresAt),
			formatOptionalTime(ex.RevokedAt), formatTime(ex.CreatedAt)); err != nil {
			return mapConstraintErr(err)
		}
		return syncEvidenceExemptionFlagTx(ctx, conn, ex.CaptureID, activeAt)
	})
}

// GetActiveEvidenceExemption returns the active exemption matching capture,
// scope and content hash at the given time (defaults to the store clock). A
// revoked, expired or missing row returns ErrNotFound (fail closed).
func (s *Store) GetActiveEvidenceExemption(ctx context.Context, captureID, scope, contentSHA256 string, at ...time.Time) (*domain.EvidenceExemption, error) {
	now := s.nowUTC()
	if len(at) > 0 && !at[0].IsZero() {
		now = at[0].UTC()
	}
	ex, err := scanEvidenceExemption(s.db.QueryRowContext(ctx,
		`SELECT `+evidenceExemptionCols+` FROM evidence_exemptions
		 WHERE capture_id=? AND scope=? AND content_sha256=? AND revoked_at=''
		   AND evidence_exemptions.artifact_id <> ''
		   AND approved_at <= ?
		   AND (expires_at='' OR expires_at > ?)
		   AND EXISTS (
		     SELECT 1 FROM target_evidence te
		     WHERE te.id = evidence_exemptions.capture_id
		       AND te.purged_at = '' AND te.custody_status <> 'purged'
		       AND te.artifact_id <> ''
		       AND te.artifact_id = evidence_exemptions.artifact_id
		   )
		 ORDER BY created_at DESC, id DESC LIMIT 1`,
		captureID, scope, contentSHA256, formatTime(now), formatTime(now)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !ex.ActiveAt(now) {
		return nil, ErrNotFound
	}
	return &ex, nil
}

// GetEvidenceExemption returns one exemption row by ID or ErrNotFound.
func (s *Store) GetEvidenceExemption(ctx context.Context, id string) (*domain.EvidenceExemption, error) {
	ex, err := scanEvidenceExemption(s.db.QueryRowContext(ctx,
		`SELECT `+evidenceExemptionCols+` FROM evidence_exemptions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ex, nil
}

func (s *Store) RevokeEvidenceExemption(ctx context.Context, id string, revokedAt ...time.Time) error {
	now := s.nowUTC()
	if len(revokedAt) > 0 && !revokedAt[0].IsZero() {
		now = revokedAt[0].UTC()
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var current, captureID string
		err := conn.QueryRowContext(ctx,
			`SELECT revoked_at, capture_id FROM evidence_exemptions WHERE id=?`, id).Scan(&current, &captureID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if current != "" {
			return fmt.Errorf("%w: evidence exemption %s is already revoked", ErrConflict, id)
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE evidence_exemptions SET revoked_at=? WHERE id=?`, formatTime(now), id); err != nil {
			return mapConstraintErr(err)
		}
		return syncEvidenceExemptionFlagTx(ctx, conn, captureID, now)
	})
}

func (s *Store) ListEvidenceExemptions(ctx context.Context, captureID string) ([]domain.EvidenceExemption, error) {
	query := `SELECT ` + evidenceExemptionCols + ` FROM evidence_exemptions`
	args := []any{}
	if captureID != "" {
		query += ` WHERE capture_id=?`
		args = append(args, captureID)
	}
	query += ` ORDER BY created_at, id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.EvidenceExemption{}
	for rows.Next() {
		ex, err := scanEvidenceExemption(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ex)
	}
	return out, rows.Err()
}

// EvidenceCaptureUsageByRun reports the number and total plaintext size of
// non-purged captures for one engagement/run pair. It is used to enforce
// per-run capture count and byte quotas before any capture side effects.
func (s *Store) EvidenceCaptureUsageByRun(ctx context.Context, engagementID, runID string) (count int, sizeBytes int64, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(size_bytes),0) FROM target_evidence
		 WHERE engagement_id=? AND run_id=?
		   AND purged_at='' AND custody_status <> 'purged'`,
		engagementID, runID).Scan(&count, &sizeBytes)
	return count, sizeBytes, err
}

// EvidenceEventForCaptureExists reports whether an event of kind already
// exists whose JSON payload has capture_id == captureID. It is used to make
// evidence purge completion idempotent/retryable without depending on event
// append order or payload field ordering.
func (s *Store) EvidenceEventForCaptureExists(ctx context.Context, kind, captureID string) (bool, error) {
	if strings.TrimSpace(kind) == "" || strings.TrimSpace(captureID) == "" {
		return false, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT payload_json FROM events WHERE kind=?`, kind)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return false, err
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(payload), &obj); err != nil {
			continue
		}
		if id, ok := obj["capture_id"].(string); ok && id == captureID {
			return true, nil
		}
	}
	return false, rows.Err()
}

// RollbackEvidenceCaptureWrites removes all rows created by a failed V5
// Capture attempt: the optional verify evidence metadata row, capture access
// audit rows, custody entries, exemptions and the capture row itself. It is
// used only for compensating an in-process capture that never completed.
func (s *Store) RollbackEvidenceCaptureWrites(ctx context.Context, captureID, verifyEvidenceID string) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if strings.TrimSpace(verifyEvidenceID) != "" {
			if _, err := conn.ExecContext(ctx, `DELETE FROM evidence WHERE id=?`, verifyEvidenceID); err != nil {
				return err
			}
		}
		if strings.TrimSpace(captureID) == "" {
			return nil
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM evidence_access_log WHERE evidence_id=? OR capture_id=?`, captureID, captureID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM evidence_custody_entries WHERE capture_id=?`, captureID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM evidence_exemptions WHERE capture_id=?`, captureID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM target_evidence WHERE id=?`, captureID); err != nil {
			return err
		}
		return nil
	})
}

// --- Custody ledger ---

const evidenceCustodyCols = `id, engagement_id, capture_id, action, actor,
	approval_id, artifact_id, artifact_sha256, hash_prev, hash, metadata_json, created_at`

func scanEvidenceCustodyEntry(sc scanner) (domain.EvidenceCustodyEntry, error) {
	var e domain.EvidenceCustodyEntry
	var action, createdAt string
	if err := sc.Scan(&e.ID, &e.EngagementID, &e.CaptureID, &action, &e.Actor,
		&e.ApprovalID, &e.ArtifactID, &e.ArtifactSHA256, &e.HashPrev, &e.Hash,
		&e.MetadataJSON, &createdAt); err != nil {
		return e, err
	}
	e.Action = domain.EvidenceCustodyAction(action)
	e.CreatedAt = parseTime(createdAt)
	return e, nil
}

// AppendEvidenceCustodyEntry atomically appends a hash-chained custody entry
// for a capture. The previous hash is read under BEGIN IMMEDIATE; the chain
// genesis is 64 zeros and the hash formula is spec 7.2.
func (s *Store) AppendEvidenceCustodyEntry(ctx context.Context, entry domain.EvidenceCustodyEntry) error {
	if strings.TrimSpace(entry.ID) == "" {
		entry.ID = "cust_" + uuid.NewString()
	}
	if strings.TrimSpace(entry.MetadataJSON) == "" {
		entry.MetadataJSON = "{}"
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.nowUTC()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var engagementID string
		err := conn.QueryRowContext(ctx,
			`SELECT engagement_id FROM target_evidence WHERE id=?`, entry.CaptureID).Scan(&engagementID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(entry.EngagementID) == "" {
			entry.EngagementID = engagementID
		} else if entry.EngagementID != engagementID {
			return fmt.Errorf("%w: custody entry engagement_id %q does not match capture engagement %q",
				ErrConflict, entry.EngagementID, engagementID)
		}
		prev := domain.GenesisCustodyHash
		var lastHash, lastCreatedAt string
		err = conn.QueryRowContext(ctx,
			`SELECT hash, created_at FROM evidence_custody_entries WHERE capture_id=?
			 ORDER BY rowid DESC LIMIT 1`, entry.CaptureID).Scan(&lastHash, &lastCreatedAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			lastTime := parseTime(lastCreatedAt)
			if lastTime.IsZero() {
				return fmt.Errorf("%w: stored evidence custody entry has invalid created_at", ErrConflict)
			}
			if entry.CreatedAt.Before(lastTime) {
				return fmt.Errorf("%w: evidence custody entry created_at %s precedes previous entry %s",
					ErrConflict, entry.CreatedAt.UTC().Format(time.RFC3339Nano), lastTime.UTC().Format(time.RFC3339Nano))
			}
			prev = lastHash
		}
		entry.HashPrev = prev
		entry.Hash = domain.EvidenceCustodyHash(prev, entry.Action, entry.CaptureID, entry.ArtifactSHA256, entry.CreatedAt)
		if err := entry.Validate(); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO evidence_custody_entries (`+evidenceCustodyCols+`)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			entry.ID, entry.EngagementID, entry.CaptureID, string(entry.Action),
			entry.Actor, entry.ApprovalID, entry.ArtifactID, entry.ArtifactSHA256,
			entry.HashPrev, entry.Hash, entry.MetadataJSON, formatTime(entry.CreatedAt))
		return mapConstraintErr(err)
	})
}

func (s *Store) ListEvidenceCustodyEntries(ctx context.Context, captureID string) ([]domain.EvidenceCustodyEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+evidenceCustodyCols+` FROM evidence_custody_entries
		 WHERE capture_id=? ORDER BY created_at, rowid`, captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.EvidenceCustodyEntry{}
	for rows.Next() {
		e, err := scanEvidenceCustodyEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyEvidenceCustodyChain recomputes every custody hash link for a capture
// and fails closed on any mismatch, gap or tamper.
func (s *Store) VerifyEvidenceCustodyChain(ctx context.Context, captureID string) error {
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM target_evidence WHERE id=?`, captureID).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	entries, err := s.ListEvidenceCustodyEntries(ctx, captureID)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("evidence custody chain for capture %s is empty", captureID)
	}
	prev := domain.GenesisCustodyHash
	var prevCreated time.Time
	for i, entry := range entries {
		if entry.CreatedAt.IsZero() {
			return fmt.Errorf("evidence custody chain mismatch for capture %s entry %s: invalid created_at", captureID, entry.ID)
		}
		if i > 0 && entry.CreatedAt.Before(prevCreated) {
			return fmt.Errorf("evidence custody chain mismatch for capture %s entry %s: non-monotonic created_at", captureID, entry.ID)
		}
		if entry.HashPrev != prev {
			return fmt.Errorf("evidence custody chain mismatch for capture %s entry %s: hash_prev does not match previous hash", captureID, entry.ID)
		}
		expected := domain.EvidenceCustodyHash(prev, entry.Action, entry.CaptureID, entry.ArtifactSHA256, entry.CreatedAt)
		if entry.Hash != expected {
			return fmt.Errorf("evidence custody chain mismatch for capture %s entry %s: hash mismatch", captureID, entry.ID)
		}
		prev = entry.Hash
		prevCreated = entry.CreatedAt
	}
	return nil
}

// --- Evidence access audit (extended V4 evidence_access_log) ---

const evidenceAccessFullCols = `id, evidence_id, actor, action, request_hash, created_at,
	capture_id, purpose, allowed, reason, v5_action, detail_json`

const evidenceAccessFullSelectCols = `id, evidence_id, actor, action, request_hash, created_at,
	COALESCE(NULLIF(capture_id,''), evidence_id), COALESCE(purpose,''),
	COALESCE(allowed,1), COALESCE(reason,''), COALESCE(v5_action,''), COALESCE(detail_json,'{}')`

// AppendEvidenceAccessLog appends a V5 audit row to the canonical V4
// evidence_access_log table. V5 logical action names map onto the closed V4
// action CHECK vocabulary and the original action is preserved in v5_action.
func (s *Store) AppendEvidenceAccessLog(ctx context.Context, entry domain.EvidenceAccessLog) error {
	if strings.TrimSpace(entry.ID) == "" {
		entry.ID = "ea_" + uuid.NewString()
	}
	if strings.TrimSpace(entry.EvidenceID) == "" && strings.TrimSpace(entry.CaptureID) != "" {
		entry.EvidenceID = entry.CaptureID
	}
	if strings.TrimSpace(entry.CaptureID) == "" && strings.TrimSpace(entry.EvidenceID) != "" {
		entry.CaptureID = entry.EvidenceID
	}
	if strings.TrimSpace(entry.EvidenceID) != "" && strings.TrimSpace(entry.CaptureID) != "" &&
		entry.EvidenceID != entry.CaptureID {
		return fmt.Errorf("store: evidence access log capture_id %q does not match evidence_id %q", entry.CaptureID, entry.EvidenceID)
	}
	if !entry.Action.Valid() {
		if mapped, ok := domain.MapV5EvidenceAccessAction(entry.V5Action); ok {
			entry.Action = mapped
		}
	} else if strings.TrimSpace(entry.V5Action) == "" {
		entry.V5Action = string(entry.Action)
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.nowUTC()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}
	if err := entry.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO evidence_access_log (`+evidenceAccessFullCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		entry.ID, entry.EvidenceID, entry.Actor, string(entry.Action), entry.RequestHash,
		formatTime(entry.CreatedAt), entry.CaptureID, entry.Purpose, boolInt(entry.Allowed),
		entry.Reason, entry.V5Action, "{}")
	return mapConstraintErr(err)
}

func (s *Store) ListEvidenceAccessLogs(ctx context.Context, captureID string) ([]domain.EvidenceAccessLog, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+evidenceAccessFullSelectCols+` FROM evidence_access_log
		 WHERE evidence_id=? OR capture_id=? ORDER BY created_at, id`, captureID, captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.EvidenceAccessLog{}
	for rows.Next() {
		var entry domain.EvidenceAccessLog
		var action, createdAt, detailJSON string
		var allowed int
		if err := rows.Scan(&entry.ID, &entry.EvidenceID, &entry.Actor, &action,
			&entry.RequestHash, &createdAt, &entry.CaptureID, &entry.Purpose,
			&allowed, &entry.Reason, &entry.V5Action, &detailJSON); err != nil {
			return nil, err
		}
		entry.Action = domain.EvidenceAccessAction(action)
		entry.Allowed = allowed != 0
		entry.CreatedAt = parseTime(createdAt)
		out = append(out, entry)
	}
	return out, rows.Err()
}

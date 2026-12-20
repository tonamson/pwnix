package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

// V4 authorized target evidence persistence. The table stores only encrypted
// blob metadata, hashes, storage references, custody status and audit rows;
// raw plaintext and ciphertext bytes never enter SQLite.

const targetEvidenceSelectCols = `id, engagement_id, run_id, node_id, COALESCE(finding_id,''),
	artifact_id, secret_class, kind, encoding, plaintext_sha256, ciphertext_sha256,
	size_bytes, storage_ref, key_version, capture_source, custody_status, access_policy,
	exempt, retention_until, created_at, updated_at`

const targetEvidenceInsertCols = `id, engagement_id, run_id, node_id, finding_id,
	artifact_id, secret_class, kind, encoding, plaintext_sha256, ciphertext_sha256,
	size_bytes, storage_ref, key_version, capture_source, custody_status, access_policy,
	exempt, retention_until, created_at, updated_at`

const evidenceAccessLogCols = `id, evidence_id, actor, action, request_hash, created_at`

func nullableID(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func (s *Store) normalizeTargetEvidenceForCreate(e domain.TargetEvidence) domain.TargetEvidence {
	if strings.TrimSpace(e.ID) == "" {
		e.ID = "ev_" + uuid.NewString()
	}
	if e.Encoding == "" {
		e.Encoding = "raw"
	}
	if e.Custody == "" {
		e.Custody = domain.CustodyCaptured
	}
	switch e.SecretClass {
	case domain.SecretClassLabSeed:
		// Lab seeds are always masked and never reportable/exempt by default.
		e.AccessPolicy = "masked"
		e.Exempt = false
	case domain.SecretClassTargetEvidence:
		if strings.TrimSpace(e.AccessPolicy) == "" {
			e.AccessPolicy = "evidence_raw:read"
		}
		// Authorized target evidence is exempt from blanket redaction under
		// the scoped evidence exemption contract.
		e.Exempt = true
	}
	now := s.nowUTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	} else {
		e.CreatedAt = e.CreatedAt.UTC()
	}
	if e.UpdatedAt.IsZero() {
		e.UpdatedAt = e.CreatedAt
	} else {
		e.UpdatedAt = e.UpdatedAt.UTC()
	}
	if !e.RetentionUntil.IsZero() {
		e.RetentionUntil = e.RetentionUntil.UTC()
	}
	return e
}

func scanTargetEvidence(sc scanner) (domain.TargetEvidence, error) {
	var e domain.TargetEvidence
	var secretClass, kind, custody string
	var exempt int
	var retentionUntil, createdAt, updatedAt string
	if err := sc.Scan(&e.ID, &e.EngagementID, &e.RunID, &e.NodeID, &e.FindingID,
		&e.ArtifactID, &secretClass, &kind, &e.Encoding, &e.PlaintextSHA256,
		&e.CiphertextSHA256, &e.SizeBytes, &e.StorageRef, &e.KeyVersion,
		&e.CaptureSource, &custody, &e.AccessPolicy, &exempt, &retentionUntil,
		&createdAt, &updatedAt); err != nil {
		return e, err
	}
	e.SecretClass = domain.SecretClass(secretClass)
	e.Kind = domain.EvidenceKind(kind)
	e.Custody = domain.CustodyStatus(custody)
	e.Exempt = exempt != 0
	e.RetentionUntil = parseOptionalTime(retentionUntil)
	e.CreatedAt = parseTime(createdAt)
	e.UpdatedAt = parseTime(updatedAt)
	return e, nil
}

// CreateTargetEvidence normalizes defaults, rejects SecretClassOperator with
// operator_secret_detected, and persists metadata/hashes only. The populated
// record (generated ID, captured custody, defaults) is returned.
func (s *Store) CreateTargetEvidence(ctx context.Context, e domain.TargetEvidence) (domain.TargetEvidence, error) {
	e = s.normalizeTargetEvidenceForCreate(e)
	if err := e.Validate(); err != nil {
		return domain.TargetEvidence{}, err
	}
	if e.Custody != domain.CustodyCaptured {
		return domain.TargetEvidence{}, platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "target evidence must be created in captured custody, got %s", e.Custody)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO target_evidence (`+targetEvidenceInsertCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.EngagementID, e.RunID, e.NodeID, nullableID(e.FindingID),
		e.ArtifactID, string(e.SecretClass), string(e.Kind), e.Encoding,
		e.PlaintextSHA256, e.CiphertextSHA256, e.SizeBytes, e.StorageRef,
		e.KeyVersion, e.CaptureSource, string(e.Custody), e.AccessPolicy,
		boolInt(e.Exempt), formatOptionalTime(e.RetentionUntil),
		formatTime(e.CreatedAt), formatTime(e.UpdatedAt))
	if err != nil {
		return domain.TargetEvidence{}, mapConstraintErr(err)
	}
	return e, nil
}

func (s *Store) GetTargetEvidence(ctx context.Context, id string) (*domain.TargetEvidence, error) {
	e, err := scanTargetEvidence(s.db.QueryRowContext(ctx,
		`SELECT `+targetEvidenceSelectCols+` FROM target_evidence WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Store) ListTargetEvidence(ctx context.Context, engagementID string) ([]domain.TargetEvidence, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+targetEvidenceSelectCols+` FROM target_evidence WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.TargetEvidence{}
	for rows.Next() {
		e, err := scanTargetEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpdateEvidenceCustody enforces the linear custody chain. Purging before the
// retained stage fails with target_evidence_purge_refused and preserves the
// row. A valid purge clears the ciphertext storage reference and key version
// while retaining metadata, hashes and audit history.
func (s *Store) UpdateEvidenceCustody(ctx context.Context, id string, status domain.CustodyStatus) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanTargetEvidence(conn.QueryRowContext(ctx,
			`SELECT `+targetEvidenceSelectCols+` FROM target_evidence WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := current.ValidateCustodyTransition(status); err != nil {
			return err
		}
		now := s.nowUTC()
		var res sql.Result
		if status == domain.CustodyPurged {
			res, err = conn.ExecContext(ctx,
				`UPDATE target_evidence SET custody_status=?, storage_ref='', key_version='', updated_at=? WHERE id=?`,
				string(status), formatTime(now), id)
		} else {
			res, err = conn.ExecContext(ctx,
				`UPDATE target_evidence SET custody_status=?, updated_at=? WHERE id=?`,
				string(status), formatTime(now), id)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// RecordEvidenceAccess appends a read/export/purge/verify audit row. Raw
// values and secrets are never accepted here; only actor/action/hash metadata.
func (s *Store) RecordEvidenceAccess(ctx context.Context, entry domain.EvidenceAccessLog) error {
	if strings.TrimSpace(entry.ID) == "" {
		entry.ID = "ea_" + uuid.NewString()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.nowUTC()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}
	if err := entry.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO evidence_access_log (`+evidenceAccessLogCols+`) VALUES (?,?,?,?,?,?)`,
		entry.ID, entry.EvidenceID, entry.Actor, string(entry.Action), entry.RequestHash, formatTime(entry.CreatedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListEvidenceAccessLog(ctx context.Context, evidenceID string) ([]domain.EvidenceAccessLog, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+evidenceAccessLogCols+` FROM evidence_access_log WHERE evidence_id=? ORDER BY created_at, id`, evidenceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.EvidenceAccessLog{}
	for rows.Next() {
		var entry domain.EvidenceAccessLog
		var action, createdAt string
		if err := rows.Scan(&entry.ID, &entry.EvidenceID, &entry.Actor, &action, &entry.RequestHash, &createdAt); err != nil {
			return nil, err
		}
		entry.Action = domain.EvidenceAccessAction(action)
		entry.CreatedAt = parseTime(createdAt)
		out = append(out, entry)
	}
	return out, rows.Err()
}

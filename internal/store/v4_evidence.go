package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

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

const evidenceAccessLogSelectCols = `id, evidence_id, actor, action, request_hash, created_at,
	COALESCE(NULLIF(capture_id,''), evidence_id), COALESCE(purpose,''),
	COALESCE(allowed,1), COALESCE(reason,''), COALESCE(v5_action,'')`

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

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertTargetEvidenceOn(ctx context.Context, exec sqlExecer, e domain.TargetEvidence) error {
	_, err := exec.ExecContext(ctx, `INSERT INTO target_evidence (`+targetEvidenceInsertCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.EngagementID, e.RunID, e.NodeID, nullableID(e.FindingID),
		e.ArtifactID, string(e.SecretClass), string(e.Kind), e.Encoding,
		e.PlaintextSHA256, e.CiphertextSHA256, e.SizeBytes, e.StorageRef,
		e.KeyVersion, e.CaptureSource, string(e.Custody), e.AccessPolicy,
		boolInt(e.Exempt), formatOptionalTime(e.RetentionUntil),
		formatTime(e.CreatedAt), formatTime(e.UpdatedAt))
	return mapConstraintErr(err)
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
	if err := insertTargetEvidenceOn(ctx, s.db, e); err != nil {
		return domain.TargetEvidence{}, err
	}
	return e, nil
}

// CreateTargetEvidenceWithAccess inserts the target evidence metadata row and
// its capture audit row in one immediate transaction. Either both persist or
// the transaction rolls back, so a failed audit insert cannot leave a row.
func (s *Store) CreateTargetEvidenceWithAccess(ctx context.Context, e domain.TargetEvidence, audit domain.EvidenceAccessLog) (domain.TargetEvidence, error) {
	e = s.normalizeTargetEvidenceForCreate(e)
	if err := e.Validate(); err != nil {
		return domain.TargetEvidence{}, err
	}
	if e.Custody != domain.CustodyCaptured {
		return domain.TargetEvidence{}, platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "target evidence must be created in captured custody, got %s", e.Custody)
	}
	audit, err := s.prepareEvidenceAccess(audit, e.ID)
	if err != nil {
		return domain.TargetEvidence{}, err
	}
	err = s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := insertTargetEvidenceOn(ctx, conn, e); err != nil {
			return err
		}
		return insertEvidenceAccessOn(ctx, conn, audit)
	})
	if err != nil {
		return domain.TargetEvidence{}, err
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

func updateEvidenceCustodyOn(ctx context.Context, conn *sql.Conn, id string, status domain.CustodyStatus, now time.Time) error {
	var res sql.Result
	var err error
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
		return updateEvidenceCustodyOn(ctx, conn, id, status, s.nowUTC())
	})
}

// UpdateEvidenceCustodyWithAudit transitions custody and inserts the audit row
// in the same immediate transaction. If the transition or audit insert fails,
// both roll back and the prior custody state is preserved.
func (s *Store) UpdateEvidenceCustodyWithAudit(ctx context.Context, id string, status domain.CustodyStatus, audit domain.EvidenceAccessLog) error {
	audit, err := s.prepareEvidenceAccess(audit, id)
	if err != nil {
		return err
	}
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
		if err := updateEvidenceCustodyOn(ctx, conn, id, status, s.nowUTC()); err != nil {
			return err
		}
		return insertEvidenceAccessOn(ctx, conn, audit)
	})
}

// PurgeTargetEvidenceWithAudit transitions retained evidence to purged, inserts
// the purge audit row, and invokes removeBlob with the stored storage_ref in
// one immediate transaction. Audit insert failure rolls back before the blob is
// touched; blob deletion failure rolls back state and audit so the retained
// row can be retried without losing ciphertext.
func (s *Store) PurgeTargetEvidenceWithAudit(ctx context.Context, id string, audit domain.EvidenceAccessLog, removeBlob func(storageRef string) error) error {
	audit, err := s.prepareEvidenceAccess(audit, id)
	if err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanTargetEvidence(conn.QueryRowContext(ctx,
			`SELECT `+targetEvidenceSelectCols+` FROM target_evidence WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := current.ValidateCustodyTransition(domain.CustodyPurged); err != nil {
			return err
		}
		if err := updateEvidenceCustodyOn(ctx, conn, id, domain.CustodyPurged, s.nowUTC()); err != nil {
			return err
		}
		if err := insertEvidenceAccessOn(ctx, conn, audit); err != nil {
			return err
		}
		if removeBlob != nil && strings.TrimSpace(current.StorageRef) != "" {
			if err := removeBlob(current.StorageRef); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) prepareEvidenceAccess(entry domain.EvidenceAccessLog, evidenceID string) (domain.EvidenceAccessLog, error) {
	if evidenceID != "" {
		if strings.TrimSpace(entry.EvidenceID) == "" {
			entry.EvidenceID = evidenceID
		}
		if entry.EvidenceID != evidenceID {
			return entry, fmt.Errorf("store: evidence access log evidence_id %q does not match %q", entry.EvidenceID, evidenceID)
		}
	}
	if strings.TrimSpace(entry.EvidenceID) == "" && strings.TrimSpace(entry.CaptureID) != "" {
		entry.EvidenceID = entry.CaptureID
	}
	if strings.TrimSpace(entry.CaptureID) == "" && strings.TrimSpace(entry.EvidenceID) != "" {
		entry.CaptureID = entry.EvidenceID
	}
	if strings.TrimSpace(entry.EvidenceID) != "" && strings.TrimSpace(entry.CaptureID) != "" &&
		entry.EvidenceID != entry.CaptureID {
		return entry, fmt.Errorf("store: evidence access log capture_id %q does not match evidence_id %q", entry.CaptureID, entry.EvidenceID)
	}
	if strings.TrimSpace(entry.ID) == "" {
		entry.ID = "ea_" + uuid.NewString()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.nowUTC()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}
	if err := entry.Validate(); err != nil {
		return entry, err
	}
	return entry, nil
}

func insertEvidenceAccessOn(ctx context.Context, exec sqlExecer, entry domain.EvidenceAccessLog) error {
	_, err := exec.ExecContext(ctx, `INSERT INTO evidence_access_log (`+evidenceAccessLogCols+`) VALUES (?,?,?,?,?,?)`,
		entry.ID, entry.EvidenceID, entry.Actor, string(entry.Action), entry.RequestHash, formatTime(entry.CreatedAt))
	return mapConstraintErr(err)
}

// RecordEvidenceAccess appends a read/export/purge/verify audit row. Raw
// values and secrets are never accepted here; only actor/action/hash metadata.
func (s *Store) RecordEvidenceAccess(ctx context.Context, entry domain.EvidenceAccessLog) error {
	normalized, err := s.prepareEvidenceAccess(entry, "")
	if err != nil {
		return err
	}
	return insertEvidenceAccessOn(ctx, s.db, normalized)
}

func (s *Store) ListEvidenceAccessLog(ctx context.Context, evidenceID string) ([]domain.EvidenceAccessLog, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+evidenceAccessLogSelectCols+` FROM evidence_access_log WHERE evidence_id=? ORDER BY created_at, id`, evidenceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.EvidenceAccessLog{}
	for rows.Next() {
		var entry domain.EvidenceAccessLog
		var action, createdAt string
		var allowed int
		if err := rows.Scan(&entry.ID, &entry.EvidenceID, &entry.Actor, &action,
			&entry.RequestHash, &createdAt, &entry.CaptureID, &entry.Purpose,
			&allowed, &entry.Reason, &entry.V5Action); err != nil {
			return nil, err
		}
		entry.Action = domain.EvidenceAccessAction(action)
		entry.Allowed = allowed != 0
		entry.CreatedAt = parseTime(createdAt)
		out = append(out, entry)
	}
	return out, rows.Err()
}

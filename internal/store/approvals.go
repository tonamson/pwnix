package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// Shared approval workflow sentinels (V2 U1 Task 7). Callers match them with
// errors.Is; missing approvals and non-approved rows map to ErrApprovalInvalid
// so callers cannot distinguish a missing id from a non-actionable one.
var (
	ErrApprovalConsumed     = errors.New("approval already consumed")
	ErrApprovalExpired      = errors.New("approval expired")
	ErrApprovalInvalid      = errors.New("approval invalid")
	ErrApprovalHashMismatch = errors.New("approval hash mismatch")
)

const approvalCols = `id, run_id, node_id, tool_invocation_id, description, risk, proposed_action_json, invocation_hash, status, reason, requested_at, expires_at, decided_at, engagement_id, approval_kind, session_id, session_action_id, plan_node_ids_json, blast_radius_json, cleanup_plan_json, consumed_at, consumed_ref`

// legacyImpactConfirmationMarker keeps the V5 impact_confirmation approval
// kind compatible with the legacy approvals.approval_kind CHECK constraint
// without a schema migration: it is persisted as session_action with this
// reserved session_action_id marker and mapped back to impact_confirmation on
// every read. Real session_action rows never use this reserved marker.
const legacyImpactConfirmationMarker = "__pwnix_v5_impact_confirmation__"
const legacyPartnerOperationMarker = "__pwnix_m11_partner_operation__"
const legacyAnonymityConfigMarker = "__pwnix_m11_anonymity_config__"

func approvalStorageKind(a domain.Approval) (kind, sessionActionID string) {
	switch a.ApprovalKind {
	case domain.ApprovalKindImpactConfirmation:
		return string(domain.ApprovalKindSessionAction), legacyImpactConfirmationMarker
	case domain.ApprovalKindPartnerOperation:
		return string(domain.ApprovalKindSessionAction), legacyPartnerOperationMarker
	case domain.ApprovalKindAnonymityConfig:
		return string(domain.ApprovalKindSessionAction), legacyAnonymityConfigMarker
	}
	return string(a.ApprovalKind), a.SessionActionID
}

func aliasedApprovalCols(alias string) string {
	parts := strings.Split(approvalCols, ", ")
	for i := range parts {
		parts[i] = alias + "." + parts[i]
	}
	return strings.Join(parts, ", ")
}

func (s *Store) insertApproval(ctx context.Context, a domain.Approval) error {
	if a.ApprovalKind == "" {
		a.ApprovalKind = domain.ApprovalKindToolInvocation
	}
	if !a.ApprovalKind.Valid() {
		return fmt.Errorf("%w: invalid approval kind %q", ErrApprovalInvalid, a.ApprovalKind)
	}
	if a.ApprovalKind == domain.ApprovalKindImpactConfirmation && strings.TrimSpace(a.SessionActionID) != "" {
		return fmt.Errorf("%w: impact_confirmation approval must not set session_action_id", ErrApprovalInvalid)
	}
	if a.ApprovalKind == domain.ApprovalKindSessionAction &&
		(a.SessionActionID == legacyImpactConfirmationMarker || a.SessionActionID == legacyPartnerOperationMarker || a.SessionActionID == legacyAnonymityConfigMarker) {
		return fmt.Errorf("%w: reserved session_action_id marker", ErrApprovalInvalid)
	}
	storedKind, storedSessionActionID := approvalStorageKind(a)
	a.Description = s.SanitizeText(a.Description)
	a.Reason = s.SanitizeText(a.Reason)
	a.ProposedActionJSON = s.SanitizeText(a.ProposedActionJSON)
	a.PlanNodeIDsJSON = s.SanitizeText(a.PlanNodeIDsJSON)
	a.BlastRadiusJSON = s.SanitizeText(a.BlastRadiusJSON)
	a.CleanupPlanJSON = s.SanitizeText(a.CleanupPlanJSON)
	_, err := s.db.ExecContext(ctx, `INSERT INTO approvals (`+approvalCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.RunID, a.NodeID, a.ToolInvocationID, a.Description, a.Risk, a.ProposedActionJSON,
		a.InvocationHash, string(a.Status), a.Reason,
		formatTime(a.RequestedAt), formatTime(a.ExpiresAt), formatTime(a.DecidedAt),
		a.EngagementID, storedKind, a.SessionID, storedSessionActionID,
		a.PlanNodeIDsJSON, a.BlastRadiusJSON, a.CleanupPlanJSON,
		formatTimeOrEmpty(a.ConsumedAt), a.ConsumedRef)
	return mapConstraintErr(err)
}

// CreateApproval preserves the pre-V2 contract for legacy callers: new JSON
// fields are stored verbatim and an empty ApprovalKind is normalized to the
// documented tool_invocation default. New code should use RequestApproval or
// approval.Service.Request for V2 defaults.
func (s *Store) CreateApproval(ctx context.Context, a domain.Approval) error {
	if a.ApprovalKind != "" && !a.ApprovalKind.Valid() {
		return fmt.Errorf("%w: invalid approval kind %q", ErrApprovalInvalid, a.ApprovalKind)
	}
	return s.insertApproval(ctx, a)
}

// RequestApproval inserts a shared-workflow approval, defaulting an empty
// kind/status and empty JSON payloads to the documented defaults.
func (s *Store) RequestApproval(ctx context.Context, a domain.Approval) error {
	if a.ApprovalKind == "" {
		a.ApprovalKind = domain.ApprovalKindToolInvocation
	}
	if !a.ApprovalKind.Valid() {
		return fmt.Errorf("%w: invalid approval kind %q", ErrApprovalInvalid, a.ApprovalKind)
	}
	if a.Status == "" {
		a.Status = domain.ApprovalPending
	}
	if !a.Status.Valid() {
		return fmt.Errorf("%w: invalid approval status %q", ErrApprovalInvalid, a.Status)
	}
	if a.ProposedActionJSON == "" {
		a.ProposedActionJSON = "{}"
	}
	if a.PlanNodeIDsJSON == "" {
		a.PlanNodeIDsJSON = "[]"
	}
	if a.BlastRadiusJSON == "" {
		a.BlastRadiusJSON = "{}"
	}
	if a.CleanupPlanJSON == "" {
		a.CleanupPlanJSON = "{}"
	}
	return s.insertApproval(ctx, a)
}

func scanApproval(sc interface{ Scan(...any) error }) (domain.Approval, error) {
	var a domain.Approval
	var status, requestedAt, expiresAt, decidedAt, consumedAt string
	var approvalKind string
	err := sc.Scan(&a.ID, &a.RunID, &a.NodeID, &a.ToolInvocationID, &a.Description, &a.Risk,
		&a.ProposedActionJSON, &a.InvocationHash, &status, &a.Reason,
		&requestedAt, &expiresAt, &decidedAt,
		&a.EngagementID, &approvalKind, &a.SessionID, &a.SessionActionID,
		&a.PlanNodeIDsJSON, &a.BlastRadiusJSON, &a.CleanupPlanJSON,
		&consumedAt, &a.ConsumedRef)
	if err != nil {
		return a, err
	}
	a.Status = domain.ApprovalStatus(status)
	switch {
	case approvalKind == string(domain.ApprovalKindSessionAction) && a.SessionActionID == legacyImpactConfirmationMarker:
		a.ApprovalKind = domain.ApprovalKindImpactConfirmation
		a.SessionActionID = ""
	case approvalKind == string(domain.ApprovalKindSessionAction) && a.SessionActionID == legacyPartnerOperationMarker:
		a.ApprovalKind = domain.ApprovalKindPartnerOperation
		a.SessionActionID = ""
	case approvalKind == string(domain.ApprovalKindSessionAction) && a.SessionActionID == legacyAnonymityConfigMarker:
		a.ApprovalKind = domain.ApprovalKindAnonymityConfig
		a.SessionActionID = ""
	default:
		a.ApprovalKind = domain.ApprovalKind(approvalKind)
	}
	a.RequestedAt = parseTime(requestedAt)
	a.ExpiresAt = parseTime(expiresAt)
	a.DecidedAt = parseTime(decidedAt)
	a.ConsumedAt = parseTime(consumedAt)
	return a, nil
}

func (s *Store) GetApproval(ctx context.Context, id string) (*domain.Approval, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id=?`, id)
	a, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// SetPendingApprovalInvocationHash fills the invocation hash for a pending,
// unconsumed approval whose hash was not supplied at creation (legacy/fake
// tool runners). Approved/denied/expired/consumed rows are never modified.
func (s *Store) SetPendingApprovalInvocationHash(ctx context.Context, id, hash string) error {
	id = strings.TrimSpace(id)
	hash = strings.TrimSpace(hash)
	if id == "" || hash == "" {
		return fmt.Errorf("%w: approval id and hash are required", ErrApprovalInvalid)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET invocation_hash=? WHERE id=? AND status=? AND consumed_at=''`,
		hash, id, string(domain.ApprovalPending))
	if err != nil {
		return mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: approval %s is not pending or was already consumed", ErrApprovalInvalid, id)
	}
	return nil
}

func (s *Store) ListApprovalsByStatus(ctx context.Context, status domain.ApprovalStatus) ([]domain.Approval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE status=? ORDER BY requested_at, id`, string(status))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListApprovalsByRun(ctx context.Context, runID string) ([]domain.Approval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE run_id=? ORDER BY requested_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListApprovals lists approvals optionally filtered by status (empty means
// all statuses) and engagement. Engagement filtering matches the stored
// engagement_id first and falls back to the linked run/session for legacy
// rows created before V2 stored engagement_id on approvals.
func (s *Store) ListApprovals(ctx context.Context, status domain.ApprovalStatus, engagementID string) ([]domain.Approval, error) {
	q := `SELECT ` + aliasedApprovalCols("a") + ` FROM approvals a WHERE 1=1`
	args := []any{}
	if status != "" {
		if !status.Valid() {
			return nil, fmt.Errorf("%w: invalid approval status %q", ErrApprovalInvalid, status)
		}
		q += ` AND a.status=?`
		args = append(args, string(status))
	}
	if engagementID != "" {
		q += ` AND (a.engagement_id=?
			OR EXISTS (SELECT 1 FROM runs r WHERE r.id=a.run_id AND a.run_id!='' AND r.engagement_id=?)
			OR EXISTS (SELECT 1 FROM sessions s WHERE s.id=a.session_id AND a.session_id!='' AND s.engagement_id=?))`
		args = append(args, engagementID, engagementID, engagementID)
	}
	q += ` ORDER BY a.requested_at, a.id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteApprovalsByStatus permanently removes decided approvals matching the
// status, optionally scoped to an engagement (matched the same way as
// ListApprovals). It refuses to delete pending approvals — they gate in-flight
// runs — returning ErrConflict, and an empty/invalid status returns
// ErrApprovalInvalid so a clear is never a silent wipe-all. Returns the number
// of rows deleted.
func (s *Store) DeleteApprovalsByStatus(ctx context.Context, status domain.ApprovalStatus, engagementID string) (int64, error) {
	if !status.Valid() {
		return 0, fmt.Errorf("%w: invalid approval status %q", ErrApprovalInvalid, status)
	}
	if status == domain.ApprovalPending {
		return 0, fmt.Errorf("%w: pending approvals cannot be cleared", ErrConflict)
	}
	q := `DELETE FROM approvals WHERE status=?`
	args := []any{string(status)}
	if engagementID != "" {
		q += ` AND (engagement_id=?
			OR EXISTS (SELECT 1 FROM runs r WHERE r.id=approvals.run_id AND approvals.run_id!='' AND r.engagement_id=?)
			OR EXISTS (SELECT 1 FROM sessions s WHERE s.id=approvals.session_id AND approvals.session_id!='' AND s.engagement_id=?))`
		args = append(args, engagementID, engagementID, engagementID)
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExpireApprovals marks every pending approval whose expires_at is at or
// before now as expired, recording now as decided_at. Approvals with an empty
// or zero expires_at never expire. Already-decided or already-expired rows are
// left untouched, so repeated sweeps are idempotent.
func (s *Store) ExpireApprovals(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET status=?, decided_at=?
		 WHERE status=? AND expires_at != '' AND expires_at != ? AND expires_at <= ?`,
		string(domain.ApprovalExpired), formatTime(now),
		string(domain.ApprovalPending), formatTime(time.Time{}), formatTime(now))
	return err
}

// DecideApproval transitions a pending approval to approved or denied. Any
// other target status, or a decision on a non-pending approval, returns
// ErrConflict; a missing approval returns ErrNotFound.
func (s *Store) DecideApproval(ctx context.Context, id string, status domain.ApprovalStatus, reason string, decidedAt time.Time) error {
	if status != domain.ApprovalApproved && status != domain.ApprovalDenied {
		return fmt.Errorf("%w: invalid decision status %q", ErrConflict, status)
	}
	reason = s.SanitizeText(reason)
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET status=?, reason=?, decided_at=? WHERE id=? AND status=?`,
		string(status), reason, formatTime(decidedAt), id, string(domain.ApprovalPending))
	if err != nil {
		return mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var current string
	if err := s.db.QueryRowContext(ctx, `SELECT status FROM approvals WHERE id=?`, id).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return fmt.Errorf("%w: approval %s is already %s", ErrConflict, id, current)
}

// parseApprovalExpiresAt validates the raw expires_at column. Empty or the
// canonical zero-time layout means no expiry; malformed values fail closed.
func parseApprovalExpiresAt(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(timeLayout, raw)
	if err != nil {
		return time.Time{}, false
	}
	t = t.UTC()
	if t.IsZero() {
		return time.Time{}, true
	}
	return t, true
}

// ConsumeApprovalForRef atomically consumes an approved, unexpired, unconsumed
// approval row that has no bound invocation hash (for example manually seeded
// owner-confirmation rows). It performs the same status/expiry/single-use
// checks as ConsumeApproval and records consumed_at/consumed_ref so the
// approval can never be reused. Bindings in ProposedActionJSON are validated
// by the caller before invoking this method.
func (s *Store) ConsumeApprovalForRef(ctx context.Context, id, ref string, now time.Time) (*domain.Approval, error) {
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("%w: approval id is required", ErrApprovalInvalid)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("approval consume: acquire conn: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return nil, fmt.Errorf("approval consume: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	row := conn.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id=?`, id)
	a, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: approval %s not found", ErrApprovalInvalid, id)
	}
	if err != nil {
		return nil, fmt.Errorf("approval consume: load: %w", err)
	}
	switch a.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return nil, fmt.Errorf("%w: approval %s is expired", ErrApprovalExpired, id)
	default:
		return nil, fmt.Errorf("%w: approval %s is %s", ErrApprovalInvalid, id, a.Status)
	}
	var rawConsumedAt, rawExpiresAt string
	if err := conn.QueryRowContext(ctx, `SELECT consumed_at, expires_at FROM approvals WHERE id=?`, id).Scan(&rawConsumedAt, &rawExpiresAt); err != nil {
		return nil, fmt.Errorf("approval consume: read timestamps: %w", err)
	}
	if rawConsumedAt != "" || !a.ConsumedAt.IsZero() || strings.TrimSpace(a.ConsumedRef) != "" {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalConsumed, id)
	}
	expiresAt, ok := parseApprovalExpiresAt(rawExpiresAt)
	if !ok {
		return nil, fmt.Errorf("%w: approval %s has malformed expires_at", ErrApprovalExpired, id)
	}
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalExpired, id)
	}
	consumedAt := now.UTC()
	res, err := conn.ExecContext(ctx, `UPDATE approvals SET consumed_at=?, consumed_ref=? WHERE id=? AND consumed_at=''`,
		formatTime(consumedAt), ref, id)
	if err != nil {
		return nil, fmt.Errorf("approval consume: update: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, fmt.Errorf("approval consume: rows affected: %w", err)
	} else if n != 1 {
		return nil, fmt.Errorf("%w: approval %s was already consumed", ErrApprovalConsumed, id)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return nil, fmt.Errorf("approval consume: commit: %w", err)
	}
	committed = true
	a.ConsumedAt = consumedAt
	a.ConsumedRef = ref
	return &a, nil
}

// ConsumeApproval atomically validates and consumes an approved approval in a
// single BEGIN IMMEDIATE SQLite transaction. The row must exist, be approved,
// not expired, unconsumed, and its invocation hash must match approvalHash in
// constant time. On success consumed_at is set to now and consumed_ref to ref.
// Replay returns ErrApprovalConsumed; a wrong hash returns
// ErrApprovalHashMismatch without consuming; expired rows return
// ErrApprovalExpired; pending/denied/missing rows return ErrApprovalInvalid.
// actorKind is reserved for audit correlation (the schema records consumed_ref
// only).
func (s *Store) ConsumeApproval(ctx context.Context, id, approvalHash, actorKind, ref string, now time.Time) (*domain.Approval, error) {
	_ = actorKind
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("%w: approval id is required", ErrApprovalInvalid)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("approval consume: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return nil, fmt.Errorf("approval consume: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	row := conn.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id=?`, id)
	a, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: approval %s not found", ErrApprovalInvalid, id)
	}
	if err != nil {
		return nil, fmt.Errorf("approval consume: load: %w", err)
	}

	switch a.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return nil, fmt.Errorf("%w: approval %s is expired", ErrApprovalExpired, id)
	default:
		return nil, fmt.Errorf("%w: approval %s is %s", ErrApprovalInvalid, id, a.Status)
	}

	// Check the raw columns rather than only the parsed values so a malformed
	// non-empty timestamp still fails closed. Only an empty string or the
	// canonical zero-time layout means "no expiry"; any other malformed value
	// is treated as expired.
	var rawConsumedAt, rawExpiresAt string
	if err := conn.QueryRowContext(ctx, `SELECT consumed_at, expires_at FROM approvals WHERE id=?`, id).Scan(&rawConsumedAt, &rawExpiresAt); err != nil {
		return nil, fmt.Errorf("approval consume: read timestamps: %w", err)
	}
	if rawConsumedAt != "" || !a.ConsumedAt.IsZero() {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalConsumed, id)
	}
	expiresAt, ok := parseApprovalExpiresAt(rawExpiresAt)
	if !ok {
		return nil, fmt.Errorf("%w: approval %s has malformed expires_at", ErrApprovalExpired, id)
	}
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalExpired, id)
	}
	if approvalHash == "" || a.InvocationHash == "" ||
		subtle.ConstantTimeCompare([]byte(a.InvocationHash), []byte(approvalHash)) != 1 {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalHashMismatch, id)
	}

	consumedAt := now.UTC()
	res, err := conn.ExecContext(ctx, `UPDATE approvals SET consumed_at=?, consumed_ref=? WHERE id=?`,
		formatTime(consumedAt), ref, id)
	if err != nil {
		return nil, fmt.Errorf("approval consume: update: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, fmt.Errorf("approval consume: rows affected: %w", err)
	} else if n != 1 {
		return nil, fmt.Errorf("approval consume: expected 1 updated row, got %d", n)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return nil, fmt.Errorf("approval consume: commit: %w", err)
	}
	committed = true
	a.ConsumedAt = consumedAt
	a.ConsumedRef = ref
	return &a, nil
}

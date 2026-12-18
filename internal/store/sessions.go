package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"rtresearch/internal/domain"
)

// Session persistence (V2 U1). The store normalizes empty JSON columns and
// zero timestamps to their documented defaults before validating with the
// domain rules, maps missing rows to ErrNotFound, and enforces the documented
// status transitions on UpdateSessionStatus/UpdateSessionAction. It never logs
// or returns session metadata as secrets: secret_refs are credential_ref IDs.

const sessionCols = `id, engagement_id, run_id, node_id, provider, kind, status, network_id, segment_id, image_ref, container_id, vm_id, expires_at, cleanup_spec_json, metadata_json, logs_artifact_id, created_at, updated_at, stopped_at`

const sessionActionCols = `id, session_id, run_id, node_id, approval_id, action, input_json, output_artifact_id, status, error, started_at, ended_at, created_at`

const (
	maxSessionRuntimeIDLen   = 128
	maxSessionActionErrorLen = 1024
)

// isStoreControlRune reports runes that are never valid in stored session
// runtime identifiers (all control characters).
func isStoreControlRune(r rune) bool { return r < 0x20 || r == 0x7f }

// validStoreRuntimeText reports whether v is valid UTF-8 without control
// runes. Checking utf8.ValidString first matters because invalid bytes decode
// to U+FFFD and would otherwise slip past the rune check.
func validStoreRuntimeText(v string) bool {
	return utf8.ValidString(v) && !strings.ContainsFunc(v, isStoreControlRune)
}

func normalizeSession(s domain.Session) domain.Session {
	if s.CleanupSpecJSON == "" {
		s.CleanupSpecJSON = "{}"
	}
	if s.MetadataJSON == "" {
		s.MetadataJSON = "{}"
	}
	s.CreatedAt, s.UpdatedAt = normalizeCreatedUpdated(s.CreatedAt, s.UpdatedAt)
	return s
}

func normalizeSessionAction(a domain.SessionAction) domain.SessionAction {
	if a.InputJSON == "" {
		a.InputJSON = "{}"
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	return a
}

// --- Sessions ---

func (s *Store) CreateSession(ctx context.Context, sess domain.Session) error {
	sess = normalizeSession(sess)
	if err := sess.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (`+sessionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		sess.ID, sess.EngagementID, sess.RunID, sess.NodeID, string(sess.Provider), string(sess.Kind),
		string(sess.Status), sess.NetworkID, sess.SegmentID, sess.ImageRef, sess.ContainerID, sess.VMID,
		formatOptionalTime(sess.ExpiresAt), sess.CleanupSpecJSON, sess.MetadataJSON, sess.LogsArtifactID,
		formatTime(sess.CreatedAt), formatTime(sess.UpdatedAt), formatOptionalTime(sess.StoppedAt))
	return mapConstraintErr(err)
}

func scanSession(sc scanner) (domain.Session, error) {
	var sess domain.Session
	var provider, kind, status, expiresAt, createdAt, updatedAt, stoppedAt string
	if err := sc.Scan(&sess.ID, &sess.EngagementID, &sess.RunID, &sess.NodeID, &provider, &kind,
		&status, &sess.NetworkID, &sess.SegmentID, &sess.ImageRef, &sess.ContainerID, &sess.VMID,
		&expiresAt, &sess.CleanupSpecJSON, &sess.MetadataJSON, &sess.LogsArtifactID,
		&createdAt, &updatedAt, &stoppedAt); err != nil {
		return sess, err
	}
	sess.Provider = domain.SessionProvider(provider)
	if !sess.Provider.Valid() {
		return domain.Session{}, fmt.Errorf("stored session %s has invalid provider %q", sess.ID, provider)
	}
	sess.Kind = domain.SessionKind(kind)
	if !sess.Kind.Valid() {
		return domain.Session{}, fmt.Errorf("stored session %s has invalid kind %q", sess.ID, kind)
	}
	sess.Status = domain.SessionStatus(status)
	if !sess.Status.Valid() {
		return domain.Session{}, fmt.Errorf("stored session %s has invalid status %q", sess.ID, status)
	}
	sess.ExpiresAt = parseOptionalTime(expiresAt)
	sess.CreatedAt = parseTime(createdAt)
	sess.UpdatedAt = parseTime(updatedAt)
	sess.StoppedAt = parseOptionalTime(stoppedAt)
	return sess, nil
}

func (s *Store) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	sess, err := scanSession(s.db.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *Store) listSessions(ctx context.Context, where, arg string) ([]domain.Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Session{}
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// ListSessionsByEngagement returns the sessions of one engagement ordered by
// created_at then id.
func (s *Store) ListSessionsByEngagement(ctx context.Context, engagementID string) ([]domain.Session, error) {
	return s.listSessions(ctx, "engagement_id=?", engagementID)
}

// ListSessionsByRun returns the sessions of one run ordered by created_at then
// id.
func (s *Store) ListSessionsByRun(ctx context.Context, runID string) ([]domain.Session, error) {
	return s.listSessions(ctx, "run_id=?", runID)
}

// UpdateSession replaces the mutable fields of an existing session. It
// validates the full record (including enums) but does not enforce status
// transitions: use UpdateSessionStatus for lifecycle changes. A missing row
// maps to ErrNotFound.
func (s *Store) UpdateSession(ctx context.Context, sess domain.Session) error {
	if sess.CleanupSpecJSON == "" {
		sess.CleanupSpecJSON = "{}"
	}
	if sess.MetadataJSON == "" {
		sess.MetadataJSON = "{}"
	}
	if sess.UpdatedAt.IsZero() {
		sess.UpdatedAt = time.Now().UTC()
	}
	if err := sess.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET run_id=?, node_id=?, provider=?, kind=?, status=?, network_id=?, segment_id=?, image_ref=?, container_id=?, vm_id=?, expires_at=?, cleanup_spec_json=?, metadata_json=?, logs_artifact_id=?, updated_at=?, stopped_at=? WHERE id=?`,
		sess.RunID, sess.NodeID, string(sess.Provider), string(sess.Kind), string(sess.Status),
		sess.NetworkID, sess.SegmentID, sess.ImageRef, sess.ContainerID, sess.VMID,
		formatOptionalTime(sess.ExpiresAt), sess.CleanupSpecJSON, sess.MetadataJSON,
		sess.LogsArtifactID, formatTime(sess.UpdatedAt), formatOptionalTime(sess.StoppedAt), sess.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateSessionStatus transitions a session to status inside a transaction,
// enforcing domain.SessionStatus.CanTransitionTo. containerID is written when
// non-empty (dind sessions); an empty value leaves the stored ID untouched so
// stopping a session keeps its container reference for cleanup. stoppedAt is
// an optional timestamp (store layout or RFC3339Nano) written when provided;
// otherwise stopped_at is set to now for stopped/cleaned and cleared for any
// other status. A missing session maps to ErrNotFound and an illegal
// transition to ErrConflict.
func (s *Store) UpdateSessionStatus(ctx context.Context, id string, status domain.SessionStatus, containerID, stoppedAt string) error {
	if !status.Valid() {
		return fmt.Errorf("unknown session status %q", status)
	}
	if containerID != "" {
		if len(containerID) > maxSessionRuntimeIDLen || strings.TrimSpace(containerID) != containerID ||
			!validStoreRuntimeText(containerID) {
			return fmt.Errorf("session container_id is invalid")
		}
	}
	var stopped time.Time
	if stoppedAt != "" {
		stopped = parseTime(stoppedAt)
		if stopped.IsZero() {
			parsed, err := time.Parse(time.RFC3339Nano, stoppedAt)
			if err != nil {
				return fmt.Errorf("session stopped_at %q is not a valid timestamp", stoppedAt)
			}
			stopped = parsed.UTC()
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var currentRaw, currentStoppedAt string
	if err := tx.QueryRowContext(ctx, `SELECT status, stopped_at FROM sessions WHERE id=?`, id).Scan(&currentRaw, &currentStoppedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	current := domain.SessionStatus(currentRaw)
	if !current.Valid() {
		return fmt.Errorf("stored session %s has invalid status %q", id, currentRaw)
	}
	if !current.CanTransitionTo(status) {
		return fmt.Errorf("%w: session %s cannot transition from %s to %s", ErrConflict, id, current, status)
	}

	now := time.Now().UTC()
	var stoppedVal string
	switch {
	case !stopped.IsZero():
		stoppedVal = formatTime(stopped)
	case status == current:
		// Idempotent same-status call: keep the recorded stop time instead of
		// rewriting it to now.
		stoppedVal = currentStoppedAt
	case status == domain.SessionStatusStopped || status == domain.SessionStatusCleaned:
		stoppedVal = formatTime(now)
	}

	if err := applySessionStatusUpdate(ctx, tx, id, current, status, containerID, stoppedVal, now); err != nil {
		return err
	}
	return tx.Commit()
}

// applySessionStatusUpdate writes the transition inside tx. The AND status=?
// predicate makes it a compare-and-swap against the status read earlier in the
// transaction: a concurrent writer that already changed the row leaves zero
// rows affected, which maps to ErrConflict instead of silently overwriting it.
func applySessionStatusUpdate(ctx context.Context, tx *sql.Tx, id string, current, status domain.SessionStatus, containerID, stoppedVal string, now time.Time) error {
	query := `UPDATE sessions SET status=?, stopped_at=?, updated_at=?`
	args := []any{string(status), stoppedVal, formatTime(now)}
	if containerID != "" {
		query += `, container_id=?`
		args = append(args, containerID)
	}
	query += ` WHERE id=? AND status=?`
	args = append(args, id, string(current))
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: session %s status changed concurrently", ErrConflict, id)
	}
	return nil
}

// --- Session actions ---

func (s *Store) CreateSessionAction(ctx context.Context, act domain.SessionAction) error {
	act = normalizeSessionAction(act)
	if err := act.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO session_actions (`+sessionActionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		act.ID, act.SessionID, act.RunID, act.NodeID, act.ApprovalID, act.Action, act.InputJSON,
		act.OutputArtifactID, string(act.Status), act.Error, formatOptionalTime(act.StartedAt),
		formatOptionalTime(act.EndedAt), formatTime(act.CreatedAt))
	return mapConstraintErr(err)
}

func scanSessionAction(sc scanner) (domain.SessionAction, error) {
	var act domain.SessionAction
	var status, startedAt, endedAt, createdAt string
	if err := sc.Scan(&act.ID, &act.SessionID, &act.RunID, &act.NodeID, &act.ApprovalID,
		&act.Action, &act.InputJSON, &act.OutputArtifactID, &status, &act.Error,
		&startedAt, &endedAt, &createdAt); err != nil {
		return act, err
	}
	act.Status = domain.SessionActionStatus(status)
	if !act.Status.Valid() {
		return domain.SessionAction{}, fmt.Errorf("stored session action %s has invalid status %q", act.ID, status)
	}
	act.StartedAt = parseOptionalTime(startedAt)
	act.EndedAt = parseOptionalTime(endedAt)
	act.CreatedAt = parseTime(createdAt)
	return act, nil
}

// ListSessionActionsBySession returns the actions of one session ordered by
// created_at then id.
func (s *Store) ListSessionActionsBySession(ctx context.Context, sessionID string) ([]domain.SessionAction, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionActionCols+` FROM session_actions WHERE session_id=? ORDER BY created_at, id`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SessionAction{}
	for rows.Next() {
		act, err := scanSessionAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, act)
	}
	return out, rows.Err()
}

// UpdateSessionAction transitions an action status inside a transaction,
// enforcing domain.SessionActionStatus.CanTransitionTo, and replaces its
// output artifact ID and error detail (empty values clear the columns). The
// first entry into running records started_at; the first terminal status
// (done|failed|denied) records ended_at. A missing action maps to ErrNotFound
// and an illegal transition to ErrConflict.
func (s *Store) UpdateSessionAction(ctx context.Context, id string, status domain.SessionActionStatus, outputArtifactID, errMsg string) error {
	if !status.Valid() {
		return fmt.Errorf("unknown session action status %q", status)
	}
	if len(outputArtifactID) > maxSessionRuntimeIDLen || strings.TrimSpace(outputArtifactID) != outputArtifactID ||
		!validStoreRuntimeText(outputArtifactID) {
		return fmt.Errorf("session action output_artifact_id is invalid")
	}
	if len(errMsg) > maxSessionActionErrorLen || !validStoreRuntimeText(errMsg) {
		return fmt.Errorf("session action error is invalid")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var currentRaw, startedAt, endedAt string
	if err := tx.QueryRowContext(ctx, `SELECT status, started_at, ended_at FROM session_actions WHERE id=?`, id).
		Scan(&currentRaw, &startedAt, &endedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	current := domain.SessionActionStatus(currentRaw)
	if !current.Valid() {
		return fmt.Errorf("stored session action %s has invalid status %q", id, currentRaw)
	}
	if !current.CanTransitionTo(status) {
		return fmt.Errorf("%w: session action %s cannot transition from %s to %s", ErrConflict, id, current, status)
	}

	now := time.Now().UTC()
	started := parseOptionalTime(startedAt)
	ended := parseOptionalTime(endedAt)
	if started.IsZero() && (status == domain.SessionActionRunning || status.Terminal()) {
		started = now
	}
	if ended.IsZero() && status.Terminal() {
		ended = now
	}
	if _, err := tx.ExecContext(ctx, `UPDATE session_actions SET output_artifact_id=?, error=?, status=?, started_at=?, ended_at=? WHERE id=?`,
		outputArtifactID, errMsg, string(status), formatOptionalTime(started), formatOptionalTime(ended), id); err != nil {
		return err
	}
	return tx.Commit()
}

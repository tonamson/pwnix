package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"rtresearch/internal/domain"
)

// Cleanup action persistence (V2 U1 Task 10). Missing rows map to
// ErrNotFound, duplicate keys to ErrConflict, and status transitions follow
// domain.CleanupStatus.CanTransitionTo.

const cleanupActionCols = `id, engagement_id, run_id, kind, target_ref, command_json, status, result_artifact_id, attestation_json, created_at, updated_at`

func normalizeCleanupActionCreate(a domain.CleanupAction) domain.CleanupAction {
	if a.Status == "" {
		a.Status = domain.CleanupStatusPending
	}
	if strings.TrimSpace(a.CommandJSON) == "" {
		a.CommandJSON = "{}"
	}
	if strings.TrimSpace(a.AttestationJSON) == "" {
		a.AttestationJSON = "{}"
	}
	a.CreatedAt, a.UpdatedAt = normalizeCreatedUpdated(a.CreatedAt, a.UpdatedAt)
	return a
}

func (s *Store) CreateCleanupAction(ctx context.Context, action domain.CleanupAction) error {
	action = normalizeCleanupActionCreate(action)
	if err := action.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cleanup_actions (`+cleanupActionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		action.ID, action.EngagementID, action.RunID, string(action.Kind), action.TargetRef,
		action.CommandJSON, string(action.Status), action.ResultArtifactID, action.AttestationJSON,
		formatTime(action.CreatedAt), formatTime(action.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCleanupAction(sc scanner) (domain.CleanupAction, error) {
	var action domain.CleanupAction
	var kind, status, createdAt, updatedAt string
	if err := sc.Scan(&action.ID, &action.EngagementID, &action.RunID, &kind, &action.TargetRef,
		&action.CommandJSON, &status, &action.ResultArtifactID, &action.AttestationJSON,
		&createdAt, &updatedAt); err != nil {
		return action, err
	}
	action.Kind = domain.CleanupKind(kind)
	if !action.Kind.Valid() {
		return domain.CleanupAction{}, fmt.Errorf("stored cleanup action %s has invalid kind %q", action.ID, kind)
	}
	action.Status = domain.CleanupStatus(status)
	if !action.Status.Valid() {
		return domain.CleanupAction{}, fmt.Errorf("stored cleanup action %s has invalid status %q", action.ID, status)
	}
	action.CreatedAt = parseTime(createdAt)
	action.UpdatedAt = parseTime(updatedAt)
	return action, nil
}

func getCleanupActionQ(ctx context.Context, q queryRower, id string) (*domain.CleanupAction, error) {
	action, err := scanCleanupAction(q.QueryRowContext(ctx, `SELECT `+cleanupActionCols+` FROM cleanup_actions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &action, nil
}

func (s *Store) GetCleanupAction(ctx context.Context, id string) (*domain.CleanupAction, error) {
	return getCleanupActionQ(ctx, s.db, id)
}

// UpdateCleanupAction transitions a cleanup action status and stores the
// optional result artifact ID and attestation JSON. Empty attestationJSON
// normalizes to "{}"; illegal transitions return ErrConflict. The operation is
// atomic so concurrent updates cannot skip a transition.
func (s *Store) UpdateCleanupAction(ctx context.Context, id string, status domain.CleanupStatus, artifactID, attestationJSON string) error {
	if !status.Valid() {
		return fmt.Errorf("unknown cleanup status %q", status)
	}
	if strings.TrimSpace(attestationJSON) == "" {
		attestationJSON = "{}"
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := getCleanupActionQ(ctx, conn, id)
		if err != nil {
			return err
		}
		if !current.Status.CanTransitionTo(status) {
			return fmt.Errorf("%w: cleanup action %s cannot transition from %s to %s",
				ErrConflict, id, current.Status, status)
		}
		candidate := *current
		candidate.Status = status
		candidate.ResultArtifactID = artifactID
		candidate.AttestationJSON = attestationJSON
		candidate.UpdatedAt = time.Now().UTC()
		if err := candidate.Validate(); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `UPDATE cleanup_actions SET status=?, result_artifact_id=?, attestation_json=?, updated_at=? WHERE id=?`,
			string(status), artifactID, candidate.AttestationJSON, formatTime(candidate.UpdatedAt), id)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ListCleanupActionsByRun lists cleanup actions for a run ordered by
// created_at then id.
func (s *Store) ListCleanupActionsByRun(ctx context.Context, runID string) ([]domain.CleanupAction, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cleanupActionCols+` FROM cleanup_actions WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CleanupAction{}
	for rows.Next() {
		action, err := scanCleanupAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, action)
	}
	return out, rows.Err()
}

// ListPendingCleanupActionsByEngagement lists cleanup actions in pending
// status for an engagement ordered by created_at then id.
func (s *Store) ListPendingCleanupActionsByEngagement(ctx context.Context, engagementID string) ([]domain.CleanupAction, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cleanupActionCols+` FROM cleanup_actions WHERE engagement_id=? AND status='pending' ORDER BY created_at, id`,
		engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CleanupAction{}
	for rows.Next() {
		action, err := scanCleanupAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, action)
	}
	return out, rows.Err()
}

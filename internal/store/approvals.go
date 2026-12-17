package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"rtresearch/internal/domain"
)

const approvalCols = `id, run_id, node_id, tool_invocation_id, description, risk, proposed_action_json, invocation_hash, status, reason, requested_at, expires_at, decided_at`

func (s *Store) CreateApproval(ctx context.Context, a domain.Approval) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO approvals (`+approvalCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.RunID, a.NodeID, a.ToolInvocationID, a.Description, a.Risk, a.ProposedActionJSON,
		a.InvocationHash, string(a.Status), a.Reason,
		formatTime(a.RequestedAt), formatTime(a.ExpiresAt), formatTime(a.DecidedAt))
	return mapConstraintErr(err)
}

func scanApproval(sc interface{ Scan(...any) error }) (domain.Approval, error) {
	var a domain.Approval
	var status, requestedAt, expiresAt, decidedAt string
	err := sc.Scan(&a.ID, &a.RunID, &a.NodeID, &a.ToolInvocationID, &a.Description, &a.Risk,
		&a.ProposedActionJSON, &a.InvocationHash, &status, &a.Reason,
		&requestedAt, &expiresAt, &decidedAt)
	if err != nil {
		return a, err
	}
	a.Status = domain.ApprovalStatus(status)
	a.RequestedAt = parseTime(requestedAt)
	a.ExpiresAt = parseTime(expiresAt)
	a.DecidedAt = parseTime(decidedAt)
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

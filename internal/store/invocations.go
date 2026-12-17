package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"rtresearch/internal/domain"
)

const toolInvocationCols = `id, run_id, node_id, tool_name, args_json, normalized_argv_json, status, container_id, exit_code, stdout_artifact_id, stderr_artifact_id, duration_ms, scope_check_json, risk, approval_id, rate_limit_snapshot_json, created_at, updated_at`

func (s *Store) CreateToolInvocation(ctx context.Context, inv domain.ToolInvocation) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO tool_invocations (`+toolInvocationCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		inv.ID, inv.RunID, inv.NodeID, inv.ToolName, inv.ArgsJSON, inv.NormalizedArgvJSON,
		string(inv.Status), inv.ContainerID, inv.ExitCode, inv.StdoutArtifactID, inv.StderrArtifactID,
		inv.DurationMS, inv.ScopeCheckJSON, inv.Risk, inv.ApprovalID, inv.RateLimitSnapshotJSON,
		formatTime(inv.CreatedAt), formatTime(inv.UpdatedAt))
	return mapConstraintErr(err)
}

func scanToolInvocation(sc interface{ Scan(...any) error }) (domain.ToolInvocation, error) {
	var inv domain.ToolInvocation
	var status, createdAt, updatedAt string
	err := sc.Scan(&inv.ID, &inv.RunID, &inv.NodeID, &inv.ToolName, &inv.ArgsJSON, &inv.NormalizedArgvJSON,
		&status, &inv.ContainerID, &inv.ExitCode, &inv.StdoutArtifactID, &inv.StderrArtifactID,
		&inv.DurationMS, &inv.ScopeCheckJSON, &inv.Risk, &inv.ApprovalID, &inv.RateLimitSnapshotJSON,
		&createdAt, &updatedAt)
	if err != nil {
		return inv, err
	}
	inv.Status = domain.ToolInvocationStatus(status)
	inv.CreatedAt = parseTime(createdAt)
	inv.UpdatedAt = parseTime(updatedAt)
	return inv, nil
}

func (s *Store) GetToolInvocation(ctx context.Context, id string) (*domain.ToolInvocation, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+toolInvocationCols+` FROM tool_invocations WHERE id=?`, id)
	inv, err := scanToolInvocation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (s *Store) ListToolInvocationsByRun(ctx context.Context, runID string) ([]domain.ToolInvocation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+toolInvocationCols+` FROM tool_invocations WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ToolInvocation{}
	for rows.Next() {
		inv, err := scanToolInvocation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *Store) UpdateToolInvocation(ctx context.Context, inv domain.ToolInvocation) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tool_invocations SET run_id=?, node_id=?, tool_name=?, args_json=?, normalized_argv_json=?, status=?, container_id=?, exit_code=?, stdout_artifact_id=?, stderr_artifact_id=?, duration_ms=?, scope_check_json=?, risk=?, approval_id=?, rate_limit_snapshot_json=?, updated_at=? WHERE id=?`,
		inv.RunID, inv.NodeID, inv.ToolName, inv.ArgsJSON, inv.NormalizedArgvJSON,
		string(inv.Status), inv.ContainerID, inv.ExitCode, inv.StdoutArtifactID, inv.StderrArtifactID,
		inv.DurationMS, inv.ScopeCheckJSON, inv.Risk, inv.ApprovalID, inv.RateLimitSnapshotJSON,
		formatTime(inv.UpdatedAt), inv.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClaimToolInvocation atomically transitions a tool invocation from status
// from to status to. It returns true only when the row existed with the
// expected from status; this makes state-machine claims (such as approving an
// invocation) safe against concurrent callers.
func (s *Store) ClaimToolInvocation(ctx context.Context, id string, from, to domain.ToolInvocationStatus, updatedAt time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE tool_invocations SET status=?, updated_at=? WHERE id=? AND status=?`,
		string(to), formatTime(updatedAt), id, string(from))
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

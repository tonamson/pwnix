package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"rtresearch/internal/domain"
)

const runCols = `id, engagement_id, goal, origin, status, pause_requested, stop_requested, checkpoint_id, budget_tokens, model_routing, error, created_at, started_at, ended_at, execution_owner, execution_lease_expires_at`

func formatTimeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

func (s *Store) CreateRun(ctx context.Context, r domain.Run) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO runs (`+runCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.EngagementID, r.Goal, r.Origin, string(r.Status),
		boolInt(r.PauseRequested), boolInt(r.StopRequested), r.CheckpointID,
		r.BudgetTokens, r.ModelRoutingJSON, r.Error,
		formatTime(r.CreatedAt), formatTimeOrEmpty(r.StartedAt), formatTimeOrEmpty(r.EndedAt),
		r.ExecutionOwner, formatTimeOrEmpty(r.ExecutionLeaseExpiresAt))
	return mapConstraintErr(err)
}

func scanRun(sc interface{ Scan(...any) error }) (domain.Run, error) {
	var r domain.Run
	var status, createdAt, startedAt, endedAt, leaseExpires string
	var pause, stop int
	err := sc.Scan(&r.ID, &r.EngagementID, &r.Goal, &r.Origin, &status, &pause, &stop,
		&r.CheckpointID, &r.BudgetTokens, &r.ModelRoutingJSON, &r.Error,
		&createdAt, &startedAt, &endedAt, &r.ExecutionOwner, &leaseExpires)
	if err != nil {
		return r, err
	}
	r.Status = domain.RunStatus(status)
	r.PauseRequested = pause != 0
	r.StopRequested = stop != 0
	r.CreatedAt = parseTime(createdAt)
	r.StartedAt = parseTime(startedAt)
	r.EndedAt = parseTime(endedAt)
	r.ExecutionLeaseExpiresAt = parseTime(leaseExpires)
	return r, nil
}

func (s *Store) GetRun(ctx context.Context, id string) (*domain.Run, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+runCols+` FROM runs WHERE id=?`, id)
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListRunsByEngagement(ctx context.Context, engagementID string) ([]domain.Run, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+runCols+` FROM runs WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateRun updates mutable run fields. Execution ownership/lease columns are
// deliberately excluded: they are managed only through ClaimRunLease,
// RenewRunLease and ReleaseRunLease so a stale run copy cannot clobber them.
func (s *Store) UpdateRun(ctx context.Context, r domain.Run) error {
	res, err := s.db.ExecContext(ctx, `UPDATE runs SET goal=?, origin=?, status=?, pause_requested=?, stop_requested=?, checkpoint_id=?, budget_tokens=?, model_routing=?, error=?, started_at=?, ended_at=? WHERE id=?`,
		r.Goal, r.Origin, string(r.Status), boolInt(r.PauseRequested), boolInt(r.StopRequested),
		r.CheckpointID, r.BudgetTokens, r.ModelRoutingJSON, r.Error,
		formatTime(r.StartedAt), formatTime(r.EndedAt), r.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateRunStatus(ctx context.Context, id string, status domain.RunStatus, errorText string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE runs SET status=?, error=? WHERE id=?`, string(status), errorText, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CountRunsByStatus returns the number of runs in each status. The returned
// map is always non-nil (empty when there are no runs).
func (s *Store) CountRunsByStatus(ctx context.Context) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM runs GROUP BY status ORDER BY status ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var status string
		var count int64
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		out[status] = count
	}
	return out, rows.Err()
}

// ClaimRunLease atomically grants execution ownership of runID to owner when
// no lease is held, the existing lease has expired, or owner already holds it.
// Timestamps are stored as UTC text in the same fixed layout used by runs.
func (s *Store) ClaimRunLease(ctx context.Context, runID, owner string, ttl time.Duration, now time.Time) (bool, error) {
	now = now.UTC()
	nowStr := formatTime(now)
	expiresStr := formatTime(now.Add(ttl))
	res, err := s.db.ExecContext(ctx, `UPDATE runs SET execution_owner=?, execution_lease_expires_at=?
		WHERE id=? AND (execution_owner='' OR execution_lease_expires_at <= ? OR execution_owner=?)`,
		owner, expiresStr, runID, nowStr, owner)
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RenewRunLease extends the lease for runID only while owner still holds it.
func (s *Store) RenewRunLease(ctx context.Context, runID, owner string, ttl time.Duration, now time.Time) (bool, error) {
	expiresStr := formatTime(now.UTC().Add(ttl))
	res, err := s.db.ExecContext(ctx, `UPDATE runs SET execution_lease_expires_at=? WHERE id=? AND execution_owner=?`,
		expiresStr, runID, owner)
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ReleaseRunLease clears execution ownership when owner still holds it. It is
// idempotent: releasing a lease that was already released or taken over by
// another owner is not an error.
func (s *Store) ReleaseRunLease(ctx context.Context, runID, owner string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET execution_owner='', execution_lease_expires_at='' WHERE id=? AND execution_owner=?`,
		runID, owner)
	return err
}

const nodeCols = `id, run_id, type, agent_role, status, title, input_json, output_json, attempts, created_at, updated_at`

func (s *Store) CreateNode(ctx context.Context, n domain.Node) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO nodes (`+nodeCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		n.ID, n.RunID, string(n.Type), n.AgentRole, string(n.Status), n.Title,
		n.InputJSON, n.OutputJSON, n.Attempts, formatTime(n.CreatedAt), formatTime(n.UpdatedAt))
	return mapConstraintErr(err)
}

func scanNode(sc interface{ Scan(...any) error }) (domain.Node, error) {
	var n domain.Node
	var typ, status, createdAt, updatedAt string
	err := sc.Scan(&n.ID, &n.RunID, &typ, &n.AgentRole, &status, &n.Title,
		&n.InputJSON, &n.OutputJSON, &n.Attempts, &createdAt, &updatedAt)
	if err != nil {
		return n, err
	}
	n.Type = domain.NodeType(typ)
	n.Status = domain.NodeStatus(status)
	n.CreatedAt = parseTime(createdAt)
	n.UpdatedAt = parseTime(updatedAt)
	return n, nil
}

func (s *Store) GetNode(ctx context.Context, id string) (*domain.Node, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id=?`, id)
	n, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func (s *Store) ListNodesByRun(ctx context.Context, runID string) ([]domain.Node, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) UpdateNode(ctx context.Context, n domain.Node) error {
	res, err := s.db.ExecContext(ctx, `UPDATE nodes SET type=?, agent_role=?, status=?, title=?, input_json=?, output_json=?, attempts=?, updated_at=? WHERE id=?`,
		string(n.Type), n.AgentRole, string(n.Status), n.Title, n.InputJSON, n.OutputJSON,
		n.Attempts, formatTime(n.UpdatedAt), n.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateNodeStatus(ctx context.Context, id string, status domain.NodeStatus, inputJSON, outputJSON string, attempts int) error {
	res, err := s.db.ExecContext(ctx, `UPDATE nodes SET status=?, input_json=?, output_json=?, attempts=?, updated_at=? WHERE id=?`,
		string(status), inputJSON, outputJSON, attempts, formatTime(time.Now().UTC()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateNodeEdge(ctx context.Context, e domain.NodeEdge) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO node_edges (from_node, to_node, kind) VALUES (?,?,?)`,
		e.FromNode, e.ToNode, e.Kind)
	return mapConstraintErr(err)
}

func (s *Store) ListNodeEdgesByRun(ctx context.Context, runID string) ([]domain.NodeEdge, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT e.from_node, e.to_node, e.kind FROM node_edges e
		JOIN nodes f ON f.id = e.from_node
		JOIN nodes t ON t.id = e.to_node
		WHERE f.run_id=? AND t.run_id=?
		ORDER BY e.from_node, e.to_node, e.kind`, runID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.NodeEdge{}
	for rows.Next() {
		var e domain.NodeEdge
		if err := rows.Scan(&e.FromNode, &e.ToNode, &e.Kind); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

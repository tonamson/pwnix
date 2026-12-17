package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"rtresearch/internal/domain"
)

// insertCaseItemTx inserts one case item inside tx.
func insertCaseItemTx(ctx context.Context, tx *sql.Tx, c domain.CaseItem) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO case_items (`+caseItemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.RunID, string(c.Kind), string(c.Trust), string(c.Status), c.Title,
		c.ContentJSON, c.ProvenanceAgent, c.ProvenanceNode, c.ProvenanceSource, c.ArtifactRefsJSON,
		formatTime(c.CreatedAt), formatTime(c.UpdatedAt))
	return mapConstraintErr(err)
}

func insertNodeTx(ctx context.Context, tx *sql.Tx, n domain.Node) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO nodes (`+nodeCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		n.ID, n.RunID, string(n.Type), n.AgentRole, string(n.Status), n.Title,
		n.InputJSON, n.OutputJSON, n.Attempts, formatTime(n.CreatedAt), formatTime(n.UpdatedAt))
	return mapConstraintErr(err)
}

func insertNodeEdgeTx(ctx context.Context, tx *sql.Tx, e domain.NodeEdge) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO node_edges (from_node, to_node, kind) VALUES (?,?,?)`,
		e.FromNode, e.ToNode, e.Kind)
	return mapConstraintErr(err)
}

func insertGraphSnapshotTx(ctx context.Context, tx *sql.Tx, g domain.GraphSnapshot) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO graph_snapshots (`+graphSnapshotCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		g.ID, g.RunID, g.Seq, g.Label, g.NodesJSON, g.EdgesJSON, g.ArtifactID, formatTime(g.CreatedAt))
	return mapConstraintErr(err)
}

func completeNodeTx(ctx context.Context, tx *sql.Tx, nodeID, outputJSON string, updatedAt time.Time) error {
	res, err := tx.ExecContext(ctx, `UPDATE nodes SET status=?, output_json=?, updated_at=? WHERE id=?`,
		string(domain.NodeDone), outputJSON, formatTime(updatedAt), nodeID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CompleteAgentNode atomically marks an agent node done with its output report
// and inserts the derived case items in a single SQLite transaction.
func (s *Store) CompleteAgentNode(ctx context.Context, nodeID, outputJSON string, caseItems []domain.CaseItem, updatedAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := completeNodeTx(ctx, tx, nodeID, outputJSON, updatedAt); err != nil {
		return err
	}
	for _, c := range caseItems {
		if err := insertCaseItemTx(ctx, tx, c); err != nil {
			return fmt.Errorf("insert case item %q: %w", c.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// MaterializePlan atomically marks the plan node done with outputJSON and
// inserts the planned nodes and edges in a single transaction.
func (s *Store) MaterializePlan(ctx context.Context, planNodeID, planOutputJSON string, nodes []domain.Node, edges []domain.NodeEdge, updatedAt time.Time) error {
	return s.MaterializePlanWithNodeUpdates(ctx, planNodeID, planOutputJSON, nodes, edges, nil, updatedAt)
}

// MaterializePlanWithNodeUpdates is MaterializePlan plus atomic updates of
// existing nodes (for example planner-requested cancellations).
func (s *Store) MaterializePlanWithNodeUpdates(ctx context.Context, planNodeID, planOutputJSON string, nodes []domain.Node, edges []domain.NodeEdge, updates []domain.Node, updatedAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := completeNodeTx(ctx, tx, planNodeID, planOutputJSON, updatedAt); err != nil {
		return err
	}
	for _, n := range nodes {
		if err := insertNodeTx(ctx, tx, n); err != nil {
			return fmt.Errorf("insert plan node %q: %w", n.ID, err)
		}
	}
	for _, e := range edges {
		if err := insertNodeEdgeTx(ctx, tx, e); err != nil {
			return fmt.Errorf("insert plan edge %s->%s: %w", e.FromNode, e.ToNode, err)
		}
	}
	for _, n := range updates {
		if err := updateNodeTx(ctx, tx, n); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

func updateNodeTx(ctx context.Context, tx *sql.Tx, n domain.Node) error {
	res, err := tx.ExecContext(ctx, `UPDATE nodes SET type=?, agent_role=?, status=?, title=?, input_json=?, output_json=?, attempts=?, updated_at=? WHERE id=?`,
		string(n.Type), n.AgentRole, string(n.Status), n.Title, n.InputJSON, n.OutputJSON,
		n.Attempts, formatTime(n.UpdatedAt), n.ID)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// CompleteReportNode atomically marks the report node done, inserts the report
// case item and inserts the graph snapshot in a single transaction.
func (s *Store) CompleteReportNode(ctx context.Context, nodeID, outputJSON string, reportItem domain.CaseItem, snapshot domain.GraphSnapshot, updatedAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := completeNodeTx(ctx, tx, nodeID, outputJSON, updatedAt); err != nil {
		return err
	}
	if err := insertCaseItemTx(ctx, tx, reportItem); err != nil {
		return fmt.Errorf("insert report case item %q: %w", reportItem.ID, err)
	}
	if err := insertGraphSnapshotTx(ctx, tx, snapshot); err != nil {
		return fmt.Errorf("insert graph snapshot %q: %w", snapshot.ID, err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// InterruptRunningInvocations marks tool invocations left running for runID as
// interrupted (used when stale running nodes are recovered or cancelled).
func (s *Store) InterruptRunningInvocations(ctx context.Context, runID string, updatedAt time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE tool_invocations SET status=?, updated_at=? WHERE run_id=? AND status=?`,
		string(domain.InvocationInterrupted), formatTime(updatedAt), runID, string(domain.InvocationRunning))
	if err != nil {
		return 0, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}

package store

import (
	"context"
	"database/sql"
	"errors"

	"rtresearch/internal/domain"
)

const graphSnapshotCols = `id, run_id, seq, label, nodes_json, edges_json, artifact_id, created_at`

func (s *Store) CreateGraphSnapshot(ctx context.Context, g domain.GraphSnapshot) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO graph_snapshots (`+graphSnapshotCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		g.ID, g.RunID, g.Seq, g.Label, g.NodesJSON, g.EdgesJSON, g.ArtifactID, formatTime(g.CreatedAt))
	return mapConstraintErr(err)
}

func scanGraphSnapshot(sc interface{ Scan(...any) error }) (domain.GraphSnapshot, error) {
	var g domain.GraphSnapshot
	var createdAt string
	err := sc.Scan(&g.ID, &g.RunID, &g.Seq, &g.Label, &g.NodesJSON, &g.EdgesJSON, &g.ArtifactID, &createdAt)
	if err != nil {
		return g, err
	}
	g.CreatedAt = parseTime(createdAt)
	return g, nil
}

func (s *Store) ListGraphSnapshotsByRun(ctx context.Context, runID string) ([]domain.GraphSnapshot, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+graphSnapshotCols+` FROM graph_snapshots WHERE run_id=? ORDER BY seq ASC, created_at ASC, id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.GraphSnapshot{}
	for rows.Next() {
		g, err := scanGraphSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GetLatestGraphSnapshot(ctx context.Context, runID string) (*domain.GraphSnapshot, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+graphSnapshotCols+` FROM graph_snapshots WHERE run_id=? ORDER BY seq DESC, created_at DESC, id DESC LIMIT 1`, runID)
	g, err := scanGraphSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

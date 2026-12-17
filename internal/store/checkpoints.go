package store

import (
	"context"
	"database/sql"
	"errors"

	"rtresearch/internal/domain"
)

const checkpointCols = `id, run_id, seq, state_json, created_at`

func (s *Store) SaveCheckpoint(ctx context.Context, c domain.Checkpoint) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO checkpoints (`+checkpointCols+`) VALUES (?,?,?,?,?)`,
		c.ID, c.RunID, c.Seq, c.StateJSON, formatTime(c.CreatedAt))
	return mapConstraintErr(err)
}

func scanCheckpoint(sc interface{ Scan(...any) error }) (domain.Checkpoint, error) {
	var c domain.Checkpoint
	var createdAt string
	err := sc.Scan(&c.ID, &c.RunID, &c.Seq, &c.StateJSON, &createdAt)
	if err != nil {
		return c, err
	}
	c.CreatedAt = parseTime(createdAt)
	return c, nil
}

func (s *Store) GetLatestCheckpoint(ctx context.Context, runID string) (*domain.Checkpoint, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+checkpointCols+` FROM checkpoints WHERE run_id=? ORDER BY seq DESC, created_at DESC, id DESC LIMIT 1`, runID)
	c, err := scanCheckpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListCheckpointsByRun(ctx context.Context, runID string) ([]domain.Checkpoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+checkpointCols+` FROM checkpoints WHERE run_id=? ORDER BY seq ASC, created_at ASC, id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Checkpoint{}
	for rows.Next() {
		c, err := scanCheckpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

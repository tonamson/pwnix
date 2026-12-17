package store

import (
	"context"
	"database/sql"
	"errors"

	"rtresearch/internal/domain"
)

const artifactCols = `id, run_id, path, media_type, size, sha256, provenance, trust, created_at`

func (s *Store) CreateArtifact(ctx context.Context, a domain.Artifact) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO artifacts (`+artifactCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		a.ID, a.RunID, a.Path, a.MediaType, a.Size, a.SHA256, a.Provenance, a.Trust, formatTime(a.CreatedAt))
	return mapConstraintErr(err)
}

func scanArtifact(sc interface{ Scan(...any) error }) (domain.Artifact, error) {
	var a domain.Artifact
	var createdAt string
	err := sc.Scan(&a.ID, &a.RunID, &a.Path, &a.MediaType, &a.Size, &a.SHA256, &a.Provenance, &a.Trust, &createdAt)
	if err != nil {
		return a, err
	}
	a.CreatedAt = parseTime(createdAt)
	return a, nil
}

func (s *Store) GetArtifact(ctx context.Context, id string) (*domain.Artifact, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE id=?`, id)
	a, err := scanArtifact(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListArtifactsByRun(ctx context.Context, runID string) ([]domain.Artifact, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Artifact{}
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

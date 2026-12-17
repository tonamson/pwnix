package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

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

// FindArtifactByContent returns an existing artifact whose content-addressed
// identity matches (sha256, provenance, trust, media type), or ErrNotFound.
// It lets producers reuse metadata for unchanged fetched content instead of
// creating duplicate artifact rows on every re-run.
func (s *Store) FindArtifactByContent(ctx context.Context, sha256, provenance, trust, mediaType string) (*domain.Artifact, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+artifactCols+` FROM artifacts
		WHERE sha256=? AND provenance=? AND trust=? AND media_type=?
		ORDER BY created_at, id LIMIT 1`,
		strings.TrimSpace(sha256), provenance, trust, mediaType)
	a, err := scanArtifact(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// CountArtifactsBySHA reports how many artifact metadata rows reference a
// content-addressed SHA256 value.
func (s *Store) CountArtifactsBySHA(ctx context.Context, sha256 string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE sha256=?`, strings.TrimSpace(sha256)).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// DeleteArtifactIfUnreferenced deletes an artifact metadata row only when no
// KB child row or external owner (tool invocation, case item artifact refs, or
// graph snapshot) references it. It returns true when the row was deleted and
// false when the row was missing or still referenced. Physical file cleanup is
// owned by the artifacts store layer.
func (s *Store) DeleteArtifactIfUnreferenced(ctx context.Context, artifactID string) (bool, error) {
	artifactID = strings.TrimSpace(artifactID)
	if artifactID == "" {
		return false, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE id=?`, artifactID).Scan(&exists); err != nil {
		return false, err
	}
	if exists == 0 {
		return false, nil
	}
	referenced, err := kbArtifactReferencedTx(ctx, tx, artifactID)
	if err != nil {
		return false, err
	}
	if referenced {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM artifacts WHERE id=?`, artifactID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

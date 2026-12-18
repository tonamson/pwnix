package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"rtresearch/internal/domain"
)

const caseItemCols = `id, run_id, kind, trust, status, title, content_json, provenance_agent, provenance_node, provenance_source, artifact_refs_json, created_at, updated_at`

func (s *Store) CreateCaseItem(ctx context.Context, c domain.CaseItem) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO case_items (`+caseItemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.RunID, string(c.Kind), string(c.Trust), string(c.Status), c.Title,
		c.ContentJSON, c.ProvenanceAgent, c.ProvenanceNode, c.ProvenanceSource, c.ArtifactRefsJSON,
		formatTime(c.CreatedAt), formatTime(c.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCaseItem(sc interface{ Scan(...any) error }) (domain.CaseItem, error) {
	var c domain.CaseItem
	var kind, trust, status, createdAt, updatedAt string
	err := sc.Scan(&c.ID, &c.RunID, &kind, &trust, &status, &c.Title,
		&c.ContentJSON, &c.ProvenanceAgent, &c.ProvenanceNode, &c.ProvenanceSource,
		&c.ArtifactRefsJSON, &createdAt, &updatedAt)
	if err != nil {
		return c, err
	}
	c.Kind = domain.CaseKind(kind)
	c.Trust = domain.CaseTrust(trust)
	c.Status = domain.CaseStatus(status)
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func (s *Store) GetCaseItem(ctx context.Context, id string) (*domain.CaseItem, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+caseItemCols+` FROM case_items WHERE id=?`, id)
	c, err := scanCaseItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListCaseItemsByRun(ctx context.Context, runID string) ([]domain.CaseItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+caseItemCols+` FROM case_items WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CaseItem{}
	for rows.Next() {
		c, err := scanCaseItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCaseItemsByEngagement returns all case items belonging to runs of the
// engagement ordered by creation time. Watch-generated case items with an
// empty run_id are not included.
func (s *Store) ListCaseItemsByEngagement(ctx context.Context, engagementID string) ([]domain.CaseItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, c.run_id, c.kind, c.trust, c.status, c.title,
		c.content_json, c.provenance_agent, c.provenance_node, c.provenance_source,
		c.artifact_refs_json, c.created_at, c.updated_at
		FROM case_items c JOIN runs r ON r.id = c.run_id
		WHERE r.engagement_id=? ORDER BY c.created_at, c.id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CaseItem{}
	for rows.Next() {
		c, err := scanCaseItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCaseItemStatus(ctx context.Context, id string, status domain.CaseStatus, updatedAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE case_items SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(updatedAt), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateCaseItemContent replaces a case item's content JSON while preserving
// its ID, provenance and status. Used when deterministically rebuilding a run
// report after case verification changes.
func (s *Store) UpdateCaseItemContent(ctx context.Context, id, contentJSON string, updatedAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE case_items SET content_json=?, updated_at=? WHERE id=?`,
		contentJSON, formatTime(updatedAt), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

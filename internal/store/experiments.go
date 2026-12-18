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

// Case link and experiment persistence (V2 U1 Task 10). Both endpoints of a
// case link are case_items rows; duplicate links map to ErrConflict and
// missing endpoints fail the foreign key. Experiments default status to
// pending and empty JSON columns to their documented defaults.

const caseLinkCols = `id, from_case_id, to_case_id, kind, created_at`

const experimentCols = `id, run_id, node_id, hypothesis_id, setup_json, result_json, evidence_ids_json, status, created_at, updated_at`

func normalizeCaseLink(l domain.CaseLink) domain.CaseLink {
	if l.CreatedAt.IsZero() {
		l.CreatedAt = time.Now().UTC()
	} else {
		l.CreatedAt = l.CreatedAt.UTC()
	}
	return l
}

func (s *Store) CreateCaseLink(ctx context.Context, link domain.CaseLink) error {
	link = normalizeCaseLink(link)
	if err := link.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO case_links (`+caseLinkCols+`) VALUES (?,?,?,?,?)`,
		link.ID, link.FromCaseID, link.ToCaseID, string(link.Kind), formatTime(link.CreatedAt))
	return mapConstraintErr(err)
}

func scanCaseLink(sc scanner) (domain.CaseLink, error) {
	var link domain.CaseLink
	var kind, createdAt string
	if err := sc.Scan(&link.ID, &link.FromCaseID, &link.ToCaseID, &kind, &createdAt); err != nil {
		return link, err
	}
	link.Kind = domain.CaseLinkKind(kind)
	if !link.Kind.Valid() {
		return domain.CaseLink{}, fmt.Errorf("stored case link %s has invalid kind %q", link.ID, kind)
	}
	link.CreatedAt = parseTime(createdAt)
	return link, nil
}

// ListCaseLinks returns every link incident to caseID (either endpoint),
// ordered by created_at then id.
func (s *Store) ListCaseLinks(ctx context.Context, caseID string) ([]domain.CaseLink, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+caseLinkCols+` FROM case_links WHERE from_case_id=? OR to_case_id=? ORDER BY created_at, id`,
		caseID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CaseLink{}
	for rows.Next() {
		link, err := scanCaseLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

func normalizeExperimentCreate(e domain.Experiment) domain.Experiment {
	if e.Status == "" {
		e.Status = domain.ExperimentStatusPending
	}
	if strings.TrimSpace(e.SetupJSON) == "" {
		e.SetupJSON = "{}"
	}
	if strings.TrimSpace(e.ResultJSON) == "" {
		e.ResultJSON = "{}"
	}
	if strings.TrimSpace(e.EvidenceIDsJSON) == "" {
		e.EvidenceIDsJSON = "[]"
	}
	e.CreatedAt, e.UpdatedAt = normalizeCreatedUpdated(e.CreatedAt, e.UpdatedAt)
	return e
}

func normalizeExperimentUpdate(e domain.Experiment) domain.Experiment {
	if e.Status == "" {
		e.Status = domain.ExperimentStatusPending
	}
	if strings.TrimSpace(e.SetupJSON) == "" {
		e.SetupJSON = "{}"
	}
	if strings.TrimSpace(e.ResultJSON) == "" {
		e.ResultJSON = "{}"
	}
	if strings.TrimSpace(e.EvidenceIDsJSON) == "" {
		e.EvidenceIDsJSON = "[]"
	}
	if e.UpdatedAt.IsZero() {
		e.UpdatedAt = time.Now().UTC()
	} else {
		e.UpdatedAt = e.UpdatedAt.UTC()
	}
	return e
}

func (s *Store) CreateExperiment(ctx context.Context, exp domain.Experiment) error {
	exp = normalizeExperimentCreate(exp)
	if err := exp.Validate(); err != nil {
		return err
	}
	var hypothesisID any
	if exp.HypothesisID != "" {
		hypothesisID = exp.HypothesisID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO experiments (`+experimentCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		exp.ID, exp.RunID, exp.NodeID, hypothesisID, exp.SetupJSON, exp.ResultJSON,
		exp.EvidenceIDsJSON, string(exp.Status), formatTime(exp.CreatedAt), formatTime(exp.UpdatedAt))
	return mapConstraintErr(err)
}

func scanExperiment(sc scanner) (domain.Experiment, error) {
	var exp domain.Experiment
	var hypothesisID sql.NullString
	var status, createdAt, updatedAt string
	if err := sc.Scan(&exp.ID, &exp.RunID, &exp.NodeID, &hypothesisID, &exp.SetupJSON,
		&exp.ResultJSON, &exp.EvidenceIDsJSON, &status, &createdAt, &updatedAt); err != nil {
		return exp, err
	}
	if hypothesisID.Valid {
		exp.HypothesisID = hypothesisID.String
	}
	exp.Status = domain.ExperimentStatus(status)
	if !exp.Status.Valid() {
		return domain.Experiment{}, fmt.Errorf("stored experiment %s has invalid status %q", exp.ID, status)
	}
	exp.CreatedAt = parseTime(createdAt)
	exp.UpdatedAt = parseTime(updatedAt)
	return exp, nil
}

func getExperimentQ(ctx context.Context, q queryRower, id string) (*domain.Experiment, error) {
	exp, err := scanExperiment(q.QueryRowContext(ctx, `SELECT `+experimentCols+` FROM experiments WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &exp, nil
}

// UpdateExperiment replaces the mutable fields of an experiment. Status
// transitions follow domain.ExperimentStatus.CanTransitionTo; illegal
// transitions return ErrConflict. CreatedAt is never changed.
func (s *Store) UpdateExperiment(ctx context.Context, exp domain.Experiment) error {
	exp = normalizeExperimentUpdate(exp)
	if err := exp.Validate(); err != nil {
		return err
	}
	var hypothesisID any
	if exp.HypothesisID != "" {
		hypothesisID = exp.HypothesisID
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := getExperimentQ(ctx, conn, exp.ID)
		if err != nil {
			return err
		}
		if !current.Status.CanTransitionTo(exp.Status) {
			return fmt.Errorf("%w: experiment %s cannot transition status from %s to %s",
				ErrConflict, exp.ID, current.Status, exp.Status)
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE experiments SET run_id=?, node_id=?, hypothesis_id=?, setup_json=?, result_json=?, evidence_ids_json=?, status=?, updated_at=? WHERE id=?`,
			exp.RunID, exp.NodeID, hypothesisID, exp.SetupJSON, exp.ResultJSON,
			exp.EvidenceIDsJSON, string(exp.Status), formatTime(exp.UpdatedAt), exp.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ListExperimentsByRun lists experiments for a run ordered by created_at then
// id.
func (s *Store) ListExperimentsByRun(ctx context.Context, runID string) ([]domain.Experiment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+experimentCols+` FROM experiments WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Experiment{}
	for rows.Next() {
		exp, err := scanExperiment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, exp)
	}
	return out, rows.Err()
}

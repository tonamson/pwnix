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

// Playbook catalog and playbook-run persistence (V2 U2 Task 10). Defaults are
// normalized before validation, missing rows map to ErrNotFound, duplicate
// (name, version) rows map to ErrConflict, and a verified trust value is never
// downgraded by a later derived/untrusted upsert.

const playbookCols = `id, name, version, profile, description, spec_json, license, license_note, trust, provenance_json, content_hash, enabled, created_at, updated_at`

const playbookRunCols = `id, playbook_id, run_id, engagement_id, status, params_json, error, started_at, ended_at, created_at, updated_at`

func normalizePlaybook(p domain.Playbook) domain.Playbook {
	if p.Trust == "" {
		p.Trust = domain.PlaybookTrustDerived
	}
	p.ProvenanceJSON = normalizeKBJSON(p.ProvenanceJSON, "{}")
	p.CreatedAt, p.UpdatedAt = normalizeCreatedUpdated(p.CreatedAt, p.UpdatedAt)
	return p
}

func scanPlaybook(sc scanner) (domain.Playbook, error) {
	var p domain.Playbook
	var profile, trust, createdAt, updatedAt string
	var enabled int
	if err := sc.Scan(&p.ID, &p.Name, &p.Version, &profile, &p.Description, &p.SpecJSON,
		&p.License, &p.LicenseNote, &trust, &p.ProvenanceJSON, &p.ContentHash,
		&enabled, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.Profile = domain.PlaybookProfile(profile)
	if !p.Profile.Valid() {
		return domain.Playbook{}, fmt.Errorf("stored playbook %s has invalid profile %q", p.ID, profile)
	}
	p.Trust = domain.PlaybookTrust(trust)
	if !p.Trust.Valid() {
		return domain.Playbook{}, fmt.Errorf("stored playbook %s has invalid trust %q", p.ID, trust)
	}
	p.Enabled = enabled != 0
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func getPlaybookQ(ctx context.Context, q queryRower, id string) (*domain.Playbook, error) {
	p, err := scanPlaybook(q.QueryRowContext(ctx, `SELECT `+playbookCols+` FROM playbooks WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// UpsertPlaybook inserts or updates a playbook keyed by (name, version). On
// update the existing id and created_at are preserved, and a stored verified
// trust value is protected from downgrade.
func (s *Store) UpsertPlaybook(ctx context.Context, p domain.Playbook) (domain.Playbook, error) {
	p = normalizePlaybook(p)
	if err := p.Validate(); err != nil {
		return domain.Playbook{}, err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO playbooks (`+playbookCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name, version) DO UPDATE SET
		  profile=excluded.profile,
		  description=excluded.description,
		  spec_json=excluded.spec_json,
		  license=excluded.license,
		  license_note=excluded.license_note,
		  trust=CASE WHEN playbooks.trust='verified' AND playbooks.content_hash=excluded.content_hash
		    THEN playbooks.trust ELSE excluded.trust END,
		  provenance_json=excluded.provenance_json,
		  content_hash=excluded.content_hash,
		  enabled=excluded.enabled,
		  updated_at=excluded.updated_at`,
		p.ID, p.Name, p.Version, string(p.Profile), p.Description, p.SpecJSON,
		p.License, p.LicenseNote, string(p.Trust), p.ProvenanceJSON, p.ContentHash,
		boolInt(p.Enabled), formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	if err != nil {
		return domain.Playbook{}, mapConstraintErr(err)
	}
	returned, err := s.GetPlaybookByNameVersion(ctx, p.Name, p.Version)
	if err != nil {
		return domain.Playbook{}, err
	}
	return *returned, nil
}

func (s *Store) GetPlaybook(ctx context.Context, id string) (*domain.Playbook, error) {
	return getPlaybookQ(ctx, s.db, id)
}

func (s *Store) GetPlaybookByNameVersion(ctx context.Context, name, version string) (*domain.Playbook, error) {
	p, err := scanPlaybook(s.db.QueryRowContext(ctx,
		`SELECT `+playbookCols+` FROM playbooks WHERE name=? AND version=?`, name, version))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ListPlaybooks lists catalog rows, optionally filtered by profile and enabled
// state, ordered deterministically by name, version then id.
func (s *Store) ListPlaybooks(ctx context.Context, profile string, enabled *bool) ([]domain.Playbook, error) {
	query := `SELECT ` + playbookCols + ` FROM playbooks`
	var conds []string
	var args []any
	if profile != "" {
		conds = append(conds, "profile=?")
		args = append(args, profile)
	}
	if enabled != nil {
		conds = append(conds, "enabled=?")
		args = append(args, boolInt(*enabled))
	}
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += " ORDER BY name, version, id"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Playbook{}
	for rows.Next() {
		p, err := scanPlaybook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) SetPlaybookEnabled(ctx context.Context, id string, enabled bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE playbooks SET enabled=?, updated_at=? WHERE id=?`,
		boolInt(enabled), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func normalizePlaybookRun(r domain.PlaybookRun) domain.PlaybookRun {
	if r.Status == "" {
		r.Status = domain.PlaybookRunPending
	}
	if strings.TrimSpace(r.ParamsJSON) == "" {
		r.ParamsJSON = "{}"
	}
	r.CreatedAt, r.UpdatedAt = normalizeCreatedUpdated(r.CreatedAt, r.UpdatedAt)
	return r
}

func scanPlaybookRun(sc scanner) (domain.PlaybookRun, error) {
	var r domain.PlaybookRun
	var status, startedAt, endedAt, createdAt, updatedAt string
	if err := sc.Scan(&r.ID, &r.PlaybookID, &r.RunID, &r.EngagementID, &status,
		&r.ParamsJSON, &r.Error, &startedAt, &endedAt, &createdAt, &updatedAt); err != nil {
		return r, err
	}
	r.Status = domain.PlaybookRunStatus(status)
	if !r.Status.Valid() {
		return domain.PlaybookRun{}, fmt.Errorf("stored playbook run %s has invalid status %q", r.ID, status)
	}
	r.StartedAt = parseOptionalTime(startedAt)
	r.EndedAt = parseOptionalTime(endedAt)
	r.CreatedAt = parseTime(createdAt)
	r.UpdatedAt = parseTime(updatedAt)
	return r, nil
}

func (s *Store) CreatePlaybookRun(ctx context.Context, r domain.PlaybookRun) error {
	r = normalizePlaybookRun(r)
	if err := r.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO playbook_runs (`+playbookRunCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.PlaybookID, r.RunID, r.EngagementID, string(r.Status), r.ParamsJSON, r.Error,
		formatOptionalTime(r.StartedAt), formatOptionalTime(r.EndedAt),
		formatTime(r.CreatedAt), formatTime(r.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetPlaybookRun(ctx context.Context, id string) (*domain.PlaybookRun, error) {
	r, err := scanPlaybookRun(s.db.QueryRowContext(ctx,
		`SELECT `+playbookRunCols+` FROM playbook_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// UpdatePlaybookRunStatus updates status, error and the optional started/ended
// timestamps. Zero timestamps leave the stored value unchanged.
func (s *Store) UpdatePlaybookRunStatus(ctx context.Context, id, status, errMsg string, startedAt, endedAt time.Time) error {
	st := domain.PlaybookRunStatus(status)
	if !st.Valid() {
		return fmt.Errorf("unknown playbook run status %q", status)
	}
	current, err := s.GetPlaybookRun(ctx, id)
	if err != nil {
		return err
	}
	candidate := *current
	candidate.Status = st
	candidate.Error = errMsg
	if !startedAt.IsZero() {
		candidate.StartedAt = startedAt.UTC()
	}
	if !endedAt.IsZero() {
		candidate.EndedAt = endedAt.UTC()
	}
	candidate.UpdatedAt = s.nowUTC()
	if err := candidate.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE playbook_runs SET status=?, error=?, started_at=?, ended_at=?, updated_at=? WHERE id=?`,
		string(candidate.Status), candidate.Error, formatOptionalTime(candidate.StartedAt),
		formatOptionalTime(candidate.EndedAt), formatTime(candidate.UpdatedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CountPlaybookRunsByPlaybook counts every playbook invocation for a catalog
// playbook across engagements.
func (s *Store) CountPlaybookRunsByPlaybook(ctx context.Context, playbookID string) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM playbook_runs WHERE playbook_id=?`, playbookID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) ListPlaybookRunsByRun(ctx context.Context, runID string) ([]domain.PlaybookRun, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+playbookRunCols+` FROM playbook_runs WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PlaybookRun{}
	for rows.Next() {
		r, err := scanPlaybookRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListPlaybookRunsByEngagement(ctx context.Context, engagementID string) ([]domain.PlaybookRun, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+playbookRunCols+` FROM playbook_runs WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PlaybookRun{}
	for rows.Next() {
		r, err := scanPlaybookRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

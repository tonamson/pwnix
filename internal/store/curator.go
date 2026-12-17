package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
)

const curatorSettingsCols = `enabled, interval_minutes, initial_backfill_days, pending_recheck_days,
	max_items_per_run, token_budget_per_run, model_routing_json, enabled_sources_json,
	paused, last_run_at, updated_at, updated_by`

func (s *Store) GetCuratorSettings(ctx context.Context) (*domain.CuratorSettings, error) {
	var st domain.CuratorSettings
	var enabled, paused int
	var lastRunAt, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT `+curatorSettingsCols+` FROM curator_settings WHERE id=1`).
		Scan(&enabled, &st.IntervalMinutes, &st.InitialBackfillDays, &st.PendingRecheckDays,
			&st.MaxItemsPerRun, &st.TokenBudgetPerRun, &st.ModelRoutingJSON, &st.EnabledSourcesJSON,
			&paused, &lastRunAt, &updatedAt, &st.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	st.Enabled = enabled != 0
	st.Paused = paused != 0
	st.LastRunAt = parseTime(lastRunAt)
	st.UpdatedAt = parseTime(updatedAt)
	return &st, nil
}

func (s *Store) UpsertCuratorSettings(ctx context.Context, st domain.CuratorSettings) error {
	if st.IntervalMinutes < 0 || st.InitialBackfillDays < 0 || st.PendingRecheckDays < 0 ||
		st.MaxItemsPerRun < 0 || st.TokenBudgetPerRun < 0 {
		return errors.New("curator settings numeric fields must be non-negative")
	}
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = time.Now().UTC()
	}
	st.ModelRoutingJSON = defaultJSON(st.ModelRoutingJSON, "{}")
	st.EnabledSourcesJSON = defaultJSON(st.EnabledSourcesJSON, "[]")
	_, err := s.db.ExecContext(ctx, `INSERT INTO curator_settings (id, `+curatorSettingsCols+`) VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  enabled=excluded.enabled,
		  interval_minutes=excluded.interval_minutes,
		  initial_backfill_days=excluded.initial_backfill_days,
		  pending_recheck_days=excluded.pending_recheck_days,
		  max_items_per_run=excluded.max_items_per_run,
		  token_budget_per_run=excluded.token_budget_per_run,
		  model_routing_json=excluded.model_routing_json,
		  enabled_sources_json=excluded.enabled_sources_json,
		  paused=excluded.paused,
		  last_run_at=excluded.last_run_at,
		  updated_at=excluded.updated_at,
		  updated_by=excluded.updated_by`,
		boolInt(st.Enabled), st.IntervalMinutes, st.InitialBackfillDays, st.PendingRecheckDays,
		st.MaxItemsPerRun, st.TokenBudgetPerRun, st.ModelRoutingJSON, st.EnabledSourcesJSON,
		boolInt(st.Paused), formatOptionalTime(st.LastRunAt), formatOptionalTime(st.UpdatedAt), st.UpdatedBy)
	return err
}

const kbCursorCols = `source, cursor_json, updated_at`

func scanKBCursor(sc interface{ Scan(...any) error }) (domain.KBCursor, error) {
	var c domain.KBCursor
	var updatedAt string
	err := sc.Scan(&c.Source, &c.CursorJSON, &updatedAt)
	if err != nil {
		return c, err
	}
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func (s *Store) UpsertKBCursor(ctx context.Context, c domain.KBCursor) error {
	c.Source = strings.TrimSpace(c.Source)
	if c.Source == "" {
		return errors.New("kb cursor source is required")
	}
	c.CursorJSON = defaultJSON(c.CursorJSON, "{}")
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO kb_cursors (`+kbCursorCols+`) VALUES (?,?,?)
		ON CONFLICT(source) DO UPDATE SET cursor_json=excluded.cursor_json, updated_at=excluded.updated_at`,
		c.Source, c.CursorJSON, formatTime(c.UpdatedAt))
	return err
}

func (s *Store) GetKBCursor(ctx context.Context, source string) (*domain.KBCursor, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+kbCursorCols+` FROM kb_cursors WHERE source=?`, strings.TrimSpace(source))
	c, err := scanKBCursor(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// DeleteKBCursor removes a persisted cursor row. Missing rows are ignored.
func (s *Store) DeleteKBCursor(ctx context.Context, source string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM kb_cursors WHERE source=?`, strings.TrimSpace(source))
	return err
}

func (s *Store) ListKBCursors(ctx context.Context) ([]domain.KBCursor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+kbCursorCols+` FROM kb_cursors ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KBCursor{}
	for rows.Next() {
		c, err := scanKBCursor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

const kbCurationRunCols = `id, trigger, status, counters_json, usage_json, cursor_json, error, started_at, ended_at`

func scanKBCurationRun(sc interface{ Scan(...any) error }) (domain.KBCurationRun, error) {
	var r domain.KBCurationRun
	var trigger, status, startedAt, endedAt string
	err := sc.Scan(&r.ID, &trigger, &status, &r.CountersJSON, &r.UsageJSON, &r.CursorJSON,
		&r.Error, &startedAt, &endedAt)
	if err != nil {
		return r, err
	}
	r.Trigger = domain.KBCurationTrigger(trigger)
	r.Status = domain.KBCurationStatus(status)
	r.StartedAt = parseTime(startedAt)
	r.EndedAt = parseTime(endedAt)
	return r, nil
}

func validateKBCurationRun(r domain.KBCurationRun) error {
	if !r.Trigger.Valid() {
		return fmt.Errorf("invalid curator run trigger: %q", r.Trigger)
	}
	if !r.Status.Valid() {
		return fmt.Errorf("invalid curator run status: %q", r.Status)
	}
	return nil
}

func (s *Store) CreateKBCurationRun(ctx context.Context, r domain.KBCurationRun) (*domain.KBCurationRun, error) {
	r.ID = strings.TrimSpace(r.ID)
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	if r.Status == "" {
		r.Status = domain.KBCurationStatusRunning
	}
	if err := validateKBCurationRun(r); err != nil {
		return nil, err
	}
	r.CountersJSON = defaultJSON(r.CountersJSON, "{}")
	r.UsageJSON = defaultJSON(r.UsageJSON, "{}")
	r.CursorJSON = defaultJSON(r.CursorJSON, "{}")
	_, err := s.db.ExecContext(ctx, `INSERT INTO kb_curation_runs (`+kbCurationRunCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		r.ID, string(r.Trigger), string(r.Status), r.CountersJSON, r.UsageJSON, r.CursorJSON,
		r.Error, formatOptionalTime(r.StartedAt), formatOptionalTime(r.EndedAt))
	if err != nil {
		return nil, mapConstraintErr(err)
	}
	return &r, nil
}

func (s *Store) GetKBCurationRun(ctx context.Context, id string) (*domain.KBCurationRun, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+kbCurationRunCols+` FROM kb_curation_runs WHERE id=?`, id)
	r, err := scanKBCurationRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) UpdateKBCurationRun(ctx context.Context, r domain.KBCurationRun) error {
	if err := validateKBCurationRun(r); err != nil {
		return err
	}
	r.CountersJSON = defaultJSON(r.CountersJSON, "{}")
	r.UsageJSON = defaultJSON(r.UsageJSON, "{}")
	r.CursorJSON = defaultJSON(r.CursorJSON, "{}")
	res, err := s.db.ExecContext(ctx, `UPDATE kb_curation_runs SET
		  trigger=?, status=?, counters_json=?, usage_json=?, cursor_json=?, error=?, started_at=?, ended_at=?
		WHERE id=?`,
		string(r.Trigger), string(r.Status), r.CountersJSON, r.UsageJSON, r.CursorJSON,
		r.Error, formatOptionalTime(r.StartedAt), formatOptionalTime(r.EndedAt), r.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type KBCurationRunFilter struct {
	Status domain.KBCurationStatus
	Limit  int
	Offset int
}

// ListKBCurationRuns returns recent runs ordered by started_at desc, id desc.
func (s *Store) ListKBCurationRuns(ctx context.Context, f KBCurationRunFilter) ([]domain.KBCurationRun, error) {
	if f.Status != "" && !f.Status.Valid() {
		return nil, fmt.Errorf("invalid curator run status: %q", f.Status)
	}
	limit, offset := normalizeLimitOffset(f.Limit, f.Offset, 20, 200)
	q := `SELECT ` + kbCurationRunCols + ` FROM kb_curation_runs`
	args := []any{}
	if f.Status != "" {
		q += ` WHERE status=?`
		args = append(args, string(f.Status))
	}
	q += ` ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KBCurationRun{}
	for rows.Next() {
		r, err := scanKBCurationRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

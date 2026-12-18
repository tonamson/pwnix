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

func normalizeCuratorSettingsForWrite(st *domain.CuratorSettings) error {
	if st.IntervalMinutes < 0 || st.InitialBackfillDays < 0 || st.PendingRecheckDays < 0 ||
		st.MaxItemsPerRun < 0 || st.TokenBudgetPerRun < 0 {
		return errors.New("curator settings numeric fields must be non-negative")
	}
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = time.Now().UTC()
	}
	st.ModelRoutingJSON = defaultJSON(st.ModelRoutingJSON, "{}")
	st.EnabledSourcesJSON = defaultJSON(st.EnabledSourcesJSON, "[]")
	return nil
}

func (s *Store) UpsertCuratorSettings(ctx context.Context, st domain.CuratorSettings) error {
	if err := normalizeCuratorSettingsForWrite(&st); err != nil {
		return err
	}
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

// UpdateCuratorSettingsEditable updates only operator-editable settings
// columns. It intentionally never touches paused or last_run_at so settings
// edits cannot clobber concurrent pause/resume controls or LastRunAt updates.
func (s *Store) UpdateCuratorSettingsEditable(ctx context.Context, st domain.CuratorSettings) error {
	if err := normalizeCuratorSettingsForWrite(&st); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO curator_settings (
		  id, enabled, interval_minutes, initial_backfill_days, pending_recheck_days,
		  max_items_per_run, token_budget_per_run, model_routing_json, enabled_sources_json,
		  updated_at, updated_by)
		VALUES (1,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  enabled=excluded.enabled,
		  interval_minutes=excluded.interval_minutes,
		  initial_backfill_days=excluded.initial_backfill_days,
		  pending_recheck_days=excluded.pending_recheck_days,
		  max_items_per_run=excluded.max_items_per_run,
		  token_budget_per_run=excluded.token_budget_per_run,
		  model_routing_json=excluded.model_routing_json,
		  enabled_sources_json=excluded.enabled_sources_json,
		  updated_at=excluded.updated_at,
		  updated_by=excluded.updated_by`,
		boolInt(st.Enabled), st.IntervalMinutes, st.InitialBackfillDays, st.PendingRecheckDays,
		st.MaxItemsPerRun, st.TokenBudgetPerRun, st.ModelRoutingJSON, st.EnabledSourcesJSON,
		formatOptionalTime(st.UpdatedAt), st.UpdatedBy)
	return err
}

// SetCuratorSettingsPaused updates only the paused flag and audit metadata so
// pause/resume controls never clobber editable settings or last_run_at.
func (s *Store) SetCuratorSettingsPaused(ctx context.Context, paused bool, updatedAt time.Time, updatedBy string) error {
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO curator_settings (id, paused, updated_at, updated_by)
		VALUES (1,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  paused=excluded.paused,
		  updated_at=excluded.updated_at,
		  updated_by=excluded.updated_by`,
		boolInt(paused), formatOptionalTime(updatedAt), updatedBy)
	return err
}

// UpdateCuratorSettingsLastRun updates only curator_settings.last_run_at so
// concurrent settings edits are not clobbered. Missing singleton rows are a
// no-op.
func (s *Store) UpdateCuratorSettingsLastRun(ctx context.Context, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE curator_settings SET last_run_at=? WHERE id=1`, formatOptionalTime(at))
	return err
}

// LatestKBCurationRunByStatuses returns the most recently started curation run
// in one of statuses, or ErrNotFound when none exists.
func (s *Store) LatestKBCurationRunByStatuses(ctx context.Context, statuses ...domain.KBCurationStatus) (*domain.KBCurationRun, error) {
	if len(statuses) == 0 {
		return nil, ErrNotFound
	}
	placeholders := make([]string, 0, len(statuses))
	args := make([]any, 0, len(statuses))
	for _, st := range statuses {
		if !st.Valid() {
			return nil, fmt.Errorf("invalid curator run status: %q", st)
		}
		placeholders = append(placeholders, "?")
		args = append(args, string(st))
	}
	q := `SELECT ` + kbCurationRunCols + ` FROM kb_curation_runs WHERE status IN (` + strings.Join(placeholders, ",") + `)
		ORDER BY started_at DESC, id DESC LIMIT 1`
	row := s.db.QueryRowContext(ctx, q, args...)
	r, err := scanKBCurationRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// CountKBCurationRuns counts runs optionally filtered by status.
func (s *Store) CountKBCurationRuns(ctx context.Context, status domain.KBCurationStatus) (int, error) {
	q := `SELECT COUNT(*) FROM kb_curation_runs`
	args := []any{}
	if status != "" {
		if !status.Valid() {
			return 0, fmt.Errorf("invalid curator run status: %q", status)
		}
		q += ` WHERE status=?`
		args = append(args, string(status))
	}
	var n int
	if err := s.db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// PauseKBCurationRunIfRunning transitions a running run to paused with a
// sanitized operator reason. It never overwrites completed/stopped/failed or
// already-paused runs. EndedAt is cleared because paused runs are resumable.
func (s *Store) PauseKBCurationRunIfRunning(ctx context.Context, id, reason string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE kb_curation_runs
		SET status=?, error=?, ended_at=''
		WHERE id=? AND status=?`,
		string(domain.KBCurationStatusPaused), reason, id, string(domain.KBCurationStatusRunning))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// StopKBCurationRunIfActive transitions a running or paused run to stopped,
// recording the sanitized reason and ended_at. Terminal runs are never
// modified.
func (s *Store) StopKBCurationRunIfActive(ctx context.Context, id, reason string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE kb_curation_runs
		SET status=?, error=?, ended_at=?
		WHERE id=? AND status IN (?, ?)`,
		string(domain.KBCurationStatusStopped), reason, formatOptionalTime(now), id,
		string(domain.KBCurationStatusRunning), string(domain.KBCurationStatusPaused))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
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

// UpdateKBCurationRunIfStatus performs a conditional (compare-and-swap style)
// update of a curation run: it only writes when the persisted row is currently
// in one of the allowed previous statuses. It returns false with nil error when
// the row exists but its status is not allowed (or is missing), letting callers
// reload and preserve the winning state instead of clobbering it.
func (s *Store) UpdateKBCurationRunIfStatus(ctx context.Context, r domain.KBCurationRun, allowed ...domain.KBCurationStatus) (bool, error) {
	if err := validateKBCurationRun(r); err != nil {
		return false, err
	}
	if len(allowed) == 0 {
		return false, errors.New("at least one allowed previous status is required")
	}
	placeholders := make([]string, 0, len(allowed))
	args := []any{
		string(r.Trigger), string(r.Status), defaultJSON(r.CountersJSON, "{}"),
		defaultJSON(r.UsageJSON, "{}"), defaultJSON(r.CursorJSON, "{}"),
		r.Error, formatOptionalTime(r.StartedAt), formatOptionalTime(r.EndedAt), r.ID,
	}
	for _, st := range allowed {
		if !st.Valid() {
			return false, fmt.Errorf("invalid curator run status: %q", st)
		}
		placeholders = append(placeholders, "?")
		args = append(args, string(st))
	}
	res, err := s.db.ExecContext(ctx, `UPDATE kb_curation_runs SET
		  trigger=?, status=?, counters_json=?, usage_json=?, cursor_json=?, error=?, started_at=?, ended_at=?
		WHERE id=? AND status IN (`+strings.Join(placeholders, ",")+`)`,
		args...)
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// UpdateKBCurationRunProgress updates only counters/usage/cursor payloads for
// a run currently in one of allowed statuses. Status, error, timestamps and
// trigger are never touched, so terminal/operator control metadata stays
// intact while abort bookkeeping records completed progress.
func (s *Store) UpdateKBCurationRunProgress(ctx context.Context, r domain.KBCurationRun, allowed ...domain.KBCurationStatus) (bool, error) {
	if strings.TrimSpace(r.ID) == "" {
		return false, errors.New("curator run id is required")
	}
	if len(allowed) == 0 {
		return false, errors.New("at least one allowed run status is required")
	}
	placeholders := make([]string, 0, len(allowed))
	args := []any{
		defaultJSON(r.CountersJSON, "{}"), defaultJSON(r.UsageJSON, "{}"),
		defaultJSON(r.CursorJSON, "{}"), r.ID,
	}
	for _, st := range allowed {
		if !st.Valid() {
			return false, fmt.Errorf("invalid curator run status: %q", st)
		}
		placeholders = append(placeholders, "?")
		args = append(args, string(st))
	}
	res, err := s.db.ExecContext(ctx, `UPDATE kb_curation_runs SET
		  counters_json=?, usage_json=?, cursor_json=?
		WHERE id=? AND status IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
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

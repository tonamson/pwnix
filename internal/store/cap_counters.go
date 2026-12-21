package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"pwnix/internal/domain"
)

// ErrCapCounterExceeded is returned by IncrementCapCounter when the atomic
// increment would exceed the caller-supplied positive limit. The attempted
// value is returned alongside this error; the counter is left unchanged.
var ErrCapCounterExceeded = errors.New("cap counter limit exceeded")

// GetCapCounter returns the persisted counter value for
// (engagementID, runID, metric). A missing counter is reported as 0 with no
// error so callers can treat fresh engagement/run pairs as zero usage.
func (s *Store) GetCapCounter(ctx context.Context, engagementID, runID, metric string) (int, error) {
	if !domain.ValidCapMetric(metric) {
		return 0, fmt.Errorf("cap counter: unknown metric %q", metric)
	}
	var value int
	err := s.db.QueryRowContext(ctx,
		`SELECT value FROM cap_counters WHERE engagement_id=? AND run_id=? AND metric=?`,
		engagementID, runID, metric).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("cap counter: get: %w", err)
	}
	return value, nil
}

// IncrementCapCounter atomically increments a cap counter inside one SQLite
// BEGIN IMMEDIATE transaction and returns the new value. A limit > 0 enforces
// the cap before persisting: if value+delta would exceed limit, the
// transaction rolls back, leaves the stored counter unchanged, and returns
// the attempted value together with ErrCapCounterExceeded. A limit <= 0 means
// unlimited. Negative delta is rejected.
func (s *Store) IncrementCapCounter(ctx context.Context, engagementID, runID, metric string, delta, limit int, now time.Time) (int, error) {
	if !domain.ValidCapMetric(metric) {
		return 0, fmt.Errorf("cap counter: unknown metric %q", metric)
	}
	if delta < 0 {
		return 0, fmt.Errorf("cap counter: delta must not be negative (got %d)", delta)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("cap counter: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return 0, fmt.Errorf("cap counter: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var current int
	err = conn.QueryRowContext(ctx,
		`SELECT value FROM cap_counters WHERE engagement_id=? AND run_id=? AND metric=?`,
		engagementID, runID, metric).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		current = 0
	} else if err != nil {
		return 0, fmt.Errorf("cap counter: read: %w", err)
	}
	if limit > 0 && (current > limit || delta > limit-current) {
		attempted := math.MaxInt
		if current <= math.MaxInt-delta {
			attempted = current + delta
		}
		return attempted, fmt.Errorf("%w: metric %s limit %d value %d", ErrCapCounterExceeded, metric, limit, attempted)
	}
	if current > math.MaxInt-delta {
		return 0, fmt.Errorf("cap counter: increment overflow for metric %s", metric)
	}
	next := current + delta
	_, err = conn.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(engagement_id, run_id, metric) DO UPDATE SET
		  value=excluded.value,
		  updated_at=excluded.updated_at`,
		engagementID, runID, metric, next, formatTime(now))
	if err != nil {
		return 0, fmt.Errorf("cap counter: upsert: %w", mapConstraintErr(err))
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return 0, fmt.Errorf("cap counter: commit: %w", err)
	}
	committed = true
	return next, nil
}

// ReleaseCapCounter atomically decrements a persisted cap counter by delta,
// clamped at zero, inside one BEGIN IMMEDIATE transaction. It is used to roll
// back a reservation when a subsequent pre-side-effect gate (for example
// approval consumption) fails.
func (s *Store) ReleaseCapCounter(ctx context.Context, engagementID, runID, metric string, delta int, now time.Time) error {
	if !domain.ValidCapMetric(metric) {
		return fmt.Errorf("cap counter: unknown metric %q", metric)
	}
	if delta < 0 {
		return fmt.Errorf("cap counter: release delta must not be negative (got %d)", delta)
	}
	if delta == 0 {
		return nil
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("cap counter: acquire conn: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("cap counter: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	var current int
	err = conn.QueryRowContext(ctx,
		`SELECT value FROM cap_counters WHERE engagement_id=? AND run_id=? AND metric=?`,
		engagementID, runID, metric).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		current = 0
	} else if err != nil {
		return fmt.Errorf("cap counter: read: %w", err)
	}
	next := current - delta
	if next < 0 {
		next = 0
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(engagement_id, run_id, metric) DO UPDATE SET
		  value=excluded.value,
		  updated_at=excluded.updated_at`,
		engagementID, runID, metric, next, formatTime(now)); err != nil {
		return fmt.Errorf("cap counter: release upsert: %w", mapConstraintErr(err))
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("cap counter: commit: %w", err)
	}
	committed = true
	return nil
}

package store

import (
	"context"
	"strings"
	"time"
)

// ActiveJob is a queued or leased queue job row exposed for idempotency checks.
type ActiveJob struct {
	ID      string
	Kind    string
	Payload []byte
	Status  string
}

// ListActiveJobsByKind returns queued/leased jobs of kind in creation order.
// The queue owns job state transitions; this read-only helper lets callers
// avoid enqueueing duplicate work for the same target.
func (s *Store) ListActiveJobsByKind(ctx context.Context, kind string) ([]ActiveJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, payload, status FROM jobs
		WHERE kind=? AND status IN ('queued','leased') ORDER BY created_at, id`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ActiveJob{}
	for rows.Next() {
		var j ActiveJob
		if err := rows.Scan(&j.ID, &j.Kind, &j.Payload, &j.Status); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// HasJob reports whether a job row with id exists. It is a convenience lookup
// for idempotent enqueue and worker tests; errors are treated as not found.
func (s *Store) HasJob(ctx context.Context, id string) bool {
	if s == nil || s.db == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM jobs WHERE id=?`, id).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

// JobCountByKind returns the total number of persisted jobs of kind. It is used
// to assert idempotent enqueue does not create duplicate jobs; errors return 0.
func (s *Store) JobCountByKind(ctx context.Context, kind string) int {
	if s == nil || s.db == nil {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM jobs WHERE kind=?`, strings.TrimSpace(kind)).Scan(&count); err != nil {
		return 0
	}
	return count
}

// CancelQueuedJobsByKind marks queued (not yet leased) jobs of kind as failed
// with reason, preventing them from being claimed. Leased jobs are left to
// their owner/lease semantics. It returns the number of cancelled jobs.
func (s *Store) CancelQueuedJobsByKind(ctx context.Context, kind, reason string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE jobs
		SET status='failed', last_error=?, updated_at=?
		WHERE kind=? AND status='queued'`,
		reason, formatTime(now), kind)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

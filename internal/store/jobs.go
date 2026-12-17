package store

import "context"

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

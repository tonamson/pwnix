package queue

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

const timeLayout = "2006-01-02T15:04:05.000000000Z"

type SQLiteQueue struct {
	db  *sql.DB
	now func() time.Time
	// enqueueMu serializes in-process conditional enqueue transactions; the
	// BEGIN IMMEDIATE transaction provides cross-process serialization.
	enqueueMu sync.Mutex
}

type Option func(*SQLiteQueue)

func WithClock(now func() time.Time) Option {
	return func(q *SQLiteQueue) { q.now = now }
}

func NewSQLite(db *sql.DB, opts ...Option) *SQLiteQueue {
	q := &SQLiteQueue{db: db, now: time.Now}
	for _, opt := range opts {
		opt(q)
	}
	return q
}

func ts(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTS(v string) time.Time {
	t, _ := time.Parse(timeLayout, v)
	return t
}

func (q *SQLiteQueue) Enqueue(ctx context.Context, kind string, payload []byte, runAt time.Time) (string, error) {
	now := q.now().UTC()
	id := uuid.NewString()
	_, err := q.db.ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`,
		id, kind, payload, "queued", ts(runAt), ts(now), ts(now))
	return id, err
}

// EnqueueIfAbsent atomically checks for an active (queued or leased) job of
// kind whose payload satisfies same, and inserts payload only when none
// matches. It returns the existing or new job ID and whether a new job was
// created. The check and insert run inside one BEGIN IMMEDIATE SQLite
// transaction so concurrent callers (including other processes sharing the
// database) cannot both enqueue the same work.
func (q *SQLiteQueue) EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error) {
	if same == nil {
		same = func([]byte) bool { return false }
	}
	q.enqueueMu.Lock()
	defer q.enqueueMu.Unlock()

	conn, err := q.db.Conn(ctx)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return "", false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	rows, err := conn.QueryContext(ctx, `SELECT id, payload FROM jobs
		WHERE kind=? AND status IN ('queued','leased') ORDER BY created_at, id`, kind)
	if err != nil {
		return "", false, err
	}
	existingID := ""
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			_ = rows.Close()
			return "", false, err
		}
		if same(raw) {
			existingID = id
			break
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return "", false, err
	}
	if err := rows.Close(); err != nil {
		return "", false, err
	}
	if existingID != "" {
		if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
			return "", false, err
		}
		committed = true
		return existingID, false, nil
	}

	now := q.now().UTC()
	id := uuid.NewString()
	if _, err := conn.ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`,
		id, kind, payload, "queued", ts(runAt), ts(now), ts(now)); err != nil {
		return "", false, err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return "", false, err
	}
	committed = true
	return id, true, nil
}

func (q *SQLiteQueue) Claim(ctx context.Context, owner string, leaseTTL time.Duration) (*Job, error) {
	now := q.now().UTC()
	expires := now.Add(leaseTTL)
	row := q.db.QueryRowContext(ctx, `UPDATE jobs SET status='leased', lease_owner=?, lease_expires_at=?, attempts=attempts+1, updated_at=? WHERE id=(SELECT id FROM jobs WHERE status='queued' AND run_at <= ? ORDER BY run_at, id LIMIT 1) AND status='queued' RETURNING id, kind, payload, attempts, run_at`,
		owner, ts(expires), ts(now), ts(now))
	var j Job
	var runAt string
	err := row.Scan(&j.ID, &j.Kind, &j.Payload, &j.Attempts, &runAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	j.LeaseOwner = owner
	j.LeaseExpiresAt = expires
	j.RunAt = parseTS(runAt)
	return &j, nil
}

func (q *SQLiteQueue) Heartbeat(ctx context.Context, id, owner string, leaseTTL time.Duration) error {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET lease_expires_at=?, updated_at=? WHERE id=? AND status='leased' AND lease_owner=?`,
		ts(now.Add(leaseTTL)), ts(now), id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseLost
	}
	return nil
}

func (q *SQLiteQueue) Complete(ctx context.Context, id, owner string) error {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET status='done', lease_owner='', lease_expires_at='', updated_at=? WHERE id=? AND status='leased' AND lease_owner=?`, ts(now), id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseLost
	}
	return nil
}

func (q *SQLiteQueue) Fail(ctx context.Context, id, owner, reason string) error {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET status='failed', last_error=?, lease_owner='', lease_expires_at='', updated_at=? WHERE id=? AND status='leased' AND lease_owner=?`, reason, ts(now), id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Release returns a leased job owned by owner to the queued state. Unlike Fail
// it records no last_error and does not count against the job: attempts and
// payload are preserved so another worker reclaims identical work. The guarded
// WHERE (status='leased' AND lease_owner=?) makes a lost or mismatched lease a
// no-op that surfaces as ErrLeaseLost, so a second worker that already took the
// job is never clobbered.
func (q *SQLiteQueue) Release(ctx context.Context, id, owner string) error {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET status='queued', lease_owner='', lease_expires_at='', updated_at=? WHERE id=? AND status='leased' AND lease_owner=?`, ts(now), id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseLost
	}
	return nil
}

func (q *SQLiteQueue) ReclaimExpired(ctx context.Context) (int64, error) {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET status='queued', lease_owner='', lease_expires_at='', updated_at=? WHERE status='leased' AND lease_expires_at <= ?`, ts(now), ts(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

const eventCols = `seq, run_id, ts, kind, actor_type, actor_id, node_id, payload_json, prev_hash, hash`

const defaultEventListLimit = 200
const maxEventListLimit = 1000
const defaultFilteredEventLimit = 100
const maxFilteredEventLimit = 10000

// ErrInvalidEventQuery is returned when an EventFilter has invalid bounds or
// limit values.
var ErrInvalidEventQuery = errors.New("invalid event query")

// EventFilter selects events for ListEventsFiltered. Empty string filters are
// ignored. Since and Until bound the stored UTC timestamp inclusively; Since
// after Until is invalid. Limit <= 0 defaults to 100 and values above 10000 are
// capped at 10000. Negative Limit or AfterSeq values are rejected with
// ErrInvalidEventQuery.
type EventFilter struct {
	RunID     string
	Kind      string
	ActorType string
	ActorID   string
	Since     *time.Time
	Until     *time.Time
	AfterSeq  int64
	Limit     int
}

// ListEventsFiltered returns events matching all non-empty filters in
// ascending sequence order. It is additive to ListEvents and leaves that
// method's behavior unchanged.
func (s *Store) ListEventsFiltered(ctx context.Context, f EventFilter) ([]domain.Event, error) {
	if f.AfterSeq < 0 {
		return nil, fmt.Errorf("%w: after_seq must be non-negative", ErrInvalidEventQuery)
	}
	if f.Limit < 0 {
		return nil, fmt.Errorf("%w: limit must be non-negative", ErrInvalidEventQuery)
	}
	if f.Since != nil && f.Until != nil && f.Since.After(*f.Until) {
		return nil, fmt.Errorf("%w: since must not be after until", ErrInvalidEventQuery)
	}
	limit := f.Limit
	if limit == 0 {
		limit = defaultFilteredEventLimit
	}
	if limit > maxFilteredEventLimit {
		limit = maxFilteredEventLimit
	}

	q := `SELECT ` + eventCols + ` FROM events WHERE 1=1`
	var args []any
	if f.RunID != "" {
		q += ` AND run_id = ?`
		args = append(args, f.RunID)
	}
	if f.Kind != "" {
		q += ` AND kind = ?`
		args = append(args, f.Kind)
	}
	if f.ActorType != "" {
		q += ` AND actor_type = ?`
		args = append(args, f.ActorType)
	}
	if f.ActorID != "" {
		q += ` AND actor_id = ?`
		args = append(args, f.ActorID)
	}
	if f.Since != nil {
		q += ` AND ts >= ?`
		args = append(args, formatTime(f.Since.UTC()))
	}
	if f.Until != nil {
		q += ` AND ts <= ?`
		args = append(args, formatTime(f.Until.UTC()))
	}
	if f.AfterSeq > 0 {
		q += ` AND seq > ?`
		args = append(args, f.AfterSeq)
	}
	q += ` ORDER BY seq ASC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// eventHash computes the canonical chain hash:
// sha256(prev_hash + "\n" + kind + "\n" + actor_type + "\n" + actor_id +
// "\n" + node_id + "\n" + payload_json + "\n" + ts).
func eventHash(prevHash, kind, actorType, actorID, nodeID, payloadJSON, ts string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{prevHash, kind, actorType, actorID, nodeID, payloadJSON, ts}, "\n")))
	return hex.EncodeToString(sum[:])
}

func readLastEventHash(ctx context.Context, conn *sql.Conn) (string, error) {
	var prevHash string
	err := conn.QueryRowContext(ctx, `SELECT hash FROM events ORDER BY seq DESC LIMIT 1`).Scan(&prevHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("append event: read last hash: %w", err)
	}
	return prevHash, nil
}

// insertEventTx inserts one event into an active transaction continuing the
// hash chain from prevHash. It returns the event populated with seq/hash/ts.
func (s *Store) insertEventTx(ctx context.Context, conn *sql.Conn, ev domain.Event, prevHash string) (domain.Event, error) {
	if ev.PayloadJSON == "" {
		ev.PayloadJSON = "{}"
	}
	ev.Kind = s.SanitizeText(ev.Kind)
	ev.ActorType = s.SanitizeText(ev.ActorType)
	ev.ActorID = s.SanitizeText(ev.ActorID)
	ev.NodeID = s.SanitizeText(ev.NodeID)
	ev.PayloadJSON = s.SanitizeText(ev.PayloadJSON)
	ts := ev.Ts
	if ts.IsZero() {
		ts = time.Now()
	}
	ts = ts.UTC()
	tsStr := formatTime(ts)

	var runID any
	if ev.RunID != nil {
		runID = *ev.RunID
	}

	ev.PrevHash = prevHash
	ev.Hash = eventHash(prevHash, ev.Kind, ev.ActorType, ev.ActorID, ev.NodeID, ev.PayloadJSON, tsStr)
	ev.Ts = ts

	res, err := conn.ExecContext(ctx, `INSERT INTO events (run_id, ts, kind, actor_type, actor_id, node_id, payload_json, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?)`,
		runID, tsStr, ev.Kind, ev.ActorType, ev.ActorID, ev.NodeID, ev.PayloadJSON, ev.PrevHash, ev.Hash)
	if err != nil {
		return domain.Event{}, fmt.Errorf("append event: insert: %w", err)
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return domain.Event{}, fmt.Errorf("append event: last insert id: %w", err)
	}
	ev.Seq = seq
	return ev, nil
}

func (s *Store) AppendEvent(ctx context.Context, ev domain.Event) (domain.Event, error) {
	ev.PayloadJSON = s.redactJSONDocument(ev.PayloadJSON)
	s.eventMu.Lock()
	defer s.eventMu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return domain.Event{}, fmt.Errorf("append event: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return domain.Event{}, fmt.Errorf("append event: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	prevHash, err := readLastEventHash(ctx, conn)
	if err != nil {
		return domain.Event{}, err
	}
	appended, err := s.insertEventTx(ctx, conn, ev, prevHash)
	if err != nil {
		return domain.Event{}, err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return domain.Event{}, fmt.Errorf("append event: commit: %w", err)
	}
	committed = true
	return appended, nil
}

func scanEvent(sc interface{ Scan(...any) error }) (domain.Event, error) {
	var e domain.Event
	var runID sql.NullString
	var ts string
	err := sc.Scan(&e.Seq, &runID, &ts, &e.Kind, &e.ActorType, &e.ActorID, &e.NodeID, &e.PayloadJSON, &e.PrevHash, &e.Hash)
	if err != nil {
		return e, err
	}
	if runID.Valid {
		v := runID.String
		e.RunID = &v
	}
	e.Ts = parseTime(ts)
	return e, nil
}

func (s *Store) ListEvents(ctx context.Context, runID *string, afterSeq int64, limit int) ([]domain.Event, error) {
	if limit <= 0 {
		limit = defaultEventListLimit
	}
	if limit > maxEventListLimit {
		limit = maxEventListLimit
	}
	q := `SELECT ` + eventCols + ` FROM events WHERE 1=1`
	var args []any
	if runID != nil {
		q += ` AND run_id = ?`
		args = append(args, *runID)
	}
	if afterSeq > 0 {
		q += ` AND seq > ?`
		args = append(args, afterSeq)
	}
	q += ` ORDER BY seq ASC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListRecentEvents returns up to limit of the most recent events (optionally
// for runID), returned in ascending sequence order. Use this instead of
// ListEvents when long runs have more events than the scan window: ListEvents
// returns the oldest events first, while ListRecentEvents keeps the newest.
func (s *Store) ListRecentEvents(ctx context.Context, runID *string, limit int) ([]domain.Event, error) {
	if limit <= 0 {
		limit = defaultEventListLimit
	}
	if limit > maxEventListLimit {
		limit = maxEventListLimit
	}
	q := `SELECT ` + eventCols + ` FROM events WHERE 1=1`
	var args []any
	if runID != nil {
		q += ` AND run_id = ?`
		args = append(args, *runID)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// ListEventsByKindAndActor returns all events of kind emitted for actorID in
// sequence order. Engagement-scoped non-run events use the engagement ID as
// actor ID.
func (s *Store) ListEventsByKindAndActor(ctx context.Context, kind, actorID string) ([]domain.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+eventCols+` FROM events WHERE kind=? AND actor_id=? ORDER BY seq ASC`, kind, actorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

type eventQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// verifyEventChainQuery verifies the append-only event chain using any query
// provider. It is shared by Store.VerifyEventChain and restore validation so a
// restored database can be verified read-only without running migrations.
func verifyEventChainQuery(ctx context.Context, q eventQueryer) (int, error) {
	rows, err := q.QueryContext(ctx, `SELECT seq, ts, kind, actor_type, actor_id, node_id, payload_json, prev_hash, hash FROM events ORDER BY seq ASC`)
	if err != nil {
		return 0, fmt.Errorf("event chain: query: %w", err)
	}
	defer rows.Close()

	expectedPrev := ""
	expectedSeq := int64(1)
	count := 0
	for rows.Next() {
		var seq int64
		var ts, kind, actorType, actorID, nodeID, payloadJSON, prevHash, hash string
		if err := rows.Scan(&seq, &ts, &kind, &actorType, &actorID, &nodeID, &payloadJSON, &prevHash, &hash); err != nil {
			return count, fmt.Errorf("event chain: scan: %w", err)
		}
		if seq != expectedSeq {
			return count, fmt.Errorf("event chain gap: expected seq %d, got %d", expectedSeq, seq)
		}
		if prevHash != expectedPrev {
			return count, fmt.Errorf("event chain broken at seq %d: prev_hash mismatch (want %q, got %q)", seq, expectedPrev, prevHash)
		}
		want := eventHash(prevHash, kind, actorType, actorID, nodeID, payloadJSON, ts)
		if hash != want {
			return count, fmt.Errorf("event chain hash mismatch at seq %d", seq)
		}
		expectedPrev = hash
		expectedSeq++
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("event chain: rows: %w", err)
	}
	return count, nil
}

// VerifyEventChain verifies sequential continuity and hash integrity of the
// entire append-only events chain from genesis (seq 1, prev_hash "").
func (s *Store) VerifyEventChain(ctx context.Context) error {
	_, err := verifyEventChainQuery(ctx, s.db)
	return err
}

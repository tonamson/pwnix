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

	"rtresearch/internal/domain"
)

const eventCols = `seq, run_id, ts, kind, actor_type, actor_id, node_id, payload_json, prev_hash, hash`

const defaultEventListLimit = 200
const maxEventListLimit = 1000

// eventHash computes the canonical chain hash:
// sha256(prev_hash + "\n" + kind + "\n" + actor_type + "\n" + actor_id +
// "\n" + node_id + "\n" + payload_json + "\n" + ts).
func eventHash(prevHash, kind, actorType, actorID, nodeID, payloadJSON, ts string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{prevHash, kind, actorType, actorID, nodeID, payloadJSON, ts}, "\n")))
	return hex.EncodeToString(sum[:])
}

func (s *Store) AppendEvent(ctx context.Context, ev domain.Event) (domain.Event, error) {
	if ev.PayloadJSON == "" {
		ev.PayloadJSON = "{}"
	}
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

	var prevHash string
	err = conn.QueryRowContext(ctx, `SELECT hash FROM events ORDER BY seq DESC LIMIT 1`).Scan(&prevHash)
	if errors.Is(err, sql.ErrNoRows) {
		prevHash = ""
	} else if err != nil {
		return domain.Event{}, fmt.Errorf("append event: read last hash: %w", err)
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
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return domain.Event{}, fmt.Errorf("append event: commit: %w", err)
	}
	committed = true
	ev.Seq = seq
	return ev, nil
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

// VerifyEventChain verifies sequential continuity and hash integrity of the
// entire append-only events chain from genesis (seq 1, prev_hash "").
func (s *Store) VerifyEventChain(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts, kind, actor_type, actor_id, node_id, payload_json, prev_hash, hash FROM events ORDER BY seq ASC`)
	if err != nil {
		return fmt.Errorf("event chain: query: %w", err)
	}
	defer rows.Close()

	expectedPrev := ""
	expectedSeq := int64(1)
	for rows.Next() {
		var seq int64
		var ts, kind, actorType, actorID, nodeID, payloadJSON, prevHash, hash string
		if err := rows.Scan(&seq, &ts, &kind, &actorType, &actorID, &nodeID, &payloadJSON, &prevHash, &hash); err != nil {
			return fmt.Errorf("event chain: scan: %w", err)
		}
		if seq != expectedSeq {
			return fmt.Errorf("event chain gap: expected seq %d, got %d", expectedSeq, seq)
		}
		if prevHash != expectedPrev {
			return fmt.Errorf("event chain broken at seq %d: prev_hash mismatch (want %q, got %q)", seq, expectedPrev, prevHash)
		}
		want := eventHash(prevHash, kind, actorType, actorID, nodeID, payloadJSON, ts)
		if hash != want {
			return fmt.Errorf("event chain hash mismatch at seq %d", seq)
		}
		expectedPrev = hash
		expectedSeq++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("event chain: rows: %w", err)
	}
	return nil
}

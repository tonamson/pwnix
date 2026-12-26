package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"pwnix/internal/domain"
)

// GetRTNetAuditCursor returns the persisted rtnet audit cursor for an
// engagement. A missing row is reported as 0 with no error.
func (s *Store) GetRTNetAuditCursor(ctx context.Context, engagementID string) (int64, error) {
	var lastSeq int64
	err := s.db.QueryRowContext(ctx, `SELECT last_seq FROM rtnet_audit_cursors WHERE engagement_id=?`, engagementID).Scan(&lastSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("rtnet audit cursor: query: %w", err)
	}
	return lastSeq, nil
}

// AppendEventsAndAdvanceRTNetCursor appends events using the hash-chained
// events logic and upserts the engagement's rtnet audit cursor in one SQLite
// transaction. Any failure rolls back both events and cursor.
func (s *Store) AppendEventsAndAdvanceRTNetCursor(ctx context.Context, engagementID string, events []domain.Event, nextSeq int64) error {
	return s.appendEventsAndAdvanceCursor(ctx, engagementID, events, nextSeq, -1)
}

// AppendEventsAndAdvanceRTNetCursorCAS atomically appends events and advances
// the cursor only when the persisted cursor still equals expectedCursor. A
// concurrent drain that already advanced the cursor fails with ErrConflict so
// callers can re-read and avoid duplicate events. A negative expectedCursor
// disables the compare-and-swap check (used by the legacy wrapper above).
func (s *Store) AppendEventsAndAdvanceRTNetCursorCAS(ctx context.Context, engagementID string, expectedCursor int64, events []domain.Event, nextSeq int64) error {
	if expectedCursor < 0 {
		return errors.New("rtnet audit cursor: expected cursor must not be negative")
	}
	return s.appendEventsAndAdvanceCursor(ctx, engagementID, events, nextSeq, expectedCursor)
}

func (s *Store) appendEventsAndAdvanceCursor(ctx context.Context, engagementID string, events []domain.Event, nextSeq int64, expectedCursor int64) error {
	if nextSeq < 0 {
		return errors.New("rtnet audit cursor: next_seq must not be negative")
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("rtnet audit cursor: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("rtnet audit cursor: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	if expectedCursor >= 0 {
		var current int64
		err := conn.QueryRowContext(ctx, `SELECT last_seq FROM rtnet_audit_cursors WHERE engagement_id=?`, engagementID).Scan(&current)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("rtnet audit cursor: read current cursor: %w", err)
		}
		if errors.Is(err, sql.ErrNoRows) {
			current = 0
		}
		if current != expectedCursor {
			return fmt.Errorf("%w: rtnet audit cursor changed from %d to %d", ErrConflict, expectedCursor, current)
		}
	}
	prevHash, err := readLastEventHash(ctx, conn)
	if err != nil {
		return fmt.Errorf("rtnet audit cursor: %w", err)
	}
	for _, ev := range events {
		appended, err := s.insertEventTx(ctx, conn, ev, prevHash)
		if err != nil {
			return fmt.Errorf("rtnet audit cursor: %w", err)
		}
		prevHash = appended.Hash
	}

	updatedAt := formatTime(time.Now().UTC())
	_, err = conn.ExecContext(ctx, `INSERT INTO rtnet_audit_cursors (engagement_id, last_seq, updated_at) VALUES (?,?,?)
		ON CONFLICT(engagement_id) DO UPDATE SET
		  last_seq=CASE WHEN excluded.last_seq > rtnet_audit_cursors.last_seq THEN excluded.last_seq ELSE rtnet_audit_cursors.last_seq END,
		  updated_at=excluded.updated_at`,
		engagementID, nextSeq, updatedAt)
	if err != nil {
		return fmt.Errorf("rtnet audit cursor: upsert: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("rtnet audit cursor: commit: %w", err)
	}
	committed = true
	return nil
}

package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// Global site assistant persistence and the proposal/confirm state machine.
// The store never executes an action: Claim only moves pending -> executing
// after an operator hash check, and Finish is legal only from executing.
var (
	ErrAssistantActionStale      = errors.New("assistant action stale")
	ErrAssistantActionExpired    = errors.New("assistant action expired")
	ErrAssistantActionNotPending = errors.New("assistant action not pending")
)

const (
	assistantThreadCols  = `id, title, context_json, engagement_id, created_at, updated_at`
	assistantMessageCols = `id, thread_id, role, content_json, context_json, usage_record_id, created_at`
	assistantActionCols  = `id, thread_id, request_message_id, reply_message_id, context_json,
		action_type, target_key, status, payload_json, payload_hash, summary_json,
		result_json, error_code, error_message, created_at, updated_at, expires_at,
		confirmed_at, confirmed_by, executed_at`

	assistantExecutingRecovery = 5 * time.Minute
	assistantReplyEventKind    = "assistant_reply"
)

type assistantRowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// assistantReplyExists is the bounded idempotency lookup used both before a
// turn (to skip a completed request without a model call) and inside the
// completion transaction.
func assistantReplyExists(ctx context.Context, q assistantRowQueryer, threadID, requestMessageID string) (bool, error) {
	var exists int
	err := q.QueryRowContext(ctx,
		`SELECT 1 FROM events
		 WHERE kind=? AND actor_type=? AND actor_id=?
		   AND (CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.message_id') END)=?
		 LIMIT 1`,
		assistantReplyEventKind, domain.EventActorAssistant, threadID, requestMessageID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func assistantLimit(limit, def, max int) int {
	if limit <= 0 {
		return def
	}
	if limit > max {
		return max
	}
	return limit
}

func (s *Store) assistantNow() time.Time { return s.nowUTC() }

// --- Threads ---

func (s *Store) CreateAssistantThread(ctx context.Context, t domain.AssistantThread) error {
	if strings.TrimSpace(t.ID) == "" {
		return fmt.Errorf("assistant thread id is required")
	}
	title, err := domain.ValidateAssistantTitle(t.Title)
	if err != nil {
		return err
	}
	contextJSON, err := domain.NormalizeAssistantContext(json.RawMessage(t.ContextJSON))
	if err != nil {
		return err
	}
	createdAt := t.CreatedAt
	if createdAt.IsZero() {
		createdAt = s.assistantNow()
	}
	updatedAt := t.UpdatedAt
	if updatedAt.IsZero() || updatedAt.Before(createdAt) {
		updatedAt = createdAt
	}
	// engagement_id is left NULL at creation and bound later by
	// SetAssistantThreadEngagement when the thread creates an engagement, so the
	// insert lists its columns explicitly rather than reusing the read-side cols.
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO assistant_threads (id, title, context_json, created_at, updated_at) VALUES (?,?,?,?,?)`,
		t.ID, title, string(contextJSON), formatTime(createdAt), formatTime(updatedAt))
	return mapConstraintErr(err)
}

func scanAssistantThread(sc scanner) (domain.AssistantThread, error) {
	var t domain.AssistantThread
	var createdAt, updatedAt string
	var engagementID sql.NullString
	if err := sc.Scan(&t.ID, &t.Title, &t.ContextJSON, &engagementID, &createdAt, &updatedAt); err != nil {
		return t, err
	}
	t.EngagementID = engagementID.String
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

// SetAssistantThreadEngagement binds a thread to the engagement it created. It
// is a best-effort link set once, right after a confirmed engagement.create
// action commits; a nil error with no rows affected means the thread is gone.
func (s *Store) SetAssistantThreadEngagement(ctx context.Context, threadID, engagementID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE assistant_threads SET engagement_id=? WHERE id=?`, engagementID, threadID)
	return mapConstraintErr(err)
}

// GetAssistantThreadByEngagement returns the assistant thread bound to an
// engagement, or ErrNotFound if none created it. The newest binding wins when
// more than one thread targets the same engagement.
func (s *Store) GetAssistantThreadByEngagement(ctx context.Context, engagementID string) (*domain.AssistantThread, error) {
	t, err := scanAssistantThread(s.db.QueryRowContext(ctx,
		`SELECT `+assistantThreadCols+` FROM assistant_threads WHERE engagement_id=? ORDER BY updated_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) GetAssistantThread(ctx context.Context, id string) (*domain.AssistantThread, error) {
	t, err := scanAssistantThread(s.db.QueryRowContext(ctx,
		`SELECT `+assistantThreadCols+` FROM assistant_threads WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListAssistantThreads returns threads newest first. limit+1 page detection
// makes next_before refer to the last returned thread and never repeats it.
func (s *Store) ListAssistantThreads(ctx context.Context, limit int, before *domain.AssistantCursor) ([]domain.AssistantThread, *domain.AssistantCursor, error) {
	limit = assistantLimit(limit, 20, 50)
	query := `SELECT ` + assistantThreadCols + ` FROM assistant_threads`
	args := []any{}
	if before != nil {
		if before.CreatedAt.IsZero() || strings.TrimSpace(before.ID) == "" {
			return nil, nil, fmt.Errorf("%w: incomplete before cursor", domain.ErrAssistantInvalidCursor)
		}
		query += ` WHERE updated_at < ? OR (updated_at = ? AND id < ?)`
		stamp := formatTime(before.CreatedAt)
		args = append(args, stamp, stamp, before.ID)
	}
	query += ` ORDER BY updated_at DESC, id DESC LIMIT ?`
	args = append(args, limit+1)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := []domain.AssistantThread{}
	for rows.Next() {
		thread, err := scanAssistantThread(rows)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, thread)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var next *domain.AssistantCursor
	if len(out) > limit {
		out = out[:limit]
		last := out[len(out)-1]
		next = &domain.AssistantCursor{CreatedAt: last.UpdatedAt, ID: last.ID}
	}
	return out, next, nil
}

func (s *Store) UpdateAssistantThreadTitle(ctx context.Context, id, title string, updatedAt time.Time) error {
	title, err := domain.ValidateAssistantTitle(title)
	if err != nil {
		return err
	}
	if updatedAt.IsZero() {
		updatedAt = s.assistantNow()
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE assistant_threads
		 SET title=?, updated_at=CASE WHEN updated_at < ? THEN ? ELSE updated_at END
		 WHERE id=?`, title, formatTime(updatedAt), formatTime(updatedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		err := s.db.QueryRowContext(ctx, `SELECT 1 FROM assistant_threads WHERE id=?`, id).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// --- Messages ---

// prepareAssistantMessage validates a message and returns its normalized
// content and context. Callers persist it with appendAssistantMessageTx.
func (s *Store) prepareAssistantMessage(m domain.AssistantMessage) (domain.AssistantMessage, string, error) {
	if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.ThreadID) == "" {
		return m, "", fmt.Errorf("assistant message id and thread_id are required")
	}
	if m.Role != domain.AssistantRoleOperator && m.Role != domain.AssistantRoleAssistant {
		return m, "", fmt.Errorf("assistant message role must be operator or assistant")
	}
	content := strings.TrimSpace(m.ContentJSON)
	if content == "" {
		content = "{}"
	}
	if !json.Valid([]byte(content)) {
		return m, "", fmt.Errorf("assistant message content_json is invalid")
	}
	contextJSON, err := domain.NormalizeAssistantContext(json.RawMessage(m.ContextJSON))
	if err != nil {
		return m, "", err
	}
	createdAt := m.CreatedAt
	if createdAt.IsZero() {
		createdAt = s.assistantNow()
	}
	m.ContentJSON = content
	m.ContextJSON = string(contextJSON)
	m.CreatedAt = createdAt
	return m, content, nil
}

func appendAssistantMessageTx(ctx context.Context, conn *sql.Conn, m domain.AssistantMessage, content string) error {
	res, err := conn.ExecContext(ctx,
		`UPDATE assistant_threads
		 SET updated_at=CASE WHEN updated_at < ? THEN ? ELSE updated_at END
		 WHERE id=?`, formatTime(m.CreatedAt), formatTime(m.CreatedAt), m.ThreadID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		err := conn.QueryRowContext(ctx, `SELECT 1 FROM assistant_threads WHERE id=?`, m.ThreadID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO assistant_messages (`+assistantMessageCols+`) VALUES (?,?,?,?,?,?,?)`,
		m.ID, m.ThreadID, m.Role, content, m.ContextJSON, m.UsageRecordID, formatTime(m.CreatedAt)); err != nil {
		return mapConstraintErr(err)
	}
	return nil
}

func (s *Store) AppendAssistantMessage(ctx context.Context, m domain.AssistantMessage) error {
	m, content, err := s.prepareAssistantMessage(m)
	if err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		return appendAssistantMessageTx(ctx, conn, m, content)
	})
}

// AssistantReplyExists reports whether the assistant_reply event for a request
// message is already durable. It is a bounded lookup, not an event scan.
func (s *Store) AssistantReplyExists(ctx context.Context, threadID, requestMessageID string) (bool, error) {
	threadID = strings.TrimSpace(threadID)
	requestMessageID = strings.TrimSpace(requestMessageID)
	if threadID == "" || requestMessageID == "" {
		return false, fmt.Errorf("assistant reply lookup requires thread_id and request_message_id")
	}
	return assistantReplyExists(ctx, s.db, threadID, requestMessageID)
}

// CompleteAssistantTurn atomically appends one assistant reply, attaches the
// request's pending action proposals to it and appends the assistant_reply
// event. A duplicate delivery for a request that already has an assistant_reply
// event is a no-op (inserted=false). Any error rolls back the reply, the
// attachment and the event together.
func (s *Store) CompleteAssistantTurn(ctx context.Context, reply domain.AssistantMessage, requestMessageID string, ev domain.Event) (bool, error) {
	requestMessageID = strings.TrimSpace(requestMessageID)
	if reply.Role != domain.AssistantRoleAssistant {
		return false, fmt.Errorf("assistant completion requires an assistant message")
	}
	if requestMessageID == "" {
		return false, fmt.Errorf("assistant completion requires request_message_id")
	}
	if ev.Kind != assistantReplyEventKind || ev.ActorType != domain.EventActorAssistant {
		return false, fmt.Errorf("assistant completion requires an assistant_reply event")
	}
	if strings.TrimSpace(ev.ActorID) == "" {
		return false, fmt.Errorf("assistant completion requires a complete event")
	}
	if ev.ActorID != reply.ThreadID {
		return false, fmt.Errorf("assistant completion event actor must match the thread")
	}
	reply, content, err := s.prepareAssistantMessage(reply)
	if err != nil {
		return false, err
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	inserted := false
	err = s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		exists, err := assistantReplyExists(ctx, conn, ev.ActorID, requestMessageID)
		if err != nil {
			return err
		}
		if exists {
			return nil
		}
		if err := appendAssistantMessageTx(ctx, conn, reply, content); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE assistant_actions SET reply_message_id=?
			 WHERE thread_id=? AND request_message_id=? AND reply_message_id=''`,
			reply.ID, reply.ThreadID, requestMessageID); err != nil {
			return err
		}
		if _, err := s.AppendEventTx(ctx, conn, ev); err != nil {
			return err
		}
		inserted = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

func scanAssistantMessage(sc scanner) (domain.AssistantMessage, error) {
	var m domain.AssistantMessage
	var createdAt string
	if err := sc.Scan(&m.ID, &m.ThreadID, &m.Role, &m.ContentJSON, &m.ContextJSON,
		&m.UsageRecordID, &createdAt); err != nil {
		return m, err
	}
	m.CreatedAt = parseTime(createdAt)
	return m, nil
}

func (s *Store) GetAssistantMessage(ctx context.Context, id string) (*domain.AssistantMessage, error) {
	m, err := scanAssistantMessage(s.db.QueryRowContext(ctx,
		`SELECT `+assistantMessageCols+` FROM assistant_messages WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// ListAssistantMessages returns a chronological page and, when older messages
// remain, the cursor for the next older page.
func (s *Store) ListAssistantMessages(ctx context.Context, threadID string, limit int, before *domain.AssistantCursor) ([]domain.AssistantMessage, *domain.AssistantCursor, error) {
	limit = assistantLimit(limit, 100, 200)
	query := `SELECT ` + assistantMessageCols + ` FROM assistant_messages WHERE thread_id=?`
	args := []any{threadID}
	if before != nil {
		if before.CreatedAt.IsZero() || strings.TrimSpace(before.ID) == "" {
			return nil, nil, fmt.Errorf("%w: incomplete before cursor", domain.ErrAssistantInvalidCursor)
		}
		query += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
		stamp := formatTime(before.CreatedAt)
		args = append(args, stamp, stamp, before.ID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit+1)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	desc := []domain.AssistantMessage{}
	for rows.Next() {
		m, err := scanAssistantMessage(rows)
		if err != nil {
			return nil, nil, err
		}
		desc = append(desc, m)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var next *domain.AssistantCursor
	if len(desc) > limit {
		desc = desc[:limit]
		oldest := desc[len(desc)-1]
		next = &domain.AssistantCursor{CreatedAt: oldest.CreatedAt, ID: oldest.ID}
	}
	out := make([]domain.AssistantMessage, len(desc))
	for i := range desc {
		out[len(desc)-1-i] = desc[i]
	}
	return out, next, nil
}

func (s *Store) CountAssistantMessages(ctx context.Context, threadID string) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM assistant_messages WHERE thread_id=?`, threadID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// DeleteAssistantMessage permanently removes one message from a thread and drops
// any chat feedback row keyed on it. The delete is operator-initiated and hard
// (no soft-delete column) so the content is not retained for history or training
// export; derived chat trajectory rewards are refreshed by the caller via
// SyncChatRewards. Returns ErrNotFound when the message does not exist in the
// thread. Pending action rows that reference the message by id are left intact:
// a deleted chat line must not silently cancel a confirmation-gated proposal.
func (s *Store) DeleteAssistantMessage(ctx context.Context, threadID, messageID string) error {
	threadID = strings.TrimSpace(threadID)
	messageID = strings.TrimSpace(messageID)
	if threadID == "" || messageID == "" {
		return fmt.Errorf("assistant message delete requires thread_id and message_id")
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`DELETE FROM assistant_messages WHERE id=? AND thread_id=?`, messageID, threadID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM chat_feedback WHERE message_id=? AND source=?`, messageID, ChatSourceAssistant); err != nil {
			return err
		}
		return nil
	})
}

// DeleteAssistantThread hard-deletes an entire assistant conversation: the
// thread row (its messages cascade via the FK), every chat_feedback row for
// those messages, the thread's pending/finished action proposals, and any
// transient stream-progress row. It returns ErrNotFound when the thread does
// not exist. Like per-message delete, this is irreversible and used to purge a
// conversation the operator does not want kept for training.
func (s *Store) DeleteAssistantThread(ctx context.Context, threadID string) error {
	threadID = strings.TrimSpace(threadID)
	if threadID == "" {
		return fmt.Errorf("assistant thread delete requires thread_id")
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		// Remove feedback for this thread's messages before the messages are
		// cascaded away (chat_feedback has no FK to assistant_messages).
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM chat_feedback WHERE source=? AND message_id IN (
				SELECT id FROM assistant_messages WHERE thread_id=?)`,
			ChatSourceAssistant, threadID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM assistant_actions WHERE thread_id=?`, threadID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM assistant_stream_progress WHERE source=? AND thread_id=?`,
			ChatSourceAssistant, threadID); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx,
			`DELETE FROM assistant_threads WHERE id=?`, threadID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// --- Actions ---

func scanAssistantAction(sc scanner) (domain.AssistantAction, error) {
	var a domain.AssistantAction
	var createdAt, updatedAt, expiresAt, confirmedAt, executedAt string
	if err := sc.Scan(&a.ID, &a.ThreadID, &a.RequestMessageID, &a.ReplyMessageID, &a.ContextJSON,
		&a.ActionType, &a.TargetKey, &a.Status, &a.PayloadJSON, &a.PayloadHash, &a.SummaryJSON,
		&a.ResultJSON, &a.ErrorCode, &a.ErrorMessage, &createdAt, &updatedAt, &expiresAt,
		&confirmedAt, &a.ConfirmedBy, &executedAt); err != nil {
		return a, err
	}
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	a.ExpiresAt = parseTime(expiresAt)
	a.ConfirmedAt = parseTime(confirmedAt)
	a.ExecutedAt = parseTime(executedAt)
	return a, nil
}

func getAssistantActionQ(ctx context.Context, q queryRower, id string) (*domain.AssistantAction, error) {
	a, err := scanAssistantAction(q.QueryRowContext(ctx,
		`SELECT `+assistantActionCols+` FROM assistant_actions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) GetAssistantAction(ctx context.Context, id string) (*domain.AssistantAction, error) {
	return getAssistantActionQ(ctx, s.db, id)
}

func validateAssistantActionForCreate(a domain.AssistantAction) (domain.AssistantAction, error) {
	if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.ThreadID) == "" || strings.TrimSpace(a.RequestMessageID) == "" {
		return a, fmt.Errorf("assistant action id, thread_id and request_message_id are required")
	}
	if !domain.ValidAssistantActionType(a.ActionType) {
		return a, fmt.Errorf("unknown assistant action type %q", a.ActionType)
	}
	if strings.TrimSpace(a.TargetKey) == "" {
		return a, fmt.Errorf("assistant action target_key is required")
	}
	if a.Status == "" {
		a.Status = domain.AssistantActionPending
	}
	if a.Status != domain.AssistantActionPending {
		return a, fmt.Errorf("assistant action must be created pending")
	}
	if strings.TrimSpace(a.PayloadJSON) == "" || !json.Valid([]byte(a.PayloadJSON)) {
		return a, fmt.Errorf("assistant action payload_json must be valid JSON")
	}
	if !strings.HasPrefix(strings.TrimSpace(a.PayloadJSON), "{") {
		return a, fmt.Errorf("assistant action payload_json must be a JSON object")
	}
	// The hash is always derived from the exact stored canonical payload bytes.
	// A caller-supplied hash is accepted only when it matches; mismatch is a
	// create-time conflict, never a claim-time stale action.
	computedHash := domain.HashAssistantActionPayload([]byte(a.PayloadJSON))
	if a.PayloadHash != "" && !assistantHashEqual(a.PayloadHash, computedHash) {
		return a, fmt.Errorf("%w: payload_hash does not match payload_json", ErrConflict)
	}
	a.PayloadHash = computedHash
	summary, err := decodeAssistantSummary(a.SummaryJSON)
	if err != nil {
		return a, err
	}
	canonicalSummary, err := domain.MarshalAssistantActionSummary(summary)
	if err != nil {
		return a, err
	}
	a.SummaryJSON = string(canonicalSummary)
	contextJSON, err := domain.NormalizeAssistantContext(json.RawMessage(a.ContextJSON))
	if err != nil {
		return a, err
	}
	a.ContextJSON = string(contextJSON)
	if a.ResultJSON == "" {
		a.ResultJSON = "{}"
	}
	if !json.Valid([]byte(a.ResultJSON)) {
		return a, fmt.Errorf("assistant action result_json must be valid JSON")
	}
	return a, nil
}

func decodeAssistantSummary(raw string) (domain.AssistantActionSummary, error) {
	var summary domain.AssistantActionSummary
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !json.Valid([]byte(trimmed)) || !strings.HasPrefix(trimmed, "{") {
		return summary, fmt.Errorf("%w: summary_json must be a JSON object", domain.ErrAssistantSummaryInvalid)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&summary); err != nil {
		return summary, fmt.Errorf("%w: summary_json: %v", domain.ErrAssistantSummaryInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return summary, fmt.Errorf("%w: summary_json has trailing data", domain.ErrAssistantSummaryInvalid)
	}
	return summary, nil
}

func expireAssistantActionsTx(ctx context.Context, conn *sql.Conn, threadID string, now time.Time) error {
	nowStr := formatTime(now)
	if _, err := conn.ExecContext(ctx,
		`UPDATE assistant_actions SET status=?, updated_at=?, executed_at=?
		 WHERE thread_id=? AND status=? AND expires_at != '' AND expires_at <= ?`,
		domain.AssistantActionExpired, nowStr, nowStr, threadID, domain.AssistantActionPending, nowStr); err != nil {
		return err
	}
	cutoff := formatTime(now.Add(-assistantExecutingRecovery))
	_, err := conn.ExecContext(ctx,
		`UPDATE assistant_actions
		 SET status=?, error_code='interrupted', error_message='interrupted', updated_at=?, executed_at=?
		 WHERE thread_id=? AND status=? AND updated_at < ?`,
		domain.AssistantActionFailed, nowStr, nowStr, threadID, domain.AssistantActionExecuting, cutoff)
	return err
}

// CreateAssistantAction inserts a pending proposal. In one immediate
// transaction it first expires stale pending rows, then returns an identical
// live pending action (dedupe), then supersedes a different live action with
// the same target, and only then inserts.
func (s *Store) CreateAssistantAction(ctx context.Context, a domain.AssistantAction) (*domain.AssistantAction, bool, error) {
	a, err := validateAssistantActionForCreate(a)
	if err != nil {
		return nil, false, err
	}
	createdAt := a.CreatedAt
	if createdAt.IsZero() {
		createdAt = s.assistantNow()
	}
	maxExpiresAt := createdAt.Add(domain.AssistantActionTTL)
	expiresAt := a.ExpiresAt
	switch {
	case expiresAt.IsZero() || !expiresAt.After(createdAt):
		expiresAt = maxExpiresAt
	case expiresAt.After(maxExpiresAt):
		return nil, false, fmt.Errorf("%w: assistant action expires_at exceeds %s TTL", ErrConflict, domain.AssistantActionTTL)
	}
	a.CreatedAt = createdAt
	a.UpdatedAt = createdAt
	a.ExpiresAt = expiresAt

	var result domain.AssistantAction
	created := false
	err = s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := expireAssistantActionsTx(ctx, conn, a.ThreadID, createdAt); err != nil {
			return err
		}
		nowStr := formatTime(createdAt)
		existing, err := scanAssistantAction(conn.QueryRowContext(ctx,
			`SELECT `+assistantActionCols+` FROM assistant_actions
			 WHERE thread_id=? AND action_type=? AND payload_hash=? AND status=? AND expires_at > ?
			 ORDER BY created_at, id LIMIT 1`,
			a.ThreadID, a.ActionType, a.PayloadHash, domain.AssistantActionPending, nowStr))
		if err == nil {
			result = existing
			created = false
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE assistant_actions SET status=?, updated_at=?, executed_at=?
			 WHERE thread_id=? AND action_type=? AND target_key=? AND status=? AND expires_at > ?`,
			domain.AssistantActionSuperseded, nowStr, nowStr,
			a.ThreadID, a.ActionType, a.TargetKey, domain.AssistantActionPending, nowStr); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO assistant_actions (`+assistantActionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			a.ID, a.ThreadID, a.RequestMessageID, a.ReplyMessageID, a.ContextJSON,
			a.ActionType, a.TargetKey, a.Status, a.PayloadJSON, a.PayloadHash, a.SummaryJSON,
			a.ResultJSON, a.ErrorCode, a.ErrorMessage, formatTime(a.CreatedAt), formatTime(a.UpdatedAt),
			formatTime(a.ExpiresAt), formatTimeOrEmpty(a.ConfirmedAt), a.ConfirmedBy,
			formatTimeOrEmpty(a.ExecutedAt)); err != nil {
			return mapConstraintErr(err)
		}
		result = a
		created = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return &result, created, nil
}

func assistantHashEqual(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ClaimAssistantAction atomically validates the proposal hash and moves a live
// pending action to executing. A succeeded action is returned unchanged for
// idempotent replay. A terminal non-succeeded action returns
// ErrAssistantActionNotPending; a tampered payload/hash returns
// ErrAssistantActionStale.
func (s *Store) ClaimAssistantAction(ctx context.Context, id, payloadHash string, now time.Time) (*domain.AssistantAction, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(payloadHash) == "" {
		return nil, fmt.Errorf("%w: action id and payload hash are required", ErrAssistantActionStale)
	}
	if now.IsZero() {
		now = s.assistantNow()
	}
	nowStr := formatTime(now)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("assistant claim: acquire conn: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return nil, fmt.Errorf("assistant claim: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	current, err := getAssistantActionQ(ctx, conn, id)
	if err != nil {
		return nil, err
	}
	recomputed := domain.HashAssistantActionPayload([]byte(current.PayloadJSON))
	if !assistantHashEqual(recomputed, current.PayloadHash) || !assistantHashEqual(current.PayloadHash, payloadHash) {
		return nil, fmt.Errorf("%w: payload hash mismatch", ErrAssistantActionStale)
	}
	switch current.Status {
	case domain.AssistantActionSucceeded:
		return current, nil
	case domain.AssistantActionPending:
		if !current.ExpiresAt.IsZero() && !current.ExpiresAt.After(now) {
			if _, err := conn.ExecContext(ctx,
				`UPDATE assistant_actions SET status=?, updated_at=?, executed_at=? WHERE id=? AND status=?`,
				domain.AssistantActionExpired, nowStr, nowStr, id, domain.AssistantActionPending); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
				return nil, fmt.Errorf("assistant claim: commit expiry: %w", err)
			}
			committed = true
			return nil, fmt.Errorf("%w: %s", ErrAssistantActionExpired, id)
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE assistant_actions
			 SET status=?, confirmed_at=?, confirmed_by='operator', updated_at=?
			 WHERE id=? AND status=?`,
			domain.AssistantActionExecuting, nowStr, nowStr, id, domain.AssistantActionPending)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, fmt.Errorf("%w: %s changed during claim", ErrConflict, id)
		}
		updated, err := getAssistantActionQ(ctx, conn, id)
		if err != nil {
			return nil, err
		}
		if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
			return nil, fmt.Errorf("assistant claim: commit: %w", err)
		}
		committed = true
		return updated, nil
	default:
		return nil, fmt.Errorf("%w: %s is %s", ErrAssistantActionNotPending, id, current.Status)
	}
}

func (s *Store) FinishAssistantAction(ctx context.Context, id, status, resultJSON, errorCode, errorMessage string, now time.Time) error {
	if status != domain.AssistantActionSucceeded && status != domain.AssistantActionFailed {
		return fmt.Errorf("%w: finish status must be succeeded or failed", ErrConflict)
	}
	if resultJSON == "" {
		resultJSON = "{}"
	}
	if !json.Valid([]byte(resultJSON)) {
		return fmt.Errorf("assistant action result_json must be valid JSON")
	}
	if now.IsZero() {
		now = s.assistantNow()
	}
	nowStr := formatTime(now)
	res, err := s.db.ExecContext(ctx,
		`UPDATE assistant_actions
		 SET status=?, result_json=?, error_code=?, error_message=?, executed_at=?, updated_at=?
		 WHERE id=? AND status=?`,
		status, resultJSON, errorCode, errorMessage, nowStr, nowStr,
		id, domain.AssistantActionExecuting)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	if _, err := s.GetAssistantAction(ctx, id); errors.Is(err, ErrNotFound) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return fmt.Errorf("%w: assistant action %s is not executing", ErrConflict, id)
}

func (s *Store) RejectAssistantAction(ctx context.Context, id, reason string, now time.Time) error {
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 300 {
		return fmt.Errorf("assistant action rejection reason exceeds 300 runes")
	}
	if now.IsZero() {
		now = s.assistantNow()
	}
	nowStr := formatTime(now)
	res, err := s.db.ExecContext(ctx,
		`UPDATE assistant_actions
		 SET status=?, error_code='rejected', error_message=?, updated_at=?, executed_at=?
		 WHERE id=? AND status=?`,
		domain.AssistantActionRejected, reason, nowStr, nowStr, id, domain.AssistantActionPending)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	if _, err := s.GetAssistantAction(ctx, id); errors.Is(err, ErrNotFound) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return fmt.Errorf("%w: assistant action %s is not pending", ErrAssistantActionNotPending, id)
}

// ExpireAssistantActions expires overdue pending cards and fails executing
// cards older than five minutes so a crashed confirm cannot block the thread.
// Both transitions run in one immediate transaction.
func (s *Store) ExpireAssistantActions(ctx context.Context, threadID string, now time.Time) error {
	if now.IsZero() {
		now = s.assistantNow()
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		return expireAssistantActionsTx(ctx, conn, threadID, now)
	})
}

func (s *Store) AttachAssistantActionsToReply(ctx context.Context, threadID, requestMessageID, replyMessageID string) error {
	if strings.TrimSpace(threadID) == "" || strings.TrimSpace(requestMessageID) == "" || strings.TrimSpace(replyMessageID) == "" {
		return fmt.Errorf("assistant action reply ids are required")
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE assistant_actions SET reply_message_id=?
		 WHERE thread_id=? AND request_message_id=? AND reply_message_id=''`,
		replyMessageID, threadID, requestMessageID)
	return err
}

func (s *Store) ListAssistantActionsByThread(ctx context.Context, threadID string, statuses []string, limit int) ([]domain.AssistantAction, error) {
	limit = assistantLimit(limit, 20, 50)
	query := `SELECT ` + assistantActionCols + ` FROM assistant_actions WHERE thread_id=?`
	args := []any{threadID}
	if len(statuses) > 0 {
		seen := make(map[string]bool, len(statuses))
		placeholders := make([]string, 0, len(statuses))
		for _, status := range statuses {
			if !domain.ValidAssistantActionStatus(status) {
				return nil, fmt.Errorf("unknown assistant action status %q", status)
			}
			if seen[status] {
				continue
			}
			seen[status] = true
			placeholders = append(placeholders, "?")
			args = append(args, status)
		}
		query += ` AND status IN (` + strings.Join(placeholders, ",") + `)`
	}
	query += ` ORDER BY
		CASE status WHEN 'pending' THEN 0 WHEN 'executing' THEN 1 ELSE 2 END,
		CASE WHEN status IN ('pending','executing') THEN created_at ELSE '' END ASC,
		CASE WHEN status IN ('pending','executing') THEN id ELSE '' END ASC,
		CASE WHEN status NOT IN ('pending','executing') THEN created_at ELSE '' END DESC,
		CASE WHEN status NOT IN ('pending','executing') THEN id ELSE '' END DESC
		LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AssistantAction{}
	for rows.Next() {
		a, err := scanAssistantAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

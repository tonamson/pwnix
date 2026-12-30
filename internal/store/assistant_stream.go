package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Streaming status values for assistant_stream_progress.status.
const (
	StreamStatusActive = "streaming"
	StreamStatusDone   = "done"
	StreamStatusError  = "error"
)

// AssistantStreamProgress is the transient progressive-streaming state for one
// chat thread's current (or most recent) turn. Source is ChatSourceAssistant or
// ChatSourceSupervisor. Version increments on every upsert so pollers can detect
// changes cheaply.
type AssistantStreamProgress struct {
	Source   string
	ThreadID string
	Status   string
	Answer   string
	Thinking string
	// ToolActivity is a JSON array of tool-call names dispatched during the
	// current turn, in order, for the live activity strip. Empty is stored and
	// returned as "[]".
	ToolActivity     string
	RequestMessageID string
	Version          int64
	UpdatedAt        time.Time
}

func validStreamStatus(s string) bool {
	switch s {
	case StreamStatusActive, StreamStatusDone, StreamStatusError:
		return true
	default:
		return false
	}
}

// UpsertAssistantStreamProgress writes the current streaming snapshot for a
// thread, creating the row or overwriting the previous turn's row and bumping
// its version. source must be a valid chat source and status a valid stream
// status.
func (s *Store) UpsertAssistantStreamProgress(ctx context.Context, p AssistantStreamProgress) error {
	source := strings.TrimSpace(p.Source)
	threadID := strings.TrimSpace(p.ThreadID)
	if source == "" || threadID == "" {
		return errors.New("store: assistant stream progress requires source and thread_id")
	}
	if !validChatSource(source) {
		return errors.New("store: invalid assistant stream progress source")
	}
	if !validStreamStatus(p.Status) {
		return errors.New("store: invalid assistant stream progress status")
	}
	updatedAt := p.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	toolActivity := strings.TrimSpace(p.ToolActivity)
	if toolActivity == "" {
		toolActivity = "[]"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO assistant_stream_progress
			(source, thread_id, status, answer, thinking, tool_activity, request_message_id, version, updated_at)
		 VALUES (?,?,?,?,?,?,?,1,?)
		 ON CONFLICT(source, thread_id) DO UPDATE SET
			status=excluded.status,
			answer=excluded.answer,
			thinking=excluded.thinking,
			tool_activity=excluded.tool_activity,
			request_message_id=excluded.request_message_id,
			version=assistant_stream_progress.version+1,
			updated_at=excluded.updated_at`,
		source, threadID, p.Status, p.Answer, p.Thinking, toolActivity, strings.TrimSpace(p.RequestMessageID), formatTime(updatedAt))
	return err
}

// GetAssistantStreamProgress returns the current streaming snapshot for a
// thread. found is false when no row exists.
func (s *Store) GetAssistantStreamProgress(ctx context.Context, source, threadID string) (AssistantStreamProgress, bool, error) {
	source = strings.TrimSpace(source)
	threadID = strings.TrimSpace(threadID)
	var p AssistantStreamProgress
	if source == "" || threadID == "" {
		return p, false, errors.New("store: assistant stream progress requires source and thread_id")
	}
	var updatedAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT source, thread_id, status, answer, thinking, tool_activity, request_message_id, version, updated_at
		 FROM assistant_stream_progress WHERE source=? AND thread_id=?`,
		source, threadID).Scan(&p.Source, &p.ThreadID, &p.Status, &p.Answer, &p.Thinking, &p.ToolActivity, &p.RequestMessageID, &p.Version, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AssistantStreamProgress{}, false, nil
	}
	if err != nil {
		return AssistantStreamProgress{}, false, err
	}
	if strings.TrimSpace(p.ToolActivity) == "" {
		p.ToolActivity = "[]"
	}
	p.UpdatedAt = parseTime(updatedAt)
	return p, true, nil
}

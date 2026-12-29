package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	assistantThreadDefaultLimit  = 20
	assistantThreadMaxLimit      = 50
	assistantMessageDefaultLimit = 100
	assistantMessageMaxLimit     = 200
	assistantActionDefaultLimit  = 20
	assistantActionMaxLimit      = 50
	assistantAutoTitleRunes      = 80
)

type assistantThreadRequest struct {
	Title   string          `json:"title"`
	Context json.RawMessage `json:"context"`
}

type assistantThreadResponse struct {
	ID          string          `json:"id"`
	Title       string          `json:"title"`
	ContextJSON json.RawMessage `json:"context_json"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

func assistantThreadResponseFrom(t domain.AssistantThread) assistantThreadResponse {
	return assistantThreadResponse{
		ID:          t.ID,
		Title:       t.Title,
		ContextJSON: rawJSONOrFallback(t.ContextJSON, "{}"),
		CreatedAt:   t.CreatedAt,
		UpdatedAt:   t.UpdatedAt,
	}
}

type assistantThreadListResponse struct {
	Data       []assistantThreadResponse `json:"data"`
	NextBefore *string                   `json:"next_before"`
}

type assistantMessageResponse struct {
	ID            string          `json:"id"`
	ThreadID      string          `json:"thread_id"`
	Role          string          `json:"role"`
	ContentJSON   json.RawMessage `json:"content_json"`
	ContextJSON   json.RawMessage `json:"context_json"`
	UsageRecordID string          `json:"usage_record_id"`
	CreatedAt     time.Time       `json:"created_at"`
	// FeedbackRating is the operator rating (1, -1) or 0 when unrated.
	FeedbackRating int `json:"feedback_rating"`
}

func assistantMessageResponseFrom(m domain.AssistantMessage) assistantMessageResponse {
	return assistantMessageResponse{
		ID:            m.ID,
		ThreadID:      m.ThreadID,
		Role:          m.Role,
		ContentJSON:   rawJSONOrFallback(m.ContentJSON, "{}"),
		ContextJSON:   rawJSONOrFallback(m.ContextJSON, "{}"),
		UsageRecordID: m.UsageRecordID,
		CreatedAt:     m.CreatedAt,
	}
}

type assistantMessageListResponse struct {
	Data       []assistantMessageResponse `json:"data"`
	NextBefore *string                    `json:"next_before"`
}

type assistantActionResponse struct {
	ID               string          `json:"id"`
	ThreadID         string          `json:"thread_id"`
	RequestMessageID string          `json:"request_message_id"`
	ReplyMessageID   string          `json:"reply_message_id"`
	ActionType       string          `json:"action_type"`
	Status           string          `json:"status"`
	SummaryJSON      json.RawMessage `json:"summary_json"`
	PayloadHash      string          `json:"payload_hash"`
	ResultJSON       json.RawMessage `json:"result_json"`
	ErrorCode        string          `json:"error_code"`
	ErrorMessage     string          `json:"error_message"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
	ExpiresAt        time.Time       `json:"expires_at"`
	ConfirmedAt      time.Time       `json:"confirmed_at"`
	ExecutedAt       time.Time       `json:"executed_at"`
}

// assistantActionResponseFrom deliberately omits payload_json, target_key and
// context: the summary and hash are sufficient to review an action and the
// stored payload must never become a client-controlled execution input.
func assistantActionResponseFrom(a domain.AssistantAction) assistantActionResponse {
	return assistantActionResponse{
		ID:               a.ID,
		ThreadID:         a.ThreadID,
		RequestMessageID: a.RequestMessageID,
		ReplyMessageID:   a.ReplyMessageID,
		ActionType:       a.ActionType,
		Status:           a.Status,
		SummaryJSON:      rawJSONOrFallback(a.SummaryJSON, "{}"),
		PayloadHash:      a.PayloadHash,
		ResultJSON:       rawJSONOrFallback(a.ResultJSON, "{}"),
		ErrorCode:        a.ErrorCode,
		ErrorMessage:     a.ErrorMessage,
		CreatedAt:        a.CreatedAt,
		UpdatedAt:        a.UpdatedAt,
		ExpiresAt:        a.ExpiresAt,
		ConfirmedAt:      a.ConfirmedAt,
		ExecutedAt:       a.ExecutedAt,
	}
}

func (s *Server) listAssistantThreads(w http.ResponseWriter, r *http.Request) {
	limit, err := parseAssistantLimit(r, assistantThreadDefaultLimit, assistantThreadMaxLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	before, err := parseAssistantBefore(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	threads, next, err := s.deps.Store.ListAssistantThreads(r.Context(), limit, before)
	if err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	out := make([]assistantThreadResponse, 0, len(threads))
	for _, thread := range threads {
		out = append(out, assistantThreadResponseFrom(thread))
	}
	writeJSON(w, http.StatusOK, assistantThreadListResponse{Data: out, NextBefore: assistantCursorString(next)})
}

func (s *Server) createAssistantThread(w http.ResponseWriter, r *http.Request) {
	var req assistantThreadRequest
	// An entirely empty body is treated as {}; any other malformed or trailing
	// body is rejected by decodeJSON.
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	title, err := domain.ValidateAssistantTitle(req.Title)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	contextJSON, err := domain.NormalizeAssistantContext(req.Context)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	thread := domain.AssistantThread{
		ID:          uuid.NewString(),
		Title:       title,
		ContextJSON: string(contextJSON),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.deps.Store.CreateAssistantThread(r.Context(), thread); err != nil {
		writeAssistantStoreErr(w, err, "assistant thread not found")
		return
	}
	writeJSON(w, http.StatusCreated, assistantThreadResponseFrom(thread))
}

func (s *Server) getAssistantThread(w http.ResponseWriter, r *http.Request) {
	thread, err := s.deps.Store.GetAssistantThread(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	writeJSON(w, http.StatusOK, assistantThreadResponseFrom(*thread))
}

func (s *Server) listAssistantMessages(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetAssistantThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	limit, err := parseAssistantLimit(r, assistantMessageDefaultLimit, assistantMessageMaxLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	before, err := parseAssistantBefore(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	messages, next, err := s.deps.Store.ListAssistantMessages(r.Context(), threadID, limit, before)
	if err != nil {
		writeAssistantStoreErr(w, err, "assistant thread not found")
		return
	}
	ratings := s.chatFeedbackRatings(r.Context(), store.ChatSourceAssistant, threadID)
	out := make([]assistantMessageResponse, 0, len(messages))
	for _, message := range messages {
		resp := assistantMessageResponseFrom(message)
		resp.FeedbackRating = ratings[message.ID]
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, assistantMessageListResponse{Data: out, NextBefore: assistantCursorString(next)})
}

type postAssistantMessageRequest struct {
	Images  []string        `json:"images,omitempty"`
	Text    string          `json:"text"`
	Context json.RawMessage `json:"context"`
}

type postAssistantMessageResponse struct {
	Message assistantMessageResponse `json:"message"`
	JobID   string                   `json:"job_id"`
}

func (s *Server) postAssistantMessage(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	var req postAssistantMessageRequest
	if err := decodeJSON(w, r, &req); err != nil {
		msg := err.Error()
		if errors.Is(err, io.EOF) {
			msg = "request body is required"
		}
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	if err := validateAssistantImages(req.Images); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	text, err := domain.ValidateAssistantText(req.Text)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	contextJSON, err := domain.NormalizeAssistantContext(req.Context)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	thread, err := s.deps.Store.GetAssistantThread(r.Context(), threadID)
	if err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	// The engine is required because the turn is asynchronous. Fail closed
	// before persisting so a 503 never leaves an orphan operator message.
	if !s.requireEngine(w) {
		return
	}
	content, err := json.Marshal(domain.AssistantOperatorContent{Text: text, Images: req.Images})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to encode message content")
		return
	}
	now := s.deps.Now().UTC()
	msg := domain.AssistantMessage{
		ID:          uuid.NewString(),
		ThreadID:    threadID,
		Role:        domain.AssistantRoleOperator,
		ContentJSON: string(content),
		ContextJSON: string(contextJSON),
		CreatedAt:   now,
	}
	// Count before appending so only the first operator message in an
	// untitled thread sets the title.
	messageCount, countErr := s.deps.Store.CountAssistantMessages(r.Context(), threadID)
	if err := s.deps.Store.AppendAssistantMessage(r.Context(), msg); err != nil {
		writeAssistantStoreErr(w, err, "assistant thread not found")
		return
	}
	if countErr == nil && messageCount == 0 && strings.TrimSpace(thread.Title) == "" {
		s.setAssistantThreadTitle(r.Context(), thread.ID, text, now)
	}
	s.recordAssistantMessageEvent(r.Context(), msg, contextJSON)
	jobID, err := s.deps.Engine.EnqueueAssistantTurn(r.Context(), threadID, msg.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusAccepted, postAssistantMessageResponse{
		Message: assistantMessageResponseFrom(msg),
		JobID:   jobID,
	})
}

// deleteAssistantMessage permanently removes one message from a thread at the
// operator's request. The thread and the message-belongs-to-thread checks run
// first so a cross-thread id cannot delete another conversation's message. The
// delete is hard (not retained for history/training); chat rewards are resynced
// so a deleted message's feedback no longer contributes to the trajectory.
func (s *Server) deleteAssistantMessage(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	messageID := chi.URLParam(r, "messageId")
	if _, err := s.deps.Store.GetAssistantThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	msg, err := s.deps.Store.GetAssistantMessage(r.Context(), messageID)
	if err != nil {
		writeStoreErr(w, err, "message not found")
		return
	}
	if msg.ThreadID != threadID {
		writeError(w, http.StatusNotFound, "not_found", "message not found")
		return
	}
	if err := s.deps.Store.DeleteAssistantMessage(r.Context(), threadID, messageID); err != nil {
		writeStoreErr(w, err, "message not found")
		return
	}
	s.recordAssistantMessageDeleteEvent(r.Context(), threadID, messageID, msg.Role)
	s.syncChatRewards(r.Context(), threadID)
	w.WriteHeader(http.StatusNoContent)
}

// recordAssistantMessageDeleteEvent appends an audit event carrying IDs and role
// only; message content never reaches the audit log. Best-effort.
func (s *Server) recordAssistantMessageDeleteEvent(ctx context.Context, threadID, messageID, role string) {
	s.recordOperatorAuditEventContext(ctx, "assistant_message_deleted", map[string]any{
		"thread_id":  threadID,
		"message_id": messageID,
		"role":       role,
	}, s.deps.Now().UTC())
}

// deleteAssistantThread hard-deletes an entire conversation (thread + messages +
// feedback + actions + stream progress). Irreversible; used to purge a chat the
// operator does not want kept.
func (s *Server) deleteAssistantThread(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetAssistantThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	if err := s.deps.Store.DeleteAssistantThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	s.recordOperatorAuditEventContext(r.Context(), "assistant_thread_deleted", map[string]any{
		"thread_id": threadID,
	}, s.deps.Now().UTC())
	s.syncChatRewards(r.Context(), threadID)
	w.WriteHeader(http.StatusNoContent)
}

// setAssistantThreadTitle derives the first title from operator text. The
// update is best-effort: the message is already durable and the turn still
// enqueues when the title cannot be updated.
func (s *Server) setAssistantThreadTitle(ctx context.Context, threadID, text string, ts time.Time) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return
	}
	title := strings.Join(fields, " ")
	runes := []rune(title)
	if len(runes) > assistantAutoTitleRunes {
		title = string(runes[:assistantAutoTitleRunes])
	}
	if _, err := domain.ValidateAssistantTitle(title); err != nil {
		return
	}
	_ = s.deps.Store.UpdateAssistantThreadTitle(ctx, threadID, title, ts)
}

// recordAssistantMessageEvent appends an assistant_message event carrying IDs,
// role, context key names and text length only. Message text never reaches the
// audit event log. Best-effort: the message is already durable.
func (s *Server) recordAssistantMessageEvent(ctx context.Context, msg domain.AssistantMessage, contextJSON json.RawMessage) {
	keys := assistantContextKeys(contextJSON)
	s.recordOperatorAuditEventContext(ctx, "assistant_message", map[string]any{
		"thread_id":    msg.ThreadID,
		"message_id":   msg.ID,
		"role":         msg.Role,
		"context_keys": keys,
		"text_length":  assistantContentTextLength(msg.ContentJSON),
	}, msg.CreatedAt)
}

func assistantContextKeys(raw json.RawMessage) []string {
	var values map[string]string
	if err := json.Unmarshal(raw, &values); err != nil || len(values) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func assistantContentTextLength(contentJSON string) int {
	var content struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(contentJSON), &content); err != nil {
		return 0
	}
	return utf8.RuneCountInString(content.Text)
}

func (s *Server) assistantThreadEvents(w http.ResponseWriter, r *http.Request) {
	afterSeq, err := parseAfterSeq(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetAssistantThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	s.streamEvents(w, r, func(ev domain.Event) bool {
		return eventThreadID(ev) == threadID
	}, func(ctx context.Context, after int64, limit int) ([]domain.Event, error) {
		return s.deps.Store.ListEvents(ctx, nil, after, limit)
	}, afterSeq)
}

func (s *Server) listAssistantActions(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetAssistantThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	limit, err := parseAssistantLimit(r, assistantActionDefaultLimit, assistantActionMaxLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	statuses, err := parseAssistantActionStatuses(r.URL.Query().Get("status"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	// Expire overdue cards before listing so the UI never shows a stale
	// pending action after its TTL.
	if err := s.deps.Store.ExpireAssistantActions(r.Context(), threadID, s.deps.Now().UTC()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.syncChatRewards(r.Context(), threadID)
	actions, err := s.deps.Store.ListAssistantActionsByThread(r.Context(), threadID, statuses, limit)
	if err != nil {
		writeAssistantStoreErr(w, err, "assistant thread not found")
		return
	}
	out := make([]assistantActionResponse, 0, len(actions))
	for _, action := range actions {
		out = append(out, assistantActionResponseFrom(action))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func parseAssistantLimit(r *http.Request, def, max int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return def, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 {
		return 0, errors.New("limit must be a positive integer")
	}
	if limit > max {
		limit = max
	}
	return limit, nil
}

func parseAssistantBefore(r *http.Request) (*domain.AssistantCursor, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("before"))
	if raw == "" {
		return nil, nil
	}
	cursor, err := domain.ParseAssistantCursor(raw)
	if err != nil {
		return nil, err
	}
	return &cursor, nil
}

func assistantCursorString(cursor *domain.AssistantCursor) *string {
	if cursor == nil {
		return nil
	}
	encoded := cursor.Encode()
	if encoded == "" {
		return nil
	}
	return &encoded
}

func parseAssistantActionStatuses(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		status := strings.TrimSpace(part)
		if status == "" {
			continue
		}
		if !domain.ValidAssistantActionStatus(status) {
			return nil, fmt.Errorf("unknown assistant action status %q", status)
		}
		if seen[status] {
			continue
		}
		seen[status] = true
		out = append(out, status)
	}
	return out, nil
}

// writeAssistantStoreErr maps assistant domain validation errors to 400 with
// the bounded domain message; all other errors keep the standard mapping.
func writeAssistantStoreErr(w http.ResponseWriter, err error, notFoundMsg string) {
	switch {
	case errors.Is(err, domain.ErrAssistantInvalidContext),
		errors.Is(err, domain.ErrAssistantInvalidTitle),
		errors.Is(err, domain.ErrAssistantInvalidText),
		errors.Is(err, domain.ErrAssistantInvalidCursor):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	default:
		writeStoreErr(w, err, notFoundMsg)
	}
}

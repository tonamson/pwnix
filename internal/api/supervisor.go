package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type supervisorThreadResponse struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	Title        string    `json:"title"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func supervisorThreadResponseFrom(t domain.SupervisorThread) supervisorThreadResponse {
	return supervisorThreadResponse{
		ID:           t.ID,
		EngagementID: t.EngagementID,
		Title:        t.Title,
		CreatedAt:    t.CreatedAt,
		UpdatedAt:    t.UpdatedAt,
	}
}

type supervisorMessageResponse struct {
	ID            string          `json:"id"`
	ThreadID      string          `json:"thread_id"`
	Role          string          `json:"role"`
	ContentJSON   json.RawMessage `json:"content_json"`
	AgentRunID    string          `json:"agent_run_id"`
	UsageRecordID string          `json:"usage_record_id"`
	CreatedAt     time.Time       `json:"created_at"`
	// FeedbackRating is the operator rating (1, -1) or 0 when unrated.
	FeedbackRating int `json:"feedback_rating"`
}

func supervisorMessageResponseFrom(m domain.SupervisorMessage) supervisorMessageResponse {
	return supervisorMessageResponse{
		ID:            m.ID,
		ThreadID:      m.ThreadID,
		Role:          m.Role,
		ContentJSON:   rawJSONOrFallback(m.ContentJSON, "{}"),
		AgentRunID:    m.AgentRunID,
		UsageRecordID: m.UsageRecordID,
		CreatedAt:     m.CreatedAt,
	}
}

type createSupervisorThreadRequest struct {
	Title string `json:"title"`
}

type createSupervisorThreadBodyRequest struct {
	EngagementID string `json:"engagement_id"`
	Title        string `json:"title"`
}

// createSupervisorThread creates a thread via the engagement-scoped route
// POST /api/v1/engagements/{id}/threads. The body (title) is optional.
func (s *Server) createSupervisorThread(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req createSupervisorThreadRequest
	// The body is optional; an empty body creates an untitled thread.
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.createSupervisorThreadRecord(w, r, engagementID, req.Title)
}

// createSupervisorThreadFromBody creates a thread via
// POST /api/v1/supervisor/threads with body {engagement_id, title?}.
func (s *Server) createSupervisorThreadFromBody(w http.ResponseWriter, r *http.Request) {
	var req createSupervisorThreadBodyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		msg := err.Error()
		if errors.Is(err, io.EOF) {
			msg = "request body is required"
		}
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	s.createSupervisorThreadRecord(w, r, engagementID, req.Title)
}

// createSupervisorThreadRecord persists a new supervisor thread for an already
// validated engagement and writes 201 with the thread JSON.
func (s *Server) createSupervisorThreadRecord(w http.ResponseWriter, r *http.Request, engagementID, title string) {
	now := s.deps.Now().UTC()
	thread := domain.SupervisorThread{
		ID:           uuid.NewString(),
		EngagementID: engagementID,
		Title:        strings.TrimSpace(title),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.deps.Store.CreateSupervisorThread(r.Context(), thread); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, supervisorThreadResponseFrom(thread))
}

func (s *Server) listSupervisorThreads(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	threads, err := s.deps.Store.ListSupervisorThreadsByEngagement(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	out := make([]supervisorThreadResponse, 0, len(threads))
	for _, t := range threads {
		out = append(out, supervisorThreadResponseFrom(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

// getEngagementAssistantThread returns the global "Pwnix AI" assistant thread
// bound to this engagement, i.e. the conversation that created it, or 404 when
// the engagement was not created from an assistant thread. It lets Supervisor
// Chat surface that originating conversation instead of appearing empty.
func (s *Server) getEngagementAssistantThread(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	thread, err := s.deps.Store.GetAssistantThreadByEngagement(r.Context(), engagementID)
	// Most engagements were not created from an assistant thread: that is an
	// empty result, not an error the browser should log.
	if errors.Is(err, store.ErrNotFound) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"thread_id": thread.ID,
		"title":     thread.Title,
	})
}

func (s *Server) listSupervisorMessages(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetSupervisorThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "supervisor thread not found")
		return
	}
	messages, err := s.deps.Store.ListSupervisorMessages(r.Context(), threadID, 200)
	if err != nil {
		writeStoreErr(w, err, "supervisor thread not found")
		return
	}
	ratings := s.chatFeedbackRatings(r.Context(), store.ChatSourceSupervisor, threadID)
	out := make([]supervisorMessageResponse, 0, len(messages))
	for _, m := range messages {
		resp := supervisorMessageResponseFrom(m)
		resp.FeedbackRating = ratings[m.ID]
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type postSupervisorMessageRequest struct {
	Content json.RawMessage `json:"content"`
}

// parseSupervisorMessageText accepts content as a JSON string or as a JSON
// object {"text":"..."} and returns the trimmed non-empty text.
func parseSupervisorMessageText(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", errors.New("content is required")
	}
	var text string
	switch {
	case strings.HasPrefix(trimmed, `"`):
		if err := json.Unmarshal(raw, &text); err != nil {
			return "", errors.New("content must be a JSON string or an object with a text field")
		}
	case strings.HasPrefix(trimmed, "{"):
		var obj struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			return "", errors.New("content must be a JSON string or an object with a text field")
		}
		text = obj.Text
	default:
		return "", errors.New("content must be a JSON string or an object with a text field")
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return "", errors.New("content text is required")
	}
	return text, nil
}

type postSupervisorMessageResponse struct {
	Message supervisorMessageResponse `json:"message"`
	JobID   string                    `json:"job_id"`
}

func (s *Server) postSupervisorMessage(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	var req postSupervisorMessageRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	text, err := parseSupervisorMessageText(req.Content)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	thread, err := s.deps.Store.GetSupervisorThread(r.Context(), threadID)
	if err != nil {
		writeStoreErr(w, err, "supervisor thread not found")
		return
	}
	if !s.requireEngine(w) {
		return
	}
	// A draft engagement becomes a campaign on its first message. Others get no
	// row here: it would move them off the direct run path (draft_campaign).
	eng, err := s.deps.Store.GetEngagement(r.Context(), thread.EngagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if eng.Status == domain.EngagementDraft {
		if _, err := s.ensureCampaignState(r.Context(), eng.ID); err != nil {
			s.writeCampaignErr(w, err)
			return
		}
	}
	content, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to encode message content")
		return
	}
	msg := domain.SupervisorMessage{
		ID:          uuid.NewString(),
		ThreadID:    threadID,
		Role:        domain.SupervisorRoleOperator,
		ContentJSON: string(content),
		CreatedAt:   s.deps.Now().UTC(),
	}
	if err := s.deps.Store.AppendSupervisorMessage(r.Context(), msg); err != nil {
		writeStoreErr(w, err, "supervisor thread not found")
		return
	}
	s.recordSupervisorMessageEvent(r, msg)
	jobID, err := s.deps.Engine.EnqueueSupervisorTurn(r.Context(), threadID, msg.ID)
	if err != nil {
		writeStoreErr(w, err, "supervisor thread not found")
		return
	}
	writeJSON(w, http.StatusAccepted, postSupervisorMessageResponse{
		Message: supervisorMessageResponseFrom(msg),
		JobID:   jobID,
	})
}

// recordSupervisorMessageEvent appends a supervisor_message event carrying
// the thread/message ids so thread SSE consumers observe operator messages.
// Best-effort: the message is already durable and the turn still enqueues.
func (s *Server) recordSupervisorMessageEvent(r *http.Request, msg domain.SupervisorMessage) {
	payload, err := json.Marshal(map[string]string{
		"thread_id":  msg.ThreadID,
		"message_id": msg.ID,
		"role":       msg.Role,
	})
	if err != nil {
		return
	}
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		Ts:          msg.CreatedAt,
		Kind:        "supervisor_message",
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(payload),
	})
}

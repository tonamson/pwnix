package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/store"
)

// streamProgressPayload is the JSON a stream SSE event carries: the accumulated
// answer and thinking so far, the turn status, and a monotonic version so the
// client can ignore stale/duplicate frames.
type streamProgressPayload struct {
	Status           string `json:"status"`
	Answer           string `json:"answer"`
	Thinking         string `json:"thinking"`
	RequestMessageID string `json:"request_message_id"`
	Version          int64  `json:"version"`
}

// streamProgress writes a text/event-stream response that polls the
// assistant_stream_progress row for one thread and emits a frame whenever its
// version changes, until the request context is cancelled. The caller validates
// the thread before streaming begins.
func (s *Server) streamProgress(w http.ResponseWriter, r *http.Request, source, threadID string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal_error", "streaming is not supported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ctx := r.Context()
	poll := time.NewTicker(ssePollInterval)
	defer poll.Stop()
	heartbeat := time.NewTicker(sseHeartbeatInterval)
	defer heartbeat.Stop()

	var lastVersion int64 = -1
	emit := func() bool {
		progress, found, err := s.deps.Store.GetAssistantStreamProgress(ctx, source, threadID)
		if err != nil {
			return false
		}
		if !found || progress.Version == lastVersion {
			return true
		}
		lastVersion = progress.Version
		payload := streamProgressPayload{
			Status:           progress.Status,
			Answer:           progress.Answer,
			Thinking:         progress.Thinking,
			RequestMessageID: progress.RequestMessageID,
			Version:          progress.Version,
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", progress.Version, data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	// Emit the current snapshot immediately so a reconnecting client (e.g. after
	// a reload mid-turn) sees the in-progress answer/thinking without waiting.
	if ctx.Err() != nil || !emit() {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-poll.C:
			if !emit() {
				return
			}
		}
	}
}

// assistantThreadStream streams progressive answer/thinking tokens for the
// global assistant thread's current turn.
func (s *Server) assistantThreadStream(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetAssistantThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "assistant thread not found")
		return
	}
	s.streamProgress(w, r, store.ChatSourceAssistant, threadID)
}

// supervisorThreadStream streams progressive answer/thinking tokens for the
// supervisor (campaign) thread's current turn.
func (s *Server) supervisorThreadStream(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetSupervisorThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "supervisor thread not found")
		return
	}
	s.streamProgress(w, r, store.ChatSourceSupervisor, threadID)
}

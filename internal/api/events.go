package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"rtresearch/internal/domain"
)

const (
	ssePollInterval      = 250 * time.Millisecond
	sseHeartbeatInterval = 15 * time.Second
	sseEventBatchLimit   = 200
)

// parseAfterSeq resolves the SSE resume cursor: the Last-Event-ID header takes
// precedence over the ?after_seq= query parameter. Both must be non-negative
// integers (event sequence numbers).
func parseAfterSeq(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	source := "Last-Event-ID"
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("after_seq"))
		source = "after_seq"
	}
	if raw == "" {
		return 0, nil
	}
	seq, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seq < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer event sequence", source)
	}
	return seq, nil
}

func writeSSEEvent(w io.Writer, ev domain.Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.Seq, data)
	return err
}

type eventFilter func(domain.Event) bool

type eventSource func(ctx context.Context, afterSeq int64, limit int) ([]domain.Event, error)

// streamEvents writes a text/event-stream response that polls the event log
// until the request context is cancelled. Each emitted event is formatted as
// `id: <seq>` / `data: <event JSON>` and flushed immediately; a `: ping`
// comment is sent every 15s as a heartbeat. The caller is responsible for
// resource validation before streaming begins.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request, keep eventFilter, list eventSource, afterSeq int64) {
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

	for {
		if ctx.Err() != nil {
			return
		}
		events, err := list(ctx, afterSeq, sseEventBatchLimit)
		if err != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		for _, ev := range events {
			if ev.Seq > afterSeq {
				afterSeq = ev.Seq
			}
			if keep != nil && !keep(ev) {
				continue
			}
			if err := writeSSEEvent(w, ev); err != nil {
				return
			}
			flusher.Flush()
		}
		if len(events) > 0 {
			// Drain immediately until caught up rather than waiting a poll tick;
			// the context check above bounds cancellation latency between batches.
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-poll.C:
		}
	}
}

// runEvents streams hash-chained events belonging to the run.
func (s *Server) runEvents(w http.ResponseWriter, r *http.Request) {
	afterSeq, err := parseAfterSeq(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	runID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetRun(r.Context(), runID); err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	runIDCopy := runID
	s.streamEvents(w, r, nil, func(ctx context.Context, after int64, limit int) ([]domain.Event, error) {
		return s.deps.Store.ListEvents(ctx, &runIDCopy, after, limit)
	}, afterSeq)
}

// eventThreadID extracts the top-level "thread_id" field from an event payload.
func eventThreadID(ev domain.Event) string {
	var payload struct {
		ThreadID string `json:"thread_id"`
	}
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &payload); err != nil {
		return ""
	}
	return payload.ThreadID
}

// supervisorThreadEvents streams events whose payload references the thread
// (for example supervisor_reply events appended by the engine), filtered from
// the global event log so reconnects use the same sequence cursor.
func (s *Server) supervisorThreadEvents(w http.ResponseWriter, r *http.Request) {
	afterSeq, err := parseAfterSeq(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	threadID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetSupervisorThread(r.Context(), threadID); err != nil {
		writeStoreErr(w, err, "supervisor thread not found")
		return
	}
	s.streamEvents(w, r, func(ev domain.Event) bool {
		return eventThreadID(ev) == threadID
	}, func(ctx context.Context, after int64, limit int) ([]domain.Event, error) {
		return s.deps.Store.ListEvents(ctx, nil, after, limit)
	}, afterSeq)
}

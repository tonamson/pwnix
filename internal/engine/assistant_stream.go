package engine

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/store"
)

// maxStreamToolActivity bounds how many tool-call names are retained for the
// live activity strip so a long turn cannot grow the transient row unboundedly.
const maxStreamToolActivity = 50

const (
	// streamFlushInterval bounds how often the accumulating answer/thinking is
	// written to the DB during a turn (the API polls at ~250ms).
	streamFlushInterval = 200 * time.Millisecond
	// streamFlushTimeout bounds a single progress upsert.
	streamFlushTimeout = 5 * time.Second
)

// streamProgressWriter accumulates progressive answer/thinking deltas for one
// chat turn and periodically persists a snapshot to assistant_stream_progress so
// the API process can stream tokens to the client. Writes are throttled and run
// on a detached context so a cancelled turn still flushes its final state.
type streamProgressWriter struct {
	store            *store.Store
	now              func() time.Time
	source           string
	threadID         string
	requestMessageID string

	mu           sync.Mutex
	answer       strings.Builder
	thinking     strings.Builder
	toolActivity []string
	dirty        bool

	stop chan struct{}
	done chan struct{}
}

// newStreamProgressWriter returns a writer, or nil when the store is not
// configured (streaming becomes a no-op).
func newStreamProgressWriter(st *store.Store, now func() time.Time, source, threadID, requestMessageID string) *streamProgressWriter {
	if st == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &streamProgressWriter{
		store:            st,
		now:              now,
		source:           source,
		threadID:         threadID,
		requestMessageID: requestMessageID,
	}
}

// sink returns the agents.StreamSink that feeds this writer, or nil.
func (w *streamProgressWriter) sink() agents.StreamSink {
	if w == nil {
		return nil
	}
	return func(kind, text string) {
		if text == "" {
			return
		}
		w.mu.Lock()
		switch kind {
		case agents.StreamKindAnswer:
			w.answer.WriteString(text)
		case agents.StreamKindThinking:
			w.thinking.WriteString(text)
		case agents.StreamKindToolCall:
			if len(w.toolActivity) < maxStreamToolActivity {
				w.toolActivity = append(w.toolActivity, text)
			}
		default:
			w.mu.Unlock()
			return
		}
		w.dirty = true
		w.mu.Unlock()
	}
}

// start writes the initial "streaming" row and launches the background flusher.
func (w *streamProgressWriter) start(ctx context.Context) {
	if w == nil {
		return
	}
	w.upsert(store.StreamStatusActive)
	w.stop = make(chan struct{})
	w.done = make(chan struct{})
	go w.loop()
}

func (w *streamProgressWriter) loop() {
	defer close(w.done)
	ticker := time.NewTicker(streamFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-ticker.C:
			w.flushIfDirty()
		}
	}
}

func (w *streamProgressWriter) flushIfDirty() {
	w.mu.Lock()
	if !w.dirty {
		w.mu.Unlock()
		return
	}
	snap := store.AssistantStreamProgress{
		Source:           w.source,
		ThreadID:         w.threadID,
		Status:           store.StreamStatusActive,
		Answer:           w.answer.String(),
		Thinking:         w.thinking.String(),
		ToolActivity:     w.toolActivityJSON(),
		RequestMessageID: w.requestMessageID,
	}
	w.dirty = false
	w.mu.Unlock()
	w.write(snap)
}

func (w *streamProgressWriter) upsert(status string) {
	w.mu.Lock()
	snap := store.AssistantStreamProgress{
		Source:           w.source,
		ThreadID:         w.threadID,
		Status:           status,
		Answer:           w.answer.String(),
		Thinking:         w.thinking.String(),
		ToolActivity:     w.toolActivityJSON(),
		RequestMessageID: w.requestMessageID,
	}
	w.dirty = false
	w.mu.Unlock()
	w.write(snap)
}

// finish stops the flusher and writes the final snapshot. On success the
// canonical final answer/thinking (from the persisted reply) replace the
// streamed buffers so the row matches the saved message exactly.
func (w *streamProgressWriter) finish(status, finalAnswer, finalThinking string) {
	if w == nil {
		return
	}
	if w.stop != nil {
		close(w.stop)
		<-w.done
		w.stop = nil
	}
	w.mu.Lock()
	if finalAnswer != "" {
		w.answer.Reset()
		w.answer.WriteString(finalAnswer)
	}
	if finalThinking != "" {
		w.thinking.Reset()
		w.thinking.WriteString(finalThinking)
	}
	snap := store.AssistantStreamProgress{
		Source:           w.source,
		ThreadID:         w.threadID,
		Status:           status,
		Answer:           w.answer.String(),
		Thinking:         w.thinking.String(),
		ToolActivity:     w.toolActivityJSON(),
		RequestMessageID: w.requestMessageID,
	}
	w.dirty = false
	w.mu.Unlock()
	w.write(snap)
}

// toolActivityJSON marshals the accumulated tool-call names to a JSON array.
// The caller must hold w.mu. Returns "[]" when empty or on any marshal error.
func (w *streamProgressWriter) toolActivityJSON() string {
	if len(w.toolActivity) == 0 {
		return "[]"
	}
	b, err := json.Marshal(w.toolActivity)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func (w *streamProgressWriter) write(snap store.AssistantStreamProgress) {
	snap.UpdatedAt = w.now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), streamFlushTimeout)
	defer cancel()
	// Best-effort: streaming transport never affects the turn result.
	_ = w.store.UpsertAssistantStreamProgress(ctx, snap)
}

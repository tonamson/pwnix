package engine

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/store"
)

func TestStreamProgressWriterToolActivity(t *testing.T) {
	w := &streamProgressWriter{source: store.ChatSourceAssistant, threadID: "t"}
	sink := w.sink()

	sink(agents.StreamKindToolCall, "propose_create_engagement")
	sink(agents.StreamKindAnswer, "hi")    // not tool activity
	sink(agents.StreamKindThinking, "hmm") // not tool activity
	sink(agents.StreamKindToolCall, "")    // empty ignored
	sink(agents.StreamKindToolCall, "propose_add_scope_rule")

	w.mu.Lock()
	got := w.toolActivityJSON()
	answer := w.answer.String()
	thinking := w.thinking.String()
	w.mu.Unlock()

	require.Equal(t, `["propose_create_engagement","propose_add_scope_rule"]`, got)
	require.Equal(t, "hi", answer)
	require.Equal(t, "hmm", thinking)
}

func TestStreamProgressWriterToolActivityCap(t *testing.T) {
	w := &streamProgressWriter{source: store.ChatSourceSupervisor, threadID: "t"}
	sink := w.sink()
	for i := 0; i < maxStreamToolActivity+25; i++ {
		sink(agents.StreamKindToolCall, fmt.Sprintf("tool_%d", i))
	}
	w.mu.Lock()
	n := len(w.toolActivity)
	w.mu.Unlock()
	require.Equal(t, maxStreamToolActivity, n, "tool activity must be capped")
}

func TestStreamProgressWriterToolActivityEmpty(t *testing.T) {
	w := &streamProgressWriter{source: store.ChatSourceAssistant, threadID: "t"}
	w.mu.Lock()
	got := w.toolActivityJSON()
	w.mu.Unlock()
	require.Equal(t, "[]", got)
}

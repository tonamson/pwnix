package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssistantStreamProgressRoundTrip(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	_, found, err := st.GetAssistantStreamProgress(ctx, ChatSourceAssistant, "thread-1")
	require.NoError(t, err)
	assert.False(t, found)

	require.NoError(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{
		Source:           ChatSourceAssistant,
		ThreadID:         "thread-1",
		Status:           StreamStatusActive,
		Answer:           "Hel",
		Thinking:         "thinking",
		RequestMessageID: "msg-1",
	}))

	got, found, err := st.GetAssistantStreamProgress(ctx, ChatSourceAssistant, "thread-1")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "Hel", got.Answer)
	assert.Equal(t, "thinking", got.Thinking)
	assert.Equal(t, StreamStatusActive, got.Status)
	assert.Equal(t, "msg-1", got.RequestMessageID)
	assert.Equal(t, int64(1), got.Version)

	// Upsert overwrites and bumps the version.
	require.NoError(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{
		Source:           ChatSourceAssistant,
		ThreadID:         "thread-1",
		Status:           StreamStatusDone,
		Answer:           "Hello",
		Thinking:         "thinking more",
		RequestMessageID: "msg-1",
	}))
	got, found, err = st.GetAssistantStreamProgress(ctx, ChatSourceAssistant, "thread-1")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "Hello", got.Answer)
	assert.Equal(t, StreamStatusDone, got.Status)
	assert.Equal(t, int64(2), got.Version)

	// Distinct source keeps its own row.
	require.NoError(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{
		Source:   ChatSourceSupervisor,
		ThreadID: "thread-1",
		Status:   StreamStatusActive,
		Answer:   "sup",
	}))
	sup, found, err := st.GetAssistantStreamProgress(ctx, ChatSourceSupervisor, "thread-1")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "sup", sup.Answer)
	assert.Equal(t, int64(1), sup.Version)
}

func TestAssistantStreamProgressToolActivity(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	// Empty tool activity stores/returns as "[]".
	require.NoError(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{
		Source:   ChatSourceAssistant,
		ThreadID: "thread-ta",
		Status:   StreamStatusActive,
		Answer:   "x",
	}))
	got, found, err := st.GetAssistantStreamProgress(ctx, ChatSourceAssistant, "thread-ta")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "[]", got.ToolActivity)

	// A JSON array of tool names round-trips and overwrites.
	require.NoError(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{
		Source:       ChatSourceAssistant,
		ThreadID:     "thread-ta",
		Status:       StreamStatusActive,
		Answer:       "x",
		ToolActivity: `["propose_create_engagement","propose_add_scope_rule"]`,
	}))
	got, found, err = st.GetAssistantStreamProgress(ctx, ChatSourceAssistant, "thread-ta")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, `["propose_create_engagement","propose_add_scope_rule"]`, got.ToolActivity)
}

func TestAssistantStreamProgressValidation(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	assert.Error(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{Source: "", ThreadID: "t", Status: StreamStatusActive}))
	assert.Error(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{Source: "bogus", ThreadID: "t", Status: StreamStatusActive}))
	assert.Error(t, st.UpsertAssistantStreamProgress(ctx, AssistantStreamProgress{Source: ChatSourceAssistant, ThreadID: "t", Status: "bogus"}))
}

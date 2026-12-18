package providers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

func newSSETestServer(t *testing.T, fixture string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOpenAIChatEmitsReasoningDeltas(t *testing.T) {
	fixture := strings.Join([]string{
		`data: {"choices":[{"delta":{"reasoning_content":"think1"}}]}`,
		``,
		`data: {"choices":[{"delta":{"content":"hello"}}]}`,
		``,
		`data: {"choices":[{"delta":{"reasoning":"think2"}}]}`,
		``,
		`data: [DONE]`,
	}, "\n") + "\n\n"
	srv := newSSETestServer(t, fixture)

	ch, err := NewOpenAIChatAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-chat"},
		Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)

	var reasoning, text strings.Builder
	var order []string
	doneCount := 0
	for _, ev := range collectEvents(ch) {
		switch ev.Type {
		case EventReasoningDelta:
			reasoning.WriteString(ev.Text)
			order = append(order, "reasoning:"+ev.Text)
		case EventTextDelta:
			text.WriteString(ev.Text)
			order = append(order, "text:"+ev.Text)
		case EventDone:
			doneCount++
		case EventError:
			t.Fatalf("unexpected error event: %s", ev.Error)
		}
	}
	require.Equal(t, "think1think2", reasoning.String())
	require.Equal(t, "hello", text.String())
	require.Equal(t, []string{"reasoning:think1", "text:hello", "reasoning:think2"}, order)
	require.Equal(t, 1, doneCount)
}

func TestAnthropicThinkingDeltaEmitted(t *testing.T) {
	fixture := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":3}}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"plan"}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
	}, "\n") + "\n\n"
	srv := newSSETestServer(t, fixture)

	ch, err := NewAnthropicAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "k-test"},
		Request{Model: "claude-test", MaxTokens: 100, Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)

	var reasoning []string
	doneCount := 0
	for _, ev := range collectEvents(ch) {
		switch ev.Type {
		case EventReasoningDelta:
			reasoning = append(reasoning, ev.Text)
		case EventDone:
			doneCount++
		case EventError:
			t.Fatalf("unexpected error event: %s", ev.Error)
		}
	}
	require.Equal(t, []string{"plan"}, reasoning)
	require.Equal(t, 1, doneCount)
}

func TestOpenAIResponsesEmitsReasoningDeltas(t *testing.T) {
	fixture := strings.Join([]string{
		`event: response.reasoning_summary_text.delta`,
		`data: {"type":"response.reasoning_summary_text.delta","item_id":"rs_1","delta":"sum1"}`,
		``,
		`event: response.reasoning_text.delta`,
		`data: {"type":"response.reasoning_text.delta","item_id":"rs_1","delta":"raw1"}`,
		``,
		`event: response.output_text.delta`,
		`data: {"type":"response.output_text.delta","item_id":"msg_1","delta":"answer"}`,
		``,
		`event: response.completed`,
		`data: {"type":"response.completed","response":{"usage":{"input_tokens":1,"output_tokens":2}}}`,
	}, "\n") + "\n\n"
	srv := newSSETestServer(t, fixture)

	ch, err := NewOpenAIResponsesAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIResponses, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-test"},
		Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)

	var reasoning, text strings.Builder
	doneCount := 0
	for _, ev := range collectEvents(ch) {
		switch ev.Type {
		case EventReasoningDelta:
			reasoning.WriteString(ev.Text)
		case EventTextDelta:
			text.WriteString(ev.Text)
		case EventDone:
			doneCount++
		case EventError:
			t.Fatalf("unexpected error event: %s", ev.Error)
		}
	}
	require.Equal(t, "sum1raw1", reasoning.String())
	require.Equal(t, "answer", text.String())
	require.Equal(t, 1, doneCount)
}

func TestNoReasoningDeltaForPlainTextStreams(t *testing.T) {
	t.Run("openai chat", func(t *testing.T) {
		fixture := strings.Join([]string{
			`data: {"choices":[{"delta":{"content":"a"}}]}`,
			``,
			`data: {"choices":[{"delta":{"content":"b"},"finish_reason":"stop"}]}`,
			``,
			`data: [DONE]`,
		}, "\n") + "\n\n"
		srv := newSSETestServer(t, fixture)

		ch, err := NewOpenAIChatAdapter().Stream(context.Background(),
			domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, BaseURL: srv.URL + "/v1"},
			Credentials{APIKey: "sk-chat"},
			Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
		require.NoError(t, err)

		var text strings.Builder
		reasoningCount, textCount, doneCount := 0, 0, 0
		for _, ev := range collectEvents(ch) {
			switch ev.Type {
			case EventReasoningDelta:
				reasoningCount++
			case EventTextDelta:
				textCount++
				text.WriteString(ev.Text)
			case EventDone:
				doneCount++
			}
		}
		require.Equal(t, 0, reasoningCount)
		require.Equal(t, 2, textCount)
		require.Equal(t, "ab", text.String())
		require.Equal(t, 1, doneCount)
	})

	t.Run("anthropic", func(t *testing.T) {
		fixture := strings.Join([]string{
			`event: content_block_delta`,
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"plain"}}`,
			``,
			`event: message_stop`,
			`data: {"type":"message_stop"}`,
		}, "\n") + "\n\n"
		srv := newSSETestServer(t, fixture)

		ch, err := NewAnthropicAdapter().Stream(context.Background(),
			domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, BaseURL: srv.URL + "/v1"},
			Credentials{APIKey: "k-test"},
			Request{Model: "claude-test", MaxTokens: 100, Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
		require.NoError(t, err)

		var text strings.Builder
		reasoningCount, doneCount := 0, 0
		for _, ev := range collectEvents(ch) {
			switch ev.Type {
			case EventReasoningDelta:
				reasoningCount++
			case EventTextDelta:
				text.WriteString(ev.Text)
			case EventDone:
				doneCount++
			}
		}
		require.Equal(t, 0, reasoningCount)
		require.Equal(t, "plain", text.String())
		require.Equal(t, 1, doneCount)
	})
}

func TestReasoningMalformedSSEIsSafe(t *testing.T) {
	fixture := strings.Join([]string{
		`data: {"choices":[{"delta":{"reasoning_content":"ok"}}]}`,
		``,
		`data: {not-json`,
		``,
	}, "\n") + "\n\n"
	srv := newSSETestServer(t, fixture)

	ch, err := NewOpenAIChatAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-chat"},
		Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)

	var sawReasoning, sawError, sawDone bool
	for _, ev := range collectEvents(ch) {
		switch ev.Type {
		case EventReasoningDelta:
			sawReasoning = sawReasoning || ev.Text == "ok"
		case EventError:
			sawError = true
		case EventDone:
			sawDone = true
		}
	}
	require.True(t, sawReasoning)
	require.True(t, sawError)
	require.True(t, sawDone)
}

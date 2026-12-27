package providers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestParseChatModelVariant(t *testing.T) {
	cases := []struct {
		model      string
		wantModel  string
		wantKwargs map[string]any
		wantEffort string
	}{
		{model: "DeepSeek-V4.1-Flash-1214", wantModel: "DeepSeek-V4.1-Flash-1214", wantKwargs: map[string]any{"thinking": true}, wantEffort: "high"},
		{model: "DeepSeek-V4.1-Flash-1214#off", wantModel: "DeepSeek-V4.1-Flash-1214", wantKwargs: map[string]any{"thinking": false}},
		{model: "DeepSeek-V4.1-Flash-1214#high", wantModel: "DeepSeek-V4.1-Flash-1214", wantKwargs: map[string]any{"thinking": true}, wantEffort: "high"},
		{model: "DeepSeek-V4.1-Flash-1214#max", wantModel: "DeepSeek-V4.1-Flash-1214", wantKwargs: map[string]any{"thinking": true}, wantEffort: "max"},
		{model: "model#unknown", wantModel: "model#unknown", wantKwargs: map[string]any{"thinking": true}, wantEffort: "high"},
	}
	for _, tc := range cases {
		model, kwargs, effort := parseChatModelVariant(tc.model)
		require.Equal(t, tc.wantModel, model)
		require.Equal(t, tc.wantKwargs, kwargs)
		require.Equal(t, tc.wantEffort, effort)
	}
}

func TestBuildChatRequestReasoningVariant(t *testing.T) {
	req := buildChatRequest(Request{
		Model:    "DeepSeek-V4.1-Flash-1214#off",
		Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}},
	})
	require.Equal(t, "DeepSeek-V4.1-Flash-1214", req.Model)
	require.Equal(t, map[string]any{"thinking": false}, req.ChatTemplateKwargs)
	require.Empty(t, req.ReasoningEffort)
}

func TestOpenAIChatAdapterStreamsTextToolAndUsage(t *testing.T) {
	fixture := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"hel"}}]}`,
		``,
		`data: {"choices":[{"delta":{"content":"lo"}}]}`,
		``,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"lookup","arguments":"{\"q\":"}}]}}]}`,
		``,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"x\"}"}}]},"finish_reason":"tool_calls"}]}`,
		``,
		`data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":2},"completion_tokens_details":{"reasoning_tokens":1}}}`,
		``,
		`data: [DONE]`,
	}, "\n") + "\n\n"

	var gotPath, gotAuth string
	var gotBody chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewOpenAIChatAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-chat"},
		Request{Model: "gpt-chat-test", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	require.Equal(t, "/v1/chat/completions", gotPath)
	require.Equal(t, "Bearer sk-chat", gotAuth)
	require.Equal(t, "gpt-chat-test", gotBody.Model)
	require.NotNil(t, gotBody.StreamOptions)
	require.True(t, gotBody.StreamOptions.IncludeUsage)

	var text strings.Builder
	var tool *ToolCall
	var usage *Usage
	var doneStopReason string
	doneCount := 0
	for _, ev := range events {
		switch ev.Type {
		case EventTextDelta:
			text.WriteString(ev.Text)
		case EventToolCall:
			tool = ev.ToolCall
		case EventUsage:
			usage = ev.Usage
		case EventDone:
			doneCount++
			doneStopReason = ev.StopReason
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Error)
		}
	}
	require.Equal(t, "hello", text.String())
	require.NotNil(t, tool)
	require.Equal(t, "call_1", tool.ID)
	require.Equal(t, "lookup", tool.Name)
	require.Equal(t, `{"q":"x"}`, tool.Arguments)
	require.NotNil(t, usage)
	require.Equal(t, 11, usage.InputTokens)
	require.Equal(t, 7, usage.OutputTokens)
	require.Equal(t, 2, usage.CacheReadTokens)
	require.Equal(t, 1, usage.ReasoningTokens)
	require.Equal(t, 18, usage.TotalTokens)
	require.Equal(t, 1, doneCount)
	require.Equal(t, "tool_calls", doneStopReason)
}

func TestOpenAIChatAdapterDoneStopReasonPropagation(t *testing.T) {
	cases := []struct {
		name    string
		fixture string
		want    string
	}{
		{
			name: "length with empty content",
			fixture: strings.Join([]string{
				`data: {"choices":[{"delta":{"reasoning_content":"thinking only"}}]}`,
				``,
				`data: {"choices":[{"delta":{"content":""},"finish_reason":"length"}]}`,
				``,
				`data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":8,"completion_tokens_details":{"reasoning_tokens":8}}}`,
				``,
				`data: [DONE]`,
			}, "\n") + "\n\n",
			want: "length",
		},
		{
			name: "stop after content",
			fixture: strings.Join([]string{
				`data: {"choices":[{"delta":{"content":"ok"}}]}`,
				``,
				`data: {"choices":[{"delta":{"content":""},"finish_reason":"stop"}]}`,
				``,
				`data: [DONE]`,
			}, "\n") + "\n\n",
			want: "stop",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, tc.fixture)
			}))
			defer srv.Close()

			ch, err := NewOpenAIChatAdapter().Stream(context.Background(),
				domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, BaseURL: srv.URL + "/v1"},
				Credentials{APIKey: "sk-chat"},
				Request{Model: "gpt-chat-test", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
			require.NoError(t, err)
			events := collectEvents(ch)
			require.NotEmpty(t, events)

			var done *StreamEvent
			usageIdx, doneIdx := -1, -1
			for i := range events {
				ev := events[i]
				if ev.Type == EventError {
					t.Fatalf("unexpected error: %s", ev.Error)
				}
				if ev.Type == EventUsage {
					usageIdx = i
				}
				if ev.Type == EventDone {
					require.Nil(t, done, "expected exactly one EventDone")
					done = &events[i]
					doneIdx = i
				}
			}
			require.NotNil(t, done)
			require.Equal(t, tc.want, done.StopReason)
			require.Equal(t, len(events)-1, doneIdx, "EventDone must be last")
			if usageIdx >= 0 {
				require.Less(t, usageIdx, doneIdx, "usage must precede EventDone")
			}
		})
	}
}

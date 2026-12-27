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

func TestBuildResponsesRequestDefaultReasoningHighAndOff(t *testing.T) {
	req := buildResponsesRequest(Request{Model: "gpt-5-codex", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NotNil(t, req.Reasoning)
	require.Equal(t, "high", req.Reasoning.Effort)
	require.Equal(t, "gpt-5-codex", req.Model)

	reqOff := buildResponsesRequest(Request{Model: "gpt-5-codex#off", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.Equal(t, "gpt-5-codex", reqOff.Model)
	require.Nil(t, reqOff.Reasoning)
}

func TestOpenAIResponsesAdapterStreamsTextToolAndUsage(t *testing.T) {
	fixture := strings.Join([]string{
		`event: response.output_text.delta`,
		`data: {"type":"response.output_text.delta","item_id":"msg_1","delta":"hello "}`,
		``,
		`event: response.output_item.added`,
		`data: {"type":"response.output_item.added","item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup","arguments":""}}`,
		``,
		`event: response.function_call_arguments.delta`,
		`data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\"q\":\"x\"}"}`,
		``,
		`event: response.output_item.done`,
		`data: {"type":"response.output_item.done","item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup","arguments":"{\"q\":\"x\"}"}}`,
		``,
		`event: response.completed`,
		`data: {"type":"response.completed","response":{"usage":{"input_tokens":12,"output_tokens":8,"input_tokens_details":{"cached_tokens":4},"output_tokens_details":{"reasoning_tokens":3}}}}`,
	}, "\n") + "\n\n"

	var gotPath, gotAuth string
	var gotBody responsesRequest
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

	ch, err := NewOpenAIResponsesAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIResponses, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-test"},
		Request{
			Model:     "gpt-codex-test",
			System:    "sys",
			MaxTokens: 64,
			Messages: []Message{
				{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}},
				{Role: RoleAssistant, Content: []ContentPart{
					{Type: "text", Text: "calling"},
					{Type: "tool_call", ToolCallID: "call_1", ToolName: "lookup", Arguments: `{"q":"x"}`},
				}},
				{Role: RoleTool, Content: []ContentPart{{Type: "tool_result", ToolCallID: "call_1", Output: "ok"}}},
			},
			Tools: []ToolSpec{{Name: "lookup", Description: "desc", InputSchema: json.RawMessage(`{"type":"object"}`)}},
		})
	require.NoError(t, err)
	events := collectEvents(ch)

	require.Equal(t, "/v1/responses", gotPath)
	require.Equal(t, "Bearer sk-test", gotAuth)
	require.Equal(t, "gpt-codex-test", gotBody.Model)
	require.True(t, gotBody.Stream)
	require.Equal(t, "sys", gotBody.Instructions)
	require.Equal(t, 64, gotBody.MaxOutputTokens)
	require.Equal(t, []any{
		map[string]any{"role": "user", "content": "hi"},
		map[string]any{"type": "function_call", "call_id": "call_1", "name": "lookup", "arguments": `{"q":"x"}`},
		map[string]any{"role": "assistant", "content": "calling"},
		map[string]any{"type": "function_call_output", "call_id": "call_1", "output": "ok"},
	}, gotBody.Input)
	require.Equal(t, []responsesTool{{
		Type:        "function",
		Name:        "lookup",
		Description: "desc",
		Parameters:  json.RawMessage(`{"type":"object"}`),
	}}, gotBody.Tools)

	var text strings.Builder
	var tool *ToolCall
	var usage *Usage
	for _, ev := range events {
		switch ev.Type {
		case EventTextDelta:
			text.WriteString(ev.Text)
		case EventToolCall:
			tool = ev.ToolCall
		case EventUsage:
			usage = ev.Usage
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Error)
		}
	}
	require.Equal(t, "hello ", text.String())
	require.NotNil(t, tool)
	require.Equal(t, "call_1", tool.ID)
	require.Equal(t, "lookup", tool.Name)
	require.Equal(t, `{"q":"x"}`, tool.Arguments)
	require.NotNil(t, usage)
	require.Equal(t, 12, usage.InputTokens)
	require.Equal(t, 8, usage.OutputTokens)
	require.Equal(t, 4, usage.CacheReadTokens)
	require.Equal(t, 3, usage.ReasoningTokens)
	require.Equal(t, 20, usage.TotalTokens)
}

func TestOpenAIResponsesAdapterAccumulatesArgumentsDelta(t *testing.T) {
	fixture := strings.Join([]string{
		`event: response.output_item.added`,
		`data: {"type":"response.output_item.added","item":{"id":"fc_2","type":"function_call","call_id":"call_2","name":"lookup","arguments":""}}`,
		``,
		`event: response.function_call_arguments.delta`,
		`data: {"type":"response.function_call_arguments.delta","item_id":"fc_2","delta":"{\"q\":"}`,
		``,
		`event: response.function_call_arguments.delta`,
		`data: {"type":"response.function_call_arguments.delta","item_id":"fc_2","delta":"\"y\"}"}`,
		``,
		`event: response.output_item.done`,
		`data: {"type":"response.output_item.done","item":{"id":"fc_2","type":"function_call","call_id":"call_2","name":"lookup"}}`,
		``,
	}, "\n") + "\n\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewOpenAIResponsesAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIResponses, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-test"},
		Request{Model: "gpt-codex-test", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	var tool *ToolCall
	for _, ev := range events {
		switch ev.Type {
		case EventToolCall:
			tool = ev.ToolCall
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Error)
		}
	}
	require.NotNil(t, tool)
	require.Equal(t, "call_2", tool.ID)
	require.Equal(t, "lookup", tool.Name)
	require.Equal(t, `{"q":"y"}`, tool.Arguments)
}

func TestOpenAIResponsesAdapterEmitsProviderErrorEvents(t *testing.T) {
	cases := []struct {
		name    string
		fixture string
		want    string
	}{
		{
			name: "documented top-level error event",
			fixture: `event: error` + "\n" +
				`data: {"type":"error","code":"rate_limit_exceeded","message":"Too many requests"}` + "\n\n",
			want: "Too many requests",
		},
		{
			name: "response.failed nested error",
			fixture: `event: response.failed` + "\n" +
				`data: {"type":"response.failed","response":{"error":{"code":"server_error","message":"upstream exploded"}}}` + "\n\n",
			want: "upstream exploded",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, tc.fixture)
			}))
			defer srv.Close()

			ch, err := NewOpenAIResponsesAdapter().Stream(context.Background(),
				domain.ProviderProfile{Protocol: domain.ProtocolOpenAIResponses, BaseURL: srv.URL + "/v1"},
				Credentials{APIKey: "sk-test"},
				Request{Model: "gpt-codex-test", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
			require.NoError(t, err)
			events := collectEvents(ch)

			var gotErr string
			for _, ev := range events {
				if ev.Type == EventError {
					gotErr = ev.Error
				}
			}
			require.Equal(t, tc.want, gotErr)
		})
	}
}

func TestOpenAIResponsesAdapterReturnsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, err := NewOpenAIResponsesAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIResponses, BaseURL: srv.URL},
		Credentials{APIKey: "sk-test"},
		Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	var he *HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusInternalServerError, he.StatusCode)
	require.True(t, IsRetryableStatus(he.StatusCode))
}

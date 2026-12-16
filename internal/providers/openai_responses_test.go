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
	"rtresearch/internal/domain"
)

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
		Request{Model: "gpt-codex-test", System: "sys", MaxTokens: 64, Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	require.Equal(t, "/v1/responses", gotPath)
	require.Equal(t, "Bearer sk-test", gotAuth)
	require.Equal(t, "gpt-codex-test", gotBody.Model)
	require.True(t, gotBody.Stream)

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

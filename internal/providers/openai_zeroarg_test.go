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

func TestOpenAIResponsesAdapterZeroArgumentToolCall(t *testing.T) {
	fixture := strings.Join([]string{
		`event: response.output_item.added`,
		`data: {"type":"response.output_item.added","item":{"id":"fc_0","type":"function_call","call_id":"call_0","name":"noop","arguments":""}}`,
		``,
		`event: response.output_item.done`,
		`data: {"type":"response.output_item.done","item":{"id":"fc_0","type":"function_call","call_id":"call_0","name":"noop"}}`,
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
	require.Equal(t, "call_0", tool.ID)
	require.Equal(t, "noop", tool.Name)
	require.Equal(t, "{}", tool.Arguments)
}

func TestOpenAIChatAdapterZeroArgumentToolCall(t *testing.T) {
	fixture := strings.Join([]string{
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_0","function":{"name":"noop","arguments":""}}]}}]}`,
		``,
		`data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}`,
		``,
		`data: [DONE]`,
	}, "\n") + "\n\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewOpenAIChatAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-test"},
		Request{Model: "gpt-chat-test", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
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
	require.Equal(t, "call_0", tool.ID)
	require.Equal(t, "noop", tool.Name)
	require.Equal(t, "{}", tool.Arguments)
}

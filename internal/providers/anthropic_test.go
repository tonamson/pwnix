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

func TestAnthropicAdapterStreamsTextToolAndUsage(t *testing.T) {
	fixture := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":10,"cache_creation_input_tokens":2,"cache_read_input_tokens":5}}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello "}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"lookup","input":{}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"q\":\"x\"}"}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":1}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":20}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
	}, "\n") + "\n\n"

	var gotPath, gotKey, gotVersion string
	var gotBody anthropicRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewAnthropicAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "k-test"},
		Request{Model: "claude-test", System: "sys", MaxTokens: 100, Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	require.Equal(t, "/v1/messages", gotPath)
	require.Equal(t, "k-test", gotKey)
	require.Equal(t, "2023-06-01", gotVersion)
	require.Equal(t, "claude-test", gotBody.Model)

	var text strings.Builder
	var tool *ToolCall
	var usage *Usage
	var done *StreamEvent
	for _, ev := range events {
		switch ev.Type {
		case EventTextDelta:
			text.WriteString(ev.Text)
		case EventToolCall:
			tool = ev.ToolCall
		case EventUsage:
			usage = ev.Usage
		case EventDone:
			done = &ev
		case EventError:
			t.Fatalf("unexpected error event: %s", ev.Error)
		}
	}
	require.Equal(t, "hello ", text.String())
	require.NotNil(t, tool)
	require.Equal(t, "toolu_1", tool.ID)
	require.Equal(t, "lookup", tool.Name)
	require.Equal(t, `{"q":"x"}`, tool.Arguments)
	require.NotNil(t, usage)
	require.Equal(t, 10, usage.InputTokens)
	require.Equal(t, 20, usage.OutputTokens)
	require.Equal(t, 5, usage.CacheReadTokens)
	require.Equal(t, 2, usage.CacheWriteTokens)
	require.Equal(t, 37, usage.TotalTokens)
	require.NotNil(t, done)
	require.Equal(t, "tool_use", done.StopReason)
}

func TestAnthropicAdapterZeroArgumentToolCall(t *testing.T) {
	fixture := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":10,"output_tokens":1}}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_0","name":"noop","input":{}}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":20}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
	}, "\n") + "\n\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewAnthropicAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "k-test"},
		Request{Model: "claude-test", MaxTokens: 100, Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	var tool *ToolCall
	for _, ev := range events {
		switch ev.Type {
		case EventToolCall:
			tool = ev.ToolCall
		case EventError:
			t.Fatalf("unexpected error event: %s", ev.Error)
		}
	}
	require.NotNil(t, tool)
	require.Equal(t, "toolu_0", tool.ID)
	require.Equal(t, "noop", tool.Name)
	require.Equal(t, "{}", tool.Arguments)
}

func TestAnthropicAdapterReturnsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"rate limited"}`, http.StatusTooManyRequests)
	}))
	defer srv.Close()
	_, err := NewAnthropicAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, BaseURL: srv.URL},
		Credentials{APIKey: "k"}, Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	var he *HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusTooManyRequests, he.StatusCode)
	require.True(t, IsRetryableStatus(he.StatusCode))
}

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/providers"
)

func TestCallAppendsSystemPromptSuffixAndCapturesIt(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, st)
	client.SystemPromptSuffix = "GLOBAL SUFFIX"
	recs := &recordingCapturer{}
	client.Capturer = recs
	_, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:    "m",
			System:   "BASE SYSTEM",
			Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
		},
		Jitter: identityJitter,
	})
	require.NoError(t, err)
	require.Equal(t, "BASE SYSTEM\n\nGLOBAL SUFFIX", adapter.reqs[0].System)
	require.NotEmpty(t, recs.recs)
	require.Equal(t, "BASE SYSTEM\n\nGLOBAL SUFFIX", recs.recs[0].System)
}

func TestCallSystemPromptSuffixWhenBaseIsEmpty(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, st)
	client.SystemPromptSuffix = "ONLY SUFFIX"
	_, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:    "m",
			Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
		},
		Jitter: identityJitter,
	})
	require.NoError(t, err)
	require.Equal(t, "ONLY SUFFIX", adapter.reqs[0].System)
}

func TestCallIgnoresBlankSystemPromptSuffix(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, st)
	client.SystemPromptSuffix = " \n\t "
	_, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:    "m",
			System:   "BASE",
			Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
		},
		Jitter: identityJitter,
	})
	require.NoError(t, err)
	require.Equal(t, "BASE", adapter.reqs[0].System)
}

func TestCallUsesSystemPromptSuffixFuncPerCall(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "ok"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "ok"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	suffix := "FIRST SUFFIX"
	client.SystemPromptSuffix = "STATIC FALLBACK"
	client.SystemPromptSuffixFunc = func(context.Context) string { return suffix }
	req := CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:    "m",
			System:   "BASE",
			Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
		},
		Jitter: identityJitter,
	}
	_, err := client.Call(context.Background(), req)
	require.NoError(t, err)
	suffix = "SECOND SUFFIX"
	_, err = client.Call(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, "BASE\n\nFIRST SUFFIX", adapter.reqs[0].System)
	require.Equal(t, "BASE\n\nSECOND SUFFIX", adapter.reqs[1].System)
}

func TestCallSystemPromptSuffixReachesEveryProviderProtocol(t *testing.T) {
	const (
		base   = "BASE SYSTEM"
		suffix = "GLOBAL SUFFIX\nline two"
		want   = "BASE SYSTEM\n\nGLOBAL SUFFIX\nline two"
	)
	cases := []struct {
		name      string
		protocol  domain.Protocol
		fixture   string
		systemKey func(map[string]any) string
	}{
		{
			name:     "openai_chat",
			protocol: domain.ProtocolOpenAIChat,
			fixture: "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n" +
				"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: [DONE]\n\n",
			systemKey: func(body map[string]any) string {
				msgs, _ := body["messages"].([]any)
				if len(msgs) == 0 {
					return ""
				}
				first, _ := msgs[0].(map[string]any)
				if first["role"] != "system" {
					return ""
				}
				s, _ := first["content"].(string)
				return s
			},
		},
		{
			name:     "anthropic_messages",
			protocol: domain.ProtocolAnthropicMessages,
			fixture: "event: message_start\n" +
				"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n" +
				"event: content_block_start\n" +
				"data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
				"event: content_block_delta\n" +
				"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n" +
				"event: content_block_stop\n" +
				"data: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: message_delta\n" +
				"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n" +
				"event: message_stop\n" +
				"data: {\"type\":\"message_stop\"}\n\n",
			systemKey: func(body map[string]any) string {
				s, _ := body["system"].(string)
				return s
			},
		},
		{
			name:     "openai_responses",
			protocol: domain.ProtocolOpenAIResponses,
			fixture: "event: response.output_text.delta\n" +
				"data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"delta\":\"ok\"}\n\n" +
				"event: response.completed\n" +
				"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n",
			systemKey: func(body map[string]any) string {
				s, _ := body["instructions"].(string)
				return s
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
					t.Errorf("decode body: %v", err)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(tc.fixture))
			}))
			defer srv.Close()

			st := newTestStore(t)
			client := New(providers.NewRegistry(), st)
			client.SystemPromptSuffix = suffix
			profile := testProfile(tc.protocol)
			profile.BaseURL = srv.URL + "/v1"
			_, err := client.Call(context.Background(), CallRequest{
				Profile: profile,
				Creds:   providers.Credentials{APIKey: "sk-test"},
				Req: providers.Request{
					Model:    "m",
					System:   base,
					Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
				},
				Jitter: identityJitter,
			})
			require.NoError(t, err)
			require.NotNil(t, gotBody)
			require.Equal(t, want, tc.systemKey(gotBody))
		})
	}
}

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/providers"
)

type recordingCapturer struct {
	recs []CallCapture
}

func (c *recordingCapturer) CaptureCall(_ context.Context, rec CallCapture) error {
	c.recs = append(c.recs, rec)
	return nil
}

type funcCapturer struct {
	fn func(ctx context.Context, rec CallCapture) error
}

func (c funcCapturer) CaptureCall(ctx context.Context, rec CallCapture) error {
	return c.fn(ctx, rec)
}

func TestGatewayCapturesEveryAttemptWithReasoning(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: &providers.HTTPError{StatusCode: http.StatusInternalServerError, Body: "upstream boom"}},
		{events: []providers.StreamEvent{
			{Type: providers.EventReasoningDelta, Text: "thi"},
			{Type: providers.EventReasoningDelta, Text: "nk"},
			{Type: providers.EventTextDelta, Text: "answer"},
			{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 12, OutputTokens: 7, ReasoningTokens: 3}},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	recs := &recordingCapturer{}
	client.Capturer = recs
	rec := &sleepRecorder{}
	temp := 0.3
	messages := []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}
	tools := []providers.ToolSpec{{Name: "http_fetch", Description: "fetch a URL"}}

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Creds:   providers.Credentials{APIKey: "sk-super-secret-key"},
		Req: providers.Request{
			Model:       "gpt-test",
			System:      "sys prompt",
			Messages:    messages,
			Tools:       tools,
			MaxTokens:   321,
			Temperature: &temp,
		},
		RunID:         "run-cap-1",
		NodeID:        "node-cap-1",
		AgentRole:     "recon",
		PromptVersion: "u7-v1",
		Sleep:         rec.sleep,
		Jitter:        identityJitter,
	})

	require.NoError(t, err)
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, "answer", result.Text)
	require.Equal(t, "stop", result.StopReason)
	require.Len(t, recs.recs, 2)

	first := recs.recs[0]
	require.Equal(t, 0, first.Attempt)
	require.NotEmpty(t, first.Error)
	require.Contains(t, first.Error, "upstream boom")
	require.Empty(t, first.ResponseText)
	require.False(t, first.ReasoningAvailable)
	require.Empty(t, first.ReasoningText)
	require.Equal(t, "u7-v1", first.PromptVersion)
	require.Equal(t, "run-cap-1", first.RunID)
	require.Equal(t, "node-cap-1", first.NodeID)
	require.Equal(t, "recon", first.AgentRole)
	require.Equal(t, "profile-1", first.ProviderProfileID)
	require.Equal(t, string(protocol), first.Protocol)
	require.Equal(t, "gpt-test", first.Model)
	require.Equal(t, "sys prompt", first.System)
	require.Equal(t, messages, first.Messages)
	require.Equal(t, tools, first.Tools)
	require.Equal(t, 321, first.MaxTokens)
	require.NotNil(t, first.Temperature)
	require.Equal(t, 0.3, *first.Temperature)

	second := recs.recs[1]
	require.Equal(t, 1, second.Attempt)
	require.Equal(t, "think", second.ReasoningText)
	require.True(t, second.ReasoningAvailable)
	require.Equal(t, "answer", second.ResponseText)
	require.Equal(t, "stop", second.StopReason)
	require.Empty(t, second.Error)
	require.Equal(t, providers.Usage{
		InputTokens: 12, OutputTokens: 7, ReasoningTokens: 3, TotalTokens: 19,
	}, second.Usage)
	require.Equal(t, "u7-v1", second.PromptVersion)
	require.GreaterOrEqual(t, second.LatencyMS, 0)

	// Provider credentials must never appear in captured records.
	raw, err := json.Marshal(recs.recs)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "sk-super-secret-key")
}

func TestGatewayCaptureUsesDetachedContextWithTimeout(t *testing.T) {
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, nil)
	callCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixedNow := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	nowCalls := 0

	var captured []CallCapture
	var captureCtxErr error
	var captureDeadline time.Time
	var hasDeadline bool
	client.Capturer = funcCapturer{fn: func(ctx context.Context, rec CallCapture) error {
		captured = append(captured, rec)
		captureCtxErr = ctx.Err()
		captureDeadline, hasDeadline = ctx.Deadline()
		return nil
	}}

	result, err := client.Call(callCtx, CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-test", System: "sys", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-detach",
		AgentRole: "recon",
		Now: func() time.Time {
			nowCalls++
			if nowCalls == 2 {
				cancel()
			}
			return fixedNow
		},
	})

	require.NoError(t, err)
	require.Equal(t, "ok", result.Text)
	require.Len(t, captured, 1)
	require.NoError(t, captureCtxErr, "capture must use context.WithoutCancel")
	require.True(t, hasDeadline, "capture must have a timeout deadline")
	remaining := time.Until(captureDeadline)
	require.Greater(t, remaining, time.Duration(0))
	require.LessOrEqual(t, remaining, captureTimeout)
}

func TestGatewayCaptureErrorsAreIgnoredAndRedacted(t *testing.T) {
	apiKey := "sk-super-secret-key"
	extra := "extra-secret-header"
	creds := providers.Credentials{APIKey: apiKey, ExtraHeaders: map[string]string{"X-Secret": extra}}

	t.Run("capturer error does not affect success", func(t *testing.T) {
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "ok"},
			{Type: providers.EventDone, StopReason: "stop"},
		}}}}
		client := testClient(protocol, adapter, nil)
		client.Capturer = funcCapturer{fn: func(context.Context, CallCapture) error {
			return errors.New("capture failed with " + apiKey)
		}}

		result, err := client.Call(context.Background(), CallRequest{
			Profile:   testProfile(protocol),
			Creds:     creds,
			Req:       providers.Request{Model: "gpt-test", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
			RunID:     "run-cap-err",
			AgentRole: "recon",
		})

		require.NoError(t, err)
		require.Equal(t, "ok", result.Text)
		require.NotContains(t, result.Text, apiKey)
	})

	t.Run("failed attempt is captured without secrets", func(t *testing.T) {
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{err: &providers.HTTPError{StatusCode: http.StatusBadRequest, Body: "rejected key " + apiKey + " header " + extra}},
		}}
		client := testClient(protocol, adapter, nil)
		recs := &recordingCapturer{}
		client.Capturer = funcCapturer{fn: func(ctx context.Context, rec CallCapture) error {
			recs.recs = append(recs.recs, rec)
			return errors.New("capture failure " + apiKey)
		}}

		_, err := client.Call(context.Background(), CallRequest{
			Profile:   testProfile(protocol),
			Creds:     creds,
			Req:       providers.Request{Model: "gpt-test", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
			RunID:     "run-cap-fail",
			AgentRole: "recon",
		})

		require.Error(t, err)
		require.NotContains(t, err.Error(), apiKey)
		require.NotContains(t, err.Error(), extra)
		require.NotContains(t, err.Error(), "capture failure")
		require.Len(t, recs.recs, 1)
		require.NotEmpty(t, recs.recs[0].Error)
		require.Contains(t, recs.recs[0].Error, "[redacted]")
		require.NotContains(t, recs.recs[0].Error, apiKey)
		require.NotContains(t, recs.recs[0].Error, extra)
		raw, marshalErr := json.Marshal(recs.recs)
		require.NoError(t, marshalErr)
		require.NotContains(t, string(raw), apiKey)
		require.NotContains(t, string(raw), extra)
	})
}

func TestGatewayCapturesToolCallsLatencyAndNoReasoning(t *testing.T) {
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventToolCall, ToolCall: &providers.ToolCall{ID: "tc-1", Name: "http_fetch", Arguments: `{"url":"https://target.test"}`}},
		{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 5, OutputTokens: 2}},
		{Type: providers.EventDone, StopReason: "tool_calls"},
	}}}}
	client := testClient(protocol, adapter, nil)
	recs := &recordingCapturer{}
	client.Capturer = recs
	t0 := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	nowCalls := 0

	result, err := client.Call(context.Background(), CallRequest{
		Profile:       testProfile(protocol),
		Req:           providers.Request{Model: "gpt-test", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:         "run-tools",
		AgentRole:     "recon",
		PromptVersion: "v-custom",
		Now: func() time.Time {
			nowCalls++
			if nowCalls == 2 {
				return t0.Add(150 * time.Millisecond)
			}
			return t0
		},
	})

	require.NoError(t, err)
	require.Len(t, result.ToolCalls, 1)
	require.Len(t, recs.recs, 1)
	rec := recs.recs[0]
	require.Equal(t, "v-custom", rec.PromptVersion)
	require.Empty(t, rec.ResponseText)
	require.Equal(t, []providers.ToolCall{{ID: "tc-1", Name: "http_fetch", Arguments: `{"url":"https://target.test"}`}}, rec.ToolCalls)
	require.Equal(t, "tool_calls", rec.StopReason)
	require.False(t, rec.ReasoningAvailable)
	require.Empty(t, rec.ReasoningText)
	require.Equal(t, 150, rec.LatencyMS)
	require.Equal(t, providers.Usage{InputTokens: 5, OutputTokens: 2, TotalTokens: 7}, rec.Usage)
	require.Empty(t, rec.Error)
}

func TestGatewayCapturesCommittedStreamError(t *testing.T) {
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventReasoningDelta, Text: "plan"},
		{Type: providers.EventTextDelta, Text: "partial"},
		{Type: providers.EventError, Error: "connection reset"},
	}}}}
	client := testClient(protocol, adapter, nil)
	recs := &recordingCapturer{}
	client.Capturer = recs

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-test", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-stream-error",
		AgentRole: "analyst",
	})

	require.Error(t, err)
	require.Contains(t, err.Error(), "connection reset")
	require.Equal(t, "partial", result.Text)
	require.Len(t, recs.recs, 1)
	rec := recs.recs[0]
	require.Equal(t, 0, rec.Attempt)
	require.Contains(t, rec.Error, "connection reset")
	require.Equal(t, "partial", rec.ResponseText)
	require.Equal(t, "plan", rec.ReasoningText)
	require.True(t, rec.ReasoningAvailable)
}

func TestGatewayCaptureCarriesChatThreadAttribution(t *testing.T) {
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, nil)
	recs := &recordingCapturer{}
	client.Capturer = recs

	_, err := client.Call(context.Background(), CallRequest{
		Profile:      testProfile(protocol),
		Req:          providers.Request{Model: "gpt-test", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		AgentRole:    "supervisor",
		ThreadSource: domain.TrajectorySourceSupervisor,
		ThreadID:     "thread-9",
		EngagementID: "eng-9",
	})
	require.NoError(t, err)
	require.Len(t, recs.recs, 1)
	rec := recs.recs[0]
	require.Empty(t, rec.RunID)
	require.Equal(t, domain.TrajectorySourceSupervisor, rec.ThreadSource)
	require.Equal(t, "thread-9", rec.ThreadID)
	require.Equal(t, "eng-9", rec.EngagementID)
}

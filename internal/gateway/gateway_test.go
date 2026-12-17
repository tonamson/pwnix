package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
)

type adapterStep struct {
	err    error
	events []providers.StreamEvent
}

type fakeAdapter struct {
	protocol domain.Protocol
	steps    []adapterStep
	calls    int
	reqs     []providers.Request
	profiles []domain.ProviderProfile
	creds    []providers.Credentials
}

func (f *fakeAdapter) Protocol() domain.Protocol { return f.protocol }

func (f *fakeAdapter) Stream(_ context.Context, profile domain.ProviderProfile, creds providers.Credentials, req providers.Request) (<-chan providers.StreamEvent, error) {
	f.calls++
	f.reqs = append(f.reqs, req)
	f.profiles = append(f.profiles, profile)
	f.creds = append(f.creds, creds)
	idx := f.calls - 1
	if idx >= len(f.steps) {
		return nil, fmt.Errorf("fake adapter: unexpected call %d", f.calls)
	}
	step := f.steps[idx]
	if step.err != nil {
		return nil, step.err
	}
	ch := make(chan providers.StreamEvent, len(step.events))
	for _, ev := range step.events {
		ch <- ev
	}
	close(ch)
	return ch, nil
}

// cancelingAdapter emits one text delta, then cancels the call context while
// leaving the stream open so consumeStream observes cancellation.
type cancelingAdapter struct {
	protocol domain.Protocol
	cancel   context.CancelFunc
	ch       chan providers.StreamEvent
	calls    int
}

func (a *cancelingAdapter) Protocol() domain.Protocol { return a.protocol }

func (a *cancelingAdapter) Stream(_ context.Context, _ domain.ProviderProfile, _ providers.Credentials, _ providers.Request) (<-chan providers.StreamEvent, error) {
	a.calls++
	a.ch = make(chan providers.StreamEvent)
	ch := a.ch
	cancel := a.cancel
	go func() {
		ch <- providers.StreamEvent{Type: providers.EventTextDelta, Text: "partial output"}
		cancel()
	}()
	return ch, nil
}

type sleepRecorder struct {
	delays []time.Duration
	fn     func(context.Context, time.Duration) error
}

func (r *sleepRecorder) sleep(ctx context.Context, d time.Duration) error {
	r.delays = append(r.delays, d)
	if r.fn != nil {
		return r.fn(ctx, d)
	}
	return nil
}

func identityJitter(d time.Duration) time.Duration { return d }

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "gateway-test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testProfile(protocol domain.Protocol) domain.ProviderProfile {
	return domain.ProviderProfile{
		ID:           "profile-1",
		Name:         "Test Profile",
		Protocol:     protocol,
		BaseURL:      "http://provider.invalid",
		DefaultModel: "default-model",
	}
}

func testClient(protocol domain.Protocol, adapter providers.Adapter, st *store.Store) *Client {
	reg := providers.NewRegistryWith(map[domain.Protocol]providers.Adapter{protocol: adapter})
	return New(reg, st)
}

type usageRow struct {
	runID             sql.NullString
	nodeID            sql.NullString
	agentRole         string
	providerProfileID string
	protocol          string
	model             string
	inputTokens       int
	outputTokens      int
	cacheReadTokens   int
	cacheWriteTokens  int
	reasoningTokens   int
	totalTokens       int
	estimated         int
	latencyMS         int
	providerRequestID string
	createdAt         string
}

func readUsageRow(t *testing.T, st *store.Store, id int64) usageRow {
	t.Helper()
	var r usageRow
	err := st.DB().QueryRow(`SELECT run_id, node_id, agent_role, provider_profile_id, protocol, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, total_tokens, estimated, latency_ms, provider_request_id, created_at FROM usage_records WHERE id = ?`, id).Scan(
		&r.runID, &r.nodeID, &r.agentRole, &r.providerProfileID, &r.protocol, &r.model,
		&r.inputTokens, &r.outputTokens, &r.cacheReadTokens, &r.cacheWriteTokens, &r.reasoningTokens, &r.totalTokens,
		&r.estimated, &r.latencyMS, &r.providerRequestID, &r.createdAt,
	)
	require.NoError(t, err)
	return r
}

func countUsageRows(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM usage_records`).Scan(&n))
	return n
}

func TestCallSuccessCollectsOutputAndRecordsUsage(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolAnthropicMessages
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "Hello "},
		{Type: providers.EventTextDelta, Text: "world"},
		{Type: providers.EventToolCall, ToolCall: &providers.ToolCall{ID: "tc-1", Name: "http_fetch", Arguments: `{"url":"https://target.test"}`}},
		{Type: providers.EventToolCall, ToolCall: &providers.ToolCall{ID: "tc-2", Name: "case_add", Arguments: `{"title":"note"}`}},
		{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 100, OutputTokens: 20, CacheReadTokens: 10, CacheWriteTokens: 5, ReasoningTokens: 3}},
		{Type: providers.EventDone, StopReason: "tool_use"},
	}}}}
	client := testClient(protocol, adapter, st)
	fixedNow := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Creds:   providers.Credentials{APIKey: "sk-test"},
		Req: providers.Request{
			Model:    "claude-sonnet",
			System:   "system prompt",
			Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
		},
		RunID:     "run-1",
		NodeID:    "node-1",
		AgentRole: "recon",
		Now:       func() time.Time { return fixedNow },
	})

	require.NoError(t, err)
	require.Equal(t, 1, result.Attempts)
	require.Equal(t, 1, adapter.calls)
	require.Equal(t, "sk-test", adapter.creds[0].APIKey)
	require.Equal(t, "profile-1", adapter.profiles[0].ID)
	require.Equal(t, "claude-sonnet", adapter.reqs[0].Model)
	require.Equal(t, "Hello world", result.Text)
	require.Equal(t, []providers.ToolCall{
		{ID: "tc-1", Name: "http_fetch", Arguments: `{"url":"https://target.test"}`},
		{ID: "tc-2", Name: "case_add", Arguments: `{"title":"note"}`},
	}, result.ToolCalls)
	require.Equal(t, "tool_use", result.StopReason)
	require.Equal(t, providers.Usage{
		InputTokens: 100, OutputTokens: 20, CacheReadTokens: 10, CacheWriteTokens: 5, ReasoningTokens: 3, TotalTokens: 135,
	}, result.Usage)
	require.NotZero(t, result.UsageRecordID)

	row := readUsageRow(t, st, result.UsageRecordID)
	require.True(t, row.runID.Valid)
	require.Equal(t, "run-1", row.runID.String)
	require.True(t, row.nodeID.Valid)
	require.Equal(t, "node-1", row.nodeID.String)
	require.Equal(t, "recon", row.agentRole)
	require.Equal(t, "profile-1", row.providerProfileID)
	require.Equal(t, string(domain.ProtocolAnthropicMessages), row.protocol)
	require.Equal(t, "claude-sonnet", row.model)
	require.Equal(t, 100, row.inputTokens)
	require.Equal(t, 20, row.outputTokens)
	require.Equal(t, 10, row.cacheReadTokens)
	require.Equal(t, 5, row.cacheWriteTokens)
	require.Equal(t, 3, row.reasoningTokens)
	require.Equal(t, 135, row.totalTokens)
	require.Equal(t, 0, row.estimated)
	require.Equal(t, 0, row.latencyMS)
	require.Equal(t, "", row.providerRequestID)
	require.Equal(t, "2026-12-17T10:00:00.000000000Z", row.createdAt)
	require.Equal(t, 1, countUsageRows(t, st))
}

func TestCallEstimatesUsageWhenProviderOmitsUsage(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "abcd"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, st)
	fixedNow := time.Date(2026, 12, 17, 11, 30, 0, 0, time.UTC)

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:  "gpt-4o-mini",
			System: "12345678",
			Messages: []providers.Message{{
				Role: providers.RoleUser,
				Content: []providers.ContentPart{
					{Type: "text", Text: "1234"},
					{Type: "text", Text: "abcd"},
				},
			}},
		},
		RunID:     "run-est",
		NodeID:    "node-est",
		AgentRole: "planner",
		Now:       func() time.Time { return fixedNow },
	})

	require.NoError(t, err)
	require.Equal(t, "abcd", result.Text)
	require.Equal(t, "stop", result.StopReason)
	require.Equal(t, 1, result.Attempts)
	require.Equal(t, providers.Usage{InputTokens: 4, OutputTokens: 1, TotalTokens: 5, Estimated: true}, result.Usage)
	require.NotZero(t, result.UsageRecordID)

	row := readUsageRow(t, st, result.UsageRecordID)
	require.Equal(t, "run-est", row.runID.String)
	require.Equal(t, "node-est", row.nodeID.String)
	require.Equal(t, "planner", row.agentRole)
	require.Equal(t, 4, row.inputTokens)
	require.Equal(t, 1, row.outputTokens)
	require.Equal(t, 5, row.totalTokens)
	require.Equal(t, 1, row.estimated)
	require.Equal(t, "2026-12-17T11:30:00.000000000Z", row.createdAt)
}

func TestCallEstimatesUsageIncludesToolMessagesAndTools(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, st)
	tools := []providers.ToolSpec{{Name: "case_add", Description: "add a case"}}
	toolsJSON, err := json.Marshal(tools)
	require.NoError(t, err)

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:  "gpt-4o-mini",
			System: "system",
			Messages: []providers.Message{
				{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "12345678"}}},
				{Role: providers.RoleAssistant, Content: []providers.ContentPart{{Type: "tool_call", Arguments: "123456789012"}}},
				{Role: providers.RoleTool, Content: []providers.ContentPart{{Type: "tool_result", Output: "12345678901234567890"}}},
			},
			Tools: tools,
		},
		RunID:     "run-est-tools",
		NodeID:    "node-est-tools",
		AgentRole: "planner",
	})

	require.NoError(t, err)
	require.Equal(t, "ok", result.Text)
	inputChars := len("system") + len("12345678") + len("123456789012") + len("12345678901234567890") + len(toolsJSON)
	inputTokens := (inputChars + 3) / 4
	require.Equal(t, providers.Usage{
		InputTokens:  inputTokens,
		OutputTokens: 1,
		TotalTokens:  inputTokens + 1,
		Estimated:    true,
	}, result.Usage)
	require.NotZero(t, result.UsageRecordID)
}

func TestCallEstimatesUsageWhenProviderReportsZeroUsage(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "abcd"},
		{Type: providers.EventUsage, Usage: &providers.Usage{}},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, st)

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:  "gpt-4o-mini",
			System: "12345678",
			Messages: []providers.Message{{
				Role:    providers.RoleUser,
				Content: []providers.ContentPart{{Type: "text", Text: "1234"}},
			}},
		},
		RunID: "run-zero-usage",
	})

	require.NoError(t, err)
	require.Equal(t, providers.Usage{InputTokens: 3, OutputTokens: 1, TotalTokens: 4, Estimated: true}, result.Usage)
	require.NotZero(t, result.UsageRecordID)
	row := readUsageRow(t, st, result.UsageRecordID)
	require.Equal(t, 3, row.inputTokens)
	require.Equal(t, 1, row.outputTokens)
	require.Equal(t, 1, row.estimated)
}

func TestCallRetriesHTTP429WithRetryAfter(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: &providers.HTTPError{StatusCode: http.StatusTooManyRequests, Body: "rate limited", RetryAfter: "2"}},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "ok"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}
	jitterCalls := 0
	fixedNow := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:    "gpt-4o-mini",
			Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
		},
		RunID:     "run-429",
		NodeID:    "node-429",
		AgentRole: "planner",
		Sleep:     rec.sleep,
		Jitter:    func(d time.Duration) time.Duration { jitterCalls++; return d },
		Now:       func() time.Time { return fixedNow },
	})

	require.NoError(t, err)
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, 2, adapter.calls)
	require.Equal(t, []time.Duration{2 * time.Second}, rec.delays)
	require.Equal(t, 0, jitterCalls)
	require.Equal(t, "ok", result.Text)
	require.Equal(t, 1, countUsageRows(t, st))
}

func TestCallCapsRetryAfterAt60Seconds(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: &providers.HTTPError{StatusCode: http.StatusTooManyRequests, Body: "slow", RetryAfter: "120"}},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "ok"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}
	jitterCalls := 0

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-cap",
		NodeID:    "node-cap",
		AgentRole: "planner",
		Sleep:     rec.sleep,
		Jitter:    func(d time.Duration) time.Duration { jitterCalls++; return d },
	})

	require.NoError(t, err)
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, []time.Duration{60 * time.Second}, rec.delays)
	require.Equal(t, 0, jitterCalls)
}

func TestCallRetriesHTTP500WithBackoffAndJitter(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: &providers.HTTPError{StatusCode: http.StatusInternalServerError, Body: "oops"}},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "ok"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}
	var jitterIn []time.Duration
	jitter := func(d time.Duration) time.Duration {
		jitterIn = append(jitterIn, d)
		return d + 150*time.Millisecond
	}

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-500",
		NodeID:    "node-500",
		AgentRole: "recon",
		Sleep:     rec.sleep,
		Jitter:    jitter,
	})

	require.NoError(t, err)
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, 2, adapter.calls)
	require.Equal(t, []time.Duration{500 * time.Millisecond}, jitterIn)
	require.Equal(t, []time.Duration{650 * time.Millisecond}, rec.delays)
	require.Equal(t, "ok", result.Text)
	require.Equal(t, 1, countUsageRows(t, st))
}

func TestCallDoesNotRetryNonRetryableHTTPError(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: &providers.HTTPError{StatusCode: http.StatusBadRequest, Body: "bad request"}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}
	jitterCalls := 0

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-400",
		NodeID:    "node-400",
		AgentRole: "recon",
		Sleep:     rec.sleep,
		Jitter:    func(d time.Duration) time.Duration { jitterCalls++; return d },
	})

	require.Error(t, err)
	var he *providers.HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusBadRequest, he.StatusCode)
	require.Equal(t, 1, result.Attempts)
	require.Equal(t, 1, adapter.calls)
	require.Empty(t, rec.delays)
	require.Equal(t, 0, jitterCalls)
	require.Zero(t, result.UsageRecordID)
	require.Equal(t, 0, countUsageRows(t, st))
}

func TestCallRetriesUntilExhausted(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: &providers.HTTPError{StatusCode: http.StatusInternalServerError, Body: "first"}},
		{err: &providers.HTTPError{StatusCode: http.StatusBadGateway, Body: "second"}},
		{err: &providers.HTTPError{StatusCode: http.StatusServiceUnavailable, Body: "third"}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-exhaust",
		NodeID:    "node-exhaust",
		AgentRole: "recon",
		Sleep:     rec.sleep,
		Jitter:    identityJitter,
	})

	require.Error(t, err)
	var he *providers.HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, "third", he.Body)
	require.Equal(t, 3, result.Attempts)
	require.Equal(t, 3, adapter.calls)
	require.Equal(t, []time.Duration{500 * time.Millisecond, time.Second}, rec.delays)
	require.Equal(t, 0, countUsageRows(t, st))
}

func TestCallMaxAttemptsOneDoesNotRetry(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: &providers.HTTPError{StatusCode: http.StatusInternalServerError, Body: "boom"}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}

	result, err := client.Call(context.Background(), CallRequest{
		Profile:     testProfile(protocol),
		Req:         providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:       "run-one",
		NodeID:      "node-one",
		AgentRole:   "recon",
		MaxAttempts: 1,
		Sleep:       rec.sleep,
		Jitter:      identityJitter,
	})

	require.Error(t, err)
	var he *providers.HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, 1, result.Attempts)
	require.Equal(t, 1, adapter.calls)
	require.Empty(t, rec.delays)
}

func TestCallRetriesNetworkError(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: errors.New("dial tcp 127.0.0.1:443: connect: connection refused")},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "ok"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-net",
		NodeID:    "node-net",
		AgentRole: "recon",
		Sleep:     rec.sleep,
		Jitter:    identityJitter,
	})

	require.NoError(t, err)
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, 2, adapter.calls)
	require.Equal(t, []time.Duration{500 * time.Millisecond}, rec.delays)
	require.Equal(t, "ok", result.Text)
	require.Equal(t, 1, countUsageRows(t, st))
}

func TestCallStopsWhenContextCancelledDuringSleep(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{err: errors.New("network down")},
		{err: errors.New("network down")},
		{err: errors.New("network down")},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}
	callCtx, cancel := context.WithCancel(context.Background())
	rec.fn = func(context.Context, time.Duration) error {
		cancel()
		return callCtx.Err()
	}

	result, err := client.Call(callCtx, CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-cancel",
		NodeID:    "node-cancel",
		AgentRole: "recon",
		Sleep:     rec.sleep,
		Jitter:    identityJitter,
	})

	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, result.Attempts)
	require.Equal(t, 1, adapter.calls)
	require.Len(t, rec.delays, 1)
	require.Equal(t, 0, countUsageRows(t, st))
}

func TestCallCancellationAfterPartialOutputRecordsUsage(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	callCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	adapter := &cancelingAdapter{protocol: protocol, cancel: cancel}
	client := testClient(protocol, adapter, st)

	result, err := client.Call(callCtx, CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:  "gpt-4o-mini",
			System: "12345678",
			Messages: []providers.Message{{
				Role:    providers.RoleUser,
				Content: []providers.ContentPart{{Type: "text", Text: "1234"}},
			}},
		},
		RunID:     "run-cancel-partial",
		NodeID:    "node-cancel-partial",
		AgentRole: "analyst",
	})
	if adapter.ch != nil {
		close(adapter.ch)
	}

	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, adapter.calls)
	require.Equal(t, "partial output", result.Text)
	require.Equal(t, providers.Usage{InputTokens: 3, OutputTokens: 4, TotalTokens: 7, Estimated: true}, result.Usage)
	require.NotZero(t, result.UsageRecordID)
	require.Equal(t, 1, countUsageRows(t, st))
	row := readUsageRow(t, st, result.UsageRecordID)
	require.Equal(t, "run-cancel-partial", row.runID.String)
	require.Equal(t, "node-cancel-partial", row.nodeID.String)
	require.Equal(t, "analyst", row.agentRole)
	require.Equal(t, 3, row.inputTokens)
	require.Equal(t, 4, row.outputTokens)
	require.Equal(t, 1, row.estimated)
}

func TestCallRecordsUsageWhenContextCancelledBeforeRecord(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, st)
	callCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixedNow := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)
	nowCalls := 0

	result, err := client.Call(callCtx, CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:    "gpt-4o-mini",
			Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}},
		},
		RunID:     "run-cancel-record",
		AgentRole: "reporter",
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
	require.Equal(t, 1, result.Attempts)
	require.NotZero(t, result.UsageRecordID)
	require.Equal(t, 1, countUsageRows(t, st))
	row := readUsageRow(t, st, result.UsageRecordID)
	require.Equal(t, "run-cancel-record", row.runID.String)
	require.Equal(t, "2026-12-17T16:00:00.000000000Z", row.createdAt)
}

func TestCallRetriesStreamErrorBeforeOutput(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{events: []providers.StreamEvent{{Type: providers.EventError, Error: "upstream reset"}}},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "recovered"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}
	fixedNow := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-stream",
		NodeID:    "node-stream",
		AgentRole: "analyst",
		Sleep:     rec.sleep,
		Jitter:    identityJitter,
		Now:       func() time.Time { return fixedNow },
	})

	require.NoError(t, err)
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, 2, adapter.calls)
	require.Equal(t, []time.Duration{500 * time.Millisecond}, rec.delays)
	require.Equal(t, "recovered", result.Text)
	require.Equal(t, "stop", result.StopReason)
	require.Equal(t, providers.Usage{InputTokens: 1, OutputTokens: 3, TotalTokens: 4, Estimated: true}, result.Usage)
	require.NotZero(t, result.UsageRecordID)
	require.Equal(t, 1, countUsageRows(t, st))
}

func TestCallStreamErrorBeforeOutputExhaustsAttempts(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{events: []providers.StreamEvent{{Type: providers.EventError, Error: "reset-1"}}},
		{events: []providers.StreamEvent{{Type: providers.EventError, Error: "reset-2"}}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}

	result, err := client.Call(context.Background(), CallRequest{
		Profile:     testProfile(protocol),
		Req:         providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:       "run-stream-exhaust",
		NodeID:      "node-stream-exhaust",
		AgentRole:   "analyst",
		MaxAttempts: 2,
		Sleep:       rec.sleep,
		Jitter:      identityJitter,
	})

	require.Error(t, err)
	require.ErrorContains(t, err, "reset-2")
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, 2, adapter.calls)
	require.Equal(t, []time.Duration{500 * time.Millisecond}, rec.delays)
	require.Zero(t, result.UsageRecordID)
	require.Equal(t, 0, countUsageRows(t, st))
}

func TestCallStreamErrorAfterOutputNotRetried(t *testing.T) {
	t.Run("text output is committed", func(t *testing.T) {
		st := newTestStore(t)
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{events: []providers.StreamEvent{
				{Type: providers.EventTextDelta, Text: "partial output"},
				{Type: providers.EventError, Error: "connection reset by peer"},
			}},
			{events: []providers.StreamEvent{
				{Type: providers.EventTextDelta, Text: "should not happen"},
				{Type: providers.EventDone},
			}},
		}}
		client := testClient(protocol, adapter, st)
		rec := &sleepRecorder{}
		jitterCalls := 0
		fixedNow := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)

		result, err := client.Call(context.Background(), CallRequest{
			Profile: testProfile(protocol),
			Req: providers.Request{
				Model:  "gpt-4o-mini",
				System: "12345678",
				Messages: []providers.Message{{
					Role:    providers.RoleUser,
					Content: []providers.ContentPart{{Type: "text", Text: "1234567890123456"}},
				}},
			},
			RunID:     "run-partial",
			NodeID:    "node-partial",
			AgentRole: "analyst",
			Sleep:     rec.sleep,
			Jitter:    func(d time.Duration) time.Duration { jitterCalls++; return d },
			Now:       func() time.Time { return fixedNow },
		})

		require.Error(t, err)
		require.ErrorContains(t, err, "connection reset by peer")
		require.Equal(t, 1, result.Attempts)
		require.Equal(t, 1, adapter.calls)
		require.Empty(t, rec.delays)
		require.Equal(t, 0, jitterCalls)
		require.Equal(t, "partial output", result.Text)
		require.Equal(t, providers.Usage{InputTokens: 6, OutputTokens: 4, TotalTokens: 10, Estimated: true}, result.Usage)
		require.NotZero(t, result.UsageRecordID)

		row := readUsageRow(t, st, result.UsageRecordID)
		require.Equal(t, "run-partial", row.runID.String)
		require.Equal(t, "node-partial", row.nodeID.String)
		require.Equal(t, "analyst", row.agentRole)
		require.Equal(t, "profile-1", row.providerProfileID)
		require.Equal(t, string(domain.ProtocolOpenAIChat), row.protocol)
		require.Equal(t, "gpt-4o-mini", row.model)
		require.Equal(t, 6, row.inputTokens)
		require.Equal(t, 4, row.outputTokens)
		require.Equal(t, 10, row.totalTokens)
		require.Equal(t, 1, row.estimated)
		require.Equal(t, 1, countUsageRows(t, st))
	})

	t.Run("tool call output is committed", func(t *testing.T) {
		st := newTestStore(t)
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{events: []providers.StreamEvent{
				{Type: providers.EventToolCall, ToolCall: &providers.ToolCall{ID: "tc-1", Name: "http_fetch", Arguments: `{"url":"https://target.test"}`}},
				{Type: providers.EventError, Error: "stream interrupted"},
			}},
			{events: []providers.StreamEvent{{Type: providers.EventTextDelta, Text: "should not happen"}, {Type: providers.EventDone}}},
		}}
		client := testClient(protocol, adapter, st)
		rec := &sleepRecorder{}

		result, err := client.Call(context.Background(), CallRequest{
			Profile:   testProfile(protocol),
			Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
			RunID:     "run-tool-partial",
			NodeID:    "node-tool-partial",
			AgentRole: "exploit",
			Sleep:     rec.sleep,
			Jitter:    identityJitter,
		})

		require.Error(t, err)
		require.ErrorContains(t, err, "stream interrupted")
		require.Equal(t, 1, result.Attempts)
		require.Equal(t, 1, adapter.calls)
		require.Empty(t, rec.delays)
		require.Len(t, result.ToolCalls, 1)
		require.Equal(t, "tc-1", result.ToolCalls[0].ID)
		require.Equal(t, providers.Usage{InputTokens: 1, OutputTokens: 0, TotalTokens: 1, Estimated: true}, result.Usage)
		require.NotZero(t, result.UsageRecordID)
		require.Equal(t, 1, countUsageRows(t, st))
	})

	t.Run("usage event before stream error is recorded", func(t *testing.T) {
		st := newTestStore(t)
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{events: []providers.StreamEvent{
				{Type: providers.EventTextDelta, Text: "partial"},
				{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 7, OutputTokens: 3, Estimated: false}},
				{Type: providers.EventError, Error: "cut"},
			}},
			{events: []providers.StreamEvent{{Type: providers.EventDone}}},
		}}
		client := testClient(protocol, adapter, st)
		rec := &sleepRecorder{}

		result, err := client.Call(context.Background(), CallRequest{
			Profile:   testProfile(protocol),
			Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
			RunID:     "run-usage-partial",
			NodeID:    "node-usage-partial",
			AgentRole: "verifier",
			Sleep:     rec.sleep,
			Jitter:    identityJitter,
		})

		require.Error(t, err)
		require.ErrorContains(t, err, "cut")
		require.Equal(t, 1, result.Attempts)
		require.Equal(t, 1, adapter.calls)
		require.Equal(t, providers.Usage{InputTokens: 7, OutputTokens: 3, TotalTokens: 10, Estimated: false}, result.Usage)
		require.NotZero(t, result.UsageRecordID)
		row := readUsageRow(t, st, result.UsageRecordID)
		require.Equal(t, 7, row.inputTokens)
		require.Equal(t, 3, row.outputTokens)
		require.Equal(t, 10, row.totalTokens)
		require.Equal(t, 0, row.estimated)
	})
}

func TestCallUnsupportedProtocolDoesNotRetry(t *testing.T) {
	st := newTestStore(t)
	client := New(providers.NewRegistryWith(map[domain.Protocol]providers.Adapter{}), st)
	rec := &sleepRecorder{}
	jitterCalls := 0

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(domain.ProtocolAnthropicMessages),
		Req:     providers.Request{Model: "m"},
		Sleep:   rec.sleep,
		Jitter:  func(d time.Duration) time.Duration { jitterCalls++; return d },
	})

	require.Error(t, err)
	require.ErrorContains(t, err, "unsupported provider protocol")
	require.Equal(t, 0, result.Attempts)
	require.Empty(t, rec.delays)
	require.Equal(t, 0, jitterCalls)
	require.Equal(t, 0, countUsageRows(t, st))
}

func TestCallRedactsCredentialsFromErrors(t *testing.T) {
	key := "sk-super-secret"
	extra := "extra-secret"
	creds := providers.Credentials{APIKey: key, ExtraHeaders: map[string]string{"X-Secret": extra}}

	t.Run("immediate error", func(t *testing.T) {
		st := newTestStore(t)
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{err: &providers.HTTPError{StatusCode: http.StatusBadRequest, Body: "rejected key " + key + " header " + extra, RetryAfter: "5"}},
		}}
		client := testClient(protocol, adapter, st)
		rec := &sleepRecorder{}

		result, err := client.Call(context.Background(), CallRequest{
			Profile: testProfile(protocol),
			Creds:   creds,
			Req:     providers.Request{Model: "gpt-4o-mini"},
			RunID:   "run-redact",
			Sleep:   rec.sleep,
		})

		require.Error(t, err)
		require.NotContains(t, err.Error(), key)
		require.NotContains(t, err.Error(), extra)
		require.Contains(t, err.Error(), "[redacted]")
		var he *providers.HTTPError
		require.ErrorAs(t, err, &he)
		require.Equal(t, http.StatusBadRequest, he.StatusCode)
		require.Equal(t, "5", he.RetryAfter)
		require.Contains(t, he.Body, "[redacted]")
		require.NotContains(t, he.Body, key)
		require.NotContains(t, he.Body, extra)
		require.Equal(t, 1, result.Attempts)
		require.Equal(t, 1, adapter.calls)
		require.Empty(t, rec.delays)
	})

	t.Run("stream error after output", func(t *testing.T) {
		st := newTestStore(t)
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{events: []providers.StreamEvent{
				{Type: providers.EventTextDelta, Text: "partial"},
				{Type: providers.EventError, Error: "upstream rejected " + key + " / " + extra},
			}},
		}}
		client := testClient(protocol, adapter, st)
		rec := &sleepRecorder{}

		result, err := client.Call(context.Background(), CallRequest{
			Profile:   testProfile(protocol),
			Creds:     creds,
			Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
			RunID:     "run-redact-stream",
			AgentRole: "analyst",
			Sleep:     rec.sleep,
			Jitter:    identityJitter,
		})

		require.Error(t, err)
		require.NotContains(t, err.Error(), key)
		require.NotContains(t, err.Error(), extra)
		require.Contains(t, err.Error(), "[redacted]")
		require.Equal(t, 1, result.Attempts)
		require.Equal(t, 1, adapter.calls)
		require.NotZero(t, result.UsageRecordID)
		require.Equal(t, 1, countUsageRows(t, st))
	})
}

func TestCallWithNilStoreSkipsUsageRecord(t *testing.T) {
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{{events: []providers.StreamEvent{
		{Type: providers.EventTextDelta, Text: "ok"},
		{Type: providers.EventDone, StopReason: "stop"},
	}}}}
	client := testClient(protocol, adapter, nil)

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini"},
		RunID:     "run-nil-store",
		AgentRole: "reporter",
	})

	require.NoError(t, err)
	require.Equal(t, "ok", result.Text)
	require.Equal(t, 1, result.Attempts)
	require.Zero(t, result.UsageRecordID)
	require.True(t, result.Usage.Estimated)
	require.Equal(t, 1, result.Usage.OutputTokens)
}

func TestCallClientDefaultsAndRequestOverrides(t *testing.T) {
	t.Run("client defaults are used when request overrides are nil", func(t *testing.T) {
		st := newTestStore(t)
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{err: &providers.HTTPError{StatusCode: http.StatusInternalServerError, Body: "oops"}},
			{events: []providers.StreamEvent{
				{Type: providers.EventTextDelta, Text: "ok"},
				{Type: providers.EventDone, StopReason: "stop"},
			}},
		}}
		client := New(providers.NewRegistryWith(map[domain.Protocol]providers.Adapter{protocol: adapter}), st)
		clientRec := &sleepRecorder{}
		clientNow := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
		client.Sleep = clientRec.sleep
		client.Jitter = identityJitter
		client.Now = func() time.Time { return clientNow }

		result, err := client.Call(context.Background(), CallRequest{
			Profile:   testProfile(protocol),
			Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
			RunID:     "run-client-defaults",
			AgentRole: "recon",
		})

		require.NoError(t, err)
		require.Equal(t, 2, result.Attempts)
		require.Equal(t, []time.Duration{500 * time.Millisecond}, clientRec.delays)
		require.NotZero(t, result.UsageRecordID)
		row := readUsageRow(t, st, result.UsageRecordID)
		require.Equal(t, "2026-12-17T15:00:00.000000000Z", row.createdAt)
	})

	t.Run("request overrides take precedence over client", func(t *testing.T) {
		st := newTestStore(t)
		protocol := domain.ProtocolOpenAIChat
		adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
			{err: &providers.HTTPError{StatusCode: http.StatusInternalServerError, Body: "oops"}},
			{events: []providers.StreamEvent{
				{Type: providers.EventTextDelta, Text: "ok"},
				{Type: providers.EventDone, StopReason: "stop"},
			}},
		}}
		client := New(providers.NewRegistryWith(map[domain.Protocol]providers.Adapter{protocol: adapter}), st)
		clientRec := &sleepRecorder{}
		client.Sleep = clientRec.sleep
		client.Jitter = identityJitter
		client.Now = func() time.Time { return time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC) }
		reqRec := &sleepRecorder{}
		reqNow := time.Date(2026, 12, 18, 16, 1, 2, 0, time.UTC)

		result, err := client.Call(context.Background(), CallRequest{
			Profile:   testProfile(protocol),
			Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
			RunID:     "run-request-overrides",
			AgentRole: "recon",
			Sleep:     reqRec.sleep,
			Jitter:    func(d time.Duration) time.Duration { return d + 100*time.Millisecond },
			Now:       func() time.Time { return reqNow },
		})

		require.NoError(t, err)
		require.Equal(t, 2, result.Attempts)
		require.Empty(t, clientRec.delays)
		require.Equal(t, []time.Duration{600 * time.Millisecond}, reqRec.delays)
		require.NotZero(t, result.UsageRecordID)
		row := readUsageRow(t, st, result.UsageRecordID)
		require.Equal(t, "2026-12-18T16:01:02.000000000Z", row.createdAt)
	})
}

func TestCallRetriesTruncatedStreamBeforeOutput(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "recovered"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}

	result, err := client.Call(context.Background(), CallRequest{
		Profile:   testProfile(protocol),
		Req:       providers.Request{Model: "gpt-4o-mini", Messages: []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "hi"}}}}},
		RunID:     "run-truncated-retry",
		NodeID:    "node-truncated-retry",
		AgentRole: "analyst",
		Sleep:     rec.sleep,
		Jitter:    identityJitter,
		Now:       func() time.Time { return time.Date(2026, 12, 17, 17, 0, 0, 0, time.UTC) },
	})

	require.NoError(t, err)
	require.Equal(t, 2, result.Attempts)
	require.Equal(t, 2, adapter.calls)
	require.Equal(t, []time.Duration{500 * time.Millisecond}, rec.delays)
	require.Equal(t, "recovered", result.Text)
	require.Equal(t, "stop", result.StopReason)
	require.Equal(t, providers.Usage{InputTokens: 1, OutputTokens: 3, TotalTokens: 4, Estimated: true}, result.Usage)
	require.NotZero(t, result.UsageRecordID)
	require.Equal(t, 1, countUsageRows(t, st))
}

func TestCallTruncatedStreamAfterOutputReturnsError(t *testing.T) {
	st := newTestStore(t)
	protocol := domain.ProtocolOpenAIChat
	adapter := &fakeAdapter{protocol: protocol, steps: []adapterStep{
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "partial output"},
		}},
		{events: []providers.StreamEvent{
			{Type: providers.EventTextDelta, Text: "should not happen"},
			{Type: providers.EventDone, StopReason: "stop"},
		}},
	}}
	client := testClient(protocol, adapter, st)
	rec := &sleepRecorder{}
	jitterCalls := 0

	result, err := client.Call(context.Background(), CallRequest{
		Profile: testProfile(protocol),
		Req: providers.Request{
			Model:  "gpt-4o-mini",
			System: "12345678",
			Messages: []providers.Message{{
				Role:    providers.RoleUser,
				Content: []providers.ContentPart{{Type: "text", Text: "1234567890123456"}},
			}},
		},
		RunID:     "run-truncated",
		NodeID:    "node-truncated",
		AgentRole: "analyst",
		Sleep:     rec.sleep,
		Jitter:    func(d time.Duration) time.Duration { jitterCalls++; return d },
		Now:       func() time.Time { return time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC) },
	})

	require.Error(t, err)
	require.ErrorContains(t, err, "stream ended before completion")
	require.Equal(t, 1, result.Attempts)
	require.Equal(t, 1, adapter.calls)
	require.Empty(t, rec.delays)
	require.Equal(t, 0, jitterCalls)
	require.Equal(t, "partial output", result.Text)
	require.Equal(t, providers.Usage{InputTokens: 6, OutputTokens: 4, TotalTokens: 10, Estimated: true}, result.Usage)
	require.NotZero(t, result.UsageRecordID)
	require.Equal(t, 1, countUsageRows(t, st))
	row := readUsageRow(t, st, result.UsageRecordID)
	require.Equal(t, "run-truncated", row.runID.String)
	require.Equal(t, "node-truncated", row.nodeID.String)
	require.Equal(t, 6, row.inputTokens)
	require.Equal(t, 4, row.outputTokens)
	require.Equal(t, 1, row.estimated)
}

func TestDefaultJitterWithinBounds(t *testing.T) {
	for i := 0; i < 200; i++ {
		d := defaultJitter(500 * time.Millisecond)
		require.GreaterOrEqual(t, d, 400*time.Millisecond)
		require.LessOrEqual(t, d, 600*time.Millisecond)
	}
}

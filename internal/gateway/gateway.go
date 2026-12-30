package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/store"
)

const (
	defaultMaxAttempts = 3
	maxRetryAfter      = 60 * time.Second
	usageRecordTimeout = 5 * time.Second
	captureTimeout     = 2 * time.Second
)

// DeltaKind classifies a live streaming delta forwarded to a DeltaSink.
type DeltaKind int

const (
	// DeltaStreamStart is emitted once at the start of each provider stream
	// attempt (before any text/reasoning), so sinks can reset per-attempt state.
	DeltaStreamStart DeltaKind = iota
	// DeltaText is an incremental response-text delta.
	DeltaText
	// DeltaReasoning is an incremental reasoning/thinking delta.
	DeltaReasoning
)

// DeltaSink receives live streaming deltas during a provider call. It is called
// sequentially from the stream-consume goroutine; implementations must be fast
// and non-blocking. Optional: nil disables live streaming for a call.
type DeltaSink func(kind DeltaKind, text string)

// CallRequest describes one provider call. Optional fields override the
// corresponding Client defaults; MaxAttempts <= 0 defaults to 3.
type CallRequest struct {
	Profile       domain.ProviderProfile
	Creds         providers.Credentials
	Req           providers.Request
	RunID         string
	NodeID        string
	AgentRole     string
	PromptVersion string
	// Chat attribution for calls without a run: ThreadSource is supervisor or
	// assistant, ThreadID the chat thread, EngagementID the supervisor's
	// engagement (empty for the assistant). Ignored when RunID is set.
	ThreadSource domain.TrajectorySource
	ThreadID     string
	EngagementID string
	MaxAttempts  int
	Now          func() time.Time
	Sleep        func(context.Context, time.Duration) error
	Jitter       func(time.Duration) time.Duration
	// DeltaSink, when non-nil, receives live text/reasoning deltas during the
	// call for progressive streaming to a client. It never affects the result.
	DeltaSink DeltaSink
	// ExpectJSON marks a call whose caller will parse the response as a strict
	// JSON object. The provider-failover wrapper uses it to treat a successful
	// call whose body is not valid JSON (a common flaky-model failure) as a
	// reason to retry on the next provider. It never affects the call itself.
	ExpectJSON bool
}

// CallCapture is one provider attempt observed by the gateway for trajectory
// capture. It never includes provider credentials; callers (the Capturer)
// must redact and persist it best-effort.
type CallCapture struct {
	RunID              string
	ThreadSource       domain.TrajectorySource
	ThreadID           string
	EngagementID       string
	NodeID             string
	AgentRole          string
	PromptVersion      string
	ProviderProfileID  string
	Protocol           string
	Model              string
	Attempt            int
	System             string
	Messages           []providers.Message
	Tools              []providers.ToolSpec
	MaxTokens          int
	Temperature        *float64
	ResponseText       string
	ToolCalls          []providers.ToolCall
	ReasoningText      string
	StopReason         string
	Usage              providers.Usage
	Error              string
	LatencyMS          int
	ProviderRequestID  string
	ReasoningAvailable bool
}

// Capturer receives every provider attempt for trajectory capture. Capture is
// best-effort: returned errors never affect the LLM call result.
type Capturer interface {
	CaptureCall(ctx context.Context, rec CallCapture) error
}

// CallResult is the outcome of a provider call. On errors after partial
// stream output, Text, ToolCalls, Usage and UsageRecordID may still be set.
type CallResult struct {
	Text               string
	ToolCalls          []providers.ToolCall
	Usage              providers.Usage
	UsageRecordID      int64
	StopReason         string
	Attempts           int
	ReasoningText      string
	ReasoningAvailable bool
}

// Client executes provider calls with retries and usage recording.
type Client struct {
	Registry *providers.Registry
	Store    *store.Store
	Capturer Capturer
	// SystemPromptSuffix is appended to every provider request's system prompt
	// before dispatch (global operator override across agents/providers).
	// When SystemPromptSuffixFunc is set it is evaluated per call so settings
	// edited through the UI take effect without restarting rtw.
	SystemPromptSuffix     string
	SystemPromptSuffixFunc func(context.Context) string
	Now                    func() time.Time
	Sleep                  func(context.Context, time.Duration) error
	Jitter                 func(time.Duration) time.Duration
}

func New(reg *providers.Registry, st *store.Store) *Client {
	return &Client{Registry: reg, Store: st}
}

func appendSystemPromptSuffix(base, suffix string) string {
	if strings.TrimSpace(suffix) == "" {
		return base
	}
	if strings.TrimSpace(base) == "" {
		return suffix
	}
	return strings.TrimRight(base, "\n") + "\n\n" + strings.TrimLeft(suffix, "\n")
}

// Call invokes the adapter selected by the profile protocol, retrying
// retryable HTTP/network/stream failures with backoff and jitter, collecting
// streamed text and tool calls, and persisting usage records.
func (c *Client) Call(ctx context.Context, req CallRequest) (CallResult, error) {
	var result CallResult
	if c == nil {
		return result, errors.New("gateway client is nil")
	}
	suffix := c.SystemPromptSuffix
	if c.SystemPromptSuffixFunc != nil {
		ctxForSuffix := ctx
		if ctxForSuffix == nil {
			ctxForSuffix = context.Background()
		}
		suffix = c.SystemPromptSuffixFunc(ctxForSuffix)
	}
	req.Req.System = appendSystemPromptSuffix(req.Req.System, suffix)

	nowFn := time.Now
	if c.Now != nil {
		nowFn = c.Now
	}
	if req.Now != nil {
		nowFn = req.Now
	}

	sleepFn := defaultSleep
	if c.Sleep != nil {
		sleepFn = c.Sleep
	}
	if req.Sleep != nil {
		sleepFn = req.Sleep
	}

	jitterFn := defaultJitter
	if c.Jitter != nil {
		jitterFn = c.Jitter
	}
	if req.Jitter != nil {
		jitterFn = req.Jitter
	}

	maxAttempts := req.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}

	if c.Registry == nil {
		return result, errors.New("provider registry is nil")
	}
	adapter, err := c.Registry.Adapter(req.Profile.Protocol)
	if err != nil {
		return result, redactError(err, req.Creds)
	}

	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		result.Attempts = attempt
		attemptStart := nowFn()
		attemptIndex := attempt - 1

		ch, err := adapter.Stream(ctx, req.Profile, req.Creds, req.Req)
		if err != nil {
			latency := elapsedMS(nowFn, attemptStart)
			if ctxErr := ctx.Err(); ctxErr != nil {
				c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
					errorText: redactedErrorString(ctxErr, req.Creds),
					latencyMS: latency,
				})
				return result, ctxErr
			}
			redactedErr := redactError(err, req.Creds)
			retryable, retryAfter := classifyError(err, nowFn())
			if !retryable || attempt >= maxAttempts {
				c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
					errorText: redactedErr.Error(),
					latencyMS: latency,
				})
				return result, redactedErr
			}
			c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
				errorText: redactedErr.Error(),
				latencyMS: latency,
			})
			delay := retryDelay(attempt, retryAfter, jitterFn)
			if sleepErr := sleepFn(ctx, delay); sleepErr != nil {
				return result, sleepErr
			}
			continue
		}
		if ch == nil {
			nilErr := errors.New("provider adapter returned nil stream")
			c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
				errorText: nilErr.Error(),
				latencyMS: elapsedMS(nowFn, attemptStart),
			})
			return result, nilErr
		}

		att := consumeStream(ctx, ch, req.DeltaSink)
		if att.ctxErr != nil {
			result.Text = att.text
			result.ReasoningText = att.reasoning
			result.ReasoningAvailable = att.reasoningAvailable
			result.ToolCalls = att.toolCalls
			result.StopReason = att.stopReason
			if att.text == "" && len(att.toolCalls) == 0 {
				c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
					text:               att.text,
					toolCalls:          att.toolCalls,
					reasoning:          att.reasoning,
					reasoningAvailable: att.reasoningAvailable,
					stopReason:         att.stopReason,
					errorText:          redactedErrorString(att.ctxErr, req.Creds),
					latencyMS:          elapsedMS(nowFn, attemptStart),
				})
				return result, att.ctxErr
			}
			// Context cancellation after output was committed is finalized
			// like a committed stream error: estimate usage when needed,
			// persist it with a detached context, and do not retry.
			usage := finalizeUsage(att.usage, req.Req, req.Profile.Protocol, att.text)
			result.Usage = usage
			latency := elapsedMS(nowFn, attemptStart)
			recordID, recErr := c.recordUsage(ctx, req, usage, latency, nowFn)
			result.UsageRecordID = recordID
			if recErr != nil {
				finalErr := redactError(errors.Join(att.ctxErr, fmt.Errorf("record usage: %w", recErr)), req.Creds)
				c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
					text:               att.text,
					toolCalls:          att.toolCalls,
					reasoning:          att.reasoning,
					reasoningAvailable: att.reasoningAvailable,
					stopReason:         att.stopReason,
					usage:              usage,
					errorText:          finalErr.Error(),
					latencyMS:          latency,
				})
				return result, finalErr
			}
			c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
				text:               att.text,
				toolCalls:          att.toolCalls,
				reasoning:          att.reasoning,
				reasoningAvailable: att.reasoningAvailable,
				stopReason:         att.stopReason,
				usage:              usage,
				errorText:          redactedErrorString(att.ctxErr, req.Creds),
				latencyMS:          latency,
			})
			return result, att.ctxErr
		}

		if att.streamErr != nil {
			committed := att.text != "" || len(att.toolCalls) > 0
			streamErr := redactError(att.streamErr, req.Creds)
			latency := elapsedMS(nowFn, attemptStart)
			if !committed {
				c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
					text:               att.text,
					toolCalls:          att.toolCalls,
					reasoning:          att.reasoning,
					reasoningAvailable: att.reasoningAvailable,
					stopReason:         att.stopReason,
					errorText:          streamErr.Error(),
					latencyMS:          latency,
				})
				if attempt >= maxAttempts {
					return result, streamErr
				}
				delay := retryDelay(attempt, 0, jitterFn)
				if sleepErr := sleepFn(ctx, delay); sleepErr != nil {
					return result, sleepErr
				}
				continue
			}

			usage := finalizeUsage(att.usage, req.Req, req.Profile.Protocol, att.text)
			result.Text = att.text
			result.ReasoningText = att.reasoning
			result.ReasoningAvailable = att.reasoningAvailable
			result.ToolCalls = att.toolCalls
			result.Usage = usage
			result.StopReason = att.stopReason
			recordID, recErr := c.recordUsage(ctx, req, usage, latency, nowFn)
			result.UsageRecordID = recordID
			if recErr != nil {
				finalErr := redactError(errors.Join(streamErr, fmt.Errorf("record usage: %w", recErr)), req.Creds)
				c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
					text:               att.text,
					toolCalls:          att.toolCalls,
					reasoning:          att.reasoning,
					reasoningAvailable: att.reasoningAvailable,
					stopReason:         att.stopReason,
					usage:              usage,
					errorText:          finalErr.Error(),
					latencyMS:          latency,
				})
				return result, finalErr
			}
			c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
				text:               att.text,
				toolCalls:          att.toolCalls,
				reasoning:          att.reasoning,
				reasoningAvailable: att.reasoningAvailable,
				stopReason:         att.stopReason,
				usage:              usage,
				errorText:          streamErr.Error(),
				latencyMS:          latency,
			})
			return result, streamErr
		}

		usage := finalizeUsage(att.usage, req.Req, req.Profile.Protocol, att.text)
		result.Text = att.text
		result.ReasoningText = att.reasoning
		result.ReasoningAvailable = att.reasoningAvailable
		result.ToolCalls = att.toolCalls
		result.Usage = usage
		result.StopReason = att.stopReason
		latency := elapsedMS(nowFn, attemptStart)
		recordID, recErr := c.recordUsage(ctx, req, usage, latency, nowFn)
		result.UsageRecordID = recordID
		if recErr != nil {
			finalErr := redactError(fmt.Errorf("record usage: %w", recErr), req.Creds)
			c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
				text:               att.text,
				toolCalls:          att.toolCalls,
				reasoning:          att.reasoning,
				reasoningAvailable: att.reasoningAvailable,
				stopReason:         att.stopReason,
				usage:              usage,
				errorText:          finalErr.Error(),
				latencyMS:          latency,
			})
			return result, finalErr
		}
		c.captureAttempt(ctx, req, attemptIndex, captureAttemptResult{
			text:               att.text,
			toolCalls:          att.toolCalls,
			reasoning:          att.reasoning,
			reasoningAvailable: att.reasoningAvailable,
			stopReason:         att.stopReason,
			usage:              usage,
			latencyMS:          latency,
		})
		return result, nil
	}
}

type attemptResult struct {
	text               string
	toolCalls          []providers.ToolCall
	reasoning          string
	reasoningAvailable bool
	usage              *providers.Usage
	stopReason         string
	sawDone            bool
	streamErr          error
	ctxErr             error
}

func consumeStream(ctx context.Context, ch <-chan providers.StreamEvent, sink DeltaSink) attemptResult {
	var res attemptResult
	var text strings.Builder
	var reasoning strings.Builder
	if sink != nil {
		sink(DeltaStreamStart, "")
	}
	for {
		select {
		case <-ctx.Done():
			if res.sawDone {
				res.text = text.String()
				res.reasoning = reasoning.String()
				drainStream(ch)
				return res
			}
			res.ctxErr = ctx.Err()
			res.text = text.String()
			res.reasoning = reasoning.String()
			drainStream(ch)
			return res
		case ev, ok := <-ch:
			if !ok {
				res.text = text.String()
				res.reasoning = reasoning.String()
				if !res.sawDone {
					if ctxErr := ctx.Err(); ctxErr != nil {
						res.ctxErr = ctxErr
					} else {
						res.streamErr = errors.New("stream ended before completion")
					}
				}
				return res
			}
			switch ev.Type {
			case providers.EventTextDelta:
				text.WriteString(ev.Text)
				if sink != nil && ev.Text != "" {
					sink(DeltaText, ev.Text)
				}
			case providers.EventReasoningDelta:
				reasoning.WriteString(ev.Text)
				res.reasoningAvailable = true
				if sink != nil && ev.Text != "" {
					sink(DeltaReasoning, ev.Text)
				}
			case providers.EventToolCall:
				if ev.ToolCall != nil {
					tc := *ev.ToolCall
					res.toolCalls = append(res.toolCalls, tc)
				}
			case providers.EventUsage:
				if ev.Usage != nil {
					u := *ev.Usage
					res.usage = &u
				}
			case providers.EventDone:
				res.sawDone = true
				res.stopReason = ev.StopReason
			case providers.EventError:
				res.text = text.String()
				res.reasoning = reasoning.String()
				msg := strings.TrimSpace(ev.Error)
				if msg == "" {
					res.streamErr = errors.New("provider stream error")
				} else {
					res.streamErr = fmt.Errorf("provider stream error: %s", msg)
				}
				drainStream(ch)
				return res
			}
		}
	}
}

func drainStream(ch <-chan providers.StreamEvent) {
	go func() {
		for range ch {
		}
	}()
}

type captureAttemptResult struct {
	text               string
	toolCalls          []providers.ToolCall
	reasoning          string
	reasoningAvailable bool
	stopReason         string
	usage              providers.Usage
	errorText          string
	latencyMS          int
}

// captureAttempt invokes the optional Capturer for one attempt with a detached
// context and a short timeout. Capture is best-effort: errors are ignored and
// never alter the LLM call result or error. The capture record never carries
// provider credentials.
func (c *Client) captureAttempt(ctx context.Context, req CallRequest, attempt int, res captureAttemptResult) {
	if c == nil || c.Capturer == nil {
		return
	}
	rec := CallCapture{
		RunID:              req.RunID,
		ThreadSource:       req.ThreadSource,
		ThreadID:           req.ThreadID,
		EngagementID:       req.EngagementID,
		NodeID:             req.NodeID,
		AgentRole:          req.AgentRole,
		PromptVersion:      req.PromptVersion,
		ProviderProfileID:  req.Profile.ID,
		Protocol:           string(req.Profile.Protocol),
		Model:              req.Req.Model,
		Attempt:            attempt,
		System:             req.Req.System,
		Messages:           cloneCaptureMessages(req.Req.Messages),
		Tools:              cloneCaptureTools(req.Req.Tools),
		MaxTokens:          req.Req.MaxTokens,
		Temperature:        cloneFloat64Ptr(req.Req.Temperature),
		ResponseText:       res.text,
		ToolCalls:          append([]providers.ToolCall(nil), res.toolCalls...),
		ReasoningText:      res.reasoning,
		StopReason:         res.stopReason,
		Usage:              res.usage,
		Error:              res.errorText,
		LatencyMS:          res.latencyMS,
		ReasoningAvailable: res.reasoningAvailable,
	}
	captureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), captureTimeout)
	defer cancel()
	_ = c.Capturer.CaptureCall(captureCtx, rec)
}

func cloneCaptureMessages(in []providers.Message) []providers.Message {
	if len(in) == 0 {
		return nil
	}
	out := make([]providers.Message, len(in))
	for i, m := range in {
		cp := m
		if len(m.Content) > 0 {
			cp.Content = append([]providers.ContentPart(nil), m.Content...)
		}
		out[i] = cp
	}
	return out
}

func cloneCaptureTools(in []providers.ToolSpec) []providers.ToolSpec {
	if len(in) == 0 {
		return nil
	}
	out := make([]providers.ToolSpec, len(in))
	for i, t := range in {
		cp := t
		if t.InputSchema != nil {
			cp.InputSchema = append(json.RawMessage(nil), t.InputSchema...)
		}
		out[i] = cp
	}
	return out
}

func cloneFloat64Ptr(in *float64) *float64 {
	if in == nil {
		return nil
	}
	v := *in
	return &v
}

func redactedErrorString(err error, creds providers.Credentials) string {
	if err == nil {
		return ""
	}
	return redactError(err, creds).Error()
}

func classifyError(err error, now time.Time) (retryable bool, retryAfter time.Duration) {
	var httpErr *providers.HTTPError
	if errors.As(err, &httpErr) {
		if !providers.IsRetryableStatus(httpErr.StatusCode) {
			return false, 0
		}
		return true, providers.ParseRetryAfter(httpErr.RetryAfter, now)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false, 0
	}
	return true, 0
}

func retryDelay(attempt int, retryAfter time.Duration, jitter func(time.Duration) time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter > maxRetryAfter {
			return maxRetryAfter
		}
		return retryAfter
	}
	delay := providers.Backoff(attempt-1, 0)
	if jitter != nil {
		delay = jitter(delay)
	}
	if delay < 0 {
		return 0
	}
	return delay
}

func finalizeUsage(usage *providers.Usage, req providers.Request, protocol domain.Protocol, text string) providers.Usage {
	if usage != nil && !isZeroUsage(*usage) {
		u := *usage
		if u.TotalTokens == 0 {
			u = providers.WithTotal(protocol, u)
		}
		return u
	}
	inputChars := len(req.System)
	for _, m := range req.Messages {
		for _, part := range m.Content {
			inputChars += len(part.Text) + len(part.Arguments) + len(part.Output)
		}
	}
	if len(req.Tools) > 0 {
		if b, err := json.Marshal(req.Tools); err == nil {
			inputChars += len(b)
		}
	}
	inputTokens := 0
	if inputChars > 0 {
		inputTokens = (inputChars + 3) / 4
	}
	outputTokens := 0
	if len(text) > 0 {
		outputTokens = (len(text) + 3) / 4
	}
	estimated := providers.Usage{InputTokens: inputTokens, OutputTokens: outputTokens, Estimated: true}
	return providers.WithTotal(protocol, estimated)
}

func isZeroUsage(u providers.Usage) bool {
	return !u.Estimated &&
		u.InputTokens == 0 &&
		u.OutputTokens == 0 &&
		u.CacheReadTokens == 0 &&
		u.CacheWriteTokens == 0 &&
		u.ReasoningTokens == 0 &&
		u.TotalTokens == 0
}

func (c *Client) recordUsage(ctx context.Context, req CallRequest, usage providers.Usage, latencyMS int, now func() time.Time) (int64, error) {
	if c.Store == nil {
		return 0, nil
	}
	// Persist with a short detached context so cancellation of the provider
	// call does not lose usage for a completed or partially committed stream.
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), usageRecordTimeout)
	defer cancel()
	rec := domain.UsageRecord{
		RunID:             req.RunID,
		NodeID:            req.NodeID,
		AgentRole:         req.AgentRole,
		ProviderProfileID: req.Profile.ID,
		Protocol:          req.Profile.Protocol,
		Model:             req.Req.Model,
		InputTokens:       usage.InputTokens,
		OutputTokens:      usage.OutputTokens,
		CacheReadTokens:   usage.CacheReadTokens,
		CacheWriteTokens:  usage.CacheWriteTokens,
		ReasoningTokens:   usage.ReasoningTokens,
		TotalTokens:       usage.TotalTokens,
		Estimated:         usage.Estimated,
		LatencyMS:         latencyMS,
		CreatedAt:         now().UTC(),
	}
	return c.Store.InsertUsage(recCtx, rec)
}

func elapsedMS(now func() time.Time, start time.Time) int {
	d := now().Sub(start)
	if d <= 0 {
		return 0
	}
	return int(d / time.Millisecond)
}

func redactError(err error, creds providers.Credentials) error {
	if err == nil {
		return nil
	}
	redact := func(s string) string {
		if creds.APIKey != "" {
			s = strings.ReplaceAll(s, creds.APIKey, "[redacted]")
		}
		for _, value := range creds.ExtraHeaders {
			if value != "" {
				s = strings.ReplaceAll(s, value, "[redacted]")
			}
		}
		return s
	}

	var httpErr *providers.HTTPError
	if errors.As(err, &httpErr) {
		redactedBody := redact(httpErr.Body)
		msg := err.Error()
		redactedMsg := redact(msg)
		if redactedBody == httpErr.Body && redactedMsg == msg {
			return err
		}
		copied := *httpErr
		copied.Body = redactedBody
		if err == httpErr {
			return &copied
		}
		return &redactedError{msg: redactedMsg, err: &copied}
	}

	msg := err.Error()
	redacted := redact(msg)
	if redacted == msg {
		return err
	}
	return &redactedError{msg: redacted, err: err}
}

// redactedError preserves the underlying error chain while exposing only the
// redacted message to callers.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }

func (e *redactedError) Unwrap() error { return e.err }

func defaultSleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func defaultJitter(d time.Duration) time.Duration {
	factor := 0.8 + rand.Float64()*0.4
	return time.Duration(float64(d) * factor)
}

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
)

const (
	defaultMaxAttempts = 3
	maxRetryAfter      = 60 * time.Second
	usageRecordTimeout = 5 * time.Second
)

// CallRequest describes one provider call. Optional fields override the
// corresponding Client defaults; MaxAttempts <= 0 defaults to 3.
type CallRequest struct {
	Profile     domain.ProviderProfile
	Creds       providers.Credentials
	Req         providers.Request
	RunID       string
	NodeID      string
	AgentRole   string
	MaxAttempts int
	Now         func() time.Time
	Sleep       func(context.Context, time.Duration) error
	Jitter      func(time.Duration) time.Duration
}

// CallResult is the outcome of a provider call. On errors after partial
// stream output, Text, ToolCalls, Usage and UsageRecordID may still be set.
type CallResult struct {
	Text          string
	ToolCalls     []providers.ToolCall
	Usage         providers.Usage
	UsageRecordID int64
	StopReason    string
	Attempts      int
}

// Client executes provider calls with retries and usage recording.
type Client struct {
	Registry *providers.Registry
	Store    *store.Store
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration) error
	Jitter   func(time.Duration) time.Duration
}

func New(reg *providers.Registry, st *store.Store) *Client {
	return &Client{Registry: reg, Store: st}
}

// Call invokes the adapter selected by the profile protocol, retrying
// retryable HTTP/network/stream failures with backoff and jitter, collecting
// streamed text and tool calls, and persisting usage records.
func (c *Client) Call(ctx context.Context, req CallRequest) (CallResult, error) {
	var result CallResult
	if c == nil {
		return result, errors.New("gateway client is nil")
	}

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

		ch, err := adapter.Stream(ctx, req.Profile, req.Creds, req.Req)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return result, ctxErr
			}
			retryable, retryAfter := classifyError(err, nowFn())
			if !retryable || attempt >= maxAttempts {
				return result, redactError(err, req.Creds)
			}
			delay := retryDelay(attempt, retryAfter, jitterFn)
			if sleepErr := sleepFn(ctx, delay); sleepErr != nil {
				return result, sleepErr
			}
			continue
		}
		if ch == nil {
			return result, errors.New("provider adapter returned nil stream")
		}

		att := consumeStream(ctx, ch)
		if att.ctxErr != nil {
			result.Text = att.text
			result.ToolCalls = att.toolCalls
			result.StopReason = att.stopReason
			if att.text == "" && len(att.toolCalls) == 0 {
				return result, att.ctxErr
			}
			// Context cancellation after output was committed is finalized
			// like a committed stream error: estimate usage when needed,
			// persist it with a detached context, and do not retry.
			usage := finalizeUsage(att.usage, req.Req, req.Profile.Protocol, att.text)
			result.Usage = usage
			recordID, recErr := c.recordUsage(ctx, req, usage, elapsedMS(nowFn, attemptStart), nowFn)
			result.UsageRecordID = recordID
			if recErr != nil {
				return result, redactError(errors.Join(att.ctxErr, fmt.Errorf("record usage: %w", recErr)), req.Creds)
			}
			return result, att.ctxErr
		}

		if att.streamErr != nil {
			committed := att.text != "" || len(att.toolCalls) > 0
			streamErr := redactError(att.streamErr, req.Creds)
			if !committed {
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
			result.ToolCalls = att.toolCalls
			result.Usage = usage
			result.StopReason = att.stopReason
			recordID, recErr := c.recordUsage(ctx, req, usage, elapsedMS(nowFn, attemptStart), nowFn)
			result.UsageRecordID = recordID
			if recErr != nil {
				return result, redactError(errors.Join(streamErr, fmt.Errorf("record usage: %w", recErr)), req.Creds)
			}
			return result, streamErr
		}

		usage := finalizeUsage(att.usage, req.Req, req.Profile.Protocol, att.text)
		result.Text = att.text
		result.ToolCalls = att.toolCalls
		result.Usage = usage
		result.StopReason = att.stopReason
		recordID, recErr := c.recordUsage(ctx, req, usage, elapsedMS(nowFn, attemptStart), nowFn)
		result.UsageRecordID = recordID
		if recErr != nil {
			return result, redactError(fmt.Errorf("record usage: %w", recErr), req.Creds)
		}
		return result, nil
	}
}

type attemptResult struct {
	text       string
	toolCalls  []providers.ToolCall
	usage      *providers.Usage
	stopReason string
	sawDone    bool
	streamErr  error
	ctxErr     error
}

func consumeStream(ctx context.Context, ch <-chan providers.StreamEvent) attemptResult {
	var res attemptResult
	var text strings.Builder
	for {
		select {
		case <-ctx.Done():
			if res.sawDone {
				res.text = text.String()
				drainStream(ch)
				return res
			}
			res.ctxErr = ctx.Err()
			res.text = text.String()
			drainStream(ch)
			return res
		case ev, ok := <-ch:
			if !ok {
				res.text = text.String()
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

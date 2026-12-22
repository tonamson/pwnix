package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// ErrCapReached reports that a research blast-radius cap was reached or that
// the durable cap counter backend failed closed. It always wraps or accompanies
// policy.ErrCapExceeded when the effective cap was exceeded.
var ErrCapReached = errors.New("research: cap reached")

// Caps is the shared U5 wrapper around the U1 policy.CapTracker. It enforces
// the exact metric set, appends sanitized cap_reached/cap_counter_error audit
// events, and fails closed on any tracker/store error.
type Caps struct {
	Tracker *policy.CapTracker
	Store   *store.Store
	Now     func() time.Time
}

func (c *Caps) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Caps) eventStore() *store.Store {
	if c == nil {
		return nil
	}
	if c.Store != nil {
		return c.Store
	}
	if c.Tracker != nil {
		return c.Tracker.Store
	}
	return nil
}

type capReachedPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	NodeID       string `json:"node_id"`
	Metric       string `json:"metric"`
	Limit        int    `json:"limit"`
	Value        int    `json:"value"`
}

type capCounterErrorPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	Metric       string `json:"metric,omitempty"`
	Reason       string `json:"reason"`
}

func (c *Caps) appendEvent(ctx context.Context, kind, engagementID, runID, nodeID, payloadJSON string) error {
	st := c.eventStore()
	if st == nil {
		return errors.New("research: cap event store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engID := strings.TrimSpace(engagementID)
	actorID := engID
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if run := strings.TrimSpace(runID); run != "" {
		runPtr = &run
	}
	_, err := st.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          c.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: payloadJSON,
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

func (c *Caps) appendCapReached(ctx context.Context, engagementID, runID, nodeID, metric string, limit, value int) error {
	payload, err := json.Marshal(capReachedPayload{
		EngagementID: engagementID,
		RunID:        runID,
		NodeID:       nodeID,
		Metric:       metric,
		Limit:        limit,
		Value:        value,
	})
	if err != nil {
		return err
	}
	return c.appendEvent(ctx, "cap_reached", engagementID, runID, nodeID, string(payload))
}

func (c *Caps) appendCounterError(ctx context.Context, engagementID, runID, nodeID, metric string) error {
	if c.eventStore() == nil {
		return errors.New("research: cap event store is not configured")
	}
	payload, err := json.Marshal(capCounterErrorPayload{
		EngagementID: engagementID,
		RunID:        runID,
		NodeID:       nodeID,
		Metric:       metric,
		Reason:       "counter_error",
	})
	if err != nil {
		return err
	}
	return c.appendEvent(ctx, "cap_counter_error", engagementID, runID, nodeID, string(payload))
}

func (c *Caps) handleCapError(ctx context.Context, engagementID, runID, nodeID, requestedMetric string, err error) error {
	var capErr *policy.CapExceededError
	if errors.As(err, &capErr) || errors.Is(err, policy.ErrCapExceeded) {
		if capErr == nil {
			capErr = &policy.CapExceededError{Metric: requestedMetric}
		}
		metric := capErr.Metric
		if metric == "" {
			metric = requestedMetric
		}
		eventErr := c.appendCapReached(ctx, engagementID, runID, nodeID, metric, capErr.Limit, capErr.Value)
		wrapped := fmt.Errorf("%w: %w", ErrCapReached, capErr)
		if eventErr != nil {
			return errors.Join(wrapped, eventErr)
		}
		return wrapped
	}
	eventErr := c.appendCounterError(ctx, engagementID, runID, nodeID, requestedMetric)
	wrapped := fmt.Errorf("research: cap check %s: %w", requestedMetric, err)
	if eventErr != nil {
		return errors.Join(wrapped, eventErr)
	}
	return wrapped
}

// Consume validates metric (one of the exact eight cap metrics) and delta > 0,
// then atomically increments and checks the durable counter via
// policy.CapTracker.IncrementAndCheck. Cap exhaustion returns an error matching
// both ErrCapReached and policy.ErrCapExceeded after appending cap_reached.
// Tracker/store errors fail closed with a cap_counter_error event. No side
// effect may run after a non-nil return.
func (c *Caps) Consume(ctx context.Context, engagementID, runID, nodeID, metric string, delta int) error {
	if !domain.ValidCapMetric(metric) {
		return fmt.Errorf("research: invalid cap metric %q", metric)
	}
	if delta <= 0 {
		return fmt.Errorf("research: cap delta must be positive (got %d)", delta)
	}
	if c == nil || c.Tracker == nil || c.Tracker.Store == nil {
		err := errors.New("research: cap tracker is not configured")
		if c != nil {
			if eventErr := c.appendCounterError(ctx, engagementID, runID, nodeID, metric); eventErr != nil {
				return errors.Join(err, eventErr)
			}
		}
		return err
	}
	if err := c.Tracker.IncrementAndCheck(ctx, engagementID, runID, metric, delta); err != nil {
		return c.handleCapError(ctx, engagementID, runID, nodeID, metric, err)
	}
	return nil
}

// Check verifies every persisted counter for (engagementID, runID) against the
// effective caps. Exceeded caps append cap_reached and return ErrCapReached
// wrapping policy.ErrCapExceeded; tracker/store errors fail closed.
func (c *Caps) Check(ctx context.Context, engagementID, runID string) error {
	if c == nil || c.Tracker == nil || c.Tracker.Store == nil {
		err := errors.New("research: cap tracker is not configured")
		if c != nil {
			if eventErr := c.appendCounterError(ctx, engagementID, runID, "", ""); eventErr != nil {
				return errors.Join(err, eventErr)
			}
		}
		return err
	}
	if err := c.Tracker.Check(ctx, engagementID, runID); err != nil {
		return c.handleCapError(ctx, engagementID, runID, "", "", err)
	}
	return nil
}

// Deadline derives a bounded context from the remaining time-box minutes.
// timeBoxMinutes <= 0 is unlimited and returns ctx with a no-op cancel. The
// persisted time_box_minutes counter is read fail-closed; when no time remains
// it appends cap_reached and returns ErrCapReached. Read errors append
// cap_counter_error and fail closed without a deadline.
func (c *Caps) Deadline(ctx context.Context, engagementID, runID string, timeBoxMinutes int) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	noop := func() {}
	if timeBoxMinutes <= 0 {
		return ctx, noop, nil
	}
	st := c.eventStore()
	if c == nil || st == nil {
		return ctx, noop, errors.New("research: cap store is not configured")
	}
	used, err := st.GetCapCounter(ctx, engagementID, runID, domain.CapMetricTimeBox)
	if err != nil {
		eventErr := c.appendCounterError(ctx, engagementID, runID, "", domain.CapMetricTimeBox)
		wrapped := fmt.Errorf("research: read time_box_minutes counter: %w", err)
		if eventErr != nil {
			return ctx, noop, errors.Join(wrapped, eventErr)
		}
		return ctx, noop, wrapped
	}
	if used < 0 {
		eventErr := c.appendCounterError(ctx, engagementID, runID, "", domain.CapMetricTimeBox)
		wrapped := fmt.Errorf("research: invalid negative time_box_minutes counter %d", used)
		if eventErr != nil {
			return ctx, noop, errors.Join(wrapped, eventErr)
		}
		return ctx, noop, wrapped
	}
	remaining := timeBoxMinutes - used
	if remaining <= 0 {
		capErr := &policy.CapExceededError{
			Metric: domain.CapMetricTimeBox,
			Limit:  timeBoxMinutes,
			Value:  used,
		}
		eventErr := c.appendCapReached(ctx, engagementID, runID, "", domain.CapMetricTimeBox, timeBoxMinutes, used)
		wrapped := fmt.Errorf("%w: %w", ErrCapReached, capErr)
		if eventErr != nil {
			return ctx, noop, errors.Join(wrapped, eventErr)
		}
		return ctx, noop, wrapped
	}
	const maxTimeoutMinutes = int64(math.MaxInt64) / int64(time.Minute)
	var timeout time.Duration
	if int64(remaining) > maxTimeoutMinutes {
		timeout = time.Duration(math.MaxInt64)
	} else {
		timeout = time.Duration(remaining) * time.Minute
	}
	derived, cancel := context.WithTimeout(ctx, timeout)
	return derived, cancel, nil
}

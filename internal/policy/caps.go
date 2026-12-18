package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

// ErrCapExceeded is the sentinel matched (via errors.Is) by CapExceededError.
var ErrCapExceeded = errors.New("policy cap exceeded")

// CapExceededError reports which cap was exceeded, its effective limit, and
// the attempted (or persisted, for Check) value.
type CapExceededError struct {
	Metric string
	Limit  int
	Value  int
}

func (e *CapExceededError) Error() string {
	return fmt.Sprintf("cap exceeded for %s: limit %d, value %d", e.Metric, e.Limit, e.Value)
}

func (e *CapExceededError) Unwrap() error { return ErrCapExceeded }

// EffectiveCaps parses the engagement policy's caps_json over the §3.11
// defaults. Empty caps_json means defaults. Zero is only meaningful as
// unlimited for time_box_minutes and max_tokens; zero values for the finite
// metrics fall back to their finite defaults. Invalid JSON, unknown fields,
// and negative values fail closed with an error.
func EffectiveCaps(p domain.EngagementPolicy) (domain.Caps, error) {
	caps := domain.DefaultCaps()
	raw := strings.TrimSpace(p.CapsJSON)
	if raw == "" {
		return caps, nil
	}
	if !strings.HasPrefix(raw, "{") {
		return domain.Caps{}, fmt.Errorf("caps_json must be a JSON object")
	}
	type capsWire struct {
		MaxHosts          *int `json:"max_hosts"`
		MaxAccounts       *int `json:"max_accounts"`
		MaxSessions       *int `json:"max_sessions"`
		MaxVMs            *int `json:"max_vms"`
		MaxCloudResources *int `json:"max_cloud_resources"`
		MaxActions        *int `json:"max_actions"`
		TimeBoxMinutes    *int `json:"time_box_minutes"`
		MaxTokens         *int `json:"max_tokens"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var w capsWire
	if err := dec.Decode(&w); err != nil {
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected trailing JSON content")
		}
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	defaults := domain.DefaultCaps()
	applyFinite := func(dst *int, src *int, fallback int, name string) error {
		if src == nil {
			return nil
		}
		if *src < 0 {
			return fmt.Errorf("%s must not be negative", name)
		}
		if *src == 0 {
			*dst = fallback
			return nil
		}
		*dst = *src
		return nil
	}
	if err := applyFinite(&caps.MaxHosts, w.MaxHosts, defaults.MaxHosts, "max_hosts"); err != nil {
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	if err := applyFinite(&caps.MaxAccounts, w.MaxAccounts, defaults.MaxAccounts, "max_accounts"); err != nil {
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	if err := applyFinite(&caps.MaxSessions, w.MaxSessions, defaults.MaxSessions, "max_sessions"); err != nil {
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	if err := applyFinite(&caps.MaxVMs, w.MaxVMs, defaults.MaxVMs, "max_vms"); err != nil {
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	if err := applyFinite(&caps.MaxCloudResources, w.MaxCloudResources, defaults.MaxCloudResources, "max_cloud_resources"); err != nil {
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	if err := applyFinite(&caps.MaxActions, w.MaxActions, defaults.MaxActions, "max_actions"); err != nil {
		return domain.Caps{}, fmt.Errorf("caps_json: %w", err)
	}
	if w.TimeBoxMinutes != nil {
		if *w.TimeBoxMinutes < 0 {
			return domain.Caps{}, fmt.Errorf("caps_json: time_box_minutes must not be negative")
		}
		caps.TimeBoxMinutes = *w.TimeBoxMinutes
	}
	if w.MaxTokens != nil {
		if *w.MaxTokens < 0 {
			return domain.Caps{}, fmt.Errorf("caps_json: max_tokens must not be negative")
		}
		caps.MaxTokens = *w.MaxTokens
	}
	return caps, nil
}

// CapTracker enforces engagement/run blast-radius caps backed by the durable
// cap_counters table. Store and Now are optional only in the sense that a nil
// Store fails closed with an error; nil Now defaults to time.Now.
type CapTracker struct {
	Store *store.Store
	Now   func() time.Time
}

func (t *CapTracker) now() time.Time {
	if t != nil && t.Now != nil {
		return t.Now().UTC()
	}
	return time.Now().UTC()
}

// EffectiveCaps exposes the effective caps for engagementID using the same
// missing-policy/default and fail-closed rules as IncrementAndCheck. Callers
// that evaluate time- or usage-based caps at a boundary use it together with
// IncrementAndCheck/Check without duplicating policy parsing.
func (t *CapTracker) EffectiveCaps(ctx context.Context, engagementID string) (domain.Caps, error) {
	return t.effectiveCaps(ctx, engagementID)
}

func (t *CapTracker) effectiveCaps(ctx context.Context, engagementID string) (domain.Caps, error) {
	if t == nil || t.Store == nil {
		return domain.Caps{}, errors.New("cap tracker: store is not configured")
	}
	p, err := t.Store.GetEngagementPolicy(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		// Missing policy falls back to defaults only when the engagement
		// itself exists; unknown/deleted engagements fail closed.
		if _, engErr := t.Store.GetEngagement(ctx, engagementID); engErr != nil {
			return domain.Caps{}, fmt.Errorf("cap tracker: engagement %q: %w", engagementID, engErr)
		}
		return domain.DefaultCaps(), nil
	}
	if err != nil {
		return domain.Caps{}, fmt.Errorf("cap tracker: load policy: %w", err)
	}
	caps, err := EffectiveCaps(*p)
	if err != nil {
		return domain.Caps{}, fmt.Errorf("cap tracker: %w", err)
	}
	return caps, nil
}

// capLimitForMetric returns the configured limit for metric. For finite
// metrics a non-positive value is treated as the finite default; for
// time_box_minutes/max_tokens the value is returned as-is (0 = unlimited).
func capLimitForMetric(caps domain.Caps, metric string) (int, error) {
	defaults := domain.DefaultCaps()
	switch metric {
	case domain.CapMetricActions:
		return finiteCap(caps.MaxActions, defaults.MaxActions), nil
	case domain.CapMetricHosts:
		return finiteCap(caps.MaxHosts, defaults.MaxHosts), nil
	case domain.CapMetricAccounts:
		return finiteCap(caps.MaxAccounts, defaults.MaxAccounts), nil
	case domain.CapMetricSessions:
		return finiteCap(caps.MaxSessions, defaults.MaxSessions), nil
	case domain.CapMetricVMs:
		return finiteCap(caps.MaxVMs, defaults.MaxVMs), nil
	case domain.CapMetricCloudResource:
		return finiteCap(caps.MaxCloudResources, defaults.MaxCloudResources), nil
	case domain.CapMetricTimeBox:
		if caps.TimeBoxMinutes < 0 {
			return 0, fmt.Errorf("cap tracker: negative time_box_minutes")
		}
		return caps.TimeBoxMinutes, nil
	case domain.CapMetricTokens:
		if caps.MaxTokens < 0 {
			return 0, fmt.Errorf("cap tracker: negative max_tokens")
		}
		return caps.MaxTokens, nil
	default:
		return 0, fmt.Errorf("cap tracker: unknown metric %q", metric)
	}
}

func finiteCap(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

// IncrementAndCheck atomically increments (engagementID, runID, metric) by
// delta and enforces the effective cap in one SQLite transaction. A failed cap
// check leaves the counter unchanged and returns *CapExceededError. Negative
// delta, unknown metrics, malformed policy/caps JSON, missing tracker Store,
// or any store error return wrapped errors so callers fail closed.
func (t *CapTracker) IncrementAndCheck(ctx context.Context, engagementID, runID, metric string, delta int) error {
	if t == nil || t.Store == nil {
		return errors.New("cap tracker: store is not configured")
	}
	if !domain.ValidCapMetric(metric) {
		return fmt.Errorf("cap tracker: unknown metric %q", metric)
	}
	if delta < 0 {
		return fmt.Errorf("cap tracker: delta must not be negative (got %d)", delta)
	}
	caps, err := t.effectiveCaps(ctx, engagementID)
	if err != nil {
		return err
	}
	limit, err := capLimitForMetric(caps, metric)
	if err != nil {
		return err
	}
	attempted, err := t.Store.IncrementCapCounter(ctx, engagementID, runID, metric, delta, limit, t.now())
	if errors.Is(err, store.ErrCapCounterExceeded) {
		return &CapExceededError{Metric: metric, Limit: limit, Value: attempted}
	}
	if err != nil {
		return fmt.Errorf("cap tracker: increment %s: %w", metric, err)
	}
	return nil
}

// Increment atomically increments a counter without enforcing a cap at the
// call site. Callers that need immediate enforcement must use
// IncrementAndCheck; Check verifies persisted counters against effective caps.
func (t *CapTracker) Increment(ctx context.Context, engagementID, runID, metric string, delta int) error {
	if t == nil || t.Store == nil {
		return errors.New("cap tracker: store is not configured")
	}
	if !domain.ValidCapMetric(metric) {
		return fmt.Errorf("cap tracker: unknown metric %q", metric)
	}
	if delta < 0 {
		return fmt.Errorf("cap tracker: delta must not be negative (got %d)", delta)
	}
	if _, err := t.Store.IncrementCapCounter(ctx, engagementID, runID, metric, delta, 0, t.now()); err != nil {
		return fmt.Errorf("cap tracker: increment %s: %w", metric, err)
	}
	return nil
}

// Check verifies every persisted counter for (engagementID, runID) against
// the effective caps. It returns *CapExceededError for the first exceeded
// metric in deterministic metric order; store/policy errors are wrapped and
// returned fail closed.
func (t *CapTracker) Check(ctx context.Context, engagementID, runID string) error {
	caps, err := t.effectiveCaps(ctx, engagementID)
	if err != nil {
		return err
	}
	for _, metric := range []string{
		domain.CapMetricActions,
		domain.CapMetricHosts,
		domain.CapMetricAccounts,
		domain.CapMetricSessions,
		domain.CapMetricVMs,
		domain.CapMetricCloudResource,
		domain.CapMetricTimeBox,
		domain.CapMetricTokens,
	} {
		limit, err := capLimitForMetric(caps, metric)
		if err != nil {
			return err
		}
		value, err := t.Store.GetCapCounter(ctx, engagementID, runID, metric)
		if err != nil {
			return fmt.Errorf("cap tracker: check %s: %w", metric, err)
		}
		if limit > 0 && value > limit {
			return &CapExceededError{Metric: metric, Limit: limit, Value: value}
		}
	}
	return nil
}

package research

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/toolctx"
)

type capReservationKey struct{}

type capReservation struct {
	runID   string
	nodeID  string
	metrics map[string]int
}

func reservationFromContext(ctx context.Context) *capReservation {
	if ctx == nil {
		return nil
	}
	res, _ := ctx.Value(capReservationKey{}).(*capReservation)
	return res
}

// capsAlreadyReserved reports whether metric was already reserved by an
// enclosing tool invocation (via ReserveToolCaps) or, for actions, by the
// engine worker before internal dispatch. An empty requested nodeID (for
// example ResearchVerifier's action consume) matches a reservation/grant for
// the same run when the caller has no node-scoped attribution.
func capsAlreadyReserved(ctx context.Context, runID, nodeID, metric string) bool {
	runID = strings.TrimSpace(runID)
	nodeID = strings.TrimSpace(nodeID)
	if res := reservationFromContext(ctx); res != nil {
		if strings.TrimSpace(res.runID) != runID {
			return false
		}
		if nodeID != "" && strings.TrimSpace(res.nodeID) != nodeID {
			return false
		}
		if _, ok := res.metrics[metric]; ok {
			return true
		}
	}
	if metric != domain.CapMetricActions {
		return false
	}
	exec, ok := toolctx.EngineExecutionFrom(ctx)
	if !ok || !exec.ActionsReserved {
		return false
	}
	if strings.TrimSpace(exec.RunID) != runID {
		return false
	}
	if nodeID != "" && strings.TrimSpace(exec.NodeID) != nodeID {
		return false
	}
	return true
}

func reserveCapLimit(caps domain.Caps, metric string) (int, error) {
	defaults := domain.DefaultCaps()
	finite := func(v, fallback int) int {
		if v <= 0 {
			return fallback
		}
		return v
	}
	switch metric {
	case domain.CapMetricActions:
		return finite(caps.MaxActions, defaults.MaxActions), nil
	case domain.CapMetricHosts:
		return finite(caps.MaxHosts, defaults.MaxHosts), nil
	case domain.CapMetricAccounts:
		return finite(caps.MaxAccounts, defaults.MaxAccounts), nil
	case domain.CapMetricSessions:
		return finite(caps.MaxSessions, defaults.MaxSessions), nil
	case domain.CapMetricVMs:
		return finite(caps.MaxVMs, defaults.MaxVMs), nil
	case domain.CapMetricCloudResource:
		return finite(caps.MaxCloudResources, defaults.MaxCloudResources), nil
	case domain.CapMetricTimeBox:
		if caps.TimeBoxMinutes < 0 {
			return 0, errors.New("cap tracker: negative time_box_minutes")
		}
		return caps.TimeBoxMinutes, nil
	case domain.CapMetricTokens:
		if caps.MaxTokens < 0 {
			return 0, errors.New("cap tracker: negative max_tokens")
		}
		return caps.MaxTokens, nil
	default:
		return 0, fmt.Errorf("cap tracker: unknown metric %q", metric)
	}
}

// ReserveToolCaps atomically preflights and reserves every positive metric in
// deltas for one tool invocation before any side effect/persistence, then
// returns a context marked with those reservations for downstream research
// services (which skip duplicate cap consumption) and an idempotent release
// callback to compensate later failures/unavailability. Actions are skipped
// when the server-held engine execution proof already records the worker's
// action reservation; direct executor callers reserve actions once here.
func ReserveToolCaps(ctx context.Context, caps *Caps, engagementID, runID, nodeID string, deltas map[string]int) (context.Context, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	noop := func() {}
	if caps == nil || caps.Tracker == nil || caps.Tracker.Store == nil {
		return ctx, noop, errors.New("research: cap tracker is not configured")
	}
	engID := strings.TrimSpace(engagementID)
	runID = strings.TrimSpace(runID)
	nodeID = strings.TrimSpace(nodeID)
	if engID == "" || runID == "" {
		return ctx, noop, errors.New("research: cap reservation requires engagement_id and run_id")
	}
	skipAction := capsAlreadyReserved(ctx, runID, nodeID, domain.CapMetricActions)
	requested := make(map[string]int, len(deltas))
	metrics := make([]string, 0, len(deltas))
	for rawMetric, delta := range deltas {
		metric := strings.TrimSpace(rawMetric)
		if delta < 0 {
			return ctx, noop, fmt.Errorf("research: cap reservation delta must not be negative for %s", metric)
		}
		if delta == 0 {
			continue
		}
		if !domain.ValidCapMetric(metric) {
			return ctx, noop, fmt.Errorf("research: invalid cap metric %q", metric)
		}
		if metric == domain.CapMetricActions && skipAction {
			continue
		}
		requested[metric] = delta
		metrics = append(metrics, metric)
	}
	sort.Strings(metrics)
	if len(metrics) == 0 {
		return ctx, noop, nil
	}
	st := caps.eventStore()
	if st == nil {
		return ctx, noop, errors.New("research: cap store is not configured")
	}
	eff, err := caps.Tracker.EffectiveCaps(ctx, engID)
	if err != nil {
		return ctx, noop, caps.handleCapError(ctx, engID, runID, nodeID, "", err)
	}
	// Preflight all metrics before mutating any counter so an exhausted metric
	// cannot leave earlier reservations behind.
	values := make(map[string]int, len(metrics))
	for _, metric := range metrics {
		limit, lerr := reserveCapLimit(eff, metric)
		if lerr != nil {
			return ctx, noop, lerr
		}
		value, gerr := st.GetCapCounter(ctx, engID, runID, metric)
		if gerr != nil {
			return ctx, noop, caps.handleCapError(ctx, engID, runID, nodeID, metric, gerr)
		}
		values[metric] = value
		if limit > 0 && value+requested[metric] > limit {
			capErr := &policy.CapExceededError{Metric: metric, Limit: limit, Value: value + requested[metric]}
			if eventErr := caps.appendCapReached(ctx, engID, runID, nodeID, metric, limit, capErr.Value); eventErr != nil {
				return ctx, noop, errors.Join(fmt.Errorf("%w: %w", ErrCapReached, capErr), eventErr)
			}
			return ctx, noop, fmt.Errorf("%w: %w", ErrCapReached, capErr)
		}
	}
	consumed := make(map[string]int, len(metrics))
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			if len(consumed) == 0 {
				return
			}
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			now := caps.now()
			for metric, delta := range consumed {
				_ = st.ReleaseCapCounter(releaseCtx, engID, runID, metric, delta, now)
			}
		})
	}
	for _, metric := range metrics {
		if err := caps.Tracker.IncrementAndCheck(ctx, engID, runID, metric, requested[metric]); err != nil {
			release()
			return ctx, noop, caps.handleCapError(ctx, engID, runID, nodeID, metric, err)
		}
		consumed[metric] = requested[metric]
	}
	marker := &capReservation{
		runID: runID, nodeID: nodeID,
		metrics: make(map[string]int, len(consumed)),
	}
	for metric, delta := range consumed {
		marker.metrics[metric] = delta
	}
	reservedCtx := context.WithValue(ctx, capReservationKey{}, marker)
	return reservedCtx, release, nil
}

package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// ErrCapDenied is returned when a cloud cap is exceeded (wrapping
// policy.ErrCapExceeded) or the counter backend cannot be read/updated. It is
// fail-closed: no side effect may occur after it is returned.
var ErrCapDenied = errors.New("cloud: cap check failed")

func appendCapReached(ctx context.Context, st *store.Store, engagementID, runID, nodeID, metric string, limit int) error {
	if st == nil {
		return errors.New("cloud: store is not configured")
	}
	payload := map[string]any{
		"engagement_id": engagementID,
		"run_id":        runID,
		"node_id":       nodeID,
		"metric":        metric,
		"limit":         limit,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		id := strings.TrimSpace(runID)
		runPtr = &id
	}
	_, err = st.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Kind:        "cap_reached",
		ActorType:   domain.EventActorSystem,
		ActorID:     "cloud",
		NodeID:      nodeID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("cloud: append cap_reached event: %w", err)
	}
	return nil
}

func handleCapError(ctx context.Context, st *store.Store, engagementID, runID, nodeID string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, policy.ErrCapExceeded) {
		metric := ""
		limit := 0
		var capErr *policy.CapExceededError
		if errors.As(err, &capErr) {
			metric = capErr.Metric
			limit = capErr.Limit
		}
		if eerr := appendCapReached(ctx, st, engagementID, runID, nodeID, metric, limit); eerr != nil {
			return fmt.Errorf("%w: %v (event error: %v)", ErrCapDenied, err, eerr)
		}
		return fmt.Errorf("%w: %w", ErrCapDenied, err)
	}
	return fmt.Errorf("%w: %v", ErrCapDenied, err)
}

// CheckCloudUsageCaps verifies all persisted cap counters (including
// time_box_minutes/max_tokens when applicable) against effective limits before
// a cloud side effect. Missing tracker/store or counter read errors fail
// closed. Exceeded caps emit cap_reached.
func CheckCloudUsageCaps(ctx context.Context, st *store.Store, tracker *policy.CapTracker, engagementID, runID, nodeID string) error {
	if st == nil {
		return fmt.Errorf("%w: store is not configured", ErrCapDenied)
	}
	if tracker == nil || tracker.Store == nil {
		return fmt.Errorf("%w: cap tracker is not configured", ErrCapDenied)
	}
	if err := tracker.Check(ctx, engagementID, runID); err != nil {
		return handleCapError(ctx, st, engagementID, runID, nodeID, err)
	}
	return nil
}

// IncrementCloudCapMetric atomically checks and increments one cloud cap
// metric before a side effect. Counter errors and missing trackers fail closed.
func IncrementCloudCapMetric(ctx context.Context, st *store.Store, tracker *policy.CapTracker, engagementID, runID, nodeID, metric string, delta int) error {
	if delta <= 0 {
		return nil
	}
	if st == nil {
		return fmt.Errorf("%w: store is not configured", ErrCapDenied)
	}
	if tracker == nil || tracker.Store == nil {
		return fmt.Errorf("%w: cap tracker is not configured", ErrCapDenied)
	}
	if !domain.ValidCapMetric(metric) {
		return fmt.Errorf("%w: unknown cap metric %q", ErrCapDenied, metric)
	}
	if err := tracker.IncrementAndCheck(ctx, engagementID, runID, metric, delta); err != nil {
		return handleCapError(ctx, st, engagementID, runID, nodeID, err)
	}
	return nil
}

// IncrementCloudResourcesCap atomically checks and increments the
// cloud_resources cap before tracking created resources or write detonation.
// Counter errors fail closed.
func IncrementCloudResourcesCap(ctx context.Context, st *store.Store, tracker *policy.CapTracker, engagementID, runID, nodeID string, delta int) error {
	return IncrementCloudCapMetric(ctx, st, tracker, engagementID, runID, nodeID, domain.CapMetricCloudResource, delta)
}

// IncrementCloudActionsCap atomically checks and increments the actions cap
// before a cloud runtime side effect. Counter errors fail closed.
func IncrementCloudActionsCap(ctx context.Context, st *store.Store, tracker *policy.CapTracker, engagementID, runID, nodeID string, delta int) error {
	return IncrementCloudCapMetric(ctx, st, tracker, engagementID, runID, nodeID, domain.CapMetricActions, delta)
}

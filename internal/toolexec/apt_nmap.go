package toolexec

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/toolcatalog"
)

// ErrCapReached reports that the V2 blast-radius cap precheck rejected a tool
// invocation before approval or container start.
var ErrCapReached = errors.New("toolexec: cap reached")

// precheckCaps is the pre-approval/pre-container cap hook wired into
// Executor.Execute. Task 4 keeps the hook implementation here (rather than
// executor.go, which U2 Task 9 owns) and calls it with one small additive
// statement from Execute. A nil CapChecker preserves the legacy opt-out used
// by M6/M7 tests; production/Task 11 wiring must supply *policy.CapTracker.
func (e *Executor) precheckCaps(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest, argsObj map[string]any) error {
	if e == nil || e.Caps == nil {
		return nil
	}
	checks := []struct {
		metric string
		delta  int
	}{
		// Actions are always +1. Hosts count unique targets. Accounts are a
		// +0 check so an already-exhausted account cap still fails closed
		// without inventing a principal.
		{metric: domain.CapMetricActions, delta: 1},
		{metric: domain.CapMetricHosts, delta: countUniqueCapTargets(argsObj)},
		{metric: domain.CapMetricAccounts, delta: 0},
	}
	for _, check := range checks {
		err := e.Caps.IncrementAndCheck(ctx, req.Engagement.ID, req.RunID, check.metric, check.delta)
		if err == nil {
			continue
		}
		payload := map[string]any{
			"tool":   manifest.Name,
			"run_id": req.RunID,
			"metric": check.metric,
			"delta":  check.delta,
		}
		if errors.Is(err, policy.ErrCapExceeded) {
			var capErr *policy.CapExceededError
			if errors.As(err, &capErr) && capErr != nil {
				payload["metric"] = capErr.Metric
				payload["limit"] = capErr.Limit
				payload["value"] = capErr.Value
			}
			payload["error"] = "cap_reached"
			_ = e.appendGatewayEvent(ctx, req, nil, "cap_reached", payload)
			return fmt.Errorf("%w: %s", ErrCapReached, check.metric)
		}
		payload["error"] = "cap_precheck_failed"
		_ = e.appendGatewayEvent(ctx, req, nil, "cap_counter_error", payload)
		return fmt.Errorf("%w: cap precheck failed for %s: %v", ErrDenied, check.metric, err)
	}
	return nil
}

// countUniqueCapTargets counts case-insensitively unique target values from
// the validated arguments. Nmap uses targets[]; target is the common single
// target field for other gateway tools.
func countUniqueCapTargets(argsObj map[string]any) int {
	seen := map[string]bool{}
	add := func(raw string) {
		value := strings.TrimSpace(raw)
		if value != "" {
			seen[strings.ToLower(value)] = true
		}
	}
	switch targets := argsObj["targets"].(type) {
	case []any:
		for _, item := range targets {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	case []string:
		for _, item := range targets {
			add(item)
		}
	case string:
		add(targets)
	}
	if target, ok := argsObj["target"].(string); ok {
		add(target)
	}
	return len(seen)
}

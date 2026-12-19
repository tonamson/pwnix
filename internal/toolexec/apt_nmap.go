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

// precheckCaps is the read-only pre-approval cap check wired into
// Executor.Execute. It must never mutate durable counters: an approval-request
// call and its later approved retry both reach this hook, and credential/scope
// denials must not consume budget. The single mutating IncrementAndCheck runs
// later in incrementCaps after scope/credential/approval resolution and before
// container creation.
func (e *Executor) precheckCaps(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest) error {
	if e == nil || e.Caps == nil {
		return nil
	}
	if err := e.Caps.Check(ctx, req.Engagement.ID, req.RunID); err != nil {
		return e.capHookError(ctx, req, nil, manifest, domain.CapMetricActions, 0, err, "cap_precheck")
	}
	return nil
}

// incrementCaps performs the one durable cap increment for an invocation,
// after approval/credential/scope resolution and immediately before any
// network/container work. Actions are +1, hosts count unique targets, and
// accounts are a +0 check so an already-exhausted account cap still fails
// closed without inventing a principal.
func (e *Executor) incrementCaps(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest, argsObj map[string]any, inv *domain.ToolInvocation) error {
	if e == nil || e.Caps == nil {
		return nil
	}
	checks := []struct {
		metric string
		delta  int
	}{
		{metric: domain.CapMetricActions, delta: 1},
		{metric: domain.CapMetricHosts, delta: countUniqueCapTargets(argsObj)},
		{metric: domain.CapMetricAccounts, delta: 0},
	}
	if req.CapsActionsReserved {
		// The engine already charged actions for this attempt; avoid a
		// cross-layer double count while still charging hosts/accounts once.
		checks = checks[1:]
	}
	for _, check := range checks {
		if err := e.Caps.IncrementAndCheck(ctx, req.Engagement.ID, req.RunID, check.metric, check.delta); err != nil {
			return e.capHookError(ctx, req, inv, manifest, check.metric, check.delta, err, "cap_increment")
		}
	}
	return nil
}

func (e *Executor) capHookError(
	ctx context.Context,
	req ExecuteRequest,
	inv *domain.ToolInvocation,
	manifest toolcatalog.Manifest,
	metric string,
	delta int,
	err error,
	phase string,
) error {
	payload := map[string]any{
		"tool":   manifest.Name,
		"run_id": req.RunID,
		"metric": metric,
		"delta":  delta,
		"phase":  phase,
	}
	if errors.Is(err, policy.ErrCapExceeded) {
		var capErr *policy.CapExceededError
		if errors.As(err, &capErr) && capErr != nil {
			payload["metric"] = capErr.Metric
			payload["limit"] = capErr.Limit
			payload["value"] = capErr.Value
		}
		payload["error"] = "cap_reached"
		_ = e.appendGatewayEvent(ctx, req, inv, "cap_reached", payload)
		return fmt.Errorf("%w: %s", ErrCapReached, metric)
	}
	payload["error"] = "cap_counter_error"
	_ = e.appendGatewayEvent(ctx, req, inv, "cap_counter_error", payload)
	return fmt.Errorf("%w: cap check failed for %s: %v", ErrDenied, metric, err)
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

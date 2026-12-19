package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
)

// capAttributionState is stored in node.OutputJSON alongside the worker state
// so a node never double-counts the same host/account across tool calls or a
// pause/resume cycle.
type capAttributionState struct {
	Hosts    []string `json:"cap_hosts,omitempty"`
	Accounts []string `json:"cap_accounts,omitempty"`
}

func loadCapAttribution(node *domain.Node) capAttributionState {
	var st capAttributionState
	if node == nil || strings.TrimSpace(node.OutputJSON) == "" {
		return st
	}
	_ = json.Unmarshal([]byte(node.OutputJSON), &st)
	return st
}

func saveCapAttribution(ctx context.Context, e *Engine, node *domain.Node, st capAttributionState) error {
	obj := map[string]any{}
	if node != nil && strings.TrimSpace(node.OutputJSON) != "" {
		_ = json.Unmarshal([]byte(node.OutputJSON), &obj)
	}
	if obj == nil {
		obj = map[string]any{}
	}
	obj["cap_hosts"] = st.Hosts
	obj["cap_accounts"] = st.Accounts
	b, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("engine: encode cap attribution for node %s: %w", node.ID, err)
	}
	node.OutputJSON = string(b)
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: persist cap attribution for node %s: %w", node.ID, err)
	}
	return nil
}

// toolCapTargets extracts explicit host targets and credential_ref IDs from
// validated tool arguments. Only target/dc/hostname/targets and the three
// credential reference keys count; everything else is irrelevant to caps.
func toolCapTargets(rawArgs string) (hosts []string, accounts []string) {
	args, ok := decodeJSONUseNumber(rawArgs)
	if !ok {
		return nil, nil
	}
	obj, ok := args.(map[string]any)
	if !ok {
		return nil, nil
	}
	for _, key := range []string{"target", "dc", "hostname"} {
		if s, ok := obj[key].(string); ok && strings.TrimSpace(s) != "" {
			hosts = appendUniqueTarget(hosts, strings.TrimSpace(s))
		}
	}
	if arr, ok := obj["targets"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				hosts = appendUniqueTarget(hosts, strings.TrimSpace(s))
			}
		}
	}
	if len(hosts) == 0 {
		if s, ok := obj["domain"].(string); ok && strings.TrimSpace(s) != "" {
			hosts = appendUniqueTarget(hosts, strings.TrimSpace(s))
		}
	}
	for _, key := range []string{"credential_ref", "key_credential_ref", "cert_password_credential_ref"} {
		if s, ok := obj[key].(string); ok && strings.TrimSpace(s) != "" {
			accounts = append(accounts, strings.TrimSpace(s))
		}
	}
	return hosts, dedupeCapStrings(accounts)
}

func dedupeCapStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func capDelta(existing, found []string) (int, []string) {
	seen := map[string]bool{}
	for _, v := range existing {
		seen[v] = true
	}
	next := append([]string(nil), existing...)
	delta := 0
	for _, v := range found {
		if seen[v] {
			continue
		}
		seen[v] = true
		next = append(next, v)
		delta++
	}
	return delta, next
}

// reserveToolAttributionCaps enforces max_hosts (unique explicit hosts per
// node/run touch) and max_accounts (unique credential_ref IDs) before a tool
// side effect. Counter errors fail closed; exceeded caps emit cap_reached and
// pause/fail through the shared U1 handler.
func (e *Engine) reserveToolAttributionCaps(ctx context.Context, run *domain.Run, node *domain.Node, rawArgs string) error {
	tracker := e.effectiveCapTracker()
	if tracker == nil {
		return nil
	}
	hosts, accounts := toolCapTargets(rawArgs)
	st := loadCapAttribution(node)
	hostDelta, nextHosts := capDelta(st.Hosts, hosts)
	accountDelta, nextAccounts := capDelta(st.Accounts, accounts)
	if hostDelta == 0 && accountDelta == 0 {
		return nil
	}
	if hostDelta > 0 {
		if err := e.incrementCapDelta(ctx, run, node, domain.CapMetricHosts, hostDelta); err != nil {
			return err
		}
	}
	if accountDelta > 0 {
		if err := e.incrementCapDelta(ctx, run, node, domain.CapMetricAccounts, accountDelta); err != nil {
			return err
		}
	}
	st.Hosts = nextHosts
	st.Accounts = nextAccounts
	return saveCapAttribution(ctx, e, node, st)
}

func (e *Engine) incrementCapDelta(ctx context.Context, run *domain.Run, node *domain.Node, metric string, delta int) error {
	tracker := e.effectiveCapTracker()
	if tracker == nil {
		return nil
	}
	if err := tracker.IncrementAndCheck(ctx, run.EngagementID, run.ID, metric, delta); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			var capErr *policy.CapExceededError
			if !errors.As(err, &capErr) || capErr == nil {
				capErr = &policy.CapExceededError{Metric: metric}
			}
			return e.handleCapExceeded(ctx, run, node.ID, capErr)
		}
		return e.handleCapCounterError(ctx, run, node.ID, metric, err)
	}
	return nil
}

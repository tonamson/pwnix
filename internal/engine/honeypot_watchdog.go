package engine

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"pwnix/internal/domain"
)

// honeypotEndpointThreshold is how many executed tool calls (done/failed) a run
// may aim at one endpoint before, absent any verified finding there, it is
// surfaced to the planner as a likely honeypot / dead-end lead to avoid. This
// is watchdog v2: v1 pauses a globally stalled run, v2 steers the planner away
// from the specific endpoint the workers keep hammering for nothing.
const honeypotEndpointThreshold = 12

// maxHoneypotHints caps how many dead-end endpoints are listed to the planner.
const maxHoneypotHints = 8

var endpointURLRe = regexp.MustCompile(`https?://[^\s"'\\]+`)

// honeypotEndpointHints returns a Frontier observation listing endpoints the run
// has probed heavily with nothing to show (a honeypot or dead-end), so a replan
// stops planning nodes against them. Empty on the first plan (no probes yet) and
// whenever nothing crosses the threshold. The text is observation data, not an
// instruction — the planner skill carries the trusted rule to avoid them.
//
// ponytail: a per-endpoint executed-call count with a verified-finding exclusion
// and a crude URL extraction; enough to steer the planner, not a precise
// honeypot classifier. Tighten the signal (status codes, response similarity) if
// false positives steer real surface away.
func (e *Engine) honeypotEndpointHints(ctx context.Context, runID string) string {
	if e == nil || e.Store == nil || honeypotEndpointThreshold <= 0 {
		return ""
	}
	invs, err := e.Store.ListToolInvocationsByRun(ctx, runID)
	if err != nil || len(invs) == 0 {
		return ""
	}
	counts := map[string]int{}
	for _, inv := range invs {
		if inv.Status != domain.InvocationDone && inv.Status != domain.InvocationFailed {
			continue
		}
		if ep := endpointKey(inv.ArgsJSON, inv.NormalizedArgvJSON); ep != "" {
			counts[ep]++
		}
	}
	if len(counts) == 0 {
		return ""
	}
	findings, _ := e.Store.ListFindingsByRun(ctx, runID)
	hints := make([]string, 0, len(counts))
	for ep, n := range counts {
		if n >= honeypotEndpointThreshold && !endpointInFindings(ep, findings) {
			hints = append(hints, ep)
		}
	}
	if len(hints) == 0 {
		return ""
	}
	sort.Strings(hints)
	if len(hints) > maxHoneypotHints {
		hints = hints[:maxHoneypotHints]
	}
	return "Observed dead-end endpoints (heavily probed, no verified finding): " +
		strings.Join(hints, ", ") + "."
}

// endpointKey extracts a lowercased scheme://host/path key (no query or
// fragment) from a tool invocation's args, used to group probes per endpoint.
func endpointKey(argsJSON, argvJSON string) string {
	raw := endpointURLRe.FindString(argsJSON)
	if raw == "" {
		raw = endpointURLRe.FindString(argvJSON)
	}
	if raw == "" {
		return ""
	}
	raw = strings.TrimRight(raw, `"',)`)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host + u.Path)
}

// endpointInFindings reports whether an endpoint produced any finding (its
// host+path shows up in a finding summary), making it productive, not a
// honeypot.
func endpointInFindings(ep string, findings []domain.Finding) bool {
	needle := ep
	if u, err := url.Parse(ep); err == nil && u.Host != "" {
		needle = strings.ToLower(u.Host + u.Path)
	}
	needle = strings.TrimSuffix(needle, "/")
	if needle == "" {
		return false
	}
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Summary), needle) {
			return true
		}
	}
	return false
}

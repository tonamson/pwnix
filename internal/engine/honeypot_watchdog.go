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

// suspiciousMinFindings is the floor of findings at one endpoint before an
// abnormally high finding-per-probe yield is treated as a possible honeypot
// feeding fabricated findings (below it the ratio is too noisy to trust).
const suspiciousMinFindings = 3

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
	deadEnd := make([]string, 0, len(counts))
	suspicious := make([]string, 0, len(counts))
	for ep, n := range counts {
		fc := countEndpointFindings(ep, findings)
		if n >= honeypotEndpointThreshold && fc == 0 {
			deadEnd = append(deadEnd, ep)
		}
		// Abnormal yield: at least suspiciousMinFindings findings and more
		// findings than probe calls — a real surface costs several probes per
		// finding, so this is the signature of a honeypot handing out fakes.
		if fc >= suspiciousMinFindings && fc >= n {
			suspicious = append(suspicious, ep)
		}
	}
	var parts []string
	if len(deadEnd) > 0 {
		sort.Strings(deadEnd)
		if len(deadEnd) > maxHoneypotHints {
			deadEnd = deadEnd[:maxHoneypotHints]
		}
		parts = append(parts, "Observed dead-end endpoints (heavily probed, no verified finding): "+
			strings.Join(deadEnd, ", ")+".")
	}
	if len(suspicious) > 0 {
		sort.Strings(suspicious)
		if len(suspicious) > maxHoneypotHints {
			suspicious = suspicious[:maxHoneypotHints]
		}
		parts = append(parts, "Suspiciously high finding yield (possible honeypot feeding fabricated findings; treat as low-trust and verify before mining): "+
			strings.Join(suspicious, ", ")+".")
	}
	return strings.Join(parts, " ")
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

// countEndpointFindings counts findings whose summary references an endpoint
// (its host+path), used both to tell a productive endpoint from a dead end and
// to measure finding-per-probe yield.
func countEndpointFindings(ep string, findings []domain.Finding) int {
	needle := ep
	if u, err := url.Parse(ep); err == nil && u.Host != "" {
		needle = strings.ToLower(u.Host + u.Path)
	}
	needle = strings.TrimSuffix(needle, "/")
	if needle == "" {
		return 0
	}
	n := 0
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Summary), needle) {
			n++
		}
	}
	return n
}

// endpointInFindings reports whether an endpoint produced any finding, making it
// productive, not a dead end.
func endpointInFindings(ep string, findings []domain.Finding) bool {
	return countEndpointFindings(ep, findings) > 0
}

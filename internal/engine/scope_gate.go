package engine

import (
	"net"
	"strconv"
	"strings"

	"pwnix/internal/scope"
)

// scopeTargetAllowed reports whether a raw tool target (bare host, host:port, or
// URL) is permitted by the engagement scope. It is URL/port aware, so URL scope
// rules — which the host-level checks intentionally ignore — are honored.
//
// It mirrors impactproof.matchScopeTarget; keep the two in step. The topology
// target gate uses it as a fallback so recon can reach an authorized scope host
// before anything has populated the topology.
func scopeTargetAllowed(m *scope.Matcher, raw string) bool {
	if m == nil {
		return false
	}
	target := strings.TrimSpace(raw)
	if target == "" {
		return false
	}
	if strings.Contains(target, "://") {
		return m.CheckURL(target).Allowed
	}
	if strings.ContainsAny(target, "/?#") {
		return m.CheckURL("https://"+target).Allowed || m.CheckURL("http://"+target).Allowed
	}
	host := target
	port := 443
	explicitPort := false
	if h, p, err := net.SplitHostPort(target); err == nil {
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < 1 || pn > 65535 {
			return false
		}
		host = h
		port = pn
		explicitPort = true
	} else if strings.Contains(target, ":") {
		// Bracketed IPv6 literal without a port is not a host:port pair.
		stripped := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
		if net.ParseIP(stripped) == nil {
			return false
		}
		host = stripped
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if explicitPort {
		return m.CheckHost(host, port).Allowed
	}
	return m.CheckHost(host, 443).Allowed || m.CheckHost(host, 80).Allowed
}

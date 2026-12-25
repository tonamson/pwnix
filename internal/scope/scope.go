package scope

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"

	"pwnix/internal/domain"
)

// Target is a normalized HTTP(S) target used for scope checks.
// Host is lowercased with any trailing dot stripped and, for IPv6 literals,
// without brackets. IP is set only when Host is an IP literal.
type Target struct {
	Scheme string
	Host   string
	IP     string
	Path   string
	Port   int
	Raw    string
}

// MatchResult is the outcome of a scope check.
type MatchResult struct {
	Allowed       bool
	MatchedRuleID string
	Reason        string
	// MatchedRuleKind names the kind of rule that decided the result, such as
	// "domain", "wildcard", "url", "ip", "cidr", or "port". It is empty when
	// no rule matched.
	MatchedRuleKind string
	// Excluded reports whether an exclude rule denied the target.
	Excluded bool
	// PortDenied reports whether port rules denied the target port.
	PortDenied bool
}

// ParseTarget parses and normalizes an absolute http/https URL. Default ports
// are 80 for http and 443 for https.
func ParseTarget(rawURL string) (Target, error) {
	if rawURL == "" || strings.TrimSpace(rawURL) != rawURL {
		return Target{}, fmt.Errorf("invalid URL: empty or has surrounding whitespace")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		// Do not include the raw URL: malformed targets may contain credentials.
		return Target{}, fmt.Errorf("invalid URL: malformed")
	}
	if u.User != nil {
		// Userinfo is rejected fail-closed and never echoed so credentials in a
		// malformed target URL cannot leak into scope reasons, logs or events.
		return Target{}, fmt.Errorf("invalid URL: userinfo is not allowed")
	}
	if u.Opaque != "" {
		return Target{}, fmt.Errorf("invalid URL: opaque URL is not allowed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Target{}, fmt.Errorf("invalid URL: unsupported scheme")
	}
	host, ip, err := normalizeHost(u.Hostname())
	if err != nil {
		return Target{}, fmt.Errorf("invalid URL: invalid host")
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if rawPort := u.Port(); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			return Target{}, fmt.Errorf("invalid URL: port out of range")
		}
		port = p
	}
	return Target{
		Scheme: scheme,
		Host:   host,
		IP:     ip,
		Path:   normalizeURLPath(u.Path),
		Port:   port,
		Raw:    rawURL,
	}, nil
}

// normalizeURLPath resolves dot segments and repeated slashes in a decoded URL
// path so that path-based allow/exclude rules cannot be bypassed with "..".
// An empty path stays empty (URL rules treat it as "any path"); a non-empty
// path always starts with "/".
//
// A trailing slash is preserved. A path whose final segment is "." or ".."
// resolves to a directory per RFC 3986 dot-segment removal and therefore gets
// a trailing slash appended (e.g. "/admin/x/.." and "/anthro/." both normalize
// to "/admin/" and "/anthro/"). The root path stays "/".
func normalizeURLPath(raw string) string {
	if raw == "" {
		return ""
	}
	cleaned := path.Clean("/" + raw)
	if cleaned == "/" {
		return cleaned
	}
	if strings.HasSuffix(raw, "/") || endsWithDotSegment(raw) {
		cleaned += "/"
	}
	return cleaned
}

// endsWithDotSegment reports whether the last path segment of raw is "." or
// "..".
func endsWithDotSegment(raw string) bool {
	last := raw
	if i := strings.LastIndex(raw, "/"); i >= 0 {
		last = raw[i+1:]
	}
	return last == "." || last == ".."
}

// normalizeHost lowercases host, strips a trailing dot and brackets around an
// IPv6 literal, and returns the canonical IP string when the host is an IP.
func normalizeHost(raw string) (host, ip string, err error) {
	if raw == "" {
		return "", "", fmt.Errorf("empty host")
	}
	if strings.TrimSpace(raw) != raw {
		return "", "", fmt.Errorf("host %q has surrounding whitespace", raw)
	}
	s := raw
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	s = strings.ToLower(s)
	s = strings.TrimRight(s, ".")
	if s == "" {
		return "", "", fmt.Errorf("empty host")
	}
	if strings.ContainsAny(s, "/?#@ \t\r\n") {
		return "", "", fmt.Errorf("host %q contains invalid characters", raw)
	}
	if parsed := net.ParseIP(s); parsed != nil {
		canonical := parsed.String()
		return canonical, canonical, nil
	}
	if err := validateHostname(s); err != nil {
		return "", "", fmt.Errorf("invalid host %q: %w", raw, err)
	}
	return s, "", nil
}

func validateHostname(s string) error {
	if s == "" {
		return fmt.Errorf("empty hostname")
	}
	if len(s) > 253 {
		return fmt.Errorf("hostname too long")
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return fmt.Errorf("hostname %q has an empty label", s)
		}
		if len(label) > 63 {
			return fmt.Errorf("hostname %q has a label longer than 63 characters", s)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("hostname %q has a label starting or ending with '-'", s)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return fmt.Errorf("hostname %q contains invalid character %q", s, c)
			}
		}
	}
	return nil
}

func normalizeDomainName(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimRight(s, ".")
	if s == "" {
		return "", fmt.Errorf("empty domain")
	}
	if net.ParseIP(s) != nil {
		return "", fmt.Errorf("IP literal %q is not a domain name; use an ip or cidr rule", raw)
	}
	if err := validateHostname(s); err != nil {
		return "", err
	}
	return s, nil
}

func compileWildcard(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(value, "*.") {
		return "", fmt.Errorf("wildcard %q must have the form *.example.com", raw)
	}
	suffixRaw := value[2:]
	if suffixRaw == "" {
		return "", fmt.Errorf("wildcard %q has an empty suffix", raw)
	}
	if strings.Contains(suffixRaw, "*") {
		return "", fmt.Errorf("wildcard %q must have a single leading '*'", raw)
	}
	suffix, err := normalizeDomainName(suffixRaw)
	if err != nil {
		return "", fmt.Errorf("wildcard %q: %w", raw, err)
	}
	return suffix, nil
}

func compileIP(raw string) (net.IP, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return nil, fmt.Errorf("invalid IP %q", raw)
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP %q", raw)
	}
	return ip, nil
}

func compileCIDR(raw string) (*net.IPNet, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return nil, fmt.Errorf("invalid CIDR %q", raw)
	}
	_, network, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	return network, nil
}

func parsePortToken(token string) (int, error) {
	if token == "" {
		return 0, fmt.Errorf("empty port")
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", token)
		}
	}
	n, err := strconv.Atoi(token)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", token)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %d out of range 1-65535", n)
	}
	return n, nil
}

func parsePorts(raw string) (map[int]struct{}, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make(map[int]struct{}, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, fmt.Errorf("invalid ports %q: empty entry", raw)
		}
		n, err := parsePortToken(token)
		if err != nil {
			return nil, fmt.Errorf("invalid ports %q: %w", raw, err)
		}
		out[n] = struct{}{}
	}
	return out, nil
}

type compiledRule struct {
	id      string
	kind    domain.ScopeRuleType
	ports   map[int]struct{}
	domain  string
	suffix  string
	scheme  string
	host    string
	ip      net.IP
	network *net.IPNet
	port    int
	path    string
}

// Matcher evaluates targets against compiled scope rules. A zero-rule matcher
// is fail-closed and denies everything.
type Matcher struct {
	allow     []compiledRule
	portRules []compiledRule
	excludes  []compiledRule
	total     int
}

// Compile validates scope rules and returns a fail-closed matcher.
//
// Semantics:
//   - exclude rules are evaluated first and always win;
//   - otherwise at least one allow rule must match the target host/IP;
//   - domain rules match the exact host and all subdomains;
//   - wildcard rules (*.example.com) match subdomains only;
//   - url rules match scheme, host, port and a path prefix on a segment
//     boundary (an empty rule path matches any path);
//   - ip rules match an exact IP literal and cidr rules contain the target IP;
//   - Ports on domain/wildcard/url/ip/cidr rules (allow or exclude) restrict
//     matching to those target ports; empty means any port;
//   - port rules are global constraints: if any exist, the target port must be
//     allowed by at least one of them. A port rule alone never authorizes a
//     host; another host-matching allow rule is always required.
//   - exclude values may be URL, domain, wildcard, IP or CIDR patterns and
//     support the ports field; URL allows never match host-only checks, while
//     URL excludes deny a host check when the exclude host and port match the
//     target (scheme and path are ignored in the exclusion's favor).
func Compile(rules []domain.ScopeRule) (*Matcher, error) {
	m := &Matcher{}
	for _, rule := range rules {
		if !rule.Type.Valid() {
			return nil, fmt.Errorf("scope: rule %q: invalid rule type %q", rule.ID, rule.Type)
		}
		m.total++
		if rule.Type == domain.ScopePort {
			if strings.TrimSpace(rule.Ports) != "" {
				return nil, fmt.Errorf("scope: rule %q: port rule must not set Ports", rule.ID)
			}
			port, err := parsePortToken(strings.TrimSpace(rule.Value))
			if err != nil {
				return nil, fmt.Errorf("scope: rule %q: %w", rule.ID, err)
			}
			m.portRules = append(m.portRules, compiledRule{id: rule.ID, kind: domain.ScopePort, port: port})
			continue
		}
		ports, err := parsePorts(rule.Ports)
		if err != nil {
			return nil, fmt.Errorf("scope: rule %q: %w", rule.ID, err)
		}
		if rule.Type == domain.ScopeExclude {
			cr, err := compileExclude(rule, ports)
			if err != nil {
				return nil, fmt.Errorf("scope: rule %q: %w", rule.ID, err)
			}
			m.excludes = append(m.excludes, cr)
			continue
		}
		cr, err := compileAllow(rule, ports)
		if err != nil {
			return nil, fmt.Errorf("scope: rule %q: %w", rule.ID, err)
		}
		m.allow = append(m.allow, cr)
	}
	return m, nil
}

func compileAllow(rule domain.ScopeRule, ports map[int]struct{}) (compiledRule, error) {
	cr := compiledRule{id: rule.ID, kind: rule.Type, ports: ports}
	switch rule.Type {
	case domain.ScopeDomain:
		d, err := normalizeDomainName(rule.Value)
		if err != nil {
			return compiledRule{}, err
		}
		cr.domain = d
	case domain.ScopeWildcard:
		suffix, err := compileWildcard(rule.Value)
		if err != nil {
			return compiledRule{}, err
		}
		cr.suffix = suffix
	case domain.ScopeURL:
		t, err := ParseTarget(strings.TrimSpace(rule.Value))
		if err != nil {
			return compiledRule{}, fmt.Errorf("invalid url rule: %w", err)
		}
		cr.scheme = t.Scheme
		cr.host = t.Host
		cr.port = t.Port
		cr.path = t.Path
	case domain.ScopeIP:
		ip, err := compileIP(rule.Value)
		if err != nil {
			return compiledRule{}, err
		}
		cr.ip = ip
	case domain.ScopeCIDR:
		network, err := compileCIDR(rule.Value)
		if err != nil {
			return compiledRule{}, err
		}
		cr.network = network
	default:
		return compiledRule{}, fmt.Errorf("unsupported scope rule type %q", rule.Type)
	}
	return cr, nil
}

func compileExclude(rule domain.ScopeRule, ports map[int]struct{}) (compiledRule, error) {
	value := strings.TrimSpace(rule.Value)
	if value == "" {
		return compiledRule{}, fmt.Errorf("empty exclude value")
	}
	cr := compiledRule{id: rule.ID, ports: ports}
	switch {
	case strings.Contains(value, "://"):
		t, err := ParseTarget(value)
		if err != nil {
			return compiledRule{}, fmt.Errorf("invalid url exclude: %w", err)
		}
		cr.kind = domain.ScopeURL
		cr.scheme = t.Scheme
		cr.host = t.Host
		cr.port = t.Port
		cr.path = t.Path
	case strings.HasPrefix(value, "*."):
		suffix, err := compileWildcard(value)
		if err != nil {
			return compiledRule{}, err
		}
		cr.kind = domain.ScopeWildcard
		cr.suffix = suffix
	case strings.Contains(value, "/"):
		network, err := compileCIDR(value)
		if err != nil {
			return compiledRule{}, err
		}
		cr.kind = domain.ScopeCIDR
		cr.network = network
	default:
		if ip, err := compileIP(value); err == nil {
			cr.kind = domain.ScopeIP
			cr.ip = ip
		} else {
			d, derr := normalizeDomainName(value)
			if derr != nil {
				return compiledRule{}, derr
			}
			cr.kind = domain.ScopeDomain
			cr.domain = d
		}
	}
	return cr, nil
}

func (r *compiledRule) portAllowed(port int) bool {
	if r.ports == nil {
		return true
	}
	_, ok := r.ports[port]
	return ok
}

func (m *Matcher) portAllowedByPortRules(port int) bool {
	for i := range m.portRules {
		if m.portRules[i].port == port {
			return true
		}
	}
	return false
}

func ruleLabel(r *compiledRule) string {
	if r.id != "" {
		return r.id
	}
	return string(r.kind)
}

func pathPrefixMatch(prefix, path string) bool {
	if prefix == "" {
		return true
	}
	if path == prefix {
		return true
	}
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	if strings.HasSuffix(prefix, "/") {
		return true
	}
	return path[len(prefix)] == '/'
}

type matchTarget struct {
	t  Target
	ip net.IP
}

func newMatchTarget(t Target) matchTarget {
	mt := matchTarget{t: t}
	if t.IP != "" {
		mt.ip = net.ParseIP(t.IP)
	}
	return mt
}

func ruleMatchesURL(r *compiledRule, mt matchTarget) bool {
	switch r.kind {
	case domain.ScopeDomain:
		if mt.ip != nil {
			return false
		}
		return mt.t.Host == r.domain || strings.HasSuffix(mt.t.Host, "."+r.domain)
	case domain.ScopeWildcard:
		if mt.ip != nil {
			return false
		}
		return strings.HasSuffix(mt.t.Host, "."+r.suffix)
	case domain.ScopeURL:
		if mt.t.Scheme != r.scheme || mt.t.Host != r.host || mt.t.Port != r.port {
			return false
		}
		path := mt.t.Path
		if path == "" {
			path = "/"
		}
		return pathPrefixMatch(r.path, path)
	case domain.ScopeIP:
		return mt.ip != nil && mt.ip.Equal(r.ip)
	case domain.ScopeCIDR:
		return mt.ip != nil && r.network.Contains(mt.ip)
	}
	return false
}

func ruleMatchesHost(r *compiledRule, host string, ip net.IP) bool {
	switch r.kind {
	case domain.ScopeDomain:
		if ip != nil {
			return false
		}
		return host == r.domain || strings.HasSuffix(host, "."+r.domain)
	case domain.ScopeWildcard:
		if ip != nil {
			return false
		}
		return strings.HasSuffix(host, "."+r.suffix)
	case domain.ScopeIP:
		return ip != nil && ip.Equal(r.ip)
	case domain.ScopeCIDR:
		return ip != nil && r.network.Contains(ip)
	}
	return false
}

// CheckURL parses rawURL and evaluates it against the compiled rules.
func (m *Matcher) CheckURL(rawURL string) MatchResult {
	t, err := ParseTarget(rawURL)
	if err != nil {
		return MatchResult{Reason: fmt.Sprintf("invalid target: %v", err)}
	}
	if m == nil || m.total == 0 {
		return MatchResult{Reason: "empty scope: fail closed"}
	}
	mt := newMatchTarget(t)
	for i := range m.excludes {
		r := &m.excludes[i]
		if !r.portAllowed(t.Port) {
			continue
		}
		if ruleMatchesURL(r, mt) {
			return MatchResult{MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Excluded: true, Reason: fmt.Sprintf("excluded by scope rule %s", ruleLabel(r))}
		}
	}
	if len(m.portRules) > 0 && !m.portAllowedByPortRules(t.Port) {
		return MatchResult{PortDenied: true, MatchedRuleKind: string(domain.ScopePort), Reason: fmt.Sprintf("port %d is not allowed by port rules", t.Port)}
	}
	for i := range m.allow {
		r := &m.allow[i]
		if !r.portAllowed(t.Port) {
			continue
		}
		if ruleMatchesURL(r, mt) {
			return MatchResult{Allowed: true, MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Reason: fmt.Sprintf("allowed by scope rule %s", ruleLabel(r))}
		}
	}
	return MatchResult{Reason: "no matching allow rule"}
}

// CheckHost evaluates a host (hostname or IP literal) and port without URL
// scheme or path context. URL allow rules never match host checks; URL exclude
// rules deny conservatively when the exclude host and port match the target.
func (m *Matcher) CheckHost(host string, port int) MatchResult {
	h, ipStr, err := normalizeHost(host)
	if err != nil {
		// Never echo the raw host value: malformed hosts may carry secret-like
		// userinfo or credentials into reasons/logs.
		return MatchResult{Reason: "invalid host"}
	}
	if port < 1 || port > 65535 {
		return MatchResult{Reason: fmt.Sprintf("invalid port %d", port)}
	}
	if m == nil || m.total == 0 {
		return MatchResult{Reason: "empty scope: fail closed"}
	}
	var ip net.IP
	if ipStr != "" {
		ip = net.ParseIP(ipStr)
	}
	for i := range m.excludes {
		r := &m.excludes[i]
		if !r.portAllowed(port) {
			continue
		}
		if r.kind == domain.ScopeURL {
			if r.host == h && r.port == port {
				return MatchResult{MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Excluded: true, Reason: fmt.Sprintf("excluded by scope rule %s", ruleLabel(r))}
			}
			continue
		}
		if ruleMatchesHost(r, h, ip) {
			return MatchResult{MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Excluded: true, Reason: fmt.Sprintf("excluded by scope rule %s", ruleLabel(r))}
		}
	}
	if len(m.portRules) > 0 && !m.portAllowedByPortRules(port) {
		return MatchResult{PortDenied: true, MatchedRuleKind: string(domain.ScopePort), Reason: fmt.Sprintf("port %d is not allowed by port rules", port)}
	}
	for i := range m.allow {
		r := &m.allow[i]
		if !r.portAllowed(port) {
			continue
		}
		if ruleMatchesHost(r, h, ip) {
			return MatchResult{Allowed: true, MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Reason: fmt.Sprintf("allowed by scope rule %s", ruleLabel(r))}
		}
	}
	return MatchResult{Reason: "no matching allow rule"}
}

// CheckHostAnyPort evaluates a host (hostname or IP literal) ignoring all
// port restrictions. Allow matches only domain/wildcard/ip/cidr rules; URL
// allow rules never match. Any matching exclude rule (a URL exclude whose host
// matches, or a domain/wildcard/ip/cidr exclude) wins regardless of ports.
// Port rules and per-rule Ports are ignored by this any-port check. An empty
// matcher fails closed.
func (m *Matcher) CheckHostAnyPort(host string) MatchResult {
	h, ipStr, err := normalizeHost(host)
	if err != nil {
		// Never echo the raw host value: malformed hosts may carry secret-like
		// userinfo or credentials into reasons/logs.
		return MatchResult{Reason: "invalid host"}
	}
	if m == nil || m.total == 0 {
		return MatchResult{Reason: "empty scope: fail closed"}
	}
	var ip net.IP
	if ipStr != "" {
		ip = net.ParseIP(ipStr)
	}
	for i := range m.excludes {
		r := &m.excludes[i]
		if r.kind == domain.ScopeURL {
			if r.host == h {
				return MatchResult{MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Excluded: true, Reason: fmt.Sprintf("excluded by scope rule %s", ruleLabel(r))}
			}
			continue
		}
		if ruleMatchesHost(r, h, ip) {
			return MatchResult{MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Excluded: true, Reason: fmt.Sprintf("excluded by scope rule %s", ruleLabel(r))}
		}
	}
	for i := range m.allow {
		r := &m.allow[i]
		if r.kind == domain.ScopeURL || r.kind == domain.ScopePort {
			continue
		}
		if ruleMatchesHost(r, h, ip) {
			return MatchResult{Allowed: true, MatchedRuleID: r.id, MatchedRuleKind: string(r.kind), Reason: fmt.Sprintf("allowed by scope rule %s", ruleLabel(r))}
		}
	}
	return MatchResult{Reason: "no matching allow rule"}
}

// HasIPAllowRules reports whether the matcher contains at least one explicit
// ip or cidr allow rule.
func (m *Matcher) HasIPAllowRules() bool {
	if m == nil {
		return false
	}
	for i := range m.allow {
		switch m.allow[i].kind {
		case domain.ScopeIP, domain.ScopeCIDR:
			return true
		}
	}
	return false
}

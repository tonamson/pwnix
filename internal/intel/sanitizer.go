package intel

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"rtresearch/internal/domain"
)

// ErrEmptyQuery is returned when the input query is empty or nothing remains
// after sanitization.
var ErrEmptyQuery = errors.New("intel: sanitized query is empty")

// Redactor is an optional redaction hook. V2 wires vault.Redactor into
// WebResearchService through this interface; tests and the no-vault build use
// the built-in RedactSecrets patterns.
type Redactor interface {
	RedactString(string) string
	RedactBytes([]byte) []byte
}

const credentialKeyPattern = `password|passwd|pwd|pass|token|access[_-]?token|refresh[_-]?token|id[_-]?token|secret|client[_-]?secret|api[_-]?key|apikey|x-api-key|auth[_-]?token|session(?:[_-]?id)?|cookie|set-cookie|cookies`

var (
	sanitizeURLRe             = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>]+`)
	sanitizeEmailRe           = regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,24}\b`)
	sanitizeAuthRe            = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])["']?(?:proxy-?)?authorization["']?\s*[:=]\s*(?:(?:bearer|basic|token|digest|negotiate)\s+)?(?:"[^"]*"|'[^']*'|[^\s"'&,;}\]]+)`)
	sanitizeCookieRe          = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])["']?(?:set-)?cookie["']?\s*:\s*[^\s;]+(?:;\s*[^\s;]+)*`)
	sanitizeBearerRe          = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)
	sanitizeCredKVRe          = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])["']?(?:` + credentialKeyPattern + `)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s"'&,;}\]]+)`)
	sanitizeDanglingWrapperRe = regexp.MustCompile(`(?i)^(?:site|host|hostname|domain|url|uri|ip|addr|server|fqdn|inurl)[:=]$`)
	sanitizeTokenRes          = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:sk|pk|rk)-[A-Za-z0-9_-]{6,}\b`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{10,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{10,}\b`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{12,}\b`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{10,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b`),
		regexp.MustCompile(`\b[A-Fa-f0-9]{32,}\b`),
	}
)

const redactedMarker = "[REDACTED]"

var (
	encodedRedactedMarkerRe = regexp.MustCompile(`(?i)^%5BREDACTED%5D$`)
	// The fixed marker (plain and URL-encoded) is matched before the generic
	// value alternatives so redaction is idempotent: re-sanitizing an already
	// redacted value preserves it instead of growing trailing brackets.
	redactAuthRe   = regexp.MustCompile(`(?i)((?:^|[^a-z0-9_])["']?(?:proxy-?)?authorization["']?\s*[:=]\s*)(?:(?:bearer|basic|token|digest|negotiate)\s+)?((?:\[REDACTED\]|%5BREDACTED%5D|"[^"]*"|'[^']*'|[^\s"'&,;}\]]+))`)
	redactCookieRe = regexp.MustCompile(`(?i)((?:^|[^a-z0-9_])["']?(?:set-)?cookie["']?\s*:\s*)((?:\[REDACTED\]|%5BREDACTED%5D|"[^"]*"|'[^']*'|[^\s;]+)(?:;\s*[^\s;]+)*)`)
	redactBearerRe = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+`)
	redactCredKVRe = regexp.MustCompile(`(?i)((?:^|[^a-z0-9_])["']?(?:` + credentialKeyPattern + `)["']?\s*[:=]\s*)((?:\[REDACTED\]|%5BREDACTED%5D|"[^"]*"|'[^']*'|[^\s"'&,;}\]]+))`)
	redactEmailRe  = regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,24}\b`)
	redactTokenRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:sk|pk|rk)-[A-Za-z0-9_-]{6,}\b`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{10,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{10,}\b`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{12,}\b`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{10,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b`),
	}
)

// commonDomainTLDs is the allowlist of public suffixes used for generic
// domain-like token stripping. Unknown suffixes are only stripped when they
// match engagement scope targets, so product/version tokens such as node.js,
// vue.js, next.js, asp.net, or 1.2.rc are preserved.
var commonDomainTLDs = map[string]bool{
	"com": true, "org": true, "net": true, "edu": true, "gov": true, "mil": true, "int": true,
	"io": true, "co": true, "ai": true, "dev": true, "app": true, "info": true, "biz": true,
	"xyz": true, "me": true, "us": true, "uk": true, "de": true, "fr": true, "jp": true,
	"cn": true, "ru": true, "nl": true, "ca": true, "au": true, "br": true, "in": true,
	"it": true, "es": true, "se": true, "no": true, "ch": true, "at": true, "be": true,
	"dk": true, "fi": true, "pl": true, "eu": true, "tv": true, "cc": true, "tech": true,
	"online": true, "site": true, "cloud": true, "security": true, "test": true,
	"local": true, "internal": true, "lan": true, "corp": true, "example": true, "invalid": true,
}

// preservedDottedProductNames are common dotted product names that must not be
// mistaken for domains even when their suffix is in commonDomainTLDs.
var preservedDottedProductNames = map[string]bool{
	"node.js": true, "vue.js": true, "next.js": true, "nuxt.js": true,
	"react.js": true, "angular.js": true, "ember.js": true, "backbone.js": true,
	"express.js": true, "three.js": true, "d3.js": true, "chart.js": true,
	"asp.net": true, "ado.net": true, "vb.net": true,
	"socket.io": true, "angular.io": true,
}

type targetScope struct {
	hosts []string
	ips   []net.IP
	cidrs []*net.IPNet
}

// SanitizeQuery strips engagement/scope target identifiers (hostnames, domains,
// IPs/CIDRs, URLs, engagement names/clients), emails, credentials/tokens, and
// caller-provided extra secrets from a web search query. Only keyword
// product/version/CVE tokens remain. CVE identifiers (CVE-2024-1234) and
// versions (2.4.49) are preserved. removedKinds is sorted and deterministic
// (kinds: credential, email, hostname, ip, secret, target, url). An empty
// result or empty input returns ErrEmptyQuery.
func SanitizeQuery(query string, engagement domain.Engagement, scopeRules []domain.ScopeRule, extraSecrets []string) (string, []string, error) {
	kinds := map[string]bool{}
	scope := collectTargetScope(engagement, scopeRules)

	work := strings.TrimSpace(query)
	if work == "" {
		return "", []string{}, ErrEmptyQuery
	}

	// 1. Extra secrets (longest first so overlapping secrets are fully removed).
	if len(extraSecrets) > 0 {
		secrets := make([]string, 0, len(extraSecrets))
		seen := map[string]bool{}
		for _, s := range extraSecrets {
			s = strings.TrimSpace(s)
			if len(s) < 2 || seen[s] {
				continue
			}
			seen[s] = true
			secrets = append(secrets, s)
		}
		sort.Slice(secrets, func(i, j int) bool {
			if len(secrets[i]) != len(secrets[j]) {
				return len(secrets[i]) > len(secrets[j])
			}
			return secrets[i] < secrets[j]
		})
		for _, s := range secrets {
			re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(s))
			if re.MatchString(work) {
				work = re.ReplaceAllString(work, " ")
				kinds["secret"] = true
			}
		}
	}

	// 2. Engagement name/client/authorized_by phrases.
	for _, phrase := range []string{engagement.Name, engagement.Client, engagement.AuthorizedBy} {
		if updated, ok := removePhraseCI(work, phrase); ok {
			work = updated
			kinds["target"] = true
		}
	}

	// 3. URLs (mark target too when the host belongs to the engagement scope).
	work = sanitizeURLRe.ReplaceAllStringFunc(work, func(match string) string {
		kinds["url"] = true
		if u, err := url.Parse(match); err == nil {
			if h := normalizeHost(u.Hostname()); h != "" && hostMatchesScope(h, scope) {
				kinds["target"] = true
			}
		}
		return " "
	})

	// 4. Emails.
	if sanitizeEmailRe.MatchString(work) {
		work = sanitizeEmailRe.ReplaceAllString(work, " ")
		kinds["email"] = true
	}

	// 5. Credentials and tokens (including quoted JSON keys and cookie KV).
	credentialPatterns := []*regexp.Regexp{
		sanitizeAuthRe, sanitizeCookieRe, sanitizeBearerRe, sanitizeCredKVRe,
	}
	for _, re := range credentialPatterns {
		if re.MatchString(work) {
			work = re.ReplaceAllString(work, " ")
			kinds["credential"] = true
		}
	}
	for _, re := range sanitizeTokenRes {
		if re.MatchString(work) {
			work = re.ReplaceAllString(work, " ")
			kinds["credential"] = true
		}
	}

	// 6. Token scan: drop IPs/CIDRs, hostnames/domains, and target identifiers
	// (including embedded wrappers/percent-encoded variants); keep
	// keyword/version/CVE tokens.
	fields := strings.Fields(work)
	kept := make([]string, 0, len(fields))
	for _, tok := range fields {
		if strings.Trim(tok, "()[]{}<>,;:\"'./\\") == "" || sanitizeDanglingWrapperRe.MatchString(tok) {
			continue
		}
		drop, tokenKinds := classifyToken(tok, scope)
		for k := range tokenKinds {
			kinds[k] = true
		}
		if drop {
			continue
		}
		kept = append(kept, tok)
	}

	sanitized := strings.Join(kept, " ")
	sanitized = strings.Join(strings.Fields(sanitized), " ")
	if sanitized == "" {
		return "", sortedKindList(kinds), ErrEmptyQuery
	}
	return sanitized, sortedKindList(kinds), nil
}

func removePhraseCI(text, phrase string) (string, bool) {
	p := strings.TrimSpace(phrase)
	if len(p) < 4 {
		return text, false
	}
	expr := regexp.QuoteMeta(p)
	if isASCIIWordByte(p[0]) {
		expr = `\b` + expr
	}
	if isASCIIWordByte(p[len(p)-1]) {
		expr = expr + `\b`
	}
	re := regexp.MustCompile(`(?i)` + expr)
	if !re.MatchString(text) {
		return text, false
	}
	return re.ReplaceAllString(text, " "), true
}

func isASCIIWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

func collectTargetScope(engagement domain.Engagement, rules []domain.ScopeRule) targetScope {
	var scope targetScope
	addHost := func(raw string) {
		h := normalizeHost(raw)
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimSuffix(h, ".")
		if h == "" {
			return
		}
		if ip := net.ParseIP(stripIPZone(strings.Trim(h, "[]"))); ip != nil {
			scope.ips = append(scope.ips, ip)
			return
		}
		scope.hosts = append(scope.hosts, h)
	}
	_ = engagement
	for _, r := range rules {
		// Port-only scope rules are intentionally not stripped from free-text
		// queries: a bare port number (e.g. "443") is a legitimate CVE/product
		// keyword. Host:port and IP:port tokens are still stripped by token
		// classification.
		if r.Type == domain.ScopePort {
			continue
		}
		raw := strings.TrimSpace(r.Value)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				addHost(u.Hostname())
				continue
			}
		}
		rawBracketed := strings.Trim(raw, "[]")
		if _, ipnet, err := net.ParseCIDR(rawBracketed); err == nil {
			scope.cidrs = append(scope.cidrs, ipnet)
			continue
		}
		if ip := net.ParseIP(stripIPZone(rawBracketed)); ip != nil {
			scope.ips = append(scope.ips, ip)
			continue
		}
		if host, port, err := net.SplitHostPort(raw); err == nil {
			if numericPort(port) {
				if ip := net.ParseIP(stripIPZone(host)); ip != nil {
					scope.ips = append(scope.ips, ip)
				} else {
					addHost(host)
				}
				continue
			}
		}
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(s, "*.")
		s = strings.TrimPrefix(s, "//")
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if strings.HasPrefix(s, "[") {
			if j := strings.Index(s, "]"); j > 0 {
				s = s[1:j]
			}
		}
		if host, port, err := net.SplitHostPort(s); err == nil {
			if numericPort(port) {
				s = host
			}
		}
		addHost(s)
	}
	return scope
}

func hostMatchesScope(host string, scope targetScope) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, target := range scope.hosts {
		if h == target || strings.HasSuffix(h, "."+target) {
			return true
		}
	}
	return false
}

func ipMatchesScope(ip net.IP, scope targetScope) bool {
	if ip == nil {
		return false
	}
	for _, target := range scope.ips {
		if ip.Equal(target) {
			return true
		}
	}
	for _, cidr := range scope.cidrs {
		if cidr != nil && cidr.Contains(ip) {
			return true
		}
	}
	return false
}

func cidrMatchesScope(raw string, scope targetScope) bool {
	_, ipnet, err := net.ParseCIDR(raw)
	if err != nil || ipnet == nil {
		return false
	}
	if ipMatchesScope(ipnet.IP, scope) {
		return true
	}
	for _, target := range scope.cidrs {
		if target != nil && target.Contains(ipnet.IP) {
			return true
		}
	}
	return false
}

func classifyToken(tok string, scope targetScope) (bool, map[string]bool) {
	out := map[string]bool{}
	variants := []string{tok}
	decoded := tok
	for i := 0; i < 3; i++ {
		next, err := url.PathUnescape(decoded)
		if err != nil {
			next, err = url.QueryUnescape(decoded)
		}
		if err != nil || next == decoded {
			break
		}
		decoded = next
		variants = append(variants, decoded)
	}
	seenVariants := map[string]bool{}
	for _, raw := range variants {
		if seenVariants[raw] {
			continue
		}
		seenVariants[raw] = true
		for _, view := range expandTokenViews(raw) {
			drop, ks := classifyTokenView(view, scope)
			for k := range ks {
				out[k] = true
			}
			if drop {
				return true, out
			}
		}
	}
	return false, out
}

// expandTokenViews enumerates candidate identifiers embedded in a query token
// (wrappers like site:/host=/domain=/url=, leading // or /, trailing colon,
// host:port, angle/punctuation wrappers, comma/semicolon lists).
func expandTokenViews(raw string) []string {
	views := make([]string, 0, 8)
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		views = append(views, s)
	}
	add(raw)
	base := strings.Trim(raw, "()<>{};,\"'")
	base = strings.TrimRight(base, ".:")
	add(base)
	if stripped := strings.Trim(base, "[]"); stripped != base {
		add(stripped)
	}
	if trimmedSlash := strings.TrimLeft(base, "/\\"); trimmedSlash != base {
		add(trimmedSlash)
	}
	if strings.HasPrefix(base, "//") {
		add(strings.TrimPrefix(base, "//"))
	}
	if idx := strings.Index(base, "="); idx >= 0 && idx+1 < len(base) {
		add(base[idx+1:])
	}
	if idx := strings.Index(base, ":"); idx >= 0 {
		add(base[:idx])
		if idx+1 < len(base) {
			add(base[idx+1:])
		}
	}
	if strings.ContainsAny(base, ",;") {
		for _, p := range strings.FieldsFunc(base, func(r rune) bool { return r == ',' || r == ';' }) {
			add(p)
		}
	}
	return views
}

func classifyTokenView(view string, scope targetScope) (bool, map[string]bool) {
	kinds := map[string]bool{}
	s := strings.TrimSpace(view)
	if s == "" {
		return false, kinds
	}
	lower := strings.ToLower(s)

	// Scheme or protocol-relative URL.
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ftp://") || strings.HasPrefix(lower, "//") {
		kinds["url"] = true
		parseInput := s
		if strings.HasPrefix(parseInput, "//") {
			parseInput = "http:" + parseInput
		}
		if u, err := url.Parse(parseInput); err == nil && u.Hostname() != "" {
			h := normalizeHost(u.Hostname())
			isTarget := hostMatchesScope(h, scope)
			if isTarget || shouldStripGenericDomain(h) {
				kinds["hostname"] = true
			}
			if isTarget {
				kinds["target"] = true
			}
		}
		return true, kinds
	}

	// Emails, including percent-decoded user@host and user@IP forms.
	if at := strings.Index(s, "@"); at > 0 && at < len(s)-1 {
		kinds["email"] = true
		right := strings.Trim(s[at+1:], "()[]{}<>,;:\"'")
		if ip, isCIDR, ok := parseTokenIP(right); ok {
			kinds["ip"] = true
			if ipMatchesScope(ip, scope) || (isCIDR && cidrMatchesScope(right, scope)) {
				kinds["target"] = true
			}
		} else if host, ok := hostFromToken(right); ok {
			isTarget := hostMatchesScope(host, scope)
			if isTarget || shouldStripGenericDomain(host) {
				kinds["hostname"] = true
			}
			if isTarget {
				kinds["target"] = true
			}
		}
		return true, kinds
	}

	// IPs/CIDRs including bracketed IPv6+port and alternate IPv4 forms.
	if ip, isCIDR, ok := parseTokenIP(s); ok {
		kinds["ip"] = true
		if ipMatchesScope(ip, scope) || (isCIDR && cidrMatchesScope(s, scope)) {
			kinds["target"] = true
		}
		return true, kinds
	}

	if host, ok := hostFromToken(s); ok {
		isTarget := hostMatchesScope(host, scope)
		if isTarget || shouldStripGenericDomain(host) {
			kinds["hostname"] = true
			if isTarget {
				kinds["target"] = true
			}
			return true, kinds
		}
	}
	return false, kinds
}

func shouldStripGenericDomain(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	if preservedDottedProductNames[h] {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return commonDomainTLDs[labels[len(labels)-1]]
}

func stripIPZone(s string) string {
	if i := strings.Index(s, "%"); i >= 0 {
		return s[:i]
	}
	return s
}

func numericPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func parseTokenIP(tok string) (ip net.IP, isCIDR bool, ok bool) {
	s := strings.TrimSpace(tok)
	s = strings.Trim(s, `()<>"',;`)
	if s == "" {
		return nil, false, false
	}
	// Bracketed IPv6 (with optional port): [2001:db8::1] or [2001:db8::1]:8080.
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 1 {
			inside := s[1:end]
			rest := s[end+1:]
			if rest == "" || (strings.HasPrefix(rest, ":") && numericPort(rest[1:])) {
				if parsed := net.ParseIP(stripIPZone(inside)); parsed != nil {
					return parsed, false, true
				}
			}
		}
	}
	if strings.Contains(s, "/") {
		if parsed, _, err := net.ParseCIDR(s); err == nil {
			return parsed, true, true
		}
	}
	if parsed := net.ParseIP(stripIPZone(s)); parsed != nil {
		return parsed, false, true
	}
	if host, port, err := net.SplitHostPort(s); err == nil && numericPort(port) {
		if parsed := net.ParseIP(stripIPZone(host)); parsed != nil {
			return parsed, false, true
		}
	}
	if strings.HasSuffix(s, ":") {
		t := strings.TrimRight(s, ":")
		if parsed := net.ParseIP(stripIPZone(t)); parsed != nil {
			return parsed, false, true
		}
		if parsed, ok := parseAlternateIPv4(t); ok {
			return parsed, false, true
		}
	}
	if parsed, ok := parseAlternateIPv4(s); ok {
		return parsed, false, true
	}
	return nil, false, false
}

func parseAlternateIPv4(tok string) (net.IP, bool) {
	if tok == "" || strings.ContainsAny(tok, ":/@[] ") {
		return nil, false
	}
	parts := strings.Split(tok, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		v, ok := parseInetIPv4Part(p)
		if !ok {
			return nil, false
		}
		vals[i] = v
	}
	switch len(parts) {
	case 4:
		for _, v := range vals {
			if v > 255 {
				return nil, false
			}
		}
		return net.IPv4(byte(vals[0]), byte(vals[1]), byte(vals[2]), byte(vals[3])), true
	case 3:
		if vals[0] > 255 || vals[1] > 255 || vals[2] > 0xffff {
			return nil, false
		}
		if !plausibleShortIPv4FirstOctet(byte(vals[0])) {
			return nil, false
		}
		return ipv4FromUint32(uint32(vals[0])<<24 | uint32(vals[1])<<16 | uint32(vals[2])), true
	case 2:
		if vals[0] > 255 || vals[1] > 0xffffff {
			return nil, false
		}
		if !plausibleShortIPv4FirstOctet(byte(vals[0])) {
			return nil, false
		}
		return ipv4FromUint32(uint32(vals[0])<<24 | uint32(vals[1])), true
	case 1:
		if vals[0] > 0xffffffff {
			return nil, false
		}
		isHex := strings.HasPrefix(strings.ToLower(tok), "0x")
		if isHex {
			if vals[0] < 0x01000000 {
				return nil, false
			}
		} else if len(tok) < 9 {
			return nil, false
		}
		return ipv4FromUint32(uint32(vals[0])), true
	}
	return nil, false
}

func parseInetIPv4Part(p string) (uint64, bool) {
	if p == "" {
		return 0, false
	}
	lower := strings.ToLower(p)
	base := 10
	digits := p
	if strings.HasPrefix(lower, "0x") {
		base = 16
		digits = lower[2:]
		if digits == "" {
			return 0, false
		}
	} else if len(p) > 1 && p[0] == '0' {
		base = 8
		digits = p[1:]
		if digits == "" {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func plausibleShortIPv4FirstOctet(a byte) bool {
	return a == 0 || a == 10 || a == 100 || a == 127 || a == 169 || a == 172 || a == 192 || a >= 224
}

func ipv4FromUint32(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

func hostFromToken(tok string) (string, bool) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return "", false
	}
	t = strings.Trim(t, "()[]{}<>,;:\"'")
	t = strings.TrimRight(t, ".:")
	if t == "" {
		return "", false
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || u.Hostname() == "" {
			return "", false
		}
		t = u.Hostname()
	}
	if strings.HasPrefix(t, "//") {
		t = strings.TrimPrefix(t, "//")
	}
	t = strings.TrimLeft(t, "/\\")
	t = strings.TrimPrefix(t, "*.")
	if t == "" {
		return "", false
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if strings.HasPrefix(t, "[") {
		if end := strings.Index(t, "]"); end > 1 {
			t = t[1:end]
		}
	} else if host, port, err := net.SplitHostPort(t); err == nil && numericPort(port) {
		t = host
	} else if strings.Count(t, ":") == 1 {
		if i := strings.LastIndex(t, ":"); i > 0 && numericPort(t[i+1:]) {
			t = t[:i]
		}
	}
	t = strings.ToLower(strings.Trim(t, "[]"))
	t = strings.Trim(t, ".-")
	if t == "" {
		return "", false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return "", false
		}
	}
	return t, true
}

func sortedKindList(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RedactSecrets applies built-in secret redaction patterns (Bearer tokens,
// sk-/ghp_/github_pat_/AKIA/etc. keys, password=/token=/secret= values
// including quoted JSON keys, Authorization/Cookie headers, cookie KV pairs,
// emails) plus any caller-known secret strings. It replaces matches with
// [REDACTED] and is safe to use on error text, snippets and titles; it never
// logs input.
func RedactSecrets(text string, known []string) string {
	out, _ := redactSecretsWithKinds(text, known)
	return out
}

func redactSecretsWithKinds(text string, known []string) (string, []string) {
	if text == "" {
		return "", []string{}
	}
	kinds := map[string]bool{}
	out := text

	secrets := make([]string, 0, len(known))
	seen := map[string]bool{}
	for _, s := range known {
		s = strings.TrimSpace(s)
		if len(s) < 2 || seen[s] {
			continue
		}
		seen[s] = true
		secrets = append(secrets, s)
	}
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	for _, s := range secrets {
		// Avoid matching inside the redaction marker itself, which would make
		// repeated sanitization non-idempotent for pathological known values.
		if strings.Contains(redactedMarker, s) || strings.Contains(s, redactedMarker) {
			continue
		}
		re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(s))
		if re.MatchString(out) {
			out = re.ReplaceAllString(out, redactedMarker)
			kinds["secret"] = true
		}
	}

	if updated, changed := replaceRedactedGroup(redactAuthRe, out, 1, 2); changed {
		out = updated
		kinds["credential"] = true
	}
	if updated, changed := replaceRedactedGroup(redactCookieRe, out, 1, 2); changed {
		out = updated
		kinds["credential"] = true
	}
	if redactBearerRe.MatchString(out) {
		out = redactBearerRe.ReplaceAllString(out, "${1}"+redactedMarker)
		kinds["credential"] = true
	}
	if updated, changed := replaceRedactedGroup(redactCredKVRe, out, 1, 2); changed {
		out = updated
		kinds["credential"] = true
	}
	for _, re := range redactTokenRes {
		if re.MatchString(out) {
			out = re.ReplaceAllString(out, redactedMarker)
			kinds["credential"] = true
		}
	}
	if redactEmailRe.MatchString(out) {
		out = redactEmailRe.ReplaceAllString(out, redactedMarker)
		kinds["email"] = true
	}
	return out, sortedKindList(kinds)
}

func isRedactedValue(v string) bool {
	trimmed := strings.TrimSpace(v)
	inner := trimmed
	if len(trimmed) >= 2 {
		if (trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') || (trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'') {
			inner = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		}
	}
	if inner == redactedMarker {
		return true
	}
	return encodedRedactedMarkerRe.MatchString(inner)
}

func redactedValueReplacement(prefix, value string) string {
	if isRedactedValue(value) {
		return prefix + value
	}
	if len(value) >= 2 {
		q := value[0]
		if (q == '"' || q == '\'') && value[len(value)-1] == q {
			return prefix + string(q) + redactedMarker + string(q)
		}
	}
	return prefix + redactedMarker
}

// replaceRedactedGroup applies replacement using the capture groups
// prefixGroup and valueGroup. Already-redacted values (plain, quoted or
// percent-encoded) are preserved verbatim so the transformation is idempotent.
func replaceRedactedGroup(re *regexp.Regexp, s string, prefixGroup, valueGroup int) (string, bool) {
	idxs := re.FindAllStringSubmatchIndex(s, -1)
	if len(idxs) == 0 {
		return s, false
	}
	var b strings.Builder
	last := 0
	changed := false
	for _, idx := range idxs {
		b.WriteString(s[last:idx[0]])
		sub := func(group int) string {
			if group*2+1 >= len(idx) || idx[group*2] < 0 {
				return ""
			}
			return s[idx[group*2]:idx[group*2+1]]
		}
		rep := redactedValueReplacement(sub(prefixGroup), sub(valueGroup))
		if rep != s[idx[0]:idx[1]] {
			changed = true
		}
		b.WriteString(rep)
		last = idx[1]
	}
	b.WriteString(s[last:])
	return b.String(), changed
}

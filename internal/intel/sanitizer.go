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

var (
	sanitizeURLRe    = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>]+`)
	sanitizeEmailRe  = regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,24}\b`)
	sanitizeAuthRe   = regexp.MustCompile(`(?i)\b(?:proxy-)?authorization\s*[:=]\s*(?:(?:bearer|basic|token|digest|negotiate)\s+)?(?:"[^"]*"|'[^']*'|[^\s"'&,;}\]]+)`)
	sanitizeCookieRe = regexp.MustCompile(`(?i)\b(?:set-)?cookie\s*:\s*[^\s;]+(?:;\s*[^\s;]+)*`)
	sanitizeBearerRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)
	sanitizeCredKVRe = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|pass|token|access[_-]?token|refresh[_-]?token|secret|client[_-]?secret|api[_-]?key|apikey|x-api-key|cookie|set-cookie|session(?:id)?)\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s"'&,;}\]]+)`)
	sanitizeDomainRe = regexp.MustCompile(`(?i)^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s]*)?$`)
	sanitizeTokenRes = []*regexp.Regexp{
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

var (
	redactAuthRe   = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?:(?:bearer|basic|token|digest|negotiate)\s+)?(?:"[^"]*"|'[^']*'|[^\s"'&,;}\]]+)`)
	redactCookieRe = regexp.MustCompile(`(?i)\b((?:set-)?cookie\s*:\s*)[^\s;]+(?:;\s*[^\s;]+)*`)
	redactBearerRe = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+`)
	redactCredKVRe = regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|pass|token|access[_-]?token|refresh[_-]?token|secret|client[_-]?secret|api[_-]?key|apikey|x-api-key|session(?:id)?)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"'&,;}\]]+)`)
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

	// 5. Credentials and tokens.
	for _, re := range []*regexp.Regexp{sanitizeAuthRe, sanitizeCookieRe, sanitizeBearerRe, sanitizeCredKVRe} {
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

	// 6. Token scan: drop IPs/CIDRs, hostnames/domains, and target identifiers;
	// keep keyword/version/CVE tokens.
	fields := strings.Fields(work)
	kept := make([]string, 0, len(fields))
	for _, tok := range fields {
		trimmed := strings.Trim(tok, "()[]{}<>,;\"'")
		trimmed = strings.TrimSuffix(trimmed, ".")
		if trimmed == "" {
			continue
		}

		if ip, isCIDR, ok := parseTokenIP(trimmed); ok {
			kinds["ip"] = true
			if ipMatchesScope(ip, scope) || isCIDR && cidrMatchesScope(trimmed, scope) {
				kinds["target"] = true
			}
			continue
		}
		if host, ok := hostFromToken(trimmed); ok {
			isDomainLike := sanitizeDomainRe.MatchString(trimmed)
			isTarget := hostMatchesScope(host, scope)
			if isDomainLike || isTarget {
				kinds["hostname"] = true
				if isTarget {
					kinds["target"] = true
				}
				continue
			}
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
		if ip := net.ParseIP(h); ip != nil {
			scope.ips = append(scope.ips, ip)
			return
		}
		scope.hosts = append(scope.hosts, h)
	}
	_ = engagement
	for _, r := range rules {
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
		if _, ipnet, err := net.ParseCIDR(raw); err == nil {
			scope.cidrs = append(scope.cidrs, ipnet)
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			scope.ips = append(scope.ips, ip)
			continue
		}
		if host, port, err := net.SplitHostPort(raw); err == nil {
			if _, perr := strconv.Atoi(port); perr == nil {
				if ip := net.ParseIP(host); ip != nil {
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
			if _, perr := strconv.Atoi(port); perr == nil {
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

func parseTokenIP(tok string) (ip net.IP, isCIDR bool, ok bool) {
	if strings.Contains(tok, "/") {
		if ip, _, err := net.ParseCIDR(tok); err == nil {
			return ip, true, true
		}
		return nil, false, false
	}
	if ip := net.ParseIP(tok); ip != nil {
		return ip, false, true
	}
	if host, port, err := net.SplitHostPort(tok); err == nil {
		if _, perr := strconv.Atoi(port); perr == nil {
			if ip := net.ParseIP(host); ip != nil {
				return ip, false, true
			}
		}
	}
	return nil, false, false
}

func hostFromToken(tok string) (string, bool) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return "", false
	}
	t = strings.TrimPrefix(t, "*.")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if host, port, err := net.SplitHostPort(t); err == nil {
		if _, perr := strconv.Atoi(port); perr == nil {
			t = host
		}
	}
	t = strings.ToLower(strings.TrimSuffix(t, "."))
	t = strings.TrimPrefix(t, "[")
	t = strings.TrimSuffix(t, "]")
	if t == "" {
		return "", false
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
// sk-/ghp_/github_pat_/AKIA/etc. keys, password=/token=/secret= values,
// Authorization/Cookie headers, emails) plus any caller-known secret strings.
// It replaces matches with [REDACTED] and is safe to use on error text,
// snippets and titles; it never logs input.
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
		re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(s))
		if re.MatchString(out) {
			out = re.ReplaceAllString(out, "[REDACTED]")
			kinds["secret"] = true
		}
	}

	if redactAuthRe.MatchString(out) {
		out = redactAuthRe.ReplaceAllString(out, "${1}[REDACTED]")
		kinds["credential"] = true
	}
	if redactCookieRe.MatchString(out) {
		out = redactCookieRe.ReplaceAllString(out, "${1}[REDACTED]")
		kinds["credential"] = true
	}
	if redactBearerRe.MatchString(out) {
		out = redactBearerRe.ReplaceAllString(out, "${1}[REDACTED]")
		kinds["credential"] = true
	}
	if redactCredKVRe.MatchString(out) {
		out = redactCredKVRe.ReplaceAllString(out, "${1}[REDACTED]")
		kinds["credential"] = true
	}
	for _, re := range redactTokenRes {
		if re.MatchString(out) {
			out = re.ReplaceAllString(out, "[REDACTED]")
			kinds["credential"] = true
		}
	}
	if redactEmailRe.MatchString(out) {
		out = redactEmailRe.ReplaceAllString(out, "[REDACTED]")
		kinds["email"] = true
	}
	return out, sortedKindList(kinds)
}

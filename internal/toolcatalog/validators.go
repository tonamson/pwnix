package toolcatalog

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"pwnix/internal/domain"
)

const (
	maxURLTargetLen     = 2048
	maxPortSpecLen      = 128
	maxPortSpecExpanded = 32
	maxCommandStringLen = 2048
	maxArtifactIDLen    = 128
	maxActionLen        = 64
	maxSafeNameLen      = 128
	maxHostnameLen      = 253
	maxHostnameLabelLen = 63
)

var (
	artifactIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	actionPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	safeNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._$@-]{0,127}$`)
)

var allowedCredentialPlaceholders = map[string]bool{
	"{{PWNIX_CRED_USER}}":     true,
	"{{PWNIX_CRED_DOMAIN}}":   true,
	"{{PWNIX_CRED_PASSWORD}}": true,
	"{{PWNIX_CRED_NTHASH}}":   true,
	"{{PWNIX_PROXY_URL}}":     true,
}

var credentialPlaceholderTokens = []string{
	"{{PWNIX_CRED_USER}}",
	"{{PWNIX_CRED_DOMAIN}}",
	"{{PWNIX_CRED_PASSWORD}}",
	"{{PWNIX_CRED_NTHASH}}",
}

// argvUsesCredentialPlaceholder reports whether any argv element contains an
// allowlisted credential placeholder (proxy URL placeholders do not count).
func argvUsesCredentialPlaceholder(argv []string) bool {
	for _, arg := range argv {
		for _, token := range credentialPlaceholderTokens {
			if strings.Contains(arg, token) {
				return true
			}
		}
	}
	return false
}

var metadataIPs = map[netip.Addr]bool{
	netip.MustParseAddr("169.254.169.254"): true,
	netip.MustParseAddr("fd00:ec2::254"):   true,
}

func isDangerousAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if metadataIPs[addr] {
		return fmt.Errorf("metadata address %q is not allowed", addr)
	}
	switch {
	case addr.IsUnspecified():
		return fmt.Errorf("unspecified address %q is not allowed", addr)
	case addr.IsLoopback():
		return fmt.Errorf("loopback address %q is not allowed", addr)
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return fmt.Errorf("link-local address %q is not allowed", addr)
	case addr.IsMulticast(), addr.IsInterfaceLocalMulticast():
		return fmt.Errorf("multicast address %q is not allowed", addr)
	}
	if addr.Is4() && addr == netip.MustParseAddr("255.255.255.255") {
		return fmt.Errorf("broadcast address %q is not allowed", addr)
	}
	return nil
}

// ValidateIP validates an IP address used as a direct target/value argument,
// rejecting metadata, loopback, link-local, multicast, unspecified and
// broadcast addresses. Private RFC1918/ULA addresses are syntactically allowed;
// callers must enforce explicit scope inclusion separately.
func ValidateIP(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("ip must be a non-empty value without surrounding whitespace")
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", fmt.Errorf("invalid ip %q", raw)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("ip must not include an IPv6 zone")
	}
	addr = addr.Unmap()
	if err := isDangerousAddr(addr); err != nil {
		return "", err
	}
	return addr.String(), nil
}

// ValidateIPOrCIDR validates an IP address or canonical CIDR prefix used for
// gateway targets, applying the same dangerous-address rejections as
// ValidateIP. Private ranges are allowed only when explicitly covered by scope
// (see ValidateGatewayTargetScoped).
func ValidateIPOrCIDR(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("target must be a non-empty IP or CIDR without surrounding whitespace")
	}
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q", raw)
		}
		if prefix.Addr().Zone() != "" {
			return "", fmt.Errorf("CIDR must not include an IPv6 zone")
		}
		if prefix.Addr() != prefix.Masked().Addr() {
			return "", fmt.Errorf("CIDR %q must be canonical (network address with host bits zero)", raw)
		}
		if err := isDangerousAddr(prefix.Addr()); err != nil {
			return "", err
		}
		// Reject prefixes whose range overlaps metadata/link-local even if the
		// network address itself is not the exact metadata address.
		if prefix.Addr().Is4() {
			meta := netip.MustParseAddr("169.254.169.254")
			if prefix.Contains(meta) {
				return "", fmt.Errorf("CIDR %q overlaps metadata address", raw)
			}
		} else {
			meta := netip.MustParseAddr("fd00:ec2::254")
			if prefix.Contains(meta) {
				return "", fmt.Errorf("CIDR %q overlaps metadata address", raw)
			}
		}
		return prefix.String(), nil
	}
	return ValidateIP(raw)
}

// ValidateHostname validates a DNS hostname (RFC 1123-style labels, at least
// two labels, no IP literal, no whitespace/control or path characters).
func ValidateHostname(raw string) (string, error) {
	return validateHostname(raw, false)
}

// ValidateHostnameAllowSingleLabel accepts a normal DNS hostname or a
// single-label NetBIOS-style name (for example DC01 or CORP) while applying
// the same character, length, control-character, and localhost rejections.
func ValidateHostnameAllowSingleLabel(raw string) (string, error) {
	return validateHostname(raw, true)
}

func validateHostname(raw string, allowSingleLabel bool) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("hostname must be a non-empty value without surrounding whitespace")
	}
	if len(raw) > maxHostnameLen {
		return "", fmt.Errorf("hostname exceeds %d characters", maxHostnameLen)
	}
	for _, r := range raw {
		if r > 127 || unicode.IsControl(r) {
			return "", fmt.Errorf("hostname contains invalid or control character")
		}
	}
	if strings.HasSuffix(raw, ".") {
		return "", fmt.Errorf("hostname must not end with a dot")
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return "", fmt.Errorf("hostname must not be an IP address")
	}
	labels := strings.Split(raw, ".")
	if !allowSingleLabel && len(labels) < 2 {
		return "", fmt.Errorf("hostname must contain at least two labels")
	}
	lower := strings.ToLower(raw)
	for i, label := range labels {
		if label == "" || len(label) > maxHostnameLabelLen {
			return "", fmt.Errorf("hostname label length is invalid")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("hostname label must not start or end with a hyphen")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("hostname contains unsupported character %q", c)
			}
		}
		if i == len(labels)-1 {
			hasLetter := false
			for _, c := range label {
				if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
					hasLetter = true
					break
				}
			}
			if !hasLetter {
				return "", fmt.Errorf("hostname top-level label must contain a letter")
			}
		}
	}
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return "", fmt.Errorf("localhost hostname is not allowed")
	}
	return lower, nil
}

// ValidateGatewayTarget validates an IP, canonical CIDR, or DNS hostname for
// gateway tool target arguments. Scope rules are checked separately.
func ValidateGatewayTarget(raw string) (string, error) {
	if ip, err := ValidateIPOrCIDR(raw); err == nil {
		return ip, nil
	}
	if host, err := ValidateHostname(raw); err == nil {
		return host, nil
	}
	return "", fmt.Errorf("gateway target must be a valid IP, canonical CIDR, or DNS hostname")
}

// ValidateGatewayTargetScoped applies ValidateGatewayTarget and additionally
// requires private IP/CIDR targets to be explicitly included by include scope
// rules (and not matched by exclude scope rules). Public targets and hostnames
// pass through after syntax validation.
func ValidateGatewayTargetScoped(raw string, scopeRules []domain.ScopeRule) (string, error) {
	target, err := ValidateGatewayTarget(raw)
	if err != nil {
		return "", err
	}
	// Determine whether target is a private IP/CIDR.
	var targetAddr netip.Addr
	var targetPrefix *netip.Prefix
	isPrivate := false
	if strings.Contains(target, "/") {
		p, err := netip.ParsePrefix(target)
		if err != nil {
			return "", err
		}
		targetPrefix = &p
		targetAddr = p.Addr()
		isPrivate = p.Addr().IsPrivate()
	} else if addr, err := netip.ParseAddr(target); err == nil {
		targetAddr = addr
		isPrivate = addr.IsPrivate()
	}
	if !isPrivate {
		return target, nil
	}
	included := false
	for _, rule := range scopeRules {
		val := strings.TrimSpace(rule.Value)
		if val == "" {
			continue
		}
		switch rule.Type {
		case domain.ScopeExclude:
			if scopeRuleMatchesAddr(val, targetAddr, targetPrefix) {
				return "", fmt.Errorf("gateway target is excluded by scope rule")
			}
		case domain.ScopeIP:
			if targetPrefix == nil {
				if ip, err := netip.ParseAddr(strings.Trim(val, "[]")); err == nil && ip.Unmap() == targetAddr.Unmap() {
					included = true
				}
			}
		case domain.ScopeCIDR:
			prefix, err := netip.ParsePrefix(val)
			if err != nil {
				continue
			}
			if targetPrefix == nil {
				if prefix.Contains(targetAddr) {
					included = true
				}
			} else if prefix.Bits() <= targetPrefix.Bits() && prefix.Contains(targetPrefix.Addr()) {
				included = true
			}
		}
	}
	if !included {
		return "", fmt.Errorf("private gateway target requires an explicit matching include scope rule")
	}
	return target, nil
}

func scopeRuleMatchesAddr(value string, addr netip.Addr, prefix *netip.Prefix) bool {
	if ip, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		if prefix == nil {
			return ip.Unmap() == addr.Unmap()
		}
		targetMasked := prefix.Masked()
		return prefix.Bits() == targetMasked.Bits() && ip == targetMasked.Addr()
	}
	if p, err := netip.ParsePrefix(value); err == nil {
		if prefix == nil {
			return p.Contains(addr)
		}
		return p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr())
	}
	return false
}

// ValidateURLTarget validates an http/https URL target argument: bounded
// length, no userinfo/control characters, valid host (IP or DNS hostname),
// valid explicit port if present. Engagement scope matching is separate.
func ValidateURLTarget(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("url must be a non-empty value without surrounding whitespace")
	}
	if len(raw) > maxURLTargetLen {
		return "", fmt.Errorf("url exceeds %d characters", maxURLTargetLen)
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) {
			return "", fmt.Errorf("url must not contain control characters")
		}
	}
	if strings.ContainsAny(raw, " \t") {
		return "", fmt.Errorf("url must not contain whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("url is invalid: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("url scheme must be http or https; got %q", u.Scheme)
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("url must include a host")
	}
	if u.User != nil {
		return "", fmt.Errorf("url must not include userinfo")
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err == nil {
		if _, err := ValidateIP(host); err != nil {
			return "", err
		}
	} else if _, err := ValidateHostname(host); err != nil {
		return "", fmt.Errorf("url host is invalid: %w", err)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("url port must be between 1 and 65535")
		}
	}
	return raw, nil
}

// ValidatePortSpec validates a single port, range, or comma-separated port
// list ("80,443,8000-8010"): bounded to <=128 characters and <=32 expanded
// ports, ports 1..65535, no leading dash or whitespace.
func ValidatePortSpec(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("ports must not be empty")
	}
	if len(raw) > maxPortSpecLen {
		return "", fmt.Errorf("ports exceeds %d characters", maxPortSpecLen)
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("ports must not start with a dash")
	}
	for _, r := range raw {
		if !(r >= '0' && r <= '9' || r == ',' || r == '-') {
			return "", fmt.Errorf("ports contains unsupported character %q", r)
		}
	}
	items := strings.Split(raw, ",")
	expanded := 0
	for _, item := range items {
		if item == "" {
			return "", fmt.Errorf("ports contains an empty item")
		}
		start, end := 0, 0
		if strings.Contains(item, "-") {
			parts := strings.Split(item, "-")
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return "", fmt.Errorf("port range %q is malformed", item)
			}
			var err error
			start, err = parsePortNumber(parts[0])
			if err != nil {
				return "", err
			}
			end, err = parsePortNumber(parts[1])
			if err != nil {
				return "", err
			}
			if start > end {
				return "", fmt.Errorf("port range %q has start greater than end", item)
			}
		} else {
			var err error
			start, err = parsePortNumber(item)
			if err != nil {
				return "", err
			}
			end = start
		}
		expanded += end - start + 1
		if expanded > maxPortSpecExpanded {
			return "", fmt.Errorf("ports expands to more than %d ports", maxPortSpecExpanded)
		}
	}
	return raw, nil
}

func parsePortNumber(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("port is empty")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("port %q must contain only digits", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535", s)
	}
	return n, nil
}

// ValidateDatasetID validates a curated dataset ID against the fixed data
// catalog. It rejects unknown IDs, user paths, and traversal.
func ValidateDatasetID(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("dataset_id is required")
	}
	if _, ok := GetDataSet(raw); !ok {
		return "", fmt.Errorf("unknown dataset_id %q", raw)
	}
	return raw, nil
}

// ValidateWordlistID validates a curated wordlist dataset ID.
func ValidateWordlistID(raw string) (string, error) {
	id, err := ValidateDatasetID(raw)
	if err != nil {
		return "", err
	}
	switch id {
	case "dir-small", "dir-medium", "dns-small", "users-small", "passwords-small":
		return id, nil
	default:
		return "", fmt.Errorf("dataset_id %q is not a wordlist", id)
	}
}

// ValidateArtifactID validates an artifact identifier.
func ValidateArtifactID(raw string) (string, error) {
	if !artifactIDPattern.MatchString(raw) || len(raw) > maxArtifactIDLen {
		return "", fmt.Errorf("artifact_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
	}
	return raw, nil
}

// ValidateAction validates an action key token.
func ValidateAction(raw string) (string, error) {
	if !actionPattern.MatchString(raw) || len(raw) > maxActionLen || strings.Contains(raw, "..") {
		return "", fmt.Errorf("action must be a safe action identifier")
	}
	return raw, nil
}

// ValidateSafeName validates a safe display/share name: alphanumerics and
// . _ $ @ - only, starting alphanumeric, no "..", "/", "\\" or control chars.
func ValidateSafeName(raw string) (string, error) {
	if !safeNamePattern.MatchString(raw) || len(raw) > maxSafeNameLen || strings.Contains(raw, "..") {
		return "", fmt.Errorf("name must be a safe name without path traversal or shell metacharacters")
	}
	return raw, nil
}

// ValidateCommandString validates a command string passed as one argv element:
// 1..2048 bytes, no NUL/CR/LF/control characters, no leading dash (or leading
// whitespace followed by a dash). The value is never shell-concatenated.
func ValidateCommandString(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("command must not be empty")
	}
	if len(raw) > maxCommandStringLen {
		return "", fmt.Errorf("command exceeds %d characters", maxCommandStringLen)
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) {
			return "", fmt.Errorf("command must not contain control characters")
		}
	}
	if strings.HasPrefix(strings.TrimLeft(raw, " \t"), "-") {
		return "", fmt.Errorf("command must not start with a dash")
	}
	return raw, nil
}

// ValidateCredentialPlaceholders validates that every {{...}} placeholder in
// builder output is one of the allowlisted credential/proxy tokens. Unknown,
// malformed, or unclosed placeholders are rejected fail-closed.
func ValidateCredentialPlaceholders(argv []string) error {
	for _, arg := range argv {
		for i := 0; i < len(arg); {
			open := strings.Index(arg[i:], "{{")
			if open == -1 {
				if strings.Contains(arg[i:], "}}") {
					return fmt.Errorf("malformed credential placeholder close token")
				}
				break
			}
			open += i
			if strings.Contains(arg[i:open], "}}") {
				return fmt.Errorf("malformed credential placeholder close token")
			}
			rest := arg[open+2:]
			closeRel := strings.Index(rest, "}}")
			if closeRel == -1 {
				return fmt.Errorf("unclosed credential placeholder token")
			}
			end := open + 2 + closeRel
			token := arg[open : end+2]
			body := arg[open+2 : end]
			if strings.ContainsAny(body, "{}") {
				return fmt.Errorf("malformed credential placeholder token")
			}
			if !allowedCredentialPlaceholders[token] {
				return fmt.Errorf("unknown credential placeholder %q", token)
			}
			i = end + 2
		}
	}
	return nil
}

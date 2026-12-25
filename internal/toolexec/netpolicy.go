package toolexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/l3policy"
	"pwnix/internal/rtnet"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

const maxGatewayAllowRules = 64

// gatewayTargetArgKeys lists validated argument keys that can supply a gateway
// destination. "dc" is the optional domain-controller target used by Task 9
// APT manifests; when present it is validated/resolved like any other target
// (fail closed if out of scope), and when absent it is simply skipped.
var gatewayTargetArgKeys = []string{"target", "targets", "domain", "domains", "host", "hosts", "dc"}

// gatewayTargetArgKeysForManifest returns the manifest-scoped destination
// fields when declared; otherwise it preserves the Task 9 default set.
func gatewayTargetArgKeysForManifest(m toolcatalog.Manifest) []string {
	if len(m.GatewayTargetArgs) > 0 {
		return append([]string(nil), m.GatewayTargetArgs...)
	}
	return gatewayTargetArgKeys
}

type gatewayPlan struct {
	Info                sandbox.L3NetworkInfo
	Policy              rtnet.EngagementNetPolicy
	EffectiveCaps       l3policy.RateCaps
	ResolvedIPs         []string
	MatchedScopeRuleIDs []string
	Targets             []string
	Protocols           []string
	L3PolicyJSON        []byte
	// Controller is true when the per-segment GatewayController already
	// provisioned the network and pushed the segment policy before approval.
	Controller bool
}

type approvalL3Policy struct {
	Gateway             bool              `json:"gateway"`
	NetworkMode         string            `json:"network_mode"`
	SegmentName         string            `json:"segment_name"`
	SegmentID           string            `json:"segment_id"`
	SegmentCIDR         string            `json:"segment_cidr"`
	Allow               []rtnet.AllowRule `json:"allow"`
	Exclude             []string          `json:"exclude"`
	DNSAllow            []string          `json:"dns_allow"`
	Rate                rtnet.RatePolicy  `json:"rate"`
	EffectiveCaps       l3policy.RateCaps `json:"effective_caps"`
	MatchedScopeRuleIDs []string          `json:"matched_scope_rule_ids"`
	ResolvedIPs         []string          `json:"resolved_ips"`
	Ports               []int             `json:"ports,omitempty"`
	EffectivePorts      []int             `json:"effective_ports,omitempty"`
	Protocols           []string          `json:"protocols,omitempty"`
	Targets             []string          `json:"targets,omitempty"`
}

type gatewayTarget struct {
	raw    string
	kind   string // ip, cidr, domain
	host   string
	addr   netip.Addr
	prefix netip.Prefix
}

func isMetadataAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("fd00:ec2::254")
}

func isDangerousAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return errors.New("invalid IP address")
	}
	if addr.Zone() != "" {
		return errors.New("IP address must not include a zone")
	}
	if isMetadataAddr(addr) {
		return fmt.Errorf("metadata address %s is not allowed", addr)
	}
	switch {
	case addr.IsUnspecified():
		return fmt.Errorf("unspecified address %s is not allowed", addr)
	case addr.IsLoopback():
		return fmt.Errorf("loopback address %s is not allowed", addr)
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return fmt.Errorf("link-local address %s is not allowed", addr)
	case addr.IsMulticast(), addr.IsInterfaceLocalMulticast():
		return fmt.Errorf("multicast address %s is not allowed", addr)
	}
	if addr.Is4() && addr == netip.MustParseAddr("255.255.255.255") {
		return fmt.Errorf("broadcast address %s is not allowed", addr)
	}
	return nil
}

func isDangerousPrefix(prefix netip.Prefix) error {
	prefix = prefix.Masked()
	if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return errors.New("unsupported prefix address form")
	}
	if prefix.Bits() <= 0 {
		return errors.New("prefix length must be greater than 0")
	}
	if err := isDangerousAddr(prefix.Addr()); err != nil {
		return err
	}
	// Reject prefixes that overlap metadata/loopback/link-local/multicast/unspecified.
	var probes []netip.Addr
	if prefix.Addr().Is4() {
		probes = []netip.Addr{
			netip.MustParseAddr("0.0.0.0"),
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("169.254.169.254"),
			netip.MustParseAddr("224.0.0.1"),
			netip.MustParseAddr("255.255.255.255"),
		}
	} else {
		probes = []netip.Addr{
			netip.MustParseAddr("::"),
			netip.MustParseAddr("::1"),
			netip.MustParseAddr("fd00:ec2::254"),
			netip.MustParseAddr("fe80::1"),
			netip.MustParseAddr("ff02::1"),
		}
	}
	for _, probe := range probes {
		if prefix.Contains(probe) {
			return fmt.Errorf("prefix %s overlaps disallowed address %s", prefix, probe)
		}
	}
	return nil
}

func parseGatewayTarget(raw string) (gatewayTarget, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return gatewayTarget{}, errors.New("gateway target must not be empty or have surrounding whitespace")
	}
	if strings.Contains(raw, "://") {
		return gatewayTarget{}, errors.New("gateway target must be an IP, CIDR, or hostname")
	}
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return gatewayTarget{}, fmt.Errorf("invalid gateway CIDR %q", raw)
		}
		if prefix.Addr() != prefix.Masked().Addr() {
			return gatewayTarget{}, fmt.Errorf("gateway CIDR %q must be canonical", raw)
		}
		if err := isDangerousPrefix(prefix); err != nil {
			return gatewayTarget{}, err
		}
		return gatewayTarget{raw: raw, kind: "cidr", prefix: prefix.Masked()}, nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		if err := isDangerousAddr(addr); err != nil {
			return gatewayTarget{}, err
		}
		addr = addr.Unmap()
		return gatewayTarget{raw: raw, kind: "ip", addr: addr}, nil
	}
	host, err := toolcatalog.ValidateHostnameAllowSingleLabel(raw)
	if err != nil {
		return gatewayTarget{}, fmt.Errorf("invalid gateway target %q: %w", raw, err)
	}
	return gatewayTarget{raw: raw, kind: "domain", host: host}, nil
}

func extractGatewayTargets(argsObj map[string]any, keys []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, key := range keys {
		raw, ok := argsObj[key]
		if !ok || raw == nil {
			continue
		}
		var values []string
		switch typed := raw.(type) {
		case string:
			values = []string{typed}
		case []any:
			for i, item := range typed {
				s, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("gateway target %s[%d] must be a string", key, i)
				}
				values = append(values, s)
			}
		case []string:
			values = append(values, typed...)
		default:
			return nil, fmt.Errorf("gateway target %s must be a string or array of strings", key)
		}
		for _, value := range values {
			trimmed := strings.TrimSpace(value)
			if trimmed == "" {
				return nil, fmt.Errorf("gateway target %s contains an empty value", key)
			}
			if value != trimmed {
				return nil, fmt.Errorf("gateway target %s contains surrounding whitespace", key)
			}
			if !seen[value] {
				seen[value] = true
				out = append(out, value)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("gateway tool requires a target (target/targets/domain/host)")
	}
	return out, nil
}

func normalizeGatewayProtocols(protocols []string) ([]string, error) {
	if len(protocols) == 0 {
		return nil, errors.New("gateway_protocols must not be empty")
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range protocols {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p != "tcp" && p != "udp" {
			return nil, fmt.Errorf("gateway_protocols contains invalid protocol %q", raw)
		}
		if seen[p] {
			return nil, fmt.Errorf("gateway_protocols contains duplicate protocol %q", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func parsePortSet(raw string) ([]int, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, errors.New("ports must not be empty or have surrounding whitespace")
	}
	if len(raw) > 128 {
		return nil, errors.New("ports exceeds 128 characters")
	}
	seen := map[int]struct{}{}
	for _, item := range strings.Split(raw, ",") {
		if item == "" {
			return nil, errors.New("ports contains an empty item")
		}
		if strings.Count(item, "-") > 1 {
			return nil, fmt.Errorf("invalid port range %q", item)
		}
		startRaw, endRaw, isRange := strings.Cut(item, "-")
		if !isRange {
			endRaw = startRaw
		}
		start, err := parseGatewayPort(startRaw)
		if err != nil {
			return nil, err
		}
		end, err := parseGatewayPort(endRaw)
		if err != nil {
			return nil, err
		}
		if start > end {
			return nil, fmt.Errorf("port range %q has start greater than end", item)
		}
		for p := start; p <= end; p++ {
			seen[p] = struct{}{}
			if len(seen) > 256 {
				return nil, errors.New("ports expands to too many entries")
			}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parseGatewayPort(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("port is empty")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", raw)
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535", raw)
	}
	return n, nil
}

func manifestSchemaHasProperty(raw json.RawMessage, prop string) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		return false
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return false
	}
	_, exists := props[prop]
	return exists
}

func normalizeScopeDomain(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if v == "" {
		return "", errors.New("empty domain")
	}
	if strings.ContainsAny(v, "/* \t\r\n") {
		return "", fmt.Errorf("invalid scope domain %q", raw)
	}
	return v, nil
}

func normalizeScopeWildcard(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(v, "*.") {
		return "", fmt.Errorf("wildcard %q must start with *.", raw)
	}
	suffix, err := normalizeScopeDomain(strings.TrimPrefix(v, "*."))
	if err != nil {
		return "", err
	}
	if strings.Contains(suffix, "*") {
		return "", fmt.Errorf("wildcard %q must have a single leading *", raw)
	}
	return suffix, nil
}

func domainMatches(ruleValue, host string) bool {
	v := strings.ToLower(strings.TrimSuffix(ruleValue, "."))
	return host == v || strings.HasSuffix(host, "."+v)
}

func wildcardMatches(suffix, host string) bool {
	return host != suffix && strings.HasSuffix(host, "."+suffix)
}

type parsedIncludeRule struct {
	rule  domain.ScopeRule
	ports []int
}

func scopeIncludeMatchesRule(rule domain.ScopeRule, ports []int, target gatewayTarget) (bool, error) {
	switch rule.Type {
	case domain.ScopeIP:
		ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(rule.Value), "[]"))
		if err != nil {
			return false, fmt.Errorf("scope rule %q invalid IP: %w", rule.ID, err)
		}
		if target.kind == "ip" {
			return ip.Unmap() == target.addr.Unmap(), nil
		}
		return false, nil
	case domain.ScopeCIDR:
		prefix, err := netip.ParsePrefix(strings.TrimSpace(rule.Value))
		if err != nil {
			return false, fmt.Errorf("scope rule %q invalid CIDR: %w", rule.ID, err)
		}
		prefix = prefix.Masked()
		if target.kind == "ip" {
			return prefix.Contains(target.addr.Unmap()), nil
		}
		if target.kind == "cidr" {
			return prefix.Bits() <= target.prefix.Bits() && prefix.Contains(target.prefix.Addr()), nil
		}
		return false, nil
	case domain.ScopeDomain:
		if target.kind != "domain" {
			return false, nil
		}
		value, err := normalizeScopeDomain(rule.Value)
		if err != nil {
			return false, err
		}
		return domainMatches(value, target.host), nil
	case domain.ScopeWildcard:
		if target.kind != "domain" {
			return false, nil
		}
		suffix, err := normalizeScopeWildcard(rule.Value)
		if err != nil {
			return false, err
		}
		return wildcardMatches(suffix, target.host), nil
	default:
		return false, nil
	}
}

type parsedExcludeRule struct {
	rule     domain.ScopeRule
	ports    []int
	hasPorts bool
	// kind: url, wildcard, cidr, ip, domain
	kind    string
	value   string
	addr    netip.Addr
	prefix  netip.Prefix
	urlHost string
	urlPort int
}

func compileExcludeRule(rule domain.ScopeRule) (parsedExcludeRule, error) {
	out := parsedExcludeRule{rule: rule}
	if strings.TrimSpace(rule.Ports) != "" {
		ports, err := parsePortSet(strings.TrimSpace(rule.Ports))
		if err != nil {
			return out, fmt.Errorf("scope exclude rule %q ports: %w", rule.ID, err)
		}
		out.ports = ports
		out.hasPorts = true
	}
	value := strings.TrimSpace(rule.Value)
	if value == "" {
		return out, fmt.Errorf("scope exclude rule %q has empty value", rule.ID)
	}
	switch {
	case strings.Contains(value, "://"):
		u, err := url.Parse(value)
		if err != nil || u.Hostname() == "" {
			return out, fmt.Errorf("scope exclude rule %q invalid URL", rule.ID)
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		port := 0
		if rawPort := u.Port(); rawPort != "" {
			p, err := parseGatewayPort(rawPort)
			if err != nil {
				return out, fmt.Errorf("scope exclude rule %q invalid port: %w", rule.ID, err)
			}
			port = p
		} else if strings.EqualFold(u.Scheme, "https") {
			port = 443
		} else {
			port = 80
		}
		out.kind = "url"
		out.urlHost = host
		out.urlPort = port
	case strings.HasPrefix(value, "*."):
		suffix, err := normalizeScopeWildcard(value)
		if err != nil {
			return out, fmt.Errorf("scope exclude rule %q: %w", rule.ID, err)
		}
		out.kind = "wildcard"
		out.value = suffix
	case strings.Contains(value, "/"):
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return out, fmt.Errorf("scope exclude rule %q invalid CIDR: %w", rule.ID, err)
		}
		out.kind = "cidr"
		out.prefix = prefix.Masked()
	default:
		if addr, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
			out.kind = "ip"
			out.addr = addr.Unmap()
		} else {
			domain, err := normalizeScopeDomain(value)
			if err != nil {
				return out, fmt.Errorf("scope exclude rule %q: %w", rule.ID, err)
			}
			out.kind = "domain"
			out.value = domain
		}
	}
	return out, nil
}

func (r parsedExcludeRule) portApplies(port int) bool {
	if !r.hasPorts {
		return true
	}
	for _, p := range r.ports {
		if p == port {
			return true
		}
	}
	return false
}

func (r parsedExcludeRule) urlAddr() (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.Trim(r.urlHost, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// matchesTarget reports whether an exclusion applies to the target address
// space on port. IP/CIDR exclusions are matched against both IP and CIDR
// targets, and exclusions that cannot be represented in rtnet's IP/CIDR-only
// Exclude list fail closed against targets they may cover.
func (r parsedExcludeRule) matchesTarget(target gatewayTarget, port int) bool {
	if !r.portApplies(port) {
		return false
	}
	switch r.kind {
	case "domain":
		switch target.kind {
		case "domain":
			return domainMatches(r.value, target.host)
		case "ip", "cidr":
			// Hostname exclusions cannot be proven disjoint from an IP/CIDR
			// allow rule; fail closed.
			return true
		}
		return false
	case "wildcard":
		switch target.kind {
		case "domain":
			return wildcardMatches(r.value, target.host)
		case "ip", "cidr":
			return true
		}
		return false
	case "ip":
		switch target.kind {
		case "ip":
			return r.addr == target.addr
		case "cidr":
			return target.prefix.Contains(r.addr)
		}
		return false
	case "cidr":
		switch target.kind {
		case "ip":
			return r.prefix.Contains(target.addr)
		case "cidr":
			return r.prefix.Overlaps(target.prefix)
		}
		return false
	case "url":
		if r.urlPort != port {
			return false
		}
		switch target.kind {
		case "domain":
			return r.urlHost == target.host
		case "ip", "cidr":
			if addr, ok := r.urlAddr(); ok {
				if target.kind == "ip" {
					return addr == target.addr
				}
				return target.prefix.Contains(addr)
			}
			// A URL hostname exclusion cannot be proven disjoint from an
			// allowed IP/CIDR on this port; fail closed.
			return true
		}
	}
	return false
}

func (r parsedExcludeRule) excludesResolvedIP(addr netip.Addr, port int) bool {
	if !r.portApplies(port) {
		return false
	}
	switch r.kind {
	case "ip":
		return r.addr == addr
	case "cidr":
		return r.prefix.Contains(addr)
	case "url":
		if r.urlPort != port {
			return false
		}
		if urlAddr, ok := r.urlAddr(); ok {
			return urlAddr == addr
		}
		return false
	default:
		return false
	}
}

func (e *Executor) resolver() HostResolver {
	if e.Resolver != nil {
		return e.Resolver
	}
	return net.DefaultResolver
}

func domainRateSettingsToCaps(s domain.RateLimitSettings) l3policy.RateCaps {
	return l3policy.RateCaps{
		PacketsPerSecond:     s.DefaultL3PacketsPerSecond,
		PacketBurst:          s.DefaultL3PacketBurst,
		ConnectionsPerMinute: s.DefaultL3ConnectionsPerMinute,
		ConnectionBurst:      s.DefaultL3ConnectionBurst,
		MaxConcurrent:        s.DefaultL3MaxConcurrent,
		DNSQueriesPerMinute:  s.DefaultL3DNSQueriesPerMinute,
		DNSBurst:             s.DefaultL3DNSBurst,
	}
}

func rateCapsAllZero(c l3policy.RateCaps) bool {
	return c.PacketsPerSecond == 0 && c.PacketBurst == 0 && c.ConnectionsPerMinute == 0 &&
		c.ConnectionBurst == 0 && c.MaxConcurrent == 0 && c.DNSQueriesPerMinute == 0 && c.DNSBurst == 0
}

func policyToL3Override(p domain.EngagementPolicy) l3policy.RateCaps {
	return l3policy.RateCaps{
		PacketsPerSecond:     p.L3MaxPacketsPerSecond,
		PacketBurst:          p.L3MaxPacketBurst,
		ConnectionsPerMinute: p.L3MaxConnectionsPerMinute,
		ConnectionBurst:      p.L3MaxConnectionBurst,
		MaxConcurrent:        p.L3MaxConcurrent,
		DNSQueriesPerMinute:  p.L3DNSQueriesPerMinute,
		DNSBurst:             p.L3DNSBurst,
	}
}

func rtnetRateFromCaps(c l3policy.RateCaps) rtnet.RatePolicy {
	return rtnet.RatePolicy{
		PacketsPerSecond:     c.PacketsPerSecond,
		PacketBurst:          c.PacketBurst,
		ConnectionsPerMinute: c.ConnectionsPerMinute,
		ConnectionBurst:      c.ConnectionBurst,
		MaxConcurrent:        c.MaxConcurrent,
		DNSQueriesPerMinute:  c.DNSQueriesPerMinute,
		DNSBurst:             c.DNSBurst,
	}
}

func (e *Executor) effectiveCapsForRequest(ctx context.Context, req ExecuteRequest) (l3policy.RateCaps, error) {
	global := domainRateSettingsToCaps(req.RateSettings)
	if rateCapsAllZero(global) {
		if e.Store != nil {
			if stored, err := e.Store.GetRateLimitSettings(ctx); err == nil && stored != nil {
				global = domainRateSettingsToCaps(*stored)
			} else if err != nil {
				return l3policy.RateCaps{}, fmt.Errorf("load rate limit settings: %w", err)
			}
		}
		if rateCapsAllZero(global) {
			global = l3policy.Defaults()
		}
	}
	return l3policy.EffectiveL3Rate(global, policyToL3Override(req.Policy))
}

func validateL3Info(info sandbox.L3NetworkInfo) error {
	for name, value := range map[string]string{
		"name": info.Name, "segment_name": info.SegmentName, "segment_id": info.SegmentID,
		"segment_cidr": info.SegmentCIDR,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("L3 network info missing %s", name)
		}
	}
	return nil
}

func buildApprovalL3JSON(policy rtnet.EngagementNetPolicy, caps l3policy.RateCaps, matched, resolved []string) ([]byte, error) {
	if policy.Allow == nil {
		policy.Allow = []rtnet.AllowRule{}
	}
	if policy.Exclude == nil {
		policy.Exclude = []string{}
	}
	if policy.DNSAllow == nil {
		policy.DNSAllow = []string{}
	}
	if matched == nil {
		matched = []string{}
	}
	if resolved == nil {
		resolved = []string{}
	}
	payload := approvalL3Policy{
		Gateway:             true,
		NetworkMode:         "gateway",
		SegmentName:         policy.SegmentName,
		SegmentID:           policy.SegmentID,
		SegmentCIDR:         policy.SegmentCIDR,
		Allow:               policy.Allow,
		Exclude:             policy.Exclude,
		DNSAllow:            policy.DNSAllow,
		Rate:                policy.Rate,
		EffectiveCaps:       caps,
		MatchedScopeRuleIDs: matched,
		ResolvedIPs:         resolved,
	}
	return json.Marshal(payload)
}

func (e *Executor) compileGatewayPlan(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest, argsObj map[string]any, info sandbox.L3NetworkInfo) (*gatewayPlan, error) {
	if err := validateL3Info(info); err != nil {
		return nil, err
	}
	protocols, err := normalizeGatewayProtocols(manifest.GatewayProtocols)
	if err != nil {
		return nil, err
	}
	if err := toolcatalog.ValidateAPTRequiredGatewayProtocols(manifest.Name, protocols); err != nil {
		return nil, err
	}
	portProtocols, err := gatewayPortProtocolsForArgs(manifest, argsObj)
	if err != nil {
		return nil, err
	}
	targets, err := extractGatewayTargets(argsObj, gatewayTargetArgKeysForManifest(manifest))
	if err != nil {
		return nil, err
	}
	schemaHasPorts := manifestSchemaHasProperty(manifest.InputSchema, "ports")
	var manifestPorts []int
	if fixedPorts, ok, err := toolcatalog.GatewayPortsForArgs(manifest, argsObj); err != nil {
		return nil, err
	} else if ok {
		schemaHasPorts = true
		manifestPorts = fixedPorts
	}
	if schemaHasPorts && len(manifestPorts) == 0 {
		raw, ok := argsObj["ports"].(string)
		if !ok || strings.TrimSpace(raw) == "" {
			return nil, errors.New("gateway manifest requires explicit non-empty ports argument")
		}
		if _, err := toolcatalog.ValidatePortSpec(raw); err != nil {
			return nil, fmt.Errorf("invalid ports argument: %w", err)
		}
		manifestPorts, err = parsePortSet(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid ports argument: %w", err)
		}
		if len(manifestPorts) == 0 {
			return nil, errors.New("gateway manifest requires non-empty ports argument")
		}
	} else if ports, ok, portErr := toolcatalog.GatewayPortsForArgs(manifest, argsObj); portErr != nil {
		return nil, portErr
	} else if ok {
		manifestPorts = ports
	}
	protocolsForPort := func(port int) []string {
		if values, ok := portProtocols[port]; ok && len(values) > 0 {
			return values
		}
		return protocols
	}

	var includes []parsedIncludeRule
	var portRules []domain.ScopeRule
	var excludes []parsedExcludeRule
	for _, rule := range req.ScopeRules {
		switch rule.Type {
		case domain.ScopePort:
			portRules = append(portRules, rule)
		case domain.ScopeExclude:
			parsed, err := compileExcludeRule(rule)
			if err != nil {
				return nil, err
			}
			excludes = append(excludes, parsed)
		case domain.ScopeIP, domain.ScopeCIDR, domain.ScopeDomain, domain.ScopeWildcard:
			if strings.TrimSpace(rule.Ports) == "" {
				// An include rule without explicit ports cannot authorize gateway traffic.
				continue
			}
			ports, err := parsePortSet(strings.TrimSpace(rule.Ports))
			if err != nil {
				return nil, fmt.Errorf("scope rule %q ports: %w", rule.ID, err)
			}
			includes = append(includes, parsedIncludeRule{rule: rule, ports: ports})
		}
	}
	if len(includes) == 0 {
		return nil, errors.New("gateway requires include scope rules with explicit non-empty Ports")
	}

	portRuleAllowed := map[int]bool{}
	for _, rule := range portRules {
		p, err := parseGatewayPort(strings.TrimSpace(rule.Value))
		if err != nil {
			return nil, fmt.Errorf("scope port rule %q: %w", rule.ID, err)
		}
		portRuleAllowed[p] = true
	}

	allowSet := map[string]rtnet.AllowRule{}
	resolvedSet := map[string]bool{}
	matchedSet := map[string]bool{}
	dnsAllowSet := map[string]bool{}
	var targetStrings []string

	addAllow := func(rule rtnet.AllowRule) {
		key := allowRuleKey(rule)
		allowSet[key] = rule
	}
	for _, rawTarget := range targets {
		target, err := parseGatewayTarget(rawTarget)
		if err != nil {
			return nil, err
		}
		targetStrings = append(targetStrings, target.raw)

		var scopePorts map[int]bool
		var matchedRules []parsedIncludeRule
		for _, include := range includes {
			matches, err := scopeIncludeMatchesRule(include.rule, include.ports, target)
			if err != nil {
				return nil, err
			}
			if !matches {
				continue
			}
			matchedRules = append(matchedRules, include)
			if include.rule.ID != "" {
				matchedSet[include.rule.ID] = true
			}
			if scopePorts == nil {
				scopePorts = map[int]bool{}
			}
			for _, p := range include.ports {
				scopePorts[p] = true
			}
			if target.kind == "domain" && include.rule.Type == domain.ScopeWildcard {
				suffix, err := normalizeScopeWildcard(include.rule.Value)
				if err != nil {
					return nil, err
				}
				dnsAllowSet["*."+suffix] = true
			}
		}
		if len(matchedRules) == 0 {
			return nil, fmt.Errorf("gateway target %q has no matching include scope rule with explicit ports", target.raw)
		}
		if manifest.Name == "impacket_action" {
			action, _ := argsObj["action"].(string)
			for _, requiredPort := range toolcatalog.ImpacketRequiredPorts(action) {
				if !scopePorts[requiredPort] {
					return nil, fmt.Errorf("gateway target %q is missing required action port %d for %s", target.raw, requiredPort, action)
				}
			}
		}

		var effectivePorts []int
		requiredPorts := toolcatalog.APTRequiredGatewayPorts(manifest.Name)
		if len(requiredPorts) > 0 {
			for _, p := range requiredPorts {
				if !scopePorts[p] {
					return nil, fmt.Errorf("required gateway port %d for target %q is outside scope ports", p, target.raw)
				}
				effectivePorts = append(effectivePorts, p)
			}
		} else if len(manifestPorts) > 0 {
			for _, p := range manifestPorts {
				if !scopePorts[p] {
					return nil, fmt.Errorf("manifest port %d for target %q is outside scope ports", p, target.raw)
				}
				effectivePorts = append(effectivePorts, p)
			}
		} else {
			for p := range scopePorts {
				effectivePorts = append(effectivePorts, p)
			}
			sort.Ints(effectivePorts)
		}
		if len(effectivePorts) == 0 {
			return nil, fmt.Errorf("gateway target %q has no explicit authorized ports", target.raw)
		}
		if len(portRuleAllowed) > 0 {
			for _, p := range effectivePorts {
				if !portRuleAllowed[p] {
					return nil, fmt.Errorf("port %d for target %q is not allowed by scope port rules", p, target.raw)
				}
			}
		}
		// Exclude rules are evaluated for every effective port; any exclusion
		// fails the invocation closed.
		for _, port := range effectivePorts {
			for _, exclude := range excludes {
				if exclude.matchesTarget(target, port) {
					return nil, fmt.Errorf("gateway target %q port %d is excluded by scope rule %s", target.raw, port, exclude.rule.ID)
				}
			}
		}

		switch target.kind {
		case "ip":
			resolvedSet[target.addr.String()] = true
			for _, port := range effectivePorts {
				for _, proto := range protocolsForPort(port) {
					addAllow(rtnet.AllowRule{IP: target.addr.String(), Port: strconv.Itoa(port), Protocol: proto})
				}
			}
		case "cidr":
			for _, port := range effectivePorts {
				for _, proto := range protocolsForPort(port) {
					addAllow(rtnet.AllowRule{CIDR: target.prefix.String(), Port: strconv.Itoa(port), Protocol: proto})
				}
			}
		case "domain":
			dnsAllowSet[target.host] = true
			ips, err := e.resolver().LookupIPAddr(ctx, target.host)
			if err != nil {
				return nil, fmt.Errorf("resolve gateway target %q: %w", target.host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("resolve gateway target %q: no addresses", target.host)
			}
			seen := map[netip.Addr]bool{}
			var validIPs []netip.Addr
			for _, answer := range ips {
				addr, ok := netip.AddrFromSlice(answer.IP)
				if !ok {
					return nil, fmt.Errorf("resolve gateway target %q: invalid IP answer", target.host)
				}
				addr = addr.Unmap()
				if err := isDangerousAddr(addr); err != nil {
					return nil, fmt.Errorf("resolve gateway target %q: %w", target.host, err)
				}
				if seen[addr] {
					continue
				}
				seen[addr] = true
				for _, port := range effectivePorts {
					for _, exclude := range excludes {
						if exclude.excludesResolvedIP(addr, port) {
							return nil, fmt.Errorf("resolved address %s for %q port %d is excluded by scope rule %s", addr, target.host, port, exclude.rule.ID)
						}
					}
				}
				// Private addresses are allowed only because the matched
				// include scope rule is an explicit domain/wildcard rule.
				privateOK := false
				for _, matched := range matchedRules {
					if matched.rule.Type == domain.ScopeDomain || matched.rule.Type == domain.ScopeWildcard {
						privateOK = true
						break
					}
				}
				if addr.IsPrivate() && !privateOK {
					return nil, fmt.Errorf("private resolved address %s for %q lacks an explicit domain/wildcard scope rule", addr, target.host)
				}
				validIPs = append(validIPs, addr)
			}
			if len(validIPs) == 0 {
				return nil, fmt.Errorf("resolve gateway target %q: no usable addresses", target.host)
			}
			for _, addr := range validIPs {
				resolvedSet[addr.String()] = true
				for _, port := range effectivePorts {
					for _, proto := range protocolsForPort(port) {
						addAllow(rtnet.AllowRule{IP: addr.String(), Port: strconv.Itoa(port), Protocol: proto})
					}
				}
			}
		}
	}

	if len(allowSet) == 0 {
		return nil, errors.New("gateway policy has no allow rules")
	}
	if len(allowSet) > maxGatewayAllowRules {
		return nil, fmt.Errorf("gateway allow rules (%d) exceed cap %d", len(allowSet), maxGatewayAllowRules)
	}
	allowed := make([]rtnet.AllowRule, 0, len(allowSet))
	for _, rule := range allowSet {
		allowed = append(allowed, rule)
	}
	sort.Slice(allowed, func(i, j int) bool { return allowRuleLess(allowed[i], allowed[j]) })

	excludeList := buildRTNetExcludeList(excludes)

	dnsAllow := make([]string, 0, len(dnsAllowSet))
	for d := range dnsAllowSet {
		dnsAllow = append(dnsAllow, d)
	}
	sort.Strings(dnsAllow)
	if len(dnsAllow) > maxGatewayAllowRules {
		return nil, fmt.Errorf("gateway DNS allow entries (%d) exceed cap %d", len(dnsAllow), maxGatewayAllowRules)
	}

	resolved := make([]string, 0, len(resolvedSet))
	for ip := range resolvedSet {
		resolved = append(resolved, ip)
	}
	sort.Strings(resolved)
	matched := make([]string, 0, len(matchedSet))
	for id := range matchedSet {
		matched = append(matched, id)
	}
	sort.Strings(matched)

	caps, err := e.effectiveCapsForRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	policy := rtnet.EngagementNetPolicy{
		SegmentName: info.SegmentName,
		SegmentID:   info.SegmentID,
		SegmentCIDR: info.SegmentCIDR,
		Allow:       allowed,
		Exclude:     excludeList,
		DNSAllow:    dnsAllow,
		Rate:        rtnetRateFromCaps(caps),
	}
	if err := rtnet.ValidateSnapshot(rtnet.PolicySnapshot{
		Version:     1,
		Engagements: map[string]rtnet.EngagementNetPolicy{req.Engagement.ID: policy},
	}); err != nil {
		return nil, fmt.Errorf("invalid gateway policy: %w", err)
	}
	l3JSON, err := buildApprovalL3JSON(policy, caps, matched, resolved)
	if err != nil {
		return nil, fmt.Errorf("encode canonical L3 policy: %w", err)
	}
	return &gatewayPlan{
		Info:                info,
		Policy:              policy,
		EffectiveCaps:       caps,
		ResolvedIPs:         resolved,
		MatchedScopeRuleIDs: matched,
		Targets:             targetStrings,
		Protocols:           protocols,
		L3PolicyJSON:        l3JSON,
	}, nil
}

func allowRuleKey(rule rtnet.AllowRule) string {
	target := rule.CIDR
	if target == "" {
		target = rule.IP
	}
	return target + "|" + rule.Protocol + "|" + rule.Port
}

const storedGatewayPolicySchemaVersion = 1

// storedGatewayPolicy is the exact per-engagement compiled policy persisted in
// the generic settings table. Rebuilding from this record preserves the
// approved protocol set and allow/exclude/DNS rules exactly (never widens a
// tcp-only engagement to tcp+udp).
type storedGatewayPolicy struct {
	SchemaVersion int                       `json:"schema_version"`
	Fingerprint   string                    `json:"fingerprint"`
	Protocols     []string                  `json:"protocols"`
	Policy        rtnet.EngagementNetPolicy `json:"policy"`
}

type gatewayStoredPolicyFingerprintPayload struct {
	ScopeRules                json.RawMessage `json:"scope_rules"`
	L3GatewayEnabled          bool            `json:"l3_gateway_enabled"`
	L3MaxPacketsPerSecond     int             `json:"l3_max_packets_per_second"`
	L3MaxPacketBurst          int             `json:"l3_max_packet_burst"`
	L3MaxConnectionsPerMinute int             `json:"l3_max_connections_per_minute"`
	L3MaxConnectionBurst      int             `json:"l3_max_connection_burst"`
	L3MaxConcurrent           int             `json:"l3_max_concurrent"`
	L3DNSQueriesPerMinute     int             `json:"l3_dns_queries_per_minute"`
	L3DNSBurst                int             `json:"l3_dns_burst"`
}

// gatewayStoredPolicyFingerprint binds a stored compiled policy to the exact
// L3-relevant scope rules (type/value/ports) and engagement L3 policy fields
// (gateway toggle and cap overrides) that were approved when it was compiled.
// Global rate settings are intentionally not part of the fingerprint because
// the stored effective rate is only ever clamped downward against them.
func gatewayStoredPolicyFingerprint(scopeRules []domain.ScopeRule, policy domain.EngagementPolicy) (string, error) {
	scopeJSON, err := canonicalScopeRulesJSON(scopeRules)
	if err != nil {
		return "", fmt.Errorf("canonicalize scope rules for fingerprint: %w", err)
	}
	encoded, err := json.Marshal(gatewayStoredPolicyFingerprintPayload{
		ScopeRules:                json.RawMessage(scopeJSON),
		L3GatewayEnabled:          policy.L3GatewayEnabled,
		L3MaxPacketsPerSecond:     policy.L3MaxPacketsPerSecond,
		L3MaxPacketBurst:          policy.L3MaxPacketBurst,
		L3MaxConnectionsPerMinute: policy.L3MaxConnectionsPerMinute,
		L3MaxConnectionBurst:      policy.L3MaxConnectionBurst,
		L3MaxConcurrent:           policy.L3MaxConcurrent,
		L3DNSQueriesPerMinute:     policy.L3DNSQueriesPerMinute,
		L3DNSBurst:                policy.L3DNSBurst,
	})
	if err != nil {
		return "", fmt.Errorf("encode scope/L3 policy fingerprint: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func storedGatewayPolicyKey(engagementID string) string {
	return "l3:compiled_policy:" + engagementID
}

func buildRTNetExcludeList(excludes []parsedExcludeRule) []string {
	var excludeList []string
	seen := map[string]bool{}
	for _, exclude := range excludes {
		if exclude.hasPorts {
			// Port-scoped exclusions are evaluated against every target port
			// during compilation and fail closed when applicable; they cannot
			// be represented in rtnet's address-only Exclude list.
			continue
		}
		switch exclude.kind {
		case "ip":
			v := exclude.addr.String()
			if !seen[v] {
				seen[v] = true
				excludeList = append(excludeList, v)
			}
		case "cidr":
			v := exclude.prefix.String()
			if !seen[v] {
				seen[v] = true
				excludeList = append(excludeList, v)
			}
		}
	}
	sort.Strings(excludeList)
	return excludeList
}

func (e *Executor) persistGatewayPolicy(ctx context.Context, engagementID string, protocols []string, policy rtnet.EngagementNetPolicy, scopeRules []domain.ScopeRule, engagementPolicy domain.EngagementPolicy) error {
	if e.Store == nil {
		return errors.New("toolexec: store is not configured")
	}
	normalized, err := normalizeGatewayProtocols(protocols)
	if err != nil {
		return fmt.Errorf("persist gateway policy protocols: %w", err)
	}
	if err := rtnet.ValidateSnapshot(rtnet.PolicySnapshot{
		Version:     1,
		Engagements: map[string]rtnet.EngagementNetPolicy{engagementID: policy},
	}); err != nil {
		return fmt.Errorf("persist gateway policy validation: %w", err)
	}
	fingerprint, err := gatewayStoredPolicyFingerprint(scopeRules, engagementPolicy)
	if err != nil {
		return fmt.Errorf("persist gateway policy fingerprint: %w", err)
	}
	encoded, err := json.Marshal(storedGatewayPolicy{
		SchemaVersion: storedGatewayPolicySchemaVersion,
		Fingerprint:   fingerprint,
		Protocols:     normalized,
		Policy:        policy,
	})
	if err != nil {
		return fmt.Errorf("encode compiled gateway policy: %w", err)
	}
	if err := e.Store.PutSetting(ctx, storedGatewayPolicyKey(engagementID), string(encoded), e.now()); err != nil {
		return fmt.Errorf("persist compiled gateway policy for %q: %w", engagementID, err)
	}
	return nil
}

// invalidateStoredGatewayPolicy removes a previously persisted compiled policy
// after a post-push persistence failure, or overwrites it with an invalid
// marker if deletion fails, so a stale record can never be rebuilt.
func (e *Executor) invalidateStoredGatewayPolicy(ctx context.Context, engagementID string) error {
	if e.Store == nil {
		return errors.New("toolexec: store is not configured")
	}
	key := storedGatewayPolicyKey(engagementID)
	if err := e.Store.DeleteSetting(ctx, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		markerErr := e.Store.PutSetting(ctx, key, "invalidated:post-push-persist-failure", e.now())
		if markerErr != nil {
			return errors.Join(err, fmt.Errorf("write invalidation marker: %w", markerErr))
		}
	}
	return nil
}

// compileStoredEngagementPolicy rebuilds one engagement's complete L3 policy
// from the exact persisted compiled policy/protocols record plus the dind L3
// network info. Missing, corrupt, disabled, or mismatched stored state fails
// closed; there is no in-memory cache fallback.
func (e *Executor) compileStoredEngagementPolicy(ctx context.Context, engagementID string, info sandbox.L3NetworkInfo) (rtnet.EngagementNetPolicy, error) {
	if err := validateL3Info(info); err != nil {
		return rtnet.EngagementNetPolicy{}, err
	}
	if e.Store == nil {
		return rtnet.EngagementNetPolicy{}, errors.New("toolexec: store is not configured")
	}
	policyRow, err := e.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("load engagement policy %q: %w", engagementID, err)
	}
	if !policyRow.L3GatewayEnabled {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("engagement %q L3 gateway is disabled", engagementID)
	}
	settings, err := e.Store.GetRateLimitSettings(ctx)
	if err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("load rate limit settings: %w", err)
	}
	caps, err := l3policy.EffectiveL3Rate(domainRateSettingsToCaps(*settings), policyToL3Override(*policyRow))
	if err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("effective L3 caps for %q: %w", engagementID, err)
	}
	raw, err := e.Store.GetSetting(ctx, storedGatewayPolicyKey(engagementID))
	if err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("load stored compiled L3 policy for %q: %w", engagementID, err)
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var stored storedGatewayPolicy
	if err := dec.Decode(&stored); err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("decode stored compiled L3 policy for %q: %w", engagementID, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("decode stored compiled L3 policy for %q: %w", engagementID, err)
	}
	if stored.SchemaVersion != storedGatewayPolicySchemaVersion {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("stored compiled L3 policy for %q has unsupported schema version %d", engagementID, stored.SchemaVersion)
	}
	if strings.TrimSpace(stored.Fingerprint) == "" {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("stored compiled L3 policy for %q is missing scope/L3 policy fingerprint", engagementID)
	}
	scopeRules, err := e.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("load scope rules for %q: %w", engagementID, err)
	}
	currentFingerprint, err := gatewayStoredPolicyFingerprint(scopeRules, *policyRow)
	if err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("fingerprint scope/L3 policy for %q: %w", engagementID, err)
	}
	if stored.Fingerprint != currentFingerprint {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("stored compiled L3 policy for %q does not match current scope/L3 policy fingerprint", engagementID)
	}
	protocols, err := normalizeGatewayProtocols(stored.Protocols)
	if err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("stored compiled L3 policy for %q protocols: %w", engagementID, err)
	}
	protoSet := make(map[string]bool, len(protocols))
	for _, p := range protocols {
		protoSet[p] = true
	}
	out := stored.Policy
	if len(out.Allow) == 0 {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("stored compiled L3 policy for %q has no allow rules", engagementID)
	}
	if out.SegmentName != info.SegmentName || out.SegmentID != info.SegmentID || out.SegmentCIDR != info.SegmentCIDR {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("stored compiled L3 policy for %q does not match L3 network segment labels", engagementID)
	}
	for _, rule := range out.Allow {
		if !protoSet[rule.Protocol] {
			return rtnet.EngagementNetPolicy{}, fmt.Errorf("stored compiled L3 policy for %q has rule protocol %q outside persisted protocols", engagementID, rule.Protocol)
		}
	}
	// Preserve the approved rate exactly unless current store settings lowered
	// effective caps, in which case clamp downward (never widen).
	out.Rate = clampStoredRatePolicy(out.Rate, rtnetRateFromCaps(caps))
	if err := rtnet.ValidateSnapshot(rtnet.PolicySnapshot{
		Version:     1,
		Engagements: map[string]rtnet.EngagementNetPolicy{engagementID: out},
	}); err != nil {
		return rtnet.EngagementNetPolicy{}, fmt.Errorf("engagement %q stored gateway policy invalid: %w", engagementID, err)
	}
	return out, nil
}

func clampStoredRatePolicy(stored, limit rtnet.RatePolicy) rtnet.RatePolicy {
	clamp := func(v, max int) int {
		if v <= 0 || v > max {
			if v <= 0 {
				return v
			}
			return max
		}
		return v
	}
	return rtnet.RatePolicy{
		PacketsPerSecond:     clamp(stored.PacketsPerSecond, limit.PacketsPerSecond),
		PacketBurst:          clamp(stored.PacketBurst, limit.PacketBurst),
		ConnectionsPerMinute: clamp(stored.ConnectionsPerMinute, limit.ConnectionsPerMinute),
		ConnectionBurst:      clamp(stored.ConnectionBurst, limit.ConnectionBurst),
		MaxConcurrent:        clamp(stored.MaxConcurrent, limit.MaxConcurrent),
		DNSQueriesPerMinute:  clamp(stored.DNSQueriesPerMinute, limit.DNSQueriesPerMinute),
		DNSBurst:             clamp(stored.DNSBurst, limit.DNSBurst),
	}
}

func allowRuleLess(a, b rtnet.AllowRule) bool {
	ta, tb := a.CIDR+a.IP, b.CIDR+b.IP
	if ta != tb {
		return ta < tb
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	pa, _ := strconv.Atoi(a.Port)
	pb, _ := strconv.Atoi(b.Port)
	if pa != pb {
		return pa < pb
	}
	return a.Port < b.Port
}

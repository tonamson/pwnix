// Package rtnet implements the rtnet L3 scope gateway: strict policy
// snapshots, deterministic nftables generation with packet and connection
// caps, a validating DNS guard, and the bearer-authenticated admin API.
//
// Missing snapshots, malformed policy, and unresolved scope fail closed.
package rtnet

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultDNSQueriesPerMinute = 60
	defaultDNSBurst            = 10

	maxPacketsPerSecond      = 100000
	maxPacketBurst           = 100000
	maxConnectionsPerMinute  = 10000
	maxConnectionBurst       = 10000
	maxConcurrentConnections = 256
	maxDNSQueriesPerMinute   = 10000
	maxDNSBurst              = 10000
	defaultEgressInterface   = "eth0"
	auditTimestampLayout     = "2006-01-02T15:04:05.000000000Z"
	defaultAuditLimit        = 1000
	maxDNSAllowRuleLength    = 253
	ratePacketLimitUnit      = "second"
	rateConnectionLimitUnit  = "minute"
	segmentNamePattern       = `^[a-z0-9][a-z0-9-]{1,24}$`
	segmentIDPattern         = `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
	engagementIDPattern      = `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`
	egressInterfacePattern   = `^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$`
)

var (
	segmentNameRe     = regexp.MustCompile(segmentNamePattern)
	segmentIDRe       = regexp.MustCompile(segmentIDPattern)
	engagementIDRe    = regexp.MustCompile(engagementIDPattern)
	egressInterfaceRe = regexp.MustCompile(egressInterfacePattern)
)

// RatePolicy defines packet, connection, and DNS caps for an engagement.
// DNSQueriesPerMinute and DNSBurst may both be zero to select conservative
// defaults; otherwise both must be positive.
type RatePolicy struct {
	PacketsPerSecond     int `json:"packets_per_second"`
	PacketBurst          int `json:"packet_burst"`
	ConnectionsPerMinute int `json:"connections_per_minute"`
	ConnectionBurst      int `json:"connection_burst"`
	MaxConcurrent        int `json:"max_concurrent"`
	DNSQueriesPerMinute  int `json:"dns_queries_per_minute,omitempty"`
	DNSBurst             int `json:"dns_burst,omitempty"`
}

// AllowRule permits traffic to one destination IP or CIDR on a validated
// protocol/port specification.
type AllowRule struct {
	CIDR     string `json:"cidr,omitempty"`
	IP       string `json:"ip,omitempty"`
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
}

// EngagementNetPolicy is the L3 network policy for one engagement.
type EngagementNetPolicy struct {
	SegmentName string      `json:"segment_name"`
	SegmentID   string      `json:"segment_id"`
	SegmentCIDR string      `json:"segment_cidr"`
	Allow       []AllowRule `json:"allow"`
	Exclude     []string    `json:"exclude"`
	DNSAllow    []string    `json:"dns_allow"`
	Rate        RatePolicy  `json:"rate"`
}

// PolicySnapshot is the complete policy state pushed to rtnet. It replaces the
// previous snapshot atomically after validation and successful nft apply.
type PolicySnapshot struct {
	Version     int64                          `json:"version"`
	Engagements map[string]EngagementNetPolicy `json:"engagements"`
}

// EffectiveDNSRate returns the validated DNS rate cap, applying conservative
// defaults when both DNS fields are zero.
func (r RatePolicy) EffectiveDNSRate() (queriesPerMinute, burst int) {
	if r.DNSQueriesPerMinute == 0 && r.DNSBurst == 0 {
		return defaultDNSQueriesPerMinute, defaultDNSBurst
	}
	return r.DNSQueriesPerMinute, r.DNSBurst
}

// Validate checks the snapshot using ValidateSnapshot.
func (s PolicySnapshot) Validate() error {
	return ValidateSnapshot(s)
}

// ValidateSnapshot performs strict, fail-closed validation of every field.
func ValidateSnapshot(snapshot PolicySnapshot) error {
	if snapshot.Version <= 0 {
		return errors.New("snapshot version must be positive")
	}
	if len(snapshot.Engagements) == 0 {
		return errors.New("snapshot must contain at least one engagement")
	}
	ids := make([]string, 0, len(snapshot.Engagements))
	for id := range snapshot.Engagements {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	seenSegments := make(map[string]string, len(ids))
	type seenSegmentPrefix struct {
		id     string
		prefix netip.Prefix
	}
	seenPrefixes := make([]seenSegmentPrefix, 0, len(ids))
	for _, id := range ids {
		if err := validateEngagementID(id); err != nil {
			return fmt.Errorf("engagement %q: %w", id, err)
		}
		policy := snapshot.Engagements[id]
		if err := validateEngagementNetPolicy(policy); err != nil {
			return fmt.Errorf("engagement %q: %w", id, err)
		}
		if other, ok := seenSegments[policy.SegmentName]; ok && other != id {
			return fmt.Errorf("engagement %q: segment name %q already used by engagement %q", id, policy.SegmentName, other)
		}
		seenSegments[policy.SegmentName] = id
		prefix, err := parseSegmentPrefix(policy.SegmentCIDR)
		if err != nil {
			return fmt.Errorf("engagement %q: invalid segment cidr: %w", id, err)
		}
		for _, other := range seenPrefixes {
			if prefix.Overlaps(other.prefix) {
				return fmt.Errorf("engagement %q: segment cidr %s overlaps engagement %q segment cidr %s",
					id, prefix, other.id, other.prefix)
			}
		}
		seenPrefixes = append(seenPrefixes, seenSegmentPrefix{id: id, prefix: prefix})
	}
	return nil
}

func validateEngagementID(id string) error {
	if !engagementIDRe.MatchString(id) {
		return fmt.Errorf("invalid engagement id %q", id)
	}
	return nil
}

func validateEngagementNetPolicy(policy EngagementNetPolicy) error {
	if !segmentNameRe.MatchString(policy.SegmentName) {
		return fmt.Errorf("invalid segment name %q", policy.SegmentName)
	}
	if !segmentIDRe.MatchString(policy.SegmentID) {
		return fmt.Errorf("invalid segment id %q", policy.SegmentID)
	}
	if _, err := parseSegmentPrefix(policy.SegmentCIDR); err != nil {
		return fmt.Errorf("invalid segment cidr: %w", err)
	}
	for i, rule := range policy.Allow {
		if err := validateAllowRule(rule); err != nil {
			return fmt.Errorf("allow[%d]: %w", i, err)
		}
	}
	for i, exclude := range policy.Exclude {
		if _, err := canonicalAddrOrPrefix(exclude, true); err != nil {
			return fmt.Errorf("exclude[%d]: %w", i, err)
		}
	}
	for i, domain := range policy.DNSAllow {
		if err := validateDNSAllow(domain); err != nil {
			return fmt.Errorf("dns_allow[%d]: %w", i, err)
		}
	}
	if err := validateRatePolicy(policy.Rate); err != nil {
		return fmt.Errorf("rate: %w", err)
	}
	return nil
}

func validateAllowRule(rule AllowRule) error {
	hasIP := rule.IP != ""
	hasCIDR := rule.CIDR != ""
	if hasIP == hasCIDR {
		return errors.New("exactly one of ip or cidr is required")
	}
	if hasIP {
		if _, err := parseUnicastAddr(rule.IP); err != nil {
			return fmt.Errorf("invalid ip: %w", err)
		}
	} else {
		if err := validateAllowPrefix(rule.CIDR); err != nil {
			return fmt.Errorf("invalid cidr: %w", err)
		}
	}
	if err := validatePortSpec(rule.Port); err != nil {
		return fmt.Errorf("invalid port: %w", err)
	}
	switch rule.Protocol {
	case "tcp", "udp":
	default:
		return fmt.Errorf("invalid protocol %q (must be tcp or udp)", rule.Protocol)
	}
	return nil
}

func validateRatePolicy(rate RatePolicy) error {
	if rate.PacketsPerSecond < 1 || rate.PacketsPerSecond > maxPacketsPerSecond {
		return fmt.Errorf("packets_per_second must be between 1 and %d", maxPacketsPerSecond)
	}
	if rate.PacketBurst < 1 || rate.PacketBurst > maxPacketBurst {
		return fmt.Errorf("packet_burst must be between 1 and %d", maxPacketBurst)
	}
	if rate.ConnectionsPerMinute < 1 || rate.ConnectionsPerMinute > maxConnectionsPerMinute {
		return fmt.Errorf("connections_per_minute must be between 1 and %d", maxConnectionsPerMinute)
	}
	if rate.ConnectionBurst < 1 || rate.ConnectionBurst > maxConnectionBurst {
		return fmt.Errorf("connection_burst must be between 1 and %d", maxConnectionBurst)
	}
	if rate.MaxConcurrent < 1 || rate.MaxConcurrent > maxConcurrentConnections {
		return fmt.Errorf("max_concurrent must be between 1 and %d", maxConcurrentConnections)
	}
	if rate.DNSQueriesPerMinute == 0 && rate.DNSBurst == 0 {
		return nil
	}
	if rate.DNSQueriesPerMinute < 1 || rate.DNSQueriesPerMinute > maxDNSQueriesPerMinute {
		return fmt.Errorf("dns_queries_per_minute must be between 1 and %d", maxDNSQueriesPerMinute)
	}
	if rate.DNSBurst < 1 || rate.DNSBurst > maxDNSBurst {
		return fmt.Errorf("dns_burst must be between 1 and %d", maxDNSBurst)
	}
	return nil
}

// ValidateEgressInterface verifies an egress interface name is a safe nftables
// identifier.
func ValidateEgressInterface(name string) error {
	if !egressInterfaceRe.MatchString(name) {
		return fmt.Errorf("invalid egress interface %q", name)
	}
	return nil
}

func validateSegmentName(name string) error {
	if !segmentNameRe.MatchString(name) {
		return fmt.Errorf("invalid segment name %q", name)
	}
	return nil
}

func parseSegmentPrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, errors.New("not a valid CIDR prefix")
	}
	if prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return netip.Prefix{}, errors.New("unsupported address form")
	}
	if prefix.Bits() <= 0 {
		return netip.Prefix{}, errors.New("prefix length must be greater than 0")
	}
	prefix = prefix.Masked()
	if prefix.Addr().IsMulticast() {
		return netip.Prefix{}, errors.New("multicast segment prefix is not allowed")
	}
	if prefix.Addr().IsLoopback() {
		return netip.Prefix{}, errors.New("loopback segment prefix is not allowed")
	}
	if prefix.Addr().IsUnspecified() {
		return netip.Prefix{}, errors.New("unspecified segment prefix is not allowed")
	}
	return prefix, nil
}

func parseUnicastAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, errors.New("not a valid IP address")
	}
	if addr.Zone() != "" || addr.Is4In6() {
		return netip.Addr{}, errors.New("unsupported address form")
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, errors.New("address must be unicast")
	}
	return addr, nil
}

func validateAllowPrefix(raw string) error {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return errors.New("not a valid CIDR prefix")
	}
	if prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return errors.New("unsupported address form")
	}
	if prefix.Bits() <= 0 {
		return errors.New("prefix length must be greater than 0")
	}
	if prefix.Addr().IsMulticast() {
		return errors.New("multicast CIDR is not allowed")
	}
	return nil
}

// canonicalAddrOrPrefix returns a canonical IP or CIDR string. It accepts
// either form; when rejectWide is true it rejects /0 prefixes.
func canonicalAddrOrPrefix(raw string, rejectWide bool) (string, error) {
	if raw == "" {
		return "", errors.New("empty address")
	}
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", errors.New("not a valid CIDR prefix")
		}
		if prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
			return "", errors.New("unsupported address form")
		}
		if rejectWide && prefix.Bits() <= 0 {
			return "", errors.New("prefix length must be greater than 0")
		}
		if prefix.Addr().IsMulticast() {
			return "", errors.New("multicast CIDR is not allowed")
		}
		return prefix.Masked().String(), nil
	}
	addr, err := parseUnicastAddr(raw)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

func parsePortSpec(port string) (start, end int, any bool, err error) {
	if port == "any" {
		return 0, 0, true, nil
	}
	if port == "" {
		return 0, 0, false, errors.New("port is required")
	}
	if strings.Count(port, "-") > 1 {
		return 0, 0, false, errors.New("invalid port range")
	}
	startRaw, endRaw, isRange := strings.Cut(port, "-")
	if !isRange {
		endRaw = startRaw
	}
	start, err = parsePortNumber(startRaw)
	if err != nil {
		return 0, 0, false, err
	}
	end, err = parsePortNumber(endRaw)
	if err != nil {
		return 0, 0, false, err
	}
	if start > end {
		return 0, 0, false, errors.New("port range start exceeds end")
	}
	return start, end, false, nil
}

func parsePortNumber(raw string) (int, error) {
	if raw == "" || len(raw) > 5 {
		return 0, errors.New("invalid port number")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("invalid port number")
		}
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return value, nil
}

func validatePortSpec(port string) error {
	_, _, _, err := parsePortSpec(port)
	return err
}

func canonicalPortSpec(port string) (string, error) {
	start, end, any, err := parsePortSpec(port)
	if err != nil {
		return "", err
	}
	if any {
		return "any", nil
	}
	if start == end {
		return strconv.Itoa(start), nil
	}
	return strconv.Itoa(start) + "-" + strconv.Itoa(end), nil
}

func validateDNSAllow(domain string) error {
	if domain == "" || len(domain) > maxDNSAllowRuleLength {
		return errors.New("domain must be non-empty and at most 253 characters")
	}
	if strings.TrimSpace(domain) != domain {
		return errors.New("domain must not contain surrounding whitespace")
	}
	suffix := domain
	if strings.HasPrefix(domain, "*.") {
		suffix = strings.TrimPrefix(domain, "*.")
		if suffix == "" {
			return errors.New("wildcard domain requires a suffix")
		}
	}
	if strings.Contains(suffix, "*") {
		return errors.New("wildcard is only allowed as a leading '*.' prefix")
	}
	if strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") {
		return errors.New("domain must not start or end with a dot")
	}
	if strings.Contains(suffix, "..") {
		return errors.New("domain must not contain empty labels")
	}
	labels := strings.Split(suffix, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("invalid domain label length")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return errors.New("invalid character in domain label")
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("domain label must not start or end with a hyphen")
		}
	}
	return nil
}

// sortedEngagementIDs returns the engagement IDs in deterministic order.
func sortedEngagementIDs(snapshot PolicySnapshot) []string {
	ids := make([]string, 0, len(snapshot.Engagements))
	for id := range snapshot.Engagements {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func canonicalAddrForRule(rule AllowRule) (string, error) {
	if rule.IP != "" {
		addr, err := parseUnicastAddr(rule.IP)
		if err != nil {
			return "", err
		}
		return addr.String(), nil
	}
	prefix, err := netip.ParsePrefix(rule.CIDR)
	if err != nil {
		return "", errors.New("not a valid CIDR prefix")
	}
	return prefix.Masked().String(), nil
}

func canonicalAllowRule(rule AllowRule) (AllowRule, error) {
	addr, err := canonicalAddrForRule(rule)
	if err != nil {
		return AllowRule{}, err
	}
	port, err := canonicalPortSpec(rule.Port)
	if err != nil {
		return AllowRule{}, err
	}
	out := AllowRule{Port: port, Protocol: rule.Protocol}
	if rule.IP != "" {
		out.IP = addr
	} else {
		out.CIDR = addr
	}
	return out, nil
}

func sortedCanonicalAllowRules(rules []AllowRule) ([]AllowRule, error) {
	out := make([]AllowRule, 0, len(rules))
	for _, rule := range rules {
		canonical, err := canonicalAllowRule(rule)
		if err != nil {
			return nil, err
		}
		out = append(out, canonical)
	}
	sort.Slice(out, func(i, j int) bool {
		return allowRuleSortKey(out[i]) < allowRuleSortKey(out[j])
	})
	return out, nil
}

func allowRuleSortKey(rule AllowRule) string {
	target := rule.CIDR
	if target == "" {
		target = rule.IP
	}
	return target + "|" + rule.Protocol + "|" + rule.Port
}

func sortedCanonicalExcludes(excludes []string) ([]string, error) {
	out := make([]string, 0, len(excludes))
	for _, exclude := range excludes {
		canonical, err := canonicalAddrOrPrefix(exclude, true)
		if err != nil {
			return nil, err
		}
		out = append(out, canonical)
	}
	sort.Strings(out)
	return out, nil
}

func sortedDNSAllow(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		out = append(out, strings.ToLower(entry))
	}
	sort.Strings(out)
	return out
}

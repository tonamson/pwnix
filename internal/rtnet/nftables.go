package rtnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	DefaultAdminPort     = 18081
	counterAllowPrefix   = "rt_a_"
	counterDenyPrefix    = "rt_d_"
	counterRatePrefix    = "rt_r_"
	counterDefaultDrop   = "rt_default_drop"
	protocolInputDNS     = "53"
	actionAllow          = "allow"
	actionDeny           = "deny"
	actionRateLimited    = "rate_limited"
	reasonAllowRule      = "allow_rule"
	reasonExcluded       = "excluded"
	reasonRateLimit      = "rate_limit"
	reasonDefaultDrop    = "default_drop"
	reasonDNSPolicy      = "dns_policy"
	reasonDNSResolved    = "dns_resolved"
	reasonDNSNameDenied  = "dns_name_not_allowed"
	reasonDNSIPDenied    = "dns_resolved_ip_not_allowed"
	reasonDNSExcluded    = "dns_resolved_ip_excluded"
	reasonDNSRateLimited = "dns_rate_limited"
	reasonDNSNoSnapshot  = "no_policy_snapshot"
	reasonDNSSource      = "source_not_in_segment"
	reasonDNSMalformed   = "malformed_query"
	reasonDNSServFail    = "dns_resolution_failed"
)

// CounterStat is one named nftables counter read from the kernel.
type CounterStat struct {
	Name    string `json:"name"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// StatsReader reads named nftables counters. The rtnet binary implements this
// by executing `nft -j list table inet rtnet`.
type StatsReader interface {
	ReadCounters(ctx context.Context) ([]CounterStat, error)
}

// Applier installs a complete nftables script on the host kernel. Implementations
// must fail closed: a failed apply must leave a drop policy in place.
type Applier interface {
	Apply(ctx context.Context, script string) error
}

// CounterMeta describes the rule behind a generated named counter.
type CounterMeta struct {
	EngagementID string
	Segment      string
	DstIP        string
	DstPort      string
	Protocol     string
	Action       string
	Reason       string
	Rule         string
}

func counterHash(parts ...string) string {
	h := sha256.New()
	for i, part := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{'|'})
		}
		_, _ = h.Write([]byte(part))
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:4])
}

func counterNameAllow(engagementID, segment string, rule AllowRule) string {
	return counterAllowPrefix + counterHash("allow", engagementID, segment, allowRuleSortKey(rule))
}

func counterNameRate(engagementID, segment string, rule AllowRule) string {
	return counterRatePrefix + counterHash("rate", engagementID, segment, allowRuleSortKey(rule))
}

func counterNameDeny(engagementID, segment, exclude string) string {
	return counterDenyPrefix + counterHash("deny", engagementID, segment, exclude)
}

type effectiveSegment struct {
	EngagementID string
	Policy       SegmentPolicy
}

func sortedEffectiveSegments(snapshot PolicySnapshot) ([]effectiveSegment, error) {
	var out []effectiveSegment
	for _, engagementID := range sortedEngagementIDs(snapshot) {
		segments, err := effectiveSegmentPolicies(snapshot.Engagements[engagementID])
		if err != nil {
			return nil, fmt.Errorf("engagement %q: %w", engagementID, err)
		}
		for _, segment := range segments {
			out = append(out, effectiveSegment{EngagementID: engagementID, Policy: segment})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EngagementID != out[j].EngagementID {
			return out[i].EngagementID < out[j].EngagementID
		}
		return out[i].Policy.SegmentID < out[j].Policy.SegmentID
	})
	return out, nil
}

// BuildCounterCatalog maps deterministic counter names to rule metadata so
// /admin/audit can turn nft counter deltas into rule-level audit entries.
func BuildCounterCatalog(snapshot PolicySnapshot) (map[string]CounterMeta, error) {
	catalog := map[string]CounterMeta{
		counterDefaultDrop: {
			Action: actionDeny,
			Reason: reasonDefaultDrop,
			Rule:   reasonDefaultDrop,
		},
	}
	segments, err := sortedEffectiveSegments(snapshot)
	if err != nil {
		return nil, err
	}
	for _, effective := range segments {
		engagementID := effective.EngagementID
		policy := effective.Policy
		excludes, err := sortedCanonicalExcludes(policy.Exclude)
		if err != nil {
			return nil, err
		}
		for _, exclude := range excludes {
			name := counterNameDeny(engagementID, policy.SegmentName, exclude)
			meta := CounterMeta{
				EngagementID: engagementID,
				Segment:      policy.SegmentName,
				DstIP:        exclude,
				Action:       actionDeny,
				Reason:       reasonExcluded,
				Rule:         exclude,
			}
			if err := addCatalogEntry(catalog, name, meta); err != nil {
				return nil, err
			}
		}
		rules, err := sortedCanonicalAllowRules(policy.Allow)
		if err != nil {
			return nil, err
		}
		for _, rule := range rules {
			ruleKey := allowRuleSortKey(rule)
			target := rule.IP
			if target == "" {
				target = rule.CIDR
			}
			allowName := counterNameAllow(engagementID, policy.SegmentName, rule)
			allowMeta := CounterMeta{
				EngagementID: engagementID,
				Segment:      policy.SegmentName,
				DstIP:        target,
				DstPort:      rule.Port,
				Protocol:     rule.Protocol,
				Action:       actionAllow,
				Reason:       reasonAllowRule,
				Rule:         ruleKey,
			}
			if err := addCatalogEntry(catalog, allowName, allowMeta); err != nil {
				return nil, err
			}
			rateName := counterNameRate(engagementID, policy.SegmentName, rule)
			rateMeta := CounterMeta{
				EngagementID: engagementID,
				Segment:      policy.SegmentName,
				DstIP:        target,
				DstPort:      rule.Port,
				Protocol:     rule.Protocol,
				Action:       actionRateLimited,
				Reason:       reasonRateLimit,
				Rule:         ruleKey,
			}
			if err := addCatalogEntry(catalog, rateName, rateMeta); err != nil {
				return nil, err
			}
		}
	}
	return catalog, nil
}

func addCatalogEntry(catalog map[string]CounterMeta, name string, meta CounterMeta) error {
	if existing, ok := catalog[name]; ok {
		if existing == meta {
			return nil
		}
		return errors.New("counter name collision")
	}
	catalog[name] = meta
	return nil
}

// NftablesOptions parameterizes nftables script generation.
type NftablesOptions struct {
	EgressInterface string
	// AdminPort is the TCP port of the rtnet admin API allowed on loopback
	// and the egress/trusted host interface. Zero selects DefaultAdminPort.
	AdminPort int
}

func (o NftablesOptions) normalizedEgress() string {
	if o.EgressInterface == "" {
		return defaultEgressInterface
	}
	return o.EgressInterface
}

func (o NftablesOptions) normalizedAdminPort() (int, error) {
	if o.AdminPort == 0 {
		return DefaultAdminPort, nil
	}
	if o.AdminPort < 1 || o.AdminPort > 65535 {
		return 0, fmt.Errorf("invalid admin port %d", o.AdminPort)
	}
	return o.AdminPort, nil
}

// GenerateNftables renders a deterministic nftables script for the snapshot
// using the default egress interface and default admin port.
func GenerateNftables(snapshot PolicySnapshot) (string, error) {
	return GenerateNftablesWithEgress(snapshot, defaultEgressInterface)
}

// GenerateNftablesWithEgress renders a deterministic nftables script for the
// snapshot with the supplied egress interface and default admin port.
func GenerateNftablesWithEgress(snapshot PolicySnapshot, egressInterface string) (string, error) {
	return GenerateNftablesWithOptions(snapshot, NftablesOptions{EgressInterface: egressInterface})
}

// GenerateNftablesWithOptions renders a deterministic nftables script for the
// snapshot. Every value interpolated into the script is validated and
// canonicalized; user-supplied text is never emitted verbatim.
func GenerateNftablesWithOptions(snapshot PolicySnapshot, opts NftablesOptions) (string, error) {
	if err := ValidateSnapshot(snapshot); err != nil {
		return "", err
	}
	egress := opts.normalizedEgress()
	if err := ValidateEgressInterface(egress); err != nil {
		return "", err
	}
	adminPort, err := opts.normalizedAdminPort()
	if err != nil {
		return "", err
	}
	return renderNftables(snapshot, egress, adminPort)
}

// GenerateBaseNftables returns the fail-closed base table installed before
// rtnet serves any policy: no allow rules exist and forward/input drop all
// non-established traffic except admin API access on loopback/egress.
func GenerateBaseNftables(egressInterface string) (string, error) {
	return GenerateBaseNftablesWithOptions(NftablesOptions{EgressInterface: egressInterface})
}

// GenerateBaseNftablesWithOptions returns the fail-closed base table with
// explicit egress interface and admin port options.
func GenerateBaseNftablesWithOptions(opts NftablesOptions) (string, error) {
	egress := opts.normalizedEgress()
	if err := ValidateEgressInterface(egress); err != nil {
		return "", err
	}
	adminPort, err := opts.normalizedAdminPort()
	if err != nil {
		return "", err
	}
	return renderNftables(PolicySnapshot{Engagements: map[string]EngagementNetPolicy{}}, egress, adminPort)
}

func renderNftables(snapshot PolicySnapshot, egressInterface string, adminPort int) (string, error) {
	catalog, err := BuildCounterCatalog(snapshot)
	if err != nil {
		return "", err
	}
	counterNames := make([]string, 0, len(catalog))
	for name := range catalog {
		counterNames = append(counterNames, name)
	}
	sort.Strings(counterNames)

	var b strings.Builder
	b.WriteString("table inet rtnet {\n")
	for _, name := range counterNames {
		fmt.Fprintf(&b, "    counter %s {\n    }\n", name)
	}

	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority 0; policy drop;\n")
	b.WriteString("        ct state established,related accept\n")

	segments, err := sortedEffectiveSegments(snapshot)
	if err != nil {
		return "", err
	}
	for _, effective := range segments {
		engagementID := effective.EngagementID
		policy := effective.Policy
		segment := policy.SegmentName
		srcMatch, err := sourceAddrMatch(policy.SegmentCIDR)
		if err != nil {
			return "", fmt.Errorf("engagement %q segment %q: %w", engagementID, policy.SegmentID, err)
		}
		excludes, err := sortedCanonicalExcludes(policy.Exclude)
		if err != nil {
			return "", err
		}
		for _, exclude := range excludes {
			name := counterNameDeny(engagementID, segment, exclude)
			fmt.Fprintf(&b, "        %s %s counter name %q drop\n", srcMatch, addrMatch(exclude), name)
		}
		rules, err := sortedCanonicalAllowRules(policy.Allow)
		if err != nil {
			return "", err
		}
		seenRules := make(map[string]bool, len(rules))
		for _, rule := range rules {
			key := allowRuleSortKey(rule)
			if seenRules[key] {
				continue
			}
			seenRules[key] = true
			target := rule.IP
			if target == "" {
				target = rule.CIDR
			}
			match := srcMatch + " " + addrMatch(target) + " " + protocolPortMatch(rule)
			rateName := counterNameRate(engagementID, segment, rule)
			allowName := counterNameAllow(engagementID, segment, rule)
			fmt.Fprintf(&b, "        %s limit rate over %d/%s burst %d packets counter name %q drop\n",
				match, policy.Rate.PacketsPerSecond, ratePacketLimitUnit, policy.Rate.PacketBurst, rateName)
			fmt.Fprintf(&b, "        %s ct state new limit rate over %d/%s burst %d packets counter name %q drop\n",
				match, policy.Rate.ConnectionsPerMinute, rateConnectionLimitUnit, policy.Rate.ConnectionBurst, rateName)
			fmt.Fprintf(&b, "        %s ct state new ct count over %d counter name %q drop\n",
				match, policy.Rate.MaxConcurrent, rateName)
			fmt.Fprintf(&b, "        %s counter name %q accept\n", match, allowName)
		}
	}
	fmt.Fprintf(&b, "        counter name %q drop\n", counterDefaultDrop)
	b.WriteString("    }\n")

	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority 0; policy drop;\n")
	b.WriteString("        ct state established,related accept\n")
	// Admin API access is permitted only on loopback and the egress/trusted
	// host interface, never from an engagement segment prefix.
	for _, effective := range segments {
		policy := effective.Policy
		srcMatch, err := sourceAddrMatch(policy.SegmentCIDR)
		if err != nil {
			return "", fmt.Errorf("engagement %q segment %q: %w", effective.EngagementID, policy.SegmentID, err)
		}
		fmt.Fprintf(&b, "        %s tcp dport %d drop\n", srcMatch, adminPort)
	}
	fmt.Fprintf(&b, "        iifname %q tcp dport %d accept\n", "lo", adminPort)
	fmt.Fprintf(&b, "        iifname %q tcp dport %d accept\n", egressInterface, adminPort)
	for _, effective := range segments {
		policy := effective.Policy
		srcMatch, err := sourceAddrMatch(policy.SegmentCIDR)
		if err != nil {
			return "", fmt.Errorf("engagement %q segment %q: %w", effective.EngagementID, policy.SegmentID, err)
		}
		fmt.Fprintf(&b, "        %s udp dport %s accept\n", srcMatch, protocolInputDNS)
		fmt.Fprintf(&b, "        %s tcp dport %s accept\n", srcMatch, protocolInputDNS)
	}
	b.WriteString("    }\n")

	b.WriteString("    chain output {\n")
	b.WriteString("        type filter hook output priority 0; policy accept;\n")
	b.WriteString("    }\n")

	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "        oifname %q masquerade\n", egressInterface)
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func sourceAddrMatch(segmentCIDR string) (string, error) {
	prefix, err := parseSegmentPrefix(segmentCIDR)
	if err != nil {
		return "", fmt.Errorf("invalid segment cidr: %w", err)
	}
	if prefix.Addr().Is6() {
		return "ip6 saddr " + prefix.String(), nil
	}
	return "ip saddr " + prefix.String(), nil
}

func addrMatch(target string) string {
	if strings.Contains(target, ":") {
		return "ip6 daddr " + target
	}
	return "ip daddr " + target
}

func protocolPortMatch(rule AllowRule) string {
	port := rule.Port
	if port == "any" {
		return "meta l4proto " + rule.Protocol
	}
	return rule.Protocol + " dport " + port
}

// nftJSON is the struct form of `nft -j list table inet rtnet` output used by
// ParseNftCountersJSON.
type nftJSON struct {
	Nftables []json.RawMessage `json:"nftables"`
}

// ParseNftCountersJSON parses named counters from `nft -j list table inet
// rtnet` output. Both table-level named counter objects and inline rule
// counter expressions are handled; anonymous counters are ignored.
func ParseNftCountersJSON(data []byte) ([]CounterStat, error) {
	var root nftJSON
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("invalid nft json: %w", err)
	}
	byName := make(map[string]CounterStat)
	var walk func(raw json.RawMessage) error
	walk = func(raw json.RawMessage) error {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var anyValue any
		if err := decoder.Decode(&anyValue); err != nil {
			return err
		}
		var visit func(v any) error
		visit = func(v any) error {
			switch typed := v.(type) {
			case []any:
				for _, item := range typed {
					if err := visit(item); err != nil {
						return err
					}
				}
			case map[string]any:
				if counterRaw, ok := typed["counter"]; ok {
					if counter, ok := counterRaw.(map[string]any); ok {
						name, _ := counter["name"].(string)
						if name != "" {
							stat := CounterStat{Name: name}
							if packets, ok := jsonInt64(counter["packets"]); ok {
								stat.Packets = packets
							}
							if bytesVal, ok := jsonInt64(counter["bytes"]); ok {
								stat.Bytes = bytesVal
							}
							byName[name] = stat
						}
					}
				}
				for _, child := range typed {
					if err := visit(child); err != nil {
						return err
					}
				}
			}
			return nil
		}
		return visit(anyValue)
	}
	for _, entry := range root.Nftables {
		if err := walk(entry); err != nil {
			return nil, fmt.Errorf("invalid nft json: %w", err)
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]CounterStat, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out, nil
}

func jsonInt64(value any) (int64, bool) {
	switch typed := value.(type) {
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil {
			return 0, false
		}
		return parsed, true
	case int64:
		return typed, true
	case int:
		return int64(typed), true
	default:
		return 0, false
	}
}

package rtnet

import (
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
	for _, engagementID := range sortedEngagementIDs(snapshot) {
		policy := snapshot.Engagements[engagementID]
		if err := validateEngagementNetPolicy(policy); err != nil {
			return nil, fmt.Errorf("engagement %q: %w", engagementID, err)
		}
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

// GenerateNftables renders a deterministic nftables script for the snapshot
// using the default egress interface.
func GenerateNftables(snapshot PolicySnapshot) (string, error) {
	return GenerateNftablesWithEgress(snapshot, defaultEgressInterface)
}

// GenerateNftablesWithEgress renders a deterministic nftables script for the
// snapshot. Every value interpolated into the script is validated and
// canonicalized; user-supplied text is never emitted verbatim.
func GenerateNftablesWithEgress(snapshot PolicySnapshot, egressInterface string) (string, error) {
	if err := ValidateSnapshot(snapshot); err != nil {
		return "", err
	}
	if err := ValidateEgressInterface(egressInterface); err != nil {
		return "", err
	}
	return renderNftables(snapshot, egressInterface)
}

// GenerateBaseNftables returns the fail-closed base table installed before
// rtnet serves any policy: no allow rules exist and forward/input drop all
// non-established traffic.
func GenerateBaseNftables(egressInterface string) (string, error) {
	if err := ValidateEgressInterface(egressInterface); err != nil {
		return "", err
	}
	return renderNftables(PolicySnapshot{Engagements: map[string]EngagementNetPolicy{}}, egressInterface)
}

func renderNftables(snapshot PolicySnapshot, egressInterface string) (string, error) {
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

	for _, engagementID := range sortedEngagementIDs(snapshot) {
		policy := snapshot.Engagements[engagementID]
		segment := policy.SegmentName
		excludes, err := sortedCanonicalExcludes(policy.Exclude)
		if err != nil {
			return "", err
		}
		for _, exclude := range excludes {
			name := counterNameDeny(engagementID, segment, exclude)
			fmt.Fprintf(&b, "        iifname %q %s counter name %q drop\n", segment, addrMatch(exclude), name)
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
			match := addrMatch(target) + " " + protocolPortMatch(rule)
			rateName := counterNameRate(engagementID, segment, rule)
			allowName := counterNameAllow(engagementID, segment, rule)
			fmt.Fprintf(&b, "        iifname %q %s limit rate over %d/%s burst %d packets counter name %q drop\n",
				segment, match, policy.Rate.PacketsPerSecond, ratePacketLimitUnit, policy.Rate.PacketBurst, rateName)
			fmt.Fprintf(&b, "        iifname %q %s ct state new limit rate over %d/%s burst %d packets counter name %q drop\n",
				segment, match, policy.Rate.ConnectionsPerMinute, rateConnectionLimitUnit, policy.Rate.ConnectionBurst, rateName)
			fmt.Fprintf(&b, "        iifname %q %s ct state new ct count over %d counter name %q drop\n",
				segment, match, policy.Rate.MaxConcurrent, rateName)
			fmt.Fprintf(&b, "        iifname %q %s counter name %q accept\n", segment, match, allowName)
		}
	}
	fmt.Fprintf(&b, "        counter name %q drop\n", counterDefaultDrop)
	b.WriteString("    }\n")

	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority 0; policy drop;\n")
	b.WriteString("        ct state established,related accept\n")
	for _, engagementID := range sortedEngagementIDs(snapshot) {
		segment := snapshot.Engagements[engagementID].SegmentName
		fmt.Fprintf(&b, "        iifname %q udp dport %s accept\n", segment, protocolInputDNS)
		fmt.Fprintf(&b, "        iifname %q tcp dport %s accept\n", segment, protocolInputDNS)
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

func addrMatch(target string) string {
	if strings.Contains(target, ":") {
		return "ip6 daddr " + target
	}
	return "ip daddr " + target
}

func protocolPortMatch(rule AllowRule) string {
	port := rule.Port
	if port == "any" {
		return rule.Protocol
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
	var walk func(raw json.RawMessage)
	walk = func(raw json.RawMessage) {
		var anyValue any
		if err := json.Unmarshal(raw, &anyValue); err != nil {
			return
		}
		var visit func(v any)
		visit = func(v any) {
			switch typed := v.(type) {
			case []any:
				for _, item := range typed {
					visit(item)
				}
			case map[string]any:
				if counterRaw, ok := typed["counter"]; ok {
					if counter, ok := counterRaw.(map[string]any); ok {
						name, _ := counter["name"].(string)
						if name != "" {
							stat := CounterStat{Name: name}
							if packets, ok := counter["packets"].(float64); ok {
								stat.Packets = int64(packets)
							}
							if bytes, ok := counter["bytes"].(float64); ok {
								stat.Bytes = int64(bytes)
							}
							byName[name] = stat
						}
					}
				}
				for _, child := range typed {
					visit(child)
				}
			}
		}
		visit(anyValue)
	}
	for _, entry := range root.Nftables {
		walk(entry)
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

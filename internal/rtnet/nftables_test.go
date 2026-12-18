package rtnet_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/rtnet"
)

func baseSnapshot() rtnet.PolicySnapshot {
	return rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-1": {
				SegmentName: "rt-l3-eng1",
				SegmentID:   "seg-1",
				SegmentCIDR: "172.31.240.0/24",
				Allow: []rtnet.AllowRule{
					{IP: "172.31.240.10", Port: "3000", Protocol: "tcp"},
				},
				Exclude:  []string{"172.31.240.5"},
				DNSAllow: []string{"example.com"},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond:     100,
					PacketBurst:          200,
					ConnectionsPerMinute: 60,
					ConnectionBurst:      10,
					MaxConcurrent:        2,
				},
			},
		},
	}
}

func TestNftablesDeterministicAndFailClosed(t *testing.T) {
	snap := baseSnapshot()
	require.NoError(t, rtnet.ValidateSnapshot(snap))

	first, err := rtnet.GenerateNftables(snap)
	require.NoError(t, err)
	second, err := rtnet.GenerateNftables(snap)
	require.NoError(t, err)
	require.Equal(t, first, second)

	require.Contains(t, first, "table inet rtnet")
	require.Contains(t, first, "ip saddr 172.31.240.0/24")
	require.NotContains(t, first, `iifname "rt-l3-eng1"`)
	require.Contains(t, first, "policy drop")
	require.Contains(t, first, "172.31.240.10")
	require.Contains(t, first, "dport 3000")
	require.Contains(t, first, "limit rate over 100/second")
	require.Contains(t, first, "burst 200 packets")
	require.Contains(t, first, "limit rate over 60/minute")
	require.Contains(t, first, "ct count over 2")
	require.Contains(t, first, "ct state established,related accept")
	require.Contains(t, first, `counter name "rt_a_`)
	require.Contains(t, first, `counter name "rt_r_`)
	require.Contains(t, first, `counter name "rt_d_`)
	require.Contains(t, first, `counter name "rt_default_drop" drop`)
	require.Contains(t, first, "172.31.240.5")
	require.Contains(t, first, "chain input")
	require.Contains(t, first, "ip saddr 172.31.240.0/24 udp dport 53 accept")
	require.Contains(t, first, "ip saddr 172.31.240.0/24 tcp dport 53 accept")
	require.Contains(t, first, "chain output")
	require.Contains(t, first, "policy accept")
	require.Contains(t, first, `oifname "eth0" masquerade`)

	alt, err := rtnet.GenerateNftablesWithEgress(snap, "wg0")
	require.NoError(t, err)
	require.Contains(t, alt, `oifname "wg0" masquerade`)
	require.NotEqual(t, first, alt)

	// Deterministic regardless of engagement/rule map and slice ordering.
	multiA := baseSnapshot()
	multiB := baseSnapshot()
	engA2 := rtnet.EngagementNetPolicy{
		SegmentName: "rt-l3-enga", SegmentID: "seg-a", SegmentCIDR: "172.31.242.0/24",
		Allow: []rtnet.AllowRule{
			{IP: "172.31.242.20", Port: "8080", Protocol: "tcp"},
			{IP: "172.31.242.10", Port: "443", Protocol: "tcp"},
		},
		Exclude:  []string{"172.31.242.9", "172.31.242.8"},
		DNSAllow: []string{"b.example.com", "a.example.com"},
		Rate:     snap.Engagements["eng-1"].Rate,
	}
	engB2 := rtnet.EngagementNetPolicy{
		SegmentName: "rt-l3-engb", SegmentID: "seg-b", SegmentCIDR: "172.31.243.0/24",
		Allow: []rtnet.AllowRule{
			{IP: "172.31.243.20", Port: "any", Protocol: "udp"},
			{IP: "172.31.243.10", Port: "443", Protocol: "tcp"},
		},
		Exclude:  []string{"172.31.243.9", "172.31.243.8"},
		DNSAllow: []string{"d.example.com", "c.example.com"},
		Rate:     snap.Engagements["eng-1"].Rate,
	}
	multiA.Engagements["eng-a"] = engA2
	multiA.Engagements["eng-b"] = engB2
	multiB.Engagements["eng-b"] = func() rtnet.EngagementNetPolicy {
		p := engB2
		p.Allow = []rtnet.AllowRule{engB2.Allow[1], engB2.Allow[0]}
		p.Exclude = []string{"172.31.243.8", "172.31.243.9"}
		p.DNSAllow = []string{"c.example.com", "d.example.com"}
		return p
	}()
	multiB.Engagements["eng-a"] = func() rtnet.EngagementNetPolicy {
		p := engA2
		p.Allow = []rtnet.AllowRule{engA2.Allow[1], engA2.Allow[0]}
		p.Exclude = []string{"172.31.242.8", "172.31.242.9"}
		p.DNSAllow = []string{"a.example.com", "b.example.com"}
		return p
	}()
	multiB.Engagements["eng-1"] = baseSnapshot().Engagements["eng-1"]
	scriptA, err := rtnet.GenerateNftables(multiA)
	require.NoError(t, err)
	scriptB, err := rtnet.GenerateNftables(multiB)
	require.NoError(t, err)
	require.Equal(t, scriptA, scriptB)
	require.Contains(t, scriptA, "ip saddr 172.31.243.0/24 ip daddr 172.31.243.20 meta l4proto udp")
	require.Less(t, strings.Index(scriptA, "ip saddr 172.31.242.0/24"), strings.Index(scriptA, "ip saddr 172.31.243.0/24"))

	base, err := rtnet.GenerateBaseNftables("eth0")
	require.NoError(t, err)
	require.Contains(t, base, "table inet rtnet")
	require.Contains(t, base, "policy drop")
	require.Contains(t, base, `counter name "rt_default_drop" drop`)
	require.NotContains(t, base, "rt_a_")
	require.NotContains(t, base, "ip saddr")
	require.Contains(t, base, `iifname "lo" tcp dport 18081 accept`)
	require.Contains(t, base, `iifname "eth0" tcp dport 18081 accept`)
	require.Contains(t, base, `oifname "eth0" masquerade`)
}

func TestNftablesRejectsInvalidAndInjection(t *testing.T) {
	mutate := func(fn func(*rtnet.PolicySnapshot)) rtnet.PolicySnapshot {
		snap := baseSnapshot()
		fn(&snap)
		return snap
	}
	cases := []struct {
		name string
		snap rtnet.PolicySnapshot
	}{
		{"empty engagements", rtnet.PolicySnapshot{Version: 1, Engagements: map[string]rtnet.EngagementNetPolicy{}}},
		{"nil engagements", rtnet.PolicySnapshot{Version: 1}},
		{"zero version", func() rtnet.PolicySnapshot { s := baseSnapshot(); s.Version = 0; return s }()},
		{"negative version", func() rtnet.PolicySnapshot { s := baseSnapshot(); s.Version = -3; return s }()},
		{"segment injection", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentName = "; flush ruleset"
			s.Engagements["eng-1"] = p
		})},
		{"segment newline", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentName = "rt-l3-eng1\nflush ruleset"
			s.Engagements["eng-1"] = p
		})},
		{"segment uppercase", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentName = "RT-l3-eng1"
			s.Engagements["eng-1"] = p
		})},
		{"segment too short", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentName = "r"
			s.Engagements["eng-1"] = p
		})},
		{"bad cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{CIDR: "not-a-cidr", Port: "443", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"wide cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{CIDR: "0.0.0.0/0", Port: "443", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad ip", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10; drop", Port: "443", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"both ip and cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10", CIDR: "172.31.240.0/24", Port: "443", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad port zero", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10", Port: "0", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad port high", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10", Port: "65536", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad port reversed range", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10", Port: "3000-2000", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad port injection", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10", Port: "3000; accept", Protocol: "tcp"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad protocol icmp", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10", Port: "any", Protocol: "icmp"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad protocol injection", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Allow = []rtnet.AllowRule{{IP: "172.31.240.10", Port: "3000", Protocol: "tcp drop"}}
			s.Engagements["eng-1"] = p
		})},
		{"bad exclude", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Exclude = []string{"not-an-ip"}
			s.Engagements["eng-1"] = p
		})},
		{"bad dnsallow", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.DNSAllow = []string{"*.*.example.com"}
			s.Engagements["eng-1"] = p
		})},
		{"zero pps", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.PacketsPerSecond = 0
			s.Engagements["eng-1"] = p
		})},
		{"pps too high", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.PacketsPerSecond = 100001
			s.Engagements["eng-1"] = p
		})},
		{"zero burst", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.PacketBurst = 0
			s.Engagements["eng-1"] = p
		})},
		{"conn zero", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.ConnectionsPerMinute = 0
			s.Engagements["eng-1"] = p
		})},
		{"conn too high", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.ConnectionsPerMinute = 10001
			s.Engagements["eng-1"] = p
		})},
		{"max concurrent zero", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.MaxConcurrent = 0
			s.Engagements["eng-1"] = p
		})},
		{"max concurrent high", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.MaxConcurrent = 257
			s.Engagements["eng-1"] = p
		})},
		{"partial dns rate", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.DNSQueriesPerMinute = 60
			p.Rate.DNSBurst = 0
			s.Engagements["eng-1"] = p
		})},
		{"dns rate too high", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.Rate.DNSQueriesPerMinute = 10001
			p.Rate.DNSBurst = 10
			s.Engagements["eng-1"] = p
		})},
		{"bad engagement id", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			delete(s.Engagements, "eng-1")
			s.Engagements["bad id"] = p
		})},
		{"duplicate segment cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentName = "rt-l3-eng2"
			s.Engagements["eng-2"] = p
		})},
		{"overlapping segment cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentName = "rt-l3-eng2"
			p.SegmentCIDR = "172.31.240.0/25"
			s.Engagements["eng-2"] = p
		})},
		{"multicast segment cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentCIDR = "224.0.0.0/24"
			s.Engagements["eng-1"] = p
		})},
		{"loopback segment cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentCIDR = "127.0.0.0/8"
			s.Engagements["eng-1"] = p
		})},
		{"unspecified segment cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentCIDR = "0.0.0.0/8"
			s.Engagements["eng-1"] = p
		})},
		{"zero segment cidr", mutate(func(s *rtnet.PolicySnapshot) {
			p := s.Engagements["eng-1"]
			p.SegmentCIDR = "10.0.0.0/0"
			s.Engagements["eng-1"] = p
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, rtnet.ValidateSnapshot(tc.snap))
			_, err := rtnet.GenerateNftables(tc.snap)
			require.Error(t, err)
		})
	}

	// Multiple engagements sorted deterministically.
	multi := baseSnapshot()
	eng2 := multi.Engagements["eng-1"]
	eng2.SegmentName = "rt-l3-eng2"
	eng2.SegmentCIDR = "172.31.241.0/24"
	eng2.Allow = []rtnet.AllowRule{
		{CIDR: "172.31.241.0/24", Port: "8080-8090", Protocol: "udp"},
		{CIDR: "2001:db8::/32", Port: "any", Protocol: "tcp"},
	}
	eng2.Exclude = []string{"172.31.241.9"}
	eng2.DNSAllow = []string{"*.example.org"}
	eng2.Rate.DNSQueriesPerMinute = 120
	eng2.Rate.DNSBurst = 20
	multi.Engagements["eng-2"] = eng2
	require.NoError(t, rtnet.ValidateSnapshot(multi))
	script, err := rtnet.GenerateNftables(multi)
	require.NoError(t, err)
	require.Less(t, strings.Index(script, "ip saddr 172.31.240.0/24"), strings.Index(script, "ip saddr 172.31.241.0/24"))
	require.Contains(t, script, "dport 8080-8090")
	require.Contains(t, script, "ip6 daddr 2001:db8::/32 meta l4proto tcp")
	require.NotContains(t, script, "2001:db8::/32 tcp")
}

func TestNftablesAdminInputAndOptions(t *testing.T) {
	snap := baseSnapshot()
	script, err := rtnet.GenerateNftablesWithOptions(snap, rtnet.NftablesOptions{
		EgressInterface: "wg0",
		AdminPort:       28081,
	})
	require.NoError(t, err)
	require.Contains(t, script, `oifname "wg0" masquerade`)
	require.Contains(t, script, `iifname "lo" tcp dport 28081 accept`)
	require.Contains(t, script, `iifname "wg0" tcp dport 28081 accept`)
	require.Contains(t, script, "ip saddr 172.31.240.0/24 tcp dport 28081 drop")
	require.NotContains(t, script, "tcp dport 18081")
	require.NotContains(t, script, "ip saddr 172.31.240.0/24 tcp dport 28081 accept")
	// Segment admin drop must precede admin accepts so segment traffic can
	// never reach the admin API via the egress interface.
	dropIdx := strings.Index(script, "ip saddr 172.31.240.0/24 tcp dport 28081 drop")
	loIdx := strings.Index(script, `iifname "lo" tcp dport 28081 accept`)
	require.Greater(t, dropIdx, -1)
	require.Less(t, dropIdx, loIdx)

	_, err = rtnet.GenerateNftablesWithOptions(snap, rtnet.NftablesOptions{AdminPort: -1})
	require.Error(t, err)
	_, err = rtnet.GenerateNftablesWithOptions(snap, rtnet.NftablesOptions{AdminPort: 70000})
	require.Error(t, err)

	base, err := rtnet.GenerateBaseNftablesWithOptions(rtnet.NftablesOptions{AdminPort: 28081})
	require.NoError(t, err)
	require.Contains(t, base, `iifname "lo" tcp dport 28081 accept`)
	require.Contains(t, base, `iifname "eth0" tcp dport 28081 accept`)
	require.NotContains(t, base, "ip saddr")
}

func TestNftablesIPv6SegmentSourcePrefix(t *testing.T) {
	snap := baseSnapshot()
	policy := snap.Engagements["eng-1"]
	policy.SegmentCIDR = "2001:db8:42::/48"
	policy.Allow = []rtnet.AllowRule{{CIDR: "2001:db8:99::/48", Port: "any", Protocol: "tcp"}}
	policy.Exclude = []string{"2001:db8:99::5"}
	snap.Engagements["eng-1"] = policy
	require.NoError(t, rtnet.ValidateSnapshot(snap))
	script, err := rtnet.GenerateNftables(snap)
	require.NoError(t, err)
	require.Contains(t, script, "ip6 saddr 2001:db8:42::/48 ip6 daddr 2001:db8:99::5")
	require.Contains(t, script, "ip6 saddr 2001:db8:42::/48 ip6 daddr 2001:db8:99::/48 meta l4proto tcp")
	require.Contains(t, script, "ip6 saddr 2001:db8:42::/48 udp dport 53 accept")
	require.Contains(t, script, "ip6 saddr 2001:db8:42::/48 tcp dport 53 accept")
	require.Contains(t, script, "ip6 saddr 2001:db8:42::/48 tcp dport 18081 drop")
}

func TestParseNftCountersJSON(t *testing.T) {
	fixture := []byte(`{
	  "nftables": [
	    {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
	    {"counter": {"family": "inet", "table": "rtnet", "name": "rt_a_deadbeef", "handle": 3, "packets": 12, "bytes": 480}},
	    {"counter": {"family": "inet", "table": "rtnet", "name": "rt_d_0000aaaa", "handle": 4, "packets": 2, "bytes": 120}},
	    {"counter": {"family": "inet", "table": "rtnet", "name": "rt_big_00000001", "handle": 5, "packets": 9007199254740993, "bytes": 9007199254740995}},
	    {"rule": {"family": "inet", "table": "rtnet", "chain": "forward", "handle": 9, "expr": [
	      {"counter": {"name": "rt_r_cafebabe", "packets": 4, "bytes": 240}},
	      {"drop": null}
	    ]}},
	    {"rule": {"family": "inet", "table": "rtnet", "chain": "forward", "handle": 10, "expr": [
	      {"counter": {"packets": 99, "bytes": 999}}
	    ]}}
	  ]
	}`)
	got, err := rtnet.ParseNftCountersJSON(fixture)
	require.NoError(t, err)
	require.Equal(t, []rtnet.CounterStat{
		{Name: "rt_a_deadbeef", Packets: 12, Bytes: 480},
		{Name: "rt_big_00000001", Packets: 9007199254740993, Bytes: 9007199254740995},
		{Name: "rt_d_0000aaaa", Packets: 2, Bytes: 120},
		{Name: "rt_r_cafebabe", Packets: 4, Bytes: 240},
	}, got)

	_, err = rtnet.ParseNftCountersJSON([]byte("{not json"))
	require.Error(t, err)
}

func TestCounterCatalogMatchesGeneratedScript(t *testing.T) {
	snap := baseSnapshot()
	catalog, err := rtnet.BuildCounterCatalog(snap)
	require.NoError(t, err)
	script, err := rtnet.GenerateNftables(snap)
	require.NoError(t, err)
	require.NotEmpty(t, catalog)
	for name := range catalog {
		require.Contains(t, script, name)
	}
	actions := map[string]int{}
	for _, meta := range catalog {
		actions[meta.Action]++
	}
	require.GreaterOrEqual(t, actions["allow"], 1)
	require.GreaterOrEqual(t, actions["deny"], 1)
	require.GreaterOrEqual(t, actions["rate_limited"], 1)
}

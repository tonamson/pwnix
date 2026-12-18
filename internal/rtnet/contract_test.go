package rtnet_test

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/l3policy"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/store"
)

func contractSnapshot() rtnet.PolicySnapshot {
	return rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-1": {
				SegmentName: "rt-eng-eng-1",
				SegmentID:   "seg-1",
				SegmentCIDR: "10.10.0.0/24",
				Allow: []rtnet.AllowRule{
					{IP: "10.10.0.5", Port: "445", Protocol: "tcp"},
				},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond:     100,
					PacketBurst:          200,
					ConnectionsPerMinute: 60,
					ConnectionBurst:      10,
					MaxConcurrent:        2,
					DNSQueriesPerMinute:  60,
					DNSBurst:             10,
				},
			},
		},
	}
}

func TestRtnetBaselineContract(t *testing.T) {
	t.Run("rate policy fields json spec mapping and defaults", func(t *testing.T) {
		typ := reflect.TypeOf(rtnet.RatePolicy{})
		fields := make([]string, 0, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			fields = append(fields, typ.Field(i).Name)
		}
		require.Equal(t, []string{
			"PacketsPerSecond", "PacketBurst", "ConnectionsPerMinute",
			"ConnectionBurst", "MaxConcurrent", "DNSQueriesPerMinute", "DNSBurst",
		}, fields)

		rate := rtnet.RatePolicy{
			PacketsPerSecond:     100,
			PacketBurst:          200,
			ConnectionsPerMinute: 60,
			ConnectionBurst:      10,
			MaxConcurrent:        2,
			DNSQueriesPerMinute:  60,
			DNSBurst:             10,
		}
		encoded, err := json.Marshal(rate)
		require.NoError(t, err)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(encoded, &raw))
		require.Equal(t, map[string]any{
			"packets_per_second":     float64(100),
			"packet_burst":           float64(200),
			"connections_per_minute": float64(60),
			"connection_burst":       float64(10),
			"max_concurrent":         float64(2),
			"dns_queries_per_minute": float64(60),
			"dns_burst":              float64(10),
		}, raw)
		for key := range raw {
			require.NotContains(t, key, "request")
		}
		var decoded rtnet.RatePolicy
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		require.Equal(t, rate, decoded)

		// DNS fields both zero select conservative 60 q/min burst 10 defaults.
		var zeroDNS rtnet.RatePolicy
		qpm, burst := zeroDNS.EffectiveDNSRate()
		require.Equal(t, 60, qpm)
		require.Equal(t, 10, burst)
		configured := rtnet.RatePolicy{DNSQueriesPerMinute: 30, DNSBurst: 5}
		qpm, burst = configured.EffectiveDNSRate()
		require.Equal(t, 30, qpm)
		require.Equal(t, 5, burst)

		// Spec defaults: 60 connections/min burst 10 concurrent 2, packets
		// 100/200, DNS 60/10.
		defaults := l3policy.Defaults()
		require.Equal(t, l3policy.RatePolicy{
			PacketsPerSecond:     100,
			PacketBurst:          200,
			ConnectionsPerMinute: 60,
			ConnectionBurst:      10,
			MaxConcurrent:        2,
			DNSQueriesPerMinute:  60,
			DNSBurst:             10,
		}, defaults)
		effective, err := l3policy.EffectiveL3Rate(defaults, l3policy.RatePolicy{
			ConnectionsPerMinute: 60,
			ConnectionBurst:      10,
			MaxConcurrent:        2,
		})
		require.NoError(t, err)
		mapped := rtnet.RatePolicy{
			PacketsPerSecond:     effective.PacketsPerSecond,
			PacketBurst:          effective.PacketBurst,
			ConnectionsPerMinute: effective.ConnectionsPerMinute,
			ConnectionBurst:      effective.ConnectionBurst,
			MaxConcurrent:        effective.MaxConcurrent,
			DNSQueriesPerMinute:  effective.DNSQueriesPerMinute,
			DNSBurst:             effective.DNSBurst,
		}
		require.Equal(t, rtnet.RatePolicy{
			PacketsPerSecond:     100,
			PacketBurst:          200,
			ConnectionsPerMinute: 60,
			ConnectionBurst:      10,
			MaxConcurrent:        2,
			DNSQueriesPerMinute:  60,
			DNSBurst:             10,
		}, mapped)

		// A zero global DNS pair normalizes to conservative 60/10.
		normalized, err := l3policy.EffectiveL3Rate(l3policy.RatePolicy{
			PacketsPerSecond: 100, PacketBurst: 200,
			ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 2,
		}, l3policy.RatePolicy{})
		require.NoError(t, err)
		require.Equal(t, 60, normalized.DNSQueriesPerMinute)
		require.Equal(t, 10, normalized.DNSBurst)
		require.NoError(t, rtnet.ValidateSnapshot(contractSnapshot()))
	})

	t.Run("effective clamp lowering global clamps engagement never widens", func(t *testing.T) {
		global := l3policy.Defaults()
		override := l3policy.RatePolicy{
			PacketsPerSecond: 80, PacketBurst: 150,
			ConnectionsPerMinute: 50, ConnectionBurst: 8,
			MaxConcurrent: 2, DNSQueriesPerMinute: 45, DNSBurst: 8,
		}
		effective, err := l3policy.EffectiveL3Rate(global, override)
		require.NoError(t, err)
		require.Equal(t, override, effective)

		lowered := l3policy.RatePolicy{
			PacketsPerSecond: 30, PacketBurst: 100,
			ConnectionsPerMinute: 20, ConnectionBurst: 5,
			MaxConcurrent: 1, DNSQueriesPerMinute: 25, DNSBurst: 5,
		}
		clamped, err := l3policy.EffectiveL3Rate(lowered, override)
		require.NoError(t, err)
		require.Equal(t, lowered, clamped, "lowering global caps must clamp stored engagement overrides")

		// Overrides above global never widen beyond global caps.
		widening := l3policy.RatePolicy{
			PacketsPerSecond: 500, PacketBurst: 1000,
			ConnectionsPerMinute: 500, ConnectionBurst: 50,
			MaxConcurrent: 10, DNSQueriesPerMinute: 500, DNSBurst: 50,
		}
		capped, err := l3policy.EffectiveL3Rate(global, widening)
		require.NoError(t, err)
		require.Equal(t, global, capped)
	})

	t.Run("snapshot validation rejects invalid policies", func(t *testing.T) {
		cloneWithEng := func(id string, policy rtnet.EngagementNetPolicy) rtnet.PolicySnapshot {
			s := contractSnapshot()
			s.Engagements[id] = policy
			return s
		}
		badEng := func() rtnet.EngagementNetPolicy {
			return contractSnapshot().Engagements["eng-1"]
		}

		cases := []struct {
			name string
			snap rtnet.PolicySnapshot
		}{
			{"duplicate segment cidr across engagements", cloneWithEng("eng-2", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentName = "rt-eng-2"
				p.SegmentID = "seg-2"
				return p
			}())},
			{"overlapping segment cidr across engagements", cloneWithEng("eng-2", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentName = "rt-eng-2"
				p.SegmentID = "seg-2"
				p.SegmentCIDR = "10.10.0.0/25"
				return p
			}())},
			{"duplicate segment name", cloneWithEng("eng-2", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentID = "seg-2"
				p.SegmentCIDR = "10.20.0.0/24"
				return p
			}())},
			{"invalid segment cidr", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentCIDR = "not-a-cidr"
				return p
			}())},
			{"multicast segment prefix", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentCIDR = "224.0.0.0/4"
				return p
			}())},
			{"loopback segment prefix", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentCIDR = "127.0.0.0/8"
				return p
			}())},
			{"unspecified segment prefix", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentCIDR = "0.0.0.0/0"
				return p
			}())},
			{"ipv6 multicast segment prefix", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentCIDR = "ff00::/8"
				return p
			}())},
			{"ipv6 loopback segment prefix", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentCIDR = "::1/128"
				return p
			}())},
			{"ipv6 unspecified segment prefix", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentCIDR = "::/0"
				return p
			}())},
			{"invalid segment name", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentName = "BAD_NAME"
				return p
			}())},
			{"invalid segment id", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.SegmentID = "bad/segment"
				return p
			}())},
			{"invalid rule port", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.Allow = []rtnet.AllowRule{{IP: "10.10.0.5", Port: "70000", Protocol: "tcp"}}
				return p
			}())},
			{"invalid rule port zero", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.Allow = []rtnet.AllowRule{{IP: "10.10.0.5", Port: "0", Protocol: "tcp"}}
				return p
			}())},
			{"invalid rule protocol", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.Allow = []rtnet.AllowRule{{IP: "10.10.0.5", Port: "445", Protocol: "sctp"}}
				return p
			}())},
			{"empty rule protocol", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.Allow = []rtnet.AllowRule{{IP: "10.10.0.5", Port: "445", Protocol: ""}}
				return p
			}())},
			{"invalid allow cidr", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.Allow = []rtnet.AllowRule{{CIDR: "10.10.0.0/33", Port: "443", Protocol: "tcp"}}
				return p
			}())},
			{"invalid rate", cloneWithEng("eng-1", func() rtnet.EngagementNetPolicy {
				p := badEng()
				p.Rate.PacketsPerSecond = 0
				return p
			}())},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				require.Error(t, rtnet.ValidateSnapshot(tc.snap))
			})
		}

		// Valid IPv6 segment and any-port rule pass validation.
		v6 := contractSnapshot()
		p := v6.Engagements["eng-1"]
		p.SegmentCIDR = "2001:db8:42::/48"
		p.Allow = []rtnet.AllowRule{{CIDR: "2001:db8:99::/48", Port: "any", Protocol: "tcp"}}
		v6.Engagements["eng-1"] = p
		require.NoError(t, rtnet.ValidateSnapshot(v6))
	})

	t.Run("nftables deterministic source cidr admin port and dns rules", func(t *testing.T) {
		snap := contractSnapshot()
		// Include an any-port rule for meta l4proto rendering.
		p := snap.Engagements["eng-1"]
		p.Allow = append(p.Allow, rtnet.AllowRule{CIDR: "203.0.113.0/24", Port: "any", Protocol: "tcp"})
		snap.Engagements["eng-1"] = p
		require.NoError(t, rtnet.ValidateSnapshot(snap))

		s1, err := rtnet.GenerateNftables(snap)
		require.NoError(t, err)
		s2, err := rtnet.GenerateNftables(snap)
		require.NoError(t, err)
		require.Equal(t, s1, s2)

		require.Contains(t, s1, "policy drop")
		require.Contains(t, s1, "ip saddr 10.10.0.0/24")
		require.NotContains(t, s1, `iifname "rt-eng-eng-1"`)
		require.Contains(t, s1, "10.10.0.5")
		require.Contains(t, s1, "dport 445")
		require.Contains(t, s1, "ip daddr 203.0.113.0/24 meta l4proto tcp")

		// Input chain allows established/related and DNS 53 only from the
		// validated segment prefix.
		inputIdx := strings.Index(s1, "chain input")
		require.Greater(t, inputIdx, -1)
		inputChain := s1[inputIdx:]
		require.Contains(t, inputChain, "ct state established,related accept")
		require.Contains(t, inputChain, "ip saddr 10.10.0.0/24 udp dport 53 accept")
		require.Contains(t, inputChain, "ip saddr 10.10.0.0/24 tcp dport 53 accept")
		for _, line := range strings.Split(inputChain, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "udp dport 53 accept") || strings.HasPrefix(trimmed, "tcp dport 53 accept") {
				t.Fatalf("DNS input rule lacks validated segment prefix: %q", trimmed)
			}
		}

		// Default admin TCP port on loopback/egress and never accepted from
		// L3 segment prefixes.
		require.Contains(t, inputChain, `iifname "lo" tcp dport 18081 accept`)
		require.Contains(t, inputChain, `iifname "eth0" tcp dport 18081 accept`)
		require.Contains(t, inputChain, "ip saddr 10.10.0.0/24 tcp dport 18081 drop")
		require.NotContains(t, inputChain, "ip saddr 10.10.0.0/24 tcp dport 18081 accept")

		// Parameterized admin port and egress interface.
		alt, err := rtnet.GenerateNftablesWithOptions(snap, rtnet.NftablesOptions{
			EgressInterface: "wg0",
			AdminPort:       28081,
		})
		require.NoError(t, err)
		require.Contains(t, alt, `iifname "wg0" tcp dport 28081 accept`)
		require.Contains(t, alt, "ip saddr 10.10.0.0/24 tcp dport 28081 drop")
		require.NotContains(t, alt, "tcp dport 18081")

		// IPv6 segment source prefix uses ip6 saddr, never iifname.
		v6 := contractSnapshot()
		v6p := v6.Engagements["eng-1"]
		v6p.SegmentCIDR = "2001:db8:42::/48"
		v6p.Allow = []rtnet.AllowRule{{CIDR: "2001:db8:99::/48", Port: "any", Protocol: "tcp"}}
		v6.Engagements["eng-1"] = v6p
		v6Script, err := rtnet.GenerateNftables(v6)
		require.NoError(t, err)
		require.Contains(t, v6Script, "ip6 saddr 2001:db8:42::/48")
		require.Contains(t, v6Script, "ip6 saddr 2001:db8:42::/48 ip6 daddr 2001:db8:99::/48 meta l4proto tcp")
		require.NotContains(t, v6Script, `iifname "rt-eng-eng-1"`)
	})

	t.Run("admin bearer auth validation and fail closed apply", func(t *testing.T) {
		const token = "contract-admin-token"
		var mu sync.Mutex
		current := rtnet.PolicySnapshot{}
		applied := 0
		var applyErr error
		apply := func(next rtnet.PolicySnapshot) error {
			mu.Lock()
			defer mu.Unlock()
			if applyErr != nil {
				return applyErr
			}
			applied++
			current = next
			return nil
		}
		currentFn := func() rtnet.PolicySnapshot {
			mu.Lock()
			defer mu.Unlock()
			return current
		}
		handler := rtnet.NewAdminHandler(token, currentFn, apply, rtnet.AdminOptions{
			Now:        func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) },
			AuditLimit: 32,
		})
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		snap := contractSnapshot()

		// Every admin route including the /health alias requires bearer auth.
		for _, tokenTry := range []string{"", "wrong-token"} {
			for _, route := range []struct{ method, path string }{
				{http.MethodGet, "/admin/health"},
				{http.MethodPost, "/admin/policy"},
				{http.MethodGet, "/admin/audit"},
				{http.MethodGet, "/health"},
			} {
				status, _ := adminRequest(t, route.method, server.URL+route.path, tokenTry, pushSnapshotBody(t, snap))
				require.Equal(t, http.StatusUnauthorized, status, "%s %s with token %q", route.method, route.path, tokenTry)
			}
		}
		status, _ := adminRequest(t, http.MethodGet, server.URL+"/admin/health", token, nil)
		require.Equal(t, http.StatusOK, status)
		status, _ = adminRequest(t, http.MethodGet, server.URL+"/health", token, nil)
		require.Equal(t, http.StatusOK, status)

		// Unknown fields rejected with 400.
		status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token,
			[]byte(`{"version":1,"engagements":{},"unexpected":true}`))
		require.Equal(t, http.StatusBadRequest, status)

		// Valid push accepted.
		status, body := adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token, pushSnapshotBody(t, snap))
		require.Equal(t, http.StatusOK, status, string(body))
		require.Equal(t, 1, applied)

		// Stale or duplicate version rejected with 409.
		status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token, pushSnapshotBody(t, snap))
		require.Equal(t, http.StatusConflict, status)
		older := snap
		older.Version = 0
		status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token, pushSnapshotBody(t, older))
		require.Equal(t, http.StatusBadRequest, status)

		// Failed apply returns 500 and leaves the accepted snapshot/version
		// unchanged (fail closed).
		next := contractSnapshot()
		next.Version = 2
		mu.Lock()
		applyErr = errors.New("nft apply failed")
		mu.Unlock()
		status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token, pushSnapshotBody(t, next))
		require.Equal(t, http.StatusInternalServerError, status)
		mu.Lock()
		require.Equal(t, int64(1), current.Version)
		mu.Unlock()
		status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/health", token, nil)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, string(body), `"version":1`)

		// A lower positive version (stale) is rejected with 409 once a newer
		// version has been accepted.
		mu.Lock()
		applyErr = nil
		mu.Unlock()
		status, body = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token, pushSnapshotBody(t, next))
		require.Equal(t, http.StatusOK, status, string(body))
		stale := snap
		stale.Version = 1
		status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token, pushSnapshotBody(t, stale))
		require.Equal(t, http.StatusConflict, status)
		status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/health", token, nil)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, string(body), `"version":2`)

		status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/audit", token, nil)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, string(body), `"entries"`)
	})

	t.Run("applier interface and fail closed restore contract", func(t *testing.T) {
		// The concrete nftApplier lives in cmd/rtnet (package main) and
		// implements Apply(ctx, script) with last-good/base drop restoration;
		// TestNftApplierFailClosedRecovery covers that runtime behavior. Here
		// assert the exported contract shape and fail-closed handler semantics.
		base, err := rtnet.GenerateBaseNftablesWithOptions(rtnet.NftablesOptions{})
		require.NoError(t, err)
		require.Contains(t, base, "policy drop")
		require.Contains(t, base, "rt_default_drop")
		var applier rtnet.Applier = contractApplierFunc(func(context.Context, string) error {
			return errors.New("reject")
		})
		require.Error(t, applier.Apply(context.Background(), "table inet rtnet {}"))
		handler := rtnet.NewAdminHandler("tok",
			func() rtnet.PolicySnapshot {
				return rtnet.PolicySnapshot{Version: 1, Engagements: map[string]rtnet.EngagementNetPolicy{}}
			},
			func(rtnet.PolicySnapshot) error { return applier.Apply(context.Background(), "script") },
			rtnet.AdminOptions{})
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		next := contractSnapshot()
		next.Version = 2
		status, _ := adminRequest(t, http.MethodPost, server.URL+"/admin/policy", "tok", pushSnapshotBody(t, next))
		require.Equal(t, http.StatusInternalServerError, status)
	})

	t.Run("dns guard scope caps udp cap and bounded tcp", func(t *testing.T) {
		snapshot := func(dnsBurst int) rtnet.PolicySnapshot {
			return rtnet.PolicySnapshot{
				Version: 1,
				Engagements: map[string]rtnet.EngagementNetPolicy{
					"eng-1": {
						SegmentName: "rt-eng-1",
						SegmentID:   "seg-1",
						SegmentCIDR: "10.10.0.0/24",
						Allow: []rtnet.AllowRule{
							{CIDR: "203.0.113.0/24", Port: "any", Protocol: "tcp"},
							{CIDR: "2001:db8::/32", Port: "443", Protocol: "tcp"},
						},
						DNSAllow: []string{"example.test", "allowed.example.test"},
						Rate: rtnet.RatePolicy{
							PacketsPerSecond:     100,
							PacketBurst:          200,
							ConnectionsPerMinute: 60,
							ConnectionBurst:      10,
							MaxConcurrent:        2,
							DNSQueriesPerMinute:  60,
							DNSBurst:             dnsBurst,
						},
					},
				},
			}
		}
		src := netip.MustParseAddr("10.10.0.5")

		t.Run("scope validation", func(t *testing.T) {
			snap := snapshot(10)
			resolver := &fakeResolver{}
			resolver.set("allowed.example.test", "203.0.113.5")
			resolver.set("metadata.example.test", "169.254.169.254")
			resolver.set("outside.example.test", "198.51.100.9")
			resolver.set("denied.example.org", "203.0.113.5")
			srv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return snap }, resolver,
				func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) })

			allowed := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(1, "allowed.example.test", 1)))
			require.Equal(t, 0, allowed.rcode)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.5")}, allowed.ips)

			meta := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(2, "metadata.example.test", 1)))
			require.Equal(t, 5, meta.rcode)
			require.Empty(t, meta.ips)

			outside := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(3, "outside.example.test", 1)))
			require.Equal(t, 5, outside.rcode)
			require.Empty(t, outside.ips)

			callsBefore := resolver.callCount()
			denied := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(4, "denied.example.org", 1)))
			require.Equal(t, 5, denied.rcode)
			require.Equal(t, callsBefore, resolver.callCount(), "denied qname must not reach resolver")
		})

		t.Run("udp 512 cap and tcp full", func(t *testing.T) {
			snap := snapshot(10)
			longName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 30) + ".example.test"
			resolver := &fakeResolver{}
			ips := make([]string, 0, 16)
			for i := 1; i <= 16; i++ {
				ips = append(ips, "2001:db8::"+string(rune('0'+i/10))+string(rune('0'+i%10)))
			}
			resolver.set(longName, ips...)
			srv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return snap }, resolver,
				func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) })
			query := buildDNSQuery(10, longName, 28)

			udpBytes := srv.Exchange(context.Background(), src, "udp", query)
			require.LessOrEqual(t, len(udpBytes), 512)
			udpResp := parseDNSResponse(t, udpBytes)
			require.Equal(t, 0, udpResp.rcode)
			require.True(t, udpResp.tc)
			require.Less(t, udpResp.ancount, 16)
			require.Greater(t, udpResp.ancount, 0)

			tcpBytes := srv.Exchange(context.Background(), src, "tcp", query)
			require.Greater(t, len(tcpBytes), 512)
			tcpResp := parseDNSResponse(t, tcpBytes)
			require.Equal(t, 0, tcpResp.rcode)
			require.False(t, tcpResp.tc)
			require.Equal(t, 16, tcpResp.ancount)
		})

		t.Run("early per engagement and pre policy rate cap", func(t *testing.T) {
			fixedNow := func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) }

			// Per-engagement cap is consumed before resolution: once burst is
			// exhausted allowed names are refused without another lookup.
			snap := snapshot(2)
			resolver := &fakeResolver{}
			resolver.set("allowed.example.test", "203.0.113.5")
			srv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return snap }, resolver, fixedNow)
			require.Equal(t, 0, parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(20, "allowed.example.test", 1))).rcode)
			require.Equal(t, 0, parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(21, "allowed.example.test", 1))).rcode)
			require.Equal(t, 5, parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(22, "allowed.example.test", 1))).rcode)
			require.Equal(t, 2, resolver.callCount())
			entries, _ := srv.AuditSince(0)
			foundRateLimited := false
			for _, entry := range entries {
				if entry.Action == "rate_limited" && entry.Reason == "dns_rate_limited" {
					foundRateLimited = true
				}
			}
			require.True(t, foundRateLimited)

			// Malformed query flood is also capped early and bounded.
			malformedSnap := snapshot(2)
			malformedResolver := &fakeResolver{}
			ring := rtnet.NewAuditRing(64)
			malformedSrv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return malformedSnap }, malformedResolver, fixedNow)
			malformedSrv.SetAuditRing(ring)
			bad := buildDNSQuery(30, "allowed.example.test", 1)
			bad[4], bad[5] = 0, 0
			for i := 0; i < 12; i++ {
				_ = malformedSrv.Exchange(context.Background(), src, "udp", bad)
			}
			malformedEntries, _ := malformedSrv.AuditSince(0)
			foundMalformedRateLimit := false
			for _, entry := range malformedEntries {
				if entry.Action == "rate_limited" && entry.Reason == "dns_rate_limited" {
					foundMalformedRateLimit = true
				}
			}
			require.True(t, foundMalformedRateLimit)
			require.LessOrEqual(t, len(malformedEntries), 4)
			require.Zero(t, malformedResolver.callCount())

			// Pre-policy (empty snapshot) flood uses conservative 60/10 cap
			// early before parsing and never calls the resolver.
			preResolver := &fakeResolver{}
			preRing := rtnet.NewAuditRing(64)
			preSrv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return rtnet.PolicySnapshot{} }, preResolver, fixedNow)
			preSrv.SetAuditRing(preRing)
			for i := 0; i < 20; i++ {
				resp := parseDNSResponse(t, preSrv.Exchange(context.Background(), src, "udp", bad))
				require.Equal(t, 1, resp.rcode)
			}
			preEntries, _ := preSrv.AuditSince(0)
			preRateLimited := false
			for _, entry := range preEntries {
				if entry.Action == "rate_limited" && entry.Reason == "dns_rate_limited" {
					preRateLimited = true
				}
			}
			require.True(t, preRateLimited)
			require.LessOrEqual(t, len(preEntries), 12)
			require.Zero(t, preResolver.callCount())
		})

		t.Run("bounded tcp semaphore", func(t *testing.T) {
			snap := snapshot(10)
			resolver := &fakeResolver{}
			srv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return snap }, resolver, time.Now)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			done := make(chan error, 1)
			go func() { done <- srv.Serve(ctx, nil, listener) }()
			// Let the accept loop start before measuring goroutines.
			time.Sleep(20 * time.Millisecond)
			base := runtime.NumGoroutine()
			var conns []net.Conn
			for i := 0; i < 64; i++ {
				conn, dialErr := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
				if dialErr != nil {
					break
				}
				conns = append(conns, conn)
				_, _ = conn.Write([]byte{0x00}) // partial length prefix keeps handler open
			}
			require.Equal(t, 64, len(conns))
			time.Sleep(100 * time.Millisecond)
			delta := runtime.NumGoroutine() - base
			require.Less(t, delta, 40, "TCP handlers must be bounded by the semaphore")
			cancel()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("DNS Serve did not stop promptly with pending TCP connections")
			}
			for _, conn := range conns {
				_ = conn.Close()
			}
		})
	})

	t.Run("persistent audit cursor table owned by m6 migration", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, filepath.Join(t.TempDir(), "contract.db"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = st.Close() })

		rows, err := st.DB().QueryContext(ctx, `PRAGMA table_info(rtnet_audit_cursors)`)
		require.NoError(t, err)
		cols := map[string]bool{}
		for rows.Next() {
			var cid, notNull, pk int
			var name, typ string
			var dflt any
			require.NoError(t, rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk))
			cols[name] = true
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
		for _, col := range []string{"engagement_id", "last_seq", "updated_at"} {
			require.True(t, cols[col], "rtnet_audit_cursors missing %s column", col)
		}

		files, err := filepath.Glob(filepath.Join("..", "..", "internal", "store", "migrations", "*.sql"))
		require.NoError(t, err)
		var owners []string
		for _, file := range files {
			raw, readErr := os.ReadFile(file)
			require.NoError(t, readErr)
			if strings.Contains(string(raw), "CREATE TABLE rtnet_audit_cursors") {
				owners = append(owners, filepath.Base(file))
			}
		}
		require.Len(t, owners, 1)
		require.Contains(t, owners[0], "m6_l3")
	})

	t.Run("domain never imports rtnet and l3policy stays neutral", func(t *testing.T) {
		fset := token.NewFileSet()
		domainFiles, err := filepath.Glob(filepath.Join("..", "domain", "*.go"))
		require.NoError(t, err)
		require.NotEmpty(t, domainFiles)
		for _, file := range domainFiles {
			parsed, parseErr := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
			require.NoError(t, parseErr)
			for _, imp := range parsed.Imports {
				path := strings.Trim(imp.Path.Value, `"`)
				require.NotContains(t, path, "internal/rtnet", "domain file %s must not import rtnet", filepath.Base(file))
			}
		}
		l3File, err := parser.ParseFile(fset, filepath.Join("..", "l3policy", "l3policy.go"), nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range l3File.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			require.NotContains(t, path, "internal/domain")
			require.NotContains(t, path, "internal/rtnet")
		}
	})
}

type contractApplierFunc func(context.Context, string) error

func (f contractApplierFunc) Apply(ctx context.Context, script string) error {
	return f(ctx, script)
}

package sandbox

// M6 Task 11 sandbox integration tests. They exercise the fake-dind L3 network
// allocation, the real rtnet admin handler/client round-trip, the real rtguard
// admin snapshot path, the persistent per-engagement rtnet audit cursor and the
// source-CIDR nftables/DNS fixtures without touching a live Docker daemon.

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/ratelimit"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/store"
)

// TestM6IntegrationDindNetworkListAllocationCollision verifies the L3 subnet
// allocator bumps past a colliding foreign network and keeps independent
// engagement segments distinct, stable and listable.
func TestM6IntegrationDindNetworkListAllocationCollision(t *testing.T) {
	fe := newFakeEngine(t)
	addFakeNetwork(t, fe, "rt-egress", "172.29.0.0/24", "172.29.0.1", nil, false)
	addFakeNetwork(t, fe, "docker0", "172.17.0.0/16", "172.17.0.1", nil, false)

	engA, engB := "eng-collision-a", "eng-collision-b"
	startA := l3SubnetStart(engA)
	startB := l3SubnetStart(engB)
	// Occupy the deterministic first candidate for A and B with unrelated nets.
	addFakeNetwork(t, fe, "foreign-a", fmt.Sprintf("172.30.%d.0/24", startA), fmt.Sprintf("172.30.%d.1", startA), nil, false)
	addFakeNetwork(t, fe, "foreign-b", fmt.Sprintf("172.30.%d.0/24", startB), fmt.Sprintf("172.30.%d.1", startB), nil, false)

	m := newNetGuardTestManager(t, fe)
	m.RtNetContainerID = "rtnet-cid"
	infoA, err := m.EnsureEngagementL3Network(context.Background(), engA)
	require.NoError(t, err)
	infoB, err := m.EnsureEngagementL3Network(context.Background(), engB)
	require.NoError(t, err)

	prefixA, err := netip.ParsePrefix(infoA.SegmentCIDR)
	require.NoError(t, err)
	prefixB, err := netip.ParsePrefix(infoB.SegmentCIDR)
	require.NoError(t, err)
	require.False(t, prefixA.Overlaps(prefixB), "engagement segments must not overlap")
	require.NotEqual(t, fmt.Sprintf("172.30.%d.0/24", startA), infoA.SegmentCIDR)
	require.NotEqual(t, fmt.Sprintf("172.30.%d.0/24", startB), infoB.SegmentCIDR)
	require.NotEqual(t, infoA.Name, infoB.Name)

	// Idempotent re-allocation returns identical info for both engagements.
	infoA2, err := m.EnsureEngagementL3Network(context.Background(), engA)
	require.NoError(t, err)
	require.Equal(t, infoA, infoA2)

	listed, err := m.ListL3Networks(context.Background())
	require.NoError(t, err)
	require.Len(t, listed, 2)
	byEngagement := map[string]L3NetworkInfo{}
	for _, info := range listed {
		byEngagement[info.EngagementID] = info
	}
	require.Equal(t, infoA.SegmentCIDR, byEngagement[engA].SegmentCIDR)
	require.Equal(t, infoB.SegmentCIDR, byEngagement[engB].SegmentCIDR)
}

type m6FakeStats struct {
	mu       sync.Mutex
	counters []rtnet.CounterStat
}

func (f *m6FakeStats) ReadCounters(context.Context) ([]rtnet.CounterStat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rtnet.CounterStat(nil), f.counters...), nil
}

// TestM6IntegrationRTNetAdminHandlerClientRoundTrip pushes a policy through the
// real admin handler and reads it back with the shared AdminClient, including
// counter-derived audit entries.
func TestM6IntegrationRTNetAdminHandlerClientRoundTrip(t *testing.T) {
	var mu sync.Mutex
	current := rtnet.PolicySnapshot{Version: 0, Engagements: map[string]rtnet.EngagementNetPolicy{}}
	snapshot := func() rtnet.PolicySnapshot {
		mu.Lock()
		defer mu.Unlock()
		return current
	}
	stats := &m6FakeStats{}
	handler := rtnet.NewAdminHandler("rtnet-admin-token", snapshot, func(s rtnet.PolicySnapshot) error {
		if err := rtnet.ValidateSnapshot(s); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		current = s
		return nil
	}, rtnet.AdminOptions{Stats: stats, Now: func() time.Time { return time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) }})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	client := rtnet.NewAdminClient(ts.URL, "rtnet-admin-token", ts.Client())
	ctx := context.Background()
	require.NoError(t, client.Health(ctx))

	policy := rtnet.EngagementNetPolicy{
		SegmentName: "rt-l3-eng-1",
		SegmentID:   "eng-1",
		SegmentCIDR: "172.30.1.0/24",
		Allow:       []rtnet.AllowRule{{IP: "172.31.240.10", Port: "3000", Protocol: "tcp"}},
		Rate: rtnet.RatePolicy{
			PacketsPerSecond: 100, PacketBurst: 200,
			ConnectionsPerMinute: 60, ConnectionBurst: 10,
			MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
		},
	}
	version, err := client.PushPolicy(ctx, rtnet.PolicySnapshot{Version: 7, Engagements: map[string]rtnet.EngagementNetPolicy{"eng-1": policy}})
	require.NoError(t, err)
	require.Equal(t, int64(7), version)
	require.Equal(t, int64(7), snapshot().Version)

	// Stale version is rejected by the handler.
	_, err = client.PushPolicy(ctx, rtnet.PolicySnapshot{Version: 7, Engagements: map[string]rtnet.EngagementNetPolicy{"eng-1": policy}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "409")

	// Feed a real counter name so /admin/audit derives a delta entry.
	catalog, err := rtnet.BuildCounterCatalog(snapshot())
	require.NoError(t, err)
	var allowCounter string
	for name, meta := range catalog {
		if meta.Action == "allow" {
			allowCounter = name
			break
		}
	}
	require.NotEmpty(t, allowCounter)
	stats.counters = []rtnet.CounterStat{{Name: allowCounter, Packets: 5, Bytes: 500}}

	entries, next, err := client.AuditSince(ctx, 0)
	require.NoError(t, err)
	require.Greater(t, next, int64(0))
	require.NotEmpty(t, entries)
	require.Equal(t, "eng-1", entries[0].EngagementID)
	require.Equal(t, int64(5), entries[0].Packets)

	// Cursor advanced: no duplicate entries for the same since value.
	entries2, _, err := client.AuditSince(ctx, next)
	require.NoError(t, err)
	require.Empty(t, entries2)

	// Wrong token fails closed on every endpoint.
	bad := rtnet.NewAdminClient(ts.URL, "wrong-token", ts.Client())
	require.Error(t, bad.Health(ctx))
	_, err = bad.PushPolicy(ctx, rtnet.PolicySnapshot{Version: 8, Engagements: map[string]rtnet.EngagementNetPolicy{"eng-1": policy}})
	require.Error(t, err)
	_, _, err = bad.AuditSince(ctx, 0)
	require.Error(t, err)
}

// TestM6IntegrationRTGuardSnapshot pushes a scoped proxy snapshot through the
// real rtguard admin handler and reads it back with its AdminClient.
func TestM6IntegrationRTGuardSnapshot(t *testing.T) {
	fixed := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	server := rtguard.New(rtguard.Config{AdminToken: "guard-admin-token", Now: func() time.Time { return fixed }})
	ts := httptest.NewServer(server.AdminHandler())
	t.Cleanup(ts.Close)

	client := rtguard.NewAdminClient(ts.URL, "guard-admin-token", ts.Client())
	ctx := context.Background()
	require.NoError(t, client.Health(ctx))

	snapshot := rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng-guard": {
				ScopeRules:  []rtguard.ScopeRule{{Type: "domain", Value: "example.com", Ports: "443"}},
				ProxySecret: "proxy-secret-eng-guard",
				RateSettings: ratelimit.Settings{
					DefaultRequestsPerMinute: 10, DefaultBurst: 2, DefaultMaxConcurrent: 1,
					DefaultDNSQueriesPerMinute: 5, DefaultMaxRequestsPerRunPerDomain: 20,
				},
				RateRules: []ratelimit.Rule{{
					Pattern: "example.com", RequestsPerMinute: 5, Burst: 1,
					MaxConcurrent: 1, DNSQueriesPerMinute: 2, MaxRequestsPerRunPerDomain: 10, Enabled: true,
				}},
			},
		},
	}
	version, err := client.PushPolicy(ctx, snapshot)
	require.NoError(t, err)
	require.Greater(t, version, int64(0))

	// Drive a denied request through the real proxy handler so AuditSince has
	// a real entry to return. The snapshot only permits example.com:443, so a
	// request to 127.0.0.1:1 is denied before any dial and audited against
	// eng-guard.
	proxySrv := httptest.NewServer(server.ProxyHandler())
	t.Cleanup(proxySrv.Close)
	proxyURL, err := url.Parse(proxySrv.URL)
	require.NoError(t, err)
	proxyURL.User = url.UserPassword("eng-guard", "proxy-secret-eng-guard")
	proxyClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := proxyClient.Get("http://127.0.0.1:1/out-of-scope")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	entries, next, err := client.AuditSince(ctx, 0)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	require.Greater(t, next, int64(0))
	var matched *rtguard.AuditEntry
	for i := range entries {
		if entries[i].EngagementID == "eng-guard" {
			matched = &entries[i]
			break
		}
	}
	require.NotNil(t, matched, "expected audit entry for eng-guard, got %+v", entries)
	require.Equal(t, "deny", matched.Action)
	require.Equal(t, "127.0.0.1", matched.Host)
	require.Equal(t, http.MethodGet, matched.Method)
	require.Equal(t, http.StatusForbidden, matched.Status)
	require.Equal(t, entries[len(entries)-1].Seq, next)

	entries2, next2, err := client.AuditSince(ctx, next)
	require.NoError(t, err)
	require.Empty(t, entries2)
	require.Equal(t, next, next2)

	bad := rtguard.NewAdminClient(ts.URL, "wrong-token", ts.Client())
	require.Error(t, bad.Health(ctx))
	_, err = bad.PushPolicy(ctx, snapshot)
	require.Error(t, err)
	_, _, err = bad.AuditSince(ctx, 0)
	require.Error(t, err)
}

// TestM6IntegrationAuditCursorPersistenceRestartConcurrent verifies the
// persistent per-engagement cursor contract: initial 0, monotonic advance,
// serialized concurrent drains, restart persistence and independent segments.
func TestM6IntegrationAuditCursorPersistenceRestartConcurrent(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cursor.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	now := time.Now().UTC()
	for _, id := range []string{"eng-a", "eng-b"} {
		require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
			ID: id, Name: id, Client: "Acme", ContractRef: "C", AuthorizedBy: "op",
			Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
			CreatedAt: now, UpdatedAt: now,
		}))
	}

	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(0), cursor, "initial cursor must be 0")

	ev := func(kind string) domain.Event {
		return domain.Event{
			Ts: now, Kind: kind, ActorType: domain.EventActorSystem,
			ActorID: "eng-a", PayloadJSON: `{"action":"allow"}`,
		}
	}
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", []domain.Event{ev("network_flow_allowed")}, 5))
	cursor, err = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(5), cursor)

	// A lower advertised sequence never regresses the persisted cursor.
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", nil, 3))
	cursor, _ = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.Equal(t, int64(5), cursor)

	// Concurrent drains serialize without losing events or regressing.
	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errCh <- st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", []domain.Event{ev("network_flow_allowed")}, int64(6+i))
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
	cursor, err = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(15), cursor)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Independent engagement cursor stays untouched.
	cursorB, err := st.GetRTNetAuditCursor(ctx, "eng-b")
	require.NoError(t, err)
	require.Equal(t, int64(0), cursorB)
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-b", []domain.Event{ev("network_flow_denied")}, 2))

	// Restart (close/reopen) preserves both cursors and the event chain.
	require.NoError(t, st.Close())
	st, err = store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	cursor, err = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(15), cursor)
	cursorB, err = st.GetRTNetAuditCursor(ctx, "eng-b")
	require.NoError(t, err)
	require.Equal(t, int64(2), cursorB)
	require.NoError(t, st.VerifyEventChain(ctx))
}

// TestM6IntegrationNftSourceCIDRAndDNSCaps asserts the deterministic nftables
// fixture matches by source CIDR (never interface name), carries every packet/
// connection/concurrency counter limit, allows DNS and the admin port only on
// trusted input paths, and that the DNS token bucket enforces its caps.
func TestM6IntegrationNftSourceCIDRAndDNSCaps(t *testing.T) {
	rate := rtnet.RatePolicy{
		PacketsPerSecond: 100, PacketBurst: 200,
		ConnectionsPerMinute: 60, ConnectionBurst: 10,
		MaxConcurrent: 2, DNSQueriesPerMinute: 2, DNSBurst: 1,
	}
	snapshot := rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-1": {
				SegmentName: "rt-l3-eng-1",
				SegmentID:   "eng-1",
				SegmentCIDR: "172.30.1.0/24",
				Allow:       []rtnet.AllowRule{{IP: "172.31.240.10", Port: "3000", Protocol: "tcp"}},
				DNSAllow:    []string{"allowed.example"},
				Rate:        rate,
			},
		},
	}
	script, err := rtnet.GenerateNftablesWithOptions(snapshot, rtnet.NftablesOptions{AdminPort: 18081, EgressInterface: "eth0"})
	require.NoError(t, err)
	for _, want := range []string{
		"ip saddr 172.30.1.0/24",
		"172.31.240.10",
		"dport 3000",
		"limit rate over 100/second burst 200 packets",
		"ct state new limit rate over 60/minute burst 10 packets",
		"ct state new ct count over 2",
		"udp dport 53",
		"tcp dport 53",
		"tcp dport 18081",
		"policy drop",
		"masquerade",
	} {
		require.Contains(t, script, want)
	}
	require.NotContains(t, script, `iifname "rt-l3`, "L3 rules must match source CIDR, not container interface names")

	// DNS rate cap: burst 1 at 2/minute means the third identical query within
	// the same clock instant is rate limited before forwarding.
	fixed := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	resolver := &m6FakeResolver{ips: map[string][]net.IPAddr{"allowed.example": {{IP: net.ParseIP("172.31.240.10")}}}}
	dns := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return snapshot }, resolver, func() time.Time { return fixed })
	query := m6BuildDNSQuery(0x1234, "allowed.example", 1)
	var rcodes []int
	for i := 0; i < 3; i++ {
		resp := dns.Exchange(context.Background(), netip.MustParseAddr("172.30.1.10"), "udp", query)
		require.NotEmpty(t, resp)
		rcodes = append(rcodes, int(resp[3]&0x0f))
	}
	require.Equal(t, 0, rcodes[0], "first query should be answered")
	require.Contains(t, rcodes, 5, "excess DNS queries must be REFUSED by the rate cap")
}

type m6FakeResolver struct {
	ips map[string][]net.IPAddr
}

func (f *m6FakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f.ips[host]
	if !ok {
		return nil, fmt.Errorf("no such host %q", host)
	}
	return ips, nil
}

func m6BuildDNSQuery(id uint16, name string, qtype uint16) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:], id)
	binary.BigEndian.PutUint16(buf[2:], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(buf[4:], 1)
	for _, label := range strings.Split(name, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	q := make([]byte, 4)
	binary.BigEndian.PutUint16(q[0:], qtype)
	binary.BigEndian.PutUint16(q[2:], 1)
	return append(buf, q...)
}

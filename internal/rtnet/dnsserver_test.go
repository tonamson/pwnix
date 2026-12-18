package rtnet_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/rtnet"
)

type fakeResolver struct {
	mu    sync.Mutex
	ips   map[string][]net.IPAddr
	errs  map[string]error
	calls []string
}

func (r *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	if err, ok := r.errs[host]; ok && err != nil {
		return nil, err
	}
	out := append([]net.IPAddr(nil), r.ips[host]...)
	return out, nil
}

func dnsSnapshot() rtnet.PolicySnapshot {
	return rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-1": {
				SegmentName: "rt-l3-eng1",
				SegmentID:   "seg-1",
				SegmentCIDR: "10.99.0.0/24",
				Allow: []rtnet.AllowRule{
					{IP: "198.51.100.10", Port: "any", Protocol: "tcp"},
					{CIDR: "198.51.100.0/24", Port: "443", Protocol: "tcp"},
					{CIDR: "2001:db8::/32", Port: "443", Protocol: "tcp"},
					{IP: "10.20.0.10", Port: "8080", Protocol: "tcp"},
				},
				Exclude:  []string{"198.51.100.20"},
				DNSAllow: []string{"example.com", "*.onlysub.example"},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond:     100,
					PacketBurst:          200,
					ConnectionsPerMinute: 60,
					ConnectionBurst:      10,
					MaxConcurrent:        2,
					DNSQueriesPerMinute:  600,
					DNSBurst:             100,
				},
			},
		},
	}
}

func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(out[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	out = append(out, tail[:]...)
	return out
}

type parsedResponse struct {
	id      uint16
	rcode   int
	ancount int
	ips     []netip.Addr
}

func parseDNSResponse(t *testing.T, msg []byte) parsedResponse {
	t.Helper()
	require.GreaterOrEqual(t, len(msg), 12)
	resp := parsedResponse{
		id:      binary.BigEndian.Uint16(msg[0:2]),
		rcode:   int(binary.BigEndian.Uint16(msg[2:4]) & 0xf),
		ancount: int(binary.BigEndian.Uint16(msg[6:8])),
	}
	require.NotZero(t, binary.BigEndian.Uint16(msg[2:4])&0x8000, "QR bit must be set")
	offset := 12
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	for i := 0; i < qdcount; i++ {
		for {
			require.Less(t, offset, len(msg))
			l := int(msg[offset])
			offset++
			if l == 0 {
				break
			}
			offset += l
		}
		offset += 4
	}
	for i := 0; i < resp.ancount; i++ {
		if offset+2 <= len(msg) && msg[offset]&0xc0 == 0xc0 {
			offset += 2
		} else {
			for {
				l := int(msg[offset])
				offset++
				if l == 0 {
					break
				}
				offset += l
			}
		}
		require.LessOrEqual(t, offset+10, len(msg))
		qtype := binary.BigEndian.Uint16(msg[offset : offset+2])
		rdlen := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		offset += 10
		require.LessOrEqual(t, offset+rdlen, len(msg))
		switch qtype {
		case 1:
			require.Equal(t, 4, rdlen)
			addr, ok := netip.AddrFromSlice(msg[offset : offset+rdlen])
			require.True(t, ok)
			resp.ips = append(resp.ips, addr.Unmap())
		case 28:
			require.Equal(t, 16, rdlen)
			addr, ok := netip.AddrFromSlice(msg[offset : offset+rdlen])
			require.True(t, ok)
			resp.ips = append(resp.ips, addr.Unmap())
		}
		offset += rdlen
	}
	return resp
}

func newTestDNSServer(snapshot *rtnet.PolicySnapshot, resolver *fakeResolver, now func() time.Time) *rtnet.DNSServer {
	srv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return *snapshot }, resolver, now)
	return srv
}

func TestDNSBeforeSnapshotRefuses(t *testing.T) {
	var snap rtnet.PolicySnapshot
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{"example.com": {{IP: net.ParseIP("198.51.100.10")}}}}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	srv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return snap }, resolver, func() time.Time { return now })
	resp := parseDNSResponse(t, srv.Exchange(context.Background(), netip.MustParseAddr("10.99.0.5"), "udp", buildDNSQuery(7, "example.com", 1)))
	require.Equal(t, uint16(7), resp.id)
	require.Equal(t, 5, resp.rcode)
	entries, _ := srv.AuditSince(0)
	require.NotEmpty(t, entries)
	last := entries[len(entries)-1]
	require.Equal(t, "deny", last.Action)
	require.Equal(t, "no_policy_snapshot", last.Reason)
	require.Empty(t, resolver.calls)
}

func TestDNSValidatesNamesAndResolvedIPs(t *testing.T) {
	src := netip.MustParseAddr("10.99.0.5")
	newServer := func() (*rtnet.DNSServer, *fakeResolver, *rtnet.PolicySnapshot) {
		snap := dnsSnapshot()
		resolver := &fakeResolver{
			ips: map[string][]net.IPAddr{
				"api.example.com":      {{IP: net.ParseIP("198.51.100.10")}},
				"v6.example.com":       {{IP: net.ParseIP("2001:db8::1")}},
				"out.example.com":      {{IP: net.ParseIP("203.0.113.5")}},
				"excluded.example.com": {{IP: net.ParseIP("198.51.100.20")}},
				"private.example.com":  {{IP: net.ParseIP("10.0.0.5")}},
				"allowed.example.com":  {{IP: net.ParseIP("10.20.0.10")}},
				"meta.example.com":     {{IP: net.ParseIP("169.254.169.254")}},
				"loop.example.com":     {{IP: net.ParseIP("127.0.0.1")}},
				"mixed.example.com":    {{IP: net.ParseIP("203.0.113.5")}, {IP: net.ParseIP("198.51.100.10")}},
				"v6only.example.com":   {{IP: net.ParseIP("2001:db8::2")}},
				"evil.com":             {{IP: net.ParseIP("198.51.100.10")}},
				"err.example.com":      nil,
				"sub.onlysub.example":  {{IP: net.ParseIP("198.51.100.10")}},
				"onlysub.example":      {{IP: net.ParseIP("198.51.100.10")}},
			},
			errs: map[string]error{"err.example.com": errors.New("upstream timeout")},
		}
		srv := newTestDNSServer(&snap, resolver, func() time.Time {
			return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
		})
		return srv, resolver, &snap
	}

	t.Run("allowed A", func(t *testing.T) {
		srv, resolver, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(1, "api.example.com", 1)))
		require.Equal(t, 0, resp.rcode)
		require.Equal(t, 1, resp.ancount)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, resp.ips)
		require.Equal(t, []string{"api.example.com"}, resolver.calls)
		entries, _ := srv.AuditSince(0)
		last := entries[len(entries)-1]
		require.Equal(t, "allow", last.Action)
		require.Equal(t, "dns_resolved", last.Reason)
		require.Equal(t, "example.com", last.Rule)
		require.Equal(t, "eng-1", last.EngagementID)
		require.Equal(t, "rt-l3-eng1", last.Segment)
		require.Equal(t, "10.99.0.5", last.SrcIP)
		require.Equal(t, "198.51.100.10", last.DstIP)
		require.Equal(t, "udp", last.Protocol)
		require.Equal(t, "53", last.DstPort)
	})

	t.Run("allowed AAAA and wildcard suffix", func(t *testing.T) {
		srv, _, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "tcp", buildDNSQuery(2, "v6.example.com", 28)))
		require.Equal(t, 0, resp.rcode)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::1")}, resp.ips)
		resp = parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(3, "sub.onlysub.example", 1)))
		require.Equal(t, 0, resp.rcode)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, resp.ips)
		entries, _ := srv.AuditSince(0)
		require.Equal(t, "*.onlysub.example", entries[len(entries)-1].Rule)
	})

	t.Run("wildcard does not match apex", func(t *testing.T) {
		srv, resolver, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(4, "onlysub.example", 1)))
		require.Equal(t, 5, resp.rcode)
		require.Empty(t, resolver.calls)
	})

	t.Run("qname not allowed", func(t *testing.T) {
		srv, resolver, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(5, "evil.com", 1)))
		require.Equal(t, 5, resp.rcode)
		require.Empty(t, resolver.calls)
		entries, _ := srv.AuditSince(0)
		last := entries[len(entries)-1]
		require.Equal(t, "deny", last.Action)
		require.Equal(t, "dns_name_not_allowed", last.Reason)
		require.NotContains(t, last.Reason, "evil.com")
	})

	t.Run("out of scope resolved IP", func(t *testing.T) {
		srv, _, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(6, "out.example.com", 1)))
		require.Equal(t, 5, resp.rcode)
		entries, _ := srv.AuditSince(0)
		last := entries[len(entries)-1]
		require.Equal(t, "deny", last.Action)
		require.Equal(t, "dns_resolved_ip_not_allowed", last.Reason)
		require.Equal(t, "203.0.113.5", last.DstIP)
	})

	t.Run("excluded IP wins", func(t *testing.T) {
		srv, _, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(7, "excluded.example.com", 1)))
		require.Equal(t, 5, resp.rcode)
		entries, _ := srv.AuditSince(0)
		last := entries[len(entries)-1]
		require.Equal(t, "deny", last.Action)
		require.Equal(t, "dns_resolved_ip_excluded", last.Reason)
		require.Contains(t, last.Rule, "198.51.100.20")
	})

	t.Run("private metadata loopback denied unless explicitly allowed", func(t *testing.T) {
		srv, _, _ := newServer()
		for _, host := range []string{"private.example.com", "meta.example.com", "loop.example.com"} {
			resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(8, host, 1)))
			require.Equal(t, 5, resp.rcode, host)
		}
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(9, "allowed.example.com", 1)))
		require.Equal(t, 0, resp.rcode)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("10.20.0.10")}, resp.ips)
	})

	t.Run("mixed answers filtered to permitted", func(t *testing.T) {
		srv, _, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(10, "mixed.example.com", 1)))
		require.Equal(t, 0, resp.rcode)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, resp.ips)
	})

	t.Run("mixed all denied refuses", func(t *testing.T) {
		snap := dnsSnapshot()
		resolver := &fakeResolver{ips: map[string][]net.IPAddr{
			"mixed.example.com": {{IP: net.ParseIP("203.0.113.5")}, {IP: net.ParseIP("169.254.169.254")}},
		}}
		srv := newTestDNSServer(&snap, resolver, nil)
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(11, "mixed.example.com", 1)))
		require.Equal(t, 5, resp.rcode)
	})

	t.Run("family mismatch empty noerror", func(t *testing.T) {
		srv, _, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(12, "v6only.example.com", 1)))
		require.Equal(t, 0, resp.rcode)
		require.Equal(t, 0, resp.ancount)
	})

	t.Run("resolver failure servfail", func(t *testing.T) {
		srv, _, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(13, "err.example.com", 1)))
		require.Equal(t, 2, resp.rcode)
		entries, _ := srv.AuditSince(0)
		last := entries[len(entries)-1]
		require.Equal(t, "deny", last.Action)
		require.Equal(t, "dns_resolution_failed", last.Reason)
	})

	t.Run("unsupported qtype refused", func(t *testing.T) {
		srv, resolver, _ := newServer()
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(14, "api.example.com", 15)))
		require.Equal(t, 5, resp.rcode)
		require.Empty(t, resolver.calls)
	})

	t.Run("single engagement loopback fallback", func(t *testing.T) {
		snap := dnsSnapshot()
		resolver := &fakeResolver{ips: map[string][]net.IPAddr{"api.example.com": {{IP: net.ParseIP("198.51.100.10")}}}}
		srv := newTestDNSServer(&snap, resolver, nil)
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), netip.MustParseAddr("127.0.0.1"), "udp", buildDNSQuery(15, "api.example.com", 1)))
		require.Equal(t, 0, resp.rcode)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, resp.ips)
	})

	t.Run("multiple engagements require matching source", func(t *testing.T) {
		snap := dnsSnapshot()
		eng2 := snap.Engagements["eng-1"]
		eng2.SegmentName = "rt-l3-eng2"
		eng2.SegmentCIDR = "10.98.0.0/24"
		snap.Engagements["eng-2"] = eng2
		resolver := &fakeResolver{ips: map[string][]net.IPAddr{"api.example.com": {{IP: net.ParseIP("198.51.100.10")}}}}
		srv := newTestDNSServer(&snap, resolver, nil)
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), netip.MustParseAddr("192.0.2.9"), "udp", buildDNSQuery(16, "api.example.com", 1)))
		require.Equal(t, 5, resp.rcode)
		entries, _ := srv.AuditSince(0)
		require.Equal(t, "source_not_in_segment", entries[len(entries)-1].Reason)
		resp = parseDNSResponse(t, srv.Exchange(context.Background(), netip.MustParseAddr("10.98.0.7"), "udp", buildDNSQuery(17, "api.example.com", 1)))
		require.Equal(t, 0, resp.rcode)
	})
}

func TestDNSRateLimitPerEngagement(t *testing.T) {
	snap := dnsSnapshot()
	rate := snap.Engagements["eng-1"].Rate
	rate.DNSQueriesPerMinute = 60
	rate.DNSBurst = 2
	snap.Engagements["eng-1"] = func() rtnet.EngagementNetPolicy {
		p := snap.Engagements["eng-1"]
		p.Rate = rate
		return p
	}()
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{
		"api.example.com": {{IP: net.ParseIP("198.51.100.10")}},
	}}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	srv := newTestDNSServer(&snap, resolver, func() time.Time { return now })
	src := netip.MustParseAddr("10.99.0.5")

	for i := 0; i < 2; i++ {
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(uint16(20+i), "api.example.com", 1)))
		require.Equal(t, 0, resp.rcode)
	}
	resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(22, "api.example.com", 1)))
	require.Equal(t, 5, resp.rcode)
	entries, _ := srv.AuditSince(0)
	last := entries[len(entries)-1]
	require.Equal(t, "rate_limited", last.Action)
	require.Equal(t, "dns_rate_limited", last.Reason)
	require.Equal(t, "eng-1", last.EngagementID)

	// 60/minute refills one token per second.
	now = now.Add(time.Second)
	resp = parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(23, "api.example.com", 1)))
	require.Equal(t, 0, resp.rcode)
}

func TestDNSMalformedAndOversizeBounded(t *testing.T) {
	snap := dnsSnapshot()
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{"api.example.com": {{IP: net.ParseIP("198.51.100.10")}}}}
	srv := newTestDNSServer(&snap, resolver, nil)
	src := netip.MustParseAddr("10.99.0.5")

	malformed := [][]byte{
		{},
		{0x12},
		append(buildDNSQuery(30, "api.example.com", 1)[:5], make([]byte, 4)...),
		func() []byte {
			q := buildDNSQuery(31, "api.example.com", 1)
			q[12] = 0xc0 // compression pointer in question
			return q
		}(),
		append(buildDNSQuery(32, "api.example.com", 1), make([]byte, 600)...),
	}
	for _, q := range malformed {
		respBytes := srv.Exchange(context.Background(), src, "udp", q)
		resp := parseDNSResponse(t, respBytes)
		require.Equal(t, 1, resp.rcode)
		require.Equal(t, 0, resp.ancount)
	}
	// Oversize over TCP limit.
	resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "tcp", make([]byte, 4097)))
	require.Equal(t, 1, resp.rcode)

	// Unsupported opcode rejected without panic.
	opcode := buildDNSQuery(33, "api.example.com", 1)
	binary.BigEndian.PutUint16(opcode[2:4], 1<<11)
	resp = parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", opcode))
	require.NotEqual(t, 0, resp.rcode)

	entries, _ := srv.AuditSince(0)
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		require.Equal(t, "deny", entry.Action)
		require.NotContains(t, entry.Reason, "api.example.com")
	}
	// Server still answers valid queries after malformed traffic.
	resp = parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(34, "api.example.com", 1)))
	require.Equal(t, 0, resp.rcode)
}

func TestDNSLoopbackUDPAndTCP(t *testing.T) {
	snap := dnsSnapshot()
	policy := snap.Engagements["eng-1"]
	policy.SegmentCIDR = "127.0.0.0/8"
	snap.Engagements["eng-1"] = policy
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{
		"api.example.com": {{IP: net.ParseIP("198.51.100.10")}},
	}}
	srv := newTestDNSServer(&snap, resolver, nil)

	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, packetConn, listener) }()
	var waitOnce sync.Once
	var waitErr error
	wait := func() error {
		waitOnce.Do(func() {
			cancel()
			waitErr = <-done
		})
		return waitErr
	}
	t.Cleanup(func() { _ = wait() })

	query := buildDNSQuery(40, "api.example.com", 1)

	// UDP
	udpConn, err := net.DialTimeout("udp", packetConn.LocalAddr().String(), time.Second)
	require.NoError(t, err)
	defer udpConn.Close()
	_, err = udpConn.Write(query)
	require.NoError(t, err)
	require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 512)
	n, err := udpConn.Read(buf)
	require.NoError(t, err)
	resp := parseDNSResponse(t, buf[:n])
	require.Equal(t, 0, resp.rcode)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, resp.ips)

	// TCP
	tcpConn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer tcpConn.Close()
	require.NoError(t, tcpConn.SetDeadline(time.Now().Add(2*time.Second)))
	lengthPrefix := []byte{byte(len(query) >> 8), byte(len(query))}
	_, err = tcpConn.Write(append(lengthPrefix, query...))
	require.NoError(t, err)
	var lenBuf [2]byte
	_, err = io.ReadFull(tcpConn, lenBuf[:])
	require.NoError(t, err)
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	respBuf := make([]byte, respLen)
	_, err = io.ReadFull(tcpConn, respBuf)
	require.NoError(t, err)
	resp = parseDNSResponse(t, respBuf)
	require.Equal(t, 0, resp.rcode)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, resp.ips)

	require.NoError(t, wait())
}

func TestDNSSharesAuditRingWithAdmin(t *testing.T) {
	snap := dnsSnapshot()
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{
		"api.example.com": {{IP: net.ParseIP("198.51.100.10")}},
	}}
	ring := rtnet.NewAuditRing(20)
	handler := rtnet.NewAdminHandler(testAdminToken, func() rtnet.PolicySnapshot { return snap }, nil, rtnet.AdminOptions{
		Now:   func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) },
		Audit: ring,
	})
	admin := httptest.NewServer(handler)
	t.Cleanup(admin.Close)

	srv := newTestDNSServer(&snap, resolver, func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) })
	srv.SetAuditRing(ring)
	resp := parseDNSResponse(t, srv.Exchange(context.Background(), netip.MustParseAddr("10.99.0.5"), "udp", buildDNSQuery(50, "api.example.com", 1)))
	require.Equal(t, 0, resp.rcode)

	status, body := adminRequest(t, http.MethodGet, admin.URL+"/admin/audit?since=0", testAdminToken, nil)
	require.Equal(t, http.StatusOK, status, string(body))
	var out struct {
		Entries []rtnet.AuditEntry `json:"entries"`
		NextSeq int64              `json:"next_seq"`
	}
	require.NoError(t, json.Unmarshal(body, &out))
	require.Len(t, out.Entries, 1)
	require.Equal(t, int64(1), out.Entries[0].Seq)
	require.Equal(t, "allow", out.Entries[0].Action)
	require.Equal(t, "dns_resolved", out.Entries[0].Reason)
	require.Equal(t, int64(1), out.NextSeq)
}

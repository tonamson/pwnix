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
	"strconv"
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

func (r *fakeResolver) set(host string, ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	addrs := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, net.IPAddr{IP: net.ParseIP(ip)})
	}
	if r.ips == nil {
		r.ips = make(map[string][]net.IPAddr)
	}
	r.ips[host] = addrs
}

func (r *fakeResolver) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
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
	tc      bool
	ancount int
	ips     []netip.Addr
}

func parseDNSResponse(t *testing.T, msg []byte) parsedResponse {
	t.Helper()
	require.GreaterOrEqual(t, len(msg), 12)
	flags := binary.BigEndian.Uint16(msg[2:4])
	resp := parsedResponse{
		id:      binary.BigEndian.Uint16(msg[0:2]),
		rcode:   int(flags & 0xf),
		tc:      flags&0x0200 != 0,
		ancount: int(binary.BigEndian.Uint16(msg[6:8])),
	}
	require.NotZero(t, flags&0x8000, "QR bit must be set")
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

func TestDNSRebindingRejectedOnSecondQuery(t *testing.T) {
	snap := dnsSnapshot()
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{
		"api.example.com": {{IP: net.ParseIP("198.51.100.10")}},
	}}
	srv := newTestDNSServer(&snap, resolver, nil)
	src := netip.MustParseAddr("10.99.0.5")

	first := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(60, "api.example.com", 1)))
	require.Equal(t, 0, first.rcode)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, first.ips)

	// Same name now resolves to a private and then out-of-scope address; the
	// resolver is consulted per query and the second answer is rejected.
	resolver.set("api.example.com", "10.0.0.5")
	second := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(61, "api.example.com", 1)))
	require.Equal(t, 5, second.rcode)
	require.Empty(t, second.ips)

	resolver.set("api.example.com", "203.0.113.5")
	third := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(62, "api.example.com", 1)))
	require.Equal(t, 5, third.rcode)
	require.Empty(t, third.ips)
	require.Equal(t, 3, resolver.callCount())
}

func TestDNSExplicitAllowPermitsPrivateMetadata(t *testing.T) {
	snap := dnsSnapshot()
	policy := snap.Engagements["eng-1"]
	policy.Allow = append(policy.Allow, rtnet.AllowRule{IP: "169.254.169.254", Port: "80", Protocol: "tcp"})
	snap.Engagements["eng-1"] = policy
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{
		"meta.example.com": {{IP: net.ParseIP("169.254.169.254")}},
	}}
	srv := newTestDNSServer(&snap, resolver, nil)
	resp := parseDNSResponse(t, srv.Exchange(context.Background(), netip.MustParseAddr("10.99.0.5"), "udp", buildDNSQuery(63, "meta.example.com", 1)))
	require.Equal(t, 0, resp.rcode)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("169.254.169.254")}, resp.ips)
}

func TestDNSUDPResponseTruncatedAndTCPFull(t *testing.T) {
	snap := dnsSnapshot()
	resolver := &fakeResolver{}
	longName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 30) + ".example.com"
	ips := make([]string, 0, 16)
	for i := 1; i <= 16; i++ {
		ips = append(ips, "2001:db8::"+strconv.Itoa(i))
	}
	resolver.set(longName, ips...)
	srv := newTestDNSServer(&snap, resolver, nil)
	src := netip.MustParseAddr("10.99.0.5")
	query := buildDNSQuery(70, longName, 28)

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
}

func TestDNSDeniedNameFloodRateLimited(t *testing.T) {
	snap := dnsSnapshot()
	policy := snap.Engagements["eng-1"]
	policy.Rate.DNSQueriesPerMinute = 60
	policy.Rate.DNSBurst = 2
	snap.Engagements["eng-1"] = policy
	resolver := &fakeResolver{}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ring := rtnet.NewAuditRing(5)
	ring.Append(rtnet.AuditEntry{Action: "seed", Reason: "seed"})
	srv := newTestDNSServer(&snap, resolver, func() time.Time { return now })
	srv.SetAuditRing(ring)
	src := netip.MustParseAddr("10.99.0.5")

	for i := 0; i < 20; i++ {
		resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", buildDNSQuery(uint16(100+i), "evil.com", 1)))
		require.Equal(t, 5, resp.rcode, i)
	}
	require.Zero(t, resolver.callCount())
	entries, _ := srv.AuditSince(0)
	require.LessOrEqual(t, len(entries), 5)
	require.Equal(t, "seed", entries[0].Action, "flood must not evict the shared audit ring")
	hasRateLimited := false
	hasNameDenied := false
	for _, entry := range entries {
		if entry.Action == "rate_limited" && entry.Reason == "dns_rate_limited" {
			hasRateLimited = true
		}
		if entry.Action == "deny" && entry.Reason == "dns_name_not_allowed" {
			hasNameDenied = true
		}
	}
	require.True(t, hasRateLimited)
	require.True(t, hasNameDenied)
}

func TestDNSRateLimitIsolatedPerEngagement(t *testing.T) {
	snap := dnsSnapshot()
	eng1 := snap.Engagements["eng-1"]
	eng1.Rate.DNSQueriesPerMinute = 60
	eng1.Rate.DNSBurst = 1
	snap.Engagements["eng-1"] = eng1
	eng2 := eng1
	eng2.SegmentName = "rt-l3-eng2"
	eng2.SegmentID = "seg-2"
	eng2.SegmentCIDR = "10.98.0.0/24"
	snap.Engagements["eng-2"] = eng2
	resolver := &fakeResolver{ips: map[string][]net.IPAddr{
		"api.example.com": {{IP: net.ParseIP("198.51.100.10")}},
	}}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	srv := newTestDNSServer(&snap, resolver, func() time.Time { return now })

	src1 := netip.MustParseAddr("10.99.0.5")
	src2 := netip.MustParseAddr("10.98.0.7")
	require.Equal(t, 0, parseDNSResponse(t, srv.Exchange(context.Background(), src1, "udp", buildDNSQuery(80, "api.example.com", 1))).rcode)
	require.Equal(t, 5, parseDNSResponse(t, srv.Exchange(context.Background(), src1, "udp", buildDNSQuery(81, "api.example.com", 1))).rcode)
	resp2 := parseDNSResponse(t, srv.Exchange(context.Background(), src2, "udp", buildDNSQuery(82, "api.example.com", 1)))
	require.Equal(t, 0, resp2.rcode)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")}, resp2.ips)
}

func TestDNSMalformedAndPreSnapshotBounded(t *testing.T) {
	t.Run("pre-snapshot", func(t *testing.T) {
		resolver := &fakeResolver{}
		ring := rtnet.NewAuditRing(4)
		now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
		srv := rtnet.NewDNSServer(func() rtnet.PolicySnapshot { return rtnet.PolicySnapshot{} }, resolver, func() time.Time { return now })
		srv.SetAuditRing(ring)
		src := netip.MustParseAddr("10.99.0.5")
		for i := 0; i < 20; i++ {
			_ = srv.Exchange(context.Background(), src, "udp", buildDNSQuery(uint16(200+i), "example.com", 1))
		}
		entries, _ := srv.AuditSince(0)
		require.LessOrEqual(t, len(entries), 4, "audit ring must stay bounded")
		foundRateLimited := false
		for _, entry := range entries {
			if entry.Action == "rate_limited" && entry.Reason == "dns_rate_limited" {
				foundRateLimited = true
			}
		}
		require.True(t, foundRateLimited)
		require.Zero(t, resolver.callCount())
	})

	t.Run("malformed", func(t *testing.T) {
		snap := dnsSnapshot()
		policy := snap.Engagements["eng-1"]
		policy.Rate.DNSQueriesPerMinute = 60
		policy.Rate.DNSBurst = 2
		snap.Engagements["eng-1"] = policy
		resolver := &fakeResolver{}
		ring := rtnet.NewAuditRing(3)
		now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
		srv := newTestDNSServer(&snap, resolver, func() time.Time { return now })
		srv.SetAuditRing(ring)
		src := netip.MustParseAddr("10.99.0.5")
		bad := buildDNSQuery(300, "api.example.com", 1)
		binary.BigEndian.PutUint16(bad[4:6], 0) // invalid qdcount
		for i := 0; i < 20; i++ {
			resp := parseDNSResponse(t, srv.Exchange(context.Background(), src, "udp", bad))
			require.Equal(t, 1, resp.rcode)
		}
		entries, _ := srv.AuditSince(0)
		require.LessOrEqual(t, len(entries), 3)
		foundRateLimited := false
		for _, entry := range entries {
			if entry.Action == "rate_limited" && entry.Reason == "dns_rate_limited" {
				foundRateLimited = true
			}
		}
		require.True(t, foundRateLimited)
		require.Zero(t, resolver.callCount())
	})
}

func TestDNSServeShutdownWithOpenTCPConnection(t *testing.T) {
	snap := dnsSnapshot()
	resolver := &fakeResolver{}
	srv := newTestDNSServer(&snap, resolver, nil)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, nil, listener) }()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	// Send a partial length prefix so the handler blocks waiting for input.
	_, err = conn.Write([]byte{0x00})
	require.NoError(t, err)
	time.Sleep(25 * time.Millisecond)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("DNS Serve did not return promptly with an open TCP connection")
	}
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

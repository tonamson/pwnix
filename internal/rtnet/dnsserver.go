package rtnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	dnsUDPMaxQueryBytes    = 512
	dnsUDPMaxResponseBytes = 512
	dnsTCPMaxMessageBytes  = 4096
	dnsTimeout             = 3 * time.Second
	dnsTCPReadTimeout      = 5 * time.Second
	dnsMaxTCPQueries       = 16
	dnsMaxTCPConcurrent    = 16
	dnsMaxUDPConcurrent    = 64
	dnsMaxPrePolicyBuckets = 256
	dnsMaxAnswers          = 16
	dnsAnswerTTL           = 30
	dnsTCPFlag             = 0x0200

	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsClassIN   = 1
	dnsRcodeOK   = 0
	dnsRcodeFmt  = 1
	dnsRcodeFail = 2
	dnsRcodeRef  = 5
)

// Resolver resolves a hostname to candidate IP addresses.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type dnsBucket struct {
	tokens       float64
	last         time.Time
	rate         int
	burst        int
	limitAudited bool
}

// DNSServer is the rtnet DNS guard. It validates QNAMEs against DNSAllow and
// resolved addresses against Allow/Exclude rules, enforces a per-engagement
// token bucket, and records every decision in the shared audit ring.
type DNSServer struct {
	current  func() PolicySnapshot
	resolver Resolver
	now      func() time.Time

	mu      sync.Mutex
	buckets map[string]*dnsBucket
	preKeys map[string]struct{}

	auditMu sync.RWMutex
	audit   *AuditRing
}

// NewDNSServer constructs a DNS guard. A nil resolver defaults to
// net.DefaultResolver; a nil clock defaults to time.Now.
func NewDNSServer(current func() PolicySnapshot, resolver Resolver, now func() time.Time) *DNSServer {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if now == nil {
		now = time.Now
	}
	ring := NewAuditRing(defaultAuditLimit)
	ring.SetClock(now)
	return &DNSServer{
		current:  current,
		resolver: resolver,
		now:      now,
		buckets:  make(map[string]*dnsBucket),
		preKeys:  make(map[string]struct{}),
		audit:    ring,
	}
}

// SetAuditRing connects the DNS server to a shared audit ring (for example the
// one used by the admin handler). A nil ring is ignored.
func (s *DNSServer) SetAuditRing(ring *AuditRing) {
	if ring == nil {
		return
	}
	s.auditMu.Lock()
	s.audit = ring
	s.auditMu.Unlock()
}

// AuditRing returns the audit ring currently used by the DNS server.
func (s *DNSServer) AuditRing() *AuditRing {
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()
	return s.audit
}

// AuditSince returns audit entries with Seq > since from the DNS audit ring.
func (s *DNSServer) AuditSince(since int64) ([]AuditEntry, int64) {
	return s.AuditRing().Since(since)
}

func (s *DNSServer) appendAudit(entry AuditEntry) {
	ring := s.AuditRing()
	if entry.TsUTC == "" {
		entry.TsUTC = s.now().UTC().Format(auditTimestampLayout)
	}
	ring.Append(entry)
}

type dnsQuestion struct {
	id     uint16
	flags  uint16
	qname  string
	qtype  uint16
	qclass uint16
}

func parseDNSQuery(msg []byte) (dnsQuestion, error) {
	if len(msg) < 12 {
		return dnsQuestion{}, errors.New("short dns header")
	}
	q := dnsQuestion{
		id:    binary.BigEndian.Uint16(msg[0:2]),
		flags: binary.BigEndian.Uint16(msg[2:4]),
	}
	if q.flags&0x8000 != 0 {
		return q, errors.New("dns message is a response")
	}
	if opcode := (q.flags >> 11) & 0xf; opcode != 0 {
		return q, fmt.Errorf("unsupported opcode %d", opcode)
	}
	qdcount := binary.BigEndian.Uint16(msg[4:6])
	ancount := binary.BigEndian.Uint16(msg[6:8])
	nscount := binary.BigEndian.Uint16(msg[8:10])
	if qdcount != 1 || ancount != 0 || nscount != 0 {
		return q, errors.New("invalid section counts")
	}
	name, offset, err := parseDNSName(msg, 12)
	if err != nil {
		return q, err
	}
	if offset+4 > len(msg) {
		return q, errors.New("truncated question")
	}
	q.qname = name
	q.qtype = binary.BigEndian.Uint16(msg[offset : offset+2])
	q.qclass = binary.BigEndian.Uint16(msg[offset+2 : offset+4])
	return q, nil
}

func parseDNSName(msg []byte, offset int) (string, int, error) {
	labels := make([]string, 0, 4)
	total := 0
	for {
		if offset >= len(msg) {
			return "", 0, errors.New("truncated name")
		}
		length := int(msg[offset])
		offset++
		if length == 0 {
			break
		}
		if length&0xc0 != 0 {
			return "", 0, errors.New("compression pointer not allowed in question")
		}
		if length > 63 {
			return "", 0, errors.New("label too long")
		}
		if offset+length > len(msg) {
			return "", 0, errors.New("truncated label")
		}
		label := msg[offset : offset+length]
		offset += length
		total += length + 1
		if total > 255 {
			return "", 0, errors.New("name too long")
		}
		for _, c := range label {
			if c == 0 || c < 0x21 || c > 0x7e || c == '.' {
				return "", 0, errors.New("invalid label byte")
			}
		}
		labels = append(labels, strings.ToLower(string(label)))
	}
	if len(labels) == 0 {
		return "", 0, errors.New("empty name")
	}
	return strings.Join(labels, "."), offset, nil
}

func writeDNSName(buf *[]byte, name string) error {
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("invalid label length")
		}
		*buf = append(*buf, byte(len(label)))
		*buf = append(*buf, label...)
	}
	*buf = append(*buf, 0)
	return nil
}

func encodeDNSResponse(id uint16, queryFlags uint16, q *dnsQuestion, qtype uint16, answers []netip.Addr, rcode int, maxBytes int) []byte {
	out := make([]byte, 0, 64+len(answers)*28)
	var header [12]byte
	binary.BigEndian.PutUint16(header[0:2], id)
	flags := uint16(0x8000 | 0x0080) // QR + RA
	flags |= queryFlags & 0x0100     // echo RD
	flags |= uint16(rcode) & 0xf
	binary.BigEndian.PutUint16(header[2:4], flags)
	qdcount := uint16(0)
	if q != nil {
		qdcount = 1
	}
	binary.BigEndian.PutUint16(header[4:6], qdcount)
	out = append(out, header[:]...)
	if q != nil {
		_ = writeDNSName(&out, q.qname)
		var tail [4]byte
		binary.BigEndian.PutUint16(tail[0:2], q.qtype)
		binary.BigEndian.PutUint16(tail[2:4], q.qclass)
		out = append(out, tail[:]...)
	}
	appended := 0
	truncated := false
	for _, addr := range answers {
		recordSize := 16 // A: 2-byte name pointer + 10-byte RR header + 4-byte address
		if qtype == dnsTypeAAAA {
			recordSize = 28 // AAAA: 2 + 10 + 16
		}
		if maxBytes > 0 && len(out)+recordSize > maxBytes {
			truncated = true
			break
		}
		out = append(out, 0xc0, 0x0c) // pointer to question name
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], qtype)
		binary.BigEndian.PutUint16(rr[2:4], dnsClassIN)
		binary.BigEndian.PutUint32(rr[4:8], dnsAnswerTTL)
		if qtype == dnsTypeAAAA {
			binary.BigEndian.PutUint16(rr[8:10], 16)
			out = append(out, rr[:]...)
			a16 := addr.As16()
			out = append(out, a16[:]...)
		} else {
			binary.BigEndian.PutUint16(rr[8:10], 4)
			out = append(out, rr[:]...)
			a4 := addr.As4()
			out = append(out, a4[:]...)
		}
		appended++
	}
	binary.BigEndian.PutUint16(out[6:8], uint16(appended))
	if truncated {
		responseFlags := binary.BigEndian.Uint16(out[2:4]) | dnsTCPFlag
		binary.BigEndian.PutUint16(out[2:4], responseFlags)
	}
	return out
}

func responseID(msg []byte) uint16 {
	if len(msg) >= 2 {
		return binary.BigEndian.Uint16(msg[0:2])
	}
	return 0
}

func responseFlags(msg []byte) uint16 {
	if len(msg) >= 4 {
		return binary.BigEndian.Uint16(msg[2:4])
	}
	return 0
}

func (s *DNSServer) snapshot() PolicySnapshot {
	if s.current == nil {
		return PolicySnapshot{}
	}
	return s.current()
}

func findEngagementForSource(snapshot PolicySnapshot, src netip.Addr) (string, EngagementNetPolicy, bool) {
	ids := sortedEngagementIDs(snapshot)
	if src.IsValid() {
		src = src.Unmap()
		for _, id := range ids {
			policy := snapshot.Engagements[id]
			prefix, err := parseSegmentPrefix(policy.SegmentCIDR)
			if err != nil {
				continue
			}
			if prefix.Contains(src) {
				return id, policy, true
			}
		}
	}
	if len(ids) == 1 {
		id := ids[0]
		return id, snapshot.Engagements[id], true
	}
	return "", EngagementNetPolicy{}, false
}

func matchDNSAllow(entries []string, qname string) (string, bool) {
	best := ""
	bestLen := -1
	for _, raw := range entries {
		entry := strings.ToLower(raw)
		wildcard := false
		suffix := entry
		if strings.HasPrefix(entry, "*.") {
			wildcard = true
			suffix = strings.TrimPrefix(entry, "*.")
		}
		var matched bool
		if wildcard {
			matched = qname != suffix && strings.HasSuffix(qname, "."+suffix)
		} else {
			matched = qname == suffix || strings.HasSuffix(qname, "."+suffix)
		}
		if matched && len(suffix) > bestLen {
			best = entry
			bestLen = len(suffix)
		}
	}
	if bestLen < 0 {
		return "", false
	}
	return best, true
}

func (s *DNSServer) takeTokenLocked(key string, rate RatePolicy, now time.Time) (allowed, auditRateLimit bool) {
	queries, burst := rate.EffectiveDNSRate()
	bucket, ok := s.buckets[key]
	if !ok {
		bucket = &dnsBucket{tokens: float64(burst), last: now, rate: queries, burst: burst}
		s.buckets[key] = bucket
	} else {
		if bucket.rate != queries || bucket.burst != burst {
			if bucket.tokens > float64(burst) {
				bucket.tokens = float64(burst)
			}
			bucket.rate = queries
			bucket.burst = burst
		}
		elapsed := now.Sub(bucket.last)
		if elapsed > 0 {
			bucket.tokens += elapsed.Seconds() * float64(queries) / 60.0
			if bucket.tokens > float64(burst) {
				bucket.tokens = float64(burst)
			}
			bucket.last = now
		} else if now.Before(bucket.last) {
			bucket.last = now
		}
	}
	if bucket.tokens < 1 {
		if bucket.limitAudited {
			return false, false
		}
		bucket.limitAudited = true
		return false, true
	}
	bucket.tokens--
	bucket.limitAudited = false
	return true, false
}

func (s *DNSServer) takeToken(key string, rate RatePolicy) (bool, bool) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.takeTokenLocked(key, rate, now)
}

func (s *DNSServer) takePreToken(src netip.Addr) (bool, bool) {
	now := s.now()
	key := "pre:" + addrString(src)
	if key == "pre:" {
		key = "pre:unknown"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.buckets[key]; !exists {
		if len(s.preKeys) >= dnsMaxPrePolicyBuckets {
			key = "pre:overflow"
		} else {
			s.preKeys[key] = struct{}{}
		}
	}
	return s.takeTokenLocked(key, RatePolicy{}, now)
}

func buildPrefixSet(allow []AllowRule, excludes []string) (allowPrefixes []netip.Prefix, excludePrefixes []netip.Prefix, err error) {
	for _, rule := range allow {
		if rule.IP != "" {
			addr, parseErr := parseUnicastAddr(rule.IP)
			if parseErr != nil {
				return nil, nil, parseErr
			}
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			allowPrefixes = append(allowPrefixes, netip.PrefixFrom(addr, bits))
			continue
		}
		prefix, parseErr := netip.ParsePrefix(rule.CIDR)
		if parseErr != nil {
			return nil, nil, parseErr
		}
		allowPrefixes = append(allowPrefixes, prefix.Masked())
	}
	for _, raw := range excludes {
		if strings.Contains(raw, "/") {
			prefix, parseErr := netip.ParsePrefix(raw)
			if parseErr != nil {
				return nil, nil, parseErr
			}
			excludePrefixes = append(excludePrefixes, prefix.Masked())
			continue
		}
		addr, parseErr := parseUnicastAddr(raw)
		if parseErr != nil {
			return nil, nil, parseErr
		}
		bits := 128
		if addr.Is4() {
			bits = 32
		}
		excludePrefixes = append(excludePrefixes, netip.PrefixFrom(addr, bits))
	}
	return allowPrefixes, excludePrefixes, nil
}

func matchesAnyPrefix(prefixes []netip.Prefix, addr netip.Addr) (string, bool) {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return prefix.String(), true
		}
	}
	return "", false
}

func ipAddrToNetip(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

// Exchange evaluates one DNS query received from src over network ("udp" or
// "tcp") and returns the encoded DNS response, recording the decision in the
// audit ring. It never panics on malformed input.
func (s *DNSServer) Exchange(ctx context.Context, src netip.Addr, network string, query []byte) []byte {
	network = strings.ToLower(strings.TrimSpace(network))
	if network != "tcp" {
		network = "udp"
	}
	limit := dnsUDPMaxQueryBytes
	maxResponseBytes := dnsUDPMaxResponseBytes
	if network == "tcp" {
		limit = dnsTCPMaxMessageBytes
		maxResponseBytes = 0
	}

	snapshot := s.snapshot()
	hasPolicy := snapshot.Version > 0 && len(snapshot.Engagements) > 0
	engagementID, policy, mapped := "", EngagementNetPolicy{}, false
	if hasPolicy {
		engagementID, policy, mapped = findEngagementForSource(snapshot, src)
	}

	// Consume the rate limit token before parsing, name checks, resolver
	// lookups, and decision auditing so denied-name and malformed floods are
	// capped and cannot evict the shared audit ring.
	var tokenAllowed, auditRateLimit bool
	if mapped {
		tokenAllowed, auditRateLimit = s.takeToken("eng:"+engagementID, policy.Rate)
	} else {
		tokenAllowed, auditRateLimit = s.takePreToken(src)
	}

	baseAudit := func(action, reason, rule, dstIP string) AuditEntry {
		entry := AuditEntry{
			SrcIP:    addrString(src),
			DstIP:    dstIP,
			DstPort:  "53",
			Protocol: network,
			Action:   action,
			Reason:   reason,
			Rule:     rule,
		}
		if mapped {
			entry.EngagementID = engagementID
			entry.Segment = policy.SegmentName
		}
		return entry
	}

	if !tokenAllowed {
		if auditRateLimit {
			s.appendAudit(baseAudit(actionRateLimited, reasonDNSRateLimited, "", ""))
		}
		if len(query) == 0 || len(query) > limit {
			return encodeDNSResponse(responseID(query), responseFlags(query), nil, 0, nil, dnsRcodeFmt, maxResponseBytes)
		}
		q, err := parseDNSQuery(query)
		if err != nil {
			return encodeDNSResponse(responseID(query), responseFlags(query), nil, 0, nil, dnsRcodeFmt, maxResponseBytes)
		}
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeRef, maxResponseBytes)
	}

	if len(query) == 0 || len(query) > limit {
		s.appendAudit(baseAudit(actionDeny, reasonDNSMalformed, "", ""))
		return encodeDNSResponse(responseID(query), responseFlags(query), nil, 0, nil, dnsRcodeFmt, maxResponseBytes)
	}
	q, err := parseDNSQuery(query)
	if err != nil {
		s.appendAudit(baseAudit(actionDeny, reasonDNSMalformed, "", ""))
		return encodeDNSResponse(responseID(query), responseFlags(query), nil, 0, nil, dnsRcodeFmt, maxResponseBytes)
	}

	if !hasPolicy {
		s.appendAudit(baseAudit(actionDeny, reasonDNSNoSnapshot, "", ""))
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeRef, maxResponseBytes)
	}
	if !mapped {
		s.appendAudit(baseAudit(actionDeny, reasonDNSSource, "", ""))
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeRef, maxResponseBytes)
	}

	if q.qclass != dnsClassIN || (q.qtype != dnsTypeA && q.qtype != dnsTypeAAAA) {
		s.appendAudit(baseAudit(actionDeny, reasonDNSNameDenied, "", ""))
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeRef, maxResponseBytes)
	}
	matchRule, allowedName := matchDNSAllow(policy.DNSAllow, q.qname)
	if !allowedName {
		s.appendAudit(baseAudit(actionDeny, reasonDNSNameDenied, "", ""))
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeRef, maxResponseBytes)
	}

	lookupCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
	ips, err := s.resolver.LookupIPAddr(lookupCtx, q.qname)
	cancel()
	if err != nil || len(ips) == 0 {
		s.appendAudit(baseAudit(actionDeny, reasonDNSServFail, matchRule, ""))
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeFail, maxResponseBytes)
	}

	allowPrefixes, excludePrefixes, err := buildPrefixSet(policy.Allow, policy.Exclude)
	if err != nil {
		s.appendAudit(baseAudit(actionDeny, reasonDNSServFail, matchRule, ""))
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeFail, maxResponseBytes)
	}

	denyReason := ""
	denyRule := matchRule
	deniedIP := ""
	permitted := make([]netip.Addr, 0, len(ips))
	seen := make(map[netip.Addr]bool, len(ips))
	for _, resolved := range ips {
		addr, ok := ipAddrToNetip(resolved.IP)
		if !ok {
			if denyReason == "" {
				denyReason = reasonDNSIPDenied
			}
			continue
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		if excludeRule, excluded := matchesAnyPrefix(excludePrefixes, addr); excluded {
			if denyReason == "" {
				denyReason = reasonDNSExcluded
				denyRule = excludeRule
				deniedIP = addr.String()
			}
			continue
		}
		// Only addresses matching an explicit allow prefix are permitted;
		// private, loopback, link-local, metadata, and CGNAT destinations are
		// denied unless the engagement explicitly allows that prefix.
		if _, allowed := matchesAnyPrefix(allowPrefixes, addr); !allowed {
			if denyReason == "" {
				denyReason = reasonDNSIPDenied
				deniedIP = addr.String()
			}
			continue
		}
		permitted = append(permitted, addr)
	}
	if len(permitted) == 0 {
		if denyReason == "" {
			denyReason = reasonDNSIPDenied
		}
		s.appendAudit(baseAudit(actionDeny, denyReason, denyRule, deniedIP))
		return encodeDNSResponse(q.id, q.flags, &q, q.qtype, nil, dnsRcodeRef, maxResponseBytes)
	}

	answers := make([]netip.Addr, 0, len(permitted))
	for _, addr := range permitted {
		if q.qtype == dnsTypeA && !addr.Is4() {
			continue
		}
		if q.qtype == dnsTypeAAAA && !addr.Is6() {
			continue
		}
		answers = append(answers, addr)
		if len(answers) == dnsMaxAnswers {
			break
		}
	}
	dstIP := ""
	if len(answers) > 0 {
		dstIP = answers[0].String()
	}
	s.appendAudit(baseAudit(actionAllow, reasonDNSResolved, matchRule, dstIP))
	return encodeDNSResponse(q.id, q.flags, &q, q.qtype, answers, dnsRcodeOK, maxResponseBytes)
}

func addrString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.Unmap().String()
}

func remoteAddrString(addr net.Addr) netip.Addr {
	switch typed := addr.(type) {
	case *net.UDPAddr:
		if typed == nil {
			return netip.Addr{}
		}
		if parsed, ok := ipAddrToNetip(typed.IP); ok {
			return parsed
		}
	case *net.TCPAddr:
		if typed == nil {
			return netip.Addr{}
		}
		if parsed, ok := ipAddrToNetip(typed.IP); ok {
			return parsed
		}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	parsed, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return parsed.Unmap()
}

// ListenAndServe binds UDP and TCP on addr and serves DNS until ctx is
// cancelled. On cancellation it returns nil.
func (s *DNSServer) ListenAndServe(ctx context.Context, addr string) error {
	packetConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("dns udp listen: %w", err)
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		_ = packetConn.Close()
		return fmt.Errorf("dns tcp listen: %w", err)
	}
	return s.Serve(ctx, packetConn, listener)
}

// Serve runs the DNS server on already-bound UDP/TCP listeners. It closes the
// passed listeners when ctx is cancelled or a listener fails.
func (s *DNSServer) Serve(ctx context.Context, packetConn net.PacketConn, listener net.Listener) error {
	if packetConn == nil && listener == nil {
		return errors.New("dns server requires at least one listener")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	if packetConn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.serveUDP(ctx, packetConn); err != nil && !errors.Is(err, net.ErrClosed) {
				select {
				case errCh <- err:
				default:
				}
			}
		}()
	}
	if listener != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.serveTCP(ctx, listener); err != nil && !errors.Is(err, net.ErrClosed) {
				select {
				case errCh <- err:
				default:
				}
			}
		}()
	}
	var firstErr error
	select {
	case <-ctx.Done():
	case firstErr = <-errCh:
	}
	cancel()
	if packetConn != nil {
		_ = packetConn.Close()
	}
	if listener != nil {
		_ = listener.Close()
	}
	wg.Wait()
	return firstErr
}

func (s *DNSServer) serveUDP(ctx context.Context, packetConn net.PacketConn) error {
	sem := make(chan struct{}, dnsMaxUDPConcurrent)
	var wg sync.WaitGroup
	defer wg.Wait()
	buf := make([]byte, dnsTCPMaxMessageBytes)
	for {
		n, remote, err := packetConn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n <= 0 {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		src := remoteAddrString(remote)
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			resp := s.Exchange(ctx, src, "udp", query)
			if len(resp) == 0 {
				return
			}
			_, _ = packetConn.WriteTo(resp, remote)
		}()
	}
}

func (s *DNSServer) serveTCP(ctx context.Context, listener net.Listener) error {
	sem := make(chan struct{}, dnsMaxTCPConcurrent)
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	var wg sync.WaitGroup
	defer func() {
		mu.Lock()
		for conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			_ = conn.Close()
			return nil
		}
		mu.Lock()
		conns[conn] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				mu.Lock()
				delete(conns, conn)
				mu.Unlock()
			}()
			defer conn.Close()
			s.handleTCPConn(ctx, conn)
		}(conn)
	}
}

func (s *DNSServer) handleTCPConn(ctx context.Context, conn net.Conn) {
	src := remoteAddrString(conn.RemoteAddr())
	for i := 0; i < dnsMaxTCPQueries; i++ {
		_ = conn.SetDeadline(time.Now().Add(dnsTCPReadTimeout))
		var lengthBuf [2]byte
		if _, err := io.ReadFull(conn, lengthBuf[:]); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint16(lengthBuf[:]))
		if length == 0 || length > dnsTCPMaxMessageBytes {
			return
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		resp := s.Exchange(ctx, src, "tcp", payload)
		if len(resp) == 0 || len(resp) > 65535 {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
		copy(out[2:], resp)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

package tor

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Resolve sends a DNS A query to the Tor DNSPort (UDP, TCP fallback on
// truncation). It never calls net.DefaultResolver.
func (d *Dialer) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, ErrUnsupportedHost
	}
	if d == nil || strings.TrimSpace(d.DNSAddr) == "" {
		return nil, ErrTorUnavailable
	}
	query, err := buildDNSQuery(host)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(2 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn, err := net.DialTimeout("udp", d.DNSAddr, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w: dns dial", ErrTorUnavailable)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("%w: dns write", ErrTorUnavailable)
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, fmt.Errorf("%w: dns read", ErrTorUnavailable)
	}
	if n >= 3 && resp[2]&0x02 != 0 {
		return resolveTCP(d.DNSAddr, query, deadline)
	}
	return parseDNSAResponse(resp[:n])
}

func resolveTCP(addr string, query []byte, deadline time.Time) ([]net.IP, error) {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w: dns tcp dial", ErrTorUnavailable)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(query)))
	if _, err := conn.Write(append(l[:], query...)); err != nil {
		return nil, fmt.Errorf("%w: dns tcp write", ErrTorUnavailable)
	}
	var lenBuf [2]byte
	if _, err := readFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("%w: dns tcp read", ErrTorUnavailable)
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 || n > 4096 {
		return nil, errors.New("tor: invalid dns tcp response size")
	}
	resp := make([]byte, n)
	if _, err := readFull(conn, resp); err != nil {
		return nil, fmt.Errorf("%w: dns tcp read", ErrTorUnavailable)
	}
	return parseDNSAResponse(resp)
}

func readFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func buildDNSQuery(host string) ([]byte, error) {
	if len(host) == 0 || len(host) > 253 {
		return nil, ErrUnsupportedHost
	}
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], 0x1234)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, ErrUnsupportedHost
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0, 0, 1, 0, 1)
	return buf, nil
}

// parseDNSAResponse parses A answers with compression pointer bounds/loop guard
// and 16-answer cap.
func parseDNSAResponse(msg []byte) ([]net.IP, error) {
	if len(msg) < 12 {
		return nil, errors.New("tor: short dns response")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if an > 16 {
		an = 16
	}
	off := 12
	skipName := func() error {
		seen := 0
		for {
			if off >= len(msg) {
				return errors.New("tor: dns name out of bounds")
			}
			l := int(msg[off])
			if l == 0 {
				off++
				return nil
			}
			if l&0xC0 == 0xC0 {
				if off+1 >= len(msg) {
					return errors.New("tor: dns pointer out of bounds")
				}
				off += 2
				return nil
			}
			seen++
			if seen > 64 || off+1+l > len(msg) {
				return errors.New("tor: dns name loop or overflow")
			}
			off += 1 + l
		}
	}
	for i := 0; i < qd; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		if off+4 > len(msg) {
			return nil, errors.New("tor: dns question truncated")
		}
		off += 4
	}
	var ips []net.IP
	seenIP := map[string]bool{}
	for i := 0; i < an && len(ips) < 16; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, errors.New("tor: dns answer truncated")
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, errors.New("tor: dns rdata truncated")
		}
		if typ == 1 && rdlen == 4 {
			ip := net.IPv4(msg[off], msg[off+1], msg[off+2], msg[off+3])
			if !seenIP[ip.String()] {
				seenIP[ip.String()] = true
				ips = append(ips, ip)
			}
		}
		off += rdlen
	}
	if len(ips) == 0 {
		return nil, errors.New("tor: dns no A answers")
	}
	return ips, nil
}

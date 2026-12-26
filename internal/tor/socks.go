package tor

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

var (
	ErrTorUnavailable             = errors.New("tor: unavailable")
	ErrTorBootstrap               = errors.New("tor: bootstrap failed")
	ErrTorExitBlocked             = errors.New("tor: exit blocked")
	ErrTorControlUnavailable      = errors.New("tor: control unavailable")
	ErrTorProfileRequired         = errors.New("tor: profile required")
	ErrTorControlPasswordRequired = errors.New("tor: control password required")
	ErrHostnameRequiresResolution = errors.New("tor: hostname requires resolution")
	ErrUnsupportedHost            = errors.New("tor: unsupported host")
)

type Dialer struct {
	SocksAddr string
	DNSAddr   string
	Timeout   time.Duration
	Now       func() time.Time
}

func (d *Dialer) timeout() time.Duration {
	if d != nil && d.Timeout > 0 {
		return d.Timeout
	}
	return 30 * time.Second
}

// Dial performs SOCKS5 CONNECT to an IPv4 literal; hostnames/UDP/IPv6 rejected.
func (d *Dialer) Dial(ctx context.Context, creds Credentials, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" {
		return nil, ErrUnsupportedHost
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, ErrHostnameRequiresResolution
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || strings.Contains(host, ":") {
		return nil, ErrHostnameRequiresResolution
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port < 1 || port > 65535 {
		return nil, ErrUnsupportedHost
	}
	conn, err := d.dialViaSocks(ctx, creds, 1, ip.To4(), port)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// DialHost performs SOCKS5 CONNECT with ATYP=domain for a v3 .onion host only.
func (d *Dialer) DialHost(ctx context.Context, creds Credentials, network, host string, port int) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" {
		return nil, ErrUnsupportedHost
	}
	if !validV3Onion(host) || port < 1 || port > 65535 {
		return nil, ErrUnsupportedHost
	}
	return d.dialViaSocks(ctx, creds, 3, []byte(host), port)
}

func validV3Onion(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !strings.HasSuffix(host, ".onion") {
		return false
	}
	label := strings.TrimSuffix(host, ".onion")
	if len(label) != 56 {
		return false
	}
	for _, c := range label {
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return false
		}
	}
	return true
}

func (d *Dialer) dialViaSocks(ctx context.Context, creds Credentials, atyp byte, addrBytes []byte, port int) (net.Conn, error) {
	if d == nil || strings.TrimSpace(d.SocksAddr) == "" {
		return nil, ErrTorUnavailable
	}
	dialer := &net.Dialer{Timeout: d.timeout()}
	conn, err := dialer.DialContext(ctx, "tcp", d.SocksAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTorUnavailable, err)
	}
	deadline := time.Now().Add(d.timeout())
	_ = conn.SetDeadline(deadline)
	fail := func(e error) (net.Conn, error) { _ = conn.Close(); return nil, e }
	if len(creds.Username) == 0 && len(creds.Password) == 0 {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			return fail(ErrTorUnavailable)
		}
	} else {
		if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
			return fail(ErrTorUnavailable)
		}
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 5 {
		return fail(ErrTorUnavailable)
	}
	if greet[1] == 2 {
		if len(creds.Username) > 255 || len(creds.Password) > 255 {
			return fail(ErrTorUnavailable)
		}
		buf := []byte{1, byte(len(creds.Username))}
		buf = append(buf, creds.Username...)
		buf = append(buf, byte(len(creds.Password)))
		buf = append(buf, creds.Password...)
		if _, err := conn.Write(buf); err != nil {
			return fail(ErrTorUnavailable)
		}
		var auth [2]byte
		if _, err := io.ReadFull(conn, auth[:]); err != nil || auth[1] != 0 {
			return fail(ErrTorUnavailable)
		}
	} else if greet[1] != 0 {
		return fail(ErrTorUnavailable)
	}
	req := []byte{5, 1, 0, atyp}
	if atyp == 3 {
		req = append(req, byte(len(addrBytes)))
		req = append(req, addrBytes...)
	} else {
		req = append(req, addrBytes...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return fail(ErrTorUnavailable)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 5 {
		return fail(ErrTorUnavailable)
	}
	if hdr[1] != 0 {
		return fail(ClassifyExitError(hdr[1], errors.New("socks connect failed")))
	}
	var skip int
	switch hdr[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(ErrTorUnavailable)
		}
		skip = int(l[0])
	default:
		return fail(ErrTorUnavailable)
	}
	var rest [2]byte
	if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
		return fail(ErrTorUnavailable)
	}
	if _, err := io.ReadFull(conn, rest[:]); err != nil {
		return fail(ErrTorUnavailable)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// LookupIP delegates to Resolve (Tor DNSPort only); never system resolver.
func (d *Dialer) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	return d.Resolve(ctx, host)
}

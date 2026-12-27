package rtguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"pwnix/internal/tor"
)

// TorDialer is the Tor-only egress seam used by rtguard. No direct fallback
// exists: any nil/unconfigured implementation fails closed.
type TorDialer interface {
	DialViaTor(ctx context.Context, username, password, network, addr string) (net.Conn, error)
	ResolveViaTor(ctx context.Context, host string) ([]net.IP, error)
}

type TorDialerAdapter struct{ Dialer *tor.Dialer }

func NewTorDialer(d *tor.Dialer) *TorDialerAdapter { return &TorDialerAdapter{Dialer: d} }

func (a *TorDialerAdapter) DialViaTor(ctx context.Context, username, password, network, addr string) (net.Conn, error) {
	if a == nil || a.Dialer == nil {
		return nil, tor.ErrTorUnavailable
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, tor.ErrHostnameRequiresResolution
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port < 1 || port > 65535 {
		return nil, tor.ErrUnsupportedHost
	}
	creds := tor.Credentials{Username: username, Password: password}
	if strings.HasSuffix(strings.ToLower(host), ".onion") {
		return a.Dialer.DialHost(ctx, creds, network, host, port)
	}
	return a.Dialer.Dial(ctx, creds, network, addr)
}

func (a *TorDialerAdapter) ResolveViaTor(ctx context.Context, host string) ([]net.IP, error) {
	if a == nil || a.Dialer == nil {
		return nil, tor.ErrTorUnavailable
	}
	return a.Dialer.Resolve(ctx, host)
}

var _ TorDialer = (*TorDialerAdapter)(nil)

type AnonymityProfile struct {
	Required      bool   `json:"required"`
	Enabled       bool   `json:"enabled"`
	SocksAddr     string `json:"socks_addr"`
	SocksUsername string `json:"socks_username"`
	SocksPassword string `json:"socks_password"`
	DNSAddr       string `json:"dns_addr"`
}

var anonCredRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,64}$`)

func privateIPv4(addr string) bool {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return false
	}
	a, ok := netip.AddrFromSlice(ip.To4())
	if !ok || !a.IsPrivate() {
		return false
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port < 1024 || port > 65535 {
		return false
	}
	return true
}

// Validate rejects public proxy addresses, control characters and invalid
// credentials; it never includes the password in errors.
func (p *AnonymityProfile) Validate() error {
	if p == nil {
		return errors.New("rtguard: nil anonymity profile")
	}
	if !p.Enabled {
		if p.Required {
			return nil // valid snapshot; requests are denied tor_profile_required
		}
		return nil
	}
	if !privateIPv4(p.SocksAddr) {
		return errors.New("rtguard: anonymity socks_addr must be a private IPv4 host:port")
	}
	if !privateIPv4(p.DNSAddr) {
		return errors.New("rtguard: anonymity dns_addr must be a private IPv4 host:port")
	}
	if !anonCredRe.MatchString(p.SocksUsername) || !anonCredRe.MatchString(p.SocksPassword) {
		return errors.New("rtguard: invalid anonymity socks credentials")
	}
	if strings.ContainsAny(p.SocksAddr+p.DNSAddr+p.SocksUsername, "\x00\r\n") {
		return errors.New("rtguard: anonymity profile contains control characters")
	}
	return nil
}

// anonymityHeaders returns identity-bearing headers that must be stripped.
func anonymityHeaders() []string {
	return []string{
		"X-Forwarded-For", "X-Forwarded", "Forwarded-For", "Forwarded",
		"X-Real-IP", "X-Client-IP", "Client-IP", "X-Originating-IP",
		"X-Remote-IP", "X-Remote-Addr", "X-Cluster-Client-IP",
		"True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP",
		"X-ProxyUser-Ip", "Via", "From",
	}
}

func torUAFor(engagementID string) (string, string) { return tor.UserAgentFor(engagementID) }

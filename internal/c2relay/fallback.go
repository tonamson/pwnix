package c2relay

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"pwnix/internal/tor"
)

type TransportKind string

const (
	TransportHTTPSOverTor TransportKind = "https_over_tor"
	TransportDNSOverTor   TransportKind = "dns_over_tor"
	TransportSMB          TransportKind = "smb_assigned"
)

var (
	onionHostRE    = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
	assignedHostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$`)
)

func validOnionAddress(raw string) bool {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimSuffix(host, ".")
	return onionHostRE.MatchString(host)
}

func validOnionURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.Host == "" {
		return false
	}
	return validOnionAddress(u.Hostname())
}

func validateTransportEndpoint(kind TransportKind, endpoint string, assigned map[string]bool) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" || endpoint != strings.TrimSpace(endpoint) || len(endpoint) > 512 || strings.ContainsAny(endpoint, " \t\r\n") {
		return ErrInvalidConfig
	}
	switch kind {
	case TransportHTTPSOverTor:
		if !validOnionURL(endpoint) {
			return fmt.Errorf("%w: HTTPS fallback must be an .onion URL", ErrInvalidConfig)
		}
	case TransportDNSOverTor:
		host := strings.TrimPrefix(endpoint, "dns://")
		host = strings.TrimPrefix(host, "dns:")
		host = strings.TrimSuffix(strings.ToLower(host), "/")
		if !validOnionAddress(host) {
			return fmt.Errorf("%w: DNS fallback must target an .onion host", ErrInvalidConfig)
		}
	case TransportSMB:
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "smb" || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("%w: SMB fallback must be an assigned target smb:// endpoint", ErrInvalidConfig)
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if validOnionAddress(host) || !assignedHostRE.MatchString(host) || !assigned[host] {
			return fmt.Errorf("%w: SMB fallback host is not an assigned target", ErrInvalidConfig)
		}
	default:
		return fmt.Errorf("%w: unknown fallback transport %q", ErrInvalidConfig, kind)
	}
	return nil
}

// DirectDialFunc and DirectResolveFunc exist only as sentinel probe types for
// tests. FallbackRouter has no direct dial/resolver field and never calls
// them; all exchanges use the Tor EgressGate.
type DirectDialFunc func(ctx context.Context, network, addr string) error
type DirectResolveFunc func(ctx context.Context, host string) error

// EgressGate is the single Tor-only routing boundary. CheckTor must fail with
// tor.ErrTorUnavailable when Tor is not ready; Exchange must route strictly
// through Tor and must never fall back to direct clearnet egress.
type EgressGate interface {
	CheckTor(ctx context.Context) error
	Exchange(ctx context.Context, kind TransportKind, endpoint string, frame []byte) ([]byte, error)
}

// FakeableTorGate is a helper implementation for tests and wiring. A nil
// Available or ExchangeFunc fails closed with tor.ErrTorUnavailable.
type TorGate struct {
	Available    func(ctx context.Context) error
	ExchangeFunc func(ctx context.Context, kind TransportKind, endpoint string, frame []byte) ([]byte, error)
}

func requireTorGate(ctx context.Context, gate EgressGate) error {
	if gate == nil {
		return tor.ErrTorUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := gate.CheckTor(ctx); err != nil {
		if errors.Is(err, tor.ErrTorUnavailable) {
			return err
		}
		return fmt.Errorf("%w: %v", tor.ErrTorUnavailable, err)
	}
	return nil
}

func (g TorGate) CheckTor(ctx context.Context) error {
	if g.Available == nil {
		return tor.ErrTorUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := g.Available(ctx); err != nil {
		if errors.Is(err, tor.ErrTorUnavailable) {
			return err
		}
		return fmt.Errorf("%w: %v", tor.ErrTorUnavailable, err)
	}
	return nil
}

func (g TorGate) Exchange(ctx context.Context, kind TransportKind, endpoint string, frame []byte) ([]byte, error) {
	if err := g.CheckTor(ctx); err != nil {
		return nil, err
	}
	if g.ExchangeFunc == nil {
		return nil, tor.ErrTorUnavailable
	}
	return g.ExchangeFunc(ctx, kind, endpoint, frame)
}

// FallbackRouter validates and sends fallback frames through the Tor egress
// gate. Internet-facing HTTPS/DNS fallbacks must target .onion endpoints; SMB
// is allowed only for explicitly assigned target hosts.
type FallbackRouter struct {
	gate     EgressGate
	assigned map[string]bool
}

func NewFallbackRouter(assignedSMBHosts []string, gate EgressGate) (*FallbackRouter, error) {
	if gate == nil {
		return nil, ErrInvalidConfig
	}
	assigned := map[string]bool{}
	for _, host := range assignedSMBHosts {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h == "" || !assignedHostRE.MatchString(h) || validOnionAddress(h) {
			return nil, fmt.Errorf("%w: invalid assigned SMB host %q", ErrInvalidConfig, host)
		}
		assigned[h] = true
	}
	return &FallbackRouter{gate: gate, assigned: assigned}, nil
}

func (f *FallbackRouter) RequireTor(ctx context.Context) error {
	if f == nil {
		return tor.ErrTorUnavailable
	}
	return requireTorGate(ctx, f.gate)
}

func (f *FallbackRouter) Send(ctx context.Context, kind TransportKind, endpoint string, frame []byte) ([]byte, error) {
	if f == nil || f.gate == nil {
		return nil, tor.ErrTorUnavailable
	}
	if len(frame) == 0 || len(frame) > 1<<20 {
		return nil, ErrInvalidConfig
	}
	if err := validateTransportEndpoint(kind, endpoint, f.assigned); err != nil {
		return nil, err
	}
	if err := requireTorGate(ctx, f.gate); err != nil {
		return nil, err
	}
	return f.gate.Exchange(ctx, kind, endpoint, frame)
}

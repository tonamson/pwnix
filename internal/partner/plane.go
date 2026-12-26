package partner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"pwnix/internal/anon"
	"pwnix/internal/domain"
	"pwnix/internal/scope"
)

type JumpHostPolicy struct {
	Allowed       bool
	Endpoint      string
	CredentialRef string
	ScopeRuleID   string
}

type PlaneDecision struct {
	Plane       domain.Plane
	Reason      string
	ResolvedIPs []string
}

var (
	ErrNetworkEnsurerRequired       = errors.New("partner: network ensurer is required")
	ErrToolEgressDenied             = errors.New("partner: tool egress denied")
	ErrPrivateTargetRequiresJump    = errors.New("partner: private target requires jump")
	ErrMixedTargetPlaneAmbiguous    = errors.New("partner: mixed target plane is ambiguous")
	ErrTargetAddressForbidden       = errors.New("partner: target address forbidden")
	ErrTorResolutionFailed          = errors.New("partner: tor resolution failed")
	ErrJumpHostRequiresTorReachable = errors.New("partner: jump host requires tor reachable")
	ErrTorUnsupportedNetworkMode    = errors.New("partner: tor_unsupported_network_mode")
)

func ipAddrFromNet(ip net.IP) (netip.Addr, bool) {
	if v4 := ip.To4(); v4 != nil {
		a, ok := netip.AddrFromSlice(v4)
		return a.Unmap(), ok
	}
	if v6 := ip.To16(); v6 != nil {
		a, ok := netip.AddrFromSlice(v6)
		return a.Unmap(), ok
	}
	return netip.Addr{}, false
}

func resolveHostIPs(ctx context.Context, resolve Resolver, host string) ([]net.IP, error) {
	if resolve == nil {
		return nil, ErrTorResolutionFailed
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ips, err := resolve.LookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, ErrTorResolutionFailed
	}
	return ips, nil
}

func checkScopeHost(matcher *scope.Matcher, host string, port int) error {
	if matcher == nil {
		return ErrOutOfScope
	}
	var match scope.MatchResult
	if port > 0 {
		match = matcher.CheckHost(host, port)
	} else {
		match = matcher.CheckHostAnyPort(host)
	}
	if match.Excluded || !match.Allowed {
		return ErrOutOfScope
	}
	return nil
}

// SelectPlane resolves the partner target through the supplied (Tor) resolver
// and decides between tor and jump, failing closed on mixed/forbidden/private
// addresses and on jump hosts that are not public and scope-authorized.
func SelectPlane(ctx context.Context, target domain.PartnerTarget, matcher *scope.Matcher, resolve Resolver, jump JumpHostPolicy) (PlaneDecision, error) {
	host, port, err := endpointHostAndPort(target.Endpoint, target.Port)
	if err != nil {
		return PlaneDecision{}, err
	}
	if err := checkScopeHost(matcher, host, port); err != nil {
		return PlaneDecision{}, err
	}
	ips, err := resolveHostIPs(ctx, resolve, host)
	if err != nil {
		return PlaneDecision{}, ErrTorResolutionFailed
	}
	var resolved []string
	hasPublic, hasPrivate := false, false
	for _, ip := range ips {
		addr, ok := ipAddrFromNet(ip)
		if !ok {
			return PlaneDecision{}, ErrTargetAddressForbidden
		}
		class := anon.ClassifyAddress(addr)
		switch class {
		case anon.AddressForbidden:
			return PlaneDecision{}, ErrTargetAddressForbidden
		case anon.AddressPublic:
			hasPublic = true
		case anon.AddressPrivate:
			hasPrivate = true
		}
		resolved = append(resolved, addr.String())
	}
	if hasPublic && hasPrivate {
		return PlaneDecision{}, ErrMixedTargetPlaneAmbiguous
	}
	if hasPrivate {
		if !jump.Allowed {
			return PlaneDecision{}, ErrPrivateTargetRequiresJump
		}
		jumpEndpoint := strings.TrimSpace(jump.Endpoint)
		if jumpEndpoint == "" || strings.TrimSpace(jump.CredentialRef) == "" {
			return PlaneDecision{}, ErrJumpHostRequiresTorReachable
		}
		jumpHost, jumpPort, jerr := endpointHostAndPort(jumpEndpoint, 0)
		if jerr != nil {
			return PlaneDecision{}, ErrJumpHostRequiresTorReachable
		}
		if err := checkScopeHost(matcher, jumpHost, jumpPort); err != nil {
			return PlaneDecision{}, err
		}
		jumpIPs, rerr := resolveHostIPs(ctx, resolve, jumpHost)
		if rerr != nil {
			return PlaneDecision{}, ErrTorResolutionFailed
		}
		jumpPublic := false
		for _, ip := range jumpIPs {
			addr, ok := ipAddrFromNet(ip)
			if !ok || anon.ClassifyAddress(addr) != anon.AddressPublic {
				return PlaneDecision{}, ErrJumpHostRequiresTorReachable
			}
			jumpPublic = true
		}
		if !jumpPublic {
			return PlaneDecision{}, ErrJumpHostRequiresTorReachable
		}
		return PlaneDecision{Plane: domain.PlaneJump, Reason: "private target requires public jump host", ResolvedIPs: resolved}, nil
	}
	if !hasPublic {
		return PlaneDecision{}, ErrTorResolutionFailed
	}
	return PlaneDecision{Plane: domain.PlaneTor, Reason: "public target routed via Tor", ResolvedIPs: resolved}, nil
}

var _ = fmt.Sprintf

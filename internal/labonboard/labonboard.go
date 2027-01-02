// Package labonboard auto-verifies the in-scope targets of a declared-lab
// engagement as topology assets, so the engine's target-verification gate
// passes without any manual operator action. It exists because a GUI-only
// user cannot add verified assets or repair scope by hand, yet the gate
// (internal/engine/worker.go) fails closed on an unverified target. The gate
// itself is never relaxed; we only pre-populate the assets an operator would
// otherwise add. Only env=lab engagements are onboarded, and only targets
// that are private/lab (by address or by resolving to a private IP); a
// lab-declared target that resolves to a public address is left unverified so
// declaring lab never silently enables direct probing of a real third party.
package labonboard

import (
	"context"
	"net"
	"net/url"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// Store is the subset of the store used to onboard lab targets.
type Store interface {
	ListScopeRules(ctx context.Context, engagementID string) ([]domain.ScopeRule, error)
	ListAssetsByEngagement(ctx context.Context, engagementID string) ([]domain.Asset, error)
	CreateAsset(ctx context.Context, a domain.Asset) error
}

// LookupIPFunc resolves a host to its IPs. NewResolverLookup adapts
// net.DefaultResolver to this shape.
type LookupIPFunc func(ctx context.Context, host string) ([]net.IP, error)

// Deps carries the injectable seams (resolver, id, clock).
type Deps struct {
	LookupIP LookupIPFunc
	NewID    func() string
	Now      func() time.Time
}

// EnsureLabTargetsVerified upserts verified host assets for the in-scope
// targets of an env=lab engagement. It is a no-op for non-lab engagements,
// idempotent for already-verified hosts, and never fails on a resolver error
// (an unresolvable internal hostname is onboarded by hostname alone). Only a
// store write error is returned, so a caller may log-and-continue to keep
// activation resilient.
func EnsureLabTargetsVerified(ctx context.Context, st Store, deps Deps, eng domain.Engagement) error {
	if eng.Environment != domain.EnvironmentLab {
		return nil
	}
	rules, err := st.ListScopeRules(ctx, eng.ID)
	if err != nil {
		return err
	}
	assets, err := st.ListAssetsByEngagement(ctx, eng.ID)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, a := range assets {
		if h := strings.ToLower(strings.TrimSpace(a.Hostname)); h != "" {
			have[h] = true
		}
		if ip := strings.TrimSpace(a.IP); ip != "" {
			have[ip] = true
		}
	}
	now := deps.Now().UTC()
	for _, r := range rules {
		host := scopeHost(r)
		if host == "" || have[strings.ToLower(host)] {
			continue
		}
		asset, ok := buildAsset(ctx, deps, eng.ID, host, now)
		if !ok {
			continue
		}
		if err := st.CreateAsset(ctx, asset); err != nil {
			return err
		}
		have[strings.ToLower(host)] = true
		if asset.IP != "" {
			have[asset.IP] = true
		}
	}
	return nil
}

// buildAsset decides whether a host should be onboarded and returns the asset
// to create. A host that is itself a private IP, or that resolves to a private
// IP, is onboarded; a host that resolves only to public addresses is skipped;
// a host that cannot be resolved is onboarded by hostname alone (trusting the
// lab declaration for an internal name not yet in DNS).
func buildAsset(ctx context.Context, deps Deps, engagementID, host string, now time.Time) (domain.Asset, bool) {
	asset := domain.Asset{
		ID:                deps.NewID(),
		EngagementID:      engagementID,
		Kind:              domain.AssetHost,
		Name:              host,
		Status:            "verified",
		Source:            "lab_auto",
		PortsServicesJSON: "[]",
		TechJSON:          "[]",
		AttributesJSON:    "{}",
		FirstSeen:         now,
		LastSeen:          now,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isPrivateIP(ip) {
			return domain.Asset{}, false
		}
		asset.IP = host
		return asset, true
	}
	asset.Hostname = host
	if deps.LookupIP != nil {
		if ips, err := deps.LookupIP(ctx, host); err == nil && len(ips) > 0 {
			private := ""
			public := false
			for _, ip := range ips {
				if isPrivateIP(ip) {
					if private == "" {
						private = ip.String()
					}
				} else {
					public = true
				}
			}
			if private == "" && public {
				// Resolves only to public addresses: do not auto-verify.
				return domain.Asset{}, false
			}
			asset.IP = private
		}
	}
	return asset, true
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// scopeHost extracts a concrete target host from a scope rule. Only url,
// domain and ip rules name a single onboardable host; wildcard, cidr, port
// and exclude rules do not.
func scopeHost(r domain.ScopeRule) string {
	v := strings.TrimSpace(r.Value)
	switch r.Type {
	case domain.ScopeURL:
		u, err := url.Parse(v)
		if err != nil {
			return ""
		}
		return u.Hostname()
	case domain.ScopeDomain, domain.ScopeIP:
		return v
	default:
		return ""
	}
}

// NewResolverLookup adapts a *net.Resolver to LookupIPFunc.
func NewResolverLookup(res *net.Resolver) LookupIPFunc {
	return func(ctx context.Context, host string) ([]net.IP, error) {
		addrs, err := res.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		out := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, a.IP)
		}
		return out, nil
	}
}

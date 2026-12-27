package toolexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/tor"
)

// TorEndpointProvider ensures the Tor egress endpoint for an engagement before
// anonymous execution. Concrete implementation is partnerwiring.TorEndpointEnsurer.
type TorEndpointProvider interface {
	EnsureTor(ctx context.Context, engagementID string) (sandbox.TorEndpoint, error)
}

// ResolveAnonymityProfile resolves sealed SOCKS credentials and ensures the Tor
// endpoint. Missing profile/service fails closed with tor_profile_required;
// nil TorProvider fails closed with tor_unavailable (never direct fallback).
func (e *Executor) isPartnerEngagement(ctx context.Context, engagementID string) bool {
	if e == nil || e.Store == nil {
		return false
	}
	var one int
	return e.Store.DB().QueryRowContext(ctx, `SELECT 1 FROM partner_engagements WHERE engagement_id=?`, engagementID).Scan(&one) == nil
}

// torAnonymityBinding binds the resolved SOCKS credential hash and loopback
// DNS setting into the approval hash (never the plaintext password).
func torAnonymityBinding(creds tor.Credentials, dns []string) string {
	input := "tor|" + tor.CredentialHash(creds) + "|dns=" + strings.Join(dns, ",")
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

func (e *Executor) ResolveAnonymityProfile(ctx context.Context, engagementID string) (tor.Credentials, error) {
	creds, _, err := e.resolveAnonymityEndpoint(ctx, engagementID)
	return creds, err
}

func (e *Executor) resolveAnonymityEndpoint(ctx context.Context, engagementID string) (tor.Credentials, sandbox.TorEndpoint, error) {
	if e == nil || e.Profiles == nil {
		return tor.Credentials{}, sandbox.TorEndpoint{}, tor.ErrTorProfileRequired
	}
	creds, err := e.Profiles.Resolve(ctx, engagementID)
	if err != nil {
		return tor.Credentials{}, sandbox.TorEndpoint{}, err
	}
	if e.TorProvider == nil {
		return tor.Credentials{}, sandbox.TorEndpoint{}, tor.ErrTorUnavailable
	}
	ep, err := e.TorProvider.EnsureTor(ctx, engagementID)
	if err != nil {
		return tor.Credentials{}, sandbox.TorEndpoint{}, err
	}
	if strings.TrimSpace(ep.SOCKSAddr) == "" || strings.TrimSpace(ep.DNSAddr) == "" {
		return tor.Credentials{}, sandbox.TorEndpoint{}, tor.ErrTorUnavailable
	}
	return creds, ep, nil
}

// GuardAnonymityPusher is implemented by the rtguard AdminClient. When the
// configured Guard supports it, anonymous runs pin the per-engagement Tor
// SOCKS/DNS profile before any target request so Direct dial is impossible.
type GuardAnonymityPusher interface {
	PushAnonymity(ctx context.Context, engagementID string, profile rtguard.AnonymityProfile, require bool) error
}

// pushGuardAnonymity pushes the engagement's Tor-only anonymity profile to
// rtguard. A Guard that cannot accept the profile fails the run closed rather
// than allowing a direct non-anonymous connection.
func (e *Executor) pushGuardAnonymity(ctx context.Context, engagementID string, creds tor.Credentials, ep sandbox.TorEndpoint) error {
	pusher, ok := e.Guard.(GuardAnonymityPusher)
	if !ok || pusher == nil {
		return tor.ErrTorUnavailable
	}
	profile := rtguard.AnonymityProfile{
		Required: true, Enabled: true,
		SocksAddr: ep.SOCKSAddr, DNSAddr: ep.DNSAddr,
		SocksUsername: creds.Username, SocksPassword: creds.Password,
	}
	return pusher.PushAnonymity(ctx, engagementID, profile, true)
}

func (e *Executor) toolRequiresAnonymity(ctx context.Context, engagement domain.Engagement, manifest toolcatalog.Manifest) bool {
	if e.isPartnerEngagement(ctx, engagement.ID) {
		return true
	}
	mode := strings.ToLower(strings.TrimSpace(manifest.NetworkMode))
	if mode != "proxy" && mode != "research" {
		return false
	}
	// Production Internet-facing tool runs are anonymously egressed by default.
	// Explicit lab engagements remain isolated/local. Unset legacy callers are
	// normalized to production by the store/API, so real engagements always
	// take this path.
	return engagement.Environment == domain.EnvironmentProduction
}

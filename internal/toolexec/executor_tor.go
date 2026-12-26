package toolexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"pwnix/internal/sandbox"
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
	if e == nil || e.Profiles == nil {
		return tor.Credentials{}, tor.ErrTorProfileRequired
	}
	creds, err := e.Profiles.Resolve(ctx, engagementID)
	if err != nil {
		return tor.Credentials{}, err
	}
	if e.TorProvider == nil {
		return tor.Credentials{}, tor.ErrTorUnavailable
	}
	if _, err := e.TorProvider.EnsureTor(ctx, engagementID); err != nil {
		return tor.Credentials{}, err
	}
	return creds, nil
}

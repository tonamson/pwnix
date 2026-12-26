package toolexec

import (
	"context"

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

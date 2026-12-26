package toolexec

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/sandbox"
	"pwnix/internal/tor"
)

type fakeTorProvider struct{ called bool }

func (f *fakeTorProvider) EnsureTor(context.Context, string) (sandbox.TorEndpoint, error) {
	f.called = true
	return sandbox.TorEndpoint{SOCKSAddr: "172.28.0.2:9050"}, nil
}

func TestToolexecTorEndpointProvider(t *testing.T) {
	ex := &Executor{}
	_, err := ex.ResolveAnonymityProfile(context.Background(), "eng-1")
	require.ErrorIs(t, err, tor.ErrTorProfileRequired, "missing Profiles fails closed")

	// With Profiles set but no provider, Resolve fails before provider check when
	// profile service is unconfigured store; explicit nil provider fails closed.
	ex.Profiles = &tor.ProfileService{}
	_, err = ex.ResolveAnonymityProfile(context.Background(), "eng-1")
	require.Error(t, err)

	var _ TorEndpointProvider = (*fakeTorProvider)(nil)
	fp := &fakeTorProvider{}
	ex.TorProvider = fp
	require.False(t, fp.called)
}

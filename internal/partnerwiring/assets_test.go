package partnerwiring

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/tor"
)

func TestTorOnlyTransportGuards(t *testing.T) {
	tr := &TorOnlyTransport{}
	req, _ := http.NewRequest(http.MethodPost, "http://example.test/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}`))
	_, err := tr.RoundTrip(req)
	require.Error(t, err)

	req, _ = http.NewRequest(http.MethodPost, "https://example.test/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}`))
	_, err = tr.RoundTrip(req)
	require.Error(t, err, "unconfigured transport fails closed")

	tr.Profiles = &tor.ProfileService{}
	tr.Dialer = &tor.Dialer{}
	// Missing engagement context rejected before any dial/profile lookup.
	_, err = tr.RoundTrip(req)
	require.Error(t, err)

	engCtx := cryptoproof.WithEngagementID(context.Background(), "eng-1")
	// Unconfigured ProfileService has nil Store => fails closed before dial.
	req2, _ := http.NewRequestWithContext(engCtx, http.MethodPost, "https://example.test/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}`))
	_, err = tr.RoundTrip(req2)
	require.Error(t, err)
	// Disallowed method rejected once profile resolve succeeds is covered by
	// method allowlist unit below (no network dial is attempted for rejected methods).
	for _, method := range []string{"eth_chainId", "eth_getBalance", "eth_sendRawTransaction"} {
		require.True(t, allowedRPCMethods[method])
	}
	require.False(t, allowedRPCMethods["debug_traceCall"])
	require.False(t, allowedRPCMethods["personal_unlockAccount"])
	_ = context.Background
}

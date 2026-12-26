package anon

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBrowserHygiene(t *testing.T) {
	unverified := BrowserProfileFor(false)
	require.False(t, unverified.Allowed)
	require.NotEmpty(t, unverified.SkipReason)
	require.Empty(t, unverified.Flags)

	verified := BrowserProfileFor(true)
	require.True(t, verified.Allowed)
	joined := strings.Join(verified.Flags, " ")
	for _, want := range []string{
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--host-resolver-rules=MAP * ~NOTFOUND",
		"--proxy-server={rtguard}",
	} {
		require.Contains(t, joined, want)
	}
}

package sandbox

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/tor"
)

func TestTorKillswitchAndAssets(t *testing.T) {
	ks := string(renderTorKillswitch(torSubnet, TorPorts{SOCKS: 9050, DNS: 5353, Control: 9051}))
	for _, want := range []string{"table inet rtkill", "policy drop", "meta skuid 10001 accept", "meta nfproto ipv6 drop", "tcp dport { 9050, 9051 } accept", "udp dport 5353 accept"} {
		require.Contains(t, ks, want)
	}
	df, err := torAssetsFile(torAssetsDockerfilePath)
	require.NoError(t, err)
	require.Contains(t, string(df), "FROM alpine:3.22@sha256:")
	require.Contains(t, string(df), "adduser -D -u 10001")
	require.NotContains(t, strings.ToLower(string(df)), ":latest")
	entry, err := torAssetsFile("torassets/tor-entrypoint.sh")
	require.NoError(t, err)
	require.Contains(t, string(entry), "pwnix-tor: awaiting bridge config")
	require.Contains(t, string(entry), "pwnix-tor: starting tor")
}

func TestTorControlPasswordRequired(t *testing.T) {
	m := &Manager{}
	_, err := m.EnsureTor(nil, TorSpec{Enabled: true, ControlEnabled: true})
	require.Error(t, err)
	require.ErrorIs(t, err, tor.ErrTorControlPasswordRequired)
}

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

func TestTorConfigHashStableAndChanged(t *testing.T) {
	spec := TorSpec{Enabled: true, ControlEnabled: true, ControlPassword: "pw-a", Ports: TorPorts{SOCKS: 9050, DNS: 5353, Control: 9051}, BootstrapTimeout: 120000000000}
	h1 := torConfigHash(spec, "sha256:img")
	h1b := torConfigHash(spec, "sha256:img")
	require.Equal(t, h1, h1b, "same control password yields stable config hash despite random tor hash salt")
	spec2 := spec
	spec2.ControlPassword = "pw-b"
	require.NotEqual(t, h1, torConfigHash(spec2, "sha256:img"))
	spec3 := spec
	spec3.Ports.SOCKS = 9150
	require.NotEqual(t, h1, torConfigHash(spec3, "sha256:img"))
	require.NotContains(t, h1, "pw-a")
}

func TestTorPortsRenderedInKillswitch(t *testing.T) {
	ks := string(renderTorKillswitch(torSubnet, TorPorts{SOCKS: 9150, DNS: 5453, Control: 9151}))
	require.Contains(t, ks, "tcp dport { 9150, 9151 } accept")
	require.Contains(t, ks, "udp dport 5453 accept")
}

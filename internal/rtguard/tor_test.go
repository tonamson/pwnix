package rtguard

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/tor"
)

func TestAnonymityProfileValidate(t *testing.T) {
	good := &AnonymityProfile{Required: true, Enabled: true, SocksAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353", SocksUsername: "rt-user", SocksPassword: "secret-pass"}
	require.NoError(t, good.Validate())

	badAddr := *good
	badAddr.SocksAddr = "1.2.3.4:9050"
	require.Error(t, badAddr.Validate())

	badDNS := *good
	badDNS.DNSAddr = "8.8.8.8:53"
	require.Error(t, badDNS.Validate())

	badCred := *good
	badCred.SocksUsername = ""
	require.Error(t, badCred.Validate())
	badCred2 := *good
	badCred2.SocksPassword = "bad\npass"
	require.Error(t, badCred2.Validate())

	// Required+disabled is valid in a snapshot; requests are denied later.
	denied := &AnonymityProfile{Required: true, Enabled: false}
	require.NoError(t, denied.Validate())
}

func TestTorDialerAdapterFailsClosed(t *testing.T) {
	var nilAdapter *TorDialerAdapter
	_, err := nilAdapter.DialViaTor(nil, "u", "p", "tcp", "1.1.1.1:443")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	_, err = nilAdapter.ResolveViaTor(nil, "example.com")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)

	a := NewTorDialer(nil)
	_, err = a.DialViaTor(nil, "u", "p", "tcp", "1.1.1.1:443")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	_, err = a.ResolveViaTor(nil, "example.com")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)

	var _ TorDialer = (*TorDialerAdapter)(nil)
	for _, h := range []string{
		"X-Forwarded-For", "X-Forwarded", "Forwarded-For", "Forwarded",
		"X-Real-IP", "X-Client-IP", "Client-IP", "X-Originating-IP",
		"X-Remote-IP", "X-Remote-Addr", "X-Cluster-Client-IP",
		"True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP",
		"X-ProxyUser-Ip", "Via", "From",
	} {
		require.Contains(t, anonymityHeaders(), h)
	}
}

package tor

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDNSOverTorParse(t *testing.T) {
	q, err := buildDNSQuery("example.com")
	require.NoError(t, err)
	require.NotEmpty(t, q)
	resp := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	resp = append(resp, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
	ips, err := parseDNSAResponse(resp)
	require.NoError(t, err)
	require.Len(t, ips, 1)
	require.Equal(t, "93.184.216.34", ips[0].String())
	_, err = parseDNSAResponse([]byte{0, 1})
	require.Error(t, err)
}

func TestDNSRejectsInvalidHost(t *testing.T) {
	d := &Dialer{}
	_, err := d.Resolve(nil, "bad host")
	require.Error(t, err)
}

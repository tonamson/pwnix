package anon_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/anon"
)

func TestNamesAndAddressClasses(t *testing.T) {
	require.Equal(t, "partner_operation", anon.ApprovalClassPartnerOperation)
	require.Equal(t, "partner_action", anon.ApprovalClassPartnerAction)
	require.Equal(t, "anonymity", anon.ApprovalClassAnonymity)
	require.Equal(t, "pwnix-tor:local", anon.ImageTor)
	require.Equal(t, anon.AddressPublic, anon.ClassifyAddress(netip.MustParseAddr("1.1.1.1")))
	require.Equal(t, anon.AddressPrivate, anon.ClassifyAddress(netip.MustParseAddr("10.0.0.1")))
	require.Equal(t, anon.AddressForbidden, anon.ClassifyAddress(netip.MustParseAddr("127.0.0.1")))
	require.Equal(t, anon.AddressForbidden, anon.ClassifyAddress(netip.MustParseAddr("169.254.169.254")))
	require.Equal(t, anon.AddressForbidden, anon.ClassifyAddress(netip.MustParseAddr("::1")))
	require.Equal(t, anon.AddressForbidden, anon.ClassifyAddress(netip.MustParseAddr("::ffff:127.0.0.1")))
}

func TestCapabilities(t *testing.T) {
	rec, err := anon.NewCapabilityRecord("tor.e2e", "tor", anon.CapabilitySkipped, "not built", "")
	require.NoError(t, err)
	raw, err := rec.JSON()
	require.NoError(t, err)
	require.Contains(t, string(raw), `"status":"skipped"`)
	_, err = anon.NewCapabilityRecord("x", "tor", anon.CapabilityAvailable, "", "")
	require.Error(t, err, "available requires verified digest")
	_, ok := anon.LookupCapability("tor.e2e")
	require.True(t, ok)
	require.NotEmpty(t, anon.DocumentedCapabilities())
}

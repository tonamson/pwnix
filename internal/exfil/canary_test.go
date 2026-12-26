package exfil_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/exfil"
)

func TestCanary(t *testing.T) {
	// Default is 64 KiB.
	c, err := exfil.GenerateCanary("eng-canary", "run-canary", 0)
	require.NoError(t, err)
	require.Equal(t, exfil.DefaultMaxBytes, int64(len(c.Data)))
	require.True(t, exfil.MarkerPattern.MatchString(c.Marker), "marker %q", c.Marker)
	require.True(t, bytes.HasPrefix(c.Data, []byte(c.Marker)), "payload must begin with the marker")
	require.Contains(t, string(c.Data), c.Marker)
	sum := sha256.Sum256(c.Data)
	require.Equal(t, hex.EncodeToString(sum[:]), c.SHA256)

	// Effective bytes respected and bounded at 1 MiB.
	small, err := exfil.GenerateCanary("eng-canary", "run-canary", 1024)
	require.NoError(t, err)
	require.Equal(t, 1024, len(small.Data))
	require.True(t, exfil.MarkerPattern.MatchString(small.Marker))
	_, err = exfil.GenerateCanary("eng-canary", "run-canary", exfil.MaxMaxBytes+1)
	require.Error(t, err)
	_, err = exfil.GenerateCanary("eng-canary", "run-canary", 8)
	require.Error(t, err)
	_, err = exfil.GenerateCanary("", "run-canary", 1024)
	require.Error(t, err)
	_, err = exfil.GenerateCanary("eng-canary", "", 1024)
	require.Error(t, err)

	// Marker uniqueness across calls.
	other, err := exfil.GenerateCanary("eng-canary", "run-canary", 0)
	require.NoError(t, err)
	require.NotEqual(t, c.Marker, other.Marker)
	require.NotEqual(t, c.SHA256, other.SHA256)
}

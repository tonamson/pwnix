package tor

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUserAgentDeterministic(t *testing.T) {
	a, l1 := UserAgentFor("eng-1")
	b, l2 := UserAgentFor("eng-1")
	require.Equal(t, a, b)
	require.Equal(t, l1, l2)
	require.NotEmpty(t, a)
	require.NotEmpty(t, l1)
}

func TestRedactTorLog(t *testing.T) {
	in := []byte("Bootstrapped 25%\nBridge obfs4 1.2.3.4:443 cert=abc\nPWNIX_TOR_CONTROL_PASSWORD=super-secret\nHashedControlPassword 16:aa:bb\n")
	out := string(RedactLog(in))
	require.Contains(t, out, "Bootstrapped 25%")
	require.NotContains(t, out, "super-secret")
	require.NotContains(t, out, "1.2.3.4")
	require.NotContains(t, out, "HashedControlPassword")
	require.True(t, bytes.Contains([]byte(out), []byte("REDACTED")))
}

func TestCredentialsFor(t *testing.T) {
	c, err := CredentialsFor("eng-1", bytes.NewReader(make([]byte, 64)))
	require.NoError(t, err)
	require.NotEmpty(t, c.Username)
	require.Len(t, CredentialHash(c), 16)
	require.Len(t, c.Password, 56)
	_, err = CredentialsFor("", nil)
	require.Error(t, err)
}

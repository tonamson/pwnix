package secrets

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSealOpenAndTamper(t *testing.T) {
	s, err := New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	sealed, err := s.Seal([]byte("sk-secret"))
	require.NoError(t, err)
	require.NotContains(t, string(sealed), "sk-secret")
	opened, err := s.Open(sealed)
	require.NoError(t, err)
	require.Equal(t, "sk-secret", string(opened))

	sealed[len(sealed)-1] ^= 0xff
	_, err = s.Open(sealed)
	require.Error(t, err)

	other, err := New(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	_, err = other.Open(sealed)
	require.Error(t, err)
	_, err = New([]byte("short"))
	require.Error(t, err)
}

func TestLoadOrCreatePermsAndReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "master.key")
	s1, err := LoadOrCreate(path)
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	sealed, err := s1.Seal([]byte("value"))
	require.NoError(t, err)

	s2, err := LoadOrCreate(path)
	require.NoError(t, err)
	opened, err := s2.Open(sealed)
	require.NoError(t, err)
	require.Equal(t, "value", string(opened))
}

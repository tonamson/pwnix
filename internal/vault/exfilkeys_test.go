package vault

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/secrets"
)

func TestExfilJobKeyEnvelope(t *testing.T) {
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	key, env, err := GenerateExfilJobKey(sealer, "eng-1", "job-1", now, time.Hour)
	require.NoError(t, err)
	require.Len(t, key, 32)
	require.NotEqual(t, make([]byte, 32), key)
	require.True(t, strings.HasPrefix(env.KeyID, "exkey_"))
	require.NotContains(t, string(env.SealedKey), string(key))
	require.NotContains(t, string(env.SealedKey), hex.EncodeToString(key))
	require.Equal(t, sealer.KeyVersion(), env.KeyVersion)
	require.NoError(t, env.Validate())

	opened, err := OpenExfilJobKey(sealer, env, now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, key, opened)
	_, err = OpenExfilJobKey(sealer, env, now.Add(2*time.Hour))
	require.ErrorIs(t, err, ErrExfilKeyExpired)

	raw, err := MarshalExfilKeyEnvelope(env)
	require.NoError(t, err)
	require.NotContains(t, string(raw), hex.EncodeToString(key))
	parsed, err := UnmarshalExfilKeyEnvelope(raw)
	require.NoError(t, err)
	require.Equal(t, env, parsed)
	_, err = UnmarshalExfilKeyEnvelope([]byte(`{"schema_version":1,"unknown":true}`))
	require.Error(t, err)
	_, err = UnmarshalExfilKeyEnvelope(bytes.Repeat([]byte("a"), 64<<10+1))
	require.Error(t, err)

	// Validation failures.
	_, _, err = GenerateExfilJobKey(nil, "eng-1", "job-1", now, time.Hour)
	require.Error(t, err)
	_, _, err = GenerateExfilJobKey(sealer, "", "job-1", now, time.Hour)
	require.Error(t, err)
	_, _, err = GenerateExfilJobKey(sealer, "eng-1", "job/1", now, time.Hour)
	require.Error(t, err)
	_, _, err = GenerateExfilJobKey(sealer, "eng-1", "job-1", now, time.Second)
	require.Error(t, err)
	_, _, err = GenerateExfilJobKey(sealer, "eng-1", "job-1", now, 40*24*time.Hour)
	require.Error(t, err)
	otherSealer, err := secrets.New(bytes.Repeat([]byte{0x6b}, 32))
	require.NoError(t, err)
	_, err = OpenExfilJobKey(otherSealer, env, now)
	require.Error(t, err)
	bad := env
	bad.SealedKey = []byte("bad")
	_, err = OpenExfilJobKey(sealer, bad, now)
	require.Error(t, err)
	bad = env
	bad.ExpiresAt = bad.CreatedAt
	require.Error(t, bad.Validate())
}

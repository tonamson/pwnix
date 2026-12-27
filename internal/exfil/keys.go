package exfil

import (
	"time"

	"pwnix/internal/secrets"
	"pwnix/internal/vault"
)

// JobKeyEnvelope aliases the vault per-job sealed key envelope.
type JobKeyEnvelope = vault.ExfilKeyEnvelope

// ErrExfilKeyExpired aliases the vault key expiry sentinel.
var ErrExfilKeyExpired = vault.ErrExfilKeyExpired

// GenerateJobKey creates a per-job 32-byte AEAD key sealed by the vault
// sealer. The returned plaintext key is transient and must be zeroed by the
// caller after encryption operations.
func GenerateJobKey(sealer *secrets.Sealer, engagementID, jobID string, now time.Time, ttl time.Duration) ([]byte, JobKeyEnvelope, error) {
	return vault.GenerateExfilJobKey(sealer, engagementID, jobID, now, ttl)
}

// OpenJobKey unseals a per-job key after expired/metadata validation.
func OpenJobKey(sealer *secrets.Sealer, env JobKeyEnvelope, now time.Time) ([]byte, error) {
	return vault.OpenExfilJobKey(sealer, env, now)
}

func MarshalJobKeyEnvelope(env JobKeyEnvelope) ([]byte, error) {
	return vault.MarshalExfilKeyEnvelope(env)
}

func UnmarshalJobKeyEnvelope(raw []byte) (JobKeyEnvelope, error) {
	return vault.UnmarshalExfilKeyEnvelope(raw)
}

func zeroExfilBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

package vault

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/secrets"
)

var (
	ErrExfilKeyConfig  = errors.New("vault: invalid exfil key request")
	ErrExfilKeyExpired = errors.New("vault: exfil key expired")
)

// ExfilKeyEnvelope holds one per-job AEAD key sealed by the vault sealer. The
// KeyID is metadata only; SealedKey never contains plaintext key material.
type ExfilKeyEnvelope struct {
	SchemaVersion int       `json:"schema_version"`
	KeyID         string    `json:"key_id"`
	EngagementID  string    `json:"engagement_id"`
	JobID         string    `json:"job_id"`
	SealedKey     []byte    `json:"sealed_key"`
	KeyVersion    string    `json:"key_version"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func validVaultExfilID(v string) bool {
	if v == "" || v != strings.TrimSpace(v) || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

// GenerateExfilJobKey creates a random 32-byte key sealed with sealer and
// returns the transient plaintext key plus its sealed envelope.
func GenerateExfilJobKey(sealer *secrets.Sealer, engagementID, jobID string, now time.Time, ttl time.Duration) ([]byte, ExfilKeyEnvelope, error) {
	var zero ExfilKeyEnvelope
	if sealer == nil || !validVaultExfilID(engagementID) || !validVaultExfilID(jobID) {
		return nil, zero, fmt.Errorf("%w: sealer, engagement_id and job_id are required", ErrExfilKeyConfig)
	}
	if ttl < time.Minute || ttl > 30*24*time.Hour {
		return nil, zero, fmt.Errorf("%w: ttl must be between 1m and 30d", ErrExfilKeyConfig)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, zero, err
	}
	sealed, err := sealer.Seal(key)
	if err != nil {
		zeroBytes(key)
		return nil, zero, err
	}
	idRaw := make([]byte, 12)
	if _, err := rand.Read(idRaw); err != nil {
		zeroBytes(key)
		return nil, zero, err
	}
	env := ExfilKeyEnvelope{
		SchemaVersion: 1,
		KeyID:         "exkey_" + hex.EncodeToString(idRaw),
		EngagementID:  engagementID,
		JobID:         jobID,
		SealedKey:     sealed,
		KeyVersion:    sealer.KeyVersion(),
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
	}
	return key, env, nil
}

func (e ExfilKeyEnvelope) Validate() error {
	if e.SchemaVersion != 1 || !validVaultExfilID(e.KeyID) || !validVaultExfilID(e.EngagementID) || !validVaultExfilID(e.JobID) {
		return fmt.Errorf("%w: invalid envelope metadata", ErrExfilKeyConfig)
	}
	if len(e.SealedKey) == 0 || e.CreatedAt.IsZero() || e.ExpiresAt.IsZero() || !e.ExpiresAt.After(e.CreatedAt) {
		return fmt.Errorf("%w: invalid sealed key or timestamps", ErrExfilKeyConfig)
	}
	return nil
}

// OpenExfilJobKey unseals the job key after validating envelope metadata and
// expiry. Caller owns zeroing the returned plaintext key.
func OpenExfilJobKey(sealer *secrets.Sealer, env ExfilKeyEnvelope, now time.Time) ([]byte, error) {
	if sealer == nil {
		return nil, fmt.Errorf("%w: sealer is required", ErrExfilKeyConfig)
	}
	if err := env.Validate(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !now.UTC().Before(env.ExpiresAt) {
		return nil, ErrExfilKeyExpired
	}
	key, err := sealer.Open(env.SealedKey)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%w: unseal failed", ErrExfilKeyConfig)
	}
	return key, nil
}

func MarshalExfilKeyEnvelope(env ExfilKeyEnvelope) ([]byte, error) {
	if err := env.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

func UnmarshalExfilKeyEnvelope(raw []byte) (ExfilKeyEnvelope, error) {
	var env ExfilKeyEnvelope
	if len(raw) == 0 || len(raw) > 64<<10 {
		return env, fmt.Errorf("%w: envelope empty or exceeds bound", ErrExfilKeyConfig)
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return env, fmt.Errorf("%w: decode envelope: %v", ErrExfilKeyConfig, err)
	}
	if err := env.Validate(); err != nil {
		return env, err
	}
	return env, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

package solana

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gagliardetto/solana-go"
	"github.com/mr-tron/base58"

	"pwnix/internal/impactproof"
)

func validateSolanaAddress(address string) error {
	if address == "" || address != strings.TrimSpace(address) {
		return fmt.Errorf("solana: address is required without surrounding whitespace")
	}
	if len(address) > 64 {
		return fmt.Errorf("solana: address exceeds base58 length")
	}
	decoded, err := base58.Decode(address)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("solana: address must be a base58-encoded 32-byte public key")
	}
	if base58.Encode(decoded) != address {
		return fmt.Errorf("solana: address is not canonical base58")
	}
	pub, err := solana.PublicKeyFromBase58(address)
	if err != nil || len(pub) != 32 {
		return fmt.Errorf("solana: address is not a valid Solana public key")
	}
	return nil
}

// ValidateAddress validates a base58 32-byte ed25519 public key.
func (a *Adapter) ValidateAddress(address string) error {
	return ValidateAddress(address)
}

// ValidateAddress validates a canonical base58 32-byte ed25519 public key
// without requiring a configured adapter.
func ValidateAddress(address string) error {
	return validateSolanaAddress(address)
}

// DeriveAddress derives the base58 public key from "solana_keypair" material.
// Accepted encodings: JSON array of 64 bytes, base58 64-byte secret key,
// base58 32-byte seed, or raw 64/32-byte secret bytes. A 64-byte form must
// have a public-key half matching the seed. Malformed inputs return errors and
// never panic; key bytes never appear in errors.
func (a *Adapter) DeriveAddress(material impactproof.KeyMaterial) (string, error) {
	if material.Format != keyFormatSolana {
		return "", fmt.Errorf("solana: unsupported key format %q", material.Format)
	}
	if len(material.Bytes) == 0 {
		return "", fmt.Errorf("solana: key material is empty")
	}
	if len(material.Bytes) == 64 {
		return deriveFromKeypairBytes(material.Bytes)
	}
	if len(material.Bytes) == 32 {
		return deriveFromSeed(material.Bytes)
	}
	raw := bytes.TrimSpace(material.Bytes)
	if len(raw) == 0 {
		return "", fmt.Errorf("solana: key material is empty")
	}
	if raw[0] == '[' {
		var arr []int
		if err := json.Unmarshal(raw, &arr); err != nil {
			return "", fmt.Errorf("solana: keypair JSON array is malformed")
		}
		if len(arr) != 64 {
			return "", fmt.Errorf("solana: keypair JSON array must contain 64 bytes")
		}
		decoded := make([]byte, 64)
		for i, v := range arr {
			if v < 0 || v > 255 {
				return "", fmt.Errorf("solana: keypair JSON array contains out-of-range byte")
			}
			decoded[i] = byte(v)
		}
		defer wipe(decoded)
		return deriveFromKeypairBytes(decoded)
	}
	decoded, err := base58.Decode(string(raw))
	if err != nil {
		return "", fmt.Errorf("solana: key material is not a valid JSON keypair or base58 secret")
	}
	defer wipe(decoded)
	switch len(decoded) {
	case 32:
		return deriveFromSeed(decoded)
	case 64:
		return deriveFromKeypairBytes(decoded)
	default:
		return "", fmt.Errorf("solana: base58 secret must decode to 32 or 64 bytes")
	}
}

func deriveFromSeed(seed []byte) (string, error) {
	if len(seed) != 32 {
		return "", fmt.Errorf("solana: seed must be 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	defer wipe(priv)
	return base58.Encode(priv.Public().(ed25519.PublicKey)), nil
}

func deriveFromKeypairBytes(keypair []byte) (string, error) {
	if len(keypair) != 64 {
		return "", fmt.Errorf("solana: keypair must be 64 bytes")
	}
	priv := ed25519.NewKeyFromSeed(keypair[:32])
	defer wipe(priv)
	if !bytes.Equal(priv[32:], keypair[32:]) {
		return "", fmt.Errorf("solana: keypair public key does not match seed")
	}
	return base58.Encode(priv[32:]), nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

package tor

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

type Credentials struct{ Username, Password string }

func CredentialsFor(engagementID string, entropy io.Reader) (Credentials, error) {
	if engagementID == "" {
		return Credentials{}, errors.New("tor: engagement id is required")
	}
	if entropy == nil {
		entropy = rand.Reader
	}
	var raw [32]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		return Credentials{}, fmt.Errorf("tor: entropy: %w", err)
	}
	digest := sha256.Sum256([]byte(engagementID))
	username := "rt-" + hex.EncodeToString(digest[:5]) + "-" + hex.EncodeToString(raw[:4])
	password := hex.EncodeToString(raw[4:])
	if len(username) > 64 || len(password) < 16 {
		return Credentials{}, errors.New("tor: invalid generated credentials")
	}
	return Credentials{Username: username, Password: password}, nil
}

// CredentialHash returns the 16-hex prefix of sha256(username+"\n"+password).
func CredentialHash(c Credentials) string {
	sum := sha256.Sum256([]byte(c.Username + "\n" + c.Password))
	return hex.EncodeToString(sum[:])[:16]
}

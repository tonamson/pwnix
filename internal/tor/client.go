package tor

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

type ctxKey string

const engagementKey ctxKey = "tor-engagement-id"

func WithEngagementID(ctx context.Context, engagementID string) context.Context {
	return context.WithValue(ctx, engagementKey, engagementID)
}
func EngagementIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(engagementKey).(string)
	return v, ok && strings.TrimSpace(v) != ""
}

// HashControlPassword renders Tor HashedControlPassword "16:<salt16hex>:<sha1hex40>".
func HashControlPassword(plaintext string) (string, error) {
	if plaintext == "" {
		return "", ErrTorControlPasswordRequired
	}
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return hashControlPasswordWithSalt(plaintext, salt)
}

func hashControlPasswordWithSalt(plaintext string, salt []byte) (string, error) {
	if plaintext == "" || len(salt) != 8 {
		return "", ErrTorControlPasswordRequired
	}
	h := sha1.New()
	h.Write(salt)
	h.Write([]byte(plaintext))
	return "16:" + hex.EncodeToString(salt) + ":" + hex.EncodeToString(h.Sum(nil)), nil
}

// ControlPasswordConfigDigest is a deterministic HMAC digest for in-memory
// config comparisons; never persisted/logged/argv.
func ControlPasswordConfigDigest(plaintext string) string {
	mac := hmac.New(sha256.New, []byte("rt-m11-tor-config-v1"))
	mac.Write([]byte(plaintext))
	return hex.EncodeToString(mac.Sum(nil))
}

func ExitFingerprintHash(fingerprints []string) string {
	sorted := append([]string(nil), fingerprints...)
	for i := range sorted {
		sorted[i] = strings.ToUpper(strings.TrimSpace(sorted[i]))
	}
	// simple insertion sort avoids extra imports
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j] < sorted[j-1]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

func ClassifyExitError(socksReply byte, err error) error {
	if errors.Is(err, ErrTorUnavailable) || errors.Is(err, ErrTorBootstrap) || errors.Is(err, ErrTorExitBlocked) {
		return err
	}
	if socksReply != 0 {
		return fmt.Errorf("%w: socks reply %d", ErrTorExitBlocked, socksReply)
	}
	return ErrTorExitBlocked
}

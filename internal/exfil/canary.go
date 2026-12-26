package exfil

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// MinCanaryBytes is the smallest accepted canary payload.
	MinCanaryBytes = int64(64)
	// markerNonceBytes is the random nonce length; hex = 16 chars.
	markerNonceBytes = 8
)

// Canary is one generated synthetic canary payload.
type Canary struct {
	Data   []byte
	Marker string
	SHA256 string
}

func shortID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() == 8 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}

func markerFor(engagementID, runID string) (string, error) {
	nonce := make([]byte, markerNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("exfil: generate canary nonce: %w", err)
	}
	marker := fmt.Sprintf("RT-CANARY-%s-%s-%s",
		shortID(engagementID), shortID(runID), hex.EncodeToString(nonce))
	if len(marker) > 128 {
		return "", errors.New("exfil: generated marker exceeds bound")
	}
	return marker, nil
}

// deterministicFiller derives filler bytes from SHA-256(seed || counter).
func deterministicFiller(seed []byte, n int) []byte {
	if n <= 0 {
		return nil
	}
	out := make([]byte, 0, n+sha256.Size)
	var counter uint64
	for len(out) < n {
		h := sha256.New()
		_, _ = h.Write(seed)
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], counter)
		_, _ = h.Write(buf[:])
		out = append(out, h.Sum(nil)...)
		counter++
	}
	return out[:n]
}

// GenerateCanary creates a synthetic canary payload: the RT-CANARY marker plus
// deterministic SHA-256-counter filler. No caller-supplied content exists.
// maxBytes defaults to 64 KiB and is capped at 1 MiB.
func GenerateCanary(engagementID, runID string, maxBytes int64) (Canary, error) {
	engagementID = strings.TrimSpace(engagementID)
	runID = strings.TrimSpace(runID)
	if engagementID == "" || runID == "" {
		return Canary{}, errors.New("exfil: engagement_id and run_id are required for canary generation")
	}
	if maxBytes == 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBytes < MinCanaryBytes || maxBytes > MaxMaxBytes {
		return Canary{}, fmt.Errorf("exfil: canary max_bytes must be between %d and %d", MinCanaryBytes, MaxMaxBytes)
	}
	marker, err := markerFor(engagementID, runID)
	if err != nil {
		return Canary{}, err
	}
	header := append([]byte(marker), '\n')
	if int64(len(header)) >= maxBytes {
		return Canary{}, errors.New("exfil: max_bytes is too small for the canary marker")
	}
	seed := sha256.Sum256([]byte(marker))
	filler := deterministicFiller(seed[:], int(maxBytes)-len(header))
	data := make([]byte, 0, int(maxBytes))
	data = append(data, header...)
	data = append(data, filler...)
	sum := sha256.Sum256(data)
	return Canary{
		Data:   data,
		Marker: marker,
		SHA256: hex.EncodeToString(sum[:]),
	}, nil
}

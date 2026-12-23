package impactverify

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// DedupeKey computes the deterministic cross-engagement-safe dedupe fingerprint
// sha256(engagement_id|target|class|location|normalized-evidence-hash).
//
// The engagement ID is always part of the preimage, so identical findings in
// two engagements can never merge. class is case-folded and the evidence hash
// is normalized (trimmed, lowercased, optional "sha256:" prefix removed).
// The returned value is a bare lowercase 64-character hex SHA-256 digest.
func DedupeKey(engagementID, target, class, location, normalizedEvidenceHash string) string {
	preimage := strings.Join([]string{
		strings.TrimSpace(engagementID),
		strings.TrimSpace(target),
		strings.ToLower(strings.TrimSpace(class)),
		strings.TrimSpace(location),
		normalizeHashValue(normalizedEvidenceHash),
	}, "|")
	sum := sha256.Sum256([]byte(preimage))
	return hex.EncodeToString(sum[:])
}

// normalizeHashValue returns a canonical bare lowercase SHA-256 hex value.
// It strips whitespace, an optional "sha256:" prefix and lowercases the value.
func normalizeHashValue(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "sha256:")
	return strings.TrimSpace(s)
}

// validSHA256Hash reports whether raw is a canonical SHA-256 value, accepting
// either bare 64-character lowercase hex or the "sha256:" prefixed form.
func validSHA256Hash(raw string) bool {
	normalized := normalizeHashValue(raw)
	if len(normalized) != 64 {
		return false
	}
	for _, r := range normalized {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

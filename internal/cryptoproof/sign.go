package cryptoproof

import (
	"fmt"
	"strings"

	"pwnix/internal/impactproof"
)

// ValidateSignedPayload checks the common signed transaction invariants used
// by chain adapters and tests: non-empty raw bytes/hash, matching intent hash
// and canonical atomic fee. It never inspects or returns key material.
func ValidateSignedPayload(signed impactproof.SignedTransaction, expectedIntentHash string) error {
	if len(signed.Raw) == 0 {
		return fmt.Errorf("cryptoproof: signed raw transaction is empty")
	}
	if strings.TrimSpace(signed.Hash) == "" {
		return fmt.Errorf("cryptoproof: signed tx hash is required")
	}
	if expectedIntentHash != "" && signed.IntentHash != expectedIntentHash {
		return fmt.Errorf("cryptoproof: signed intent hash does not match plan")
	}
	if _, err := ParseAtomic("signed fee_atomic", signed.FeeAtomic, true); err != nil {
		return err
	}
	return nil
}

// ZeroKeyMaterial wipes KeyMaterial bytes best-effort.
func ZeroKeyMaterial(material *impactproof.KeyMaterial) {
	if material != nil {
		material.Zero()
	}
}

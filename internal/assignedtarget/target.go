// Package assignedtarget resolves operator-assigned targets, enforces scope
// allowlists, and observes/pins protocol-appropriate endpoint fingerprints
// before any credentialed connection. There is no lab target mode.
package assignedtarget

import (
	"errors"
	"fmt"

	"pwnix/internal/domain"
)

// Sentinels returned by resolver and fingerprint operations. Mismatch is the
// domain sentinel shared with domain.CompareFingerprint.
var (
	ErrTargetNotFound           = errors.New("assignedtarget: target not found")
	ErrTargetOutOfScope         = errors.New("assignedtarget: target endpoint is out of scope")
	ErrTargetIdentityMismatch   = domain.ErrTargetIdentityMismatch
	ErrTargetServiceUnavailable = errors.New("assignedtarget: target service unavailable")
	ErrFingerprintUnavailable   = errors.New("assignedtarget: fingerprint unavailable")
)

// ParseTargetsPolicy parses and validates an engagement's assigned_targets_json
// policy value. Empty input returns no targets.
func ParseTargetsPolicy(policyJSON string) ([]domain.AssignedTarget, error) {
	targets, err := domain.DecodeAssignedTargetsJSON([]byte(policyJSON))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, t := range targets {
		if err := t.Validate(); err != nil {
			return nil, fmt.Errorf("assigned_targets_json[%d] target %q: %w", i, t.ID, err)
		}
		if seen[t.ID] {
			return nil, fmt.Errorf("assigned_targets_json contains duplicate target id %q", t.ID)
		}
		seen[t.ID] = true
	}
	return targets, nil
}

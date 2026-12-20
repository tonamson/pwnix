package labservice

import (
	"fmt"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
)

const PackPhase3 = "phase3"

const (
	NetworkProfileIsolated   = "isolated"
	NetworkProfileIsolatedL2 = "isolated_l2"
	NetworkProfileMulti      = "multi"

	defaultCleanupSpecJSON = `{"containers":["service"],"volumes":["service"],"networks":["service"],"timeout_seconds":30}`
)

// AllowedApprovalClasses is the strict M7 approval-class allowlist.
var AllowedApprovalClasses = map[string]bool{
	"cloud_read":      true,
	"cloud_write":     true,
	"exploit":         true,
	"c2_listener":     true,
	"credential_dump": true,
	"persistence":     true,
	"destructive":     true,
	"l2_poisoning":    true,
	"pivot_tunnel":    true,
}

// AllowedRisks is the strict action risk allowlist.
var AllowedRisks = map[string]bool{
	"low":      true,
	"medium":   true,
	"high":     true,
	"critical": true,
}

// AllowedNetworkProfiles is the strict descriptor network-profile allowlist.
var AllowedNetworkProfiles = map[string]bool{
	NetworkProfileIsolated:   true,
	NetworkProfileIsolatedL2: true,
	NetworkProfileMulti:      true,
}

// AllowedLicenses is the verified SPDX license allowlist for Phase 3
// descriptors in the M7 baseline.
var AllowedLicenses = map[string]bool{
	"GPL-3.0":      true,
	"GPL-3.0-only": true,
	"Apache-2.0":   true,
	"BSD-3-Clause": true,
	"MIT":          true,
}

// AllowedLabProfiles is the Phase 3 lab profile allowlist.
var AllowedLabProfiles = map[domain.LabProfile]bool{
	domain.LabProfileIsolated: true,
	domain.LabProfileWindows:  true,
	domain.LabProfileCloud:    true,
	domain.LabProfileGameIAP:  true,
}

// AllowedCapabilities is the lab-only capability allowlist (NET_RAW and
// NET_ADMIN for Responder L2 poisoning). Privileged mode is never allowed.
var AllowedCapabilities = map[string]bool{
	labrunner.CapabilityNetRaw:   true,
	labrunner.CapabilityNetAdmin: true,
}

// ValidateCapabilitiesAllowlist validates descriptor capabilities against the
// strict lab-only allowlist and rejects duplicates/unknown capabilities.
func ValidateCapabilitiesAllowlist(caps []string) error {
	if err := labrunner.ValidateCapabilities(caps); err != nil {
		return err
	}
	for _, c := range caps {
		if !AllowedCapabilities[c] {
			return fmt.Errorf("labservice: capability %q is not allowed", c)
		}
	}
	return nil
}

// DescriptorImageRefs returns the sorted unique descriptor image references.
func DescriptorImageRefs() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, d := range Phase3Descriptors() {
		if !seen[d.Image] {
			seen[d.Image] = true
			out = append(out, d.Image)
		}
	}
	// Descriptor order is deterministic; sort for stable availability rows.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

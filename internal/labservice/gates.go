package labservice

import (
	"fmt"

	"pwnix/internal/domain"
)

var canonicalLabProfileOrder = []domain.LabProfile{
	domain.LabProfileIsolated,
	domain.LabProfileWindows,
	domain.LabProfileCloud,
	domain.LabProfileGameIAP,
}

// ResolveEnabledLabProfile returns the first canonical lab profile explicitly
// allowed by BOTH global lab settings and the engagement policy. Empty or
// invalid profile lists fail closed with ErrServiceUnavailable: lab-only
// operations (including reconcile) must never be enabled by default.
func ResolveEnabledLabProfile(settings *domain.LabSettings, pol *domain.EngagementPolicy) (domain.LabProfile, error) {
	if settings == nil {
		return "", ErrServiceUnavailable{Reason: "global lab settings are unavailable"}
	}
	if err := domain.ValidateLabProfiles(settings.AllowedLabProfiles); err != nil {
		return "", ErrServiceUnavailable{Reason: "global lab profile policy is invalid"}
	}
	if len(settings.AllowedLabProfiles) == 0 {
		return "", ErrServiceUnavailable{Reason: "global lab settings have no allowed lab profiles"}
	}
	if pol == nil {
		return "", ErrServiceUnavailable{Reason: "engagement policy is unavailable"}
	}
	if err := domain.ValidateLabProfiles(pol.LabProfiles); err != nil {
		return "", ErrServiceUnavailable{Reason: "engagement lab profile policy is invalid"}
	}
	if !pol.Phase3Enabled {
		return "", ErrServiceUnavailable{Reason: "phase3 is not enabled for this engagement"}
	}
	if len(pol.LabProfiles) == 0 {
		return "", ErrServiceUnavailable{Reason: "engagement has no enabled lab profiles"}
	}
	for _, profile := range canonicalLabProfileOrder {
		name := string(profile)
		if containsString(settings.AllowedLabProfiles, name) && containsString(pol.LabProfiles, name) {
			return profile, nil
		}
	}
	return "", ErrServiceUnavailable{Reason: fmt.Sprintf("no lab profile is enabled by both global lab settings and engagement policy")}
}

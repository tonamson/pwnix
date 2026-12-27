package campaign

import "pwnix/internal/domain"

// AutoCampaignProfileAllowsClass reports whether an operator-confirmed M12
// AutonomousAPTProfile authorizes actionClass. Invalid profiles and unknown
// classes fail closed.
func AutoCampaignProfileAllowsClass(profile domain.AutonomousAPTProfile, actionClass string) bool {
	if err := profile.Validate(); err != nil || !domain.ValidAPTActionClass(actionClass) {
		return false
	}
	for _, c := range profile.AllowedActionClasses {
		if c == actionClass {
			return true
		}
	}
	return false
}

// AutoCampaignProfileAllowsTarget reports whether targetID is explicitly
// listed in the validated M12 AutonomousAPTProfile.
func AutoCampaignProfileAllowsTarget(profile domain.AutonomousAPTProfile, targetID string) bool {
	if err := profile.Validate(); err != nil || targetID == "" {
		return false
	}
	for _, t := range profile.TargetIDs {
		if t == targetID {
			return true
		}
	}
	return false
}

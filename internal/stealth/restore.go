package stealth

import (
	"errors"
	"fmt"
	"strings"
)

var ErrUnsupportedPlatform = errors.New("stealth: unsupported platform for action")
var ErrRestoreNotAvailable = errors.New("stealth: restore is not available for action")

// RestoreStep is the fixed restore descriptor executed through the same
// target executor. It contains no arbitrary command/argv surface.
type RestoreStep struct {
	Action            Action `json:"action"`
	TechniqueID       string `json:"technique_id"`
	Platform          string `json:"platform"`
	RestoreMode       string `json:"restore_mode"`
	RequiresElevation bool   `json:"requires_elevation"`
	Description       string `json:"description"`
}

// RestorePlanFor builds the fixed restore plan for one allowlisted action.
func RestorePlanFor(action Action, platform string) (RestorePlan, error) {
	spec, ok := LookupAction(action)
	if !ok {
		return RestorePlan{}, fmt.Errorf("%w: %q", ErrUnsupportedAction, action)
	}
	platform = strings.ToLower(strings.TrimSpace(platform))
	if !specSupportsPlatform(spec, platform) {
		return RestorePlan{}, fmt.Errorf("%w: action %s on %s", ErrUnsupportedPlatform, action, platform)
	}
	if !spec.RequiresRestore {
		return RestorePlan{}, fmt.Errorf("%w: %s", ErrRestoreNotAvailable, action)
	}
	step := RestoreStep{
		Action: spec.Action, TechniqueID: spec.TechniqueID, Platform: platform,
		RestoreMode:       "restore_" + string(spec.Action),
		RequiresElevation: spec.RequiresElevation,
		Description:       "restore " + string(spec.Action) + " state on assigned target",
	}
	return RestorePlan{Steps: []RestoreStep{step}, Required: true}, nil
}

type RestorePlan struct {
	Steps    []RestoreStep `json:"steps"`
	Required bool          `json:"required"`
}

func (p RestorePlan) Validate() error {
	if len(p.Steps) == 0 || len(p.Steps) > 8 {
		return errors.New("stealth: restore plan steps invalid")
	}
	for _, step := range p.Steps {
		spec, ok := LookupAction(step.Action)
		if !ok || spec.TechniqueID != step.TechniqueID || !specSupportsPlatform(spec, step.Platform) {
			return errors.New("stealth: restore step does not match fixed action catalog")
		}
		if step.RestoreMode != "restore_"+string(spec.Action) {
			return errors.New("stealth: restore mode is not the fixed allowlisted mode")
		}
	}
	return nil
}

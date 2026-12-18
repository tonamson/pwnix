package toolcatalog

import (
	"fmt"
	"strings"

	"rtresearch/internal/policy"
)

// EffectivePolicy is the resolved per-invocation policy for a manifest and
// validated argument object. ApprovalClass/ActionKey/LabProfile/Risk are
// resolved from action_classes and manifest defaults; dangerous approval
// classes escalate Risk to at least high.
type EffectivePolicy struct {
	ApprovalClass    string `json:"approval_class"`
	ActionKey        string `json:"action_key"`
	Risk             string `json:"risk"`
	Class            string `json:"class"`
	LabProfile       string `json:"lab_profile"`
	LabOnly          bool   `json:"lab_only"`
	NetworkMode      string `json:"network_mode"`
	RequiresApproval bool   `json:"requires_approval"`
}

// ActionPolicyForManifest resolves the effective approval policy for one
// manifest invocation. It is fail-closed: unknown risk/class/lab profile/
// network mode, invalid gateway protocols, missing/non-string action values
// for action schemas, and unresolved approval classes for new-pack manifests
// all return errors.
func ActionPolicyForManifest(manifest Manifest, validatedArgs map[string]any) (EffectivePolicy, error) {
	risk := strings.TrimSpace(manifest.Risk)
	if !validRisks[risk] {
		return EffectivePolicy{}, fmt.Errorf("unknown risk %q", manifest.Risk)
	}
	if !validClasses[manifest.Class] {
		return EffectivePolicy{}, fmt.Errorf("unknown class %q", manifest.Class)
	}
	if manifest.LabProfile != "" && !validLabProfiles[manifest.LabProfile] {
		return EffectivePolicy{}, fmt.Errorf("unknown lab_profile %q", manifest.LabProfile)
	}
	if !validNetworkModes[manifest.NetworkMode] {
		return EffectivePolicy{}, fmt.Errorf("unknown network_mode %q", manifest.NetworkMode)
	}
	if err := validateGatewayProtocols(manifest); err != nil {
		return EffectivePolicy{}, err
	}
	info, err := inspectInputSchema(manifest.InputSchema)
	if err != nil {
		return EffectivePolicy{}, fmt.Errorf("input_schema: %w", err)
	}

	actionKey := "_default"
	if info.hasAction {
		raw, ok := validatedArgs["action"]
		if !ok {
			return EffectivePolicy{}, fmt.Errorf("action is required for schema declaring action")
		}
		action, ok := raw.(string)
		if !ok || strings.TrimSpace(action) == "" {
			return EffectivePolicy{}, fmt.Errorf("action must be a non-empty string")
		}
		if action != strings.TrimSpace(action) {
			return EffectivePolicy{}, fmt.Errorf("action must not contain surrounding whitespace")
		}
		if len(info.actionEnum) > 0 && !info.actionEnumSet[action] {
			return EffectivePolicy{}, fmt.Errorf("action %q is not declared in schema action enum", action)
		}
		actionKey = action
	}

	for key, class := range manifest.ActionClasses {
		if key == "" || key != strings.TrimSpace(key) {
			return EffectivePolicy{}, fmt.Errorf("action_classes contains an empty or malformed action key")
		}
		if !info.hasAction {
			if key != "_default" {
				return EffectivePolicy{}, fmt.Errorf("action_classes key %q is not allowed for an action-less schema", key)
			}
		} else if key != "_default" && !info.actionEnumSet[key] {
			return EffectivePolicy{}, fmt.Errorf("action_classes key %q is not in schema action enum", key)
		}
		if !policy.ValidApprovalClass(class) {
			return EffectivePolicy{}, fmt.Errorf("approval_class %q in action_classes is not valid", class)
		}
	}

	approvalClass := ""
	if manifest.ActionClasses != nil {
		if class, ok := manifest.ActionClasses[actionKey]; ok {
			approvalClass = class
		} else if class, ok := manifest.ActionClasses["_default"]; ok {
			approvalClass = class
		}
	}
	if approvalClass == "" {
		approvalClass = manifest.ApprovalClass
	}
	if approvalClass == "" {
		// Core M1-M5 manifests predate approval metadata and remain valid.
		if isNewPack(manifest.Pack) || info.hasAction || manifest.ActionClasses != nil || manifest.ApprovalClass != "" {
			return EffectivePolicy{}, fmt.Errorf("approval_class could not be resolved for action %q", actionKey)
		}
	} else if !policy.ValidApprovalClass(approvalClass) {
		return EffectivePolicy{}, fmt.Errorf("approval_class %q is not valid", approvalClass)
	}

	effectiveRisk := risk
	if policy.IsDangerousApprovalClass(approvalClass) {
		switch effectiveRisk {
		case "low", "medium":
			effectiveRisk = "high"
		}
	}
	requiresApproval := manifest.RequiresApproval ||
		effectiveRisk == "high" ||
		effectiveRisk == "critical" ||
		manifest.Class == string(policy.ClassAPT) ||
		policy.IsDangerousApprovalClass(approvalClass)

	return EffectivePolicy{
		ApprovalClass:    approvalClass,
		ActionKey:        actionKey,
		Risk:             effectiveRisk,
		Class:            manifest.Class,
		LabProfile:       manifest.LabProfile,
		LabOnly:          manifest.LabProfile != "",
		NetworkMode:      manifest.NetworkMode,
		RequiresApproval: requiresApproval,
	}, nil
}

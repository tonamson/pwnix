package toolcatalog

import (
	"fmt"
	"strings"

	"rtresearch/internal/policy"
)

// EffectiveActionPolicy is the resolved per-invocation policy for a manifest
// and validated argument object. ApprovalClass/ActionKey/LabProfile/Risk are
// resolved from manifest defaults, action_classes, action_policy, and
// variant_policy; dangerous approval classes escalate Risk to at least high.
type EffectiveActionPolicy struct {
	ApprovalClass    string `json:"approval_class"`
	ActionKey        string `json:"action_key"`
	Risk             string `json:"risk"`
	Class            string `json:"class"`
	LabProfile       string `json:"lab_profile"`
	LabOnly          bool   `json:"lab_only"`
	NetworkMode      string `json:"network_mode"`
	RequiresApproval bool   `json:"requires_approval"`
	ImageRef         string `json:"image_ref,omitempty"`
}

// EffectivePolicy is kept as an alias for M6 callers.
type EffectivePolicy = EffectiveActionPolicy

type effectiveFields struct {
	approvalClass string
	risk          string
	labProfile    string
	labOnly       bool
	networkMode   string
	imageRef      string
}

func (f *effectiveFields) applyOverride(ov ActionPolicyOverride) {
	if ov.ApprovalClass != "" {
		f.approvalClass = ov.ApprovalClass
	}
	if ov.Risk != "" {
		f.risk = ov.Risk
	}
	if ov.LabProfile != "" {
		f.labProfile = ov.LabProfile
		// A resolved concrete lab profile implies lab-only execution, matching
		// M6 manifest semantics.
		f.labOnly = true
	}
	if ov.LabOnly {
		f.labOnly = true
	}
	if ov.NetworkMode != "" {
		f.networkMode = ov.NetworkMode
	}
	if ov.ImageRef != "" {
		f.imageRef = ov.ImageRef
	}
}

// ActionPolicyForManifest resolves the effective approval policy for one
// manifest invocation. It is fail-closed: unknown risk/class/lab profile/
// network mode, invalid gateway protocols, invalid action/variant policy
// overrides, missing/non-string action values for action schemas, unresolved
// approval classes for new-pack manifests, critical risk without an approval
// class, and lab_only without a lab profile all return errors.
func ActionPolicyForManifest(manifest Manifest, validatedArgs map[string]any) (EffectiveActionPolicy, error) {
	risk := strings.TrimSpace(manifest.Risk)
	if !validRisks[risk] {
		return EffectiveActionPolicy{}, fmt.Errorf("unknown risk %q", manifest.Risk)
	}
	if !validClasses[manifest.Class] {
		return EffectiveActionPolicy{}, fmt.Errorf("unknown class %q", manifest.Class)
	}
	if manifest.LabProfile != "" && !validLabProfiles[manifest.LabProfile] {
		return EffectiveActionPolicy{}, fmt.Errorf("unknown lab_profile %q", manifest.LabProfile)
	}
	if !validNetworkModes[manifest.NetworkMode] {
		return EffectiveActionPolicy{}, fmt.Errorf("unknown network_mode %q", manifest.NetworkMode)
	}
	if err := validateGatewayProtocols(manifest); err != nil {
		return EffectiveActionPolicy{}, err
	}
	info, err := inspectInputSchema(manifest.InputSchema)
	if err != nil {
		return EffectiveActionPolicy{}, fmt.Errorf("input_schema: %w", err)
	}

	actionKey := "_default"
	if info.hasAction {
		raw, ok := validatedArgs["action"]
		if !ok {
			return EffectiveActionPolicy{}, fmt.Errorf("action is required for schema declaring action")
		}
		action, ok := raw.(string)
		if !ok || strings.TrimSpace(action) == "" {
			return EffectiveActionPolicy{}, fmt.Errorf("action must be a non-empty string")
		}
		if action != strings.TrimSpace(action) {
			return EffectiveActionPolicy{}, fmt.Errorf("action must not contain surrounding whitespace")
		}
		if len(info.actionEnum) > 0 && !info.actionEnumSet[action] {
			return EffectiveActionPolicy{}, fmt.Errorf("action %q is not declared in schema action enum", action)
		}
		actionKey = action
	}

	for key, class := range manifest.ActionClasses {
		if key == "" || key != strings.TrimSpace(key) {
			return EffectiveActionPolicy{}, fmt.Errorf("action_classes contains an empty or malformed action key")
		}
		if !info.hasAction {
			if key != "_default" {
				return EffectiveActionPolicy{}, fmt.Errorf("action_classes key %q is not allowed for an action-less schema", key)
			}
		} else if key != "_default" && !info.actionEnumSet[key] {
			return EffectiveActionPolicy{}, fmt.Errorf("action_classes key %q is not in schema action enum", key)
		}
		if !policy.ValidApprovalClass(class) {
			return EffectiveActionPolicy{}, fmt.Errorf("approval_class %q in action_classes is not valid", class)
		}
	}
	if err := validateActionPolicy(manifest, info); err != nil {
		return EffectiveActionPolicy{}, err
	}
	if err := validateVariantPolicy(manifest, info); err != nil {
		return EffectiveActionPolicy{}, err
	}

	fields := effectiveFields{
		approvalClass: manifest.ApprovalClass,
		risk:          risk,
		labProfile:    manifest.LabProfile,
		labOnly:       manifest.LabOnly || manifest.LabProfile != "",
		networkMode:   manifest.NetworkMode,
		imageRef:      manifest.Image,
	}

	if manifest.ActionClasses != nil {
		if class, ok := manifest.ActionClasses[actionKey]; ok {
			fields.approvalClass = class
		} else if class, ok := manifest.ActionClasses["_default"]; ok {
			fields.approvalClass = class
		}
	}
	if manifest.ActionPolicy != nil {
		ov, ok := manifest.ActionPolicy[actionKey]
		if !ok {
			ov, ok = manifest.ActionPolicy["_default"]
		}
		if ok {
			fields.applyOverride(ov)
		}
	}
	for _, variant := range manifest.VariantPolicy {
		raw, ok := validatedArgs[variant.WhenField]
		if !ok {
			continue
		}
		switch want := variant.WhenValue.(type) {
		case string:
			got, ok := raw.(string)
			if !ok {
				return EffectiveActionPolicy{}, fmt.Errorf("variant_policy when_field %q expects string argument", variant.WhenField)
			}
			if got == want {
				fields.applyOverride(variant.ActionPolicyOverride)
			}
		case bool:
			got, ok := raw.(bool)
			if !ok {
				return EffectiveActionPolicy{}, fmt.Errorf("variant_policy when_field %q expects boolean argument", variant.WhenField)
			}
			if got == want {
				fields.applyOverride(variant.ActionPolicyOverride)
			}
		default:
			return EffectiveActionPolicy{}, fmt.Errorf("variant_policy when_value for %q is invalid", variant.WhenField)
		}
	}

	if fields.approvalClass == "" {
		// Core M1-M5 manifests predate approval metadata and remain valid.
		if isNewPack(manifest.Pack) || info.hasAction || manifest.ActionClasses != nil ||
			manifest.ActionPolicy != nil || manifest.ApprovalClass != "" || manifest.LabOnly ||
			manifest.LabProfile != "" {
			return EffectiveActionPolicy{}, fmt.Errorf("approval_class could not be resolved for action %q", actionKey)
		}
	} else if !policy.ValidApprovalClass(fields.approvalClass) {
		return EffectiveActionPolicy{}, fmt.Errorf("approval_class %q is not valid", fields.approvalClass)
	}
	if !validRisks[fields.risk] {
		return EffectiveActionPolicy{}, fmt.Errorf("unknown risk %q", fields.risk)
	}
	if fields.risk == "critical" && fields.approvalClass == "" {
		return EffectiveActionPolicy{}, fmt.Errorf("critical risk requires a non-empty approval_class")
	}
	if fields.labProfile != "" && !validLabProfiles[fields.labProfile] {
		return EffectiveActionPolicy{}, fmt.Errorf("unknown lab_profile %q", fields.labProfile)
	}
	if fields.labOnly && fields.labProfile == "" {
		return EffectiveActionPolicy{}, fmt.Errorf("lab_only requires a non-empty lab_profile")
	}
	if !validNetworkModes[fields.networkMode] {
		return EffectiveActionPolicy{}, fmt.Errorf("unknown network_mode %q", fields.networkMode)
	}
	gatewayCheck := manifest
	gatewayCheck.NetworkMode = fields.networkMode
	if err := validateGatewayProtocols(gatewayCheck); err != nil {
		return EffectiveActionPolicy{}, err
	}
	if fields.imageRef != "" {
		if err := validateImageRefValue(fields.imageRef); err != nil {
			return EffectiveActionPolicy{}, err
		}
	}

	effectiveRisk := fields.risk
	if policy.IsDangerousApprovalClass(fields.approvalClass) {
		switch effectiveRisk {
		case "low", "medium":
			effectiveRisk = "high"
		}
	}
	requiresApproval := manifest.RequiresApproval ||
		effectiveRisk == "high" ||
		effectiveRisk == "critical" ||
		manifest.Class == string(policy.ClassAPT) ||
		policy.IsDangerousApprovalClass(fields.approvalClass)

	return EffectiveActionPolicy{
		ApprovalClass:    fields.approvalClass,
		ActionKey:        actionKey,
		Risk:             effectiveRisk,
		Class:            manifest.Class,
		LabProfile:       fields.labProfile,
		LabOnly:          fields.labOnly,
		NetworkMode:      fields.networkMode,
		RequiresApproval: requiresApproval,
		ImageRef:         fields.imageRef,
	}, nil
}

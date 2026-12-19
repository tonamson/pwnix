package toolcatalog

import (
	"fmt"
	"strings"

	"rtresearch/internal/policy"
)

// ResolvedActionPolicy is the resolved per-invocation policy for a manifest
// and validated argument object. ActionClass is the action_classes mapping,
// ApprovalClass is the effective approval class (step-up classes bind their
// own approval class; other actions defer to manifest/action_policy rules).
// ActionKey/LabProfile/Risk/NetworkMode/etc. preserve the M6 baseline fields
// consumed by existing callers, and dangerous approval classes escalate Risk
// to at least high.
type ResolvedActionPolicy struct {
	ActionClass      string `json:"action_class,omitempty"`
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

// EffectiveActionPolicy is kept as an alias for M6/M7 callers.
type EffectiveActionPolicy = ResolvedActionPolicy

// EffectivePolicy is kept as an alias for M6/M7 callers.
type EffectivePolicy = ResolvedActionPolicy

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
// class, lab_only without a lab profile, and any invalid APT manifest or
// missing APT action-class mapping all return errors. The manifest is fully
// validated (Validate) before policy resolution so callers cannot bypass
// baseline or APT contract checks.
func ActionPolicyForManifest(manifest Manifest, validatedArgs map[string]any) (ResolvedActionPolicy, error) {
	if err := Validate(manifest); err != nil {
		return ResolvedActionPolicy{}, err
	}
	apt := isAPTManifest(manifest)
	if manifest.Platform != "" && !validPlatforms[manifest.Platform] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown platform %q", manifest.Platform)
	}
	if err := validateCapabilityList(manifest.RequiresCapabilities); err != nil {
		return ResolvedActionPolicy{}, err
	}
	if err := validateSecretExtractorList(manifest.SecretExtractors); err != nil {
		return ResolvedActionPolicy{}, err
	}
	risk := strings.TrimSpace(manifest.Risk)
	if !validRisks[risk] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown risk %q", manifest.Risk)
	}
	if !validClasses[manifest.Class] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown class %q", manifest.Class)
	}
	if manifest.LabProfile != "" && !validLabProfiles[manifest.LabProfile] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown lab_profile %q", manifest.LabProfile)
	}
	if !validNetworkModes[manifest.NetworkMode] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown network_mode %q", manifest.NetworkMode)
	}
	if err := validateGatewayProtocols(manifest); err != nil {
		return ResolvedActionPolicy{}, err
	}
	info, err := inspectInputSchema(manifest.InputSchema)
	if err != nil {
		return ResolvedActionPolicy{}, fmt.Errorf("input_schema: %w", err)
	}
	if err := validateCommandFields(manifest, info); err != nil {
		return ResolvedActionPolicy{}, err
	}

	actionKey := "_default"
	if info.hasAction {
		raw, ok := validatedArgs["action"]
		if !ok {
			return ResolvedActionPolicy{}, fmt.Errorf("action is required for schema declaring action")
		}
		action, ok := raw.(string)
		if !ok || strings.TrimSpace(action) == "" {
			return ResolvedActionPolicy{}, fmt.Errorf("action must be a non-empty string")
		}
		if action != strings.TrimSpace(action) {
			return ResolvedActionPolicy{}, fmt.Errorf("action must not contain surrounding whitespace")
		}
		if len(info.actionEnum) > 0 && !info.actionEnumSet[action] {
			return ResolvedActionPolicy{}, fmt.Errorf("action %q is not declared in schema action enum", action)
		}
		actionKey = action
	}

	for key, class := range manifest.ActionClasses {
		if key == "" || key != strings.TrimSpace(key) {
			return ResolvedActionPolicy{}, fmt.Errorf("action_classes contains an empty or malformed action key")
		}
		if !info.hasAction {
			if key != "_default" {
				return ResolvedActionPolicy{}, fmt.Errorf("action_classes key %q is not allowed for an action-less schema", key)
			}
		} else if key != "_default" && !info.actionEnumSet[key] {
			return ResolvedActionPolicy{}, fmt.Errorf("action_classes key %q is not in schema action enum", key)
		}
		if !policy.ValidApprovalClass(class) {
			return ResolvedActionPolicy{}, fmt.Errorf("approval_class %q in action_classes is not valid", class)
		}
	}
	if err := validateActionPolicy(manifest, info); err != nil {
		return ResolvedActionPolicy{}, err
	}
	if err := validateVariantPolicy(manifest, info); err != nil {
		return ResolvedActionPolicy{}, err
	}

	fields := effectiveFields{
		approvalClass: manifest.ApprovalClass,
		risk:          risk,
		labProfile:    manifest.LabProfile,
		labOnly:       manifest.LabOnly || manifest.LabProfile != "",
		networkMode:   manifest.NetworkMode,
		imageRef:      manifest.Image,
	}

	actionClass := ""
	if apt {
		if len(manifest.ActionClasses) == 0 {
			return ResolvedActionPolicy{}, fmt.Errorf("action_classes is required for APT manifests")
		}
		class, ok := manifest.ActionClasses[actionKey]
		if !ok {
			class, ok = manifest.ActionClasses["_default"]
		}
		if !ok || strings.TrimSpace(class) == "" {
			return ResolvedActionPolicy{}, fmt.Errorf("action_classes has no mapping for action %q and no _default", actionKey)
		}
		actionClass = class
		if !fixedAPTApprovalClasses[actionClass] {
			return ResolvedActionPolicy{}, fmt.Errorf("action_classes[%q] value %q is not in the fixed APT action class set", actionKey, actionClass)
		}
		if defaultStepUpActionClasses[actionClass] {
			fields.approvalClass = actionClass
		} else if manifest.Pack == "apt" {
			fields.approvalClass = manifest.ApprovalClass
		} else {
			// Legacy M6 apt-internal manifests keep their baseline
			// action_classes -> approval class mapping.
			fields.approvalClass = actionClass
		}
	} else if manifest.ActionClasses != nil {
		class, ok := manifest.ActionClasses[actionKey]
		if !ok {
			class, ok = manifest.ActionClasses["_default"]
		}
		if ok {
			actionClass = class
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
				return ResolvedActionPolicy{}, fmt.Errorf("variant_policy when_field %q expects string argument", variant.WhenField)
			}
			if got == want {
				fields.applyOverride(variant.ActionPolicyOverride)
			}
		case bool:
			got, ok := raw.(bool)
			if !ok {
				return ResolvedActionPolicy{}, fmt.Errorf("variant_policy when_field %q expects boolean argument", variant.WhenField)
			}
			if got == want {
				fields.applyOverride(variant.ActionPolicyOverride)
			}
		default:
			return ResolvedActionPolicy{}, fmt.Errorf("variant_policy when_value for %q is invalid", variant.WhenField)
		}
	}

	// Command/script fields are classified with the shared classifier and
	// fail-closed escalation overrides the declared action/approval classes.
	overrideClass, err := classifyManifestCommandFields(manifest, validatedArgs)
	if err != nil {
		return ResolvedActionPolicy{}, err
	}
	if overrideClass != "" {
		actionClass = overrideClass
		fields.approvalClass = overrideClass
	}

	if fields.approvalClass == "" {
		// Core M1-M5 manifests predate approval metadata and remain valid.
		if isNewPack(manifest.Pack) || info.hasAction || manifest.ActionClasses != nil ||
			manifest.ActionPolicy != nil || manifest.ApprovalClass != "" || manifest.LabOnly ||
			manifest.LabProfile != "" {
			return ResolvedActionPolicy{}, fmt.Errorf("approval_class could not be resolved for action %q", actionKey)
		}
	} else if !policy.ValidApprovalClass(fields.approvalClass) {
		return ResolvedActionPolicy{}, fmt.Errorf("approval_class %q is not valid", fields.approvalClass)
	}
	if apt {
		if actionClass == "" {
			return ResolvedActionPolicy{}, fmt.Errorf("action_class could not be resolved for action %q", actionKey)
		}
		if !fixedAPTApprovalClasses[actionClass] {
			return ResolvedActionPolicy{}, fmt.Errorf("action_classes[%q] value %q is not in the fixed APT action class set", actionKey, actionClass)
		}
		if fields.approvalClass == "" || !fixedAPTApprovalClasses[fields.approvalClass] {
			return ResolvedActionPolicy{}, fmt.Errorf("approval_class %q is not in the fixed APT action class set", fields.approvalClass)
		}
	}
	if !validRisks[fields.risk] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown risk %q", fields.risk)
	}
	if fields.risk == "critical" && fields.approvalClass == "" {
		return ResolvedActionPolicy{}, fmt.Errorf("critical risk requires a non-empty approval_class")
	}
	if fields.labProfile != "" && !validLabProfiles[fields.labProfile] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown lab_profile %q", fields.labProfile)
	}
	if fields.labOnly && fields.labProfile == "" {
		return ResolvedActionPolicy{}, fmt.Errorf("lab_only requires a non-empty lab_profile")
	}
	if !validNetworkModes[fields.networkMode] {
		return ResolvedActionPolicy{}, fmt.Errorf("unknown network_mode %q", fields.networkMode)
	}
	gatewayCheck := manifest
	gatewayCheck.NetworkMode = fields.networkMode
	if err := validateGatewayProtocols(gatewayCheck); err != nil {
		return ResolvedActionPolicy{}, err
	}
	if fields.imageRef != "" {
		if err := validateImageRefValue(fields.imageRef); err != nil {
			return ResolvedActionPolicy{}, err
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
		policy.IsDangerousApprovalClass(fields.approvalClass) ||
		overrideClass != ""

	if actionClass == "" {
		actionClass = fields.approvalClass
	}
	return ResolvedActionPolicy{
		ActionClass:      actionClass,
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

func classifyManifestCommandFields(manifest Manifest, validatedArgs map[string]any) (string, error) {
	if len(manifest.CommandFields) == 0 {
		return "", nil
	}
	override := ""
	for _, field := range manifest.CommandFields {
		raw, ok := validatedArgs[field]
		if !ok || raw == nil {
			continue
		}
		command, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("command_fields field %q must be a string argument", field)
		}
		if strings.TrimSpace(command) == "" {
			continue
		}
		switch class := ClassifyCommand(command); class {
		case "destructive":
			return "destructive", nil
		case "persistence":
			override = "persistence"
		}
	}
	return override, nil
}

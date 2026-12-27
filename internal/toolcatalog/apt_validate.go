package toolcatalog

import (
	"fmt"
	"strings"
	"sync"

	"pwnix/internal/platform"
	"pwnix/internal/policy"
)

// U2 APT manifest additive field domains.
var (
	validPlatforms = map[string]bool{
		"linux":   true,
		"windows": true,
	}
	validRequiredCapabilities = map[string]bool{
		"l3_gateway":      true,
		"winrm":           true,
		"qemu_windows":    true,
		"lab_environment": true,
		"l2_network":      true,
	}
	// fixedAPTApprovalClasses is the documented U2 APT action/approval class
	// set. action_classes values for APT strict manifests must stay within it.
	fixedAPTApprovalClasses = map[string]bool{
		"recon":             true,
		"auth_check":        true,
		"adcs_abuse":        true,
		"kerberos_abuse":    true,
		"ad_graph":          true,
		"remote_exec":       true,
		"credential_access": true,
		"credential_dump":   true,
		"persistence":       true,
		"destructive":       true,
		"c2_listener":       true,
		"cloud_read":        true,
		"cloud_write":       true,
		"l2_poisoning":      true,
		"pivot_tunnel":      true,
	}
	// defaultStepUpActionClasses mirrors §3.11/domain.DefaultStepUpClasses for
	// command-override and critical-risk validation.
	defaultStepUpActionClasses = map[string]bool{
		"c2_listener":     true,
		"credential_dump": true,
		"persistence":     true,
		"destructive":     true,
		"cloud_write":     true,
		"l2_poisoning":    true,
		"pivot_tunnel":    true,
		// V5 Task 8 appends crypto_transfer to the binding default step-up
		// classes; toolcatalog mirrors that additive class here.
		policy.ApprovalClassCryptoTransfer: true,
	}
	aptAllowedRoles = map[string]bool{
		"recon":              true,
		"analyst":            true,
		"exploit":            true,
		"verifier":           true,
		"apt_operator":       true,
		"exploit_researcher": true,
	}

	secretExtractorsMu         sync.RWMutex
	registeredSecretExtractors = map[string]bool{
		"impacket-secrets": true,
		"kerberos-hashes":  true,
	}
)

// EffectivePlatform returns the manifest platform, defaulting an omitted value
// to linux as documented for APT manifests.
func (m Manifest) EffectivePlatform() string {
	p := strings.TrimSpace(m.Platform)
	if p == "" {
		return "linux"
	}
	return p
}

// RegisterSecretExtractor registers an allowlisted secret-extractor name for
// manifest validation. Built-in U2 extractors impacket-secrets and
// kerberos-hashes are registered by default; duplicate, empty or malformed
// names fail closed.
func RegisterSecretExtractor(name string) error {
	if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
		return fmt.Errorf("secret extractor name is required")
	}
	for _, r := range name {
		if r <= 0x20 || r >= 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("secret extractor name %q is invalid", name)
		}
	}
	secretExtractorsMu.Lock()
	defer secretExtractorsMu.Unlock()
	if registeredSecretExtractors[name] {
		return fmt.Errorf("duplicate secret extractor %q", name)
	}
	registeredSecretExtractors[name] = true
	return nil
}

// RegisteredSecretExtractors returns a sorted copy of registered extractor
// names for docs/tests.
func RegisteredSecretExtractors() []string {
	secretExtractorsMu.RLock()
	defer secretExtractorsMu.RUnlock()
	out := make([]string, 0, len(registeredSecretExtractors))
	for name := range registeredSecretExtractors {
		out = append(out, name)
	}
	// small fixed list; insertion sort keeps order deterministic without an
	// extra import.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func secretExtractorRegistered(name string) bool {
	secretExtractorsMu.RLock()
	defer secretExtractorsMu.RUnlock()
	return registeredSecretExtractors[name]
}

// IsDefaultStepUpActionClass reports whether class is one of the binding
// default step-up classes.
func IsDefaultStepUpActionClass(class string) bool {
	return defaultStepUpActionClasses[class]
}

func isAPTManifest(m Manifest) bool {
	return m.Pack == "apt" || m.Pack == policy.PackAPTInternal || m.Class == "apt"
}

// validateAPTManifest applies U2 additive field validation plus the reconciled
// APT manifest contract. Core M1-M5 manifests remain valid without these
// fields. APT manifests (pack apt/apt-internal or class apt) require
// license/license_note and a fixed-set approval_class, and every declared
// action_classes value must stay in the fixed APT set. Some legacy M6 test
// fixtures use pack apt-internal without action_classes; the strict
// required-action_classes rule applies to the plan's "apt" pack and to every
// manifest that declares action_classes, while ActionPolicyForManifest fails
// closed on any missing APT action-class mapping at invocation time. The
// embedded catalog compatibility test asserts every shipped APT manifest has
// action_classes.
func validateAPTManifest(m Manifest, info inputSchemaInfo) error {
	if m.Platform != "" && !validPlatforms[m.Platform] {
		return fmt.Errorf("platform must be empty (linux default) or one of linux, windows; got %q", m.Platform)
	}
	if err := validateCapabilityList(m.RequiresCapabilities); err != nil {
		return err
	}
	if err := validateSecretExtractorList(m.SecretExtractors); err != nil {
		return err
	}
	if err := validateCommandFields(m, info); err != nil {
		return err
	}
	apt := isAPTManifest(m)
	if !apt {
		if m.Risk == "critical" && !defaultStepUpActionClasses[m.ApprovalClass] {
			return fmt.Errorf("critical risk requires a step-up approval_class; got %q", m.ApprovalClass)
		}
		return nil
	}
	if strings.TrimSpace(m.License) == "" {
		return fmt.Errorf("license is required for APT manifests")
	}
	if strings.TrimSpace(m.LicenseNote) == "" {
		return fmt.Errorf("license_note is required for APT manifests")
	}
	if strings.TrimSpace(m.ApprovalClass) == "" {
		return fmt.Errorf("approval_class is required for APT manifests")
	}
	if !fixedAPTApprovalClasses[m.ApprovalClass] {
		return fmt.Errorf("approval_class %q is not in the fixed APT action class set", m.ApprovalClass)
	}
	if m.Pack == "apt" && len(m.ActionClasses) == 0 {
		return fmt.Errorf("action_classes is required for pack %q", m.Pack)
	}
	for _, role := range m.AllowedRoles {
		if !aptAllowedRoles[role] {
			return fmt.Errorf("allowed_roles contains role %q not permitted for APT manifests (allowed: recon, analyst, exploit, verifier)", role)
		}
	}
	if m.Risk == "critical" && !defaultStepUpActionClasses[m.ApprovalClass] {
		return fmt.Errorf("critical risk requires a step-up approval_class; got %q", m.ApprovalClass)
	}
	if m.ActionClasses == nil {
		return nil
	}
	if len(m.ActionClasses) == 0 {
		return fmt.Errorf("action_classes must map at least one action or _default")
	}
	if !info.hasAction {
		for key := range m.ActionClasses {
			if key != "_default" {
				return fmt.Errorf("action_classes key %q is not allowed for an action-less schema; only _default is allowed", key)
			}
		}
		if _, ok := m.ActionClasses["_default"]; !ok {
			return fmt.Errorf("action_classes must define _default for an action-less schema")
		}
	} else if len(info.actionEnum) > 0 {
		for key := range m.ActionClasses {
			if key != "_default" && !info.actionEnumSet[key] {
				return fmt.Errorf("action_classes key %q is not in schema action enum", key)
			}
		}
		_, hasDefault := m.ActionClasses["_default"]
		for _, action := range info.actionEnum {
			if _, ok := m.ActionClasses[action]; ok {
				continue
			}
			if hasDefault {
				continue
			}
			return fmt.Errorf("action_classes does not map schema action %q and has no _default", action)
		}
	}
	for key, class := range m.ActionClasses {
		if !fixedAPTApprovalClasses[class] {
			return fmt.Errorf("action_classes[%q] value %q is not in the fixed APT action class set", key, class)
		}
	}
	return nil
}

func validateCapabilityList(caps []string) error {
	seen := map[string]bool{}
	for _, capability := range caps {
		if capability == "" || capability != strings.TrimSpace(capability) {
			return fmt.Errorf("requires_capabilities contains an empty or malformed capability")
		}
		if !validRequiredCapabilities[capability] && !platform.KnownCapability(platform.CapabilityName(capability)) {
			return fmt.Errorf("requires_capabilities contains unknown capability %q", capability)
		}
		if seen[capability] {
			return fmt.Errorf("requires_capabilities contains duplicate capability %q", capability)
		}
		seen[capability] = true
	}
	return nil
}

func validateSecretExtractorList(extractors []string) error {
	seen := map[string]bool{}
	for _, extractor := range extractors {
		if extractor == "" || extractor != strings.TrimSpace(extractor) {
			return fmt.Errorf("secret_extractors contains an empty or malformed extractor")
		}
		if !secretExtractorRegistered(extractor) {
			return fmt.Errorf("secret_extractors contains unregistered extractor %q", extractor)
		}
		if seen[extractor] {
			return fmt.Errorf("secret_extractors contains duplicate extractor %q", extractor)
		}
		seen[extractor] = true
	}
	return nil
}

func validateCommandFields(m Manifest, info inputSchemaInfo) error {
	seen := map[string]bool{}
	for _, field := range m.CommandFields {
		if field == "" || field != strings.TrimSpace(field) {
			return fmt.Errorf("command_fields contains an empty or malformed field name")
		}
		if seen[field] {
			return fmt.Errorf("command_fields contains duplicate field %q", field)
		}
		seen[field] = true
		prop, ok := info.property(field)
		if !ok {
			return fmt.Errorf("command_fields field %q does not exist in input schema properties", field)
		}
		if typ, _ := prop["type"].(string); typ != "string" {
			return fmt.Errorf("command_fields field %q must be a string property; got %q", field, typ)
		}
	}
	return nil
}

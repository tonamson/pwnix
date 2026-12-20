package platform

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// CapabilityName identifies a canonical V4 platform capability, tool tier or
// provider probe persisted in capability_registry.
type CapabilityName string

const (
	CapREAProvider     CapabilityName = "rea_provider"
	CapAndroidDevice   CapabilityName = "android_device"
	CapAndroidEmulator CapabilityName = "android_emulator"
	CapFridaInstrument CapabilityName = "frida_instrument"
	CapUIAutomation    CapabilityName = "ui_automation"
	CapDesktopLab      CapabilityName = "desktop_lab"
	CapLabReplay       CapabilityName = "lab_replay"
	CapMITMProxy       CapabilityName = "mitm_proxy"
	CapIOSDevice       CapabilityName = "ios_device"
	CapIAPFixture      CapabilityName = "iap_fixture"
)

var canonicalCapabilities = []CapabilityName{
	CapREAProvider,
	CapAndroidDevice,
	CapAndroidEmulator,
	CapFridaInstrument,
	CapUIAutomation,
	CapDesktopLab,
	CapLabReplay,
	CapMITMProxy,
	CapIOSDevice,
	CapIAPFixture,
}

var capabilityNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// CapabilityStatus is the honest probe result for a capability. The zero value
// is not valid; an unverified or missing pin is never available.
type CapabilityStatus string

const (
	CapabilityAvailable    CapabilityStatus = "available"
	CapabilityUnavailable  CapabilityStatus = "unavailable"
	CapabilityLicenseGated CapabilityStatus = "license_gated"
	CapabilityUnverified   CapabilityStatus = "unverified"
	CapabilitySkipped      CapabilityStatus = "skipped"
)

func (s CapabilityStatus) Valid() bool {
	switch s {
	case CapabilityAvailable, CapabilityUnavailable, CapabilityLicenseGated,
		CapabilityUnverified, CapabilitySkipped:
		return true
	}
	return false
}

// Capability is the platform-facing view of a capability_registry row.
type Capability struct {
	Name       CapabilityName   `json:"name"`
	Status     CapabilityStatus `json:"status"`
	Reason     string           `json:"reason"`
	DetailJSON string           `json:"detail_json,omitempty"`
	ProbeHash  string           `json:"probe_hash,omitempty"`
	VerifiedAt time.Time        `json:"verified_at,omitempty"`
	UpdatedAt  time.Time        `json:"updated_at,omitempty"`
}

// Validate enforces fail-closed capability status rules.
func (c Capability) Validate() error {
	name := string(c.Name)
	if !capabilityNamePattern.MatchString(name) {
		return fmt.Errorf("capability name %q is invalid", c.Name)
	}
	if !c.Status.Valid() {
		return fmt.Errorf("capability %s has unknown status %q", c.Name, c.Status)
	}
	if len(c.Reason) > 2048 {
		return fmt.Errorf("capability %s reason exceeds 2048 bytes", c.Name)
	}
	if len(c.DetailJSON) > 64*1024 {
		return fmt.Errorf("capability %s detail_json exceeds 64 KiB", c.Name)
	}
	if len(c.ProbeHash) > 256 {
		return fmt.Errorf("capability %s probe_hash is too long", c.Name)
	}
	switch c.Status {
	case CapabilityAvailable:
		if c.VerifiedAt.IsZero() {
			return fmt.Errorf("capability %s cannot be available without verified_at", c.Name)
		}
		if strings.TrimSpace(c.ProbeHash) == "" {
			return fmt.Errorf("capability %s cannot be available without probe_hash", c.Name)
		}
	case CapabilityUnavailable, CapabilityLicenseGated, CapabilitySkipped:
		if strings.TrimSpace(c.Reason) == "" {
			return fmt.Errorf("capability %s status %s requires a reason", c.Name, c.Status)
		}
	}
	return nil
}

// CapabilityNames returns a copy of the canonical capability names in tier
// order.
func CapabilityNames() []CapabilityName {
	out := make([]CapabilityName, len(canonicalCapabilities))
	copy(out, canonicalCapabilities)
	return out
}

// KnownCapability reports whether name is a canonical V4 capability.
func KnownCapability(name CapabilityName) bool {
	for _, known := range canonicalCapabilities {
		if known == name {
			return true
		}
	}
	return false
}

// CapabilityErrorCode maps a capability name to the canonical fail-closed code
// used when the capability is unavailable.
func CapabilityErrorCode(name CapabilityName) string {
	switch name {
	case CapREAProvider:
		return CodeREAProviderUnavailable
	case CapAndroidDevice:
		return CodeAndroidDeviceUnavailable
	case CapAndroidEmulator:
		return CodeAndroidEmulatorUnavailable
	case CapFridaInstrument:
		return CodeFridaUnavailable
	case CapUIAutomation:
		return CodeUIAutomationUnavailable
	case CapDesktopLab:
		return CodeDesktopLabUnavailable
	case CapLabReplay:
		return CodeLabReplayUnavailable
	case CapMITMProxy:
		return CodeMITMProxyUnavailable
	case CapIOSDevice:
		return CodeIOSDeviceUnavailable
	case CapIAPFixture:
		return CodeIAPFixtureUnavailable
	default:
		return CodeCapabilitySkip
	}
}

// CapabilityUnavailableError builds the typed error for a capability that did
// not probe as available. License-gated commercial capabilities return
// provider_license_unverified; unverified/skipped return capability_skip.
func CapabilityUnavailableError(name CapabilityName, status CapabilityStatus, reason string) error {
	code := CapabilityErrorCode(name)
	switch status {
	case CapabilityLicenseGated:
		code = CodeProviderLicenseUnverified
	case CapabilityUnverified, CapabilitySkipped:
		code = CodeCapabilitySkip
	}
	detail := strings.TrimSpace(reason)
	if detail == "" {
		detail = fmt.Sprintf("capability %s is %s", name, status)
	}
	return &Error{Code: code, Detail: detail}
}

// CapabilitySource resolves the persisted status of a capability.
type CapabilitySource interface {
	Capability(ctx context.Context, name CapabilityName) (Capability, bool, error)
}

// RequireCapability fails closed unless the capability is explicitly
// available. Missing rows, probe failures and non-available statuses return
// canonical typed errors.
func RequireCapability(ctx context.Context, source CapabilitySource, name CapabilityName) (Capability, error) {
	if source == nil {
		return Capability{}, &Error{
			Code:   CodeCapabilityProbeFailed,
			Detail: fmt.Sprintf("capability source unavailable for %s", name),
		}
	}
	capability, ok, err := source.Capability(ctx, name)
	if err != nil {
		return Capability{}, Wrap(CodeCapabilityProbeFailed, err, fmt.Sprintf("resolve capability %s", name))
	}
	if !ok {
		return Capability{}, &Error{
			Code:   CapabilityErrorCode(name),
			Detail: fmt.Sprintf("capability %s is not registered", name),
		}
	}
	if capability.Status == CapabilityAvailable {
		return capability, nil
	}
	return Capability{}, CapabilityUnavailableError(name, capability.Status, capability.Reason)
}

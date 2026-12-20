package platform_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

type contractCapabilitySource struct {
	caps map[platform.CapabilityName]platform.Capability
	err  error
}

func (f contractCapabilitySource) Capability(_ context.Context, name platform.CapabilityName) (platform.Capability, bool, error) {
	if f.err != nil {
		return platform.Capability{}, false, f.err
	}
	row, ok := f.caps[name]
	return row, ok, nil
}

func TestV4ProviderLicenseFailClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	gated := platform.Capability{
		Name:       platform.CapMITMProxy,
		Status:     platform.CapabilityLicenseGated,
		Reason:     "commercial provider license is unacknowledged",
		ProbeHash:  "sha256:" + strings.Repeat("a", 64),
		VerifiedAt: now,
		UpdatedAt:  now,
	}
	require.NoError(t, gated.Validate())

	source := contractCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
		platform.CapMITMProxy: gated,
	}}

	// A license-gated capability never degrades into a generic skip or a
	// fabricated pass: it fails closed with provider_license_unverified and
	// preserves the operator-facing reason.
	_, err := platform.RequireCapability(ctx, source, platform.CapMITMProxy)
	require.Error(t, err)
	require.Equal(t, platform.CodeProviderLicenseUnverified, platform.Code(err))
	require.True(t, platform.IsCode(err, platform.CodeProviderLicenseUnverified))
	require.Contains(t, err.Error(), "unacknowledged")

	// Direct capability error construction also maps license-gated rows to the
	// license error, and unverified/skipped rows to capability_skip.
	licenseErr := platform.CapabilityUnavailableError(platform.CapMITMProxy, platform.CapabilityLicenseGated, "")
	require.Equal(t, platform.CodeProviderLicenseUnverified, platform.Code(licenseErr))
	require.Contains(t, licenseErr.Error(), "license_gated")
	for _, status := range []platform.CapabilityStatus{platform.CapabilityUnverified, platform.CapabilitySkipped} {
		skipErr := platform.CapabilityUnavailableError(platform.CapREAProvider, status, "runtime not verified")
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(skipErr), string(status))
		require.Contains(t, skipErr.Error(), "runtime not verified")
	}
	unavailableErr := platform.CapabilityUnavailableError(platform.CapMITMProxy, platform.CapabilityUnavailable, "mitm image absent")
	require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(unavailableErr))
	require.Contains(t, unavailableErr.Error(), "mitm image absent")

	// A capability row that claims available without probe evidence cannot
	// validate; invalid statuses and missing failure reasons fail closed too.
	malformedAvailable := platform.Capability{Name: platform.CapREAProvider, Status: platform.CapabilityAvailable}
	require.Error(t, malformedAvailable.Validate())
	malformedAvailable.VerifiedAt = now
	require.ErrorContains(t, malformedAvailable.Validate(), "probe_hash")
	malformedAvailable.ProbeHash = "sha256:" + strings.Repeat("b", 64)
	require.NoError(t, malformedAvailable.Validate())
	for _, status := range []platform.CapabilityStatus{platform.CapabilityUnavailable, platform.CapabilityLicenseGated, platform.CapabilitySkipped} {
		require.Error(t, platform.Capability{Name: platform.CapREAProvider, Status: status}.Validate(), string(status))
	}
	require.Error(t, platform.Capability{Name: platform.CapREAProvider, Status: "unknown", Reason: "x"}.Validate())
	require.Error(t, platform.Capability{Name: "Not A Capability", Status: platform.CapabilityUnverified}.Validate())
	require.Error(t, platform.Capability{
		Name: platform.CapREAProvider, Status: platform.CapabilityUnverified,
		Reason: strings.Repeat("x", 2049),
	}.Validate())

	// Missing rows fail closed with the per-capability unavailable code; a nil
	// source and probe failures map to capability_probe_failed.
	_, err = platform.RequireCapability(ctx, contractCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{}}, platform.CapIOSDevice)
	require.Equal(t, platform.CodeIOSDeviceUnavailable, platform.Code(err))
	_, err = platform.RequireCapability(ctx, nil, platform.CapREAProvider)
	require.Equal(t, platform.CodeCapabilityProbeFailed, platform.Code(err))
	probeErr := errors.New("probe transport down")
	_, err = platform.RequireCapability(ctx, contractCapabilitySource{err: probeErr}, platform.CapREAProvider)
	require.Equal(t, platform.CodeCapabilityProbeFailed, platform.Code(err))
	require.ErrorIs(t, err, probeErr)

	// Only an explicitly available row is returned.
	source.caps[platform.CapMITMProxy] = platform.Capability{
		Name: platform.CapMITMProxy, Status: platform.CapabilityAvailable,
		Reason: "pinned mitmproxy image verified", ProbeHash: "sha256:" + strings.Repeat("c", 64),
		VerifiedAt: now, UpdatedAt: now,
	}
	got, err := platform.RequireCapability(ctx, source, platform.CapMITMProxy)
	require.NoError(t, err)
	require.Equal(t, platform.CapabilityAvailable, got.Status)
}

func TestV4CapabilityNamesAndErrorCodeContract(t *testing.T) {
	expectedNames := []platform.CapabilityName{
		platform.CapREAProvider,
		platform.CapAndroidDevice,
		platform.CapAndroidEmulator,
		platform.CapFridaInstrument,
		platform.CapUIAutomation,
		platform.CapDesktopLab,
		platform.CapLabReplay,
		platform.CapMITMProxy,
		platform.CapIOSDevice,
		platform.CapIAPFixture,
	}
	require.Equal(t, expectedNames, platform.CapabilityNames())
	for _, name := range expectedNames {
		require.True(t, platform.KnownCapability(name), string(name))
		code := platform.CapabilityErrorCode(name)
		require.True(t, platform.ValidErrorCode(code), "%s -> %s", name, code)
	}
	require.False(t, platform.KnownCapability("not_a_capability"))
	require.Equal(t, platform.CodeCapabilitySkip, platform.CapabilityErrorCode("unknown_capability"))
	expectedCodes := map[platform.CapabilityName]string{
		platform.CapREAProvider:     platform.CodeREAProviderUnavailable,
		platform.CapAndroidDevice:   platform.CodeAndroidDeviceUnavailable,
		platform.CapAndroidEmulator: platform.CodeAndroidEmulatorUnavailable,
		platform.CapFridaInstrument: platform.CodeFridaUnavailable,
		platform.CapUIAutomation:    platform.CodeUIAutomationUnavailable,
		platform.CapDesktopLab:      platform.CodeDesktopLabUnavailable,
		platform.CapLabReplay:       platform.CodeLabReplayUnavailable,
		platform.CapMITMProxy:       platform.CodeMITMProxyUnavailable,
		platform.CapIOSDevice:       platform.CodeIOSDeviceUnavailable,
		platform.CapIAPFixture:      platform.CodeIAPFixtureUnavailable,
	}
	for name, want := range expectedCodes {
		require.Equal(t, want, platform.CapabilityErrorCode(name), string(name))
	}

	// The canonical V4 error-code list from spec section 16 is exact and
	// unique.
	expectedErrorCodes := []string{
		"rea_provider_unavailable", "rea_version_unverified", "rea_node_unsupported",
		"rea_evidence_too_large", "rea_integrity_mismatch", "app_artifact_invalid",
		"app_artifact_too_large", "app_artifact_unsupported", "capability_skip",
		"capability_probe_failed", "android_device_unavailable", "android_emulator_unavailable",
		"device_not_authorized", "frida_unavailable", "frida_script_denied",
		"mitm_proxy_unavailable", "mitm_capture_untrusted", "ui_automation_unavailable",
		"desktop_lab_unavailable", "qemu_unavailable", "wine_unavailable",
		"ios_device_unavailable", "iap_fixture_unavailable", "lab_replay_unavailable",
		"provider_license_unverified", "unsupported_target_kind", "target_evidence_scope_denied",
		"target_evidence_too_large", "target_evidence_missing", "target_evidence_unauthorized",
		"target_evidence_redaction_failed", "target_evidence_purge_refused",
		"operator_secret_detected", "evidence_proof_required", "prompt_injection_blocked",
		"live_promotion_denied", "scope_denied", "approval_required", "rate_cap_exceeded",
	}
	got := platform.ErrorCodes()
	require.Equal(t, expectedErrorCodes, got)
	seen := map[string]bool{}
	for _, code := range got {
		require.False(t, seen[code], "duplicate canonical code %q", code)
		seen[code] = true
		require.True(t, platform.ValidErrorCode(code), code)
	}
	require.False(t, platform.ValidErrorCode("made_up_code"))
	require.False(t, platform.ValidErrorCode(""))

	// Typed errors carry stable codes through wrapping without leaking detail
	// as a code.
	cause := errors.New("root cause")
	wrapped := platform.Wrap(platform.CodeScopeDenied, cause, "outside scope")
	require.Equal(t, platform.CodeScopeDenied, platform.Code(wrapped))
	require.Equal(t, platform.CodeScopeDenied, platform.Code(errors.Join(errors.New("outer"), wrapped)))
	require.Equal(t, "scope_denied: outside scope", wrapped.Error())
	require.ErrorIs(t, wrapped, cause)
	require.Equal(t, "scope_denied", platform.NewError(platform.CodeScopeDenied, "").Error())
	require.Empty(t, platform.Code(nil))
}

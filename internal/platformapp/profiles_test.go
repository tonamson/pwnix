package platformapp

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

type expectedProfile struct {
	name       string
	targetKind string
	imageRef   string
	network    string
	requires   []platform.CapabilityName
	approval   string
}

func expectedLabProfiles() []expectedProfile {
	return []expectedProfile{
		{
			name:       "lab-android-emulator",
			targetKind: string(domain.AppTargetMobileAndroid),
			imageRef:   "pwnix-mobile-lab:local",
			network:    "lab-v4-android",
			requires:   []platform.CapabilityName{platform.CapAndroidEmulator},
			approval:   "mobile_dynamic",
		},
		{
			name:       "lab-android-device",
			targetKind: string(domain.AppTargetMobileAndroid),
			imageRef:   "pwnix-android-tools:local",
			network:    "lab-v4-android",
			requires:   []platform.CapabilityName{platform.CapAndroidDevice},
			approval:   "mobile_dynamic",
		},
		{
			name:       "lab-ios-static",
			targetKind: string(domain.AppTargetMobileIOS),
			imageRef:   "pwnix-tools-rea:local",
			network:    "none",
			requires:   []platform.CapabilityName{platform.CapREAProvider},
			approval:   "rea_static",
		},
		{
			name:       "lab-electron",
			targetKind: string(domain.AppTargetDesktopElectron),
			imageRef:   "pwnix-desktop-tools:local",
			network:    "lab-v4-desktop",
			requires:   []platform.CapabilityName{platform.CapDesktopLab},
			approval:   "desktop_dynamic",
		},
		{
			name:       "lab-windows-qemu",
			targetKind: string(domain.AppTargetDesktopNative),
			imageRef:   "pwnix-qemu-runner:local",
			network:    "lab-v4-desktop",
			requires:   []platform.CapabilityName{platform.CapDesktopLab},
			approval:   "desktop_dynamic",
		},
		{
			name:       "lab-linux-native",
			targetKind: string(domain.AppTargetDesktopNative),
			imageRef:   "pwnix-desktop-tools:local",
			network:    "lab-v4-desktop",
			requires:   []platform.CapabilityName{platform.CapDesktopLab},
			approval:   "desktop_dynamic",
		},
		{
			name:       "lab-game-iap",
			targetKind: string(domain.AppTargetGameIAP),
			imageRef:   "pwnix-lab-iap:local",
			network:    "lab-v4-iap",
			requires:   []platform.CapabilityName{platform.CapIAPFixture},
			approval:   "iap_replay",
		},
		{
			name:       "lab-xenforo",
			targetKind: string(domain.AppTargetMobileAndroid),
			imageRef:   "pwnix-lab-xenforo:local",
			network:    "lab-v4-xenforo",
			requires:   []platform.CapabilityName{platform.CapLabReplay},
			approval:   "mobile_dynamic",
		},
	}
}

func TestLabProfileRegistryCoverage(t *testing.T) {
	reg := &ProfileRegistry{}
	seen := map[string]bool{}
	approvals := map[string]bool{
		"rea_static": true, "mobile_dynamic": true, "frida_instrument": true,
		"mitm_capture": true, "desktop_dynamic": true, "iap_replay": true,
		"live_promotion": true, "evidence_purge": true,
	}
	for _, want := range expectedLabProfiles() {
		seen[want.name] = true
		got, ok := reg.Get(want.name)
		require.True(t, ok, want.name)
		require.Equal(t, want.name, got.Name)
		require.Equal(t, want.targetKind, got.TargetKind)
		require.True(t, domain.AppTargetKind(got.TargetKind).Valid(), want.name)
		require.Equal(t, want.imageRef, got.ImageRef)
		require.NotContains(t, got.ImageRef, "latest", want.name)
		require.Equal(t, want.network, got.Network)
		require.NotEmpty(t, got.Network)
		require.Equal(t, want.requires, got.Requires)
		for _, capability := range got.Requires {
			require.True(t, platform.KnownCapability(capability), "%s requires unknown capability %s", want.name, capability)
		}
		require.Equal(t, want.approval, got.Approval)
		require.True(t, approvals[got.Approval], "%s unknown approval class %s", want.name, got.Approval)
		require.NotEmpty(t, got.Cleanup)
	}
	require.Len(t, seen, 8)

	missing, ok := reg.Get("lab-missing")
	require.False(t, ok)
	require.Equal(t, LabProfile{}, missing)
}

func TestLabProfilesAreLazy(t *testing.T) {
	// Building the registry and reading declarations must have no pull/build
	// side effects: no Docker CLI, network, sandbox or engine package is
	// imported by profiles.go, and repeated lookups return fresh copies only.
	reg := &ProfileRegistry{}
	for i := 0; i < 3; i++ {
		for _, want := range expectedLabProfiles() {
			p, ok := reg.Get(want.name)
			require.True(t, ok)
			require.NotEmpty(t, p.ImageRef)
			require.NotEmpty(t, p.Cleanup)
		}
	}

	p, ok := reg.Get("lab-game-iap")
	require.True(t, ok)
	p.Requires[0] = platform.CapREAProvider
	again, ok := reg.Get("lab-game-iap")
	require.True(t, ok)
	require.Equal(t, []platform.CapabilityName{platform.CapIAPFixture}, again.Requires)
}

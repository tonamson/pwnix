package platformapp

import "pwnix/internal/platform"

// Canonical lazy lab profile names from the V4 plan Task 4.
const (
	LabProfileAndroidEmulator = "lab-android-emulator"
	LabProfileAndroidDevice   = "lab-android-device"
	LabProfileIOSStatic       = "lab-ios-static"
	LabProfileElectron        = "lab-electron"
	LabProfileWindowsQEMU     = "lab-windows-qemu"
	LabProfileLinuxNative     = "lab-linux-native"
	LabProfileGameIAP         = "lab-game-iap"
	LabProfileXenForo         = "lab-xenforo"
)

// LabProfile is a static declaration of a lazy platform lab. It never pulls or
// builds an image; runtime verification is owned by the sandbox capability
// probe path on first authorized use.
type LabProfile struct {
	Name       string
	TargetKind string
	ImageRef   string
	Network    string
	Cleanup    string
	Requires   []platform.CapabilityName
	Approval   string
}

// ProfileRegistry exposes lazy lab declarations. The zero value and a nil
// receiver are safe; lookups only return copies of static declarations.
type ProfileRegistry struct{}

var labProfiles = map[string]LabProfile{
	LabProfileAndroidEmulator: {
		Name:       LabProfileAndroidEmulator,
		TargetKind: "mobile_android",
		ImageRef:   "pwnix-mobile-lab:local",
		Network:    "lab-v4-android",
		Cleanup:    "remove containers, volumes and networks; destroy CA; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapAndroidEmulator},
		Approval:   "mobile_dynamic",
	},
	LabProfileAndroidDevice: {
		Name:       LabProfileAndroidDevice,
		TargetKind: "mobile_android",
		ImageRef:   "pwnix-android-tools:local",
		Network:    "lab-v4-android",
		Cleanup:    "remove containers and networks; destroy CA; uninstall test package or reset device fixture via approved cleanup; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapAndroidDevice},
		Approval:   "mobile_dynamic",
	},
	LabProfileIOSStatic: {
		Name:       LabProfileIOSStatic,
		TargetKind: "mobile_ios",
		ImageRef:   "pwnix-tools-rea:local",
		Network:    "none",
		Cleanup:    "remove temporary analysis workspace; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapREAProvider},
		Approval:   "rea_static",
	},
	LabProfileElectron: {
		Name:       LabProfileElectron,
		TargetKind: "desktop_electron",
		ImageRef:   "pwnix-desktop-tools:local",
		Network:    "lab-v4-desktop",
		Cleanup:    "remove containers, volumes and networks; destroy CA; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapDesktopLab},
		Approval:   "desktop_dynamic",
	},
	LabProfileWindowsQEMU: {
		Name:       LabProfileWindowsQEMU,
		TargetKind: "desktop_native",
		ImageRef:   "pwnix-qemu-runner:local",
		Network:    "lab-v4-desktop",
		Cleanup:    "stop and remove QEMU runner containers, volumes and networks; destroy CA; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapDesktopLab},
		Approval:   "desktop_dynamic",
	},
	LabProfileLinuxNative: {
		Name:       LabProfileLinuxNative,
		TargetKind: "desktop_native",
		ImageRef:   "pwnix-desktop-tools:local",
		Network:    "lab-v4-desktop",
		Cleanup:    "remove containers, volumes and networks; destroy CA; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapDesktopLab},
		Approval:   "desktop_dynamic",
	},
	LabProfileGameIAP: {
		Name:       LabProfileGameIAP,
		TargetKind: "game_iap",
		ImageRef:   "pwnix-lab-iap:local",
		Network:    "lab-v4-iap",
		Cleanup:    "stop and remove fixture containers, volumes and networks; reset fixture state; destroy CA; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapIAPFixture},
		Approval:   "iap_replay",
	},
	LabProfileXenForo: {
		Name:       LabProfileXenForo,
		TargetKind: "mobile_android",
		ImageRef:   "pwnix-lab-xenforo:local",
		Network:    "lab-v4-xenforo",
		Cleanup:    "stop and remove fixture containers, volumes and networks; reset fixture state; destroy CA; retain target evidence per retention policy",
		Requires:   []platform.CapabilityName{platform.CapLabReplay},
		Approval:   "mobile_dynamic",
	},
}

// Get returns a copy of the named lab profile declaration.
func (r *ProfileRegistry) Get(name string) (LabProfile, bool) {
	profile, ok := labProfiles[name]
	if !ok {
		return LabProfile{}, false
	}
	profile.Requires = append([]platform.CapabilityName(nil), profile.Requires...)
	return profile, true
}

package mobiletools

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

type mapCapabilitySource map[platform.CapabilityName]platform.Capability

func (m mapCapabilitySource) Capability(_ context.Context, name platform.CapabilityName) (platform.Capability, bool, error) {
	c, ok := m[name]
	return c, ok, nil
}

type mapDeviceSource struct {
	devices map[string]domain.MobileDevice
	err     error
}

func (m mapDeviceSource) GetMobileDevice(_ context.Context, id string) (*domain.MobileDevice, error) {
	if m.err != nil {
		return nil, m.err
	}
	d, ok := m.devices[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return &d, nil
}

func validAndroidDevice() domain.MobileDevice {
	return domain.MobileDevice{
		ID:                "dev-1",
		EngagementID:      "eng-1",
		Platform:          "android",
		Profile:           "lab-android-device",
		Endpoint:          "192.0.2.10:5555",
		ADBSerial:         "SERIAL",
		Status:            domain.MobileDeviceAuthorized,
		AuthorizedBy:      "operator-1",
		AuthorizationNote: "owner authorized lab device",
	}
}

func TestADBActionFixedArgv(t *testing.T) {
	base := []string{ADBBinary, "-s", "SERIAL"}

	argv, err := ResolveAndroidAction(ADBPullAppFile, map[string]any{
		"device_id": "dev-1", "package_id": "com.example.app", "path": "files/save.json", "serial": "SERIAL",
	})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "exec-out", "run-as", "com.example.app", "cat", "files/save.json"), argv)
	joined := strings.Join(argv, " ")
	require.NotContains(t, joined, "rm -rf")
	require.NotContains(t, joined, ";")
	require.NotContains(t, joined, "sh -c")

	argv, err = ResolveAndroidAction(ADBPackageInfo, map[string]any{
		"device_id": "dev-1", "package_id": "com.example.app", "serial": "SERIAL",
	})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "shell", "dumpsys", "package", "com.example.app"), argv)

	argv, err = ResolveAndroidAction(ADBLogcatTail, map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "max_lines": 50})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "logcat", "-d", "-t", "50"), argv)
	argv, err = ResolveAndroidAction(ADBLogcatTail, map[string]any{"serial": "SERIAL", "package_id": "com.example.app"})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "logcat", "-d", "-t", "200"), argv)

	argv, err = ResolveAndroidAction(ADBInstall, map[string]any{"package_id": "com.example.app", "serial": "SERIAL", "test_artifact_id": "art-test-apk"})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "install", "-r", "/work/input/test.apk"), argv)

	argv, err = ResolveAndroidAction(ADBUninstall, map[string]any{"package_id": "com.example.app", "serial": "SERIAL"})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "uninstall", "com.example.app"), argv)

	argv, err = ResolveAndroidAction(ADBUIAutomatorDump, map[string]any{"serial": "SERIAL", "package_id": "com.example.app"})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "shell", "uiautomator", "dump", "/sdcard/window_dump.xml"), argv)

	argv, err = ResolveAndroidAction(ADBScreenshot, map[string]any{"serial": "SERIAL", "package_id": "com.example.app"})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "exec-out", "screencap", "-p"), argv)

	// Only allowlisted actions are accepted; arbitrary shell/device-wipe/
	// contacts/SMS/call-log actions fail closed with frida_script_denied.
	for _, action := range []Action{
		"shell", "rm -rf /", "wipe", "factory_reset", "contacts", "sms", "call_log", "arbitrary",
	} {
		_, err = ResolveAndroidAction(action, map[string]any{"cmd": "rm -rf /", "serial": "SERIAL"})
		require.Error(t, err, "action %q must be denied", action)
		require.Equal(t, platform.CodeFridaScriptDenied, platform.Code(err), "action %q", action)
	}

	// Arbitrary paths, shell metacharacters, leading-dash flags, traversal and
	// unknown extra arguments are rejected before any argv is built.
	badArgs := []map[string]any{
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "/data/data/com.example.app/files/save.json"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "files/../../etc/passwd"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "files/save.json;rm -rf /"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "files/save.json && id"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "files/$(id)"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "etc/passwd"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "files/\x00save"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": ""},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": 42},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "files/save.json", "command": "id"},
		{"serial": "SERIAL", "package_id": "com.example.app", "path": "files/save.json", "shell": "sh"},
		{"serial": "SERIAL", "package_id": "com.example.app;id"},
		{"serial": "SERIAL;id", "package_id": "com.example.app"},
		{"serial": "-s", "package_id": "com.example.app"},
		{"serial": "", "package_id": "com.example.app"},
	}
	for _, args := range badArgs {
		_, err := ResolveAndroidAction(ADBPullAppFile, args)
		require.Error(t, err, "args %#v", args)
		require.Equal(t, platform.CodeFridaScriptDenied, platform.Code(err), "args %#v", args)
	}

	// logcat bounds and missing/unknown args; install requires a safe test APK
	// artifact id; arbitrary device_id is rejected but valid device_id is kept
	// as metadata outside argv.
	for _, args := range []map[string]any{
		{"serial": "SERIAL", "package_id": "com.example.app", "max_lines": 0},
		{"serial": "SERIAL", "package_id": "com.example.app", "max_lines": 2001},
		{"serial": "SERIAL", "package_id": "com.example.app", "max_lines": "50"},
		{"serial": "SERIAL", "max_lines": 50},
		{"serial": "SERIAL", "package_id": "com.example.app", "max_lines": 50, "unknown": true},
		{"serial": "SERIAL", "package_id": "com.example.app", "max_lines": 50, "device_id": "dev;id"},
	} {
		_, err := ResolveAndroidAction(ADBLogcatTail, args)
		require.Error(t, err, "args %#v", args)
	}
	for _, args := range []map[string]any{
		{"serial": "SERIAL", "package_id": "com.example.app"},
		{"serial": "SERIAL", "package_id": "com.example.app", "test_artifact_id": "../evil"},
		{"serial": "SERIAL", "package_id": "com.example.app", "test_artifact_id": "art;id"},
	} {
		_, err := ResolveAndroidAction(ADBInstall, args)
		require.Error(t, err, "args %#v", args)
	}
	argv, err = ResolveAndroidAction(ADBLogcatTail, map[string]any{
		"device_id": "dev-1", "serial": "SERIAL", "package_id": "com.example.app", "max_lines": 50,
	})
	require.NoError(t, err)
	require.Equal(t, append(append([]string{}, base...), "logcat", "-d", "-t", "50"), argv)
	require.NotContains(t, strings.Join(argv, " "), "dev-1")
}

func TestAndroidCapabilitySkip(t *testing.T) {
	ctx := context.Background()

	// Missing capability row fails closed with android_device_unavailable.
	_, err := RequireAndroidDeviceCapability(ctx, mapCapabilitySource{})
	require.Error(t, err)
	require.Equal(t, platform.CodeAndroidDeviceUnavailable, platform.Code(err))

	// Explicit unavailable probe result keeps android_device_unavailable and reason.
	_, err = RequireAndroidDeviceCapability(ctx, mapCapabilitySource{
		platform.CapAndroidDevice: {
			Name: platform.CapAndroidDevice, Status: platform.CapabilityUnavailable,
			Reason: "no authorized adb endpoint; macOS host has no KVM Android emulator",
		},
	})
	require.Equal(t, platform.CodeAndroidDeviceUnavailable, platform.Code(err))
	require.Contains(t, err.Error(), "no authorized adb endpoint")

	// Skipped/unverified probe result maps to capability_skip, never a fake pass.
	_, err = RequireAndroidDeviceCapability(ctx, mapCapabilitySource{
		platform.CapAndroidDevice: {
			Name: platform.CapAndroidDevice, Status: platform.CapabilitySkipped,
			Reason: "device probe skipped by operator",
		},
	})
	require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err))

	_, err = RequireFridaCapability(ctx, mapCapabilitySource{})
	require.Equal(t, platform.CodeFridaUnavailable, platform.Code(err))
	_, err = RequireUIAutomationCapability(ctx, mapCapabilitySource{})
	require.Equal(t, platform.CodeUIAutomationUnavailable, platform.Code(err))

	// Available capability succeeds and returns the persisted row.
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	capability, err := RequireAndroidDeviceCapability(ctx, mapCapabilitySource{
		platform.CapAndroidDevice: {
			Name: platform.CapAndroidDevice, Status: platform.CapabilityAvailable,
			Reason: "authorized emulator reachable", ProbeHash: strings.Repeat("a", 64), VerifiedAt: now,
		},
	})
	require.NoError(t, err)
	require.Equal(t, platform.CapabilityAvailable, capability.Status)
}

func TestAndroidRequiresApprovalAndAuthorizedDevice(t *testing.T) {
	ctx := context.Background()

	require.NoError(t, RequireMobileDynamicApproval(RequiredApprovalClass, true))
	for name, err := range map[string]error{
		"wrong class":  RequireMobileDynamicApproval("exploit", true),
		"empty class":  RequireMobileDynamicApproval("", true),
		"not approved": RequireMobileDynamicApproval(RequiredApprovalClass, false),
		"frida class":  RequireMobileDynamicApproval("frida_instrument", true),
	} {
		require.Error(t, err, name)
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), name)
	}

	authorized := validAndroidDevice()
	src := mapDeviceSource{devices: map[string]domain.MobileDevice{authorized.ID: authorized}}
	dev, err := AuthorizeAndroidDynamicAction(ctx, src, RequiredApprovalClass, true, "eng-1", "dev-1")
	require.NoError(t, err)
	require.Equal(t, authorized.ID, dev.ID)

	// Approval is enforced before device lookup.
	_, err = AuthorizeAndroidDynamicAction(ctx, src, "exploit", true, "eng-1", "dev-1")
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
	_, err = AuthorizeAndroidDynamicAction(ctx, src, RequiredApprovalClass, false, "eng-1", "dev-1")
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	// Missing, cross-engagement, revoked/pending/offline/unavailable and
	// non-Android devices fail closed with device_not_authorized.
	for name, tc := range map[string]struct {
		src        DeviceSource
		engagement string
		deviceID   string
	}{
		"nil source":     {src: nil, engagement: "eng-1", deviceID: "dev-1"},
		"empty device":   {src: src, engagement: "eng-1", deviceID: ""},
		"empty eng":      {src: src, engagement: "", deviceID: "dev-1"},
		"missing device": {src: src, engagement: "eng-1", deviceID: "dev-missing"},
		"lookup error":   {src: mapDeviceSource{err: errors.New("db down")}, engagement: "eng-1", deviceID: "dev-1"},
		"cross engage": {
			src: mapDeviceSource{devices: map[string]domain.MobileDevice{
				"dev-1": func() domain.MobileDevice { d := authorized; d.EngagementID = "eng-2"; return d }(),
			}},
			engagement: "eng-1", deviceID: "dev-1",
		},
		"revoked": {
			src: mapDeviceSource{devices: map[string]domain.MobileDevice{
				"dev-1": func() domain.MobileDevice { d := authorized; d.Status = domain.MobileDeviceRevoked; return d }(),
			}},
			engagement: "eng-1", deviceID: "dev-1",
		},
		"pending": {
			src: mapDeviceSource{devices: map[string]domain.MobileDevice{
				"dev-1": func() domain.MobileDevice { d := authorized; d.Status = domain.MobileDevicePending; return d }(),
			}},
			engagement: "eng-1", deviceID: "dev-1",
		},
		"ios device": {
			src: mapDeviceSource{devices: map[string]domain.MobileDevice{
				"dev-1": func() domain.MobileDevice { d := authorized; d.Platform = "ios"; return d }(),
			}},
			engagement: "eng-1", deviceID: "dev-1",
		},
	} {
		_, err := AuthorizeAndroidDynamicAction(ctx, tc.src, RequiredApprovalClass, true, tc.engagement, tc.deviceID)
		require.Error(t, err, name)
		require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err), name)
	}

	// Integration against the real store API: an authorized mobile_devices row
	// is required; updating the row to revoked immediately denies the action.
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "mobiletools.db"))
	require.NoError(t, err)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "engagement eng-1", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateMobileDevice(ctx, authorized))
	dev, err = AuthorizeAndroidDynamicAction(ctx, st, RequiredApprovalClass, true, "eng-1", "dev-1")
	require.NoError(t, err)
	require.Equal(t, "SERIAL", dev.ADBSerial)
	require.NoError(t, st.UpdateMobileDeviceStatus(ctx, "dev-1", domain.MobileDeviceRevoked))
	_, err = AuthorizeAndroidDynamicAction(ctx, st, RequiredApprovalClass, true, "eng-1", "dev-1")
	require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err))
}

// TestAndroidLiveSmoke is the opt-in real-device smoke check. It skips with an
// exact truthful reason when the gate or environment is unset/unavailable and
// never reports a fake pass.
func TestAndroidLiveSmoke(t *testing.T) {
	if os.Getenv("PWNIX_V4_ANDROID_LIVE") != "1" {
		t.Skip("PWNIX_V4_ANDROID_LIVE is not set; live Android device smoke skipped (set PWNIX_V4_ANDROID_LIVE=1 with PWNIX_V4_ANDROID_ENDPOINT, PWNIX_V4_ANDROID_SERIAL and PWNIX_V4_ANDROID_PACKAGE against an authorized device)")
	}
	endpoint := strings.TrimSpace(os.Getenv("PWNIX_V4_ANDROID_ENDPOINT"))
	serial := strings.TrimSpace(os.Getenv("PWNIX_V4_ANDROID_SERIAL"))
	pkg := strings.TrimSpace(os.Getenv("PWNIX_V4_ANDROID_PACKAGE"))
	if endpoint == "" || serial == "" || pkg == "" {
		t.Skipf("PWNIX_V4_ANDROID_LIVE=1 but live Android smoke skipped: missing required env (endpoint_set=%t serial_set=%t package_set=%t)",
			endpoint != "", serial != "", pkg != "")
	}
	for _, pinned := range []string{ADBPlatformBinary, ADBBinary} {
		info, statErr := os.Stat(pinned)
		if statErr != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			t.Skipf("PWNIX_V4_ANDROID_LIVE=1 but pinned binary %s is unavailable (stat_err=%v); live Android smoke skipped (no host PATH fallback, no fake pass)", pinned, statErr)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connect := exec.CommandContext(ctx, ADBPlatformBinary, "connect", endpoint)
	if out, err := connect.CombinedOutput(); err != nil {
		t.Skipf("PWNIX_V4_ANDROID_LIVE=1 but Android endpoint %s is unavailable: %v (%s); live Android smoke skipped (no fake pass)", endpoint, err, strings.TrimSpace(string(out)))
	}
	argv, err := ResolveAndroidAction(ADBPackageInfo, map[string]any{"serial": serial, "package_id": pkg})
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), ADBEndpointEnv+"="+endpoint, MobileDeviceEndpointEnv+"="+endpoint)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("PWNIX_V4_ANDROID_LIVE=1 but authorized device %s package %s is unavailable: %v (%s); live Android smoke skipped (no fake pass)", serial, pkg, err, strings.TrimSpace(string(out)))
	}
	require.Contains(t, string(out), pkg, "adb package_info output must reference the authorized package")
}

func TestAndroidDeviceEndpointValidation(t *testing.T) {
	valid, err := ValidateAndroidDeviceEndpoint("192.0.2.10:5555")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.10:5555", valid)
	valid, err = ValidateAndroidDeviceEndpoint("emulator-lab.local:5555")
	require.NoError(t, err)
	require.Equal(t, "emulator-lab.local:5555", valid)
	for _, raw := range []string{
		"", "host", "host:0", "host:65536", "host:-1", "host:5555;id", "host:5555/path",
		"host:5555?x=1", "host:5555@user", "host:5555 $(id)", "host:5555\nid", "-host:5555",
		"host..lab:5555", "[::1]:5555", "host:5555`id`", "host:5555|id", "host:5555&id",
	} {
		_, err := ValidateAndroidDeviceEndpoint(raw)
		require.Error(t, err, "endpoint %q must be rejected", raw)
		require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err), "endpoint %q", raw)
	}
}

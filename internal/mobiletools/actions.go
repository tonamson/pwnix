// Package mobiletools owns the V4 Android dynamic tool contracts: fixed ADB
// action argv, curated Frida script sources, fixed objection actions, fixed UI
// flows and the fail-closed approval/device/capability gates. No function in
// this package invokes a shell or accepts caller-provided script/command text.
package mobiletools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

// Action is a fixed allowlisted ADB action. Arbitrary shell commands and
// device-destructive/private-data actions are intentionally absent.
type Action string

const (
	ADBPackageInfo     Action = "package_info"
	ADBLogcatTail      Action = "logcat_tail"
	ADBInstall         Action = "install_test_package"
	ADBUninstall       Action = "uninstall_test_package"
	ADBUIAutomatorDump Action = "uiautomator_dump"
	ADBPullAppFile     Action = "pull_app_file"
	ADBScreenshot      Action = "screenshot"
)

const (
	// ADBBinary is the fixed pwnix-adb wrapper path baked into the lazy
	// pwnix-android-tools:local image. It connects the validated authorized
	// device endpoint with a bounded timeout before executing fixed adb argv.
	ADBBinary = "/opt/rt-mobile/bin/pwnix-adb"
	// ADBPlatformBinary is the pinned Android platform-tools adb binary inside
	// the lazy pwnix-android-tools:local image.
	ADBPlatformBinary = "/opt/android/platform-tools/adb"

	// RequiredApprovalClass is the V4 approval class for every Android dynamic
	// action (adb_action, frida_action, objection_action, android_ui_action).
	RequiredApprovalClass = "mobile_dynamic"

	// ADBEndpointEnv and MobileDeviceEndpointEnv carry the validated authorized
	// host:port device endpoint into dynamic action wrappers. They contain no
	// secrets and are always shell-quoted, never eval'd.
	ADBEndpointEnv          = "PWNIX_ADB_ENDPOINT"
	MobileDeviceEndpointEnv = "PWNIX_MOBILE_DEVICE_ENDPOINT"
	MobileDeviceSerialEnv   = "PWNIX_MOBILE_DEVICE_SERIAL"
	MobileDevicePackageEnv  = "PWNIX_MOBILE_PACKAGE"
	MobileDeviceHostEnv     = "PWNIX_MOBILE_DEVICE_HOST"
	MobileDevicePortEnv     = "PWNIX_MOBILE_DEVICE_PORT"

	defaultLogcatLines = 200
	maxLogcatLines     = 2000
	maxPackageIDLen    = 255
	maxSerialLen       = 128
	maxDeviceIDLen     = 128
	maxArtifactIDLen   = 128
	maxEndpointLen     = 512
	maxAppPathLen      = 512
)

var (
	androidPackagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	androidSerialPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	androidDevicePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	mobileArtifactPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	androidEndpointHostRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$`)
	allowedAppPathPrefix  = []string{"files/", "shared_prefs/", "databases/", "cache/", "no_backup/"}
)

var androidActionOrder = []Action{
	ADBPackageInfo,
	ADBLogcatTail,
	ADBInstall,
	ADBUninstall,
	ADBUIAutomatorDump,
	ADBPullAppFile,
	ADBScreenshot,
}

var androidActionAllowedArgs = map[Action]map[string]bool{
	ADBPackageInfo:     map[string]bool{"device_id": true, "serial": true, "package_id": true},
	ADBLogcatTail:      map[string]bool{"device_id": true, "serial": true, "package_id": true, "max_lines": true},
	ADBInstall:         map[string]bool{"device_id": true, "serial": true, "package_id": true, "test_artifact_id": true},
	ADBUninstall:       map[string]bool{"device_id": true, "serial": true, "package_id": true},
	ADBUIAutomatorDump: map[string]bool{"device_id": true, "serial": true, "package_id": true},
	ADBPullAppFile:     map[string]bool{"device_id": true, "serial": true, "package_id": true, "path": true},
	ADBScreenshot:      map[string]bool{"device_id": true, "serial": true, "package_id": true},
}

// AndroidActions returns the fixed allowlisted ADB action names in stable
// order.
func AndroidActions() []Action {
	out := make([]Action, len(androidActionOrder))
	copy(out, androidActionOrder)
	return out
}

func denied(format string, args ...any) error {
	return platform.Errorf(platform.CodeFridaScriptDenied, format, args...)
}

func rejectUnknownArgs(args map[string]any, allowed map[string]bool) error {
	for key := range args {
		if !allowed[key] {
			return denied("argument %q is not allowlisted for this fixed action", key)
		}
	}
	return nil
}

func requireStringArg(args map[string]any, key string) (string, error) {
	raw, ok := args[key]
	if !ok {
		return "", denied("%s is required", key)
	}
	value, ok := raw.(string)
	if !ok || strings.TrimSpace(value) == "" {
		return "", denied("%s must be a non-empty string", key)
	}
	if value != strings.TrimSpace(value) || strings.ContainsAny(value, "\x00\r\n\t") {
		return "", denied("%s contains invalid whitespace or control characters", key)
	}
	return value, nil
}

func intArg(args map[string]any, key string) (int, bool, error) {
	raw, ok := args[key]
	if !ok {
		return 0, false, nil
	}
	switch n := raw.(type) {
	case int:
		return n, true, nil
	case int64:
		return int(n), true, nil
	case float64:
		if float64(int(n)) != n {
			return 0, true, denied("%s must be an integer", key)
		}
		return int(n), true, nil
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, true, denied("%s must be an integer", key)
		}
		return int(i), true, nil
	default:
		return 0, true, denied("%s must be an integer", key)
	}
}

func validateAndroidPackageID(raw string) (string, error) {
	if raw == "" || len(raw) > maxPackageIDLen || !androidPackagePattern.MatchString(raw) {
		return "", denied("package_id %q is not a valid Android package identifier", raw)
	}
	return raw, nil
}

func validateAndroidSerial(raw string) (string, error) {
	if raw == "" || len(raw) > maxSerialLen || !androidSerialPattern.MatchString(raw) {
		return "", denied("serial %q is not a safe authorized device serial", raw)
	}
	return raw, nil
}

func validateAndroidDeviceID(raw string) (string, error) {
	if raw == "" || len(raw) > maxDeviceIDLen || !androidDevicePattern.MatchString(raw) {
		return "", denied("device_id %q is not a safe mobile device identifier", raw)
	}
	return raw, nil
}

func validateMobileArtifactID(raw string) (string, error) {
	if raw == "" || len(raw) > maxArtifactIDLen || !mobileArtifactPattern.MatchString(raw) || strings.Contains(raw, "..") {
		return "", denied("artifact id %q is not a safe artifact identifier", raw)
	}
	return raw, nil
}

// ValidateAndroidSerial validates a user-supplied ADB serial binding value.
func ValidateAndroidSerial(raw string) (string, error) { return validateAndroidSerial(raw) }

// ValidateAndroidPackageID validates a user-supplied Android package binding.
func ValidateAndroidPackageID(raw string) (string, error) { return validateAndroidPackageID(raw) }

// ValidateAndroidDeviceID validates a user-supplied mobile_devices row ID.
func ValidateAndroidDeviceID(raw string) (string, error) { return validateAndroidDeviceID(raw) }

// ValidateMobileArtifactID validates an artifact ID used as a mobile input.
func ValidateMobileArtifactID(raw string) (string, error) { return validateMobileArtifactID(raw) }

// ValidateAndroidDeviceEndpoint validates a device row endpoint as a safe
// host:port without scheme/path/query/userinfo/whitespace, IPv6 brackets or
// shell metacharacters. The same restricted alphabet is enforced again inside
// the action wrappers before the quoted value is passed to `adb connect`.
func ValidateAndroidDeviceEndpoint(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > maxEndpointLen {
		return "", platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device endpoint is missing or invalid")
	}
	if strings.ContainsAny(raw, " \t\r\n\x00/\\?@#[];$`'\"|&<>(){}") {
		return "", platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device endpoint contains unsupported characters")
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" || port == "" {
		return "", platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device endpoint must be host:port")
	}
	if !androidEndpointHostRe.MatchString(host) || strings.Contains(host, "..") || strings.HasPrefix(host, "-") {
		return "", platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device endpoint host is invalid")
	}
	if port == "" || strings.HasPrefix(port, "+") || strings.HasPrefix(port, "-") {
		return "", platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device endpoint port is invalid")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device endpoint port is invalid")
	}
	return raw, nil
}

func validateAppSandboxPath(raw string) (string, error) {
	if raw == "" || len(raw) > maxAppPathLen {
		return "", denied("path must be a bounded relative app-sandbox path")
	}
	if strings.ContainsAny(raw, " \t\r\n\x00\\") {
		return "", denied("path must not contain whitespace, NUL or backslashes")
	}
	if strings.HasPrefix(raw, "/") || strings.Contains(raw, "..") || path.Clean(raw) != raw {
		return "", denied("path must be a clean relative path without traversal")
	}
	allowedPrefix := false
	for _, prefix := range allowedAppPathPrefix {
		if strings.HasPrefix(raw, prefix) && len(raw) > len(prefix) {
			allowedPrefix = true
			break
		}
	}
	if !allowedPrefix {
		return "", denied("path is outside the allowlisted app sandbox directories")
	}
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '/', r == '.', r == '_', r == '-', r == '+', r == '@', r == '=':
		default:
			return "", denied("path contains unsupported character %q", r)
		}
	}
	return raw, nil
}

// ResolveAndroidAction builds a fixed argv for an allowlisted ADB action.
// Every argument is validated and emitted as a separate argv element; no
// shell, shell metacharacter, arbitrary path or arbitrary action is accepted.
func ResolveAndroidAction(name Action, args map[string]any) ([]string, error) {
	allowed, ok := androidActionAllowedArgs[name]
	if !ok {
		return nil, denied("ADB action %q is not allowlisted (no arbitrary shell/device wipe/contacts/SMS/call log)", name)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := rejectUnknownArgs(args, allowed); err != nil {
		return nil, err
	}
	if raw, present := args["device_id"]; present {
		value, ok := raw.(string)
		if !ok {
			return nil, denied("device_id must be a string")
		}
		if _, err := validateAndroidDeviceID(value); err != nil {
			return nil, err
		}
	}
	serial, err := requireStringArg(args, "serial")
	if err != nil {
		return nil, err
	}
	serial, err = validateAndroidSerial(serial)
	if err != nil {
		return nil, err
	}
	pkg, err := packageArg(args)
	if err != nil {
		return nil, err
	}
	base := []string{ADBBinary, "-s", serial}
	switch name {
	case ADBPackageInfo:
		return append(base, "shell", "dumpsys", "package", pkg), nil
	case ADBLogcatTail:
		lines := defaultLogcatLines
		if n, present, err := intArg(args, "max_lines"); err != nil {
			return nil, err
		} else if present {
			if n < 1 || n > maxLogcatLines {
				return nil, denied("max_lines must be between 1 and %d", maxLogcatLines)
			}
			lines = n
		}
		return append(base, "logcat", "-d", "-t", fmt.Sprintf("%d", lines)), nil
	case ADBInstall:
		artifactID, err := requireStringArg(args, "test_artifact_id")
		if err != nil {
			return nil, err
		}
		if _, err := validateMobileArtifactID(artifactID); err != nil {
			return nil, err
		}
		return append(base, "install", "-r", "/work/input/test.apk"), nil
	case ADBUninstall:
		return append(base, "uninstall", pkg), nil
	case ADBUIAutomatorDump:
		return append(base, "shell", "uiautomator", "dump", "/sdcard/window_dump.xml"), nil
	case ADBPullAppFile:
		rawPath, err := requireStringArg(args, "path")
		if err != nil {
			return nil, err
		}
		safePath, err := validateAppSandboxPath(rawPath)
		if err != nil {
			return nil, err
		}
		return append(base, "exec-out", "run-as", pkg, "cat", safePath), nil
	case ADBScreenshot:
		return append(base, "exec-out", "screencap", "-p"), nil
	default:
		return nil, denied("ADB action %q is not allowlisted", name)
	}
}

func packageArg(args map[string]any) (string, error) {
	raw, err := requireStringArg(args, "package_id")
	if err != nil {
		return "", err
	}
	return validateAndroidPackageID(raw)
}

// RequireAndroidDeviceCapability fails closed unless the persisted
// android_device capability is available (missing/unavailable =>
// android_device_unavailable, skipped/unverified => capability_skip).
func RequireAndroidDeviceCapability(ctx context.Context, source platform.CapabilitySource) (platform.Capability, error) {
	return platform.RequireCapability(ctx, source, platform.CapAndroidDevice)
}

// RequireFridaCapability fails closed unless frida_instrument is available.
func RequireFridaCapability(ctx context.Context, source platform.CapabilitySource) (platform.Capability, error) {
	return platform.RequireCapability(ctx, source, platform.CapFridaInstrument)
}

// RequireUIAutomationCapability fails closed unless ui_automation is available.
func RequireUIAutomationCapability(ctx context.Context, source platform.CapabilitySource) (platform.Capability, error) {
	return platform.RequireCapability(ctx, source, platform.CapUIAutomation)
}

// DeviceSource resolves a persisted mobile_devices row. *store.Store satisfies
// this interface via GetMobileDevice.
type DeviceSource interface {
	GetMobileDevice(ctx context.Context, id string) (*domain.MobileDevice, error)
}

// RequireMobileDynamicApproval enforces the mobile_dynamic approval class and
// an approved decision before any dynamic Android action is allowed.
func RequireMobileDynamicApproval(approvalClass string, approved bool) error {
	if strings.TrimSpace(approvalClass) != RequiredApprovalClass {
		return platform.Errorf(platform.CodeApprovalRequired,
			"Android dynamic actions require approval class %s; got %q", RequiredApprovalClass, approvalClass)
	}
	if !approved {
		return platform.Errorf(platform.CodeApprovalRequired,
			"Android dynamic action requires an approved %s approval", RequiredApprovalClass)
	}
	return nil
}

// RequireAuthorizedMobileDevice resolves the device row and fails closed unless
// it exists, belongs to the same engagement, carries authorization metadata and
// is in authorized/active status.
func RequireAuthorizedMobileDevice(ctx context.Context, source DeviceSource, engagementID, deviceID string) (*domain.MobileDevice, error) {
	engagementID = strings.TrimSpace(engagementID)
	deviceID = strings.TrimSpace(deviceID)
	if source == nil {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device source is unavailable")
	}
	if engagementID == "" || deviceID == "" {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized, "engagement_id and device_id are required")
	}
	device, err := source.GetMobileDevice(ctx, deviceID)
	if err != nil || device == nil {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device %q is not authorized", deviceID)
	}
	if device.EngagementID != engagementID {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device %q belongs to another engagement", deviceID)
	}
	if device.Status != domain.MobileDeviceAuthorized && device.Status != domain.MobileDeviceActive {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized,
			"mobile device %q status %s is not authorized", deviceID, device.Status)
	}
	if strings.TrimSpace(device.AuthorizedBy) == "" || strings.TrimSpace(device.AuthorizationNote) == "" {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized,
			"mobile device %q is missing operator authorization metadata", deviceID)
	}
	if _, err := ValidateAndroidDeviceEndpoint(device.Endpoint); err != nil {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized,
			"mobile device %q endpoint is missing or invalid", deviceID)
	}
	return device, nil
}

// RequireAuthorizedAndroidDevice requires an authorized mobile_devices row for
// an Android target.
func RequireAuthorizedAndroidDevice(ctx context.Context, source DeviceSource, engagementID, deviceID string) (*domain.MobileDevice, error) {
	device, err := RequireAuthorizedMobileDevice(ctx, source, engagementID, deviceID)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(device.Platform), "android") {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized,
			"mobile device %q platform %q is not android", deviceID, device.Platform)
	}
	return device, nil
}

// AuthorizeAndroidDynamicAction combines the mobile_dynamic approval check with
// the authorized Android mobile_devices row check. Approval failure wins before
// any device lookup; both fail closed with canonical platform codes.
func AuthorizeAndroidDynamicAction(ctx context.Context, source DeviceSource, approvalClass string, approved bool, engagementID, deviceID string) (*domain.MobileDevice, error) {
	if err := RequireMobileDynamicApproval(approvalClass, approved); err != nil {
		return nil, err
	}
	return RequireAuthorizedAndroidDevice(ctx, source, engagementID, deviceID)
}

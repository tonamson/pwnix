package toolexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/mobiletools"
	"pwnix/internal/platform"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

const (
	maxMobileStaticArtifactBytes  = 128 << 20
	maxMobileTestAPKArtifactBytes = 128 << 20
)

const (
	defaultMobileStaticMaxBytes int64 = 4 << 20
	minMobileStaticMaxBytes     int64 = 1024
	maxMobileStaticMaxBytes     int64 = 4 << 20
)

func init() {
	if err := RegisterCollectFiles("apk_static", mobileStaticCollectFiles); err != nil {
		panic(fmt.Sprintf("toolexec: register apk_static collect files: %v", err))
	}
}

func mobileStaticMaxBytes(argsObj map[string]any) (int64, error) {
	maxBytes := defaultMobileStaticMaxBytes
	if raw, ok := argsObj["max_bytes"]; ok {
		n, err := toolcatalog.JSONIntValue(raw)
		if err != nil {
			return 0, fmt.Errorf("toolexec: invalid max_bytes: %w", err)
		}
		if int64(n) < minMobileStaticMaxBytes || int64(n) > maxMobileStaticMaxBytes {
			return 0, fmt.Errorf("toolexec: max_bytes must be between %d and %d", minMobileStaticMaxBytes, maxMobileStaticMaxBytes)
		}
		maxBytes = int64(n)
	}
	return maxBytes, nil
}

// mobileStaticCollectFiles requests the bounded JADX decompile archive only
// for apk_static action=decompile. Sandbox MaxCollectFileBytes is 4 MiB and the
// manifest/caller max_bytes is enforced again on the collected bytes.
func mobileStaticCollectFiles(manifest toolcatalog.Manifest, argsObj map[string]any) ([]string, error) {
	if manifest.Name != "apk_static" {
		return nil, nil
	}
	action, _ := argsObj["action"].(string)
	if action != "decompile" {
		return nil, nil
	}
	if _, err := mobileStaticMaxBytes(argsObj); err != nil {
		return nil, err
	}
	return []string{"/work/out/jadx.tar.gz"}, nil
}

func validateMobileStaticCollectedFiles(argsObj map[string]any, files []sandbox.CollectedFile) error {
	action, _ := argsObj["action"].(string)
	if action != "decompile" {
		return nil
	}
	maxBytes, err := mobileStaticMaxBytes(argsObj)
	if err != nil {
		return err
	}
	for _, file := range files {
		if file.Path == "/work/out/jadx.tar.gz" && int64(len(file.Data)) > maxBytes {
			return fmt.Errorf("%w: apk_static decompile archive exceeds max_bytes=%d", ErrOutputTooLarge, maxBytes)
		}
	}
	return nil
}

func isMobileStaticManifest(name string) bool {
	switch name {
	case "apk_static", "ipa_static":
		return true
	}
	return false
}

func isMobileDynamicManifest(name string) bool {
	switch name {
	case "adb_action", "frida_action", "objection_action", "android_ui_action":
		return true
	}
	return false
}

func mobileDenied(code, detail string) error {
	return platform.Wrap(code, ErrDenied, detail)
}

// preflightMobileManifest enforces the fail-closed V4 mobile capability,
// device-row, serial/endpoint binding, package-authorization and test-APK
// checks before approval/RunTool. It emits a capability_skip event with the
// canonical code and returns a typed error that also matches ErrDenied.
func (e *Executor) preflightMobileManifest(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest, argsObj map[string]any) (map[string]string, error) {
	if !isMobileStaticManifest(manifest.Name) && !isMobileDynamicManifest(manifest.Name) {
		return nil, nil
	}
	for _, rawCapability := range manifest.RequiresCapabilities {
		name := platform.CapabilityName(strings.TrimSpace(rawCapability))
		if !platform.KnownCapability(name) {
			return nil, mobileDenied(platform.CodeCapabilitySkip, fmt.Sprintf("unknown required capability %q", rawCapability))
		}
		if _, err := platform.RequireCapability(ctx, e.Store, name); err != nil {
			code := platform.Code(err)
			if code == "" {
				code = platform.CodeCapabilitySkip
			}
			if code == platform.CodeCapabilityProbeFailed {
				code = platform.CodeCapabilitySkip
			}
			_ = e.appendGatewayEvent(ctx, req, nil, "capability_skip", map[string]any{
				"tool":       manifest.Name,
				"capability": string(name),
				"code":       code,
				"reason":     err.Error(),
			})
			return nil, platform.Wrap(code, ErrDenied, err.Error())
		}
	}
	if isMobileStaticManifest(manifest.Name) {
		return nil, e.preflightMobileStaticInput(ctx, req.Engagement.ID, manifest, argsObj)
	}

	deviceRaw, ok := argsObj["device_id"].(string)
	if !ok || strings.TrimSpace(deviceRaw) == "" {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, "device_id is required")
	}
	deviceID, err := mobiletools.ValidateAndroidDeviceID(strings.TrimSpace(deviceRaw))
	if err != nil {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, "device_id is not a safe authorized device identifier")
	}
	serialRaw, ok := argsObj["serial"].(string)
	if !ok || strings.TrimSpace(serialRaw) == "" {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, "serial is required")
	}
	serial, err := mobiletools.ValidateAndroidSerial(strings.TrimSpace(serialRaw))
	if err != nil {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, "serial is not a safe authorized device serial")
	}
	pkgRaw, ok := argsObj["package_id"].(string)
	if !ok || strings.TrimSpace(pkgRaw) == "" {
		return nil, mobileDenied(platform.CodeScopeDenied, "package_id is required to bind the authorized mobile app")
	}
	pkg, err := mobiletools.ValidateAndroidPackageID(strings.TrimSpace(pkgRaw))
	if err != nil {
		return nil, mobileDenied(platform.CodeScopeDenied, "package_id is not a valid authorized Android package")
	}

	device, err := e.Store.GetMobileDevice(ctx, deviceID)
	if err != nil || device == nil {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("mobile device %q is not registered", deviceID))
	}
	if device.EngagementID != req.Engagement.ID {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("mobile device %q belongs to another engagement", deviceID))
	}
	if !strings.EqualFold(strings.TrimSpace(device.Platform), "android") {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("mobile device %q is not an Android device", deviceID))
	}
	if device.Status != domain.MobileDeviceAuthorized && device.Status != domain.MobileDeviceActive {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("mobile device %q status %s is not authorized", deviceID, device.Status))
	}
	if strings.TrimSpace(device.AuthorizedBy) == "" || strings.TrimSpace(device.AuthorizationNote) == "" {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("mobile device %q lacks authorization metadata", deviceID))
	}
	deviceSerial, err := mobiletools.ValidateAndroidSerial(strings.TrimSpace(device.ADBSerial))
	if err != nil || deviceSerial != serial {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("serial does not match the authorized mobile device %q", deviceID))
	}
	if _, err := mobiletools.ValidateAndroidDeviceEndpoint(device.Endpoint); err != nil {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("mobile device %q endpoint is missing or invalid", deviceID))
	}

	authorizations, err := e.Store.ListMobileAppAuthorizations(ctx, req.Engagement.ID)
	if err != nil {
		return nil, mobileDenied(platform.CodeScopeDenied, "mobile app authorizations are unavailable")
	}
	authorizedAppArtifacts := map[string]string{}
	for _, auth := range authorizations {
		if auth.Status != domain.MobileAppAuthorizationActive {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(auth.Platform), "android") {
			continue
		}
		if auth.PackageID != pkg {
			continue
		}
		if strings.TrimSpace(auth.AuthorizedBy) == "" || strings.TrimSpace(auth.AuthorizationNote) == "" {
			continue
		}
		if strings.TrimSpace(auth.SHA256) == "" {
			continue
		}
		app, appErr := e.Store.GetAppArtifact(ctx, auth.ArtifactID)
		if appErr != nil || app == nil || app.EngagementID != req.Engagement.ID || app.Status != domain.AppArtifactValidated {
			continue
		}
		if app.TargetKind != domain.AppTargetMobileAndroid {
			continue
		}
		if strings.TrimSpace(app.PackageID) == "" || app.PackageID != pkg || app.PackageID != auth.PackageID {
			continue
		}
		if strings.TrimSpace(app.SHA256) == "" || !strings.EqualFold(auth.SHA256, app.SHA256) {
			continue
		}
		authorizedAppArtifacts[app.ArtifactID] = app.SHA256
	}
	if len(authorizedAppArtifacts) == 0 {
		return nil, mobileDenied(platform.CodeScopeDenied, fmt.Sprintf("package %q is not authorized for engagement %q", pkg, req.Engagement.ID))
	}

	if manifest.Name == "adb_action" {
		if action, _ := argsObj["action"].(string); action == string(mobiletools.ADBInstall) {
			artifactRaw, ok := argsObj["test_artifact_id"].(string)
			if !ok || strings.TrimSpace(artifactRaw) == "" {
				return nil, mobileDenied(platform.CodeAppArtifactInvalid, "install_test_package requires test_artifact_id")
			}
			artifactID, err := mobiletools.ValidateMobileArtifactID(strings.TrimSpace(artifactRaw))
			if err != nil {
				return nil, mobileDenied(platform.CodeAppArtifactInvalid, "test_artifact_id is not a safe artifact identifier")
			}
			expectedSHA, authorized := authorizedAppArtifacts[artifactID]
			if !authorized {
				return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("test APK artifact %q is not the authorized app artifact for package %q", artifactID, pkg))
			}
			rec, err := e.Store.GetArtifact(ctx, artifactID)
			if err != nil || rec == nil {
				return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("test APK artifact %q does not exist", artifactID))
			}
			if rec.SHA256 != expectedSHA {
				return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("test APK artifact %q hash does not match the authorized app artifact", artifactID))
			}
			if rec.Size <= 0 {
				return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("test APK artifact %q is empty", artifactID))
			}
			if rec.Size > maxMobileTestAPKArtifactBytes {
				return nil, mobileDenied(platform.CodeAppArtifactTooLarge, fmt.Sprintf("test APK artifact %q exceeds %d bytes", artifactID, maxMobileTestAPKArtifactBytes))
			}
		}
	}
	host, port, splitErr := net.SplitHostPort(device.Endpoint)
	if splitErr != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return nil, mobileDenied(platform.CodeDeviceNotAuthorized, fmt.Sprintf("mobile device %q endpoint is missing or invalid", deviceID))
	}
	return map[string]string{
		mobiletools.ADBEndpointEnv:          device.Endpoint,
		mobiletools.MobileDeviceEndpointEnv: device.Endpoint,
		mobiletools.MobileDeviceSerialEnv:   serial,
		mobiletools.MobileDevicePackageEnv:  pkg,
		mobiletools.MobileDeviceHostEnv:     host,
		mobiletools.MobileDevicePortEnv:     port,
		"PWNIX_MOBILE_DEVICE_ID":            deviceID,
	}, nil
}

func (e *Executor) resolveMobileStaticAppArtifact(ctx context.Context, engagementID string, manifest toolcatalog.Manifest, rawArtifactID string) (*domain.AppArtifact, error) {
	expectedKind := domain.AppTargetMobileAndroid
	if manifest.Name == "ipa_static" {
		expectedKind = domain.AppTargetMobileIOS
	}
	apps, err := e.Store.ListAppArtifacts(ctx, engagementID)
	if err != nil {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid, "failed to list engagement app artifacts")
	}
	var matched *domain.AppArtifact
	for i := range apps {
		app := apps[i]
		if app.EngagementID != engagementID || app.ArtifactID != rawArtifactID {
			continue
		}
		if app.TargetKind != expectedKind {
			continue
		}
		if app.Status != domain.AppArtifactValidated {
			continue
		}
		copyApp := app
		matched = &copyApp
		break
	}
	if matched == nil {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid,
			fmt.Sprintf("input artifact %q does not resolve to a validated %s app artifact for engagement %q", rawArtifactID, expectedKind, engagementID))
	}
	rec, err := e.Store.GetArtifact(ctx, rawArtifactID)
	if err != nil || rec == nil {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("input artifact %q does not exist", rawArtifactID))
	}
	if rec.SHA256 != matched.SHA256 || rec.Size != matched.SizeBytes {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid,
			fmt.Sprintf("input artifact %q hash or size does not match its validated app artifact row", rawArtifactID))
	}
	return matched, nil
}

func (e *Executor) preflightMobileStaticInput(ctx context.Context, engagementID string, manifest toolcatalog.Manifest, argsObj map[string]any) error {
	artifactRaw, ok := argsObj["input_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactRaw) == "" {
		return mobileDenied(platform.CodeAppArtifactInvalid, "input_artifact_id is required")
	}
	artifactID, err := mobiletools.ValidateMobileArtifactID(strings.TrimSpace(artifactRaw))
	if err != nil {
		return mobileDenied(platform.CodeAppArtifactInvalid, "input_artifact_id is not a safe artifact identifier")
	}
	app, err := e.resolveMobileStaticAppArtifact(ctx, engagementID, manifest, artifactID)
	if err != nil {
		return err
	}
	if app.SizeBytes <= 0 {
		return mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("mobile static app artifact %q is empty", app.ID))
	}
	if app.SizeBytes > maxMobileStaticArtifactBytes {
		return mobileDenied(platform.CodeAppArtifactTooLarge, fmt.Sprintf("mobile static app artifact %q exceeds %d bytes", app.ID, maxMobileStaticArtifactBytes))
	}
	return nil
}

func (e *Executor) prepareMobileStaticInput(ctx context.Context, engagementID string, manifest toolcatalog.Manifest, argsObj map[string]any) (map[string][]byte, error) {
	artifactRaw, ok := argsObj["input_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactRaw) == "" {
		return nil, errorsNewMobile("input_artifact_id is required")
	}
	artifactID, err := mobiletools.ValidateMobileArtifactID(strings.TrimSpace(artifactRaw))
	if err != nil {
		return nil, errorsNewMobile("input_artifact_id is not a safe artifact identifier")
	}
	app, err := e.resolveMobileStaticAppArtifact(ctx, engagementID, manifest, artifactID)
	if err != nil {
		return nil, err
	}
	if app.SizeBytes <= 0 {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("mobile static app artifact %q is empty", app.ID))
	}
	if app.SizeBytes > maxMobileStaticArtifactBytes {
		return nil, mobileDenied(platform.CodeAppArtifactTooLarge, fmt.Sprintf("mobile static app artifact %q exceeds %d bytes", app.ID, maxMobileStaticArtifactBytes))
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxMobileStaticArtifactBytes)
	if err != nil {
		return nil, fmt.Errorf("toolexec: load mobile static artifact %q: %w", artifactID, err)
	}
	if rec.Size > maxMobileStaticArtifactBytes || rec.Size != app.SizeBytes || int64(len(data)) != app.SizeBytes {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("mobile static artifact %q size does not match its validated app artifact row", artifactID))
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != app.SHA256 {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("mobile static artifact %q hash does not match its validated app artifact row", artifactID))
	}
	target := "/work/input/app.apk"
	if manifest.Name == "ipa_static" {
		target = "/work/input/app.ipa"
	}
	return map[string][]byte{target: data}, nil
}

func (e *Executor) prepareFridaScriptInput(argsObj map[string]any) (map[string][]byte, error) {
	scriptRaw, ok := argsObj["script_id"].(string)
	if !ok || strings.TrimSpace(scriptRaw) == "" {
		return nil, errorsNewMobile("script_id is required")
	}
	scriptID := mobiletools.FridaScript(strings.TrimSpace(scriptRaw))
	source, ok := mobiletools.ScriptSource(scriptID)
	if !ok {
		return nil, mobileDenied(platform.CodeFridaScriptDenied, fmt.Sprintf("Frida script %q is not allowlisted", scriptRaw))
	}
	golden, ok := mobiletools.ScriptSHA256(scriptID)
	if !ok {
		return nil, mobileDenied(platform.CodeFridaScriptDenied, fmt.Sprintf("Frida script %q has no pinned hash", scriptRaw))
	}
	sum := sha256.Sum256([]byte(source))
	if hex.EncodeToString(sum[:]) != golden {
		return nil, mobileDenied(platform.CodeFridaScriptDenied, fmt.Sprintf("Frida script %q failed pinned hash verification", scriptRaw))
	}
	path := fmt.Sprintf("%s/%s.js", mobiletools.FridaScriptMountDir, scriptID)
	return map[string][]byte{path: []byte(source)}, nil
}

func (e *Executor) prepareMobileTestAPKInput(ctx context.Context, argsObj map[string]any) (map[string][]byte, error) {
	artifactRaw, ok := argsObj["test_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactRaw) == "" {
		return nil, errorsNewMobile("test_artifact_id is required for install_test_package")
	}
	artifactID, err := mobiletools.ValidateMobileArtifactID(strings.TrimSpace(artifactRaw))
	if err != nil {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid, "test_artifact_id is not a safe artifact identifier")
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxMobileTestAPKArtifactBytes)
	if err != nil {
		return nil, fmt.Errorf("toolexec: load test APK artifact %q: %w", artifactID, err)
	}
	if rec.Size > maxMobileTestAPKArtifactBytes || int64(len(data)) != rec.Size {
		return nil, mobileDenied(platform.CodeAppArtifactTooLarge, fmt.Sprintf("test APK artifact %q exceeds %d bytes", artifactID, maxMobileTestAPKArtifactBytes))
	}
	if len(data) == 0 {
		return nil, mobileDenied(platform.CodeAppArtifactInvalid, fmt.Sprintf("test APK artifact %q is empty", artifactID))
	}
	return map[string][]byte{"/work/input/test.apk": data}, nil
}

func mobileActionIsInstall(argsObj map[string]any) bool {
	action, _ := argsObj["action"].(string)
	return action == string(mobiletools.ADBInstall)
}

func errorsNewMobile(msg string) error {
	return fmt.Errorf("toolexec: mobile staging: %s", msg)
}

package toolexec

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/mobiletools"
	"pwnix/internal/platform"
)

func seedMobileCapability(t *testing.T, h *harness, name, status, reason string) {
	t.Helper()
	now := h.clock.Now().UTC()
	capability := domain.Capability{
		Name: name, Status: domain.CapabilityStatus(status), Reason: reason,
		DetailJSON: "{}", UpdatedAt: now,
	}
	if status == string(domain.CapabilityAvailable) {
		capability.VerifiedAt = now
		capability.ProbeHash = strings.Repeat("a", 64)
	}
	require.NoError(t, h.records.UpsertCapability(h.ctx, capability))
}

func seedAuthorizedMobileDevice(t *testing.T, h *harness, id, serial string, status domain.MobileDeviceStatus) domain.MobileDevice {
	t.Helper()
	now := h.clock.Now().UTC()
	device := domain.MobileDevice{
		ID: id, EngagementID: testEngagementID, Platform: "android",
		Profile: "lab-android-device", Endpoint: "192.0.2.10:5555", ADBSerial: serial,
		Status: status, AuthorizedBy: "operator-1",
		AuthorizationNote: "owner authorized Android lab device", MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.records.CreateMobileDevice(h.ctx, device))
	return device
}

func seedAuthorizedMobileApp(t *testing.T, h *harness, packageID string, status domain.MobileAppAuthorizationStatus) (*domain.Artifact, domain.AppArtifact) {
	t.Helper()
	now := h.clock.Now().UTC()
	rec, err := h.art.Put(h.ctx, "", "v4:test-app:"+packageID, domain.ArtifactUntrusted,
		"application/vnd.android.package-archive", []byte("apk-bytes-"+packageID))
	require.NoError(t, err)
	slug := strings.ReplaceAll(packageID, ".", "-")
	app := domain.AppArtifact{
		ID: "app-" + slug, EngagementID: testEngagementID, ArtifactID: rec.ID,
		Kind: "apk", TargetKind: domain.AppTargetMobileAndroid, Filename: "app.apk",
		SHA256: rec.SHA256, SizeBytes: rec.Size, PackageID: packageID, Version: "1.0.0",
		Trust: domain.ArtifactUntrusted, Status: domain.AppArtifactValidated,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.records.CreateValidatedAppArtifact(h.ctx, app))
	auth := domain.MobileAppAuthorization{
		ID: "auth-" + slug, EngagementID: testEngagementID, ArtifactID: app.ID,
		Platform: "android", PackageID: packageID, SHA256: app.SHA256,
		Status: status, AuthorizedBy: "operator-1", AuthorizationNote: "owner authorized Android app",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.records.CreateMobileAppAuthorization(h.ctx, auth))
	return rec, app
}

func (h *harness) mobileRequest(tool string, args map[string]any) ExecuteRequest {
	h.t.Helper()
	raw, err := json.Marshal(args)
	require.NoError(h.t, err)
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     tool,
		Args:         raw,
	}
}

func requestAndApproveMobile(t *testing.T, h *harness, req ExecuteRequest) ExecuteRequest {
	t.Helper()
	_, err := h.ex.Execute(h.ctx, req)
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are, "expected approval request, got %v", err)
	require.NoError(t, h.records.DecideApproval(h.ctx, are.ApprovalID, domain.ApprovalApproved, "approved in mobile test", h.clock.Now()))
	req.ApprovalID = are.ApprovalID
	return req
}

func executeApprovedMobile(t *testing.T, h *harness, req ExecuteRequest) (ExecuteResult, error) {
	t.Helper()
	approved := requestAndApproveMobile(t, h, req)
	return h.ex.Execute(h.ctx, approved)
}

func TestAndroidDynamicPreflightDenials(t *testing.T) {
	ctx := context.Background()
	const pkg = "com.example.app"
	baseArgs := func() map[string]any {
		return map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg, "action": "package_info",
		}
	}

	t.Run("approved action with revoked device is denied before RunTool", func(t *testing.T) {
		h := newHarness(t)
		seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "authorized emulator reachable")
		seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
		seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)

		req := requestAndApproveMobile(t, h, h.mobileRequest("adb_action", baseArgs()))
		require.NoError(t, h.records.UpdateMobileDeviceStatus(ctx, "dev-1", domain.MobileDeviceRevoked))
		_, err := h.ex.Execute(ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err), err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs(), "RunTool must not be called for a revoked device")
	})

	denials := []struct {
		name      string
		setup     func(t *testing.T, h *harness)
		args      func() map[string]any
		wantCode  string
		wantError string
	}{
		{
			name: "missing device row",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
				seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
			},
			args: func() map[string]any {
				args := baseArgs()
				args["device_id"] = "dev-missing"
				return args
			},
			wantCode: platform.CodeDeviceNotAuthorized,
		},
		{
			name: "mismatched serial",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
				seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
				seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
			},
			args: func() map[string]any {
				args := baseArgs()
				args["serial"] = "OTHER-SERIAL"
				return args
			},
			wantCode: platform.CodeDeviceNotAuthorized,
		},
		{
			name: "invalid device endpoint",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
				seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
				_, err := h.records.DB().ExecContext(ctx, `UPDATE mobile_devices SET endpoint='host:5555/path' WHERE id='dev-1'`)
				require.NoError(t, err)
				seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
			},
			args:      baseArgs,
			wantCode:  platform.CodeDeviceNotAuthorized,
			wantError: "endpoint",
		},
		{
			name: "unauthorized package",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
				seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
			},
			args:     baseArgs,
			wantCode: platform.CodeScopeDenied,
		},
		{
			name: "revoked package authorization",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
				seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
				rec, app := seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationRevoked)
				_ = rec
				require.Equal(t, domain.AppArtifactValidated, app.Status)
			},
			args:     baseArgs,
			wantCode: platform.CodeScopeDenied,
		},
		{
			name: "device capability unavailable",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilityUnavailable), "no authorized adb endpoint")
				seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
				seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
			},
			args:     baseArgs,
			wantCode: platform.CodeAndroidDeviceUnavailable,
		},
		{
			name: "device capability skipped",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilitySkipped), "probe skipped")
				seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
				seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
			},
			args:     baseArgs,
			wantCode: platform.CodeCapabilitySkip,
		},
		{
			name: "frida capability unavailable",
			setup: func(t *testing.T, h *harness) {
				seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
				seedMobileCapability(t, h, "frida_instrument", string(domain.CapabilityUnavailable), "frida server absent")
				seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
				seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
			},
			args: func() map[string]any {
				return map[string]any{
					"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg, "script_id": "ssl-pinning-bypass",
				}
			},
			wantCode: platform.CodeFridaUnavailable,
		},
	}
	for _, tc := range denials {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.setup(t, h)
			tool := "adb_action"
			if strings.Contains(tc.name, "frida") {
				tool = "frida_action"
			}
			_, err := h.ex.Execute(ctx, h.mobileRequest(tool, tc.args()))
			require.Error(t, err)
			require.Equal(t, tc.wantCode, platform.Code(err), err)
			require.ErrorIs(t, err, ErrDenied)
			if tc.wantError != "" {
				require.Contains(t, strings.ToLower(err.Error()), tc.wantError)
			}
			require.Empty(t, h.sb.getRunSpecs(), "RunTool must not be called when preflight denies")
			require.Empty(t, h.sb.getEnsureImageRefs(), "image pull/build must not happen before preflight succeeds")
			if tc.wantCode == platform.CodeCapabilitySkip || tc.wantCode == platform.CodeAndroidDeviceUnavailable {
				runID := testRunID
				events, listErr := h.records.ListEvents(ctx, &runID, 0, 100)
				require.NoError(t, listErr)
				found := false
				for _, ev := range events {
					if ev.Kind == "capability_skip" {
						found = true
						break
					}
				}
				require.True(t, found, "capability_skip event must be emitted")
			}
		})
	}
}

func TestAndroidDynamicPreflightAllowsAuthorizedDeviceAndStagesInputs(t *testing.T) {
	ctx := context.Background()
	const pkg = "com.example.app"

	t.Run("valid authorized device passes and reaches RunTool", func(t *testing.T) {
		h := newHarness(t)
		seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "authorized emulator reachable")
		seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
		seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
		h.sb.setRunResult(sandboxResult(0, "Package [com.example.app]", ""))

		res, err := executeApprovedMobile(t, h, h.mobileRequest("adb_action", map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg, "action": "package_info",
		}))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, []string{"/opt/android/platform-tools/adb", "-s", "SERIAL", "shell", "dumpsys", "package", pkg}, specs[0].Cmd)
		require.Empty(t, specs[0].ReadOnlyFiles)
	})

	t.Run("frida script embedded asset is staged read-only with golden hash", func(t *testing.T) {
		h := newHarness(t)
		seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
		seedMobileCapability(t, h, "frida_instrument", string(domain.CapabilityAvailable), "frida server preinstalled")
		seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceActive)
		seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
		h.sb.setRunResult(sandboxResult(0, `{"event":"ssl-pinning-bypass"}`, ""))

		res, err := executeApprovedMobile(t, h, h.mobileRequest("frida_action", map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg, "script_id": string(mobiletools.FridaSSLPinning),
		}))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		source, ok := mobiletools.ScriptSource(mobiletools.FridaSSLPinning)
		require.True(t, ok)
		require.Equal(t, map[string][]byte{"/work/input/frida/ssl-pinning-bypass.js": []byte(source)}, specs[0].ReadOnlyFiles)
		require.Contains(t, specs[0].Cmd, "/work/input/frida/ssl-pinning-bypass.js")
	})

	t.Run("install test package stages authorized raw test APK", func(t *testing.T) {
		h := newHarness(t)
		seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
		seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
		artifact, _ := seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
		apkBytes, _, err := h.art.Read(ctx, artifact.ID, 0)
		require.NoError(t, err)
		h.sb.setRunResult(sandboxResult(0, "Success", ""))

		res, err := executeApprovedMobile(t, h, h.mobileRequest("adb_action", map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg,
			"action": "install_test_package", "test_artifact_id": artifact.ID,
		}))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, map[string][]byte{"/work/input/test.apk": apkBytes}, specs[0].ReadOnlyFiles)
		require.Contains(t, specs[0].Cmd, "/work/input/test.apk")

		// An arbitrary artifact that is not the authorized app's artifact fails
		// closed even when its id is schema-valid.
		otherArtifact, err := h.art.Put(ctx, "", "v4:other-apk", domain.ArtifactUntrusted, "application/vnd.android.package-archive", []byte("other-apk"))
		require.NoError(t, err)
		_, err = h.ex.Execute(ctx, h.mobileRequest("adb_action", map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg,
			"action": "install_test_package", "test_artifact_id": otherArtifact.ID,
		}))
		require.Error(t, err)
		require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err), err)

		// Missing test APK artifact fails closed before approval/RunTool.
		hMissing := newHarness(t)
		seedMobileCapability(t, hMissing, "android_device", string(domain.CapabilityAvailable), "available")
		seedAuthorizedMobileDevice(t, hMissing, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
		seedAuthorizedMobileApp(t, hMissing, pkg, domain.MobileAppAuthorizationActive)
		_, err = hMissing.ex.Execute(ctx, hMissing.mobileRequest("adb_action", map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg,
			"action": "install_test_package", "test_artifact_id": "art-missing",
		}))
		require.Error(t, err)
		require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err), err)
		require.Empty(t, hMissing.sb.getRunSpecs())
	})
}

func TestAndroidStaticRawArtifactStaging(t *testing.T) {
	ctx := context.Background()
	// Valid ZIP bytes prove the mobile-static hook stages the raw artifact and
	// does not unzip/extract source archive members into /work/input.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, err := zw.Create("secret.txt")
	require.NoError(t, err)
	_, err = w.Write([]byte("raw apk/ipa payload"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	rawBytes := append([]byte(nil), zipBuf.Bytes()...)

	for _, tc := range []struct {
		tool    string
		action  string
		outPath string
	}{
		{tool: "apk_static", action: "manifest", outPath: "/work/input/app.apk"},
		{tool: "ipa_static", action: "plist", outPath: "/work/input/app.ipa"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			h := newHarness(t)
			seedMobileCapability(t, h, "rea_provider", string(domain.CapabilityAvailable), "rea provider pinned")
			artifact, err := h.art.Put(ctx, "", "v4:static-test", domain.ArtifactUntrusted, "application/octet-stream", rawBytes)
			require.NoError(t, err)
			h.sb.setRunResult(sandboxResult(0, "package: com.example.app", ""))

			res, err := executeApprovedMobile(t, h, h.mobileRequest(tc.tool, map[string]any{
				"input_artifact_id": artifact.ID, "action": tc.action, "max_bytes": 65536,
			}))
			require.NoError(t, err)
			require.Equal(t, domain.InvocationDone, res.Invocation.Status)
			specs := h.sb.getRunSpecs()
			require.Len(t, specs, 1)
			require.Equal(t, map[string][]byte{tc.outPath: rawBytes}, specs[0].ReadOnlyFiles)
			require.NotContains(t, specs[0].ReadOnlyFiles, "/work/input/secret.txt")
			require.True(t, specs[0].Offline)
		})
	}

	t.Run("missing static capability skips with canonical code", func(t *testing.T) {
		h := newHarness(t)
		artifact, err := h.art.Put(ctx, "", "v4:static-test", domain.ArtifactUntrusted, "application/octet-stream", rawBytes)
		require.NoError(t, err)
		_, err = h.ex.Execute(ctx, h.mobileRequest("apk_static", map[string]any{
			"input_artifact_id": artifact.ID, "action": "manifest",
		}))
		require.Error(t, err)
		require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err), err)
		require.Empty(t, h.sb.getRunSpecs())
	})
}

func TestAndroidDynamicApprovedActionGates(t *testing.T) {
	ctx := context.Background()
	const pkg = "com.example.app"
	validSetup := func(t *testing.T) (*harness, ExecuteRequest) {
		h := newHarness(t)
		seedMobileCapability(t, h, "android_device", string(domain.CapabilityAvailable), "available")
		seedAuthorizedMobileDevice(t, h, "dev-1", "SERIAL", domain.MobileDeviceAuthorized)
		seedAuthorizedMobileApp(t, h, pkg, domain.MobileAppAuthorizationActive)
		req := requestAndApproveMobile(t, h, h.mobileRequest("adb_action", map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg, "action": "package_info",
		}))
		return h, req
	}
	baseArgs := func() map[string]any {
		return map[string]any{
			"device_id": "dev-1", "serial": "SERIAL", "package_id": pkg, "action": "package_info",
		}
	}

	t.Run("approved action with missing device row", func(t *testing.T) {
		h, req := validSetup(t)
		_, err := h.records.DB().ExecContext(ctx, `DELETE FROM mobile_devices WHERE id='dev-1'`)
		require.NoError(t, err)
		_, err = h.ex.Execute(ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err), err)
		require.Empty(t, h.sb.getRunSpecs())
	})
	t.Run("approved action with mismatched serial", func(t *testing.T) {
		h, req := validSetup(t)
		args := baseArgs()
		args["serial"] = "OTHER-SERIAL"
		bad := h.mobileRequest("adb_action", args)
		bad.ApprovalID = req.ApprovalID
		_, err := h.ex.Execute(ctx, bad)
		require.Error(t, err)
		require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err), err)
		require.Empty(t, h.sb.getRunSpecs())
	})
	t.Run("approved action with revoked package authorization", func(t *testing.T) {
		h, req := validSetup(t)
		require.NoError(t, h.records.UpdateMobileAppAuthorizationStatus(ctx, "auth-com-example-app", domain.MobileAppAuthorizationRevoked))
		_, err := h.ex.Execute(ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeScopeDenied, platform.Code(err), err)
		require.Empty(t, h.sb.getRunSpecs())
	})
	t.Run("approved action with unavailable capability", func(t *testing.T) {
		h, req := validSetup(t)
		seedMobileCapability(t, h, "android_device", string(domain.CapabilityUnavailable), "device went offline")
		_, err := h.ex.Execute(ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeAndroidDeviceUnavailable, platform.Code(err), err)
		require.Empty(t, h.sb.getRunSpecs())
	})
}

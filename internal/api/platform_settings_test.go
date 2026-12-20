package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
)

func TestCapabilityProbeRoute(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("capability-probe")
	env.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)

	// Provider probe is read-only, persisted and idempotent.
	resp, data := env.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	first := mustJSONBody(t, data)
	require.Equal(t, "rea-1", first["provider_id"])
	require.Equal(t, "available", first["status"])
	probeHash, _ := first["probe_hash"].(string)
	require.True(t, strings.HasPrefix(probeHash, "sha256:"))
	capObj, ok := first["capability"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "rea_provider", capObj["name"])
	require.Equal(t, "available", capObj["status"])
	row, err := env.st.GetCapability(env.ctx, string(platform.CapREAProvider))
	require.NoError(t, err)
	require.Equal(t, domain.CapabilityAvailable, row.Status)
	require.Equal(t, probeHash, row.ProbeHash)
	require.False(t, row.VerifiedAt.IsZero())

	resp, data = env.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	again := mustJSONBody(t, data)
	require.Equal(t, probeHash, again["probe_hash"])
	require.True(t, env.auditHas("capability_probe_completed", "rea_provider"))

	resp, data = env.do(http.MethodPost, "/api/v1/settings/rea/missing/probe", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Canonical capability registry includes honest missing rows.
	resp, data = env.do(http.MethodGet, "/api/v1/settings/capabilities", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	caps := mustJSONBody(t, data)["data"].([]any)
	byName := map[string]map[string]any{}
	for _, raw := range caps {
		obj := raw.(map[string]any)
		byName[obj["name"].(string)] = obj
	}
	require.Equal(t, "available", byName["rea_provider"]["status"])
	require.Equal(t, "unverified", byName["mitm_proxy"]["status"])
	require.NotEmpty(t, byName["mitm_proxy"]["reason"])
	require.Contains(t, byName, "iap_fixture")

	// Capability probe dispatches to the injected read-only prober.
	env.capProber.result = platform.Capability{
		Name: platform.CapMITMProxy, Status: platform.CapabilityAvailable,
		ProbeHash: "sha256:" + strings.Repeat("c", 64), VerifiedAt: env.now, UpdatedAt: env.now,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/settings/capabilities/mitm_proxy/probe", map[string]any{"engagement_id": eng})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	probed := mustJSONBody(t, data)
	require.Equal(t, "available", probed["status"])
	require.Equal(t, 1, env.capProber.calls)
	mitmRow, err := env.st.GetCapability(env.ctx, string(platform.CapMITMProxy))
	require.NoError(t, err)
	require.Equal(t, domain.CapabilityAvailable, mitmRow.Status)

	// Unknown capability and unknown engagement are 404.
	resp, data = env.do(http.MethodPost, "/api/v1/settings/capabilities/not_a_capability/probe", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/settings/capabilities/mitm_proxy/probe", map[string]any{"engagement_id": "missing"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Unavailable provider probe fails closed with typed code and registry status.
	env.seedProvider("bad-1", "bad", domain.REAProviderUnavailable, false)
	resp, data = env.do(http.MethodPost, "/api/v1/settings/rea/bad-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_provider_unavailable", errorCode(t, data))
	row, err = env.st.GetCapability(env.ctx, string(platform.CapREAProvider))
	require.NoError(t, err)
	require.Equal(t, domain.CapabilityUnavailable, row.Status)

	// Probe adapter failures surface as canonical capability_probe_failed.
	env.capProber.err = platform.NewError(platform.CodeCapabilityProbeFailed, "no runtime probe available")
	resp, data = env.do(http.MethodPost, "/api/v1/settings/capabilities/mitm_proxy/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "capability_probe_failed", errorCode(t, data))
}

func TestV4SettingsProvidersAndCommercialAck(t *testing.T) {
	env := newV4TestEnv(t)

	// Defaults expose pins, canonical capabilities and license-gated rows.
	resp, data := env.do(http.MethodGet, "/api/v1/settings/rea", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	initial := mustJSONBody(t, data)
	require.Empty(t, initial["providers"].([]any))
	pins := initial["pins"].(map[string]any)
	require.Equal(t, reaadapter.PinnedREAVersion, pins["rea_version"])
	require.Equal(t, reaadapter.PinnedNodeVersion, pins["node_version"])
	require.Equal(t, reaadapter.PinnedImageRef, pins["image_ref"])
	require.Equal(t, reaadapter.PinnedImageDigest, pins["image_digest"])
	require.Equal(t, reaadapter.PinnedNPMIntegrity, pins["npm_integrity"])
	limits := initial["lab_limits"].(map[string]any)
	require.EqualValues(t, 2, limits["max_concurrent_labs"])
	require.EqualValues(t, 3600, limits["max_lab_seconds"])
	licensed := initial["license_gated"].([]any)
	licensedNames := map[string]map[string]any{}
	for _, raw := range licensed {
		obj := raw.(map[string]any)
		licensedNames[obj["name"].(string)] = obj
	}
	for _, name := range []string{"hopper", "ida", "jeb"} {
		require.Contains(t, licensedNames, name)
		require.Equal(t, "license_gated", licensedNames[name]["status"])
	}

	env.seedProvider("hopper-1", "hopper", domain.REAProviderLicenseGated, true)
	env.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)

	// Unacknowledged commercial provider stays license_gated.
	resp, data = env.do(http.MethodGet, "/api/v1/settings/rea", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := mustJSONBody(t, data)
	providers := obj["providers"].([]any)
	byID := map[string]map[string]any{}
	for _, raw := range providers {
		p := raw.(map[string]any)
		byID[p["id"].(string)] = p
	}
	require.Equal(t, "license_gated", byID["hopper-1"]["status"])
	require.Equal(t, false, byID["hopper-1"]["license_acknowledged"])
	require.Equal(t, "verified", byID["rea-1"]["status"])

	// Acknowledge commercial license and set valid lab limits; no license
	// secret is accepted.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/rea", map[string]any{
		"providers": []map[string]any{{"id": "hopper-1", "acknowledge_license": true}},
		"lab_limits": map[string]any{
			"max_concurrent_labs": 4, "max_lab_seconds": 1200,
			"max_evidence_item_bytes": 1048576, "max_evidence_campaign_bytes": 8388608,
		},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := mustJSONBody(t, data)
	byID = map[string]map[string]any{}
	for _, raw := range updated["providers"].([]any) {
		p := raw.(map[string]any)
		byID[p["id"].(string)] = p
	}
	require.Equal(t, true, byID["hopper-1"]["license_acknowledged"])
	require.Equal(t, "unverified", byID["hopper-1"]["status"])
	require.Contains(t, updated["acknowledged_commercial_providers"].([]any), "hopper-1")
	limits = updated["lab_limits"].(map[string]any)
	require.EqualValues(t, 4, limits["max_concurrent_labs"])
	require.EqualValues(t, 1200, limits["max_lab_seconds"])

	// License upload/key fields are rejected by strict decode and never echoed.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/rea", map[string]any{
		"provider_id": "hopper-1", "license_file": "SECRET_LICENSE_BYTES",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "SECRET_LICENSE_BYTES")

	// Revoking acknowledgment returns the provider to license_gated.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/rea", map[string]any{
		"provider_id": "hopper-1", "acknowledge_license": false,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	byID = map[string]map[string]any{}
	for _, raw := range mustJSONBody(t, data)["providers"].([]any) {
		p := raw.(map[string]any)
		byID[p["id"].(string)] = p
	}
	require.Equal(t, "license_gated", byID["hopper-1"]["status"])

	// Disable/enable toggles provider status without fabricating availability.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/rea", map[string]any{
		"providers": []map[string]any{{"id": "rea-1", "enabled": false}},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stored, err := env.st.GetREAProvider(env.ctx, "rea-1")
	require.NoError(t, err)
	require.Equal(t, domain.REAProviderDisabled, stored.Status)
	resp, data = env.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_provider_unavailable", errorCode(t, data))
	resp, data = env.do(http.MethodPut, "/api/v1/settings/rea", map[string]any{
		"providers": []map[string]any{{"id": "rea-1", "enabled": true}},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stored, err = env.st.GetREAProvider(env.ctx, "rea-1")
	require.NoError(t, err)
	require.Equal(t, domain.REAProviderVerified, stored.Status)
	resp, data = env.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))

	// Invalid limits and unknown provider updates fail closed.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/rea", map[string]any{
		"lab_limits": map[string]any{"max_concurrent_labs": 0},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPut, "/api/v1/settings/rea", map[string]any{
		"providers": []map[string]any{{"id": "missing", "enabled": false}},
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.True(t, env.auditHas("rea_settings_updated", "rea-1"))
}

func TestV4ToolProfilesRoutes(t *testing.T) {
	env := newV4TestEnv(t)
	require.NoError(t, env.st.UpsertToolProfile(env.ctx, domain.ToolProfile{
		Name: "adb_action", TargetKind: domain.AppTargetMobileAndroid, Kind: "manifest",
		ImageRef: "pwnix-android-tools:local", Status: domain.ToolProfileDeclared,
		RequirementsJSON: "{}", CapabilitiesJSON: "[]", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.UpsertToolProfile(env.ctx, domain.ToolProfile{
		Name: "apk_static", TargetKind: domain.AppTargetMobileAndroid, Kind: "manifest",
		ImageRef: "pwnix-tools-rea:local", Status: domain.ToolProfileDeclared,
		RequirementsJSON: "{}", CapabilitiesJSON: "[]", CreatedAt: env.now, UpdatedAt: env.now,
	}))

	resp, data := env.do(http.MethodGet, "/api/v1/settings/tool-profiles", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rows := mustJSONBody(t, data)["data"].([]any)
	byName := map[string]map[string]any{}
	for _, raw := range rows {
		obj := raw.(map[string]any)
		byName[obj["name"].(string)] = obj
	}
	require.Equal(t, "declared", byName["adb_action"]["status"])
	require.Contains(t, byName, "lab-game-iap")
	require.Equal(t, "declared", byName["lab-game-iap"]["status"])

	// Verify transitions declared -> pulling -> verified -> available.
	resp, data = env.do(http.MethodPost, "/api/v1/settings/tool-profiles/adb_action/verify", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	verified := mustJSONBody(t, data)
	require.Equal(t, "available", verified["status"])
	require.Equal(t, "sha256:"+strings.Repeat("b", 64), verified["image_digest"])
	require.Equal(t, 1, env.profVerify.calls)
	stored, err := env.st.GetToolProfile(env.ctx, "adb_action")
	require.NoError(t, err)
	require.Equal(t, domain.ToolProfileAvailable, stored.Status)
	require.True(t, env.auditHas("tool_profile_verified", "adb_action"))

	// Repeated verify on a terminal profile is idempotent.
	resp, data = env.do(http.MethodPost, "/api/v1/settings/tool-profiles/adb_action/verify", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "available", mustJSONBody(t, data)["status"])
	require.Equal(t, 1, env.profVerify.calls)

	// Unknown profile is 404; verifier failure maps canonical code and leaves
	// the profile in declared status.
	resp, data = env.do(http.MethodPost, "/api/v1/settings/tool-profiles/missing/verify", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	env.profVerify.err = platform.NewError(platform.CodeCapabilityProbeFailed, "image pull failed")
	resp, data = env.do(http.MethodPost, "/api/v1/settings/tool-profiles/apk_static/verify", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "capability_probe_failed", errorCode(t, data))
	unchanged, err := env.st.GetToolProfile(env.ctx, "apk_static")
	require.NoError(t, err)
	require.Equal(t, domain.ToolProfileDeclared, unchanged.Status)
}

func TestREAProviderProbeRequiresConfiguredAdapter(t *testing.T) {
	// Nil adapter fails closed even with a verified pinned provider row.
	envNil := newV4TestEnvWithMutate(t, func(d *Deps) { d.REAAdapter = nil })
	envNil.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	resp, data := envNil.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_provider_unavailable", errorCode(t, data))
	row, err := envNil.st.GetCapability(envNil.ctx, string(platform.CapREAProvider))
	require.NoError(t, err)
	require.Equal(t, domain.CapabilityUnavailable, row.Status)

	// Adapter version mismatch fails closed rea_version_unverified.
	envBadVersion := newV4TestEnv(t)
	envBadVersion.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	envBadVersion.reaAdapter.mu.Lock()
	report := validFakeDoctorReport()
	report.Version = "9.9.9"
	envBadVersion.reaAdapter.report = report
	envBadVersion.reaAdapter.mu.Unlock()
	resp, data = envBadVersion.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_version_unverified", errorCode(t, data))
	row, err = envBadVersion.st.GetCapability(envBadVersion.ctx, string(platform.CapREAProvider))
	require.NoError(t, err)
	require.Equal(t, domain.CapabilityUnverified, row.Status)

	// Adapter Node mismatch fails closed rea_node_unsupported.
	envBadNode := newV4TestEnv(t)
	envBadNode.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	envBadNode.reaAdapter.mu.Lock()
	report = validFakeDoctorReport()
	report.NodeVersion = "20.0.0"
	envBadNode.reaAdapter.report = report
	envBadNode.reaAdapter.mu.Unlock()
	resp, data = envBadNode.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_node_unsupported", errorCode(t, data))

	// Adapter provider version mismatch fails closed rea_version_unverified.
	envProviderMismatch := newV4TestEnv(t)
	envProviderMismatch.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	envProviderMismatch.reaAdapter.mu.Lock()
	report = validFakeDoctorReport()
	report.Providers[0].Version = "0.0.1"
	envProviderMismatch.reaAdapter.report = report
	envProviderMismatch.reaAdapter.mu.Unlock()
	resp, data = envProviderMismatch.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_version_unverified", errorCode(t, data))

	// Missing provider in doctor report fails closed rea_provider_unavailable.
	envMissing := newV4TestEnv(t)
	envMissing.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	envMissing.reaAdapter.mu.Lock()
	report = validFakeDoctorReport()
	report.Providers = []reaadapter.ProviderStatus{}
	envMissing.reaAdapter.report = report
	envMissing.reaAdapter.mu.Unlock()
	resp, data = envMissing.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_provider_unavailable", errorCode(t, data))

	// Doctor platform error maps canonical capability_probe_failed.
	envErr := newV4TestEnv(t)
	envErr.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	envErr.reaAdapter.mu.Lock()
	envErr.reaAdapter.err = platform.NewError(platform.CodeCapabilityProbeFailed, "doctor failed")
	envErr.reaAdapter.mu.Unlock()
	resp, data = envErr.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "capability_probe_failed", errorCode(t, data))

	// Fake adapter success returns 202 and persists available capability.
	envOK := newV4TestEnv(t)
	envOK.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	resp, data = envOK.do(http.MethodPost, "/api/v1/settings/rea/rea-1/probe", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, "available", mustJSONBody(t, data)["status"])
	envOK.reaAdapter.mu.Lock()
	require.Equal(t, 1, envOK.reaAdapter.doctorCalls)
	envOK.reaAdapter.mu.Unlock()
}

func TestLazyToolProfilesVerifyAllAndFailureOutcomes(t *testing.T) {
	env := newV4TestEnv(t)
	for _, name := range v4LabProfileNames {
		env.profVerify.mu.Lock()
		env.profVerify.status = domain.ToolProfileAvailable
		env.profVerify.digest = ""
		env.profVerify.reason = ""
		env.profVerify.err = nil
		env.profVerify.mu.Unlock()
		resp, data := env.do(http.MethodPost, "/api/v1/settings/tool-profiles/"+name+"/verify", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, name+": "+string(data))
		obj := mustJSONBody(t, data)
		require.Equal(t, name, obj["name"])
		require.Equal(t, "available", obj["status"])
		require.NotEmpty(t, obj["image_ref"])
		require.Equal(t, "sha256:"+strings.Repeat("b", 64), obj["image_digest"])
		stored, err := env.st.GetToolProfile(env.ctx, name)
		require.NoError(t, err, name)
		require.Equal(t, domain.ToolProfileAvailable, stored.Status, name)
	}

	// Non-available outcomes persist status + reason without requiring or
	// fabricating a digest.
	failureEnv := newV4TestEnv(t)
	cases := []struct {
		name   string
		status domain.ToolProfileStatus
		reason string
	}{
		{v4LabProfileNames[0], domain.ToolProfileUnavailable, "image pull failed on host"},
		{v4LabProfileNames[1], domain.ToolProfileLicenseGated, "commercial license missing"},
		{v4LabProfileNames[2], domain.ToolProfileSkipped, "unsupported host runtime"},
	}
	for _, tc := range cases {
		failureEnv.profVerify.mu.Lock()
		failureEnv.profVerify.status = tc.status
		failureEnv.profVerify.digest = ""
		failureEnv.profVerify.reason = tc.reason
		failureEnv.profVerify.err = nil
		failureEnv.profVerify.mu.Unlock()
		resp, data := failureEnv.do(http.MethodPost, "/api/v1/settings/tool-profiles/"+tc.name+"/verify", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, tc.name+": "+string(data))
		obj := mustJSONBody(t, data)
		require.Equal(t, string(tc.status), obj["status"])
		require.Equal(t, tc.reason, obj["reason"])
		require.Equal(t, "", obj["image_digest"])
		stored, err := failureEnv.st.GetToolProfile(failureEnv.ctx, tc.name)
		require.NoError(t, err)
		require.Equal(t, tc.status, stored.Status)
		require.Equal(t, "", stored.ImageDigest)
		require.Contains(t, stored.RequirementsJSON, tc.reason)
		// The persisted reason is exposed by list too.
		resp, data = failureEnv.do(http.MethodGet, "/api/v1/settings/tool-profiles", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Contains(t, string(data), tc.reason)
	}
}

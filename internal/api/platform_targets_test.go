package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestV4TargetsDevicesAuthorizationsAndMITM(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("platform-targets")
	otherEng := env.seedEngagement("platform-targets-other")
	app := env.seedAppArtifact(eng)

	// Register an authorized device; metadata/notes are redacted in responses.
	resp, data := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/devices", map[string]any{
		"platform": "android", "profile": "lab-android-emulator",
		"adb_serial": "emulator-5554", "authorization_note": "owner authorized device",
		"metadata_json": `{"note":"` + v4TestOperatorSecret + `"}`,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	device := mustJSONBody(t, data)
	deviceID := device["id"].(string)
	require.Equal(t, "operator", device["authorized_by"])
	require.Equal(t, "authorized", device["status"])
	storedDevice, err := env.st.GetMobileDevice(env.ctx, deviceID)
	require.NoError(t, err)
	require.Equal(t, "operator", storedDevice.AuthorizedBy)
	require.Equal(t, eng, storedDevice.EngagementID)

	// Create an app target bound to artifact + device.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "mobile-1", "platform": "android",
		"package_id": "com.example.app", "artifact_id": app.ID, "device_id": deviceID,
		"authorization_note": "owner authorized target",
		"metadata":           map[string]any{"note": v4TestOperatorSecret},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	target := mustJSONBody(t, data)
	targetID := target["id"].(string)
	require.Equal(t, "operator", target["authorized_by"])
	require.Equal(t, "authorized", target["status"])
	require.Equal(t, app.ID, target["artifact_id"])
	require.Equal(t, deviceID, target["device_id"])

	resp, data = env.do(http.MethodGet, "/api/v1/campaigns/"+eng+"/app-targets", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	targets := mustJSONBody(t, data)["data"].([]any)
	require.Len(t, targets, 1)
	require.Equal(t, targetID, targets[0].(map[string]any)["id"])

	// Bind app authorization; SHA-256 is derived server-side from the artifact.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-authorizations", map[string]any{
		"artifact_id": app.ID, "platform": "android", "package_id": "com.example.app",
		"authorization_note": "owner authorized app",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	authz := mustJSONBody(t, data)
	require.Equal(t, app.SHA256, authz["sha256"])
	require.Equal(t, "active", authz["status"])
	require.Equal(t, "operator", authz["authorized_by"])
	require.NotEmpty(t, authz["id"])

	// Mismatched package id fails consistent authorization validation.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-authorizations", map[string]any{
		"artifact_id": app.ID, "platform": "android", "package_id": "com.other.app",
		"authorization_note": "owner authorized app",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "app_artifact_invalid", errorCode(t, data))

	// Validation, unknown IDs and ownership failures.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "no-note", "authorization_note": "",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "device_not_authorized", errorCode(t, data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-targets", map[string]any{
		"target_kind": "toaster", "name": "bad-kind", "authorization_note": "authorized",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "unsupported_target_kind", errorCode(t, data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "missing-artifact", "artifact_id": "missing",
		"authorization_note": "authorized",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "missing-device", "device_id": "missing",
		"authorization_note": "authorized",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, _ = env.do(http.MethodGet, "/api/v1/campaigns/missing/app-targets", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/devices", map[string]any{
		"platform": "android", "authorization_note": "authorized", "unexpected": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// MITM session start/list/stop via the injected lab proxy manager.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/mitm-sessions", map[string]any{
		"target_id": targetID, "app_artifact_id": app.ID, "profile": "lab-mitm",
		"target_url": "https://app.example.test/api", "approval_id": "apr-mitm",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	session := mustJSONBody(t, data)
	sessionID := session["id"].(string)
	require.Equal(t, "mitm_sess_1", sessionID)
	require.Equal(t, "running", session["status"])
	require.Equal(t, targetID, session["target_id"])
	require.Len(t, env.mitm.startCalls, 1)
	require.Equal(t, eng, env.mitm.startCalls[0].EngagementID)
	require.Equal(t, "https://app.example.test/api", env.mitm.startCalls[0].TargetURL)
	require.True(t, env.auditHas("mitm_session_started", sessionID))
	storedSession, err := env.st.GetMITMSession(env.ctx, sessionID)
	require.NoError(t, err)
	require.Equal(t, domain.MITMSessionRunning, storedSession.Status)

	resp, data = env.do(http.MethodGet, "/api/v1/campaigns/"+eng+"/mitm-sessions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	sessions := mustJSONBody(t, data)["data"].([]any)
	require.Len(t, sessions, 1)
	require.Equal(t, sessionID, sessions[0].(map[string]any)["id"])

	// Stop transitions running -> stopping -> stopped and is idempotent.
	resp, data = env.do(http.MethodPost, "/api/v1/mitm-sessions/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stopped := mustJSONBody(t, data)
	require.Equal(t, "stopped", stopped["status"])
	require.Len(t, env.mitm.stopCalls, 1)
	require.Equal(t, eng+":"+sessionID, env.mitm.stopCalls[0])
	require.True(t, env.auditHas("mitm_session_stopped", sessionID))
	resp, data = env.do(http.MethodPost, "/api/v1/mitm-sessions/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "stopped", mustJSONBody(t, data)["status"])
	require.Len(t, env.mitm.stopCalls, 1)

	// Unknown/foreign IDs, unavailable proxy and strict decode.
	resp, _ = env.do(http.MethodPost, "/api/v1/mitm-sessions/missing/stop", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/mitm-sessions", map[string]any{
		"target_id": "missing-target", "profile": "lab-mitm",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	env.mitm.mu.Lock()
	env.mitm.nextID = "mitm_sess_disabled"
	env.mitm.enabled = false
	env.mitm.mu.Unlock()
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/mitm-sessions", map[string]any{
		"target_id": targetID, "profile": "lab-mitm",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "mitm_proxy_unavailable", errorCode(t, data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/mitm-sessions", map[string]any{"unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, _ = env.do(http.MethodGet, "/api/v1/campaigns/missing/mitm-sessions", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Foreign engagement target/artifact rejected.
	otherTarget := domain.PlatformTarget{
		ID: "target-other-mitm", EngagementID: otherEng, TargetKind: domain.AppTargetMobileAndroid,
		Name: "other-mitm", Platform: "android", AuthorizationNote: "authorized",
		AuthorizedBy: "operator", Status: domain.PlatformTargetAuthorized,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreatePlatformTarget(env.ctx, otherTarget))
	env.mitm.mu.Lock()
	env.mitm.enabled = true
	env.mitm.mu.Unlock()
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/mitm-sessions", map[string]any{
		"target_id": otherTarget.ID, "profile": "lab-mitm",
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "scope_denied", errorCode(t, data))
	_ = json.Valid(data)
}

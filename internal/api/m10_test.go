package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func seedM10Engagement(t *testing.T, st interface {
	CreateEngagement(context.Context, domain.Engagement) error
}) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: "eng-m10", Name: "M10 API", Client: "Assigned", ContractRef: "C-API", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-2 * time.Hour), ValidTo: now.Add(2 * time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func TestPlatformTargetAPI(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	seedM10Engagement(t, st)
	// Auth required.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/eng-m10/platform-targets", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/platform/capabilities", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/platform/capabilities", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "assigned_sandbox")
	require.Contains(t, string(data), "kubernetes")

	// Create a vault credential via the existing U1 route (no parallel route).
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/credentials", token, map[string]any{
		"kind": "api_token", "secret": "super-secret-token-value", "principal": "operator",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	credObj := decodeObject(t, data)
	credID, _ := credObj["id"].(string)
	require.NotEmpty(t, credID)
	require.NotContains(t, string(data), "super-secret-token-value")

	// Invalid target mode/platform rejected; target create without credential rejected.
	body := map[string]any{
		"platform": "identity", "provider_kind": "entra", "tenant_id": "tenant-1",
		"endpoint": "https://login.assigned.example", "allowed_hosts": []string{"login.assigned.example"},
		"assigned_by": "operator", "authorization_note": "assigned", "credential_id": credID,
	}
	bad := map[string]any{}
	for k, v := range body {
		bad[k] = v
	}
	bad["credential_id"] = "cred-other"
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/platform-targets", token, bad)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/platform-targets", token, body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	target := decodeObject(t, data)
	targetID, _ := target["id"].(string)
	require.NotEmpty(t, targetID)
	require.NotContains(t, string(data), "super-secret-token-value")
	require.Equal(t, "assigned_sandbox", target["target_mode"])

	// Duplicate active target for same platform conflicts.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/platform-targets", token, body)
	require.NotEqual(t, http.StatusCreated, resp.StatusCode, string(data))

	// Status transition active -> disabled -> revoked; no reactivation.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/platform-targets/"+targetID+"/status", token, map[string]any{"status": "disabled"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/platform-targets/"+targetID+"/status", token, map[string]any{"status": "revoked"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/platform-targets/"+targetID+"/status", token, map[string]any{"status": "active"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/eng-m10/platform-targets", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), targetID)
}

func TestMobileAuthorizationAPI(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	seedM10Engagement(t, st)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/mobile/devices", token, map[string]any{
		"platform": "android", "device_kind": "physical", "endpoint": "10.0.0.5:5555",
		"adb_serial": "SERIAL-1", "authorized_by": "operator", "authorization_note": "assigned device",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	dev := decodeObject(t, data)
	devID, _ := dev["id"].(string)
	require.NotEmpty(t, devID)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/eng-m10/mobile/devices", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), devID)

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/mobile/devices/"+devID+"/revoke", token, map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "revoked")

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/mobile/devices", token, map[string]any{
		"platform": "android", "device_kind": "lab", "endpoint": "usb://x", "adb_serial": "S2",
		"authorized_by": "operator", "authorization_note": "invalid",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/eng-m10/mobile/apps", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
}

func TestK8sBootstrapAPI(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	seedM10Engagement(t, st)
	// Empty Deps.K8sKubeconfigPath fails closed with kubeconfig_not_configured.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/k8s/bootstrap", token, map[string]any{"target_id": "tgt-1"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "kubeconfig_not_configured", errorCode(t, data))
	// Auth required.
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/eng-m10/k8s/bootstrap", "", map[string]any{"target_id": "tgt-1"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestM10NoParallelCredentialRoute(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	seedM10Engagement(t, st)
	for _, path := range []string{
		"/api/v1/engagements/eng-m10/platform-credentials",
		"/api/v1/engagements/eng-m10/k8s/credentials",
	} {
		resp, _ := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path)
	}
	// Existing U1 vault credential route remains available.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/eng-m10/credentials", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
}

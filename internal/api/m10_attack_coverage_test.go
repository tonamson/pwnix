package api

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM10AttackCoveragePlatformAPI(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	for _, path := range []string{
		"/api/v1/attack-coverage/platform?matrix=enterprise",
		"/api/v1/attack-coverage/platform/navigator?matrix=mobile",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, path+": "+string(data))
	}
	// Unsupported matrix is rejected before snapshot access.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/platform?matrix=ics", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/platform/navigator?matrix=", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Without the generated attack_v20.json snapshot the endpoint fails
	// closed with attack_snapshot_missing (never fabricated data).
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/platform?matrix=enterprise", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Contains(t, string(data), "attack_snapshot_missing")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/platform/navigator?matrix=mobile", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Contains(t, string(data), "attack_snapshot_missing")
}

func TestAttackCoverageM9RoutesPreserved(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/techniques", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "T1562")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/reports?run_id=r1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/reports/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/reports/missing/navigator", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/attack-coverage/validate", token, map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

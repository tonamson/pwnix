package api

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM9AttackCoverageAPI(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	// All new routes require auth.
	for _, path := range []string{
		"/api/v1/attack-coverage/techniques",
		"/api/v1/attack-coverage/reports?run_id=r1",
		"/api/v1/collection/artifacts?run_id=r1",
		"/api/v1/exfil/staged?run_id=r1",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, path+": "+string(data))
	}
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/attack-coverage/validate", "", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/techniques", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "T1562")

	// Missing run_id is rejected.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/reports", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/collection/artifacts", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/exfil/staged", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Valid empty run metadata lists.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/collection/artifacts?run_id=r1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/exfil/staged?run_id=r1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/reports?run_id=r1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Validate route validates fields before enqueuer availability.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/attack-coverage/validate", token, map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/attack-coverage/validate", token, map[string]any{
		"engagement_id": "eng-1", "run_id": "r1", "target_id": "tgt-1",
		"technique_ids": []string{"T1059.001"}, "sources": []string{"syslog"},
	})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))

	// Missing report/navigator artifacts 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/reports/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/attack-coverage/reports/missing/navigator", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

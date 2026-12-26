package api

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM9SecurityAPIRoutes(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	// New M9 metadata/enqueue routes are authenticated and never accept raw secrets.
	authCases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/attack-coverage/techniques"},
		{http.MethodGet, "/api/v1/attack-coverage/reports?run_id=r1"},
		{http.MethodGet, "/api/v1/attack-coverage/reports/missing"},
		{http.MethodGet, "/api/v1/attack-coverage/reports/missing/navigator"},
		{http.MethodPost, "/api/v1/attack-coverage/validate"},
		{http.MethodGet, "/api/v1/collection/artifacts?run_id=r1"},
		{http.MethodGet, "/api/v1/exfil/staged?run_id=r1"},
	}
	for _, tc := range authCases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
	}
	// Oversized/secret-bearing payloads are rejected or ignored, never echoed.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/attack-coverage/validate", token, map[string]any{
		"engagement_id": "eng-1", "run_id": "r1", "target_id": "tgt-1",
		"technique_ids": []string{"T1059.001"}, "sources": []string{"syslog"},
		"secret": "m9-sentinel-secret",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "m9-sentinel-secret")
}

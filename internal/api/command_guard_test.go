package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommandGuardRequiresAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/command-guard", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
}

func TestCommandGuardReturnsPolicy(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/command-guard", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	var body struct {
		Destructive []map[string]string `json:"destructive"`
		Opaque      []map[string]string `json:"opaque"`
		Persistence []map[string]string `json:"persistence"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	require.NotEmpty(t, body.Destructive, "destructive list must not be empty")
	require.NotEmpty(t, body.Opaque)
	require.NotEmpty(t, body.Persistence)

	// Sanity: shape matches CommandGuardEntry.
	first := body.Destructive[0]
	for _, k := range []string{"pattern", "category", "risk", "description", "source"} {
		_, ok := first[k]
		require.True(t, ok, "destructive entry missing %q", k)
	}
	require.Equal(t, "hard_block", first["risk"])
}

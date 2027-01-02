package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/toolcatalog"
)

const guardPath = "/api/v1/settings/command-guard"

func TestCommandGuardRequiresAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	for _, c := range [][2]string{{http.MethodGet, ""}, {http.MethodPost, ""}, {http.MethodPut, "/x"}, {http.MethodDelete, "/x"}} {
		resp, data := doJSON(t, c[0], ts.URL+guardPath+c[1], "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	}
}

func TestCommandGuardCRUD(t *testing.T) {
	t.Cleanup(func() { toolcatalog.SetRules(toolcatalog.SeedRules()) })
	ts, _, token, _ := newM2Env(t)
	rule := map[string]any{"kind": "command", "pattern": "nukectl", "category": "destructive", "scope": "local", "description": "d", "enabled": true}

	resp, data := doJSON(t, http.MethodPost, ts.URL+guardPath, token, rule)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	var created toolcatalog.Rule
	require.NoError(t, json.Unmarshal(data, &created))
	require.Equal(t, "destructive", toolcatalog.ClassifyCommand("nukectl"))

	resp, data = doJSON(t, http.MethodGet, ts.URL+guardPath, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Rules  []toolcatalog.Rule  `json:"rules"`
		Locked []map[string]string `json:"locked"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	require.Contains(t, body.Rules, created)
	require.NotEmpty(t, body.Locked)

	rule["enabled"] = false
	resp, data = doJSON(t, http.MethodPut, ts.URL+guardPath+"/"+created.ID, token, rule)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "remote_exec", toolcatalog.ClassifyCommand("nukectl"))

	rule["enabled"] = true
	resp, data = doJSON(t, http.MethodPut, ts.URL+guardPath+"/"+created.ID, token, rule)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodDelete, ts.URL+guardPath+"/"+created.ID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	require.Equal(t, "remote_exec", toolcatalog.ClassifyCommand("nukectl"))

	resp, data = doJSON(t, http.MethodDelete, ts.URL+guardPath+"/"+created.ID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	rule["pattern"] = " "
	resp, data = doJSON(t, http.MethodPost, ts.URL+guardPath, token, rule)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

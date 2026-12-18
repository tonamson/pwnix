package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRateLimitRoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/rate-limits"},
		{http.MethodPut, "/api/v1/settings/rate-limits"},
		{http.MethodGet, "/api/v1/settings/rate-limits/rules"},
		{http.MethodPost, "/api/v1/settings/rate-limits/rules"},
		{http.MethodPut, "/api/v1/settings/rate-limits/rules/some-id"},
		{http.MethodDelete, "/api/v1/settings/rate-limits/rules/some-id"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestRateLimitSettingsGetAndUpdate(t *testing.T) {
	ts, _, token, _ := newM2Env(t)

	// Seeded defaults.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	settings := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"default_requests_per_minute", "default_burst", "default_max_concurrent",
		"default_dns_queries_per_minute", "default_max_requests_per_run_per_domain",
		"default_l3_packets_per_second", "default_l3_packet_burst",
		"default_l3_connections_per_minute", "default_l3_connection_burst",
		"default_l3_max_concurrent", "default_l3_dns_queries_per_minute",
		"default_l3_dns_burst",
		"updated_at", "updated_by",
	}, mapKeys(settings))
	require.Equal(t, float64(5), settings["default_requests_per_minute"])
	require.Equal(t, float64(2), settings["default_burst"])
	require.Equal(t, float64(1), settings["default_max_concurrent"])
	require.Equal(t, float64(5), settings["default_dns_queries_per_minute"])
	require.Equal(t, float64(0), settings["default_max_requests_per_run_per_domain"])
	require.Equal(t, "system", settings["updated_by"])

	// Validation.
	valid := map[string]any{
		"default_requests_per_minute":             10,
		"default_burst":                           3,
		"default_max_concurrent":                  2,
		"default_dns_queries_per_minute":          7,
		"default_max_requests_per_run_per_domain": 25,
	}
	badCases := []map[string]any{
		{"default_requests_per_minute": 0, "default_burst": 1, "default_max_concurrent": 1},
		{"default_requests_per_minute": 1, "default_burst": 0, "default_max_concurrent": 1},
		{"default_requests_per_minute": 1, "default_burst": 1, "default_max_concurrent": 0},
		{"default_requests_per_minute": 1, "default_burst": 1, "default_max_concurrent": 1, "default_dns_queries_per_minute": -1},
		{"default_requests_per_minute": 1, "default_burst": 1, "default_max_concurrent": 1, "default_max_requests_per_run_per_domain": -1},
		{"default_requests_per_minute": 1, "default_burst": 1, "default_max_concurrent": 1, "extra": 1},
	}
	for _, body := range badCases {
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data), "body: %v", body)
	}

	// Update.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, valid)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, float64(10), updated["default_requests_per_minute"])
	require.Equal(t, float64(3), updated["default_burst"])
	require.Equal(t, float64(2), updated["default_max_concurrent"])
	require.Equal(t, float64(7), updated["default_dns_queries_per_minute"])
	require.Equal(t, float64(25), updated["default_max_requests_per_run_per_domain"])
	require.Equal(t, "operator", updated["updated_by"])
	_, err := time.Parse(time.RFC3339, updated["updated_at"].(string))
	require.NoError(t, err)

	// GET reflects update.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	persisted := decodeObject(t, data)
	require.Equal(t, float64(10), persisted["default_requests_per_minute"])
	require.Equal(t, float64(25), persisted["default_max_requests_per_run_per_domain"])
	require.Equal(t, "operator", persisted["updated_by"])

	// Zero per-run-per-domain is allowed (unlimited).
	zeroRun := map[string]any{
		"default_requests_per_minute":             5,
		"default_burst":                           2,
		"default_max_concurrent":                  1,
		"default_dns_queries_per_minute":          0,
		"default_max_requests_per_run_per_domain": 0,
	}
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, zeroRun)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, float64(0), decodeObject(t, data)["default_max_requests_per_run_per_domain"])
}

func TestRateLimitRulesCRUD(t *testing.T) {
	ts, _, token, _ := newM2Env(t)

	// Empty list.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/rules", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.NotNil(t, list.Data)
	require.Empty(t, list.Data)

	// Validation.
	valid := map[string]any{
		"pattern":                         " Example.COM ",
		"requests_per_minute":             30,
		"burst":                           5,
		"max_concurrent":                  2,
		"dns_queries_per_minute":          12,
		"max_requests_per_run_per_domain": 100,
		"note":                            "  lab target ",
	}
	badCases := []map[string]any{
		{"pattern": "", "requests_per_minute": 1, "burst": 1, "max_concurrent": 1},
		{"pattern": "   ", "requests_per_minute": 1, "burst": 1, "max_concurrent": 1},
		{"pattern": "a b", "requests_per_minute": 1, "burst": 1, "max_concurrent": 1},
		{"pattern": "example.com", "requests_per_minute": 0, "burst": 1, "max_concurrent": 1},
		{"pattern": "example.com", "requests_per_minute": 1, "burst": 0, "max_concurrent": 1},
		{"pattern": "example.com", "requests_per_minute": 1, "burst": 1, "max_concurrent": 0},
		{"pattern": "example.com", "requests_per_minute": 1, "burst": 1, "max_concurrent": 1, "dns_queries_per_minute": -1},
		{"pattern": "example.com", "requests_per_minute": 1, "burst": 1, "max_concurrent": 1, "max_requests_per_run_per_domain": -1},
		{"pattern": "example.com", "requests_per_minute": 1, "burst": 1, "max_concurrent": 1, "unknown": true},
	}
	for _, body := range badCases {
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/rate-limits/rules", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data), "body: %v", body)
	}

	// Create with omitted enabled -> default true, lowercase normalized pattern.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/rate-limits/rules", token, valid)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	rule := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"id", "pattern", "requests_per_minute", "burst", "max_concurrent",
		"dns_queries_per_minute", "max_requests_per_run_per_domain",
		"enabled", "note", "updated_at",
	}, mapKeys(rule))
	require.Equal(t, "example.com", rule["pattern"])
	require.Equal(t, float64(30), rule["requests_per_minute"])
	require.Equal(t, float64(5), rule["burst"])
	require.Equal(t, float64(2), rule["max_concurrent"])
	require.Equal(t, float64(12), rule["dns_queries_per_minute"])
	require.Equal(t, float64(100), rule["max_requests_per_run_per_domain"])
	require.Equal(t, true, rule["enabled"])
	require.Equal(t, "lab target", rule["note"])
	_, err := time.Parse(time.RFC3339, rule["updated_at"].(string))
	require.NoError(t, err)
	ruleID := rule["id"].(string)

	// Duplicate pattern (difference only in case/whitespace) -> 409.
	dup := map[string]any{
		"pattern": "EXAMPLE.com", "requests_per_minute": 10, "burst": 2, "max_concurrent": 1,
	}
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/rate-limits/rules", token, dup)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))

	// Create second rule explicitly disabled.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/rate-limits/rules", token, map[string]any{
		"pattern": "*.example.com", "requests_per_minute": 10, "burst": 2, "max_concurrent": 1, "enabled": false,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	second := decodeObject(t, data)
	require.Equal(t, false, second["enabled"])
	secondID := second["id"].(string)

	// List returns both.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/rules", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)

	// Update first rule.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits/rules/"+ruleID, token, map[string]any{
		"pattern": "api.example.com", "requests_per_minute": 60, "burst": 10,
		"max_concurrent": 3, "dns_queries_per_minute": 20,
		"max_requests_per_run_per_domain": 500, "enabled": false, "note": "updated",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, ruleID, updated["id"])
	require.Equal(t, "api.example.com", updated["pattern"])
	require.Equal(t, float64(60), updated["requests_per_minute"])
	require.Equal(t, float64(10), updated["burst"])
	require.Equal(t, float64(3), updated["max_concurrent"])
	require.Equal(t, float64(20), updated["dns_queries_per_minute"])
	require.Equal(t, float64(500), updated["max_requests_per_run_per_domain"])
	require.Equal(t, false, updated["enabled"])
	require.Equal(t, "updated", updated["note"])

	// Updating to a duplicate pattern -> 409.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits/rules/"+ruleID, token, map[string]any{
		"pattern": "*.example.com", "requests_per_minute": 10, "burst": 2, "max_concurrent": 1,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))

	// Update validation and missing rule.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits/rules/"+ruleID, token, map[string]any{
		"pattern": "", "requests_per_minute": 10, "burst": 2, "max_concurrent": 1,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits/rules/missing", token, map[string]any{
		"pattern": "missing.example.com", "requests_per_minute": 10, "burst": 2, "max_concurrent": 1,
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Delete both, then deleting again -> 404.
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/rate-limits/rules/"+ruleID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/rate-limits/rules/"+secondID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/rate-limits/rules/"+ruleID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/rules", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Empty(t, list.Data)
}

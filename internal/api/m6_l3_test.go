package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

var l3RateLimitResponseKeys = []string{
	"default_requests_per_minute", "default_burst", "default_max_concurrent",
	"default_dns_queries_per_minute", "default_max_requests_per_run_per_domain",
	"updated_at", "updated_by",
	"default_l3_packets_per_second", "default_l3_packet_burst",
	"default_l3_connections_per_minute", "default_l3_connection_burst",
	"default_l3_max_concurrent", "default_l3_dns_queries_per_minute",
	"default_l3_dns_burst",
}

var l3PolicyResponseKeys = []string{
	"engagement_id", "approval_mode", "passive_sources_enabled", "allowed_packs_tools",
	"max_rate_per_min", "auto_web_research", "auto_approve_low_risk", "auto_approve_http_fetch", "cve_watch_enabled", "default_budget_tokens",
	"updated_at",
	"l3_gateway_enabled", "l3_max_packets_per_second", "l3_max_packet_burst",
	"l3_max_connections_per_minute", "l3_max_connection_burst", "l3_max_concurrent",
	"l3_dns_queries_per_minute", "l3_dns_burst",
	"cloud_enabled", "phase3_enabled", "lab_profiles",
	"per_role_budget_tokens",
	"campaign_rules_json", "caps_json", "step_up_classes_json", "allowed_capabilities_json",
}

var l3CapsKeys = []string{
	"packets_per_second", "packet_burst", "connections_per_minute",
	"connection_burst", "max_concurrent", "dns_queries_per_minute", "dns_burst",
}

func validL3RateLimitBody() map[string]any {
	return map[string]any{
		"default_requests_per_minute":             10,
		"default_burst":                           3,
		"default_max_concurrent":                  2,
		"default_dns_queries_per_minute":          7,
		"default_max_requests_per_run_per_domain": 25,
		"default_l3_packets_per_second":           250,
		"default_l3_packet_burst":                 500,
		"default_l3_connections_per_minute":       120,
		"default_l3_connection_burst":             20,
		"default_l3_max_concurrent":               4,
		"default_l3_dns_queries_per_minute":       90,
		"default_l3_dns_burst":                    15,
	}
}

func validL3PolicyBody() map[string]any {
	return map[string]any{
		"approval_mode":                 "strict",
		"passive_sources_enabled":       []string{"crt.sh"},
		"allowed_packs_tools":           []string{"http_fetch"},
		"max_rate_per_min":              12,
		"auto_web_research":             true,
		"cve_watch_enabled":             true,
		"default_budget_tokens":         5000,
		"l3_gateway_enabled":            true,
		"l3_max_packets_per_second":     50,
		"l3_max_packet_burst":           100,
		"l3_max_connections_per_minute": 30,
		"l3_max_connection_burst":       5,
		"l3_max_concurrent":             1,
		"l3_dns_queries_per_minute":     30,
		"l3_dns_burst":                  5,
	}
}

func cloneBody(t *testing.T, in map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func TestL3RoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/rate-limits"},
		{http.MethodPut, "/api/v1/settings/rate-limits"},
		{http.MethodGet, "/api/v1/settings/rate-limits/effective-l3?engagement_id=some-id"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestL3RateLimitSettingsFieldsValidationAndAudit(t *testing.T) {
	ts, st, token, _ := newM2Env(t)

	// Defaults include the seven L3 fields.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	settings := decodeObject(t, data)
	require.ElementsMatch(t, l3RateLimitResponseKeys, mapKeys(settings))
	require.Equal(t, float64(100), settings["default_l3_packets_per_second"])
	require.Equal(t, float64(200), settings["default_l3_packet_burst"])
	require.Equal(t, float64(60), settings["default_l3_connections_per_minute"])
	require.Equal(t, float64(10), settings["default_l3_connection_burst"])
	require.Equal(t, float64(2), settings["default_l3_max_concurrent"])
	require.Equal(t, float64(60), settings["default_l3_dns_queries_per_minute"])
	require.Equal(t, float64(10), settings["default_l3_dns_burst"])

	// Valid update persists all fields and preserves old fields.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, validL3RateLimitBody())
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, float64(250), updated["default_l3_packets_per_second"])
	require.Equal(t, float64(500), updated["default_l3_packet_burst"])
	require.Equal(t, float64(120), updated["default_l3_connections_per_minute"])
	require.Equal(t, float64(20), updated["default_l3_connection_burst"])
	require.Equal(t, float64(4), updated["default_l3_max_concurrent"])
	require.Equal(t, float64(90), updated["default_l3_dns_queries_per_minute"])
	require.Equal(t, float64(15), updated["default_l3_dns_burst"])
	require.Equal(t, "operator", updated["updated_by"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	persisted := decodeObject(t, data)
	require.Equal(t, float64(250), persisted["default_l3_packets_per_second"])
	require.Equal(t, float64(15), persisted["default_l3_dns_burst"])

	// Invalid L3 values (zero, negative, out of range, overflow) -> 400.
	badCases := []struct {
		field string
		value any
	}{
		{"default_l3_packets_per_second", 0},
		{"default_l3_packets_per_second", -1},
		{"default_l3_packets_per_second", 100001},
		{"default_l3_packet_burst", 0},
		{"default_l3_packet_burst", 100001},
		{"default_l3_connections_per_minute", 0},
		{"default_l3_connections_per_minute", 10001},
		{"default_l3_connection_burst", 0},
		{"default_l3_connection_burst", 10001},
		{"default_l3_max_concurrent", 0},
		{"default_l3_max_concurrent", 257},
		{"default_l3_dns_queries_per_minute", 0},
		{"default_l3_dns_queries_per_minute", 10001},
		{"default_l3_dns_burst", 0},
		{"default_l3_dns_burst", 10001},
		{"default_l3_dns_burst", 1e30},
	}
	for _, tc := range badCases {
		body := validL3RateLimitBody()
		body[tc.field] = tc.value
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "field %s value %v: %s", tc.field, tc.value, string(data))
	}

	// Legacy body omitting L3 fields preserves the stored L3 values.
	legacy := map[string]any{
		"default_requests_per_minute":             6,
		"default_burst":                           2,
		"default_max_concurrent":                  1,
		"default_dns_queries_per_minute":          5,
		"default_max_requests_per_run_per_domain": 0,
	}
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, legacy)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	preserved := decodeObject(t, data)
	require.Equal(t, float64(6), preserved["default_requests_per_minute"])
	require.Equal(t, float64(250), preserved["default_l3_packets_per_second"])
	require.Equal(t, float64(15), preserved["default_l3_dns_burst"])

	events := eventsByKind(allEvents(t, st), "rate_limit_settings_updated")
	require.NotEmpty(t, events)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, events[0].ActorType, "operator")
	require.Equal(t, float64(250), payload["default_l3_packets_per_second"])
	require.Equal(t, float64(500), payload["default_l3_packet_burst"])
	require.Equal(t, float64(15), payload["default_l3_dns_burst"])
}

func TestL3EngagementPolicyOverridesValidationAudit(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "L3 policy target"})

	// Default policy has gateway disabled and zero (inherit) overrides.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	policy := decodeObject(t, data)
	require.ElementsMatch(t, l3PolicyResponseKeys, mapKeys(policy))
	require.Equal(t, false, policy["l3_gateway_enabled"])
	for _, field := range []string{
		"l3_max_packets_per_second", "l3_max_packet_burst",
		"l3_max_connections_per_minute", "l3_max_connection_burst",
		"l3_max_concurrent", "l3_dns_queries_per_minute", "l3_dns_burst",
	} {
		require.Equal(t, float64(0), policy[field], field)
	}

	// Negative overrides rejected.
	for _, field := range []string{
		"l3_max_packets_per_second", "l3_max_packet_burst",
		"l3_max_connections_per_minute", "l3_max_connection_burst",
		"l3_max_concurrent", "l3_dns_queries_per_minute", "l3_dns_burst",
	} {
		body := validL3PolicyBody()
		body[field] = -1
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "field %s: %s", field, string(data))
	}

	// Positive overrides above the current global defaults rejected (defaults
	// 100/200/60/10/2/60/10).
	aboveGlobal := []struct {
		field string
		value int
	}{
		{"l3_max_packets_per_second", 101},
		{"l3_max_packet_burst", 201},
		{"l3_max_connections_per_minute", 61},
		{"l3_max_connection_burst", 11},
		{"l3_max_concurrent", 3},
		{"l3_dns_queries_per_minute", 61},
		{"l3_dns_burst", 11},
	}
	for _, tc := range aboveGlobal {
		body := validL3PolicyBody()
		body[tc.field] = tc.value
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "field %s value %d: %s", tc.field, tc.value, string(data))
	}

	// Positive overrides equal to global defaults are allowed.
	equalBody := validL3PolicyBody()
	equalBody["l3_max_packets_per_second"] = 100
	equalBody["l3_max_packet_burst"] = 200
	equalBody["l3_max_connections_per_minute"] = 60
	equalBody["l3_max_connection_burst"] = 10
	equalBody["l3_max_concurrent"] = 2
	equalBody["l3_dns_queries_per_minute"] = 60
	equalBody["l3_dns_burst"] = 10
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, equalBody)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Valid lower overrides and gateway toggle persist with old fields intact.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, validL3PolicyBody())
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, true, updated["l3_gateway_enabled"])
	require.Equal(t, float64(50), updated["l3_max_packets_per_second"])
	require.Equal(t, float64(100), updated["l3_max_packet_burst"])
	require.Equal(t, float64(30), updated["l3_max_connections_per_minute"])
	require.Equal(t, float64(5), updated["l3_max_connection_burst"])
	require.Equal(t, float64(1), updated["l3_max_concurrent"])
	require.Equal(t, float64(30), updated["l3_dns_queries_per_minute"])
	require.Equal(t, float64(5), updated["l3_dns_burst"])
	require.Equal(t, "strict", updated["approval_mode"])
	require.Equal(t, []any{"crt.sh"}, updated["passive_sources_enabled"])
	require.Equal(t, []any{"http_fetch"}, updated["allowed_packs_tools"])
	require.Equal(t, float64(12), updated["max_rate_per_min"])
	require.Equal(t, true, updated["auto_web_research"])
	require.Equal(t, true, updated["cve_watch_enabled"])
	require.Equal(t, float64(5000), updated["default_budget_tokens"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	persisted := decodeObject(t, data)
	require.Equal(t, true, persisted["l3_gateway_enabled"])
	require.Equal(t, float64(50), persisted["l3_max_packets_per_second"])

	events := eventsByKind(allEvents(t, st), "engagement_policy_updated")
	require.GreaterOrEqual(t, len(events), 2)
	latest := events[len(events)-1]
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(latest.PayloadJSON), &payload))
	require.Equal(t, "operator", latest.ActorType)
	require.Equal(t, engID, payload["engagement_id"])
	require.Equal(t, true, payload["l3_gateway_enabled"])
	require.Equal(t, float64(50), payload["l3_max_packets_per_second"])
	require.Equal(t, float64(5), payload["l3_max_connection_burst"])

	// Lowering global defaults makes the previously stored positive override
	// exceed the new global default, so a policy save with it is rejected.
	lowered := validL3RateLimitBody()
	lowered["default_l3_packets_per_second"] = 30
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, lowered)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, validL3PolicyBody())
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

func TestL3EffectiveRateEndpoint(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "Effective L3"})

	// Missing/blank engagement_id -> 400.
	for _, query := range []string{"", "?engagement_id=", "?engagement_id=%20"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/effective-l3"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}

	// Unknown engagement -> 404.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/effective-l3?engagement_id=missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Defaults: overrides are zero (inherit) and effective equals global.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/effective-l3?engagement_id="+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	effective := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"engagement_id", "l3_gateway_enabled", "effective", "global", "override", "source", "clamped",
	}, mapKeys(effective))
	require.Equal(t, engID, effective["engagement_id"])
	require.Equal(t, false, effective["l3_gateway_enabled"])
	require.Equal(t, false, effective["clamped"])
	globalCaps, ok := effective["global"].(map[string]any)
	require.True(t, ok)
	require.ElementsMatch(t, l3CapsKeys, mapKeys(globalCaps))
	require.Equal(t, float64(100), globalCaps["packets_per_second"])
	require.Equal(t, float64(200), globalCaps["packet_burst"])
	require.Equal(t, float64(60), globalCaps["connections_per_minute"])
	require.Equal(t, float64(10), globalCaps["connection_burst"])
	require.Equal(t, float64(2), globalCaps["max_concurrent"])
	require.Equal(t, float64(60), globalCaps["dns_queries_per_minute"])
	require.Equal(t, float64(10), globalCaps["dns_burst"])
	overrideCaps, ok := effective["override"].(map[string]any)
	require.True(t, ok)
	require.ElementsMatch(t, l3CapsKeys, mapKeys(overrideCaps))
	for _, key := range l3CapsKeys {
		require.Equal(t, float64(0), overrideCaps[key], key)
		require.Equal(t, globalCaps[key], effective["effective"].(map[string]any)[key], key)
		require.Equal(t, "global", effective["source"].(map[string]any)[key], key)
	}

	// Set engagement overrides within global and enable gateway.
	policyBody := validL3PolicyBody()
	policyBody["l3_max_packets_per_second"] = 40
	policyBody["l3_max_packet_burst"] = 0
	policyBody["l3_max_connections_per_minute"] = 20
	policyBody["l3_max_connection_burst"] = 0
	policyBody["l3_max_concurrent"] = 0
	policyBody["l3_dns_queries_per_minute"] = 30
	policyBody["l3_dns_burst"] = 0
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, policyBody)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/effective-l3?engagement_id="+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	effective = decodeObject(t, data)
	require.Equal(t, true, effective["l3_gateway_enabled"])
	require.Equal(t, false, effective["clamped"])
	eff := effective["effective"].(map[string]any)
	require.Equal(t, float64(40), eff["packets_per_second"])
	require.Equal(t, float64(200), eff["packet_burst"])
	require.Equal(t, float64(20), eff["connections_per_minute"])
	require.Equal(t, float64(10), eff["connection_burst"])
	require.Equal(t, float64(2), eff["max_concurrent"])
	require.Equal(t, float64(30), eff["dns_queries_per_minute"])
	require.Equal(t, float64(10), eff["dns_burst"])
	src := effective["source"].(map[string]any)
	require.Equal(t, "override", src["packets_per_second"])
	require.Equal(t, "global", src["packet_burst"])
	require.Equal(t, "override", src["connections_per_minute"])
	require.Equal(t, "global", src["connection_burst"])
	require.Equal(t, "global", src["max_concurrent"])
	require.Equal(t, "override", src["dns_queries_per_minute"])
	require.Equal(t, "global", src["dns_burst"])
	overrideCaps = effective["override"].(map[string]any)
	require.Equal(t, float64(40), overrideCaps["packets_per_second"])
	require.Equal(t, float64(0), overrideCaps["packet_burst"])

	// Lower global defaults so stored overrides now clamp (never widen and
	// never exceed the lowered global caps).
	lowered := validL3RateLimitBody()
	lowered["default_l3_packets_per_second"] = 30
	lowered["default_l3_packet_burst"] = 150
	lowered["default_l3_connections_per_minute"] = 15
	lowered["default_l3_connection_burst"] = 8
	lowered["default_l3_max_concurrent"] = 1
	lowered["default_l3_dns_queries_per_minute"] = 20
	lowered["default_l3_dns_burst"] = 7
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, lowered)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/effective-l3?engagement_id="+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	effective = decodeObject(t, data)
	require.Equal(t, true, effective["clamped"])
	eff = effective["effective"].(map[string]any)
	require.Equal(t, float64(30), eff["packets_per_second"])
	require.Equal(t, float64(150), eff["packet_burst"])
	require.Equal(t, float64(15), eff["connections_per_minute"])
	require.Equal(t, float64(8), eff["connection_burst"])
	require.Equal(t, float64(1), eff["max_concurrent"])
	require.Equal(t, float64(20), eff["dns_queries_per_minute"])
	require.Equal(t, float64(7), eff["dns_burst"])
	src = effective["source"].(map[string]any)
	require.Equal(t, "clamped", src["packets_per_second"])
	require.Equal(t, "clamped", src["connections_per_minute"])
	require.Equal(t, "clamped", src["dns_queries_per_minute"])
	require.Equal(t, "global", src["packet_burst"])
	globalCaps = effective["global"].(map[string]any)
	require.Equal(t, float64(30), globalCaps["packets_per_second"])
	overrideCaps = effective["override"].(map[string]any)
	require.Equal(t, float64(40), overrideCaps["packets_per_second"])
	require.Equal(t, float64(20), overrideCaps["connections_per_minute"])
}

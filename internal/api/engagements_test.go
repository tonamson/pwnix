package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// newM2Env wires a test server with a real SQLite store and an artifact store.
// The artifact directory is shared with the SQLite database directory.
func newM2Env(t *testing.T) (*httptest.Server, *store.Store, string, *artifacts.Store) {
	return newM2EnvWithClock(t, nil)
}

func newM2EnvWithClock(t *testing.T, now func() time.Time) (*httptest.Server, *store.Store, string, *artifacts.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: now}
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Now: now,
		Vault:     vaultSvc,
		Verify:    &verify.Service{Store: st, Now: now},
		Approvals: &approval.Service{Store: st, Now: now},
		Caps:      &policy.CapTracker{Store: st, Now: now},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token, art
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(data, &m), string(data))
	return m
}

func errorCode(t *testing.T, data []byte) string {
	t.Helper()
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(data, &env), string(data))
	require.NotEmpty(t, env.Error.Message)
	return env.Error.Code
}

func createTestEngagement(t *testing.T, ts *httptest.Server, token string, body map[string]any) string {
	t.Helper()
	// Create now requires a declared environment; default fixtures to lab unless
	// the test sets one explicitly.
	if body != nil {
		if _, ok := body["environment"]; !ok {
			body["environment"] = "lab"
		}
	}
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	id, _ := obj["id"].(string)
	require.NotEmpty(t, id)
	return id
}

func TestEngagementRoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/engagements"},
		{http.MethodPost, "/api/v1/engagements"},
		{http.MethodGet, "/api/v1/engagements/some-id"},
		{http.MethodPut, "/api/v1/engagements/some-id"},
		{http.MethodDelete, "/api/v1/engagements/some-id"},
		{http.MethodPost, "/api/v1/engagements/some-id/activate"},
		{http.MethodPost, "/api/v1/engagements/some-id/archive"},
		{http.MethodGet, "/api/v1/engagements/some-id/scope-rules"},
		{http.MethodPost, "/api/v1/engagements/some-id/scope-rules"},
		{http.MethodDelete, "/api/v1/engagements/some-id/scope-rules/some-rule"},
		{http.MethodGet, "/api/v1/engagements/some-id/policy"},
		{http.MethodPut, "/api/v1/engagements/some-id/policy"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestEngagementCRUDAndValidation(t *testing.T) {
	ts, _, token, _ := newM2Env(t)

	// Validation errors.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{"name": "   "})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{"name": "x", "valid_from": "not-a-date"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{"name": "x", "valid_to": "2026-13-40"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{"name": "x", "bogus": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Empty list envelope.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.NotNil(t, list.Data)
	require.Empty(t, list.Data)

	// Create with every field populated.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{
		"name":          "  Acme Q1  ",
		"client":        "Acme",
		"contract_ref":  "C-2026-01",
		"authorized_by": "Jane Doe",
		"valid_from":    "2026-12-17T00:00:00Z",
		"valid_to":      "2026-12-31T23:59:59Z",
		"notes":         "signed",
		"environment":   "lab",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"id", "name", "client", "contract_ref", "authorized_by",
		"valid_from", "valid_to", "status", "notes", "profile", "environment",
		"trace_capture_mode", "test_type", "source_ref", "created_at", "updated_at",
	}, mapKeys(created))
	require.Equal(t, "blackbox", created["test_type"])
	require.Equal(t, "full", created["trace_capture_mode"]) // capture defaults to full (always-on)
	require.Equal(t, "Acme Q1", created["name"])
	require.Equal(t, "Acme", created["client"])
	require.Equal(t, "C-2026-01", created["contract_ref"])
	require.Equal(t, "Jane Doe", created["authorized_by"])
	require.Equal(t, "signed", created["notes"])
	require.Equal(t, "draft", created["status"])
	require.Equal(t, "2026-12-17T00:00:00Z", created["valid_from"])
	require.Equal(t, "2026-12-31T23:59:59Z", created["valid_to"])
	createdAt, err := time.Parse(time.RFC3339, created["created_at"].(string))
	require.NoError(t, err)
	updatedAt, err := time.Parse(time.RFC3339, created["updated_at"].(string))
	require.NoError(t, err)
	require.True(t, createdAt.Equal(updatedAt))
	id := created["id"].(string)

	// Create without dates -> zero time values.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{"name": "Minimal", "environment": "lab"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	minimal := decodeObject(t, data)
	require.Equal(t, "draft", minimal["status"])
	require.Equal(t, "0001-01-01T00:00:00Z", minimal["valid_from"])
	require.Equal(t, "0001-01-01T00:00:00Z", minimal["valid_to"])

	// List now has two.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list.Data = nil
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)

	// Get one.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+id, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeObject(t, data)
	require.Equal(t, id, got["id"])
	require.Equal(t, "Acme Q1", got["name"])

	// Missing get -> 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/does-not-exist", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Update keeps status/created_at and replaces fields.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+id, token, map[string]any{
		"name":          "Acme Q1 revised",
		"client":        "Acme Corp",
		"contract_ref":  "C-2026-02",
		"authorized_by": "John Roe",
		"valid_from":    "",
		"valid_to":      "",
		"notes":         "amended",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, "Acme Q1 revised", updated["name"])
	require.Equal(t, "Acme Corp", updated["client"])
	require.Equal(t, "draft", updated["status"])
	require.Equal(t, created["created_at"], updated["created_at"])
	require.Equal(t, "0001-01-01T00:00:00Z", updated["valid_from"])
	require.Equal(t, "0001-01-01T00:00:00Z", updated["valid_to"])

	// Invalid update body.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+id, token, map[string]any{"name": ""})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/does-not-exist", token, map[string]any{"name": "x"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Delete.
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/engagements/"+id, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+id, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/engagements/"+id, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestEngagementActivateArchive(t *testing.T) {
	ts, _, token, _ := newM2Env(t)

	// Equal bounds are invalid for activation.
	equalID := createTestEngagement(t, ts, token, map[string]any{
		"name":       "Equal bounds",
		"valid_from": "2026-12-17T00:00:00Z",
		"valid_to":   "2026-12-17T00:00:00Z",
	})
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+equalID+"/activate", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	// Status stayed draft.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+equalID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "draft", decodeObject(t, data)["status"])

	// valid_to before valid_from is invalid for activation.
	invertedID := createTestEngagement(t, ts, token, map[string]any{
		"name":       "Inverted bounds",
		"valid_from": "2026-12-31T00:00:00Z",
		"valid_to":   "2026-12-17T00:00:00Z",
	})
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+invertedID+"/activate", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Valid bounds activate and archive.
	validID := createTestEngagement(t, ts, token, map[string]any{
		"name":       "Valid bounds",
		"valid_from": "2026-12-17T00:00:00Z",
		"valid_to":   "2026-12-18T00:00:00Z",
	})
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+validID+"/activate", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "active", decodeObject(t, data)["status"])
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+validID+"/archive", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "archived", decodeObject(t, data)["status"])

	// Unbounded dates activate fine.
	unboundedID := createTestEngagement(t, ts, token, map[string]any{"name": "Unbounded"})
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+unboundedID+"/activate", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "active", decodeObject(t, data)["status"])

	// Missing engagement -> 404.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/missing/activate", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/missing/archive", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestScopeRulesCRUD(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "Scope target"})
	otherID := createTestEngagement(t, ts, token, map[string]any{"name": "Other"})

	// Missing engagement -> 404.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing/scope-rules", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/missing/scope-rules", token, map[string]any{"type": "domain", "value": "example.com"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Validation.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules", token, map[string]any{"type": "bogus", "value": "example.com"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules", token, map[string]any{"type": "domain", "value": "  "})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules", token, map[string]any{"type": "domain", "value": "example.com", "extra": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Create one rule.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules", token, map[string]any{
		"type": "domain", "value": " example.com ", "ports": "80,443", "note": "primary",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	rule := decodeObject(t, data)
	require.ElementsMatch(t, []string{"id", "engagement_id", "type", "value", "ports", "note", "created_at"}, mapKeys(rule))
	require.Equal(t, engID, rule["engagement_id"])
	require.Equal(t, "domain", rule["type"])
	require.Equal(t, "example.com", rule["value"])
	require.Equal(t, "80,443", rule["ports"])
	require.Equal(t, "primary", rule["note"])
	_, err := time.Parse(time.RFC3339, rule["created_at"].(string))
	require.NoError(t, err)
	ruleID := rule["id"].(string)

	// Create second rule.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules", token, map[string]any{"type": "exclude", "value": "admin.example.com"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	// Create a rule on the other engagement.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+otherID+"/scope-rules", token, map[string]any{"type": "ip", "value": "10.0.0.1"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	otherRule := decodeObject(t, data)
	otherRuleID := otherRule["id"].(string)

	// List for first engagement.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)

	// Rule of another engagement is not deletable via this engagement.
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules/"+otherRuleID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+otherID+"/scope-rules", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)

	// Delete own rule.
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules/"+ruleID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/engagements/"+engID+"/scope-rules/"+ruleID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestEngagementPolicyDefaultsAndUpsert(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "Policy target"})

	// Missing engagement -> 404 for GET and PUT.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing/policy", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/missing/policy", token, map[string]any{"approval_mode": "strict"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Default policy when none is stored.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	policy := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"engagement_id", "approval_mode", "passive_sources_enabled", "allowed_packs_tools",
		"max_rate_per_min", "auto_web_research", "auto_approve_low_risk", "auto_approve_http_fetch", "cve_watch_enabled", "default_budget_tokens",
		"l3_gateway_enabled", "l3_max_packets_per_second", "l3_max_packet_burst",
		"l3_max_connections_per_minute", "l3_max_connection_burst", "l3_max_concurrent",
		"l3_dns_queries_per_minute", "l3_dns_burst",
		"cloud_enabled", "phase3_enabled", "lab_profiles",
		"per_role_budget_tokens",
		"campaign_rules_json", "caps_json", "step_up_classes_json", "allowed_capabilities_json",
		"updated_at",
	}, mapKeys(policy))
	require.Equal(t, engID, policy["engagement_id"])
	require.Equal(t, "risk_based", policy["approval_mode"])
	require.Equal(t, false, policy["cloud_enabled"])
	require.Equal(t, false, policy["phase3_enabled"])
	labProfiles, ok := policy["lab_profiles"].([]any)
	require.True(t, ok, "lab_profiles must be a JSON array")
	require.Empty(t, labProfiles)
	passive, ok := policy["passive_sources_enabled"].([]any)
	require.True(t, ok, "passive_sources_enabled must be a JSON array")
	require.Empty(t, passive)
	allowed, ok := policy["allowed_packs_tools"].([]any)
	require.True(t, ok, "allowed_packs_tools must be a JSON array")
	require.Empty(t, allowed)
	require.Equal(t, float64(0), policy["max_rate_per_min"])
	require.Equal(t, false, policy["auto_web_research"])
	require.Equal(t, false, policy["cve_watch_enabled"])
	require.Equal(t, float64(0), policy["default_budget_tokens"])
	require.Equal(t, "[]", policy["campaign_rules_json"])
	require.Equal(t, "{}", policy["caps_json"])
	require.Equal(t, `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`, policy["step_up_classes_json"])
	require.Equal(t, "[]", policy["allowed_capabilities_json"])

	// Validation errors.
	for _, body := range []map[string]any{
		{"approval_mode": ""},
		{"approval_mode": "sometimes"},
		{"approval_mode": "strict", "max_rate_per_min": -1},
		{"approval_mode": "strict", "default_budget_tokens": -5},
		{"approval_mode": "strict", "unknown": 1},
	} {
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data), "body: %v", body)
	}

	// Upsert.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode":           "strict",
		"passive_sources_enabled": []string{"crt.sh", "  wayback ", ""},
		"allowed_packs_tools":     []string{"http_fetch"},
		"max_rate_per_min":        12,
		"auto_web_research":       true,
		"cve_watch_enabled":       true,
		"default_budget_tokens":   5000,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, "strict", updated["approval_mode"])
	require.Equal(t, []any{"crt.sh", "wayback"}, updated["passive_sources_enabled"])
	require.Equal(t, []any{"http_fetch"}, updated["allowed_packs_tools"])
	require.Equal(t, float64(12), updated["max_rate_per_min"])
	require.Equal(t, true, updated["auto_web_research"])
	require.Equal(t, true, updated["cve_watch_enabled"])
	require.Equal(t, float64(5000), updated["default_budget_tokens"])
	updatedAt, err := time.Parse(time.RFC3339, updated["updated_at"].(string))
	require.NoError(t, err)
	require.False(t, updatedAt.IsZero())

	// Get returns persisted policy.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	persisted := decodeObject(t, data)
	require.Equal(t, "strict", persisted["approval_mode"])
	require.Equal(t, []any{"crt.sh", "wayback"}, persisted["passive_sources_enabled"])
	require.Equal(t, []any{"http_fetch"}, persisted["allowed_packs_tools"])
	require.Equal(t, float64(12), persisted["max_rate_per_min"])
	require.Equal(t, true, persisted["auto_web_research"])
	require.Equal(t, true, persisted["cve_watch_enabled"])
	require.Equal(t, float64(5000), persisted["default_budget_tokens"])

	// Second upsert replaces values and can clear lists.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode": "risk_based",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cleared := decodeObject(t, data)
	require.Equal(t, "risk_based", cleared["approval_mode"])
	require.Empty(t, cleared["passive_sources_enabled"])
	require.Empty(t, cleared["allowed_packs_tools"])
	require.Equal(t, float64(0), cleared["max_rate_per_min"])
	require.Equal(t, false, cleared["auto_web_research"])

	// per_role_budget_tokens round-trips and omitted preserves the stored value.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode":          "risk_based",
		"per_role_budget_tokens": 20_000_000,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	withPerRole := decodeObject(t, data)
	require.Equal(t, float64(20_000_000), withPerRole["per_role_budget_tokens"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, float64(20_000_000), decodeObject(t, data)["per_role_budget_tokens"])
	// Omitting the field on a later PUT preserves the stored value.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode": "risk_based",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, float64(20_000_000), decodeObject(t, data)["per_role_budget_tokens"])
	// Negative is rejected.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode":          "risk_based",
		"per_role_budget_tokens": -1,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

func TestEngagementPolicyM7OptInFieldsAndAudit(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "M7 policy target"})

	// Unknown or duplicated lab profiles are rejected.
	for _, body := range []map[string]any{
		{"approval_mode": "risk_based", "lab_profiles": []string{"lab-home"}},
		{"approval_mode": "risk_based", "lab_profiles": []string{"lab-cloud", "lab-cloud"}},
		{"approval_mode": "risk_based", "lab_profiles": []string{"lab-cloud "}},
	} {
		resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body: %v: %s", body, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}

	resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode":       "strict",
		"cloud_enabled":       true,
		"phase3_enabled":      true,
		"lab_profiles":        []string{"lab-cloud", "lab-isolated", "lab-windows"},
		"allowed_packs_tools": []string{"cloud", "phase3"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, true, updated["cloud_enabled"])
	require.Equal(t, true, updated["phase3_enabled"])
	require.Equal(t, []any{"lab-cloud", "lab-isolated", "lab-windows"}, updated["lab_profiles"])
	require.Equal(t, []any{"cloud", "phase3"}, updated["allowed_packs_tools"])
	require.Equal(t, "strict", updated["approval_mode"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	persisted := decodeObject(t, data)
	require.Equal(t, true, persisted["cloud_enabled"])
	require.Equal(t, true, persisted["phase3_enabled"])
	require.Equal(t, []any{"lab-cloud", "lab-isolated", "lab-windows"}, persisted["lab_profiles"])

	events := eventsByKind(allEvents(t, st), "engagement_policy_updated")
	require.NotEmpty(t, events)
	latest := events[len(events)-1]
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(latest.PayloadJSON), &payload))
	require.Equal(t, engID, payload["engagement_id"])
	require.Equal(t, true, payload["cloud_enabled"])
	require.Equal(t, true, payload["phase3_enabled"])
	require.Equal(t, float64(3), payload["lab_profiles_count"])

	// Legacy-shaped update omits new fields -> defaults off/empty.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode": "risk_based",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cleared := decodeObject(t, data)
	require.Equal(t, false, cleared["cloud_enabled"])
	require.Equal(t, false, cleared["phase3_enabled"])
	require.Equal(t, []any{}, cleared["lab_profiles"])
}

func TestEngagementPolicyPreservesV2FieldsOnLabUiPayload(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "Policy V2 target"})
	now := time.Date(2026, 12, 19, 5, 0, 0, 0, time.UTC)
	seeded := domain.EngagementPolicy{
		EngagementID:              engID,
		ApprovalMode:              domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled:     []string{"crt.sh"},
		AllowedPacksTools:         []string{"http_fetch"},
		MaxRatePerMin:             12,
		AutoWebResearch:           true,
		CVEWatchEnabled:           true,
		DefaultBudgetTokens:       5000,
		L3GatewayEnabled:          true,
		L3MaxPacketsPerSecond:     40,
		L3MaxPacketBurst:          80,
		L3MaxConnectionsPerMinute: 20,
		L3MaxConnectionBurst:      10,
		L3MaxConcurrent:           1,
		L3DNSQueriesPerMinute:     30,
		L3DNSBurst:                5,
		CloudEnabled:              true,
		Phase3Enabled:             false,
		LabProfiles:               []string{"lab-isolated"},
		CampaignRulesJSON:         `[{"id":"deny-recon","action_class":"recon","decision":"deny"}]`,
		CapsJSON:                  `{"max_hosts":5,"max_actions":20}`,
		StepUpClassesJSON:         `["c2_listener","recon"]`,
		AllowedCapabilitiesJSON:   `["NET_RAW"]`,
		UpdatedAt:                 now,
	}
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), seeded))

	// The Lab UI PUT sends every policy field it knows about, including the
	// four V2 JSON fields. All four must survive unchanged.
	labPayload := map[string]any{
		"approval_mode":                 "strict",
		"passive_sources_enabled":       []string{"crt.sh", "wayback"},
		"allowed_packs_tools":           []string{"http_fetch", "cloud"},
		"max_rate_per_min":              15,
		"auto_web_research":             true,
		"cve_watch_enabled":             true,
		"default_budget_tokens":         6000,
		"l3_gateway_enabled":            true,
		"l3_max_packets_per_second":     40,
		"l3_max_packet_burst":           80,
		"l3_max_connections_per_minute": 20,
		"l3_max_connection_burst":       10,
		"l3_max_concurrent":             1,
		"l3_dns_queries_per_minute":     30,
		"l3_dns_burst":                  5,
		"cloud_enabled":                 false,
		"phase3_enabled":                true,
		"lab_profiles":                  []string{"lab-cloud", "lab-windows"},
		"campaign_rules_json":           seeded.CampaignRulesJSON,
		"caps_json":                     seeded.CapsJSON,
		"step_up_classes_json":          seeded.StepUpClassesJSON,
		"allowed_capabilities_json":     seeded.AllowedCapabilitiesJSON,
	}
	resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, labPayload)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, seeded.CampaignRulesJSON, updated["campaign_rules_json"])
	require.Equal(t, seeded.CapsJSON, updated["caps_json"])
	require.Equal(t, seeded.StepUpClassesJSON, updated["step_up_classes_json"])
	require.Equal(t, seeded.AllowedCapabilitiesJSON, updated["allowed_capabilities_json"])
	require.Equal(t, "strict", updated["approval_mode"])
	require.Equal(t, []any{"lab-cloud", "lab-windows"}, updated["lab_profiles"])
	stored, err := st.GetEngagementPolicy(context.Background(), engID)
	require.NoError(t, err)
	require.Equal(t, seeded.CampaignRulesJSON, stored.CampaignRulesJSON)
	require.Equal(t, seeded.CapsJSON, stored.CapsJSON)
	require.Equal(t, seeded.StepUpClassesJSON, stored.StepUpClassesJSON)
	require.Equal(t, seeded.AllowedCapabilitiesJSON, stored.AllowedCapabilitiesJSON)

	// Legacy-shaped PUT omitting the V2 fields must preserve them rather than
	// resetting the campaign/step-up/caps/capability policy.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, map[string]any{
		"approval_mode": "risk_based",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	preserved := decodeObject(t, data)
	require.Equal(t, seeded.CampaignRulesJSON, preserved["campaign_rules_json"])
	require.Equal(t, seeded.CapsJSON, preserved["caps_json"])
	require.Equal(t, seeded.StepUpClassesJSON, preserved["step_up_classes_json"])
	require.Equal(t, seeded.AllowedCapabilitiesJSON, preserved["allowed_capabilities_json"])
	stored, err = st.GetEngagementPolicy(context.Background(), engID)
	require.NoError(t, err)
	require.Equal(t, seeded.CampaignRulesJSON, stored.CampaignRulesJSON)
	require.Equal(t, seeded.CapsJSON, stored.CapsJSON)
	require.Equal(t, seeded.StepUpClassesJSON, stored.StepUpClassesJSON)
	require.Equal(t, seeded.AllowedCapabilitiesJSON, stored.AllowedCapabilitiesJSON)

	// Explicit valid V2 updates validate and round-trip.
	explicit := map[string]any{
		"approval_mode":             "strict",
		"campaign_rules_json":       `[{"id":"allow-intel","action_class":"intel","decision":"auto_allow"}]`,
		"caps_json":                 `{"max_hosts":9,"time_box_minutes":30}`,
		"step_up_classes_json":      `["recon"]`,
		"allowed_capabilities_json": `["NET_ADMIN"]`,
	}
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, explicit)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	changed := decodeObject(t, data)
	require.Equal(t, explicit["campaign_rules_json"], changed["campaign_rules_json"])
	require.Equal(t, explicit["caps_json"], changed["caps_json"])
	require.Equal(t, explicit["step_up_classes_json"], changed["step_up_classes_json"])
	require.Equal(t, explicit["allowed_capabilities_json"], changed["allowed_capabilities_json"])

	// Invalid provided values fail closed with 400 and leave stored fields
	// untouched.
	invalidBodies := []map[string]any{
		{"approval_mode": "strict", "campaign_rules_json": "not-json"},
		{"approval_mode": "strict", "campaign_rules_json": `[{"id":"dup","decision":"deny"},{"id":"dup","decision":"deny"}]`},
		{"approval_mode": "strict", "caps_json": `{"unknown":1}`},
		{"approval_mode": "strict", "caps_json": `{"max_hosts":-1}`},
		{"approval_mode": "strict", "step_up_classes_json": `{"classes":["recon"]}`},
		{"approval_mode": "strict", "step_up_classes_json": `["unknown_class"]`},
		{"approval_mode": "strict", "allowed_capabilities_json": `{"caps":["NET_RAW"]}`},
		{"approval_mode": "strict", "allowed_capabilities_json": `["NET_ADMIN","BOGUS"]`},
	}
	for _, body := range invalidBodies {
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID+"/policy", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body %v: %s", body, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	stored, err = st.GetEngagementPolicy(context.Background(), engID)
	require.NoError(t, err)
	require.Equal(t, explicit["campaign_rules_json"], stored.CampaignRulesJSON)
	require.Equal(t, explicit["caps_json"], stored.CapsJSON)
	require.Equal(t, explicit["step_up_classes_json"], stored.StepUpClassesJSON)
	require.Equal(t, explicit["allowed_capabilities_json"], stored.AllowedCapabilitiesJSON)
}

func TestEngagementTraceCaptureModeValidationPersistAudit(t *testing.T) {
	ts, st, token, _ := newM2Env(t)

	// Default is full (capture is always-on). Creating without an explicit
	// mode audits the off -> full baseline transition.
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "Trace target"})
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "full", decodeObject(t, data)["trace_capture_mode"])
	require.Len(t, eventsByKind(allEvents(t, st), engagementTraceCaptureAuditChanged), 1)

	// Invalid create/update values are rejected without persisting.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{
		"name": "bad mode", "trace_capture_mode": "everything",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID, token, map[string]any{
		"name": "Trance target", "trace_capture_mode": "bogus",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "full", decodeObject(t, data)["trace_capture_mode"])

	// Operator can still lower it; each change audits old/new enum values only.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID, token, map[string]any{
		"name": "Trace target", "trace_capture_mode": "metadata",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "metadata", decodeObject(t, data)["trace_capture_mode"])
	stored, err := st.GetEngagement(context.Background(), engID)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureMetadata, stored.TraceCaptureMode)

	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID, token, map[string]any{
		"name": "Trace target", "trace_capture_mode": "off",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "off", decodeObject(t, data)["trace_capture_mode"])
	stored, err = st.GetEngagement(context.Background(), engID)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureOff, stored.TraceCaptureMode)

	// Unchanged mode does not append another event.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID, token, map[string]any{
		"name": "Trace target", "trace_capture_mode": "off",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Omitting trace_capture_mode defaults to full (always-on).
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engID, token, map[string]any{
		"name": "Trace target",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "full", decodeObject(t, data)["trace_capture_mode"])

	events := eventsByKind(allEvents(t, st), engagementTraceCaptureAuditChanged)
	require.Len(t, events, 4)
	wantPayloads := []map[string]any{
		{"engagement_id": engID, "old_mode": "off", "new_mode": "full"},
		{"engagement_id": engID, "old_mode": "full", "new_mode": "metadata"},
		{"engagement_id": engID, "old_mode": "metadata", "new_mode": "off"},
		{"engagement_id": engID, "old_mode": "off", "new_mode": "full"},
	}
	for i, ev := range events {
		require.Equal(t, domain.EventActorOperator, ev.ActorType)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, wantPayloads[i], payload)
		require.NotContains(t, ev.PayloadJSON, "Trace target")
	}

	// Creating with an explicit off mode audits nothing (off baseline).
	offID := createTestEngagement(t, ts, token, map[string]any{
		"name": "Created off", "trace_capture_mode": "off",
	})
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+offID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "off", decodeObject(t, data)["trace_capture_mode"])
	require.Len(t, eventsByKind(allEvents(t, st), engagementTraceCaptureAuditChanged), 4)
}

func TestEngagementTraceCaptureRouteAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", "", map[string]any{
		"name": "unauthorized", "trace_capture_mode": "full",
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
}

func TestListEngagementsRollupAndSearch(t *testing.T) {
	env := newMapTestEnv(t, true)
	env.seedEngagement("eng-crit")
	env.seedEngagement("eng-none")
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "finding-c", EngagementID: "eng-crit", Title: "Crit RCE", Severity: domain.SeverityCritical,
		VulnClass: "rce", Status: domain.FindingStatusVerified,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: "[]", Summary: "s", Impact: "i", Remediation: "r",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
		ID: "rule-in", EngagementID: "eng-crit", Type: domain.ScopeDomain,
		Value: "Shop.Example.com", CreatedAt: env.now,
	}))
	require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
		ID: "rule-ex", EngagementID: "eng-none", Type: domain.ScopeExclude,
		Value: "shop.example.com", CreatedAt: env.now,
	}))

	list := func(query string) (ids []string, sev map[string]activeSeverity, total int) {
		t.Helper()
		resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements"+query, env.token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		var out struct {
			Data []struct {
				ID             string          `json:"id"`
				ActiveSeverity *activeSeverity `json:"active_severity"`
			} `json:"data"`
			Total int `json:"total"`
		}
		require.NoError(t, json.Unmarshal(data, &out), string(data))
		sev = map[string]activeSeverity{}
		for _, row := range out.Data {
			require.NotNil(t, row.ActiveSeverity, "row %s carries active_severity", row.ID)
			ids = append(ids, row.ID)
			sev[row.ID] = *row.ActiveSeverity
		}
		return ids, sev, out.Total
	}

	ids, sev, total := list("?limit=50")
	require.Equal(t, []string{"eng-crit", "eng-none"}, ids)
	require.Equal(t, 2, total)
	require.Equal(t, activeSeverity{C: 1}, sev["eng-crit"])
	require.Equal(t, activeSeverity{}, sev["eng-none"])

	// Name match, case-insensitive.
	ids, _, total = list("?q=ENG-NONE")
	require.Equal(t, []string{"eng-none"}, ids)
	require.Equal(t, 1, total)

	// Target match: scope rule value; exclude rules are not targets.
	ids, _, total = list("?q=shop.example")
	require.Equal(t, []string{"eng-crit"}, ids)
	require.Equal(t, 1, total)

	ids, _, total = list("?limit=1&offset=1")
	require.Equal(t, []string{"eng-none"}, ids)
	require.Equal(t, 2, total)

	ids, _, total = list("?offset=9")
	require.Empty(t, ids)
	require.Equal(t, 2, total)

	for _, bad := range []string{"?limit=0", "?limit=201", "?limit=x", "?offset=-1"} {
		resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements"+bad, env.token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%s: %s", bad, data)
	}

	// No pagination params: every engagement, no cap and no rollup, so
	// existing unpaginated callers do not regress.
	for i := range engagementListDefault {
		env.seedEngagement(fmt.Sprintf("eng-more-%02d", i))
	}
	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var all struct {
		Data  []map[string]any `json:"data"`
		Total int              `json:"total"`
	}
	require.NoError(t, json.Unmarshal(data, &all), string(data))
	require.Len(t, all.Data, engagementListDefault+2)
	require.Equal(t, engagementListDefault+2, all.Total)
	require.NotContains(t, all.Data[0], "active_severity")

	// q or offset alone opts in, with the default limit.
	ids, _, total = list("?q=eng")
	require.Len(t, ids, engagementListDefault)
	require.Equal(t, engagementListDefault+2, total)
	ids, _, _ = list("?offset=0")
	require.Len(t, ids, engagementListDefault)
}

func TestListEngagementsTarget(t *testing.T) {
	env := newMapTestEnv(t, true)
	env.seedEngagement("eng-black")
	env.seedEngagement("eng-none")
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "eng-white", Name: "White", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, TestType: domain.TestWhitebox, SourceRef: "/src/app",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	// The exclude rule sorts first and must be skipped.
	for _, rule := range []domain.ScopeRule{
		{ID: "a-exclude", EngagementID: "eng-black", Type: domain.ScopeExclude, Value: "admin.example.com"},
		{ID: "b-target", EngagementID: "eng-black", Type: domain.ScopeDomain, Value: "shop.example.com"},
		{ID: "c-white", EngagementID: "eng-white", Type: domain.ScopeDomain, Value: "white.example.com"},
	} {
		rule.CreatedAt = env.now
		require.NoError(t, env.st.AddScopeRule(env.ctx, rule))
	}

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements?limit=50", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var out struct {
		Data []struct {
			ID     string `json:"id"`
			Target string `json:"target"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &out), string(data))
	targets := map[string]string{}
	for _, row := range out.Data {
		targets[row.ID] = row.Target
	}
	require.Equal(t, map[string]string{"eng-black": "shop.example.com", "eng-none": "", "eng-white": "/src/app"}, targets)
}

func TestCreateEngagementRequiresDeclaredEnvironment(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	srv := New(Deps{Store: st, Auth: NewAuth("test-token"), Now: fixedTestNow})

	// Unset environment is rejected on create (no silent production default).
	_, err = srv.createEngagementRecord(ctx, engagementRequest{Name: "x", Environment: ""})
	require.Error(t, err)
	require.Contains(t, err.Error(), "environment")

	// Whitespace-only is treated as unset and rejected.
	_, err = srv.createEngagementRecord(ctx, engagementRequest{Name: "x", Environment: " "})
	require.Error(t, err)

	// Invalid value is rejected, never coerced.
	_, err = srv.createEngagementRecord(ctx, engagementRequest{Name: "x", Environment: "staging"})
	require.Error(t, err)

	// An explicit lab declaration succeeds and is preserved.
	got, err := srv.createEngagementRecord(ctx, engagementRequest{Name: "x", Environment: domain.EnvironmentLab})
	require.NoError(t, err)
	require.Equal(t, domain.EnvironmentLab, got.Environment)

	// No-regression: a stored row with empty environment still normalizes to
	// production on read (the create-only guard never touches the read path).
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "legacy", Name: "L", Status: domain.EngagementDraft, CreatedAt: fixedTestNow(), UpdatedAt: fixedTestNow()}))
	leg, err := st.GetEngagement(ctx, "legacy")
	require.NoError(t, err)
	require.Equal(t, domain.EnvironmentProduction, leg.Environment.Effective())
}

func TestCreateScopeRuleRejectsUncompilableRule(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	id := createTestEngagement(t, ts, token, map[string]any{"name": "Scope Validate", "environment": "lab"})

	// A url rule without a scheme does not compile; rejected at creation so it
	// cannot poison the whole scope matcher (which fails closed on any bad rule).
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/scope-rules", token,
		map[string]any{"type": "url", "value": "172.31.240.10"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Contains(t, string(data), "scheme", string(data))

	// A valid url rule still succeeds.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/scope-rules", token,
		map[string]any{"type": "url", "value": "http://lab:3000"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
}

func TestCreateEngagementSeedsCampaignState(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	id := createTestEngagement(t, ts, token, map[string]any{"name": "Seed", "environment": "lab"})

	// The campaign tools fail with campaign_state_required unless a row exists.
	// A brand-new project must be usable through Supervisor immediately, so the
	// read endpoint must surface a campaign_state record without any extra step.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns?engagement_id="+id, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	list, _ := obj["data"].([]any)
	var found bool
	for _, row := range list {
		m, _ := row.(map[string]any)
		if m["engagement_id"] == id {
			found = true
			break
		}
	}
	require.True(t, found, "campaign state must be seeded for a new engagement: "+string(data))
}

func TestVerifyLabTargetsEndpointReonboards(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	id := createTestEngagement(t, ts, token, map[string]any{"name": "Relab", "environment": "lab"})

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/scope-rules", token,
		map[string]any{"type": "url", "value": "http://10.0.0.6:8080"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/activate", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Re-run onboard after activation: must succeed and stay idempotent.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/verify-lab-targets", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+id+"/assets", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	assets, _ := obj["data"].([]any)
	var count int
	for _, a := range assets {
		m, _ := a.(map[string]any)
		if m["ip"] == "10.0.0.6" {
			count++
		}
	}
	require.Equal(t, 1, count, "re-onboard must not duplicate the verified asset: "+string(data))
}

func TestVerifyLabTargetsEndpointRejectsNonLab(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	id := createTestEngagement(t, ts, token, map[string]any{"name": "ProdOnly", "environment": "production"})
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/verify-lab-targets", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

func TestActivateLabEngagementAutoVerifiesTarget(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	id := createTestEngagement(t, ts, token, map[string]any{"name": "Lab Onboard", "environment": "lab"})

	// A private-IP target needs no resolver: it is onboarded directly.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/scope-rules", token,
		map[string]any{"type": "url", "value": "http://10.0.0.5:8080"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	// Activating a declared-lab engagement auto-verifies its in-scope target,
	// so a GUI-only user never adds a topology asset by hand.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+id+"/activate", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+id+"/assets", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	assets, _ := obj["data"].([]any)
	require.NotEmpty(t, assets, "activation must auto-verify the lab target as an asset")
	found := false
	for _, a := range assets {
		m, _ := a.(map[string]any)
		if m["ip"] == "10.0.0.5" && m["status"] == "verified" {
			found = true
		}
	}
	require.True(t, found, "expected a verified asset for 10.0.0.5: "+string(data))
}

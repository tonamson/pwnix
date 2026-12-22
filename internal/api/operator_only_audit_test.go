package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func normalizeAuditRoutePath(path string) string {
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

func TestOperatorOnlyAPIRoutesDeclaredAndUnexposedToAgentTools(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth("operator-only-audit-token-0123456789abcdef"),
		Now: func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) },
	})

	actual := map[string]bool{}
	err = chi.Walk(srv.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		actual[method+" "+normalizeAuditRoutePath(route)] = true
		return nil
	})
	require.NoError(t, err)
	require.NotEmpty(t, actual)

	surfaces := engine.OperatorOnlyMatrix()
	require.NotEmpty(t, surfaces)
	declared := map[string]bool{}
	operatorNames := map[string]bool{}
	for _, surface := range surfaces {
		operatorNames[surface.Action] = true
		for _, alias := range surface.Aliases {
			operatorNames[alias] = true
		}
		if surface.Method == "" {
			continue
		}
		key := surface.Method + " " + normalizeAuditRoutePath(surface.Path)
		require.False(t, declared[key], "duplicate operator-only API route declaration %s", key)
		declared[key] = true
		require.True(t, actual[key], "declared operator-only route %s does not exist in the API router", key)
		if _, ok := engine.OperatorOnlyAPIRoute(surface.Method, surface.Path); !ok {
			t.Fatalf("engine.OperatorOnlyAPIRoute(%s, %s) did not resolve", surface.Method, surface.Path)
		}
	}

	// Any route in these sensitive operator-only families must be declared.
	mustBeDeclared := func(method, path string) bool {
		switch {
		case strings.HasPrefix(path, "/api/v1/settings/"):
			return true
		case path == "/api/v1/auth/bootstrap":
			return true
		case strings.HasPrefix(path, "/api/v1/providers") && (method != http.MethodGet || strings.HasSuffix(path, "/test") || strings.HasSuffix(path, "/probe")):
			return true
		case strings.HasPrefix(path, "/api/v1/approvals") && method != http.MethodGet:
			return true
		case strings.HasPrefix(path, "/api/v1/assistant/actions/") && (strings.HasSuffix(path, "/confirm") || strings.HasSuffix(path, "/reject")):
			return true
		case strings.Contains(path, "/crypto-destinations") || strings.Contains(path, "/crypto-config"):
			return true
		case strings.HasPrefix(path, "/api/v1/crypto-proofs/") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/pocs/") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/reports/") && strings.HasSuffix(path, "/export"):
			return true
		case strings.HasPrefix(path, "/api/v1/runs/") && strings.HasSuffix(path, "/report/export"):
			return true
		case strings.HasPrefix(path, "/api/v1/engagements/") && strings.HasSuffix(path, "/report/export"):
			return true
		case strings.HasPrefix(path, "/api/v1/evidence/") && (strings.HasSuffix(path, "/raw") || strings.HasSuffix(path, "/verify")):
			return true
		case strings.HasPrefix(path, "/api/v1/artifacts/") && strings.HasSuffix(path, "/content"):
			return true
		case strings.HasPrefix(path, "/api/v1/credentials/") && method != http.MethodGet:
			return true
		case strings.HasPrefix(path, "/api/v1/engagements") &&
			(method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete || method == http.MethodPatch):
			return true
		case strings.HasPrefix(path, "/api/v1/campaigns") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/chains/") && method == http.MethodPost:
			return true
		case path == "/api/v1/engagements/{id}/threads" && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/findings") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/loot") && (method == http.MethodPost || method == http.MethodPut):
			return true
		case strings.HasPrefix(path, "/api/v1/sessions") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/playbooks/") && method == http.MethodPut:
			return true
		case strings.HasPrefix(path, "/api/v1/cve-auto-verify/") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/cve-distill/") && (method == http.MethodPost || method == http.MethodDelete):
			return true
		case strings.HasPrefix(path, "/api/v1/curator/") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/kb/") && (method == http.MethodPost || method == http.MethodDelete):
			return true
		case strings.HasPrefix(path, "/api/v1/iap/") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/mitm-sessions/") && method == http.MethodPost:
			return true
		case strings.HasPrefix(path, "/api/v1/app-artifacts") && method == http.MethodPost:
			return true
		case strings.Contains(path, "/approve") || strings.Contains(path, "/deny") ||
			strings.Contains(path, "/confirm") || strings.Contains(path, "/reject") ||
			strings.Contains(path, "/waiver"):
			return true
		}
		return false
	}
	for key := range actual {
		parts := strings.SplitN(key, " ", 2)
		if mustBeDeclared(parts[0], parts[1]) {
			require.True(t, declared[key], "sensitive operator route %s is missing from declarative operator-only matrix", key)
		}
	}

	// /api/v1/tools exposes no operator-only action and includes the new safe
	// U4 worker read tools with complete governance metadata.
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	require.NotEmpty(t, body.Data)
	byName := map[string]map[string]any{}
	for _, entry := range body.Data {
		name, _ := entry["name"].(string)
		require.NotEmpty(t, name)
		require.NotContains(t, byName, name, "duplicate /api/v1/tools entry %s", name)
		byName[name] = entry
		require.False(t, operatorNames[name], "operator-only action %q exposed by /api/v1/tools", name)
		require.Equal(t, false, entry["operator_only"], name)
		roles, ok := entry["allowed_roles"].([]any)
		require.True(t, ok, name)
		require.NotEmpty(t, roles, name)
		schema, ok := entry["input_schema"].(map[string]any)
		require.True(t, ok, name)
		require.Equal(t, "object", schema["type"], name)
		require.Equal(t, false, schema["additionalProperties"], name)
		require.NotEmpty(t, entry["risk"], name)
		require.Contains(t, []any{"low", "medium", "high", "critical"}, entry["risk"], name)
		require.Contains(t, entry, "requires_approval", name)
		require.Contains(t, entry, "planner_selectable", name)
		require.Contains(t, entry, "available", name)
	}
	for _, name := range []string{
		"confirm_action", "approve_crypto_proof", "execute_crypto_proof",
		"update_crypto_settings", "waive_crypto_proof", "register_crypto_destination",
		"read_raw_evidence",
	} {
		require.NotContains(t, byName, name)
	}
	for _, tc := range []struct {
		name  string
		roles []any
	}{
		{engine.ToolReportStatus, []any{"reporter"}},
		{engine.ToolPOCPackageStatus, []any{"exploit", "verifier", "reporter"}},
	} {
		entry, ok := byName[tc.name]
		require.True(t, ok, "missing U4 safe read tool %s in /api/v1/tools", tc.name)
		require.Equal(t, "u4", entry["source"], tc.name)
		require.Equal(t, true, entry["internal"], tc.name)
		require.Equal(t, "low", entry["risk"], tc.name)
		require.Equal(t, false, entry["requires_approval"], tc.name)
		require.Equal(t, false, entry["operator_only"], tc.name)
		require.Equal(t, true, entry["available"], tc.name)
		require.ElementsMatch(t, tc.roles, entry["allowed_roles"], tc.name)
	}

	// Helper behavior for unknown/non-operator routes is fail-closed false.
	_, ok := engine.OperatorOnlyAPIRoute(http.MethodGet, "/api/v1/health")
	require.False(t, ok)
	require.False(t, engine.IsOperatorOnlyAction("http_fetch"))
	require.True(t, engine.IsOperatorOnlyAction("approve_crypto_proof"))
	for _, surface := range engine.OperatorOnlyMatrix() {
		require.False(t, surface.Action == "")
	}
}

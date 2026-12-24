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

const (
	mutationDispositionOperatorOnly = "operator-only"
	mutationDispositionAllowlisted  = "allowlisted"
	mutationDispositionRead         = "read"
)

// classifyNonGetAPIRoute classifies every router route for the exhaustive
// operator-only audit. Non-GET mutations must be declared operator-only or
// appear in the explicit allowlist with a documented reason; anything else is
// unclassified and fails closed.
func classifyNonGetAPIRoute(method, path string, declared map[string]bool, allowlist map[string]string) (string, bool) {
	method = strings.ToUpper(strings.TrimSpace(method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return mutationDispositionRead, true
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return "", false
	}
	key := method + " " + normalizeAuditRoutePath(path)
	if declared[key] {
		return mutationDispositionOperatorOnly, true
	}
	if _, ok := allowlist[key]; ok {
		return mutationDispositionAllowlisted, true
	}
	return "unclassified", false
}

// allowlistedNonOperatorMutations documents every non-GET route that is not
// operator-only. Keep this list explicit: any new unclassified mutation fails
// TestOperatorOnlyAPIRoutesDeclaredAndUnexposedToAgentTools.
func allowlistedNonOperatorMutations() map[string]string {
	return map[string]string{
		"POST /api/v1/auth/login":  "public operator authentication login credential exchange; no agent tool or operator-only action",
		"POST /api/v1/auth/logout": "operator session logout auth lifecycle; no agent tool or operator-only action",
		"POST /api/v1/reports":     "agent-callable report request workflow: supervisor request_report invokes the same report.Service.RenderProfileReport; HTTP endpoint is operator transport, not an operator-only action",
	}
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
	actionNames := map[string]bool{}
	aliasNames := map[string]bool{}
	operatorNames := map[string]bool{}
	declaredNonGet := 0
	for _, surface := range surfaces {
		require.NotEmpty(t, surface.Action)
		require.Equal(t, strings.ToLower(strings.TrimSpace(surface.Action)), surface.Action, "action %q", surface.Action)
		require.False(t, actionNames[surface.Action], "duplicate operator-only action %q", surface.Action)
		require.False(t, aliasNames[surface.Action], "operator-only action %q collides with an alias", surface.Action)
		actionNames[surface.Action] = true
		operatorNames[surface.Action] = true
		for _, alias := range surface.Aliases {
			require.NotEmpty(t, alias, surface.Action)
			require.Equal(t, strings.ToLower(strings.TrimSpace(alias)), alias, "alias %q", alias)
			require.False(t, aliasNames[alias], "duplicate operator-only alias %q", alias)
			require.False(t, actionNames[alias], "operator-only alias %q collides with an action", alias)
			aliasNames[alias] = true
			operatorNames[alias] = true
		}
		if surface.Method == "" {
			continue
		}
		key := surface.Method + " " + normalizeAuditRoutePath(surface.Path)
		require.False(t, declared[key], "duplicate operator-only API route declaration %s", key)
		declared[key] = true
		require.True(t, actual[key], "declared operator-only route %s does not exist in the API router", key)
		if surface.Method != http.MethodGet && surface.Method != http.MethodHead && surface.Method != http.MethodOptions {
			declaredNonGet++
		}
		if _, ok := engine.OperatorOnlyAPIRoute(surface.Method, surface.Path); !ok {
			t.Fatalf("engine.OperatorOnlyAPIRoute(%s, %s) did not resolve", surface.Method, surface.Path)
		}
	}
	// No action may collide with an alias declared later in the matrix.
	for action := range actionNames {
		require.False(t, aliasNames[action], "operator-only action %q collides with an alias", action)
	}

	allowlisted := allowlistedNonOperatorMutations()
	require.NotEmpty(t, allowlisted)
	for key, reason := range allowlisted {
		require.NotEmpty(t, reason, "allowlisted route %s must document a reason", key)
		require.True(t, actual[key], "allowlisted non-operator route %s does not exist in the API router", key)
		require.False(t, declared[key], "route %s cannot be both operator-only and allowlisted", key)
	}
	require.Contains(t, allowlisted, "POST /api/v1/reports")
	require.False(t, declared["POST /api/v1/reports"], "POST /api/v1/reports is explicitly allowlisted as agent-callable report workflow")

	// Exhaustive classification of every real router route: every non-GET
	// mutation must be either declared operator-only or explicitly allowlisted.
	// Any new route outside both sets fails this test.
	readCount, nonGetCount, operatorOnlyCount, allowlistedCount := 0, 0, 0, 0
	for key := range actual {
		parts := strings.SplitN(key, " ", 2)
		require.Len(t, parts, 2, key)
		method, path := parts[0], parts[1]
		disposition, ok := classifyNonGetAPIRoute(method, path, declared, allowlisted)
		require.True(t, ok, "unclassified route %s: every non-GET route must be operator-only or explicitly allowlisted with a reason", key)
		switch disposition {
		case mutationDispositionRead:
			readCount++
		case mutationDispositionOperatorOnly:
			nonGetCount++
			operatorOnlyCount++
			require.True(t, declared[key], key)
		case mutationDispositionAllowlisted:
			nonGetCount++
			allowlistedCount++
			require.Contains(t, allowlisted, key, key)
		default:
			t.Fatalf("unexpected route classification %q for %s", disposition, key)
		}
	}
	require.Equal(t, declaredNonGet, operatorOnlyCount, "every declared operator-only mutation route must exist and be classified")
	require.Equal(t, len(allowlisted), allowlistedCount, "every allowlisted mutation route must exist and be classified")
	require.Equal(t, len(actual), readCount+nonGetCount)
	t.Logf("API route audit: total=%d reads=%d nonGET=%d operatorOnly=%d allowlisted=%d", len(actual), readCount, nonGetCount, operatorOnlyCount, allowlistedCount)

	// Explicit spot checks for the previously missed thread/message/feedback
	// and case-item mutation routes plus the allowlisted report endpoint.
	for _, key := range []string{
		"POST /api/v1/supervisor/threads",
		"POST /api/v1/supervisor/threads/{id}/messages",
		"PUT /api/v1/supervisor/threads/{id}/messages/{messageId}/feedback",
		"DELETE /api/v1/supervisor/threads/{id}/messages/{messageId}/feedback",
		"POST /api/v1/assistant/threads",
		"POST /api/v1/assistant/threads/{id}/messages",
		"PUT /api/v1/assistant/threads/{id}/messages/{messageId}/feedback",
		"DELETE /api/v1/assistant/threads/{id}/messages/{messageId}/feedback",
		"PATCH /api/v1/runs/{id}/case-items/{itemID}",
		"POST /api/v1/engagements/{id}/threads",
	} {
		require.True(t, declared[key], "operator-only mutation route %s missing from declarative matrix", key)
		disposition, ok := classifyNonGetAPIRoute(strings.SplitN(key, " ", 2)[0], strings.SplitN(key, " ", 2)[1], declared, allowlisted)
		require.True(t, ok, key)
		require.Equal(t, mutationDispositionOperatorOnly, disposition, key)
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
	for _, path := range []string{"/api/v1/readyz", "/api/v1/version"} {
		_, ok := engine.OperatorOnlyAPIRoute(http.MethodGet, path)
		require.False(t, ok, "%s must not be declared operator-only", path)
	}
	require.False(t, engine.IsOperatorOnlyAction("http_fetch"))
	require.True(t, engine.IsOperatorOnlyAction("approve_crypto_proof"))
	for _, surface := range engine.OperatorOnlyMatrix() {
		require.False(t, surface.Action == "")
	}
}

func TestOperatorOnlyAuditHelperRejectsUnclassifiedMutation(t *testing.T) {
	declared := map[string]bool{
		"POST /api/v1/synthetic/operator": true,
	}
	allowlisted := map[string]string{
		"POST /api/v1/synthetic/allowed": "documented agent workflow reason",
	}
	disposition, ok := classifyNonGetAPIRoute(http.MethodPost, "/api/v1/synthetic/operator", declared, allowlisted)
	require.True(t, ok)
	require.Equal(t, mutationDispositionOperatorOnly, disposition)

	disposition, ok = classifyNonGetAPIRoute(http.MethodPost, "/api/v1/synthetic/allowed", declared, allowlisted)
	require.True(t, ok)
	require.Equal(t, mutationDispositionAllowlisted, disposition)

	disposition, ok = classifyNonGetAPIRoute(http.MethodPost, "/api/v1/synthetic/unclassified", declared, allowlisted)
	require.False(t, ok, "synthetic unclassified mutation must fail classification")
	require.Equal(t, "unclassified", disposition)

	_, ok = classifyNonGetAPIRoute(http.MethodPatch, "/api/v1/synthetic/operator", declared, allowlisted)
	require.False(t, ok, "method must match operator-only declaration")

	disposition, ok = classifyNonGetAPIRoute(http.MethodGet, "/api/v1/synthetic/read", declared, allowlisted)
	require.True(t, ok)
	require.Equal(t, mutationDispositionRead, disposition)
}

package toolexec

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

func reconMatcher(t *testing.T) *scope.Matcher {
	t.Helper()
	m, err := scope.Compile([]domain.ScopeRule{
		{ID: "allow-domain", Type: domain.ScopeDomain, Value: "example.com"},
		{ID: "exclude-bad", Type: domain.ScopeExclude, Value: "bad.example.com"},
	})
	require.NoError(t, err)
	return m
}

func TestCheckReconScopePassiveTools(t *testing.T) {
	matcher := reconMatcher(t)
	t.Run("subfinder", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "subfinder"}
		rec, err := checkReconScope(m, matcher, map[string]any{"domain": "example.com"})
		require.NoError(t, err)
		require.True(t, rec.Allowed)
		_, err = checkReconScope(m, matcher, map[string]any{"domain": "bad.example.com"})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"domain": "other.org"})
		require.ErrorIs(t, err, ErrScopeDenied)
	})
	t.Run("gau", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "gau"}
		_, err := checkReconScope(m, matcher, map[string]any{"domain": "example.com"})
		require.NoError(t, err)
		_, err = checkReconScope(m, matcher, map[string]any{"domain": "bad.example.com"})
		require.ErrorIs(t, err, ErrScopeDenied)
	})
	t.Run("dnsx", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "dnsx"}
		_, err := checkReconScope(m, matcher, map[string]any{"domains": []string{"a.example.com", "b.example.com"}})
		require.NoError(t, err)
		_, err = checkReconScope(m, matcher, map[string]any{"domains": []string{"a.example.com", "bad.example.com"}})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"domains": []any{"a.example.com", 7}})
		require.ErrorIs(t, err, ErrScopeDenied)
	})
	t.Run("httpx", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "httpx"}
		_, err := checkReconScope(m, matcher, map[string]any{"targets": []string{"https://app.example.com/path", "api.example.com"}})
		require.NoError(t, err)
		_, err = checkReconScope(m, matcher, map[string]any{"targets": []string{"https://bad.example.com/"}})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"targets": []string{"https://user:pass@example.com/"}})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"targets": []string{"https://example.com\x00/"}})
		require.ErrorIs(t, err, ErrScopeDenied)
	})
	t.Run("katana", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "katana"}
		_, err := checkReconScope(m, matcher, map[string]any{"urls": []string{"https://app.example.com/"}})
		require.NoError(t, err)
		_, err = checkReconScope(m, matcher, map[string]any{"urls": []string{"https://other.org/"}})
		require.ErrorIs(t, err, ErrScopeDenied)
	})
	t.Run("empty matcher fails closed", func(t *testing.T) {
		empty, err := scope.Compile(nil)
		require.NoError(t, err)
		_, err = checkReconScope(toolcatalog.Manifest{Name: "subfinder"}, empty, map[string]any{"domain": "example.com"})
		require.ErrorIs(t, err, ErrScopeDenied)
	})
}

func TestBuildScopeCheckReconPassive(t *testing.T) {
	matcher := reconMatcher(t)
	raw, err := buildScopeCheck("subfinder", matcher, map[string]any{"domain": "example.com"})
	require.NoError(t, err)
	var rec scopeCheckRecord
	require.NoError(t, json.Unmarshal([]byte(raw), &rec))
	require.True(t, rec.Allowed)
	require.Equal(t, "allow-domain", rec.MatchedRuleID)

	raw, err = buildScopeCheck("httpx", matcher, map[string]any{"targets": []string{"app.example.com"}})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(raw), &rec))
	require.True(t, rec.Allowed)

	_, err = buildScopeCheck("httpx", matcher, map[string]any{"targets": []string{"https://bad.example.com/"}})
	require.ErrorIs(t, err, ErrScopeDenied)
}

func TestReconStagedInputs(t *testing.T) {
	t.Run("dnsx exact bytes and dedupe", func(t *testing.T) {
		inputs, err := reconStagedInputs(toolcatalog.Manifest{Name: "dnsx"}, map[string]any{
			"domains": []any{"b.example.com", "a.example.com", "b.example.com"},
		})
		require.NoError(t, err)
		require.Len(t, inputs, 1)
		require.Equal(t, "b.example.com\na.example.com\n", string(inputs[toolcatalog.ReconStagedTargetsPath]))
	})
	t.Run("httpx and katana staging", func(t *testing.T) {
		inputs, err := reconStagedInputs(toolcatalog.Manifest{Name: "httpx"}, map[string]any{
			"targets": []any{"https://app.example.com/", "https://www.example.com/"},
		})
		require.NoError(t, err)
		require.Equal(t, "https://app.example.com/\nhttps://www.example.com/\n", string(inputs[toolcatalog.ReconStagedTargetsPath]))

		inputs, err = reconStagedInputs(toolcatalog.Manifest{Name: "katana"}, map[string]any{
			"urls": []any{"https://app.example.com/"},
		})
		require.NoError(t, err)
		require.Equal(t, "https://app.example.com/\n", string(inputs[toolcatalog.ReconStagedTargetsPath]))
	})
	t.Run("rejections", func(t *testing.T) {
		cases := []struct {
			name string
			tool string
			args map[string]any
		}{
			{"newline injection", "httpx", map[string]any{"targets": []any{"app.example.com\n-evil"}}},
			{"cr injection", "httpx", map[string]any{"targets": []any{"app.example.com\r-evil"}}},
			{"nul injection", "httpx", map[string]any{"targets": []any{"app.example.com\x00"}}},
			{"leading dash", "httpx", map[string]any{"targets": []any{"-o"}}},
			{"empty target", "httpx", map[string]any{"targets": []any{""}}},
			{"too many targets", "httpx", map[string]any{"targets": make51Targets()}},
			{"non-string", "dnsx", map[string]any{"domains": []any{42}}},
			{"missing field", "katana", map[string]any{"depth": 1}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := reconStagedInputs(toolcatalog.Manifest{Name: tc.tool}, tc.args)
				require.Error(t, err)
			})
		}
	})
	t.Run("non-recon tool returns nil", func(t *testing.T) {
		inputs, err := reconStagedInputs(toolcatalog.Manifest{Name: "http_fetch"}, map[string]any{"url": "https://example.com/"})
		require.NoError(t, err)
		require.Nil(t, inputs)
	})
}

func make51Targets() []any {
	out := make([]any, 51)
	for i := range out {
		out[i] = "https://h.example.com/"
	}
	return out
}

func TestPrepareRunStagesReconReadOnlyInputs(t *testing.T) {
	h := newHarness(t)
	m := reconManifestForTest(t, "httpx")
	raw := json.RawMessage(`{"targets":["https://app.example.com/"]}`)
	argsObj, err := m.ValidateArgs(raw)
	require.NoError(t, err)
	argv, err := m.BuildArgs(raw)
	require.NoError(t, err)
	prep, err := h.ex.prepareRun(h.ctx, m, argsObj, argv, "", h.engagement.ID, domain.ToolInvocation{}, "")
	require.NoError(t, err)
	require.Equal(t, "https://app.example.com/\n", string(prep.readOnlyFiles[toolcatalog.ReconStagedTargetsPath]))
	require.Nil(t, prep.files, "staged targets must never be writable Files")
}

func reconManifestForTest(t *testing.T, name string) toolcatalog.Manifest {
	t.Helper()
	m, ok := toolcatalog.Get(name)
	require.True(t, ok, "missing manifest %s", name)
	return m
}

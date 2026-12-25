package osinttools

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func TestValidateArgs(t *testing.T) {
	canonical, err := ValidateArgs(json.RawMessage(`{"provider":"crtsh","domain":"Example.COM"}`))
	require.NoError(t, err)
	require.Equal(t, `{"domain":"example.com","limit":25,"provider":"crtsh"}`, string(canonical))

	canonical, err = ValidateArgs(json.RawMessage(`{"domain":"api.example.com","limit":100,"provider":"shodan"}`))
	require.NoError(t, err)
	require.Equal(t, `{"domain":"api.example.com","limit":100,"provider":"shodan"}`, string(canonical))

	canonical, err = ValidateArgs(json.RawMessage(`{"provider":"securitytrails","domain":"example.com","limit":1}`))
	require.NoError(t, err)
	require.Equal(t, `{"domain":"example.com","limit":1,"provider":"securitytrails"}`, string(canonical))

	for _, raw := range []string{
		``, `{}`, `[]`, `null`,
		`{"provider":"crtsh"}`, `{"domain":"example.com"}`,
		`{"provider":"nvd","domain":"example.com"}`,
		`{"provider":"CRTSH","domain":"example.com"}`,
		`{"provider":"crtsh","domain":"127.0.0.1"}`,
		`{"provider":"crtsh","domain":"https://example.com"}`,
		`{"provider":"crtsh","domain":"example.com/path"}`,
		`{"provider":"crtsh","domain":"sk-live-secret.example.com"}`,
		`{"provider":"crtsh","domain":"example.com","limit":0}`,
		`{"provider":"crtsh","domain":"example.com","limit":101}`,
		`{"provider":"crtsh","domain":"example.com","limit":-1}`,
		`{"provider":"crtsh","domain":"example.com","limit":"25"}`,
		`{"provider":"crtsh","domain":"example.com","extra":true}`,
		`{"provider":"crtsh","domain":"example.com"} trailing`,
	} {
		_, err := ValidateArgs(json.RawMessage(raw))
		require.Error(t, err, "args %q must be rejected", raw)
	}
}

func TestPolicyMeta(t *testing.T) {
	// Conservative default for empty/missing/unparseable/unknown provider.
	conservative := policy.ToolMeta{
		Name: "osint_lookup", Pack: policy.PackReconExt, Class: policy.ClassPassive,
		Risk: "medium", NetworkMode: "research", ApprovalClass: "recon",
		ActionKey: "_default", RequiresApproval: true, PassiveSource: "",
	}
	for _, raw := range []json.RawMessage{
		nil, json.RawMessage(`{}`), json.RawMessage(`not-json`),
		json.RawMessage(`{"provider":"unknown"}`),
	} {
		meta, err := PolicyMeta(raw)
		require.NoError(t, err)
		require.Equal(t, conservative, meta, "args %s", raw)
	}
	// Low providers: low risk, passive token, no approval requirement.
	for _, provider := range []string{"crtsh", "urlscan"} {
		meta, err := PolicyMeta(json.RawMessage(`{"provider":"` + provider + `","domain":"example.com"}`))
		require.NoError(t, err)
		require.Equal(t, "low", meta.Risk)
		require.False(t, meta.RequiresApproval)
		require.Equal(t, "osint:"+provider, meta.PassiveSource)
		require.Equal(t, policy.PackReconExt, meta.Pack)
		require.Equal(t, policy.ClassPassive, meta.Class)
		require.Equal(t, "research", meta.NetworkMode)
		require.Equal(t, "recon", meta.ApprovalClass)
		require.Equal(t, "_default", meta.ActionKey)
	}
	// Medium providers: medium risk, passive token, approval required.
	for _, provider := range []string{"shodan", "censys", "securitytrails"} {
		meta, err := PolicyMeta(json.RawMessage(`{"provider":"` + provider + `","domain":"example.com"}`))
		require.NoError(t, err)
		require.Equal(t, "medium", meta.Risk)
		require.True(t, meta.RequiresApproval)
		require.Equal(t, "osint:"+provider, meta.PassiveSource)
	}
}

func TestSanitizeScope(t *testing.T) {
	eng := domain.Engagement{ID: "eng-1"}
	rules := []domain.ScopeRule{
		{ID: "allow", Type: domain.ScopeDomain, Value: "example.com"},
		{ID: "exclude", Type: domain.ScopeExclude, Value: "bad.example.com"},
	}
	canonical := json.RawMessage(`{"domain":"api.example.com","limit":25,"provider":"crtsh"}`)
	out, err := Sanitize(canonical, eng, rules, nil)
	require.NoError(t, err)
	require.Equal(t, canonical, out)

	_, err = Sanitize(json.RawMessage(`{"domain":"bad.example.com","limit":25,"provider":"crtsh"}`), eng, rules, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scope denied")

	_, err = Sanitize(json.RawMessage(`{"domain":"other.org","limit":25,"provider":"crtsh"}`), eng, rules, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scope denied")

	// Empty scope fails closed.
	_, err = Sanitize(canonical, eng, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scope denied")

	// Invalid canonical args fail.
	_, err = Sanitize(json.RawMessage(`{"domain":"127.0.0.1","limit":25,"provider":"crtsh"}`), eng, rules, nil)
	require.Error(t, err)
	_, err = Sanitize(json.RawMessage(`{"domain":"example.com","limit":25,"provider":"nope"}`), eng, rules, nil)
	require.Error(t, err)
}

func TestSchemaStrict(t *testing.T) {
	var schema map[string]any
	require.NoError(t, json.Unmarshal([]byte(SchemaJSON), &schema))
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])
	require.Equal(t, []any{"provider", "domain"}, schema["required"])
	props := schema["properties"].(map[string]any)
	require.Equal(t, []any{"crtsh", "urlscan", "shodan", "censys", "securitytrails"}, props["provider"].(map[string]any)["enum"])
	require.Equal(t, float64(253), props["domain"].(map[string]any)["maxLength"])
	require.Equal(t, float64(25), props["limit"].(map[string]any)["default"])
	require.Equal(t, float64(100), props["limit"].(map[string]any)["maximum"])
}

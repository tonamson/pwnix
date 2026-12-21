package toolexec

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

func TestParseCloudAllToolParsersFixturesAndSecrets(t *testing.T) {
	cases := []struct {
		tool    string
		parser  string
		fixture string
	}{
		{"prowler_scan", "prowler-json", "prowler_ocsf.json"},
		{"scoutsuite_scan", "scoutsuite-json", "scoutsuite.json"},
		{"pacu_action", "pacu-json", "pacu.json"},
		{"stratus_run", "stratus-json", "stratus_detonate_cleanup.json"},
		{"cloud_enum_scan", "cloud-enum-json", "cloud_enum.jsonl"},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			raw, parsed := parseCloudFixture(t, tc.parser, tc.fixture, parsedOutputDefaultMaxBytes)
			require.Equal(t, tc.parser, parsed.Tool)
			require.True(t, json.Valid([]byte(raw)))
			require.NotContains(t, raw, "AKIAIOSFODNN7EXAMPLE")
			require.NotContains(t, raw, "supersecret")
			require.NotContains(t, raw, "scoutsecret")
		})
	}
	// All cloud manifests remain parseable by the registered parser names.
	for _, name := range []string{"prowler_scan", "scoutsuite_scan", "pacu_action", "stratus_run", "cloud_enum_scan"} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, name)
		require.NotNil(t, lookupParserNamed(m.OutputParser), name)
		require.NotNil(t, lookupFileParserNamed(name), name)
	}
}

func TestCloudAllowlistManifestScopeAndApprovalBinding(t *testing.T) {
	// Cloud tools are not package-level allowlisted as arbitrary shell; each
	// manifest declares fixed argv and strict action/technique allowlists.
	for _, name := range []string{"pacu_action", "stratus_run"} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, name)
		require.Equal(t, policy.PackCloud, m.Pack)
		require.True(t, m.UsesCredentials)
		require.Equal(t, false, m7SchemaTopAdditional(t, m))
	}
	// Stratus rejects unknown techniques pre-approval.
	m, _ := toolcatalog.Get("stratus_run")
	_, err := m.BuildArgs(json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","technique_id":"aws.unknown"}`), m7CloudBuildContextT())
	require.Error(t, err)
	// cloud_enum rejects keyword injection pre-approval.
	enum, _ := toolcatalog.Get("cloud_enum_scan")
	_, err = enum.BuildArgs(json.RawMessage(`{"keyword":"acme;rm -rf /"}`), toolcatalog.ArgBuildContext{})
	require.Error(t, err)
}

func m7SchemaTopAdditional(t *testing.T, m toolcatalog.Manifest) any {
	t.Helper()
	var top map[string]any
	require.NoError(t, json.Unmarshal(m.InputSchema, &top))
	return top["additionalProperties"]
}

func m7CloudBuildContextT() toolcatalog.ArgBuildContext {
	return toolcatalog.ArgBuildContext{
		CloudProvider: "aws", CloudProviderAccountID: "123456789012",
		CloudAccountID: "acct_abc123", Region: "us-east-1",
		Endpoint: "https://cloud.example.test", CredentialRef: "cred_abc123",
	}
}

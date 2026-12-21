package playbooks

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCloudPlaybook(t *testing.T) {
	spec, err := LoadCatalogSpec("cloud-audit-emulation")
	require.NoError(t, err)
	require.Equal(t, "cloud", spec.Profile)
	require.Equal(t, "lab", spec.Environment)
	require.NotEmpty(t, spec.License)
	require.NotEmpty(t, spec.LicenseNote)
	require.Len(t, spec.Techniques, 4)

	byID := map[string]PlaybookTechnique{}
	for _, tech := range spec.Techniques {
		byID[tech.ID] = tech
		require.True(t, IsVerifiedTechnique(tech.ID), tech.ID)
		require.NotEmpty(t, tech.ToolAllowlist, tech.ID)
		require.NotEmpty(t, tech.Detection, tech.ID)
		require.NotEmpty(t, tech.Verification, tech.ID)
		for _, tool := range tech.ToolAllowlist {
			require.Contains(t, []string{"prowler_scan", "scoutsuite_scan", "pacu_action", "stratus_run", "cloud_enum_scan"}, tool)
		}
	}
	require.Contains(t, byID["T1526"].ToolAllowlist, "prowler_scan")
	require.Contains(t, byID["T1526"].ToolAllowlist, "cloud_enum_scan")
	require.Equal(t, []string{"pacu_action"}, byID["T1078.004"].ToolAllowlist)
	require.Equal(t, []string{"stratus_run"}, byID["T1537"].ToolAllowlist)
	require.Equal(t, []string{"stratus_run"}, byID["T1530"].ToolAllowlist)
	require.True(t, byID["T1537"].Inputs["cleanup"].(bool))
	require.Equal(t, []string{"cloud_write"}, byID["T1537"].StepUpClasses)
	require.NotEmpty(t, byID["T1537"].Cleanup)
	require.NotEmpty(t, byID["T1530"].Cleanup)

	// Params use vault credential/account IDs only; no legacy cloud-ref name.
	paramNames := map[string]bool{}
	types := map[string]string{}
	for _, p := range spec.Params {
		paramNames[p.Name] = true
		types[p.Name] = p.Type
	}
	for _, want := range []string{"provider", "account", "region", "credential_ref"} {
		require.True(t, paramNames[want], want)
	}
	require.Equal(t, "credential_ref", types["credential_ref"])
	require.Equal(t, "cloud_account_id", types["account"])
	require.NotContains(t, paramNames, "cloud_ref")
	require.NotContains(t, paramNames, "cloud_credential_ref")
	require.NotContains(t, paramNames, "legacy_cloud_account_id")

	params := map[string]string{
		"provider": "aws", "account": "123456789012", "region": "us-east-1", "credential_ref": "cred-cloud-1",
	}
	require.NoError(t, ValidateSpec(spec))
	require.NoError(t, ValidateParams(spec, params))
	compiled, err := CompileWithContext(spec, params, "pb-cloud-audit")
	require.NoError(t, err)
	require.Len(t, compiled.Plan.AddNodes, len(spec.Techniques)+1)
	// No secret literal embedded in inputs.
	require.NotContains(t, string(mustMarshalSpec(t, spec)), "AKIA")
}

func mustMarshalSpec(t *testing.T, spec PlaybookSpec) []byte {
	t.Helper()
	b, err := MarshalSpec(spec)
	require.NoError(t, err)
	return b
}

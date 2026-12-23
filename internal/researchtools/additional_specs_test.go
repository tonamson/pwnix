package researchtools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdditionalResearchToolSpecsSchemasAndRoleAllowlists(t *testing.T) {
	want := []struct {
		name     string
		roles    []string
		readOnly bool
	}{
		{ToolResearchSourceBuild, []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev}, false},
		{ToolResearchStaticScan, []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev}, false},
		{ToolResearchPatchSearch, []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev}, true},
		{ToolResearchVariantAnalyze, []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev}, false},
		{ToolResearchFuzzRun, []string{RoleVulnResearcher, RoleExploitDev}, false},
		{ToolResearchCrashTriage, []string{RoleVulnResearcher, RoleExploitDev, RolePOCVerifier}, false},
		{ToolResearchExperimentRun, []string{RoleVulnResearcher, RoleExploitDev}, false},
		{ToolResearchOASTSession, []string{"recon", RoleVulnResearcher, RoleExploitDev}, false},
		{ToolResearchOASTInteractions, []string{"recon", RoleVulnResearcher, RoleExploitDev}, true},
		{ToolResearchVerifySubmit, []string{RolePOCVerifier}, false},
		{ToolResearchCandidateReport, []string{RoleVulnResearcher, RolePOCVerifier, RoleReporter}, true},
	}
	all := AllSpecs()
	byName := map[string]Spec{}
	for _, spec := range all {
		byName[spec.Name] = spec
	}
	for _, tc := range want {
		spec, ok := Get(tc.name)
		require.True(t, ok, tc.name)
		require.Equal(t, spec, byName[tc.name], tc.name)
		require.Equal(t, PackResearch, spec.Pack, tc.name)
		require.Equal(t, ClassInternal, spec.Class, tc.name)
		require.Equal(t, NetworkModeLocal, spec.NetworkMode, tc.name)
		require.ElementsMatch(t, tc.roles, spec.AllowedRoles, tc.name)
		wantApproval := tc.name == ToolResearchOASTSession || tc.name == ToolResearchVerifySubmit
		require.Equal(t, wantApproval, spec.RequiresApproval, tc.name)
		if tc.name == ToolResearchOASTSession {
			require.Equal(t, "high", spec.Risk, tc.name)
			require.Equal(t, "oast_listener", spec.ActionClass, tc.name)
		}
		if tc.name == ToolResearchVerifySubmit {
			require.Equal(t, "high", spec.Risk, tc.name)
			require.Equal(t, "poc_replay", spec.ActionClass, tc.name)
		}
		require.True(t, IsTool(tc.name), tc.name)

		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.InputSchema, &schema), tc.name)
		require.Equal(t, "object", schema["type"], tc.name)
		require.Equal(t, false, schema["additionalProperties"], tc.name)
		require.Contains(t, schema, "properties", tc.name)
		props := schema["properties"].(map[string]any)
		require.NotContains(t, props, "approval_id", tc.name)
		require.NotContains(t, props, "approval_hash", tc.name)
		require.Contains(t, props, "engagement_id", tc.name)

		// Source_* role matrix remains unchanged: new tools never widen it.
		for _, role := range []string{RoleSupervisor, RolePlanner, RoleReporter, RoleCurator} {
			if tc.name == ToolResearchCandidateReport && role == RoleReporter {
				continue
			}
			if tc.name == ToolResearchCandidateReport {
				continue
			}
			require.False(t, spec.AllowsRole(role), "%s must deny %s", tc.name, role)
		}
	}

	// OAST tools include recon in their exact role matrix.
	for _, name := range []string{ToolResearchOASTSession, ToolResearchOASTInteractions} {
		spec, ok := Get(name)
		require.True(t, ok, name)
		require.True(t, spec.AllowsRole("recon"), name)
		require.False(t, spec.AllowsRole(RoleCodeAnalyst), name)
	}

	// Source_* roles unchanged.
	for _, name := range []string{
		ToolSourceSearch, ToolSourceRead, ToolSourceSymbol, ToolSourceCallgraph,
		ToolSourceRoutes, ToolSourceSBOM, ToolSourceSecretScan, ToolSourceDiff,
		ToolSourcePatchVariant,
	} {
		spec, ok := Get(name)
		require.True(t, ok, name)
		require.ElementsMatch(t, []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev}, spec.AllowedRoles, name)
		require.False(t, spec.AllowsRole(RolePOCVerifier), name)
	}

	invalid := []struct {
		name string
		args string
	}{
		{ToolResearchSourceBuild, `{}`},
		{ToolResearchSourceBuild, `{"engagement_id":"e","source_asset_id":"a","extra":1}`},
		{ToolResearchSourceBuild, `{"engagement_id":"e","source_asset_id":"a","approval_id":"x","approval_hash":"y"}`},
		{ToolResearchSourceBuild, `{"engagement_id":"e","source_asset_id":"a","profile":"bogus"}`},
		{ToolResearchSourceBuild, `{"engagement_id":"e","source_asset_id":"a","timeout_s":0}`},
		{ToolResearchSourceBuild, `{"engagement_id":"e","source_asset_id":"a","network_mode":"internet"}`},
		{ToolResearchStaticScan, `{"engagement_id":"e","source_asset_id":"a","analyzer":"all"}`},
		{ToolResearchStaticScan, `{"engagement_id":"e","source_asset_id":"a","ruleset":"` + strings.Repeat("r", 129) + `"}`},
		{ToolResearchPatchSearch, `{"engagement_id":"e"}`},
		{ToolResearchPatchSearch, `{"engagement_id":"e","query":"x","cve_id":"2024-1"}`},
		{ToolResearchPatchSearch, `{"engagement_id":"e","query":"x","limit":21}`},
		{ToolResearchVariantAnalyze, `{"engagement_id":"e","source_asset_id":"a"}`},
		{ToolResearchFuzzRun, `{"engagement_id":"e","source_asset_id":"a","harness_artifact_id":"h","engine":"bogus"}`},
		{ToolResearchFuzzRun, `{"engagement_id":"e","source_asset_id":"a","harness_artifact_id":"h","engine":"go_fuzz","budget_json":"` + strings.Repeat("x", 8193) + `"}`},
		{ToolResearchFuzzRun, `{"engagement_id":"e","source_asset_id":"a","harness_artifact_id":"h","engine":"go_fuzz","budget_json":"{\"approval_id\":\"x\"}"}`},
		{ToolResearchExperimentRun, `{"engagement_id":"e","kind":"differential","budget_json":"{\"baseline\":{\"approval_id\":\"x\"}}"}`},
		{ToolResearchExperimentRun, `{"engagement_id":"e","kind":"generic","budget_json":"{\"approval_hash\":\"deadbeef\"}"}`},
		{ToolResearchCrashTriage, `{"engagement_id":"e","campaign_id":"c"}`},
		{ToolResearchExperimentRun, `{"engagement_id":"e","kind":"bogus"}`},
		{ToolResearchOASTSession, `{"engagement_id":"e","op":"poll"}`},
		{ToolResearchOASTSession, `{"engagement_id":"e","op":"start","ttl_s":59}`},
		{ToolResearchOASTInteractions, `{"engagement_id":"e","session_id":"s","limit":51}`},
		{ToolResearchVerifySubmit, `{"engagement_id":"e","finding_id":"f"}`},
		{ToolResearchVerifySubmit, `{"engagement_id":"e","finding_id":"f","poc_artifact_id":"p","lab_replay":"yes"}`},
		{ToolResearchCandidateReport, `{"engagement_id":"e","kind":"bogus"}`},
		{ToolResearchCandidateReport, `{"engagement_id":"e","kind":"cve_candidate","limit":0}`},
	}
	for _, tc := range invalid {
		_, err := ValidateArgs(tc.name, json.RawMessage(tc.args))
		require.Error(t, err, "%s %s", tc.name, tc.args)
	}

	valid := []struct {
		name string
		args string
	}{
		{ToolResearchSourceBuild, `{"engagement_id":"e","source_asset_id":"a"}`},
		{ToolResearchSourceBuild, `{"engagement_id":"e","source_asset_id":"a","profile":"go_build","timeout_s":600,"network_mode":"internal_mirror"}`},
		{ToolResearchStaticScan, `{"engagement_id":"e","source_asset_id":"a","analyzer":"codeql","ruleset":"default"}`},
		{ToolResearchPatchSearch, `{"engagement_id":"e","query":"heap overflow","cve_id":"CVE-2026-1234","limit":20}`},
		{ToolResearchVariantAnalyze, `{"engagement_id":"e","source_asset_id":"a","patch_id":"p"}`},
		{ToolResearchFuzzRun, `{"engagement_id":"e","source_asset_id":"a","harness_artifact_id":"h","engine":"go_fuzz","budget_json":"{\"fuzz_time_seconds\":10}","timeout_s":30}`},
		{ToolResearchCrashTriage, `{"engagement_id":"e","campaign_id":"c","crash_id":"x"}`},
		{ToolResearchExperimentRun, `{"engagement_id":"e","kind":"differential","source_asset_id":"a","hypothesis_id":"h","target_ref":"http://app.example.test/","budget_json":"{}"}`},
		{ToolResearchOASTSession, `{"engagement_id":"e","op":"start","ttl_s":3600}`},
		{ToolResearchOASTInteractions, `{"engagement_id":"e","session_id":"s","limit":50}`},
		{ToolResearchVerifySubmit, `{"engagement_id":"e","finding_id":"f","poc_artifact_id":"p","lab_replay":true}`},
		{ToolResearchCandidateReport, `{"engagement_id":"e","kind":"kev_candidate","limit":20}`},
	}
	for _, tc := range valid {
		canon, err := ValidateArgs(tc.name, json.RawMessage(tc.args))
		require.NoError(t, err, "%s %s", tc.name, tc.args)
		require.True(t, json.Valid(canon), tc.name)
	}
}

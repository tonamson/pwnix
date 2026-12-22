package agents

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/gateway"
)

func TestResearchRolesConstantsValidWorkerRolesAndPlanner(t *testing.T) {
	require.Equal(t, "code_analyst", RoleCodeAnalyst)
	require.Equal(t, "vuln_researcher", RoleVulnResearcher)
	require.Equal(t, "exploit_dev", RoleExploitDev)
	require.Equal(t, "poc_verifier", RolePOCVerifier)

	for _, role := range []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev, RolePOCVerifier} {
		require.True(t, ValidWorkerRole(role), role)
		require.Contains(t, workerRolesList(), role)
		require.Contains(t, plannerOutputSchema, role)
		plan := PlanResult{AddNodes: []PlanNode{{
			Title: "research-" + role, AgentRole: role,
			Instructions: "analyze within approved scope", ExpectedOutput: "grounded advisory", SuccessCriteria: "evidence-backed",
		}}}
		require.NoError(t, ValidatePlan(plan), role)
		require.Contains(t, plannerSystemPrompt(), role)
		require.Contains(t, supervisorSystemPrompt(), role)
	}
	require.Contains(t, KBToolRoles(), RoleCodeAnalyst)
	for _, role := range []string{RoleSupervisor, RolePlanner, RoleReporter, RoleCurator, RolePOCVerifier, RoleExploitDev} {
		require.NotContains(t, KBToolRoles(), role)
	}
	for _, invalid := range []string{"supervisor", "planner", "reporter", "curator", "code-analyst", "CODE_ANALYST", " code_analyst"} {
		require.False(t, ValidWorkerRole(invalid), invalid)
	}
}

func TestResearchPromptVersionAndRoleBoundary(t *testing.T) {
	require.Equal(t, "u5-v1", PromptVersionResearch)
	for _, role := range []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev, RolePOCVerifier} {
		prompt := ResearchPrompt(role)
		require.Contains(t, prompt, PromptVersionResearch)
		require.Contains(t, prompt, role)
		require.Contains(t, strings.ToLower(prompt), "credential_ref")
		require.Contains(t, strings.ToLower(prompt), "untrusted")
		require.NotContains(t, prompt, "<<<UNTRUSTED:")
		workerPrompt := workerSystemPrompt(role, "goal", "instructions", "criteria")
		require.Contains(t, workerPrompt, PromptVersionResearch)
		require.Contains(t, workerPrompt, strings.TrimSpace(ResearchPrompt(role)))
		require.True(t, strings.HasSuffix(workerPrompt, workerOutputSchema))
	}
	require.Contains(t, strings.ToLower(ResearchPrompt(RoleCodeAnalyst)), "no sandbox")
	require.Contains(t, strings.ToLower(ResearchPrompt(RoleCodeAnalyst)), "poc_runner")
	require.Contains(t, strings.ToLower(ResearchPrompt(RoleVulnResearcher)), "raw network")
	require.Contains(t, strings.ToLower(ResearchPrompt(RoleExploitDev)), "approval")
	require.Contains(t, strings.ToLower(ResearchPrompt(RolePOCVerifier)), "two")

	// User-message builder keeps untrusted content inside nonce delimiters and
	// redacts secret-shaped values before wrapping.
	msg := ResearchPromptUserMessage(RoleCodeAnalyst, "inspect AKIAIOSFODNN7EXAMPLE and password=Sup3rSecret!", "nonce-123", map[string]string{
		"source": "file text password=Leak3dValue AKIAIOSFODNN7EXAMPLE",
	})
	require.NotContains(t, msg, "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, msg, "Sup3rSecret!")
	require.NotContains(t, msg, "Leak3dValue")
	require.Contains(t, msg, "<<<UNTRUSTED:nonce-123:source>>>")
	require.Contains(t, msg, "<<<END:nonce-123>>>")
	require.NotContains(t, ResearchPrompt(RoleCodeAnalyst), "nonce-123")
}

func TestResearchPromptParsersRedactSecretsInAllFields(t *testing.T) {
	const (
		awsSecret    = "AKIAIOSFODNN7EXAMPLE"
		tokenSecret  = "token=PromptTokSecret123"
		passwordSec  = "password=PromptPwdSecret456"
		bearerSecret = "Bearer PromptBearerSecret789"
	)
	secrets := []string{awsSecret, "PromptTokSecret123", "PromptPwdSecret456", "PromptBearerSecret789"}
	checkClean := func(label string, values ...string) {
		t.Helper()
		joined := strings.Join(values, "\n")
		for _, secret := range secrets {
			require.NotContains(t, joined, secret, label)
		}
	}

	hyp, err := ParseHypothesisProposal(`{"title":"` + passwordSec + `","vuln_class":"` + awsSecret + `","file":"src/` + tokenSecret + `.c","symbol":"` + awsSecret + `","line":1,"rationale":"` + bearerSecret + `","confidence":"high","experiment_plan":"` + passwordSec + `"}`)
	require.NoError(t, err)
	checkClean("hypothesis", hyp.Title, hyp.VulnClass, hyp.File, hyp.Symbol, hyp.Rationale, hyp.ExperimentPlan)

	variant, err := ParseVariantAssessment(`{"patch_id":"` + tokenSecret + `","source_asset_id":"` + awsSecret + `","file":"src/` + passwordSec + `.c","line":2,"confidence":"medium","reason":"` + bearerSecret + `"}`)
	require.NoError(t, err)
	checkClean("variant", variant.PatchID, variant.SourceAssetID, variant.File, variant.Reason)

	advisory, err := ParseCrashTriageAdvisory(`{"root_cause":"` + passwordSec + `","fault_class":"crash","confidence":"low","reasoning":"` + bearerSecret + `"}`)
	require.NoError(t, err)
	checkClean("crash advisory", advisory.RootCause, advisory.Reasoning)

	conclusion, err := ParseExperimentConclusion(`{"hypothesis_id":"` + tokenSecret + `","summary":"` + bearerSecret + `","next_step":"` + passwordSec + `","supported":true,"evidence_ids":["ev-1","` + awsSecret + `"]}`)
	require.NoError(t, err)
	checkClean("experiment conclusion", append([]string{conclusion.HypothesisID, conclusion.Summary, conclusion.NextStep}, conclusion.EvidenceIDs...)...)

	fix, err := ParseFixSuggestion(`{"root_cause":"` + passwordSec + `","fix_summary":"` + awsSecret + `","test_guidance":"` + bearerSecret + `","files":[{"path":"src/` + tokenSecret + `.c","recommendation":"` + passwordSec + `"}]}`)
	require.NoError(t, err)
	require.Len(t, fix.Files, 1)
	checkClean("fix suggestion", fix.RootCause, fix.FixSummary, fix.TestGuidance, fix.Files[0].Path, fix.Files[0].Recommendation)
}

func TestRunWorkerResearchRoleUsesVersionedPromptNoUntrustedOrSecretsInSystem(t *testing.T) {
	report := `{"status":"done","summary":"grounded advisory","observations":[],"hypotheses":[],"findings":[],"artifacts":[],"proposed_next":[]}`
	for _, role := range []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev, RolePOCVerifier} {
		gw := &fakeGateway{results: []gateway.CallResult{{Text: report}}}
		set := NewSet(gw)
		res, err := set.RunWorker(context.Background(), WorkerRequest{
			Call: testCallContext(), Role: role, Goal: "analyze source",
			Instructions: "stay in scope", SuccessCriteria: "strict JSON",
			CaseDigest:      "CASE_UNTRUSTED_SENTINEL",
			UntrustedDigest: "SOURCE_UNTRUSTED_SENTINEL password=PromptSecret999 AKIAIOSFODNN7EXAMPLE",
			Nonce:           "research-nonce-1", MaxIterations: 1,
		})
		require.NoError(t, err, role)
		require.Equal(t, ReportStatusDone, res.Report.Status)
		require.Len(t, gw.calls, 1)
		call := gw.calls[0]
		require.Equal(t, role, call.AgentRole)
		require.Equal(t, PromptVersionResearch, call.PromptVersion)
		require.Contains(t, call.Req.System, PromptVersionResearch)
		require.NotContains(t, call.Req.System, "CASE_UNTRUSTED_SENTINEL")
		require.NotContains(t, call.Req.System, "SOURCE_UNTRUSTED_SENTINEL")
		require.NotContains(t, call.Req.System, "PromptSecret999")
		require.NotContains(t, call.Req.System, "AKIAIOSFODNN7EXAMPLE")
		require.NotContains(t, call.Req.System, "<<<UNTRUSTED:research-nonce-1")
		user := messageTexts(call.Req.Messages)
		require.Contains(t, user, "<<<UNTRUSTED:research-nonce-1:case_digest>>>")
		require.Contains(t, user, "<<<UNTRUSTED:research-nonce-1:untrusted_digest>>>")
		require.Contains(t, user, "CASE_UNTRUSTED_SENTINEL")
		require.NotContains(t, user, "PromptSecret999")
		require.NotContains(t, user, "AKIAIOSFODNN7EXAMPLE")
		require.Empty(t, call.Req.Tools, "agent Set never injects tools; engine role matrix governs tool specs")
	}
}

func TestResearchPromptStrictJSONParsersAndValidators(t *testing.T) {
	hyp, err := ParseHypothesisProposal(`{"title":"memcpy overflow","vuln_class":"memory_corruption","file":"src/copy.c","symbol":"copy","line":12,"rationale":"unbounded strcpy","confidence":"HIGH","experiment_plan":"fuzz copy"}`)
	require.NoError(t, err)
	require.Equal(t, "high", hyp.Confidence)
	require.Equal(t, 12, hyp.Line)
	_, err = ParseHypothesisProposal(`{"title":"x","vuln_class":"x","file":"src/a.c","line":1,"rationale":"r","confidence":"high","extra":1}`)
	require.Error(t, err)
	_, err = ParseHypothesisProposal(`{"title":"x","vuln_class":"x","file":"../escape.c","line":1,"rationale":"r","confidence":"high"}`)
	require.Error(t, err)
	_, err = ParseHypothesisProposal(`{"title":"x","vuln_class":"x","file":"src/a.c","line":1,"rationale":"r","confidence":"certain"}`)
	require.Error(t, err)
	_, err = ParseHypothesisProposal(`{"title":"x","vuln_class":"x","file":"src/a.c","line":1,"rationale":"r","confidence":"high"} trailing`)
	require.Error(t, err)
	_, err = ParseHypothesisProposal(`{"title":"` + strings.Repeat("A", maxResearchTitle+1) + `","vuln_class":"x","file":"src/a.c","line":1,"rationale":"r","confidence":"high"}`)
	require.Error(t, err)

	variant, err := ParseVariantAssessment(`{"patch_id":"patch-1","source_asset_id":"asset-1","file":"src/a.c","line":3,"confidence":"medium","reason":"same pattern"}`)
	require.NoError(t, err)
	require.Equal(t, "medium", variant.Confidence)
	_, err = ParseVariantAssessment(`{"patch_id":"patch-1","source_asset_id":"asset-1","line":3,"confidence":"maybe","reason":"x"}`)
	require.Error(t, err)

	advisory, err := ParseCrashTriageAdvisory(`{"root_cause":"stack overflow","fault_class":"stack-buffer-overflow","confidence":"low","reasoning":"ASan trace"}`)
	require.NoError(t, err)
	require.Equal(t, "stack-buffer-overflow", advisory.FaultClass)
	_, err = ParseCrashTriageAdvisory(`{"root_cause":"x","fault_class":"made-up","confidence":"low","reasoning":"y"}`)
	require.Error(t, err)

	conclusion, err := ParseExperimentConclusion(`{"hypothesis_id":"hyp-1","summary":"supported","next_step":"verify","supported":true,"evidence_ids":["ev-1"]}`)
	require.NoError(t, err)
	require.True(t, conclusion.Supported)
	_, err = ParseExperimentConclusion(`{"hypothesis_id":"hyp-1","summary":"x","supported":false,"evidence_ids":["ev-1","ev-1"]}`)
	require.Error(t, err)
	tooMany := make([]string, maxResearchListItems+1)
	for i := range tooMany {
		tooMany[i] = "ev"
	}
	listJSON := `{"hypothesis_id":"hyp-1","summary":"x","supported":false,"evidence_ids":["` + strings.Join(tooMany, `","`) + `"]}`
	_, err = ParseExperimentConclusion(listJSON)
	require.Error(t, err)

	fix, err := ParseFixSuggestion(`{"root_cause":"strcpy overflow","fix_summary":"use strlcpy","test_guidance":"replay PoC","files":[{"path":"src/a.c","recommendation":"bounds check"}]}`)
	require.NoError(t, err)
	require.Len(t, fix.Files, 1)
	_, err = ParseFixSuggestion(`{"root_cause":"x","fix_summary":"y","files":[{"path":"../etc/passwd","recommendation":"z"}]}`)
	require.Error(t, err)
	_, err = ParseFixSuggestion(`{"root_cause":"x","fix_summary":"` + strings.Repeat("B", maxResearchLong+1) + `","files":[]}`)
	require.Error(t, err)
}

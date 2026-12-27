package agents

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/gateway"
)

func TestValidWorkerRoleIncludesSpecialistRoles(t *testing.T) {
	require.Equal(t, "lab_replay", RoleLabReplay)
	require.Equal(t, "rea_analyst", RoleREAAnalyst)

	for _, role := range []string{"lab_replay", "rea_analyst"} {
		require.True(t, ValidWorkerRole(role), role)
		require.Contains(t, workerRolesList(), role)
		require.NotContains(t, KBToolRoles(), role, "specialist roles must not receive kb_* internal tools")

		plan := PlanResult{AddNodes: []PlanNode{{
			Title: "node-" + role, AgentRole: role,
			Instructions: "do specialist work", ExpectedOutput: "evidence", SuccessCriteria: "verified",
		}}}
		require.NoError(t, ValidatePlan(plan), role)
	}
	require.Equal(t, "recon|analyst|exploit|verifier|lab_replay|rea_analyst|code_analyst|vuln_researcher|exploit_dev|poc_verifier|apt_operator|exploit_researcher", workerRolesList())

	plan := PlanResult{AddNodes: []PlanNode{{
		Title: "bad", AgentRole: "unknown", Instructions: "x", ExpectedOutput: "y", SuccessCriteria: "z",
	}}}
	require.Error(t, ValidatePlan(plan))

	for _, invalid := range []string{"", "supervisor", "planner", "reporter", "curator", "distiller", "assistant", "LAB_REPLAY", " lab_replay"} {
		require.False(t, ValidWorkerRole(invalid), "role %q must not be a worker role", invalid)
	}
}

func TestSpecialistWorkerPromptsComposeEmbeddedRoleSkill(t *testing.T) {
	for _, role := range []string{RoleLabReplay, RoleREAAnalyst} {
		skill, err := RoleSkill(role)
		require.NoError(t, err, role)
		prompt := workerSystemPrompt(role, "goal", "instructions", "criteria")
		require.Contains(t, prompt, strings.ToUpper(role)+" ROLE SKILL")
		require.Contains(t, prompt, strings.TrimSpace(skill.Content))
		require.Contains(t, prompt, "ROLE BOUNDARIES DOCTRINE")
		require.Contains(t, prompt, "IMPACT ESCALATION DOCTRINE")
		require.Contains(t, prompt, "LAB-FIRST OPSEC DOCTRINE")
		require.Contains(t, prompt, "REVERSE ENGINEERING DOCTRINE")
		require.Contains(t, prompt, "EVIDENCE CAPTURE DOCTRINE")
		require.True(t, strings.HasSuffix(prompt, workerOutputSchema), "output schema must be appended last")
	}

	labPrompt := workerSystemPrompt(RoleLabReplay, "g", "i", "c")
	require.NotContains(t, labPrompt, "# REA_ANALYST ROLE SKILL")
	require.Contains(t, strings.ToLower(labPrompt), "never touches live target")
	require.Contains(t, strings.ToLower(labPrompt), "isolated lab runtime")
	reaPrompt := workerSystemPrompt(RoleREAAnalyst, "g", "i", "c")
	require.NotContains(t, reaPrompt, "# LAB_REPLAY ROLE SKILL")
	require.Contains(t, strings.ToLower(reaPrompt), "rea_provider_unavailable")
	require.Contains(t, strings.ToLower(reaPrompt), "never calls live target exploitation")
}

func TestPlannerSchemaAndSkillExposeSpecialistRoleEnum(t *testing.T) {
	const wantEnum = `"agent_role": "recon|analyst|exploit|verifier|lab_replay|rea_analyst|code_analyst|vuln_researcher|exploit_dev|poc_verifier|apt_operator|exploit_researcher"`
	require.Contains(t, plannerOutputSchema, wantEnum)

	prompt := plannerSystemPrompt()
	require.Contains(t, prompt, wantEnum)
	for _, role := range []string{"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst", "code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier", "apt_operator", "exploit_researcher"} {
		require.Contains(t, prompt, role)
	}

	skill, err := RoleSkill(RolePlanner)
	require.NoError(t, err)
	lower := strings.ToLower(skill.Content)
	for _, want := range []string{
		"- lab_replay:", "- rea_analyst:", "isolated lab", "rea_provider_unavailable",
		"lab_context_required", "never live target", "capability skip",
	} {
		require.Contains(t, lower, want)
	}
}

func TestRunWorkerAcceptsSpecialistRoles(t *testing.T) {
	report := `{"status":"done","summary":"specialist work complete","observations":[],"hypotheses":[],"findings":[],"artifacts":[],"proposed_next":[]}`
	for _, role := range []string{RoleLabReplay, RoleREAAnalyst} {
		gw := &fakeGateway{results: []gateway.CallResult{{Text: report}}}
		set := NewSet(gw)
		res, err := set.RunWorker(context.Background(), WorkerRequest{
			Call: testCallContext(), Role: role, Goal: "g", Instructions: "i",
			SuccessCriteria: "c", Nonce: "n", MaxIterations: 1,
		})
		require.NoError(t, err, role)
		require.Equal(t, ReportStatusDone, res.Report.Status)
		require.Len(t, gw.calls, 1)
		require.Equal(t, role, gw.calls[0].AgentRole)
		require.Equal(t, PromptSchemaVersion, gw.calls[0].PromptVersion)
		require.Contains(t, gw.calls[0].Req.System, strings.ToUpper(role)+" ROLE SKILL")
	}
}

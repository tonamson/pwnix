package agents

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
)

func TestSupervisorCampaignToolSpecsOnlyOrchestration(t *testing.T) {
	specs := SupervisorToolSpecs()
	require.Len(t, specs, 21)

	byName := make(map[string]providers.ToolSpec, len(specs))
	for _, spec := range specs {
		byName[spec.Name] = spec
	}

	wantNew := map[string]struct {
		required []string
		props    []string
	}{
		ToolUpdateCampaignBrief: {
			required: []string{"engagement_id", "brief_json"},
			props:    []string{"engagement_id", "brief_json"},
		},
		ToolProposeScopeUpdate: {
			required: []string{"engagement_id", "delta_json", "attestation"},
			props:    []string{"engagement_id", "delta_json", "attestation"},
		},
		ToolProposeCampaignPlan: {
			required: []string{"engagement_id", "plan_json", "reason_json"},
			props:    []string{"engagement_id", "plan_json", "reason_json"},
		},
		ToolProposePlanUpdate: {
			required: []string{"engagement_id", "run_id", "update_json", "reason_json"},
			props:    []string{"engagement_id", "run_id", "update_json", "reason_json"},
		},
		ToolReviewCampaignProgress: {
			required: []string{"engagement_id"},
			props:    []string{"engagement_id"},
		},
		ToolCampaignConvergenceAudit: {
			required: []string{"engagement_id"},
			props:    []string{"engagement_id"},
		},
	}

	for name, want := range wantNew {
		spec, ok := byName[name]
		require.True(t, ok, "missing campaign tool spec %s", name)
		require.NotEmpty(t, spec.Description)
		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.InputSchema, &schema), name)
		assert.Equal(t, "object", schema["type"], name)
		assert.Equal(t, false, schema["additionalProperties"], name)
		requiredRaw, ok := schema["required"].([]any)
		require.True(t, ok, name)
		required := make([]string, 0, len(requiredRaw))
		for _, item := range requiredRaw {
			s, ok := item.(string)
			require.True(t, ok, name)
			required = append(required, s)
		}
		assert.ElementsMatch(t, want.required, required, name)
		propsRaw, ok := schema["properties"].(map[string]any)
		require.True(t, ok, name)
		props := make([]string, 0, len(propsRaw))
		for key, raw := range propsRaw {
			props = append(props, key)
			prop, ok := raw.(map[string]any)
			require.True(t, ok, "%s.%s", name, key)
			assert.Equal(t, "string", prop["type"], "%s.%s", name, key)
			maxLen, ok := prop["maxLength"].(float64)
			require.True(t, ok, "%s.%s missing bounded maxLength", name, key)
			assert.Greater(t, maxLen, float64(0), "%s.%s", name, key)
			assert.LessOrEqual(t, maxLen, float64(65536), "%s.%s", name, key)
			assert.Equal(t, float64(1), prop["minLength"], "%s.%s", name, key)
		}
		assert.ElementsMatch(t, want.props, props, name)
	}

	// Only internal orchestration/proposal/read-only tools are exposed: no
	// sandbox, lab, credential or approval/confirmation tools.
	forbiddenSubstrings := []string{
		"sandbox", "shell", "exec", "credential", "secret", "vault",
		"confirm", "approve", "waiver", "policy", "lab_",
	}
	forbiddenExact := []string{
		"lab_replay", "start_lab", "lab_start", "start_run_lab",
		"confirm_brief", "confirm_campaign_brief", "approve_plan",
		"approve_campaign_plan", "confirm_scope_proposal", "waive_report",
		"report_waiver", "http_fetch", "poc_runner", "exec_shell", "run_shell",
	}
	for name := range byName {
		lower := strings.ToLower(name)
		for _, bad := range forbiddenSubstrings {
			// request_impact_confirmation is the M9 two-key proposal tool: it
			// only creates a pending impact_confirmation approval request and
			// never decides/consumes/executes (asserted in its own test).
			if lower == ToolRequestImpactConfirmation && bad == "confirm" {
				continue
			}
			assert.NotContains(t, lower, bad, "supervisor tool %q must not expose %q capability", name, bad)
		}
		for _, bad := range forbiddenExact {
			assert.NotEqual(t, bad, lower, "supervisor tool %q must not be exposed", name)
		}
	}

	// Existing internal tools remain available; no tool schema dropped its
	// strict additionalProperties guard.
	for _, old := range []string{
		ToolStartRunPlan, ToolGetRunStatus, ToolGetGraphSummary,
		ToolListCaseItems, ToolRequestReport, ToolProposeRunControl,
		ToolRunPlaybook, ToolGetTopology, ToolListFindings,
		ToolProposeCleanup, ToolKnowledgeAttackSearch, ToolKnowledgeAttackGet,
	} {
		spec, ok := byName[old]
		require.True(t, ok, "existing tool %s missing", old)
		assert.Contains(t, string(spec.InputSchema), `"additionalProperties":false`, old)
	}

	prompt := supervisorSystemPrompt()
	for name := range wantNew {
		assert.Contains(t, prompt, name)
	}
	assert.Contains(t, prompt, "proposal-only")
	assert.NotContains(t, strings.ToLower(prompt), "allowed to call sandbox tools")
}

func TestSupervisorPromptLeadsWithShortSummary(t *testing.T) {
	prompt := supervisorSystemPrompt()
	assert.Contains(t, prompt, "Lead replies with a short summary",
		"supervisor skill must instruct a summary-first reply style")
}

func TestSupervisorCampaignToolDispatchAndStrictArgs(t *testing.T) {
	req := SupervisorRequest{Engagement: domain.Engagement{ID: "eng-1"}}
	ctx := context.Background()

	t.Run("valid proposal and read-only tool calls dispatch safely", func(t *testing.T) {
		tools := &fakeSupervisorTools{
			briefRes:        `{"brief_id":"brief-1","version":1,"status":"proposed","content_hash":"sha256:x"}`,
			scopeRes:        `{"proposal_id":"prop-1","status":"proposed"}`,
			campaignPlanRes: `{"plan_id":"plan-1","iteration":1,"status":"proposed"}`,
			planUpdateRes:   `{"plan_id":"plan-2","kind":"update","status":"proposed"}`,
			reviewRes:       `{"state":"draft","coverage_by_status":{}}`,
			convergenceRes:  `{"passed":false,"gaps":[],"audit_hash":"sha256:y"}`,
		}
		briefJSON := `{"name":"xenforo","objective":"max impact","targets":[{"kind":"url","value":"http://172.33.10.20:8080"}],"impact_goals":["account_takeover_admin"]}`
		call := func(name, args string) *providers.ContentPart {
			out, isErr := invokeSupervisorTool(ctx, tools, req, "campaign-nonce", providers.ToolCall{ID: "c", Name: name, Arguments: args})
			return &providers.ContentPart{Type: "tool_result", ToolCallID: "c", Output: out, IsError: isErr}
		}

		res := call(ToolUpdateCampaignBrief, `{"engagement_id":"eng-1","brief_json":`+mustJSON(t, briefJSON)+`}`)
		require.False(t, res.IsError, res.Output)
		assert.Contains(t, res.Output, "brief-1")
		require.Len(t, tools.briefCalls, 1)
		assert.Equal(t, "eng-1", tools.briefCalls[0].engagementID)
		assert.Equal(t, briefJSON, tools.briefCalls[0].briefJSON)

		deltaJSON := `{"add":[{"type":"domain","value":"extra.example.com","note":"owner confirmed"}],"remove_rule_ids":[]}`
		res = call(ToolProposeScopeUpdate, `{"engagement_id":"eng-1","delta_json":`+mustJSON(t, deltaJSON)+`,"attestation":"I am authorized to test extra.example.com"}`)
		require.False(t, res.IsError, res.Output)
		assert.Contains(t, res.Output, "prop-1")
		require.Len(t, tools.scopeCalls, 1)
		assert.Equal(t, deltaJSON, tools.scopeCalls[0].deltaJSON)
		assert.Equal(t, "I am authorized to test extra.example.com", tools.scopeCalls[0].attestation)

		planJSON := `{"objective":"prove impact","steps":["recon","verify"]}`
		reasonJSON := `{"why":"approved brief"}`
		res = call(ToolProposeCampaignPlan, `{"engagement_id":"eng-1","plan_json":`+mustJSON(t, planJSON)+`,"reason_json":`+mustJSON(t, reasonJSON)+`}`)
		require.False(t, res.IsError, res.Output)
		assert.Contains(t, res.Output, "plan-1")
		require.Len(t, tools.campaignPlanCalls, 1)
		assert.Equal(t, planJSON, tools.campaignPlanCalls[0].planJSON)
		assert.Equal(t, reasonJSON, tools.campaignPlanCalls[0].reasonJSON)

		updateJSON := `{"add_nodes":[{"title":"Verify ATO","agent_role":"verifier"}],"cancel_node_ids":["n-pending"]}`
		res = call(ToolProposePlanUpdate, `{"engagement_id":"eng-1","run_id":"run-1","update_json":`+mustJSON(t, updateJSON)+`,"reason_json":`+mustJSON(t, reasonJSON)+`}`)
		require.False(t, res.IsError, res.Output)
		assert.Contains(t, res.Output, "plan-2")
		require.Len(t, tools.planUpdateCalls, 1)
		assert.Equal(t, "run-1", tools.planUpdateCalls[0].runID)
		assert.Equal(t, updateJSON, tools.planUpdateCalls[0].updateJSON)

		res = call(ToolReviewCampaignProgress, `{"engagement_id":"eng-1"}`)
		require.False(t, res.IsError, res.Output)
		assert.Equal(t, []string{"eng-1"}, tools.reviewCalls)
		assert.Contains(t, res.Output, "coverage_by_status")

		res = call(ToolCampaignConvergenceAudit, `{"engagement_id":"eng-1"}`)
		require.False(t, res.IsError, res.Output)
		assert.Equal(t, []string{"eng-1"}, tools.convergenceCalls)
		assert.Contains(t, res.Output, "audit_hash")
	})

	t.Run("invalid args reject before handler", func(t *testing.T) {
		tooLong := strings.Repeat("a", 65537)
		cases := []struct {
			name string
			call providers.ToolCall
			want string
		}{
			{name: "unknown field", call: providers.ToolCall{Name: ToolUpdateCampaignBrief, Arguments: `{"engagement_id":"eng-1","brief_json":"{}","approved_by":"operator"}`}, want: "invalid arguments"},
			{name: "missing brief_json", call: providers.ToolCall{Name: ToolUpdateCampaignBrief, Arguments: `{"engagement_id":"eng-1"}`}, want: "invalid arguments"},
			{name: "empty brief_json", call: providers.ToolCall{Name: ToolUpdateCampaignBrief, Arguments: `{"engagement_id":"eng-1","brief_json":" "}`}, want: "invalid arguments"},
			{name: "oversized brief_json", call: providers.ToolCall{Name: ToolUpdateCampaignBrief, Arguments: `{"engagement_id":"eng-1","brief_json":"` + tooLong + `"}`}, want: "invalid arguments"},
			{name: "engagement mismatch", call: providers.ToolCall{Name: ToolUpdateCampaignBrief, Arguments: `{"engagement_id":"eng-other","brief_json":"{}"}`}, want: "does not match"},
			{name: "scope missing attestation", call: providers.ToolCall{Name: ToolProposeScopeUpdate, Arguments: `{"engagement_id":"eng-1","delta_json":"{}"}`}, want: "invalid arguments"},
			{name: "scope empty attestation", call: providers.ToolCall{Name: ToolProposeScopeUpdate, Arguments: `{"engagement_id":"eng-1","delta_json":"{}","attestation":" "}`}, want: "invalid arguments"},
			{name: "plan missing reason", call: providers.ToolCall{Name: ToolProposeCampaignPlan, Arguments: `{"engagement_id":"eng-1","plan_json":"{}"}`}, want: "invalid arguments"},
			{name: "plan update missing run", call: providers.ToolCall{Name: ToolProposePlanUpdate, Arguments: `{"engagement_id":"eng-1","update_json":"{}","reason_json":"{}"}`}, want: "invalid arguments"},
			{name: "plan update trailing", call: providers.ToolCall{Name: ToolProposePlanUpdate, Arguments: `{"engagement_id":"eng-1","run_id":"run-1","update_json":"{}","reason_json":"{}"} trailing`}, want: "invalid arguments"},
			{name: "review missing engagement", call: providers.ToolCall{Name: ToolReviewCampaignProgress, Arguments: `{}`}, want: "invalid arguments"},
			{name: "audit unknown field", call: providers.ToolCall{Name: ToolCampaignConvergenceAudit, Arguments: `{"engagement_id":"eng-1","confirm":true}`}, want: "invalid arguments"},
			{name: "null engagement", call: providers.ToolCall{Name: ToolReviewCampaignProgress, Arguments: `{"engagement_id":null}`}, want: "invalid arguments"},
			{name: "oversized raw arguments", call: providers.ToolCall{Name: ToolProposeCampaignPlan, Arguments: `{"engagement_id":"eng-1","plan_json":"` + strings.Repeat("a", 300000) + `","reason_json":"{}"}`}, want: "invalid arguments"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tools := &fakeSupervisorTools{}
				out, isErr := invokeSupervisorTool(ctx, tools, req, "nonce", tc.call)
				require.True(t, isErr, out)
				assert.Contains(t, out, tc.want)
				assert.Zero(t, tools.totalCalls())
			})
		}
	})

	t.Run("confirm and approve attempts are not available", func(t *testing.T) {
		for _, name := range []string{
			"confirm_campaign_brief", "approve_campaign_plan", "confirm_scope_proposal",
			"waive_report", "report_waiver", "start_campaign_lab", "sandbox_exec",
			"set_policy", "update_scope_directly",
		} {
			tools := &fakeSupervisorTools{}
			out, isErr := invokeSupervisorTool(ctx, tools, req, "nonce", providers.ToolCall{
				ID: "c", Name: name, Arguments: `{"engagement_id":"eng-1"}`,
			})
			require.True(t, isErr, name)
			assert.Contains(t, out, "not available", name)
			assert.Zero(t, tools.totalCalls(), name)
		}
	})

	t.Run("handler errors surface as tool errors", func(t *testing.T) {
		tools := &fakeSupervisorTools{campaignErr: context.DeadlineExceeded}
		out, isErr := invokeSupervisorTool(ctx, tools, req, "nonce", providers.ToolCall{
			Name: ToolUpdateCampaignBrief, Arguments: `{"engagement_id":"eng-1","brief_json":"{}"}`,
		})
		require.True(t, isErr)
		assert.Contains(t, out, "update_campaign_brief failed")
		assert.Contains(t, out, "deadline exceeded")
	})
}

func TestSupervisorCampaignDraftAllowsChatAndContext(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	draft := domain.Engagement{ID: "eng-1", Name: "Draft Campaign", Status: domain.EngagementDraft}
	summary := `{"state":"draft","current_brief_id":"","latest_plan":null}`
	req := SupervisorRequest{
		Call:            testCallContext(),
		Engagement:      draft,
		Policy:          testPolicy(),
		ScopeSummary:    "[]",
		Messages:        []domain.SupervisorMessage{{Role: domain.SupervisorRoleOperator, ContentJSON: `{"text":"let's brainstorm a campaign"}`}},
		Tools:           &fakeSupervisorTools{},
		Nonce:           "draft-nonce",
		CampaignSummary: summary,
		AllowDraft:      true,
	}
	gw := &fakeGateway{results: []gateway.CallResult{{Text: "Let's scope the campaign."}}}
	s := NewSet(gw)
	s.Now = func() time.Time { return now }

	reply, err := s.SupervisorRespond(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, "Let's scope the campaign.", reply.Text)
	require.Len(t, gw.calls, 1)
	contextText := messageTexts([]providers.Message{gw.calls[0].Req.Messages[0]})
	assert.Contains(t, contextText, "Campaign state summary")
	assert.Contains(t, contextText, `"state":"draft"`)
	assert.NotContains(t, contextText, "can't proceed")
	assert.Contains(t, gw.calls[0].Req.System, ToolUpdateCampaignBrief)
	assert.Contains(t, gw.calls[0].Req.System, "proposal-only")
	assert.Contains(t, gw.calls[0].Req.System, "draft")

	// Without AllowDraft, a draft engagement still receives the deterministic
	// authorization refusal and never calls the gateway.
	refusalGW := &fakeGateway{}
	refusalSet := NewSet(refusalGW)
	refusalSet.Now = func() time.Time { return now }
	req.AllowDraft = false
	refused, err := refusalSet.SupervisorRespond(context.Background(), req)
	require.NoError(t, err)
	assert.Contains(t, refused.Text, "not active")
	assert.Empty(t, refusalGW.calls)
}

func mustJSON(t *testing.T, raw string) string {
	t.Helper()
	b, err := json.Marshal(raw)
	require.NoError(t, err)
	return string(b)
}

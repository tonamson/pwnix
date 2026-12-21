package engine

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/report"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

var campaignToolHashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type campaignToolsEnv struct {
	*harness
	svc *campaign.Service
	cov *campaign.CoverageService
	red *vault.Redactor
}

func newCampaignToolsEnv(t *testing.T) *campaignToolsEnv {
	t.Helper()
	h := newHarness(t)
	red := vault.NewRedactor()
	h.eng.Redactor = red
	svc := campaign.NewService(h.st, red)
	svc.Now = func() time.Time { return *h.now }
	svc.NewID = uuid.NewString
	svc.Executor = h.eng
	h.eng.CampaignService = svc
	cov := campaign.NewCoverageService(h.st, red)
	cov.Now = func() time.Time { return *h.now }
	cov.NewID = uuid.NewString
	h.eng.CoverageService = cov
	return &campaignToolsEnv{harness: h, svc: svc, cov: cov, red: red}
}

func toolsBriefInput(goals ...string) campaign.BriefInput {
	if len(goals) == 0 {
		goals = []string{"account_takeover_admin", "rce_code_execution"}
	}
	return campaign.BriefInput{
		Name:      "xenforo audit",
		Objective: "prove maximum impact against the approved target",
		Targets:   []campaign.TargetSpec{{Kind: "url", Value: "http://172.33.10.20:8080"}},
		ScopeDelta: []campaign.ScopeRuleSpec{{
			Type: "url", Value: "http://172.33.10.20:8080", Note: "owner confirmed testing rights",
		}},
		ImpactGoals: goals,
	}
}

func (env *campaignToolsEnv) seedDraft(t *testing.T) (domain.Engagement, domain.SupervisorThread) {
	t.Helper()
	eng, thread, err := env.svc.CreateDraft(env.ctx, "campaign "+uuid.NewString(), "operator notes")
	require.NoError(t, err)
	return eng, thread
}

func (env *campaignToolsEnv) seedPlanned(t *testing.T, goals ...string) (domain.Engagement, domain.CampaignBrief) {
	t.Helper()
	eng, _ := env.seedDraft(t)
	brief, err := env.svc.ProposeBrief(env.ctx, eng.ID, toolsBriefInput(goals...))
	require.NoError(t, err)
	confirmed, err := env.svc.ConfirmBrief(env.ctx, eng.ID, brief.Version, "I confirm I am authorized to test these targets", brief.TargetSnapshotHash, nil)
	require.NoError(t, err)
	got, err := env.st.GetEngagement(env.ctx, eng.ID)
	require.NoError(t, err)
	return *got, confirmed
}

func campaignToolPlanJSON() string {
	return `{"steps":["recon","verify"],"objective":"prove impact"}`
}

func campaignToolReasonJSON() string {
	return `{"why":"approved brief"}`
}

func (env *campaignToolsEnv) seedApprovedUnstartedPlan(t *testing.T, engID, briefID, goal string) domain.CampaignPlan {
	t.Helper()
	planJSON := campaignToolPlanJSON()
	hash, err := campaign.PlanContentHash(json.RawMessage(planJSON))
	require.NoError(t, err)
	reason := `{"why":"seeded"}`
	if goal != "" {
		reason = `{"why":"seeded","goal_summary":` + campaignMustJSONString(t, goal) + `}`
	}
	plan := domain.CampaignPlan{
		ID: uuid.NewString(), EngagementID: engID, BriefID: briefID, Iteration: 1,
		Kind: domain.CampaignPlanInitial, Status: domain.CampaignPlanApproved,
		PlanJSON: planJSON, ReasonJSON: reason, ContentHash: hash,
		ApprovedBy: "operator", ApprovedAt: *env.now, CreatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateCampaignPlan(env.ctx, plan))
	return plan
}

func (env *campaignToolsEnv) seedCampaignWithRun(t *testing.T, goals ...string) (domain.Run, domain.CampaignBrief, domain.CampaignPlan, string) {
	t.Helper()
	eng, brief := env.seedPlanned(t, goals...)
	plan, err := env.svc.ProposePlan(env.ctx, eng.ID, campaign.PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: brief.ID,
		GoalSummary: "initial campaign plan",
		PlanJSON:    json.RawMessage(campaignToolPlanJSON()),
		ReasonJSON:  json.RawMessage(campaignToolReasonJSON()),
	})
	require.NoError(t, err)
	runID, err := env.svc.ConfirmPlan(env.ctx, eng.ID, plan.ID, plan.ContentHash)
	require.NoError(t, err)
	storedPlan, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	run, err := env.st.GetRun(env.ctx, runID)
	require.NoError(t, err)
	return *run, brief, *storedPlan, run.ID
}

func (env *campaignToolsEnv) seedCompletedCampaignRun(t *testing.T, engID string) domain.Run {
	t.Helper()
	run := domain.Run{
		ID: uuid.NewString(), EngagementID: engID, Goal: "campaign run",
		Origin: domain.OriginSupervisor, Status: domain.RunCompleted,
		ModelRoutingJSON: "{}", CreatedAt: *env.now, EndedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, run))
	return run
}

func (env *campaignToolsEnv) seedNode(t *testing.T, runID, id string, status domain.NodeStatus, title string) domain.Node {
	t.Helper()
	node := domain.Node{
		ID: id, RunID: runID, Type: domain.NodeAgent, AgentRole: agents.RoleAnalyst,
		Status: status, Title: title, InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateNode(env.ctx, node))
	return node
}

func (env *campaignToolsEnv) setState(t *testing.T, engID string, state domain.CampaignStatus) {
	t.Helper()
	st, err := env.st.GetCampaignState(env.ctx, engID)
	require.NoError(t, err)
	st.State = state
	st.UpdatedAt = *env.now
	require.NoError(t, env.st.UpdateCampaignState(env.ctx, *st))
}

func (env *campaignToolsEnv) eventsByKind(t *testing.T, kind string) []domain.Event {
	t.Helper()
	evs, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: kind, Limit: 1000})
	require.NoError(t, err)
	return evs
}

func (env *campaignToolsEnv) tools(engID string) *supervisorTools {
	return &supervisorTools{engine: env.eng, threadID: "thread-1", engagementID: engID}
}

func campaignMustJSONString(t *testing.T, raw string) string {
	t.Helper()
	b, err := json.Marshal(raw)
	require.NoError(t, err)
	return string(b)
}

func campaignToolMessagesText(messages []providers.Message) string {
	var b strings.Builder
	for _, m := range messages {
		for _, part := range m.Content {
			b.WriteString(part.Text)
			b.WriteString(part.Output)
			b.WriteString(part.Arguments)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func decodeToolOutput(t *testing.T, out string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &m), out)
	return m
}

func TestStartRunPlanLegacyEngagementUnchanged(t *testing.T) {
	env := newCampaignToolsEnv(t)
	env.seedAll(0)
	tools := env.tools(testEngagementID)

	runID, err := tools.StartRunPlan(env.ctx, testEngagementID, "legacy goal", "")
	require.NoError(t, err)
	require.NotEmpty(t, runID)
	run, err := env.st.GetRun(env.ctx, runID)
	require.NoError(t, err)
	require.Equal(t, domain.OriginSupervisor, run.Origin)
	require.Equal(t, domain.RunQueued, run.Status)
	require.Equal(t, "legacy goal", run.Goal)
	require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
	_, err = env.st.GetCampaignState(env.ctx, testEngagementID)
	require.ErrorIs(t, err, store.ErrNotFound)

	// U4: legacy non-campaign report requests require the report service and
	// render directly instead of enqueueing the legacy report job.
	_, err = tools.RequestReport(env.ctx, runID, "bug_bounty", "en")
	require.Error(t, err)
	require.Contains(t, err.Error(), "report service is not configured")
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])
	require.Empty(t, env.eventsByKind(t, eventCampaignReportAuthorized))

	// Wire the report service with a deterministic narrator and verify the
	// legacy engagement still renders via the profile engine.
	svc, _ := newTestReportService(t, env.harness, func(ctx context.Context, req report.NarrativeRequest) (report.NarrativeResult, error) {
		return report.NarrativeResult{Narrative: "Persistence and evasion activity was not performed.", Summary: "summary"}, nil
	})
	env.eng.Reports = svc
	summary, err := tools.RequestReport(env.ctx, runID, "bug_bounty", "en")
	require.NoError(t, err)
	require.Equal(t, "rendered", summary.Status)
	require.NotEmpty(t, summary.ReportRunID)
	require.Contains(t, summary.Link, "report_run_id="+summary.ReportRunID)
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])
	require.Empty(t, env.eventsByKind(t, eventCampaignReportAuthorized))
	reportEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "report_requested", Limit: 100})
	require.NoError(t, err)
	require.Len(t, reportEvents, 1)

	terminal := domain.Run{
		ID: "legacy-terminal", EngagementID: testEngagementID, Goal: "done",
		Origin: domain.OriginAPI, Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, terminal))
	require.ErrorIs(t, func() error {
		_, reqErr := tools.RequestReport(env.ctx, terminal.ID, "bug_bounty", "en")
		return reqErr
	}(), store.ErrConflict)
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])
}

func TestStartRunPlanCampaignRequiresApprovedPlan(t *testing.T) {
	t.Run("draft", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedDraft(t)
		tools := env.tools(eng.ID)
		_, err := tools.StartRunPlan(env.ctx, eng.ID, "goal", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_required")
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindRun])
	})

	t.Run("proposed brief only", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedDraft(t)
		_, err := env.svc.ProposeBrief(env.ctx, eng.ID, toolsBriefInput())
		require.NoError(t, err)
		_, err = env.tools(eng.ID).StartRunPlan(env.ctx, eng.ID, "goal", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_required")
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
	})

	t.Run("approved brief without plan", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedPlanned(t)
		_, err := env.tools(eng.ID).StartRunPlan(env.ctx, eng.ID, "goal", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_required")
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
	})

	t.Run("unapproved plan proposed", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		_, err := env.svc.ProposePlan(env.ctx, eng.ID, campaign.PlanInput{
			Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial",
			PlanJSON: json.RawMessage(campaignToolPlanJSON()), ReasonJSON: json.RawMessage(campaignToolReasonJSON()),
		})
		require.NoError(t, err)
		_, err = env.tools(eng.ID).StartRunPlan(env.ctx, eng.ID, "goal", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_required")
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindRun])
	})

	t.Run("tampered approved plan and brief rejected", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE campaign_plans SET plan_json=? WHERE id=?`,
			`{"steps":["tampered"],"objective":"tampered"}`, plan.ID)
		require.NoError(t, err)
		_, err = env.tools(eng.ID).StartRunPlan(env.ctx, eng.ID, "goal", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_required")
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindRun])

		env2 := newCampaignToolsEnv(t)
		eng2, brief2 := env2.seedPlanned(t)
		env2.seedApprovedUnstartedPlan(t, eng2.ID, brief2.ID, "approved plan goal")
		_, err = env2.st.DB().ExecContext(env2.ctx, `UPDATE campaign_briefs SET target_snapshot_hash=? WHERE id=?`,
			"sha256:"+strings.Repeat("0", 64), brief2.ID)
		require.NoError(t, err)
		_, err = env2.tools(eng2.ID).StartRunPlan(env2.ctx, eng2.ID, "goal", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_required")
		runs, _ = env2.st.ListRunsByEngagement(env2.ctx, eng2.ID)
		require.Empty(t, runs)
	})

	t.Run("wrong engagement denied", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
		other, _ := env.seedDraft(t)
		_, err := env.tools(eng.ID).StartRunPlan(env.ctx, other.ID, "goal", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "denied")
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
		runs, _ = env.st.ListRunsByEngagement(env.ctx, other.ID)
		require.Empty(t, runs)
	})

	t.Run("approved unstarted plan starts once and links", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
		tools := env.tools(eng.ID)

		runID, err := tools.StartRunPlan(env.ctx, eng.ID, "tool supplied goal ignored", "")
		require.NoError(t, err)
		require.NotEmpty(t, runID)
		run, err := env.st.GetRun(env.ctx, runID)
		require.NoError(t, err)
		require.Equal(t, eng.ID, run.EngagementID)
		require.Equal(t, "approved plan goal", run.Goal)
		require.Equal(t, domain.OriginSupervisor, run.Origin)
		require.Equal(t, domain.RunQueued, run.Status)

		linked, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
		require.NoError(t, err)
		require.Equal(t, runID, linked.RunID)
		require.Equal(t, domain.CampaignPlanApproved, linked.Status)
		state, err := env.st.GetCampaignState(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignIterating, state.State)
		require.Equal(t, plan.ID, state.CurrentPlanID)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])

		events := env.eventsByKind(t, eventCampaignPlanStarted)
		require.Len(t, events, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
		require.Equal(t, plan.ID, payload["plan_id"])
		require.Equal(t, runID, payload["run_id"])
		require.Equal(t, eng.ID, payload["engagement_id"])
		require.Equal(t, plan.ContentHash, payload["content_hash"])

		_, err = tools.StartRunPlan(env.ctx, eng.ID, "again", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_already_started")
		runs, err := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Len(t, runs, 1)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
		require.NoError(t, env.st.VerifyEventChain(env.ctx))
	})

	t.Run("confirm plan through campaign executor starts once", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan, err := env.svc.ProposePlan(env.ctx, eng.ID, campaign.PlanInput{
			Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "service plan goal",
			PlanJSON: json.RawMessage(campaignToolPlanJSON()), ReasonJSON: json.RawMessage(campaignToolReasonJSON()),
		})
		require.NoError(t, err)
		runID, err := env.svc.ConfirmPlan(env.ctx, eng.ID, plan.ID, plan.ContentHash)
		require.NoError(t, err)
		require.NotEmpty(t, runID)
		storedRun, err := env.st.GetRun(env.ctx, runID)
		require.NoError(t, err)
		require.Equal(t, "service plan goal", storedRun.Goal)
		storedPlan, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignPlanApproved, storedPlan.Status)
		require.Equal(t, runID, storedPlan.RunID)
		state, _ := env.st.GetCampaignState(env.ctx, eng.ID)
		require.Equal(t, domain.CampaignIterating, state.State)
		require.Equal(t, plan.ID, state.CurrentPlanID)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])

		_, err = env.svc.ConfirmPlan(env.ctx, eng.ID, plan.ID, plan.ContentHash)
		require.ErrorIs(t, err, store.ErrConflict)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
		_, err = env.tools(eng.ID).StartRunPlan(env.ctx, eng.ID, "again", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_plan_already_started")
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])

		// Direct PlanExecutor retry for the same plan ID returns the same run
		// without creating another run/job.
		again, err := env.eng.StartCampaignPlan(env.ctx, *storedPlan)
		require.NoError(t, err)
		require.Equal(t, runID, again)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
		require.NoError(t, env.st.VerifyEventChain(env.ctx))
	})
}

func TestRequestReportCampaignConvergenceGate(t *testing.T) {
	t.Run("open gaps blocked with structured error", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedPlanned(t, "account_takeover_admin")
		env.setState(t, eng.ID, domain.CampaignIterating)
		run := env.seedCompletedCampaignRun(t, eng.ID)
		item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: "account_takeover_admin", Title: "admin ATO",
		})
		require.NoError(t, err)
		tools := env.tools(eng.ID)
		_, err = tools.RequestReport(env.ctx, run.ID, "bug_bounty", "en")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCampaignReportBlocked)
		require.Contains(t, err.Error(), "campaign_report_blocked")
		require.Contains(t, err.Error(), "impact_goal_open")
		require.Contains(t, err.Error(), item.ID)
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])
		require.Empty(t, env.eventsByKind(t, eventCampaignReportAuthorized))
	})

	t.Run("converged with passing audit allowed without secret leaks", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		env.red.AddSecret("Sup3rSecret!")
		eng, _ := env.seedPlanned(t, "account_takeover_admin")
		env.setState(t, eng.ID, domain.CampaignIterating)
		run := env.seedCompletedCampaignRun(t, eng.ID)
		item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: "account_takeover_admin", Title: "admin ATO Sup3rSecret!",
			Metadata: map[string]any{"note": "Sup3rSecret!"},
		})
		require.NoError(t, err)
		require.NoError(t, env.cov.UpdateStatus(env.ctx, eng.ID, item.ID, domain.CoverageVerified, "", "verified Sup3rSecret!", "verifier", nil, nil))
		env.setState(t, eng.ID, domain.CampaignConverged)
		tools := env.tools(eng.ID)
		{
			_, reqErr := tools.RequestReport(env.ctx, run.ID, "bug_bounty", "en")
			require.NoError(t, reqErr)
		}
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindReport])
		require.NoError(t, env.st.VerifyEventChain(env.ctx))

		events := env.eventsByKind(t, eventCampaignReportAuthorized)
		require.Len(t, events, 1)
		require.NotNil(t, events[0].RunID)
		require.Equal(t, run.ID, *events[0].RunID)
		require.NotContains(t, events[0].PayloadJSON, "Sup3rSecret!")
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
		require.Equal(t, run.ID, payload["run_id"])
		require.Equal(t, eng.ID, payload["engagement_id"])
		require.Equal(t, false, payload["incomplete"])
		require.Equal(t, "", payload["waiver_hash"])
		require.Regexp(t, campaignToolHashPattern, payload["convergence_audit_hash"])
		gaps, ok := payload["gaps"].([]any)
		require.True(t, ok)
		require.Empty(t, gaps)
	})

	t.Run("converged state with failing audit still blocked", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedPlanned(t, "account_takeover_admin")
		env.setState(t, eng.ID, domain.CampaignConverged)
		run := env.seedCompletedCampaignRun(t, eng.ID)
		_, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: "account_takeover_admin", Title: "admin ATO",
		})
		require.NoError(t, err)
		_, err = env.tools(eng.ID).RequestReport(env.ctx, run.ID, "bug_bounty", "en")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_report_blocked")
		require.Contains(t, err.Error(), "impact_goal_open")
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])
		require.Empty(t, env.eventsByKind(t, eventCampaignReportAuthorized))
	})

	t.Run("iterating with passing audit but not converged blocked", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedPlanned(t, "account_takeover_admin")
		env.setState(t, eng.ID, domain.CampaignIterating)
		run := env.seedCompletedCampaignRun(t, eng.ID)
		item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: "account_takeover_admin", Title: "admin ATO",
		})
		require.NoError(t, err)
		require.NoError(t, env.cov.UpdateStatus(env.ctx, eng.ID, item.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))
		_, err = env.tools(eng.ID).RequestReport(env.ctx, run.ID, "bug_bounty", "en")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_report_blocked")
		require.Contains(t, err.Error(), "not_converged")
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])
	})

	t.Run("recorded waiver allows marked incomplete and blocked invalid waiver", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedPlanned(t, "account_takeover_admin")
		env.setState(t, eng.ID, domain.CampaignIterating)
		run := env.seedCompletedCampaignRun(t, eng.ID)
		item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: "account_takeover_admin", Title: "admin ATO",
		})
		require.NoError(t, err)
		tools := env.tools(eng.ID)

		// Invalid waiver schema (short reason / wrong actor) does not pass.
		state, err := env.st.GetCampaignState(env.ctx, eng.ID)
		require.NoError(t, err)
		state.WaiverJSON = `{"reason":"short","waived_at":"2026-12-20T12:00:00Z","waived_by":"operator","incomplete":true,"state":"iterating"}`
		require.NoError(t, env.st.UpdateCampaignState(env.ctx, *state))
		_, err = tools.RequestReport(env.ctx, run.ID, "bug_bounty", "en")
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_report_blocked")
		require.Contains(t, err.Error(), "waiver_invalid")
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])

		// Restore empty waiver and record a valid operator waiver.
		state.WaiverJSON = "{}"
		require.NoError(t, env.st.UpdateCampaignState(env.ctx, *state))
		require.NoError(t, env.svc.WaiveReport(env.ctx, eng.ID, "owner accepts partial report due to time cap"))
		{
			_, reqErr := tools.RequestReport(env.ctx, run.ID, "bug_bounty", "en")
			require.NoError(t, reqErr)
		}
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindReport])
		events := env.eventsByKind(t, eventCampaignReportAuthorized)
		require.Len(t, events, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
		require.Equal(t, true, payload["incomplete"])
		require.Regexp(t, campaignToolHashPattern, payload["waiver_hash"])
		require.Regexp(t, campaignToolHashPattern, payload["convergence_audit_hash"])
		require.Equal(t, run.ID, payload["run_id"])
		require.Equal(t, eng.ID, payload["engagement_id"])
		gaps, ok := payload["gaps"].([]any)
		require.True(t, ok)
		require.NotEmpty(t, gaps)
		require.Contains(t, events[0].PayloadJSON, item.ID)
	})

	t.Run("waiver with capability skip lists stored gaps", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedPlanned(t, "account_takeover_admin")
		env.setState(t, eng.ID, domain.CampaignIterating)
		run := env.seedCompletedCampaignRun(t, eng.ID)
		item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: "account_takeover_admin", Title: "admin ATO",
		})
		require.NoError(t, err)
		require.NoError(t, env.cov.UpdateStatus(env.ctx, eng.ID, item.ID, domain.CoverageSkipped, string(domain.SkipCapabilityUnavailable), "", "engine", nil, nil))
		// Persist convergence gaps snapshot before waiver (matching Task 9).
		state, err := env.st.GetCampaignState(env.ctx, eng.ID)
		require.NoError(t, err)
		state.ConvergenceJSON = `{"audit_hash":"sha256:` + strings.Repeat("a", 64) + `","gaps":[{"kind":"impact_goal_capability_skip_unwaived","item_id":"` + item.ID + `","reason":"approved impact goal skip is not covered by an owner waiver/capability decision"}]}`
		require.NoError(t, env.st.UpdateCampaignState(env.ctx, *state))
		require.NoError(t, env.svc.WaiveReport(env.ctx, eng.ID, "owner accepts partial capability coverage"))
		{
			_, reqErr := env.tools(eng.ID).RequestReport(env.ctx, run.ID, "bug_bounty", "en")
			require.NoError(t, reqErr)
		}
		events := env.eventsByKind(t, eventCampaignReportAuthorized)
		require.Len(t, events, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
		require.Equal(t, true, payload["incomplete"])
		gaps, ok := payload["gaps"].([]any)
		require.True(t, ok)
		require.Len(t, gaps, 1)
		gap := gaps[0].(map[string]any)
		require.Equal(t, "impact_goal_capability_skip_unwaived", gap["kind"])
		require.Equal(t, item.ID, gap["item_id"])
	})
}

func TestDraftChatProposalToolsWorkWithoutRun(t *testing.T) {
	env := newCampaignToolsEnv(t)
	env.red.AddSecret("Sup3rSecret!")
	eng, thread := env.seedDraft(t)
	msg := domain.SupervisorMessage{
		ID: uuid.NewString(), ThreadID: thread.ID, Role: domain.SupervisorRoleOperator,
		ContentJSON: `{"text":"brainstorm a XenForo campaign and propose a brief"}`,
		CreatedAt:   *env.now,
	}
	require.NoError(t, env.st.AppendSupervisorMessage(env.ctx, msg))

	briefJSON, err := json.Marshal(toolsBriefInput())
	require.NoError(t, err)
	// Embed a secret marker in an optional brief field to ensure it is never
	// echoed by summaries/events (it is stored only in proposed brief content).
	briefMap := map[string]any{}
	require.NoError(t, json.Unmarshal(briefJSON, &briefMap))
	briefMap["objective"] = "prove maximum impact Sup3rSecret!"
	briefJSON, err = json.Marshal(briefMap)
	require.NoError(t, err)
	scopeDelta := `{"add":[{"type":"domain","value":"extra.example.com","note":"owner approved extra"}],"remove_rule_ids":[]}`
	planJSON := `{"steps":["recon","verify"],"objective":"prove impact"}`
	reasonJSON := `{"why":"draft brainstorm"}`

	env.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		switch idx {
		case 0:
			return gateway.CallResult{ToolCalls: []providers.ToolCall{
				{ID: "c-brief", Name: agents.ToolUpdateCampaignBrief, Arguments: `{"engagement_id":"` + eng.ID + `","brief_json":` + campaignMustJSONString(t, string(briefJSON)) + `}`},
				{ID: "c-scope", Name: agents.ToolProposeScopeUpdate, Arguments: `{"engagement_id":"` + eng.ID + `","delta_json":` + campaignMustJSONString(t, scopeDelta) + `,"attestation":"I am authorized to test extra.example.com"}`},
				{ID: "c-plan", Name: agents.ToolProposeCampaignPlan, Arguments: `{"engagement_id":"` + eng.ID + `","plan_json":` + campaignMustJSONString(t, planJSON) + `,"reason_json":` + campaignMustJSONString(t, reasonJSON) + `}`},
				{ID: "c-review", Name: agents.ToolReviewCampaignProgress, Arguments: `{"engagement_id":"` + eng.ID + `"}`},
				{ID: "c-audit", Name: agents.ToolCampaignConvergenceAudit, Arguments: `{"engagement_id":"` + eng.ID + `"}`},
				{ID: "c-run", Name: agents.ToolStartRunPlan, Arguments: `{"engagement_id":"` + eng.ID + `","goal":"run from draft"}`},
				{ID: "c-confirm", Name: "confirm_campaign_brief", Arguments: `{"engagement_id":"` + eng.ID + `","version":1}`},
			}}, nil
		case 1:
			return gateway.CallResult{Text: "Draft proposals are ready for your confirmation."}, nil
		default:
			return gateway.CallResult{}, errors.New("unexpected extra supervisor call")
		}
	}
	require.NoError(t, env.eng.ExecuteSupervisorTurn(env.ctx, thread.ID, msg.ID))
	calls := env.gw.snapshot()
	require.Len(t, calls, 2)
	first := calls[0]
	toolNames := map[string]bool{}
	for _, spec := range first.Req.Tools {
		toolNames[spec.Name] = true
		assert.Contains(t, string(spec.InputSchema), `"additionalProperties":false`)
	}
	for _, want := range []string{
		agents.ToolUpdateCampaignBrief, agents.ToolProposeScopeUpdate,
		agents.ToolProposeCampaignPlan, agents.ToolProposePlanUpdate,
		agents.ToolReviewCampaignProgress, agents.ToolCampaignConvergenceAudit,
	} {
		assert.True(t, toolNames[want], "missing campaign tool spec %s", want)
	}
	for _, forbidden := range []string{"http_fetch", "exec_shell", "poc_runner", "confirm_campaign_brief", "approve_campaign_plan"} {
		assert.False(t, toolNames[forbidden], "draft supervisor must not expose %s", forbidden)
	}
	contextText := campaignToolMessagesText([]providers.Message{first.Req.Messages[0]})
	assert.Contains(t, contextText, "Campaign state summary")
	assert.Contains(t, contextText, `"state":"draft"`)
	assert.Contains(t, first.Req.System, "proposal-only")

	// Tool results fed back to the model: proposals succeed, start_run_plan is
	// gated, and confirm attempts are unavailable. No raw secret is echoed in
	// any tool result output.
	var resultText strings.Builder
	for _, m := range calls[1].Req.Messages {
		for _, part := range m.Content {
			if part.Type == "tool_result" {
				resultText.WriteString(part.Output)
				resultText.WriteByte('\n')
			}
		}
	}
	assert.Contains(t, resultText.String(), `"proposal_only":true`)
	assert.Contains(t, resultText.String(), "campaign_plan_required")
	assert.Contains(t, resultText.String(), "not available")
	assert.NotContains(t, resultText.String(), "Sup3rSecret!")
	assert.NotContains(t, resultText.String(), "prove maximum impact")

	// Draft state is intact: proposals persisted, no activation, no scope
	// application, no run or job created.
	gotEng, err := env.st.GetEngagement(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementDraft, gotEng.Status)
	state, err := env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignDraft, state.State)
	briefs, err := env.st.ListCampaignBriefs(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, briefs, 1)
	require.Equal(t, domain.CampaignBriefProposed, briefs[0].Status)
	proposals, err := env.st.ListCampaignScopeProposalsByEngagement(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, proposals, 1)
	require.Equal(t, domain.ScopeProposalProposed, proposals[0].Status)
	plans, err := env.st.ListCampaignPlansByEngagement(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, plans, 1)
	require.Equal(t, domain.CampaignPlanProposed, plans[0].Status)
	require.Equal(t, domain.CampaignPlanInitial, plans[0].Kind)
	scopeRules, err := env.st.ListScopeRules(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, scopeRules)
	runs, err := env.st.ListRunsByEngagement(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, runs)
	counts := jobKindCounts(t, env.harness)
	require.Zero(t, counts[JobKindRun])
	require.Zero(t, counts[JobKindReport])

	msgs, err := env.st.ListSupervisorMessages(env.ctx, thread.ID, 50)
	require.NoError(t, err)
	require.Len(t, msgs, 2)
	var reply struct {
		Text string `json:"text"`
	}
	require.NoError(t, json.Unmarshal([]byte(msgs[1].ContentJSON), &reply))
	require.Equal(t, "Draft proposals are ready for your confirmation.", reply.Text)
	allEvents, err := env.st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
	}
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestProposePlanUpdatePendingOnlyAndOwnership(t *testing.T) {
	env := newCampaignToolsEnv(t)
	run, _, _, runID := env.seedCampaignWithRun(t, "account_takeover_admin")
	engID := run.EngagementID
	env.seedNode(t, runID, "n-pending", domain.NodePending, "Pending analysis")
	env.seedNode(t, runID, "n-running", domain.NodeRunning, "Running exploit")
	env.seedNode(t, runID, "n-done", domain.NodeDone, "Done recon")
	nodes, err := env.st.ListNodesByRun(env.ctx, runID)
	require.NoError(t, err)
	var planNode domain.Node
	for _, n := range nodes {
		if n.Type == domain.NodePlan {
			planNode = n
			break
		}
	}
	require.NotEmpty(t, planNode.ID)
	tools := env.tools(engID)

	updateJSON := `{"add_nodes":[{"title":"Verify admin chain","agent_role":"verifier","instructions":"verify admin takeover","expected_output":"proof","success_criteria":"reproduced"}],"cancel_node_ids":["n-pending"]}`
	reasonJSON := `{"why":"new coverage gap"}`
	out, err := tools.ProposePlanUpdate(env.ctx, engID, runID, updateJSON, reasonJSON)
	require.NoError(t, err)
	summary := decodeToolOutput(t, out)
	planID, _ := summary["plan_id"].(string)
	require.NotEmpty(t, planID)
	require.Equal(t, "update", summary["kind"])
	require.Equal(t, "proposed", summary["status"])
	require.Equal(t, runID, summary["run_id"])
	require.Equal(t, true, summary["proposal_only"])
	require.Equal(t, true, summary["requires_operator_confirmation"])
	require.Regexp(t, campaignToolHashPattern, summary["content_hash"])

	stored, err := env.st.GetCampaignPlan(env.ctx, planID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanUpdate, stored.Kind)
	require.Equal(t, domain.CampaignPlanProposed, stored.Status)
	require.Equal(t, runID, stored.RunID)
	require.JSONEq(t, updateJSON, stored.PlanJSON)
	wantHash, err := campaign.PlanContentHash(json.RawMessage(updateJSON))
	require.NoError(t, err)
	require.Equal(t, wantHash, stored.ContentHash)
	// Proposal only: DAG nodes are untouched until operator confirmation.
	nodesAfter, err := env.st.ListNodesByRun(env.ctx, runID)
	require.NoError(t, err)
	require.Len(t, nodesAfter, len(nodes))
	for _, n := range nodesAfter {
		if n.ID == "n-pending" {
			require.Equal(t, domain.NodePending, n.Status)
		}
		if n.Title == "Verify admin chain" {
			t.Fatalf("pending node must not be added before confirmation")
		}
	}
	require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun], "only the initial run job exists")

	plansBefore, err := env.st.ListCampaignPlansByEngagement(env.ctx, engID)
	require.NoError(t, err)
	badUpdates := map[string]string{
		"cancel done":          `{"add_nodes":[],"cancel_node_ids":["n-done"]}`,
		"cancel running":       `{"add_nodes":[],"cancel_node_ids":["n-running"]}`,
		"cancel plan node":     `{"add_nodes":[],"cancel_node_ids":["` + planNode.ID + `"]}`,
		"cancel unknown":       `{"add_nodes":[],"cancel_node_ids":["missing"]}`,
		"modify nodes":         `{"modify_nodes":[{"id":"n-pending","status":"done"}]}`,
		"approve status field": `{"add_nodes":[{"title":"X","agent_role":"verifier"}],"cancel_node_ids":[],"status":"approved"}`,
		"empty mutation":       `{"add_nodes":[],"cancel_node_ids":[]}`,
		"missing role":         `{"add_nodes":[{"title":"No role"}],"cancel_node_ids":[]}`,
		"bad role":             `{"add_nodes":[{"title":"Bad","agent_role":"supervisor"}],"cancel_node_ids":[]}`,
		"array":                `[]`,
		"trailing":             `{"add_nodes":[{"title":"X","agent_role":"verifier"}],"cancel_node_ids":[]} trailing`,
	}
	for name, raw := range badUpdates {
		t.Run("reject "+name, func(t *testing.T) {
			_, err := tools.ProposePlanUpdate(env.ctx, engID, runID, raw, reasonJSON)
			require.Error(t, err)
		})
	}
	plansAfter, err := env.st.ListCampaignPlansByEngagement(env.ctx, engID)
	require.NoError(t, err)
	require.Len(t, plansAfter, len(plansBefore))

	// Malformed/oversized inputs and bad reason JSON are rejected.
	_, err = tools.ProposePlanUpdate(env.ctx, engID, runID, updateJSON, `[]`)
	require.Error(t, err)
	_, err = tools.ProposePlanUpdate(env.ctx, engID, runID, `{"add_nodes":[{"title":"`+strings.Repeat("a", 70000)+`","agent_role":"verifier"}],"cancel_node_ids":[]}`, reasonJSON)
	require.Error(t, err)

	// Wrong engagement ID is denied before any plan is written.
	_, err = tools.ProposePlanUpdate(env.ctx, "other-eng", runID, updateJSON, reasonJSON)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match")

	// Foreign run belonging to another engagement is denied without a plan.
	other, _ := env.seedDraft(t)
	otherRun := domain.Run{
		ID: uuid.NewString(), EngagementID: other.ID, Goal: "other",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: *env.now,
	}
	// Make the other engagement active/iterating enough to pass proposal
	// access, then verify run ownership is still checked.
	require.NoError(t, env.st.CreateRun(env.ctx, otherRun))
	_, err = tools.ProposePlanUpdate(env.ctx, engID, otherRun.ID, updateJSON, reasonJSON)
	require.Error(t, err)
	require.Contains(t, err.Error(), "denied")
	otherPlans, err := env.st.ListCampaignPlansByEngagement(env.ctx, other.ID)
	require.NoError(t, err)
	require.Empty(t, otherPlans)

	// Run that belongs to the engagement but is not the active campaign plan
	// run is rejected (ownership/active-plan mismatch).
	strayRun := domain.Run{
		ID: uuid.NewString(), EngagementID: engID, Goal: "stray",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, strayRun))
	_, err = tools.ProposePlanUpdate(env.ctx, engID, strayRun.ID, updateJSON, reasonJSON)
	require.Error(t, err)
	require.Contains(t, err.Error(), "active campaign plan")

	// Non-iterating state is rejected.
	env.setState(t, engID, domain.CampaignConverged)
	_, err = tools.ProposePlanUpdate(env.ctx, engID, runID, updateJSON, reasonJSON)
	require.Error(t, err)
	require.Contains(t, err.Error(), "iterating")

	// A terminal run cannot receive a plan update proposal.
	envTerm := newCampaignToolsEnv(t)
	engTerm, _ := envTerm.seedPlanned(t, "account_takeover_admin")
	envTerm.setState(t, engTerm.ID, domain.CampaignIterating)
	doneRun := domain.Run{
		ID: uuid.NewString(), EngagementID: engTerm.ID, Goal: "done",
		Origin: domain.OriginAPI, Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: *envTerm.now,
	}
	require.NoError(t, envTerm.st.CreateRun(envTerm.ctx, doneRun))
	_, err = envTerm.tools(engTerm.ID).ProposePlanUpdate(envTerm.ctx, engTerm.ID, doneRun.ID, updateJSON, reasonJSON)
	require.Error(t, err)
	require.Contains(t, err.Error(), "non-terminal")
}

func TestCampaignProposalToolsStrictAndSafe(t *testing.T) {
	t.Run("update brief strict validation and safe summaries", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		env.red.AddSecret("Sup3rSecret!")
		eng, _ := env.seedDraft(t)
		tools := env.tools(eng.ID)
		briefJSON := `{"name":"xenforo audit","objective":"prove impact Sup3rSecret!","targets":[{"kind":"url","value":"http://172.33.10.20:8080","notes":"Sup3rSecret!"}],"scope_delta":[{"type":"url","value":"http://172.33.10.20:8080","note":"owner confirmed"}],"impact_goals":["account_takeover_admin"]}`
		out, err := tools.UpdateCampaignBrief(env.ctx, eng.ID, briefJSON)
		require.NoError(t, err)
		require.NotContains(t, out, "Sup3rSecret!")
		require.NotContains(t, out, "xenforo audit")
		summary := decodeToolOutput(t, out)
		require.Equal(t, "proposed", summary["status"])
		require.Equal(t, true, summary["proposal_only"])
		require.Regexp(t, campaignToolHashPattern, summary["content_hash"])
		require.Regexp(t, campaignToolHashPattern, summary["target_snapshot_hash"])
		briefs, err := env.st.ListCampaignBriefs(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Len(t, briefs, 1)
		require.Equal(t, domain.CampaignBriefProposed, briefs[0].Status)
		gotEng, _ := env.st.GetEngagement(env.ctx, eng.ID)
		require.Equal(t, domain.EngagementDraft, gotEng.Status)
		state, _ := env.st.GetCampaignState(env.ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, state.State)
		scopeRules, _ := env.st.ListScopeRules(env.ctx, eng.ID)
		require.Empty(t, scopeRules)
		events := env.eventsByKind(t, "campaign_brief_proposed")
		require.Len(t, events, 1)
		require.NotContains(t, events[0].PayloadJSON, "Sup3rSecret!")
		require.NotContains(t, events[0].PayloadJSON, "prove impact")
		coverage, err := env.st.ListCampaignCoverageItems(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Len(t, coverage, 1)
		require.Equal(t, domain.CoverageImpactGoal, coverage[0].Kind)
		require.Equal(t, "account_takeover_admin", coverage[0].DedupeKey)
		require.Equal(t, domain.CoverageUntested, coverage[0].Status)
		require.Equal(t, "supervisor", coverage[0].Source)
		require.NotContains(t, coverage[0].MetadataJSON, "Sup3rSecret!")
		// Re-proposing the same impact goals dedupes coverage items and
		// preserves the untested trust-boundary status.
		_, err = tools.UpdateCampaignBrief(env.ctx, eng.ID, briefJSON)
		require.NoError(t, err)
		coverage2, err := env.st.ListCampaignCoverageItems(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Len(t, coverage2, 1)
		require.Equal(t, domain.CoverageUntested, coverage2[0].Status)
		require.Equal(t, coverage[0].ID, coverage2[0].ID)

		for name, raw := range map[string]string{
			"unknown actor field": `{"name":"x","objective":"y","targets":[{"kind":"url","value":"http://172.33.10.20:8080"}],"impact_goals":["account_takeover_admin"],"approved_by":"operator"}`,
			"malformed":           `{"name":`,
			"array":               `[]`,
			"missing goals":       `{"name":"x","objective":"y","targets":[{"kind":"url","value":"http://172.33.10.20:8080"}]}`,
			"invalid goal":        `{"name":"x","objective":"y","targets":[{"kind":"url","value":"http://172.33.10.20:8080"}],"impact_goals":["not_a_goal"]}`,
			"oversized":           `{"name":"x","objective":"` + strings.Repeat("a", 66000) + `","targets":[{"kind":"url","value":"http://172.33.10.20:8080"}],"impact_goals":["account_takeover_admin"]}`,
		} {
			_, err := tools.UpdateCampaignBrief(env.ctx, eng.ID, raw)
			require.Error(t, err, name)
		}
		_, err = tools.UpdateCampaignBrief(env.ctx, "other-eng", briefJSON)
		require.Error(t, err)
		require.Contains(t, err.Error(), "does not match")

		legacy := newCampaignToolsEnv(t)
		legacy.seedAll(0)
		_, err = legacy.tools(testEngagementID).UpdateCampaignBrief(legacy.ctx, testEngagementID, briefJSON)
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_state_required")
	})

	t.Run("propose scope update proposal only", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedDraft(t)
		tools := env.tools(eng.ID)
		delta := `{"add":[{"type":"domain","value":"extra.example.com","note":"owner approved"}],"remove_rule_ids":[]}`
		out, err := tools.ProposeScopeUpdate(env.ctx, eng.ID, delta, "I am authorized to test extra.example.com")
		require.NoError(t, err)
		summary := decodeToolOutput(t, out)
		require.Equal(t, "proposed", summary["status"])
		require.Equal(t, true, summary["proposal_only"])
		require.Regexp(t, campaignToolHashPattern, summary["delta_hash"])
		require.NotContains(t, out, "I am authorized to test")
		require.NotContains(t, out, "extra.example.com")
		proposals, err := env.st.ListCampaignScopeProposalsByEngagement(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Len(t, proposals, 1)
		require.Equal(t, domain.ScopeProposalProposed, proposals[0].Status)
		scopeRules, _ := env.st.ListScopeRules(env.ctx, eng.ID)
		require.Empty(t, scopeRules)

		_, err = tools.ProposeScopeUpdate(env.ctx, eng.ID, delta, " ")
		require.Error(t, err)
		_, err = tools.ProposeScopeUpdate(env.ctx, eng.ID, delta, strings.Repeat("a", 8193))
		require.Error(t, err)
		_, err = tools.ProposeScopeUpdate(env.ctx, eng.ID, `{"add":[],"remove_rule_ids":[]}`, "attestation long enough")
		require.Error(t, err)
		_, err = tools.ProposeScopeUpdate(env.ctx, eng.ID, `{"add":[],"remove_rule_ids":["foreign-rule"],"attestation":"long enough"}`, "owner attestation long enough")
		require.Error(t, err)
		_, err = tools.ProposeScopeUpdate(env.ctx, eng.ID, `{"add":[{"type":"domain","value":"x.test"}],"remove_rule_ids":[],"approved_by":"operator"}`, "owner attestation long enough")
		require.Error(t, err)
		_, err = tools.ProposeScopeUpdate(env.ctx, "other-eng", delta, "owner attestation long enough")
		require.Error(t, err)
		require.Contains(t, err.Error(), "does not match")
		proposals, _ = env.st.ListCampaignScopeProposalsByEngagement(env.ctx, eng.ID)
		require.Len(t, proposals, 1)
	})

	t.Run("propose campaign plan kind and strict shape", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedDraft(t)
		tools := env.tools(eng.ID)
		// No brief yet -> plan proposal rejected.
		_, err := tools.ProposeCampaignPlan(env.ctx, eng.ID, campaignToolPlanJSON(), campaignToolReasonJSON())
		require.Error(t, err)
		_, err = env.svc.ProposeBrief(env.ctx, eng.ID, toolsBriefInput())
		require.NoError(t, err)
		out, err := tools.ProposeCampaignPlan(env.ctx, eng.ID, campaignToolPlanJSON(), campaignToolReasonJSON())
		require.NoError(t, err)
		summary := decodeToolOutput(t, out)
		require.Equal(t, "initial", summary["kind"])
		require.Equal(t, "proposed", summary["status"])
		require.Equal(t, true, summary["proposal_only"])
		require.Regexp(t, campaignToolHashPattern, summary["content_hash"])
		require.NotContains(t, out, "prove impact")
		plans, err := env.st.ListCampaignPlansByEngagement(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Len(t, plans, 1)
		require.Equal(t, domain.CampaignPlanProposed, plans[0].Status)
		runs, err := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.NoError(t, err)
		require.Empty(t, runs)

		for name, tc := range map[string]struct{ plan, reason string }{
			"plan array":    {`[]`, campaignToolReasonJSON()},
			"reason array":  {campaignToolPlanJSON(), `[]`},
			"empty plan":    {`{}`, campaignToolReasonJSON()},
			"empty reason":  {campaignToolPlanJSON(), `{}`},
			"trailing plan": {campaignToolPlanJSON() + ` trailing`, campaignToolReasonJSON()},
		} {
			_, err := tools.ProposeCampaignPlan(env.ctx, eng.ID, tc.plan, tc.reason)
			require.Error(t, err, name)
		}
		// Follow-up kind on active iterating campaign with approved brief.
		env2 := newCampaignToolsEnv(t)
		eng2, brief2 := env2.seedPlanned(t)
		env2.setState(t, eng2.ID, domain.CampaignIterating)
		out, err = env2.tools(eng2.ID).ProposeCampaignPlan(env2.ctx, eng2.ID, campaignToolPlanJSON(), `{"why":"new gap","follow_up":true}`)
		require.NoError(t, err)
		summary = decodeToolOutput(t, out)
		require.Equal(t, "followup", summary["kind"])
		require.Equal(t, brief2.ID, summary["brief_id"])
		plans, _ = env2.st.ListCampaignPlansByEngagement(env2.ctx, eng2.ID)
		require.Len(t, plans, 1)
		require.Equal(t, domain.CampaignPlanFollowup, plans[0].Kind)
	})

	t.Run("review and convergence audit draft and legacy", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedDraft(t)
		env.red.AddSecret("Sup3rSecret!")
		item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
			EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
			DedupeKey: "account_takeover_admin", Title: "admin ATO Sup3rSecret!",
		})
		require.NoError(t, err)
		tools := env.tools(eng.ID)
		out, err := tools.ReviewCampaignProgress(env.ctx, eng.ID)
		require.NoError(t, err)
		require.NotContains(t, out, "Sup3rSecret!")
		review := decodeToolOutput(t, out)
		require.Equal(t, eng.ID, review["engagement_id"])
		require.NotNil(t, review["state"])
		// Open impact goal IDs are returned (IDs only, no titles/secrets).
		openGoals, ok := review["open_impact_goal_ids"].([]any)
		require.True(t, ok)
		require.Contains(t, openGoals, item.ID)
		out, err = tools.CampaignConvergenceAudit(env.ctx, eng.ID)
		require.NoError(t, err)
		require.NotContains(t, out, "Sup3rSecret!")
		audit := decodeToolOutput(t, out)
		require.Equal(t, false, audit["passed"])
		require.NotEmpty(t, audit["audit_hash"])
		gaps, ok := audit["gaps"].([]any)
		require.True(t, ok)
		require.NotEmpty(t, gaps)
		require.Contains(t, out, "brief_not_approved")
		state, _ := env.st.GetCampaignState(env.ctx, eng.ID)
		require.Equal(t, domain.CampaignDraft, state.State)
		require.Len(t, env.eventsByKind(t, "campaign_convergence_audit"), 1)

		legacy := newCampaignToolsEnv(t)
		legacy.seedAll(0)
		_, err = legacy.tools(testEngagementID).ReviewCampaignProgress(legacy.ctx, testEngagementID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_state_required")
		_, err = legacy.tools(testEngagementID).CampaignConvergenceAudit(legacy.ctx, testEngagementID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "campaign_state_required")
	})
}

func TestStartCampaignPlanAndApplyUpdateExecutor(t *testing.T) {
	t.Run("start campaign plan idempotent integrity and goal", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
		runID, err := env.eng.StartCampaignPlan(env.ctx, plan)
		require.NoError(t, err)
		require.NotEmpty(t, runID)
		run, err := env.st.GetRun(env.ctx, runID)
		require.NoError(t, err)
		require.Equal(t, "approved plan goal", run.Goal)
		require.Equal(t, domain.OriginSupervisor, run.Origin)
		stored, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
		require.NoError(t, err)
		require.Equal(t, runID, stored.RunID)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
		require.Len(t, env.eventsByKind(t, eventCampaignPlanStarted), 1)

		// Retrying with the original plan value (RunID still empty) returns
		// the same run and does not enqueue another job.
		again, err := env.eng.StartCampaignPlan(env.ctx, plan)
		require.NoError(t, err)
		require.Equal(t, runID, again)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
		require.Len(t, env.eventsByKind(t, eventCampaignPlanStarted), 1)

		// Tampered hash and unsupported kinds fail closed.
		bad := plan
		bad.ID = uuid.NewString()
		bad.ContentHash = "sha256:" + strings.Repeat("0", 64)
		_, err = env.eng.StartCampaignPlan(env.ctx, bad)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCampaignPlanIntegrity)
		updatePlan := plan
		updatePlan.ID = uuid.NewString()
		updatePlan.Kind = domain.CampaignPlanUpdate
		_, err = env.eng.StartCampaignPlan(env.ctx, updatePlan)
		require.Error(t, err)
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
		require.NoError(t, env.st.VerifyEventChain(env.ctx))
	})

	t.Run("apply plan update pending-only idempotent and ownership", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		run, _, _, runID := env.seedCampaignWithRun(t, "account_takeover_admin")
		engID := run.EngagementID
		env.seedNode(t, runID, "n1", domain.NodePending, "Pending verify")
		env.seedNode(t, runID, "n2", domain.NodePending, "Pending cleanup")
		env.seedNode(t, runID, "n3", domain.NodeDone, "Done recon")
		env.seedNode(t, runID, "n4", domain.NodeRunning, "Running exploit")
		updateJSON := `{"add_nodes":[{"title":"n5","agent_role":"verifier"}],"cancel_node_ids":["n2"]}`
		updateHash, err := campaign.PlanContentHash(json.RawMessage(updateJSON))
		require.NoError(t, err)
		plan := domain.CampaignPlan{
			ID: uuid.NewString(), EngagementID: engID, RunID: runID,
			Kind: domain.CampaignPlanUpdate, Status: domain.CampaignPlanApproved,
			PlanJSON: updateJSON, ContentHash: updateHash,
			ApprovedBy: "operator", ApprovedAt: *env.now, CreatedAt: *env.now,
		}

		// Running/completed nodes cannot be cancelled.
		badDone := plan
		badDone.PlanJSON = `{"add_nodes":[],"cancel_node_ids":["n3"]}`
		badDone.ContentHash, _ = campaign.PlanContentHash(json.RawMessage(badDone.PlanJSON))
		require.Error(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, badDone))
		badRunning := plan
		badRunning.PlanJSON = `{"add_nodes":[],"cancel_node_ids":["n4"]}`
		badRunning.ContentHash, _ = campaign.PlanContentHash(json.RawMessage(badRunning.PlanJSON))
		require.Error(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, badRunning))
		// Tampered hash and foreign engagement are rejected before writes.
		tampered := plan
		tampered.ContentHash = "sha256:" + strings.Repeat("0", 64)
		require.Error(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, tampered))
		foreign := plan
		foreign.EngagementID = "other-eng"
		require.Error(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, foreign))

		require.NoError(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, plan))
		nodes, err := env.st.ListNodesByRun(env.ctx, runID)
		require.NoError(t, err)
		var added *domain.Node
		statusByID := map[string]domain.NodeStatus{}
		for i := range nodes {
			statusByID[nodes[i].ID] = nodes[i].Status
			if nodes[i].Title == "n5" {
				added = &nodes[i]
			}
		}
		require.NotNil(t, added)
		require.Equal(t, agents.RoleVerifier, added.AgentRole)
		require.Equal(t, domain.NodeCancelled, statusByID["n2"])
		require.Equal(t, domain.NodePending, statusByID["n1"])
		require.Equal(t, domain.NodeDone, statusByID["n3"])
		require.Equal(t, domain.NodeRunning, statusByID["n4"])
		require.Contains(t, added.InputJSON, "Execute the approved campaign plan update step: n5")
		require.Len(t, env.eventsByKind(t, eventCampaignPlanUpdateApplied), 1)
		require.NotEmpty(t, env.eventsByKind(t, "plan_replanned"))

		// Repeat application with same plan is idempotent (no duplicate node
		// or event, no error).
		beforeNodes := len(nodes)
		require.NoError(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, plan))
		after, err := env.st.ListNodesByRun(env.ctx, runID)
		require.NoError(t, err)
		require.Len(t, after, beforeNodes)
		require.Len(t, env.eventsByKind(t, eventCampaignPlanUpdateApplied), 1)

		// Minimal update plan shape accepted (instructions default, no ID/hash).
		run2 := domain.Run{
			ID: uuid.NewString(), EngagementID: engID, Goal: "second run",
			Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: *env.now,
		}
		require.NoError(t, env.st.CreateRun(env.ctx, run2))
		env.seedNode(t, run2.ID, "m1", domain.NodePending, "Pending one")
		minimal := domain.CampaignPlan{
			EngagementID: engID, RunID: run2.ID, Kind: domain.CampaignPlanUpdate,
			PlanJSON: `{"add_nodes":[{"title":"m2","agent_role":"verifier"}],"cancel_node_ids":["m1"]}`,
		}
		require.NoError(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, minimal))
		nodes2, err := env.st.ListNodesByRun(env.ctx, run2.ID)
		require.NoError(t, err)
		found := false
		for _, n := range nodes2 {
			if n.Title == "m2" {
				found = true
			}
			if n.ID == "m1" {
				require.Equal(t, domain.NodeCancelled, n.Status)
			}
		}
		require.True(t, found)
		require.NoError(t, env.st.VerifyEventChain(env.ctx))
	})

	t.Run("confirm plan update through campaign executor applies pending nodes", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		run, brief, initial, runID := env.seedCampaignWithRun(t, "account_takeover_admin")
		engID := run.EngagementID
		env.seedNode(t, runID, "u-pending", domain.NodePending, "Pending update")
		env.seedNode(t, runID, "u-done", domain.NodeDone, "Done node")
		updateJSON := `{"add_nodes":[{"title":"u-added","agent_role":"verifier","instructions":"verify chain"}],"cancel_node_ids":["u-pending"]}`
		update, err := env.svc.ProposePlan(env.ctx, engID, campaign.PlanInput{
			Kind: domain.CampaignPlanUpdate, BriefID: brief.ID, GoalSummary: "add verifier",
			PlanJSON: json.RawMessage(updateJSON), ReasonJSON: json.RawMessage(`{"why":"coverage gap"}`),
		})
		require.NoError(t, err)
		newRunID, err := env.svc.ConfirmPlan(env.ctx, engID, update.ID, update.ContentHash)
		require.NoError(t, err)
		require.Equal(t, runID, newRunID)
		storedPlan, err := env.st.GetCampaignPlan(env.ctx, update.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignPlanApproved, storedPlan.Status)
		require.Equal(t, runID, storedPlan.RunID)
		oldPlan, err := env.st.GetCampaignPlan(env.ctx, initial.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignPlanSuperseded, oldPlan.Status)
		state, err := env.st.GetCampaignState(env.ctx, engID)
		require.NoError(t, err)
		require.Equal(t, domain.CampaignIterating, state.State)
		require.Equal(t, update.ID, state.CurrentPlanID)

		nodes, err := env.st.ListNodesByRun(env.ctx, runID)
		require.NoError(t, err)
		foundAdded := false
		for _, n := range nodes {
			switch n.ID {
			case "u-pending":
				require.Equal(t, domain.NodeCancelled, n.Status)
			case "u-done":
				require.Equal(t, domain.NodeDone, n.Status)
			}
			if n.Title == "u-added" {
				foundAdded = true
				require.Equal(t, agents.RoleVerifier, n.AgentRole)
			}
		}
		require.True(t, foundAdded)
		require.Len(t, env.eventsByKind(t, eventCampaignPlanUpdateApplied), 1)
		require.NotEmpty(t, env.eventsByKind(t, "plan_replanned"))
		require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
		require.NoError(t, env.st.VerifyEventChain(env.ctx))
	})
}

func TestCampaignToolsNoSecretsInSupervisorOutputs(t *testing.T) {
	env := newCampaignToolsEnv(t)
	env.red.AddSecret("Sup3rSecret!")
	eng, brief := env.seedPlanned(t)
	_ = env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
	tools := env.tools(eng.ID)
	s, err := tools.ReviewCampaignProgress(env.ctx, eng.ID)
	require.NoError(t, err)
	require.NotContains(t, s, "Sup3rSecret!")
	s, err = tools.CampaignConvergenceAudit(env.ctx, eng.ID)
	require.NoError(t, err)
	require.NotContains(t, s, "Sup3rSecret!")
	_, err = tools.StartRunPlan(env.ctx, eng.ID, "goal", "")
	require.NoError(t, err)
	for _, ev := range env.eventsByKind(t, eventCampaignPlanStarted) {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		require.NotContains(t, ev.PayloadJSON, "approved plan goal")
	}
}

func TestReviewCampaignProgressSafeProjection(t *testing.T) {
	env := newCampaignToolsEnv(t)
	const secret = "Sup3rStateSecret!"
	env.red.AddSecret(secret)
	eng, _ := env.seedDraft(t)
	state, err := env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	state.WaiverJSON = `{"reason":"owner waiver ` + secret + `","waived_at":"2026-12-20T12:00:00Z","waived_by":"operator","incomplete":true,"state":"iterating"}`
	state.ConvergenceJSON = `{"audit_hash":"sha256:` + strings.Repeat("a", 64) + `","gaps":[{"kind":"impact_goal_open","reason":"` + secret + `"}]}`
	require.NoError(t, env.st.UpdateCampaignState(env.ctx, *state))

	out, err := env.tools(eng.ID).ReviewCampaignProgress(env.ctx, eng.ID)
	require.NoError(t, err)
	require.NotContains(t, out, secret)
	require.NotContains(t, out, "waiver_json")
	require.NotContains(t, out, "convergence_json")
	require.NotContains(t, strings.ToLower(out), "waived_at")
	var summary map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &summary))
	require.Equal(t, eng.ID, summary["engagement_id"])
	stateVal, ok := summary["state"].(string)
	require.True(t, ok, "state must be projected as a string, got %T", summary["state"])
	require.Equal(t, "draft", stateVal)
	for _, key := range []string{
		"engagement_id", "state", "findings_verified", "findings_unverified",
		"coverage_by_status", "open_lead_ids", "open_chain_ids",
		"open_impact_goal_ids", "caps_status", "generated_at",
	} {
		require.Contains(t, summary, key)
	}
}

func TestStartCampaignPlanBindsStoredPlanRow(t *testing.T) {
	t.Run("caller plan json hash mismatch rejected", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
		caller := plan
		caller.PlanJSON = `{"steps":["tampered"],"objective":"tampered"}`
		caller.ContentHash, _ = campaign.PlanContentHash(json.RawMessage(caller.PlanJSON))
		_, err := env.eng.StartCampaignPlan(env.ctx, caller)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCampaignPlanIntegrity)
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
		require.Zero(t, jobKindCounts(t, env.harness)[JobKindRun])
		got, _ := env.st.GetCampaignPlan(env.ctx, plan.ID)
		require.Empty(t, got.RunID)
	})

	t.Run("tampered stored plan rejected before linked-run return", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		run, _, initial, _ := env.seedCampaignWithRun(t, "account_takeover_admin")
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE campaign_plans SET plan_json=? WHERE id=?`,
			`{"steps":["tampered"]}`, initial.ID)
		require.NoError(t, err)
		_, err = env.eng.StartCampaignPlan(env.ctx, initial)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCampaignPlanIntegrity)
		runs, _ := env.st.ListRunsByEngagement(env.ctx, run.EngagementID)
		require.Len(t, runs, 1)
		require.Equal(t, run.ID, runs[0].ID)
	})

	t.Run("caller brief mismatch rejected", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
		caller := plan
		caller.BriefID = "other-brief"
		_, err := env.eng.StartCampaignPlan(env.ctx, caller)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCampaignPlanIntegrity)
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
	})

	t.Run("omitted caller brief uses stored brief and stored reason goal", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "stored plan goal")
		caller := plan
		caller.BriefID = ""
		caller.ContentHash = ""
		caller.ReasonJSON = ""
		runID, err := env.eng.StartCampaignPlan(env.ctx, caller)
		require.NoError(t, err)
		require.NotEmpty(t, runID)
		run, err := env.st.GetRun(env.ctx, runID)
		require.NoError(t, err)
		require.Equal(t, "stored plan goal", run.Goal)
		got, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
		require.NoError(t, err)
		require.Equal(t, runID, got.RunID)
	})

	t.Run("omitted caller brief still verifies stored brief integrity", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, brief := env.seedPlanned(t)
		plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "stored plan goal")
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE campaign_briefs SET status='proposed' WHERE id=?`, brief.ID)
		require.NoError(t, err)
		caller := plan
		caller.BriefID = ""
		_, err = env.eng.StartCampaignPlan(env.ctx, caller)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCampaignPlanIntegrity)
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
	})

	t.Run("stored plan with empty brief rejected even when caller omits brief", func(t *testing.T) {
		env := newCampaignToolsEnv(t)
		eng, _ := env.seedPlanned(t)
		planJSON := campaignToolPlanJSON()
		hash, err := campaign.PlanContentHash(json.RawMessage(planJSON))
		require.NoError(t, err)
		plan := domain.CampaignPlan{
			ID: uuid.NewString(), EngagementID: eng.ID, Iteration: 1,
			Kind: domain.CampaignPlanInitial, Status: domain.CampaignPlanApproved,
			PlanJSON: planJSON, ReasonJSON: `{"goal_summary":"no brief plan"}`,
			ContentHash: hash, ApprovedBy: "operator", ApprovedAt: *env.now, CreatedAt: *env.now,
		}
		require.NoError(t, env.st.CreateCampaignPlan(env.ctx, plan))
		caller := plan
		caller.BriefID = ""
		_, err = env.eng.StartCampaignPlan(env.ctx, caller)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCampaignPlanIntegrity)
		runs, _ := env.st.ListRunsByEngagement(env.ctx, eng.ID)
		require.Empty(t, runs)
	})
}

func TestStartRunPlanCampaignNonTransitionableStatePrefight(t *testing.T) {
	env := newCampaignToolsEnv(t)
	eng, brief := env.seedPlanned(t)
	plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved plan goal")
	env.setState(t, eng.ID, domain.CampaignReporting)
	_, err := env.tools(eng.ID).StartRunPlan(env.ctx, eng.ID, "goal", "")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrCampaignPlanRequired)
	require.Contains(t, err.Error(), "invalid_state_transition")
	runs, err := env.st.ListRunsByEngagement(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, runs)
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindRun])
	require.Empty(t, env.eventsByKind(t, eventCampaignPlanStarted))
	got, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Empty(t, got.RunID)
}

func TestRequestReportCampaignQueueFailureConsistency(t *testing.T) {
	env := newCampaignToolsEnv(t)
	eng, _ := env.seedPlanned(t, "account_takeover_admin")
	env.setState(t, eng.ID, domain.CampaignIterating)
	run := env.seedCompletedCampaignRun(t, eng.ID)
	item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
		DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, env.cov.UpdateStatus(env.ctx, eng.ID, item.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))
	env.setState(t, eng.ID, domain.CampaignConverged)

	env.eng.Queue = &failingQueue{err: errors.New("queue unavailable")}
	_, err = env.tools(eng.ID).RequestReport(env.ctx, run.ID, "bug_bounty", "en")
	require.Error(t, err)
	require.Contains(t, err.Error(), "queue unavailable")
	require.Empty(t, env.eventsByKind(t, eventCampaignReportAuthorized))
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])

	env.eng.Queue = env.harness.q
	{
		_, reqErr := env.tools(eng.ID).RequestReport(env.ctx, run.ID, "bug_bounty", "en")
		require.NoError(t, reqErr)
	}
	require.Len(t, env.eventsByKind(t, eventCampaignReportAuthorized), 1)
	require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindReport])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

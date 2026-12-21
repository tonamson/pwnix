package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func (env *campaignToolsEnv) drainEngineQueue(t *testing.T) int {
	t.Helper()
	count := 0
	for {
		job, err := env.q.Claim(env.ctx, "campaign-review-test", 30*time.Second)
		require.NoError(t, err)
		if job == nil {
			return count
		}
		require.NoError(t, env.eng.HandleJob(env.ctx, *job))
		require.NoError(t, env.q.Complete(env.ctx, job.ID, job.LeaseOwner))
		count++
		if count > 200 {
			t.Fatal("queue drain did not terminate")
		}
	}
}

func (env *campaignToolsEnv) seedReviewCampaign(t *testing.T, goals ...string) (domain.Engagement, domain.Run, domain.CampaignPlan) {
	t.Helper()
	eng, brief := env.seedPlanned(t, goals...)
	plan := env.seedApprovedUnstartedPlan(t, eng.ID, brief.ID, "approved campaign goal")
	state, err := env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	state.State = domain.CampaignIterating
	state.CurrentPlanID = plan.ID
	state.UpdatedAt = *env.now
	require.NoError(t, env.st.UpdateCampaignState(env.ctx, *state))
	run := env.seedCompletedCampaignRun(t, eng.ID)
	plan.RunID = run.ID
	require.NoError(t, env.st.UpdateCampaignPlan(env.ctx, plan))
	return eng, run, plan
}

func campaignReviewEventPayloads(t *testing.T, env *campaignToolsEnv) []map[string]any {
	t.Helper()
	evs := env.eventsByKind(t, EventCampaignReview)
	out := make([]map[string]any, 0, len(evs))
	for _, ev := range evs {
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		out = append(out, payload)
	}
	return out
}

func TestCampaignReviewTransitionsConvergedOnlyAfterAuditPass(t *testing.T) {
	env := newCampaignToolsEnv(t)
	env.red.AddSecret("Sup3rSecret!")
	eng, run, _ := env.seedReviewCampaign(t, "rce_code_execution")
	item, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
		DedupeKey: "rce_code_execution", Title: "RCE proof",
		Metadata: map[string]any{"note": "Sup3rSecret!"},
	})
	require.NoError(t, err)

	jobID, err := env.eng.EnqueueCampaignReview(env.ctx, eng.ID, run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindCampaignReview])
	env.drainEngineQueue(t)

	state, err := env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, state.State)
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport], "review must never auto-enqueue final report")
	require.Contains(t, state.ConvergenceJSON, "audit_hash")
	require.Contains(t, state.ConvergenceJSON, "impact_goal_open")
	events := campaignReviewEventPayloads(t, env)
	require.Len(t, events, 1)
	require.Equal(t, eng.ID, events[0]["engagement_id"])
	require.Equal(t, run.ID, events[0]["run_id"])
	require.Equal(t, false, events[0]["audit_passed"])
	require.Equal(t, "iterating", events[0]["state"])
	require.NotContains(t, events[0], "transitioned_to")
	rawEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: EventCampaignReview, Limit: 100})
	require.NoError(t, err)
	require.NotContains(t, rawEvents[0].PayloadJSON, "Sup3rSecret!")

	require.NoError(t, env.cov.UpdateStatus(env.ctx, eng.ID, item.ID, domain.CoverageVerified, "", "verified by verifier evidence", "verifier", nil, nil))

	// EnqueueCampaignReview is idempotent while a review job is active.
	jobID, err = env.eng.EnqueueCampaignReview(env.ctx, eng.ID, run.ID)
	require.NoError(t, err)
	againID, err := env.eng.EnqueueCampaignReview(env.ctx, eng.ID, run.ID)
	require.NoError(t, err)
	require.Equal(t, jobID, againID)
	require.Equal(t, 2, jobKindCounts(t, env.harness)[JobKindCampaignReview])
	env.drainEngineQueue(t)

	state, err = env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignConverged, state.State)
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindReport])
	var convergence map[string]any
	require.NoError(t, json.Unmarshal([]byte(state.ConvergenceJSON), &convergence))
	require.Equal(t, true, convergence["passed"])
	require.Regexp(t, campaignToolHashPattern, convergence["audit_hash"])
	events = campaignReviewEventPayloads(t, env)
	require.Len(t, events, 2)
	require.Equal(t, true, events[1]["audit_passed"])
	require.Equal(t, "converged", events[1]["state"])
	require.Equal(t, "converged", events[1]["transitioned_to"])
	require.Equal(t, float64(0), events[1]["gap_count"])
	require.NotContains(t, rawEvents[0].PayloadJSON, "Sup3rSecret!")

	// A new unresolved gap after convergence reopens the campaign to iterating.
	gap, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageEndpoint, DedupeKey: "GET:/admin", Title: "GET /admin",
	})
	require.NoError(t, err)
	_, err = env.eng.EnqueueCampaignReview(env.ctx, eng.ID, run.ID)
	require.NoError(t, err)
	env.drainEngineQueue(t)
	state, err = env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, state.State)
	events = campaignReviewEventPayloads(t, env)
	require.Len(t, events, 3)
	require.Equal(t, false, events[2]["audit_passed"])
	require.Equal(t, "iterating", events[2]["state"])
	require.Equal(t, "iterating", events[2]["transitioned_to"])
	require.Equal(t, "converged", events[2]["previous_state"])
	require.Equal(t, 1, len(events[2]["gap_kinds"].([]any)))
	_ = gap
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestCampaignReviewEnqueueValidationAndTerminalHookIdempotent(t *testing.T) {
	env := newCampaignToolsEnv(t)
	eng, run, _ := env.seedReviewCampaign(t, "rce_code_execution")

	// Foreign run ownership fails closed before enqueueing.
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "other-engagement", Name: "Other", Status: domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}))
	other := domain.Run{
		ID: uuid.NewString(), EngagementID: "other-engagement", Goal: "other",
		Origin: domain.OriginSupervisor, Status: domain.RunCompleted,
		ModelRoutingJSON: "{}", CreatedAt: *env.now, EndedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, other))
	_, err := env.eng.EnqueueCampaignReview(env.ctx, eng.ID, other.ID)
	require.Error(t, err)
	require.Zero(t, jobKindCounts(t, env.harness)[JobKindCampaignReview])

	// Post-terminal hook enqueues once even when called repeatedly and does
	// nothing for legacy engagements without campaign state.
	require.NoError(t, env.eng.enqueueTerminalCampaignReview(env.ctx, eng.ID, run.ID))
	require.NoError(t, env.eng.enqueueTerminalCampaignReview(env.ctx, eng.ID, run.ID))
	require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindCampaignReview])
	env.drainEngineQueue(t)
	require.NoError(t, env.eng.enqueueTerminalCampaignReview(env.ctx, eng.ID, run.ID))
	require.Equal(t, 2, jobKindCounts(t, env.harness)[JobKindCampaignReview])
	env.drainEngineQueue(t)

	legacy := newCampaignToolsEnv(t)
	legacy.seedAll(0)
	require.NoError(t, legacy.eng.enqueueTerminalCampaignReview(legacy.ctx, testEngagementID, "legacy-run"))
	require.Zero(t, jobKindCounts(t, legacy.harness)[JobKindCampaignReview])
	_ = env
}

func TestPlanUpdateOnlyMutatesPendingNodesAndFollowupCreatesNewRun(t *testing.T) {
	env := newCampaignToolsEnv(t)
	run, _, initialPlan, runID := env.seedCampaignWithRun(t, "account_takeover_admin")
	engID := run.EngagementID
	require.Equal(t, 1, jobKindCounts(t, env.harness)[JobKindRun])
	env.seedNode(t, runID, "n1", domain.NodeDone, "Completed recon")
	env.seedNode(t, runID, "n2", domain.NodeRunning, "Running exploit")
	env.seedNode(t, runID, "n3", domain.NodePending, "Pending verify")

	// Completed/running nodes cannot be cancelled.
	bad := domain.CampaignPlan{
		EngagementID: engID, RunID: runID, Kind: domain.CampaignPlanUpdate,
		PlanJSON: `{"add_nodes":[{"title":"n4","agent_role":"verifier"}],"cancel_node_ids":["n2"]}`,
	}
	require.Error(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, bad))
	require.NoError(t, env.eng.ApplyCampaignPlanUpdate(env.ctx, domain.CampaignPlan{
		EngagementID: engID, RunID: runID, Kind: domain.CampaignPlanUpdate,
		PlanJSON: `{"add_nodes":[{"title":"n4","agent_role":"verifier"}],"cancel_node_ids":["n3"]}`,
	}))
	nodes, err := env.st.ListNodesByRun(env.ctx, runID)
	require.NoError(t, err)
	statuses := map[string]domain.NodeStatus{}
	for _, n := range nodes {
		statuses[n.ID] = n.Status
	}
	require.Equal(t, domain.NodeDone, statuses["n1"])
	require.Equal(t, domain.NodeRunning, statuses["n2"])
	require.Equal(t, domain.NodeCancelled, statuses["n3"])

	// Mark the run terminal + campaign converged, then confirm a follow-up
	// plan: state returns to iterating and a new run is created with parent
	// run / iteration linkage recorded in plan reason JSON and events.
	runRow, err := env.st.GetRun(env.ctx, runID)
	require.NoError(t, err)
	runRow.Status = domain.RunCompleted
	runRow.EndedAt = *env.now
	require.NoError(t, env.st.UpdateRun(env.ctx, *runRow))
	state, err := env.st.GetCampaignState(env.ctx, engID)
	require.NoError(t, err)
	state.State = domain.CampaignConverged
	require.NoError(t, env.st.UpdateCampaignState(env.ctx, *state))
	brief, err := env.st.GetLatestApprovedCampaignBrief(env.ctx, engID)
	require.NoError(t, err)

	followup, err := env.svc.ProposePlan(env.ctx, engID, campaign.PlanInput{
		Kind: domain.CampaignPlanFollowup, BriefID: brief.ID, GoalSummary: "next iteration gap",
		PlanJSON:   json.RawMessage(`{"steps":["verify chain"]}`),
		ReasonJSON: json.RawMessage(`{"why":"remaining gap"}`),
	})
	require.NoError(t, err)
	require.Equal(t, initialPlan.Iteration+1, followup.Iteration)
	var reason map[string]any
	require.NoError(t, json.Unmarshal([]byte(followup.ReasonJSON), &reason))
	require.Equal(t, runID, reason["parent_run_id"])
	require.Equal(t, float64(followup.Iteration), reason["iteration"])

	newRunID, err := env.svc.ConfirmPlan(env.ctx, engID, followup.ID, followup.ContentHash)
	require.NoError(t, err)
	require.NotEmpty(t, newRunID)
	require.NotEqual(t, runID, newRunID)
	newRun, err := env.st.GetRun(env.ctx, newRunID)
	require.NoError(t, err)
	require.Equal(t, engID, newRun.EngagementID)
	state, err = env.st.GetCampaignState(env.ctx, engID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, state.State)
	require.Equal(t, followup.ID, state.CurrentPlanID)
	storedFollowup, err := env.st.GetCampaignPlan(env.ctx, followup.ID)
	require.NoError(t, err)
	require.Equal(t, newRunID, storedFollowup.RunID)
	require.Equal(t, 2, jobKindCounts(t, env.harness)[JobKindRun])

	approvedEvents := env.eventsByKind(t, "campaign_plan_approved")
	var followPayload map[string]any
	for _, ev := range approvedEvents {
		var p map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
		if p["plan_id"] == followup.ID {
			followPayload = p
		}
	}
	require.NotNil(t, followPayload)
	require.Equal(t, float64(followup.Iteration), followPayload["iteration"])
	require.Equal(t, newRunID, followPayload["run_id"])
	require.Equal(t, runID, followPayload["parent_run_id"])
	startedEvents := env.eventsByKind(t, eventCampaignPlanStarted)
	lastStarted := startedEvents[len(startedEvents)-1]
	var started map[string]any
	require.NoError(t, json.Unmarshal([]byte(lastStarted.PayloadJSON), &started))
	require.Equal(t, newRunID, started["run_id"])
	require.Equal(t, runID, started["parent_run_id"])
	require.Equal(t, float64(followup.Iteration), started["iteration"])

	// Legacy engagement runs never get campaign review jobs.
	legacy := newCampaignToolsEnv(t)
	legacy.seedAll(0)
	legacyRun, err := legacy.eng.StartRun(legacy.ctx, testEngagementID, "legacy run", domain.OriginAPI, "{}")
	require.NoError(t, err)
	require.NotEmpty(t, legacyRun.ID)
	require.NoError(t, legacy.eng.enqueueTerminalCampaignReview(legacy.ctx, testEngagementID, legacyRun.ID))
	require.Zero(t, jobKindCounts(t, legacy.harness)[JobKindCampaignReview])
}

func TestCampaignReviewPreservesOperatorWaiverAndCurrentPlan(t *testing.T) {
	env := newCampaignToolsEnv(t)
	eng, run, plan := env.seedReviewCampaign(t, "rce_code_execution")
	waiver := `{"reason":"operator waiver preserved across review","waived_at":"2026-12-20T12:00:00Z","waived_by":"operator","incomplete":true,"state":"iterating"}`
	state, err := env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	state.WaiverJSON = waiver
	state.CurrentPlanID = plan.ID
	state.CurrentBriefID = "brief-review-keep"
	state.UpdatedAt = env.now.Add(time.Minute)
	require.NoError(t, env.st.UpdateCampaignState(env.ctx, *state))

	_, err = env.eng.EnqueueCampaignReview(env.ctx, eng.ID, run.ID)
	require.NoError(t, err)
	env.drainEngineQueue(t)

	got, err := env.st.GetCampaignState(env.ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, waiver, got.WaiverJSON, "review must preserve recorded waiver")
	require.Equal(t, plan.ID, got.CurrentPlanID, "review must preserve current plan")
	require.Equal(t, "brief-review-keep", got.CurrentBriefID, "review must preserve current brief")
	require.Contains(t, got.ConvergenceJSON, "audit_hash")
}

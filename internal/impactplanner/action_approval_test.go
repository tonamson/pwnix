package impactplanner

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func plannerActionApprovalCfg() PlannerConfig {
	return PlannerConfig{
		MaxIterations: 1, MaxActions: 2, MaxNoProgress: 5,
		MaxTokens: 1000, MaxWallClockSeconds: 60,
	}
}

func TestPlannerConcurrentRunGoalSameCampaignRejectedAtomically(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	started := make(chan struct{})
	release := make(chan struct{})
	var closeOnce sync.Once
	releaseAll := func() { closeOnce.Do(func() { close(release) }) }
	defer releaseAll()
	var calls atomic.Int32
	env.executor.fn = func(ctx context.Context, req ActionRequest) (ActionResult, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			return ActionResult{Status: "ok"}, nil
		case <-ctx.Done():
			return ActionResult{}, ctx.Err()
		}
	}

	p := env.newPlanner(PlannerConfig{
		MaxIterations: 2, MaxActions: 5, MaxNoProgress: 5,
		MaxTokens: 1000, MaxWallClockSeconds: 60,
	}, nil)
	clone, err := p.WithConfig(PlannerConfig{
		MaxIterations: 1, MaxActions: 1, MaxNoProgress: 5,
		MaxTokens: 1000, MaxWallClockSeconds: 60,
	})
	require.NoError(t, err)
	require.NotSame(t, p, clone)
	req := env.runRequest()
	type result struct {
		summary RunSummary
		err     error
	}
	firstCh := make(chan result, 1)
	go func() {
		summary, runErr := p.RunGoal(env.ctx, req)
		firstCh <- result{summary: summary, err: runErr}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first RunGoal did not reach the executor")
	}

	secondSummary, secondErr := clone.RunGoal(env.ctx, req)
	require.ErrorIs(t, secondErr, ErrCampaignBusy)
	require.Zero(t, secondSummary.Iterations)
	require.Equal(t, int32(1), calls.Load(), "busy clone must not execute another action")

	eventsDuring, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: EventKindImpactPlannerIteration, Limit: 1000})
	require.NoError(t, err)
	require.Empty(t, eventsDuring, "busy rejection must have no ledger side effects before the held action completes")

	releaseAll()
	var first result
	select {
	case first = <-firstCh:
	case <-time.After(5 * time.Second):
		t.Fatal("first RunGoal did not finish after release")
	}
	require.NoError(t, first.err)
	require.Equal(t, StopReasonBudgetExhausted, first.summary.StopReason)
	require.Equal(t, 2, first.summary.Iterations)
	require.Equal(t, int32(2), calls.Load(), "only the claimed request may execute up to its max_actions")

	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 2)
	seen := map[string]bool{}
	for _, it := range iterations {
		require.NotEmpty(t, it.ID)
		require.False(t, seen[it.ID], "iteration ids must be unique")
		seen[it.ID] = true
	}
	state, err := p.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.Equal(t, CampaignStatusBudgetExhausted, state.Status)
	require.Equal(t, 2, state.Iterations)
	require.Equal(t, 2, state.Actions)
	require.Equal(t, 2, state.BudgetAfter.IterationsUsed)
	require.Equal(t, 2, state.BudgetAfter.ActionsUsed)
	require.Zero(t, state.BudgetAfter.IterationsRemaining)
	require.True(t, state.CleanupComplete)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestPlannerWithConfigSharedRuntimeStopCancelsActiveClone(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	started := make(chan struct{})
	var startedOnce sync.Once
	env.executor.fn = func(ctx context.Context, req ActionRequest) (ActionResult, error) {
		startedOnce.Do(func() { close(started) })
		<-ctx.Done()
		return ActionResult{}, ctx.Err()
	}
	p := env.newPlanner(PlannerConfig{
		MaxIterations: 3, MaxActions: 5, MaxNoProgress: 5,
		MaxTokens: 1000, MaxWallClockSeconds: 60,
	}, nil)
	clone, err := p.WithConfig(PlannerConfig{
		MaxIterations: 3, MaxActions: 5, MaxNoProgress: 5,
		MaxTokens: 1000, MaxWallClockSeconds: 60,
	})
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		_, runErr := clone.RunGoal(env.ctx, env.runRequest())
		done <- runErr
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("clone RunGoal did not reach the executor")
	}
	require.NoError(t, p.Stop(env.ctx, env.runID, "operator_kill"))
	select {
	case runErr := <-done:
		require.NoError(t, runErr)
	case <-time.After(5 * time.Second):
		t.Fatal("clone RunGoal was not canceled by parent Stop")
	}
	state, err := p.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.Equal(t, CampaignStatusStopped, state.Status)
	require.True(t, state.CleanupComplete)
	require.NotEmpty(t, env.cleanup.Calls())
}

func TestPlannerActionApprovalLifecycle(t *testing.T) {
	t.Run("pause reuse approve consume replay", func(t *testing.T) {
		env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
			testAction("test_gated", func(e *ActionEntry) { e.RequiresApproval = true }),
		})
		p := env.newPlanner(plannerActionApprovalCfg(), nil)
		req := env.runRequest()
		summary, err := p.RunGoal(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, StopReasonApprovalWait, summary.StopReason)
		require.Zero(t, summary.Iterations)
		require.Empty(t, env.executor.Calls())
		require.NotEmpty(t, summary.PendingApprovalID)
		require.Len(t, summary.PendingApprovalHash, 64)
		require.Equal(t, "test_gated", summary.PendingApprovalActionID)

		pending, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, env.engID)
		require.NoError(t, err)
		require.Len(t, pending, 1)
		apr := pending[0]
		require.Equal(t, summary.PendingApprovalID, apr.ID)
		require.Equal(t, summary.PendingApprovalHash, apr.InvocationHash)
		require.Equal(t, domain.ApprovalKindToolInvocation, apr.ApprovalKind)
		require.Equal(t, env.runID, apr.RunID)
		require.Equal(t, env.nodeID, apr.NodeID)
		require.NotContains(t, apr.ProposedActionJSON, testPlannerSecret)
		var binding ActionApprovalBinding
		require.NoError(t, json.Unmarshal([]byte(apr.ProposedActionJSON), &binding))
		require.Equal(t, ActionApprovalBindingVersion, binding.Version)
		require.Equal(t, "test_gated", binding.ActionID)
		require.Equal(t, "info_exposure", binding.Goal)
		require.Equal(t, env.engID, binding.EngagementID)
		require.Equal(t, env.runID, binding.RunID)
		require.Equal(t, env.nodeID, binding.NodeID)
		require.NotEmpty(t, binding.PlanHash)
		require.NotEmpty(t, binding.StateHash)
		require.NotEmpty(t, binding.ActionKey)
		normalizedCfg, cfgErr := normalizePlannerConfig(plannerActionApprovalCfg())
		require.NoError(t, cfgErr)
		require.Equal(t, normalizedCfg, binding.Budget)
		hash, err := binding.Hash()
		require.NoError(t, err)
		require.Equal(t, apr.InvocationHash, hash)
		state, err := p.CampaignState(env.ctx, env.runID)
		require.NoError(t, err)
		require.Equal(t, CampaignStatusApprovalWait, state.Status)
		require.Equal(t, apr.ID, state.ApprovalID)
		require.Equal(t, apr.InvocationHash, state.ApprovalHash)
		require.Equal(t, "tool_invocation", state.ApprovalKind)
		require.Equal(t, "test_gated", state.ApprovalActionID)
		require.Equal(t, "recon", state.RequiredApprovalClass)

		pauseEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: EventKindImpactPlannerIteration, Limit: 1000})
		require.NoError(t, err)
		require.NotEmpty(t, pauseEvents)
		pausePayload := decodeEventPayload(t, pauseEvents[0])
		require.Equal(t, "pause", pausePayload["record_type"])
		require.Equal(t, apr.ID, pausePayload["approval_id"])
		require.Equal(t, apr.InvocationHash, pausePayload["approval_hash"])
		require.Equal(t, "tool_invocation", pausePayload["approval_kind"])
		require.Equal(t, "recon", pausePayload["required_approval_class"])
		require.Equal(t, "test_gated", pausePayload["action_id"])

		// Retrying without credentials reuses the same pending approval.
		again, err := p.RunGoal(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, StopReasonApprovalWait, again.StopReason)
		require.Equal(t, apr.ID, again.PendingApprovalID)
		pendingAgain, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, env.engID)
		require.NoError(t, err)
		require.Len(t, pendingAgain, 1, "reuse must not create duplicate approvals")
		require.Empty(t, env.executor.Calls())

		// Wrong or missing presented credentials fail closed before consuming.
		badHash := req
		badHash.ApprovalID = apr.ID
		badHash.ApprovalHash = strings.Repeat("0", 64)
		_, err = p.RunGoal(env.ctx, badHash)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
		missingHash := req
		missingHash.ApprovalID = apr.ID
		_, err = p.RunGoal(env.ctx, missingHash)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
		row, err := env.st.GetApproval(env.ctx, apr.ID)
		require.NoError(t, err)
		require.True(t, row.ConsumedAt.IsZero())
		require.Empty(t, env.executor.Calls())

		env.clock.Advance(5 * time.Second)
		_, err = env.approvals.Decide(env.ctx, apr.ID, domain.ApprovalApproved, "operator approved action")
		require.NoError(t, err)

		// An approved bound action approval is never auto-consumed without the
		// presented credentials; the same pending approval is reused and paused.
		stillWaiting, err := p.RunGoal(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, StopReasonApprovalWait, stillWaiting.StopReason)
		require.Equal(t, apr.ID, stillWaiting.PendingApprovalID)
		row, err = env.st.GetApproval(env.ctx, apr.ID)
		require.NoError(t, err)
		require.True(t, row.ConsumedAt.IsZero())
		require.Empty(t, env.executor.Calls())
		pendingAfterApprove, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, env.engID)
		require.NoError(t, err)
		require.Empty(t, pendingAfterApprove, "approved approval must not create a duplicate pending row")

		resumeReq := req
		resumeReq.ApprovalID = apr.ID
		resumeReq.ApprovalHash = apr.InvocationHash
		resumed, err := p.RunGoal(env.ctx, resumeReq)
		require.NoError(t, err)
		require.Equal(t, StopReasonBudgetExhausted, resumed.StopReason)
		require.Equal(t, 1, resumed.Iterations)
		calls := env.executor.Calls()
		require.Len(t, calls, 1)
		require.Equal(t, apr.ID, calls[0].ApprovalID)
		require.Equal(t, apr.InvocationHash, calls[0].ApprovalHash)
		require.Equal(t, "tool_invocation", calls[0].ApprovalKind)
		consumed, err := env.st.GetApproval(env.ctx, apr.ID)
		require.NoError(t, err)
		require.False(t, consumed.ConsumedAt.IsZero())
		iterations, err := p.ListIterations(env.ctx, env.runID)
		require.NoError(t, err)
		require.Len(t, iterations, 1)
		require.Equal(t, "impact_action:"+iterations[0].ID, consumed.ConsumedRef)
		iterEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: EventKindImpactPlannerIteration, Limit: 1000})
		require.NoError(t, err)
		foundIterationApproval := false
		for _, ev := range iterEvents {
			payload := decodeEventPayload(t, ev)
			if payload["record_type"] == "iteration" {
				require.Equal(t, apr.ID, payload["approval_id"])
				require.Equal(t, apr.InvocationHash, payload["approval_hash"])
				require.Equal(t, "tool_invocation", payload["approval_kind"])
				foundIterationApproval = true
			}
		}
		require.True(t, foundIterationApproval)

		// Replay is rejected as consumed with no further side effects.
		_, err = p.RunGoal(env.ctx, resumeReq)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.ErrorIs(t, err, approval.ErrApprovalConsumed)
		require.Len(t, env.executor.Calls(), 1)
		iterationsAfter, err := p.ListIterations(env.ctx, env.runID)
		require.NoError(t, err)
		require.Len(t, iterationsAfter, 1)
		require.NoError(t, env.st.VerifyEventChain(env.ctx))
	})

	t.Run("wrong binding tamper kind and expired rejected before consume", func(t *testing.T) {
		env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
			testAction("test_gated", func(e *ActionEntry) { e.RequiresApproval = true }),
		})
		p := env.newPlanner(plannerActionApprovalCfg(), nil)
		req := env.runRequest()
		summary, err := p.RunGoal(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, StopReasonApprovalWait, summary.StopReason)
		aprID := summary.PendingApprovalID
		aprHash := summary.PendingApprovalHash
		row, err := env.st.GetApproval(env.ctx, aprID)
		require.NoError(t, err)
		var binding ActionApprovalBinding
		require.NoError(t, json.Unmarshal([]byte(row.ProposedActionJSON), &binding))

		makeApproved := func(kind domain.ApprovalKind, proposed, hash string, expires time.Time) domain.Approval {
			t.Helper()
			created, rerr := env.approvals.Request(env.ctx, approval.RequestInput{
				EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID,
				ApprovalKind: kind, Description: "custom action approval fixture",
				Risk: "low", ProposedActionJSON: proposed, InvocationHash: hash,
				RequestedAt: env.clock.Now(), ExpiresAt: expires,
			})
			require.NoError(t, rerr)
			_, derr := env.approvals.Decide(env.ctx, created.ID, domain.ApprovalApproved, "approved fixture")
			require.NoError(t, derr)
			return *created
		}

		// Self-consistent hash for a different action binding must not match
		// the planned action's canonical binding.
		altered := binding
		altered.ActionID = "other_action"
		alteredCanonical, err := altered.CanonicalJSON()
		require.NoError(t, err)
		alteredHash, err := altered.Hash()
		require.NoError(t, err)
		require.NotEqual(t, aprHash, alteredHash)
		wrongBinding := makeApproved(domain.ApprovalKindToolInvocation, alteredCanonical, alteredHash, env.clock.Now().Add(5*time.Minute))
		wrongReq := req
		wrongReq.ApprovalID = wrongBinding.ID
		wrongReq.ApprovalHash = alteredHash
		_, err = p.RunGoal(env.ctx, wrongReq)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)

		// Tampered canonical payload with the expected hash is rejected.
		tampered := binding
		tampered.ActionID = "other_action"
		tamperedCanonical, err := tampered.CanonicalJSON()
		require.NoError(t, err)
		tamperedRow := makeApproved(domain.ApprovalKindToolInvocation, tamperedCanonical, aprHash, env.clock.Now().Add(5*time.Minute))
		tamperedReq := req
		tamperedReq.ApprovalID = tamperedRow.ID
		tamperedReq.ApprovalHash = aprHash
		_, err = p.RunGoal(env.ctx, tamperedReq)
		require.ErrorIs(t, err, ErrApprovalInvalid)

		// Wrong approval kind is rejected even with matching canonical bytes/hash.
		wrongKind := makeApproved(domain.ApprovalKindPhase, row.ProposedActionJSON, aprHash, env.clock.Now().Add(5*time.Minute))
		kindReq := req
		kindReq.ApprovalID = wrongKind.ID
		kindReq.ApprovalHash = aprHash
		_, err = p.RunGoal(env.ctx, kindReq)
		require.ErrorIs(t, err, ErrApprovalInvalid)

		for _, id := range []string{wrongBinding.ID, tamperedRow.ID, wrongKind.ID} {
			got, gerr := env.st.GetApproval(env.ctx, id)
			require.NoError(t, gerr)
			require.True(t, got.ConsumedAt.IsZero(), "rejected approval must remain unconsumed")
		}
		require.Empty(t, env.executor.Calls())

		// Expiry fails closed and a fresh request replaces the expired row
		// rather than reusing it.
		env.clock.Advance(16 * time.Minute)
		expiredReq := req
		expiredReq.ApprovalID = aprID
		expiredReq.ApprovalHash = aprHash
		_, err = p.RunGoal(env.ctx, expiredReq)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.ErrorIs(t, err, approval.ErrApprovalExpired)
		fresh, err := p.RunGoal(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, StopReasonApprovalWait, fresh.StopReason)
		require.NotEqual(t, aprID, fresh.PendingApprovalID)
		oldRow, err := env.st.GetApproval(env.ctx, aprID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalExpired, oldRow.Status)
		require.True(t, oldRow.ConsumedAt.IsZero())
		pending, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, env.engID)
		require.NoError(t, err)
		require.Len(t, pending, 1)
		require.Equal(t, fresh.PendingApprovalID, pending[0].ID)
		require.Empty(t, env.executor.Calls())
	})
}

func TestPlannerDurableBudgetBoundsPersistedAndReusedOnResume(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_gated", func(e *ActionEntry) { e.RequiresApproval = true }),
	})
	boundedCfg := PlannerConfig{
		MaxIterations: 1, MaxActions: 1, MaxNoProgress: 5,
		MaxTokens: 1000, MaxWallClockSeconds: 60,
	}
	normalizedBounded, err := normalizePlannerConfig(boundedCfg)
	require.NoError(t, err)
	p := env.newPlanner(boundedCfg, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonApprovalWait, summary.StopReason)

	state, err := p.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.NotNil(t, state.BudgetConfig)
	require.Equal(t, normalizedBounded, *state.BudgetConfig)

	pending, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, env.engID)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	var binding ActionApprovalBinding
	require.NoError(t, json.Unmarshal([]byte(pending[0].ProposedActionJSON), &binding))
	require.Equal(t, normalizedBounded, binding.Budget)

	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: EventKindImpactPlannerIteration, Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	var pausePayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &pausePayload))
	storedBudget, ok := pausePayload["budget_config"].(map[string]any)
	require.True(t, ok, "pause ledger record must persist effective budget bounds")
	require.Equal(t, float64(1), storedBudget["max_iterations"])
	require.Equal(t, float64(1), storedBudget["max_actions"])
	checkpoints, err := env.st.ListCheckpointsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.NotEmpty(t, checkpoints)
	var checkpointDoc map[string]any
	require.NoError(t, json.Unmarshal([]byte(checkpoints[len(checkpoints)-1].StateJSON), &checkpointDoc))
	checkpointBudget, ok := checkpointDoc["budget_config"].(map[string]any)
	require.True(t, ok, "checkpoint must persist effective budget bounds")
	require.Equal(t, float64(1), checkpointBudget["max_iterations"])
	require.Equal(t, float64(1), checkpointBudget["max_actions"])

	// A resuming caller with a more permissive config must keep the durable
	// 1/1 bound: the pending approval is reused and the resumed action stops
	// budget-exhausted with zero remaining iterations/actions.
	laxCfg := PlannerConfig{
		MaxIterations: 20, MaxActions: 40, MaxNoProgress: 5,
		MaxTokens: 20000, MaxWallClockSeconds: 600,
	}
	p2 := env.newPlanner(laxCfg, nil)
	waiting, err := p2.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonApprovalWait, waiting.StopReason)
	require.Equal(t, pending[0].ID, waiting.PendingApprovalID)
	pendingAgain, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, env.engID)
	require.NoError(t, err)
	require.Len(t, pendingAgain, 1, "resume with permissive config must not create another pending approval")

	_, err = env.approvals.Decide(env.ctx, pending[0].ID, domain.ApprovalApproved, "operator approved budgeted action")
	require.NoError(t, err)
	resumeReq := env.runRequest()
	resumeReq.ApprovalID = pending[0].ID
	resumeReq.ApprovalHash = pending[0].InvocationHash
	resumed, err := p2.RunGoal(env.ctx, resumeReq)
	require.NoError(t, err)
	require.Equal(t, StopReasonBudgetExhausted, resumed.StopReason)
	require.Equal(t, 1, resumed.Iterations)
	require.Len(t, env.executor.Calls(), 1)
	after, err := p2.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.Equal(t, CampaignStatusBudgetExhausted, after.Status)
	require.Equal(t, 1, after.BudgetAfter.IterationsUsed)
	require.Zero(t, after.BudgetAfter.IterationsRemaining)
	require.Equal(t, 1, after.BudgetAfter.ActionsUsed)
	require.Zero(t, after.BudgetAfter.ActionsRemaining)
	require.NotNil(t, after.BudgetConfig)
	require.Equal(t, normalizedBounded, *after.BudgetConfig)

	// Persisted checkpoint history keeps the same bounded config after resume.
	checkpointsAfter, err := env.st.ListCheckpointsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.NotEmpty(t, checkpointsAfter)
	var lastCheckpoint map[string]any
	require.NoError(t, json.Unmarshal([]byte(checkpointsAfter[len(checkpointsAfter)-1].StateJSON), &lastCheckpoint))
	finalBudget, ok := lastCheckpoint["budget_config"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, float64(1), finalBudget["max_iterations"])
	require.Equal(t, float64(1), finalBudget["max_actions"])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestPlannerActionApprovalRejectsPhaseKind(t *testing.T) {
	phaseAction := testAction("test_phase", func(e *ActionEntry) {
		e.RequiresApproval = true
		e.ApprovalKind = string(domain.ApprovalKindPhase)
	})
	_, err := normalizeActionEntry("test", phaseAction)
	require.ErrorIs(t, err, ErrInvalidActionEntry)

	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_gated", func(e *ActionEntry) { e.RequiresApproval = true }),
	})
	p := env.newPlanner(plannerActionApprovalCfg(), nil)
	step := PlanStep{ID: "step-phase", ActionID: phaseAction.ID, Params: map[string]string{}}
	_, err = p.resolveActionApproval(
		env.ctx, env.runRequest(), env.runID, "info_exposure", phaseAction, step,
		"sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64), "phase-kind-action-key", nil, false,
	)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	approvals, err := env.st.ListApprovals(env.ctx, "", env.engID)
	require.NoError(t, err)
	require.Empty(t, approvals, "phase-kind action must fail before creating approvals")
}

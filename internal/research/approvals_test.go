package research

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

type researchApprovalsTestEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	engID string
	now   time.Time
	svc   *approval.Service
	ra    *ResearchApprovals
}

func newResearchApprovalsTestEnv(t *testing.T) *researchApprovalsTestEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "research-approvals.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	engID := "eng-u5-research-approvals"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "research approvals", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentProduction, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: `{"max_actions":100}`, UpdatedAt: now,
	}))
	env := &researchApprovalsTestEnv{t: t, ctx: ctx, st: st, engID: engID, now: now}
	env.svc = &approval.Service{Store: st, Now: func() time.Time { return env.now }}
	env.ra = &ResearchApprovals{Store: st, Service: env.svc, Now: func() time.Time { return env.now }}
	return env
}

func researchApprovalActionRequest(engID string) ResearchActionRequest {
	return ResearchActionRequest{
		EngagementID: engID, RunID: "run-approval", NodeID: "node-approval",
		ActionClass: "fuzz_run", Risk: "medium",
		Description: "run fuzz campaign password=APPSECRET123",
		Payload: map[string]any{
			"target_source_id":    "source-1",
			"harness_artifact_id": "artifact-1",
			"token":               "PAYLOADSECRET456",
		},
		BlastRadiusJSON: `{"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"ephemeral_sandbox_removed"}`,
	}
}

func TestResearchApprovalCanonicalJSONBinding(t *testing.T) {
	env := newResearchApprovalsTestEnv(t)
	req := researchApprovalActionRequest(env.engID)
	req.Payload = map[string]any{"b": 2, "a": 1}
	req.BlastRadiusJSON = `{ "b": 2, "a": 1 }`
	req.CleanupPlanJSON = `{ "z": 1, "a": 2 }`
	appr, err := env.ra.Request(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, `{"a":1,"b":2}`, appr.BlastRadiusJSON)
	require.Equal(t, `{"a":2,"z":1}`, appr.CleanupPlanJSON)

	_, err = env.svc.Decide(env.ctx, appr.ID, domain.ApprovalApproved, "")
	require.NoError(t, err)
	req2 := req
	req2.BlastRadiusJSON = `{"a":1,"b":2}`
	req2.CleanupPlanJSON = `{"a":2,"z":1}`
	consumed, err := env.ra.RequireOrConsume(env.ctx, req2, appr.ID, appr.InvocationHash, "operator", "ref-canonical")
	require.NoError(t, err)
	require.Equal(t, appr.ID, consumed.ID)

	reqDifferent := req
	reqDifferent.BlastRadiusJSON = `{"actions":2}`
	_, err = env.ra.RequireOrConsume(env.ctx, reqDifferent, "", "", "operator", "")
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEqual(t, appr.InvocationHash, step.ApprovalHash)

	var approvalCount int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM approvals`).Scan(&approvalCount))
	for _, badJSON := range []string{`{"actions":`, `not json`, `["unterminated"`} {
		bad := researchApprovalActionRequest(env.engID)
		bad.BlastRadiusJSON = badJSON
		_, err = env.ra.Request(env.ctx, bad)
		require.Error(t, err, badJSON)
		_, err = env.ra.RequireOrConsume(env.ctx, bad, "", "", "operator", "")
		require.Error(t, err, badJSON)
	}
	var afterCount int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM approvals`).Scan(&afterCount))
	require.Equal(t, approvalCount, afterCount)
}

func TestResearchApprovalsEvaluateCanonicalPolicyMatrix(t *testing.T) {
	env := newResearchApprovalsTestEnv(t)
	now := env.now
	labID := "eng-u5-approvals-lab"
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: labID, Name: "research approvals lab", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	setPolicy := func(engID, rules, stepUp string) {
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: rules, StepUpClassesJSON: stepUp,
			CapsJSON: `{"max_actions":100}`, UpdatedAt: now,
		}))
	}
	setPolicy(labID, "", "")
	setPolicy(env.engID, "", "")

	decision, err := env.ra.Evaluate(env.ctx, labID, "live_verification", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionStepUp, decision.Decision, "caller-supplied low risk cannot bypass canonical high live_verification")

	decision, err = env.ra.Evaluate(env.ctx, labID, "unknown_action", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionDeny, decision.Decision, "unknown action must deny")
	decision, err = env.ra.Evaluate(env.ctx, labID, "destructive", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionDeny, decision.Decision, "destructive is not a canonical research action here")

	decision, err = env.ra.Evaluate(env.ctx, labID, "fuzz_run", "high", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionAutoAllow, decision.Decision, "fuzz_run canonical medium auto-allows in lab risk_based")
	decision, err = env.ra.Evaluate(env.ctx, labID, "fuzz_run", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionAutoAllow, decision.Decision)
	decision, err = env.ra.Evaluate(env.ctx, env.engID, "fuzz_run", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionStepUp, decision.Decision, "fuzz_run canonical medium requires step-up in production")

	setPolicy(labID, `{"not":"array"}`, "")
	decision, err = env.ra.Evaluate(env.ctx, labID, "fuzz_run", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionDeny, decision.Decision, "malformed campaign rules deny")

	setPolicy(labID, "", `{"bad":true}`)
	decision, err = env.ra.Evaluate(env.ctx, labID, "fuzz_run", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionDeny, decision.Decision, "malformed step-up classes deny")

	setPolicy(labID, "", `["source_query"]`)
	decision, err = env.ra.Evaluate(env.ctx, labID, "source_query", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionStepUp, decision.Decision, "configured step-up class forces low action step-up")

	setPolicy(labID, "", `["fuzz_run"]`)
	decision, err = env.ra.Evaluate(env.ctx, labID, "fuzz_run", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionStepUp, decision.Decision, "configured step-up class forces medium action step-up in lab")

	setPolicy(labID, "", `["recon"]`)
	decision, err = env.ra.Evaluate(env.ctx, labID, "source_query", "low", "")
	require.NoError(t, err)
	require.Equal(t, policy.DecisionAutoAllow, decision.Decision, "unrelated configured step-up class does not force low action")
}

func TestResearchApprovalWorkflowRequestApproveConsumeRejections(t *testing.T) {
	t.Run("step_up_request_approve_consume_then_replay", func(t *testing.T) {
		env := newResearchApprovalsTestEnv(t)
		decision, err := env.ra.Evaluate(env.ctx, env.engID, "fuzz_run", "high", "")
		require.NoError(t, err)
		require.Equal(t, policy.DecisionStepUp, decision.Decision)

		req := researchApprovalActionRequest(env.engID)
		appr, err := env.ra.RequireOrConsume(env.ctx, req, "", "", "operator", "fuzz_campaign:planned-1")
		require.Nil(t, appr)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.NotEmpty(t, step.ApprovalID)
		require.Len(t, step.ApprovalHash, 64)
		require.Equal(t, []string{"fuzz_run"}, step.RequiredClasses)
		require.Contains(t, step.Error(), "step-up")

		pending, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalPending, pending.Status)
		require.Equal(t, domain.ApprovalKindResearchAction, pending.ApprovalKind)
		require.Equal(t, env.engID, pending.EngagementID)
		require.Equal(t, "run-approval", pending.RunID)
		require.Equal(t, "node-approval", pending.NodeID)
		require.Equal(t, "medium", pending.Risk)
		require.Equal(t, step.ApprovalHash, pending.InvocationHash)
		require.True(t, pending.ExpiresAt.Equal(env.now.Add(15*time.Minute)))
		require.Equal(t, `{"actions":1}`, pending.BlastRadiusJSON)
		require.Equal(t, `{"cleanup":"ephemeral_sandbox_removed"}`, pending.CleanupPlanJSON)
		require.NotContains(t, pending.Description, "APPSECRET123")
		require.NotContains(t, pending.ProposedActionJSON, "APPSECRET123")
		require.NotContains(t, pending.ProposedActionJSON, "PAYLOADSECRET456")
		require.Contains(t, pending.ProposedActionJSON, `"action_class":"fuzz_run"`)

		// Partial credentials fail closed without consuming.
		_, err = env.ra.RequireOrConsume(env.ctx, req, step.ApprovalID, "", "operator", "ref-partial-1")
		require.ErrorIs(t, err, store.ErrApprovalInvalid)
		_, err = env.ra.RequireOrConsume(env.ctx, req, "", step.ApprovalHash, "operator", "ref-partial-2")
		require.ErrorIs(t, err, store.ErrApprovalInvalid)

		// Wrong hash fails mismatch and never consumes.
		_, err = env.ra.RequireOrConsume(env.ctx, req, step.ApprovalID, string(make([]byte, 64)), "operator", "ref-wrong-hash")
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)

		// Pending approval cannot be consumed.
		_, err = env.ra.RequireOrConsume(env.ctx, req, step.ApprovalID, step.ApprovalHash, "operator", "ref-pending")
		require.ErrorIs(t, err, store.ErrApprovalInvalid)

		approved, err := env.svc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "operator approved")
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalApproved, approved.Status)
		require.True(t, approved.ConsumedAt.IsZero())

		// Tampered request payload yields the same binding mismatch.
		tampered := req
		tampered.Payload = map[string]any{"target_source_id": "source-2", "harness_artifact_id": "artifact-1"}
		_, err = env.ra.RequireOrConsume(env.ctx, tampered, step.ApprovalID, step.ApprovalHash, "operator", "ref-tamper")
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		still, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.True(t, still.ConsumedAt.IsZero())

		consumed, err := env.ra.RequireOrConsume(env.ctx, req, step.ApprovalID, step.ApprovalHash, "operator", "fuzz_campaign:planned-1")
		require.NoError(t, err)
		require.NotNil(t, consumed)
		require.Equal(t, step.ApprovalID, consumed.ID)
		require.Equal(t, domain.ApprovalApproved, consumed.Status)
		require.Equal(t, "fuzz_campaign:planned-1", consumed.ConsumedRef)
		require.True(t, consumed.ConsumedAt.Equal(env.now))

		// Replay is rejected and does not alter the consumed reference.
		_, err = env.ra.RequireOrConsume(env.ctx, req, step.ApprovalID, step.ApprovalHash, "operator", "fuzz_campaign:replay")
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
		stored, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, "fuzz_campaign:planned-1", stored.ConsumedRef)
	})

	t.Run("default_expiry_and_invalid_request", func(t *testing.T) {
		env := newResearchApprovalsTestEnv(t)
		req := researchApprovalActionRequest(env.engID)
		appr, err := env.ra.Request(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalKindResearchAction, appr.ApprovalKind)
		require.True(t, appr.ExpiresAt.Equal(env.now.Add(15*time.Minute)))

		custom := req
		custom.ExpiresAt = env.now.Add(7 * time.Minute)
		appr2, err := env.ra.Request(env.ctx, custom)
		require.NoError(t, err)
		require.True(t, appr2.ExpiresAt.Equal(env.now.Add(7*time.Minute)))

		bad := req
		bad.ActionClass = ""
		_, err = env.ra.Request(env.ctx, bad)
		require.Error(t, err)
		bad = req
		bad.EngagementID = ""
		_, err = env.ra.Request(env.ctx, bad)
		require.Error(t, err)
	})

	t.Run("expired_approved_and_expired_pending_rejected", func(t *testing.T) {
		env := newResearchApprovalsTestEnv(t)
		req := researchApprovalActionRequest(env.engID)

		// Approved then expired before consumption.
		stepReq := req
		stepReq.ExpiresAt = env.now.Add(5 * time.Minute)
		pending, err := env.ra.Request(env.ctx, stepReq)
		require.NoError(t, err)
		_, err = env.svc.Decide(env.ctx, pending.ID, domain.ApprovalApproved, "")
		require.NoError(t, err)
		env.now = env.now.Add(6 * time.Minute)
		_, err = env.ra.RequireOrConsume(env.ctx, stepReq, pending.ID, pending.InvocationHash, "operator", "ref-expired-approved")
		require.ErrorIs(t, err, store.ErrApprovalExpired)
		stored, err := env.st.GetApproval(env.ctx, pending.ID)
		require.NoError(t, err)
		require.True(t, stored.ConsumedAt.IsZero())

		// Pending approval past expiry is swept to expired and rejected.
		env2 := newResearchApprovalsTestEnv(t)
		pending2, err := env2.ra.Request(env2.ctx, req)
		require.NoError(t, err)
		env2.now = env2.now.Add(16 * time.Minute)
		_, err = env2.ra.RequireOrConsume(env2.ctx, req, pending2.ID, pending2.InvocationHash, "operator", "ref-expired-pending")
		require.ErrorIs(t, err, store.ErrApprovalExpired)
	})

	t.Run("denied_rejected", func(t *testing.T) {
		env := newResearchApprovalsTestEnv(t)
		req := researchApprovalActionRequest(env.engID)
		pending, err := env.ra.Request(env.ctx, req)
		require.NoError(t, err)
		_, err = env.svc.Decide(env.ctx, pending.ID, domain.ApprovalDenied, "no")
		require.NoError(t, err)
		_, err = env.ra.RequireOrConsume(env.ctx, req, pending.ID, pending.InvocationHash, "operator", "ref-denied")
		require.ErrorIs(t, err, store.ErrApprovalInvalid)
		stored, err := env.st.GetApproval(env.ctx, pending.ID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalDenied, stored.Status)
		require.True(t, stored.ConsumedAt.IsZero())
	})

	t.Run("double_consume_goroutines_exactly_one_success", func(t *testing.T) {
		env := newResearchApprovalsTestEnv(t)
		req := researchApprovalActionRequest(env.engID)
		pending, err := env.ra.Request(env.ctx, req)
		require.NoError(t, err)
		_, err = env.svc.Decide(env.ctx, pending.ID, domain.ApprovalApproved, "")
		require.NoError(t, err)

		const workers = 8
		start := make(chan struct{})
		type consumeResult struct {
			ref string
			got *domain.Approval
			err error
		}
		results := make(chan consumeResult, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			ref := fmt.Sprintf("ref-concurrent-%d", i)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				got, consumeErr := env.ra.RequireOrConsume(env.ctx, req, pending.ID, pending.InvocationHash, "operator", ref)
				results <- consumeResult{ref: ref, got: got, err: consumeErr}
			}()
		}
		close(start)
		wg.Wait()
		close(results)

		successes := 0
		successRef := ""
		for res := range results {
			if res.err == nil {
				successes++
				successRef = res.ref
				require.NotNil(t, res.got)
				require.Equal(t, res.ref, res.got.ConsumedRef)
				continue
			}
			require.ErrorIs(t, res.err, store.ErrApprovalConsumed)
		}
		require.Equal(t, 1, successes)
		stored, err := env.st.GetApproval(env.ctx, pending.ID)
		require.NoError(t, err)
		require.Equal(t, successRef, stored.ConsumedRef)
		require.True(t, stored.ConsumedAt.Equal(env.now))
	})

	t.Run("evaluate_missing_engagement_or_policy_denies", func(t *testing.T) {
		env := newResearchApprovalsTestEnv(t)
		decision, err := env.ra.Evaluate(env.ctx, "missing-engagement", "fuzz_run", "high", "")
		require.NoError(t, err)
		require.Equal(t, policy.DecisionDeny, decision.Decision)

		engID := "eng-no-policy"
		require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
			ID: engID, Name: "no policy", Status: domain.EngagementActive,
			Profile: domain.EngagementProfileResearch, Environment: domain.EnvironmentLab,
			ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
		decision, err = env.ra.Evaluate(env.ctx, engID, "fuzz_run", "high", "")
		require.NoError(t, err)
		require.Equal(t, policy.DecisionDeny, decision.Decision)
	})

	t.Run("policy_denied_fuzz_start_returns_scope_or_policy_denied_without_rows", func(t *testing.T) {
		fenv := newFuzzTestEnv(t)
		require.NoError(t, fenv.st.UpsertEngagementPolicy(fenv.ctx, domain.EngagementPolicy{
			EngagementID: fenv.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CapsJSON:          `{"max_actions":10}`,
			CampaignRulesJSON: `[{"id":"deny-fuzz","action_class":"fuzz_run","decision":"deny"}]`,
			UpdatedAt:         fenv.base.now,
		}))
		asset := fenv.seedFuzzAsset("deny-policy", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		draft, err := fenv.gen.Generate(fenv.ctx, HarnessRequest{
			EngagementID: fenv.engID, SourceAssetID: asset.ID, Entrypoint: "Parse", Engine: "go_fuzz",
		})
		require.NoError(t, err)

		decision, err := fenv.approvals.Evaluate(fenv.ctx, fenv.engID, "fuzz_run", "high", "")
		require.NoError(t, err)
		require.Equal(t, policy.DecisionDeny, decision.Decision)

		campaign, err := fenv.svc.StartCampaign(fenv.ctx, CampaignRequest{
			EngagementID: fenv.engID, RunID: "run-deny", NodeID: "node-deny",
			TargetSourceID: asset.ID, HarnessArtifactID: draft.ArtifactID, Engine: "go_fuzz",
		})
		require.Nil(t, campaign)
		require.True(t, errors.Is(err, ErrScopeOrPolicyDenied), "error must wrap ErrScopeOrPolicyDenied: %v", err)
		require.Equal(t, 0, fenv.countRows("approvals"))
		require.Equal(t, 0, fenv.countRows("fuzz_campaigns"))
		require.Equal(t, 0, fenv.actionsUsed("run-deny"))
		require.Empty(t, fenv.runner.requests())
	})
}

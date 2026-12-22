package research

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type task9Clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *task9Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *task9Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type task9Base struct {
	t           *testing.T
	ctx         context.Context
	root        string
	st          *store.Store
	arts        *artifacts.Store
	clock       *task9Clock
	engID       string
	runID       string
	redactor    *vault.Redactor
	approvalSvc *approval.Service
	approvals   *ResearchApprovals
	caps        *Caps
}

func newTask9Base(t *testing.T, env domain.Environment, approvalMode domain.ApprovalMode, capsJSON, rulesJSON, stepUpClassesJSON, allowedCapsJSON string) *task9Base {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(root, "task9.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	clock := &task9Clock{now: time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)}
	engID := "eng-u5-t9"
	runID := "run-u5-t9"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "u5 task9", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: env, TestType: domain.TestBlackbox,
		ValidFrom: clock.Now().Add(-time.Hour), ValidTo: clock.Now().Add(24 * time.Hour),
		CreatedAt: clock.Now(), UpdatedAt: clock.Now(),
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "research", Origin: domain.OriginAPI,
		Status: domain.RunQueued, CreatedAt: clock.Now(),
	}))
	if approvalMode == "" {
		approvalMode = domain.ApprovalModeRiskBased
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: approvalMode,
		CapsJSON: capsJSON, CampaignRulesJSON: rulesJSON,
		StepUpClassesJSON: stepUpClassesJSON, AllowedCapabilitiesJSON: allowedCapsJSON,
		UpdatedAt: clock.Now(),
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(root, "artifacts"), Now: clock.Now}
	redactor := vault.NewRedactor()
	approvalSvc := &approval.Service{Store: st, Now: clock.Now}
	approvals := &ResearchApprovals{Store: st, Service: approvalSvc, Now: clock.Now}
	caps := &Caps{Tracker: &policy.CapTracker{Store: st, Now: clock.Now}, Store: st, Now: clock.Now}
	return &task9Base{
		t: t, ctx: ctx, root: root, st: st, arts: arts, clock: clock,
		engID: engID, runID: runID, redactor: redactor,
		approvalSvc: approvalSvc, approvals: approvals, caps: caps,
	}
}

func (b *task9Base) eventPayloads(kind string) []map[string]any {
	b.t.Helper()
	evs, err := b.st.ListEventsByKindAndActor(b.ctx, kind, b.engID)
	require.NoError(b.t, err)
	out := make([]map[string]any, 0, len(evs))
	for _, ev := range evs {
		var m map[string]any
		require.NoError(b.t, json.Unmarshal([]byte(ev.PayloadJSON), &m))
		out = append(out, m)
	}
	return out
}

func (b *task9Base) eventPayloadsAnyActor(kind string) []map[string]any {
	b.t.Helper()
	rows, err := b.st.DB().QueryContext(b.ctx, `SELECT payload_json FROM events WHERE kind=? ORDER BY seq`, kind)
	require.NoError(b.t, err)
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var raw string
		require.NoError(b.t, rows.Scan(&raw))
		var m map[string]any
		require.NoError(b.t, json.Unmarshal([]byte(raw), &m))
		out = append(out, m)
	}
	require.NoError(b.t, rows.Err())
	return out
}

func (b *task9Base) approve(id, hash string) {
	b.t.Helper()
	_, err := b.approvalSvc.Decide(b.ctx, id, domain.ApprovalApproved, "approved")
	require.NoError(b.t, err)
	_ = hash
}

func (b *task9Base) seedEvidence(evID string) {
	b.t.Helper()
	require.NoError(b.t, b.st.CreateEvidence(b.ctx, domain.Evidence{
		ID: evID, EngagementID: b.engID, RunID: b.runID,
		Kind: domain.EvidenceKindArtifact, Title: "evidence " + evID,
		Trust: domain.EvidenceTrustDerived, ProvenanceJSON: `{"source":"test"}`,
		CreatedAt: b.clock.Now(),
	}))
}

func TestHypothesisExperimentLinksBoundsApprovalAndCaps(t *testing.T) {
	t.Run("links_auto_allow_record_and_evidence", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_tokens":20,"time_box_minutes":30}`, "", "", `[]`)
		svc := &HypothesisService{
			Store: base.st, Caps: base.caps, Approvals: base.approvals,
			Now: base.clock.Now, MaxIterations: 3,
		}

		parent, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{
			EngagementID: base.engID, RunID: base.runID, NodeID: "node-hyp",
			Title: "Parent hypothesis", ContentJSON: `{"claim":"parent"}`,
		})
		require.NoError(t, err)
		require.Equal(t, domain.CaseHypothesis, parent.Kind)
		require.Equal(t, domain.CaseTrustDerived, parent.Trust)
		require.Equal(t, domain.CaseStatusOpen, parent.Status)

		child, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{
			ID: "hyp-child-1", EngagementID: base.engID, RunID: base.runID,
			ParentID: parent.ID, Title: "Child hypothesis", ContentJSON: `{"claim":"child"}`,
		})
		require.NoError(t, err)
		links, err := base.st.ListCaseLinks(base.ctx, child.ID)
		require.NoError(t, err)
		foundParent := false
		for _, l := range links {
			if l.Kind == domain.CaseLinkHypothesisParent && l.FromCaseID == parent.ID && l.ToCaseID == child.ID {
				foundParent = true
			}
		}
		require.True(t, foundParent, "parent link must be parent -> child")

		// Self-parent is a cycle.
		_, err = svc.CreateHypothesis(base.ctx, HypothesisRequest{
			ID: "hyp-self-cycle", EngagementID: base.engID, RunID: base.runID,
			ParentID: "hyp-self-cycle", Title: "cycle",
		})
		require.ErrorIs(t, err, ErrHypothesisCycle)

		// Re-parenting an ancestor under its descendant is rejected.
		err = svc.LinkHypothesisParent(base.ctx, parent.ID, child.ID)
		require.ErrorIs(t, err, ErrHypothesisCycle)

		listed, err := svc.ListHypotheses(base.ctx, base.engID, base.runID)
		require.NoError(t, err)
		require.Len(t, listed, 2)

		// Lab medium-risk experiment_run auto-allows: no approval row created.
		exp, err := svc.StartExperiment(base.ctx, ExperimentRequest{
			EngagementID: base.engID, RunID: base.runID, NodeID: "node-exp",
			HypothesisID: parent.ID, SetupJSON: `{"baseline":"GET /a","test":"GET /b"}`,
			Environment: "lab",
		})
		require.NoError(t, err)
		require.NotNil(t, exp)
		require.Equal(t, domain.ExperimentStatusPending, exp.Status)
		require.Equal(t, parent.ID, exp.HypothesisID)
		require.NotEmpty(t, exp.SetupJSON)

		used, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, used)

		// hypothesis<->experiment link exists (both endpoints are case items).
		expLinks, err := base.st.ListCaseLinks(base.ctx, parent.ID)
		require.NoError(t, err)
		foundExpLink := false
		for _, l := range expLinks {
			if l.Kind == domain.CaseLinkHypothesisExperiment && l.FromCaseID == parent.ID && l.ToCaseID == exp.ID {
				foundExpLink = true
			}
		}
		require.True(t, foundExpLink)

		started := base.eventPayloads("research_experiment_started")
		require.Len(t, started, 1)
		require.Equal(t, exp.ID, started[0]["experiment_id"])
		require.Equal(t, parent.ID, started[0]["hypothesis_id"])
		_, hasSetup := started[0]["setup_json"]
		require.False(t, hasSetup, "started event must contain IDs only")

		base.seedEvidence("ev-one")
		base.seedEvidence("ev-two")
		err = svc.RecordExperiment(base.ctx, exp.ID, ExperimentResult{
			Status: "completed", ResultJSON: `{"observed":"diff"}`, TokensUsed: 4,
		}, []string{"ev-one", "ev-two", "ev-one", " "}, "conclusion: difference observed")
		require.NoError(t, err)

		var status, evidenceJSON, resultJSON string
		require.NoError(t, base.st.DB().QueryRowContext(base.ctx,
			`SELECT status, evidence_ids_json, result_json FROM experiments WHERE id=?`, exp.ID).Scan(&status, &evidenceJSON, &resultJSON))
		require.Equal(t, "completed", status)
		var evIDs []string
		require.NoError(t, json.Unmarshal([]byte(evidenceJSON), &evIDs))
		require.Equal(t, []string{"ev-one", "ev-two"}, evIDs)
		require.Contains(t, resultJSON, "difference observed")
		require.Contains(t, resultJSON, "observed")

		completed := base.eventPayloads("research_experiment_completed")
		require.Len(t, completed, 1)
		require.Equal(t, exp.ID, completed[0]["experiment_id"])
		require.NotContains(t, completed[0], "conclusion")

		// evidence_for links exist to the hypothesis.
		hypLinks, err := base.st.ListCaseLinks(base.ctx, parent.ID)
		require.NoError(t, err)
		linkedEvidence := map[string]bool{}
		for _, l := range hypLinks {
			if l.Kind == domain.CaseLinkEvidenceFor && l.ToCaseID == parent.ID {
				linkedEvidence[l.FromCaseID] = true
			}
		}
		require.True(t, linkedEvidence["ev-one"])
		require.True(t, linkedEvidence["ev-two"])

		// Tokens were consumed after recording usage.
		tokens, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricTokens)
		require.NoError(t, err)
		require.Equal(t, 4, tokens)
	})

	t.Run("approval_step_up_consume_replay_and_tamper", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentProduction, domain.ApprovalModeRiskBased,
			`{"max_actions":10}`, "", "", `[]`)
		svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Now: base.clock.Now}
		hyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{
			EngagementID: base.engID, RunID: base.runID, Title: "prod hypothesis",
		})
		require.NoError(t, err)

		req := ExperimentRequest{
			EngagementID: base.engID, RunID: base.runID, NodeID: "node-prod",
			HypothesisID: hyp.ID, SetupJSON: `{"probe":"a"}`, Environment: "production",
		}
		_, err = svc.StartExperiment(base.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.NotEmpty(t, step.ApprovalID)
		require.Len(t, step.RequiredApprovals, 2)
		classes := []string{}
		for _, need := range step.RequiredApprovals {
			classes = append(classes, need.ActionClass)
		}
		require.ElementsMatch(t, []string{"experiment_run", "live_verification"}, classes)

		var expCount int
		require.NoError(t, base.st.DB().QueryRowContext(base.ctx, `SELECT COUNT(*) FROM experiments`).Scan(&expCount))
		require.Zero(t, expCount, "step_up must not create an experiment")
		used, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Zero(t, used, "step_up must not consume actions")

		creds := make([]DifferentialApproval, 0, len(step.RequiredApprovals))
		for _, need := range step.RequiredApprovals {
			base.approve(need.ApprovalID, need.ApprovalHash)
			creds = append(creds, DifferentialApproval{ActionClass: need.ActionClass, ApprovalID: need.ApprovalID, ApprovalHash: need.ApprovalHash})
		}

		// Tampered setup hash fails closed without consuming either approval.
		tampered := req
		tampered.SetupJSON = `{"probe":"b"}`
		tampered.Approvals = creds
		_, err = svc.StartExperiment(base.ctx, tampered)
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		for _, need := range step.RequiredApprovals {
			apr, aerr := base.st.GetApproval(base.ctx, need.ApprovalID)
			require.NoError(t, aerr)
			require.True(t, apr.ConsumedAt.IsZero(), "tampered retry must not consume approvals")
		}

		req.Approvals = creds
		exp, err := svc.StartExperiment(base.ctx, req)
		require.NoError(t, err)
		require.NotNil(t, exp)

		// Replay is rejected and creates no second experiment.
		_, err = svc.StartExperiment(base.ctx, req)
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
		require.NoError(t, base.st.DB().QueryRowContext(base.ctx, `SELECT COUNT(*) FROM experiments`).Scan(&expCount))
		require.Equal(t, 1, expCount)
	})

	t.Run("loop_bound_and_token_cap_and_time_box", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_tokens":5,"time_box_minutes":10}`, "", "", `[]`)
		svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Now: base.clock.Now, MaxIterations: 2}
		hyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{
			EngagementID: base.engID, RunID: base.runID, Title: "bounded",
		})
		require.NoError(t, err)

		exp1, err := svc.StartExperiment(base.ctx, ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: hyp.ID, SetupJSON: `{"n":1}`})
		require.NoError(t, err)
		exp2, err := svc.StartExperiment(base.ctx, ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: hyp.ID, SetupJSON: `{"n":2}`})
		require.NoError(t, err)
		_, err = svc.StartExperiment(base.ctx, ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: hyp.ID, SetupJSON: `{"n":3}`})
		require.ErrorIs(t, err, ErrHypothesisLoopBound)
		var expCount int
		require.NoError(t, base.st.DB().QueryRowContext(base.ctx, `SELECT COUNT(*) FROM experiments`).Scan(&expCount))
		require.Equal(t, 2, expCount)

		foundCap := false
		for _, p := range base.eventPayloads("cap_reached") {
			if p["metric"] == "actions" && p["limit"] == float64(2) {
				foundCap = true
			}
		}
		require.True(t, foundCap, "loop bound must append cap_reached actions event")

		// Tokens above the engagement cap stop the loop.
		err = svc.RecordExperiment(base.ctx, exp1.ID, ExperimentResult{Status: "completed", TokensUsed: 6}, nil, "too many tokens")
		require.ErrorIs(t, err, ErrCapReached)
		var status string
		require.NoError(t, base.st.DB().QueryRowContext(base.ctx, `SELECT status FROM experiments WHERE id=?`, exp1.ID).Scan(&status))
		require.Equal(t, "pending", status, "cap exceeded must not complete the experiment")
		tokenCap := false
		for _, p := range base.eventPayloads("cap_reached") {
			if p["metric"] == "max_tokens" {
				tokenCap = true
			}
		}
		require.True(t, tokenCap)

		// Per-experiment token cap is also enforced.
		svc.MaxTokensPerExperiment = 3
		err = svc.RecordExperiment(base.ctx, exp1.ID, ExperimentResult{Status: "completed", TokensUsed: 4}, nil, "over per experiment cap")
		require.ErrorIs(t, err, ErrCapReached)

		// Exhausted time_box cap fails StartExperiment with ErrCapReached.
		require.NoError(t, base.caps.Consume(base.ctx, base.engID, base.runID, "node-tb", domain.CapMetricTimeBox, 10))
		tbHyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: base.runID, Title: "timebox"})
		require.NoError(t, err)
		_, err = svc.StartExperiment(base.ctx, ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: tbHyp.ID, SetupJSON: `{"n":4}`})
		require.ErrorIs(t, err, ErrCapReached)
		timeCap := false
		for _, p := range base.eventPayloads("cap_reached") {
			if p["metric"] == "time_box_minutes" {
				timeCap = true
			}
		}
		require.True(t, timeCap)

		// Recording exp2 within limits works.
		err = svc.RecordExperiment(base.ctx, exp2.ID, ExperimentResult{Status: "failed", ResultJSON: `{"error":"boom"}`}, nil, "failed")
		require.NoError(t, err)
	})

	t.Run("failed_cap_does_not_burn_approved_approval", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeStrict,
			`{"max_actions":1}`, "", "", `[]`)
		svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Now: base.clock.Now}
		hyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: base.runID, Title: "cap approval"})
		require.NoError(t, err)
		req := ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: hyp.ID, SetupJSON: `{"k":1}`}
		_, err = svc.StartExperiment(base.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		base.approve(step.ApprovalID, step.ApprovalHash)
		require.NoError(t, base.caps.Consume(base.ctx, base.engID, base.runID, "node-pre", domain.CapMetricActions, 1))
		req.ApprovalID, req.ApprovalHash = step.ApprovalID, step.ApprovalHash
		_, err = svc.StartExperiment(base.ctx, req)
		require.ErrorIs(t, err, ErrCapReached)
		stored, gerr := base.st.GetApproval(base.ctx, step.ApprovalID)
		require.NoError(t, gerr)
		require.True(t, stored.ConsumedAt.IsZero(), "failed cap must not consume approved approval")
	})

	t.Run("env_max_iterations_default_and_validation", func(t *testing.T) {
		t.Setenv("PWNIX_RESEARCH_MAX_ITERATIONS", "1")
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased, `{"max_actions":10}`, "", "", `[]`)
		svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Now: base.clock.Now}
		require.Equal(t, 1, svc.maxIterations())
		t.Setenv("PWNIX_RESEARCH_MAX_ITERATIONS", "not-a-number")
		require.Equal(t, DefaultHypothesisMaxIterations, svc.maxIterations())
		t.Setenv("PWNIX_RESEARCH_MAX_ITERATIONS", "")
		require.Equal(t, DefaultHypothesisMaxIterations, svc.maxIterations())
	})

	t.Run("scope_and_invalid_inputs_fail_closed", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased, `{"max_actions":10}`, "", "", `[]`)
		svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Now: base.clock.Now}
		_, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: "missing", RunID: base.runID, Title: "x"})
		require.Error(t, err)
		_, err = svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: "missing-run", Title: "x"})
		require.Error(t, err)
		hyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: base.runID, Title: "ok"})
		require.NoError(t, err)
		_, err = svc.StartExperiment(base.ctx, ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: "missing-hyp"})
		require.Error(t, err)
		_, err = svc.StartExperiment(base.ctx, ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: hyp.ID, SetupJSON: `not-json`})
		require.Error(t, err)
		_, err = svc.StartExperiment(base.ctx, ExperimentRequest{EngagementID: base.engID, RunID: base.runID, HypothesisID: hyp.ID, Environment: "production"})
		require.ErrorIs(t, err, ErrScopeOrPolicyDenied)
		err = svc.RecordExperiment(base.ctx, "missing-exp", ExperimentResult{Status: "completed"}, nil, "")
		require.Error(t, err)
		err = svc.RecordExperiment(base.ctx, "missing-exp", ExperimentResult{Status: "bogus"}, nil, "")
		require.Error(t, err)
		require.False(t, strings.Contains(err.Error(), "secret"))
		_ = errors.Is
	})

	t.Run("parent_scope_bound_and_foreign_evidence", func(t *testing.T) {
		base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":10,"max_tokens":20,"time_box_minutes":30}`, "", "", `[]`)
		svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Now: base.clock.Now, MaxIterations: 1}
		parent, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: base.runID, Title: "parent"})
		require.NoError(t, err)
		child1, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: base.runID, Title: "child1"})
		require.NoError(t, err)
		child2, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: base.runID, Title: "child2"})
		require.NoError(t, err)
		require.NoError(t, svc.LinkHypothesisParent(base.ctx, child1.ID, parent.ID))
		err = svc.LinkHypothesisParent(base.ctx, child2.ID, parent.ID)
		require.ErrorIs(t, err, ErrHypothesisLoopBound)
		foundCap := false
		for _, p := range base.eventPayloads("cap_reached") {
			if p["metric"] == "actions" && p["limit"] == float64(1) {
				foundCap = true
			}
		}
		require.True(t, foundCap, "LinkHypothesisParent bound must append cap_reached")

		otherEng := "eng-u5-t9-other"
		otherRun := "run-u5-t9-other"
		require.NoError(t, base.st.CreateEngagement(base.ctx, domain.Engagement{
			ID: otherEng, Name: "other", Client: "lab", AuthorizedBy: "operator",
			Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
			Environment: domain.EnvironmentLab, TestType: domain.TestBlackbox,
			ValidFrom: base.clock.Now().Add(-time.Hour), ValidTo: base.clock.Now().Add(time.Hour),
			CreatedAt: base.clock.Now(), UpdatedAt: base.clock.Now(),
		}))
		require.NoError(t, base.st.CreateRun(base.ctx, domain.Run{
			ID: otherRun, EngagementID: otherEng, Goal: "other", Origin: domain.OriginAPI,
			Status: domain.RunQueued, CreatedAt: base.clock.Now(),
		}))
		otherHyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: otherEng, RunID: otherRun, Title: "other"})
		require.NoError(t, err)
		err = svc.LinkHypothesisParent(base.ctx, child1.ID, otherHyp.ID)
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = svc.CreateHypothesis(base.ctx, HypothesisRequest{EngagementID: base.engID, RunID: base.runID, ParentID: otherHyp.ID, Title: "cross-run child"})
		require.ErrorIs(t, err, ErrScopeDenied)

		exp, err := svc.StartExperiment(base.ctx, ExperimentRequest{
			EngagementID: base.engID, RunID: base.runID, HypothesisID: parent.ID, SetupJSON: `{"x":1}`,
		})
		require.NoError(t, err)
		require.NoError(t, base.st.CreateEvidence(base.ctx, domain.Evidence{
			ID: "ev-foreign", EngagementID: otherEng, RunID: otherRun,
			Kind: domain.EvidenceKindArtifact, Title: "foreign evidence",
			Trust: domain.EvidenceTrustDerived, ProvenanceJSON: `{}`, CreatedAt: base.clock.Now(),
		}))
		err = svc.RecordExperiment(base.ctx, exp.ID, ExperimentResult{Status: "completed"}, []string{"ev-foreign"}, "foreign")
		require.ErrorIs(t, err, ErrScopeDenied)
		require.NoError(t, base.st.CreateCaseItem(base.ctx, domain.CaseItem{
			ID: "ev-case-foreign", RunID: otherRun, Kind: domain.CaseObservation,
			Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "foreign case",
			ContentJSON: "{}", ArtifactRefsJSON: "[]", CreatedAt: base.clock.Now(), UpdatedAt: base.clock.Now(),
		}))
		err = svc.RecordExperiment(base.ctx, exp.ID, ExperimentResult{Status: "completed"}, []string{"ev-case-foreign"}, "foreign")
		require.ErrorIs(t, err, ErrScopeDenied)
		var status string
		require.NoError(t, base.st.DB().QueryRowContext(base.ctx, `SELECT status FROM experiments WHERE id=?`, exp.ID).Scan(&status))
		require.Equal(t, "pending", status)
	})
}

func TestHypothesisExperimentRejectsConfiguredExactSecrets(t *testing.T) {
	base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
		`{"max_actions":10}`, "", "", `[]`)
	const exactSecret = "EXACT-SVC-SECRET-456"
	base.redactor.AddSecret(exactSecret)
	svc := &HypothesisService{Store: base.st, Caps: base.caps, Approvals: base.approvals, Redactor: base.redactor, Now: base.clock.Now}
	hyp, err := svc.CreateHypothesis(base.ctx, HypothesisRequest{
		EngagementID: base.engID, RunID: base.runID, Title: "exact secret test",
	})
	require.NoError(t, err)
	setups := []string{
		`{"hypothesis_id":"` + hyp.ID + `","environment":"lab","baseline":{"method":"GET","url":"https://example.com/baseline","headers":{"X-Trace":"` + exactSecret + `"}},"test":{"method":"GET","url":"https://example.com/test"},"compare":{"status":true},"non_destructive":true,"destructive":false}`,
		`{"hypothesis_id":"` + hyp.ID + `","environment":"lab","baseline":{"method":"GET","url":"https://example.com/baseline?x=` + exactSecret + `"},"test":{"method":"GET","url":"https://example.com/test"},"compare":{"status":true},"non_destructive":true,"destructive":false}`,
		`{"hypothesis_id":"` + hyp.ID + `","environment":"lab","baseline":{"method":"POST","url":"https://example.com/baseline","body":"` + base64.StdEncoding.EncodeToString([]byte(exactSecret)) + `"},"test":{"method":"GET","url":"https://example.com/test"},"compare":{"status":true},"non_destructive":true,"destructive":false}`,
	}
	for _, setup := range setups {
		_, err = svc.StartExperiment(base.ctx, ExperimentRequest{
			EngagementID: base.engID, RunID: base.runID, NodeID: "node-exact",
			HypothesisID: hyp.ID, SetupJSON: setup, Environment: "lab",
		})
		require.ErrorIs(t, err, ErrDifferentialHeaderRejected)
	}
	var count int
	require.NoError(t, base.st.DB().QueryRowContext(base.ctx, `SELECT COUNT(*) FROM experiments`).Scan(&count))
	require.Zero(t, count)
	used, err := base.st.GetCapCounter(base.ctx, base.engID, base.runID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Zero(t, used)
}

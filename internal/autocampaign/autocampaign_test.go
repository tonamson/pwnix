package autocampaign_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/autocampaign"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeExec struct {
	mu    sync.Mutex
	calls []autocampaign.ActionRequest
	fn    func(ctx context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error)
}

func (f *fakeExec) ExecuteAction(ctx context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return autocampaign.ActionResult{Status: "completed", OutputHash: "hash-" + req.Candidate.ID, ProgressMade: true}, nil
}

func (f *fakeExec) snapshot() []autocampaign.ActionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]autocampaign.ActionRequest(nil), f.calls...)
}

type fakeVerifier struct {
	mu    sync.Mutex
	calls []autocampaign.VerifyRequest
	fn    func(req autocampaign.VerifyRequest) (autocampaign.VerifyResult, error)
}

func (f *fakeVerifier) VerifyAction(_ context.Context, req autocampaign.VerifyRequest) (autocampaign.VerifyResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	return autocampaign.VerifyResult{Verified: true, ProgressMade: true, GoalComplete: true, OutputHash: "verified-" + req.Candidate.ID}, nil
}

func (f *fakeVerifier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fakeReports struct {
	mu   sync.Mutex
	reqs []autocampaign.ReportRequest
}

func (f *fakeReports) TriggerCampaignReport(_ context.Context, req autocampaign.ReportRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	return nil
}

func (f *fakeReports) snapshot() []autocampaign.ReportRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]autocampaign.ReportRequest(nil), f.reqs...)
}

type fakeTwoKey struct {
	err   error
	calls []string
}

func (f *fakeTwoKey) ApproveDestructive(_ context.Context, campaignID string, c autocampaign.Candidate) error {
	f.calls = append(f.calls, campaignID+":"+c.ID)
	return f.err
}

type autoEnv struct {
	t      *testing.T
	ctx    context.Context
	now    time.Time
	st     *store.Store
	engine *autocampaign.Engine
	exec   *fakeExec
	verify execVerifier
	reps   *fakeReports
}

type execVerifier interface {
	autocampaign.Verifier
}

func newAutoEnv(t *testing.T, source autocampaign.CandidateSource, exec autocampaign.ToolExecutor, verifier autocampaign.Verifier) *autoEnv {
	t.Helper()
	if exec == nil {
		exec = &fakeExec{}
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "autocampaign.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-auto", Name: "Auto Campaign", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(48 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-auto", EngagementID: "eng-auto", Goal: "autonomous", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	planner, err := autocampaign.NewPlanner(source)
	require.NoError(t, err)
	engine, err := autocampaign.NewEngine(st, planner, exec, verifier, func() time.Time { return now })
	require.NoError(t, err)
	reps := &fakeReports{}
	engine.Reports = reps
	env := &autoEnv{t: t, ctx: ctx, now: now, st: st, engine: engine, reps: reps}
	if fe, ok := exec.(*fakeExec); ok {
		env.exec = fe
	}
	if fv, ok := verifier.(*fakeVerifier); ok {
		env.verify = fv
	}
	return env
}

func validProfile(classes ...string) domain.AutonomousAPTProfile {
	if len(classes) == 0 {
		classes = []string{domain.APTActionClassStealthEvasion}
	}
	return domain.AutonomousAPTProfile{
		Goal:                 "complete the authorized objective",
		AllowedActionClasses: classes,
		TargetIDs:            []string{"target-1"},
		Budgets: domain.CampaignBudget{
			MaxDurationSeconds: 3600, MaxActions: 10, MaxTokens: 1000, MaxBytes: 10000, MaxHosts: 5,
		},
		RetentionHours: 24,
		KillSwitch:     true,
	}
}

func cand(id, class, target string) autocampaign.Candidate {
	return autocampaign.Candidate{
		ID: id, Kind: "action", ActionClass: class, Tool: "stealth_action", TargetID: target,
	}
}

func (e *autoEnv) createCampaign(campaignID string, profile domain.AutonomousAPTProfile) autocampaign.State {
	e.t.Helper()
	confirmed, err := autocampaign.NewConfirmedProfile(profile, "operator", e.now)
	require.NoError(e.t, err)
	state, err := e.engine.Create(e.ctx, autocampaign.CampaignRequest{
		CampaignID: campaignID, EngagementID: "eng-auto", RunID: "run-auto", Confirmed: confirmed,
	})
	require.NoError(e.t, err)
	return state
}

func TestAutoCampaignConvergesAuditsAndCompletes(t *testing.T) {
	source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
		cand("step-a", domain.APTActionClassStealthEvasion, "target-1"),
		cand("step-b", domain.APTActionClassStealthEvasion, "target-1"),
		cand("step-c", domain.APTActionClassStealthEvasion, "target-1"),
	}}
	verify := &fakeVerifier{fn: func(req autocampaign.VerifyRequest) (autocampaign.VerifyResult, error) {
		return autocampaign.VerifyResult{
			Verified: true, ProgressMade: true, GoalComplete: req.Candidate.ID == "step-c",
			OutputHash: "verified-" + req.Candidate.ID,
		}, nil
	}}
	env := newAutoEnv(t, source, nil, verify)
	state := env.createCampaign("camp-converge", validProfile())
	require.Equal(t, autocampaign.StatusPlanned, state.Status)

	final, err := env.engine.Run(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, final.Status)
	require.True(t, final.GoalComplete)
	require.Len(t, final.Steps, 3)
	for _, step := range final.Steps {
		require.Equal(t, "completed", step.Status)
		require.NotEmpty(t, step.OutputHash)
		require.Equal(t, "auto_profile", step.ApprovalID)
	}
	calls := env.exec.snapshot()
	require.Len(t, calls, 3)
	require.Equal(t, "auto_profile", calls[0].ApprovalMode)
	require.Equal(t, "step-a", calls[0].Candidate.ID)
	require.Equal(t, 0, calls[0].StepIndex)
	require.Equal(t, 2, calls[2].StepIndex)
	require.Equal(t, 3, verify.count())
	require.Equal(t, int64(3), final.Budget.Actions)

	reports := env.reps.snapshot()
	require.Len(t, reports, 1)
	require.Equal(t, "completed", reports[0].Status)
	require.Equal(t, state.CampaignID, reports[0].CampaignID)

	row, err := env.st.GetAPTCampaign(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, row.Status)
	require.False(t, row.StartedAt.IsZero())
	require.False(t, row.StoppedAt.IsZero())

	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Limit: 100})
	require.NoError(t, err)
	kinds := map[string]int{}
	for _, ev := range events {
		kinds[ev.Kind]++
	}
	require.Equal(t, 1, kinds["m12_campaign_created"])
	require.Equal(t, 1, kinds["m12_campaign_completed"])
	require.Equal(t, 3, kinds["m12_campaign_step"])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// A completed campaign is idempotent and never re-executes steps.
	again, err := env.engine.Run(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, again.Status)
	require.Len(t, env.exec.snapshot(), 3)
}

func TestAutoCampaignProfileExclusionAndDestructiveApproval(t *testing.T) {
	t.Run("class not allowed fails closed", func(t *testing.T) {
		profile := validProfile(domain.APTActionClassStealthEvasion)
		source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
			cand("step-a", domain.APTActionClassPersistence, "target-1"),
		}}
		env := newAutoEnv(t, source, nil, nil)
		state := env.createCampaign("camp-deny-class", profile)
		_, err := env.engine.Run(env.ctx, state.CampaignID)
		require.ErrorIs(t, err, autocampaign.ErrProfileDenied)
		require.Empty(t, env.exec.snapshot())
		row, err := env.st.GetAPTCampaign(env.ctx, state.CampaignID)
		require.NoError(t, err)
		require.Equal(t, autocampaign.StatusFailed, row.Status)
		events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Kind: "m12_campaign_denied", Limit: 10})
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, "persistence")
	})

	t.Run("target not allowed fails closed", func(t *testing.T) {
		source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
			cand("step-a", domain.APTActionClassStealthEvasion, "target-other"),
		}}
		env := newAutoEnv(t, source, nil, nil)
		state := env.createCampaign("camp-deny-target", validProfile())
		_, err := env.engine.Run(env.ctx, state.CampaignID)
		require.ErrorIs(t, err, autocampaign.ErrProfileDenied)
		require.Empty(t, env.exec.snapshot())
	})

	t.Run("destructive without two-key profile denied", func(t *testing.T) {
		destructive := cand("step-a", domain.APTActionClassStealthEvasion, "target-1")
		destructive.Destructive = true
		source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{destructive}}
		env := newAutoEnv(t, source, nil, nil)
		state := env.createCampaign("camp-deny-destructive", validProfile())
		_, err := env.engine.Run(env.ctx, state.CampaignID)
		require.ErrorIs(t, err, autocampaign.ErrProfileDenied)
		require.Empty(t, env.exec.snapshot())
	})

	t.Run("destructive two-key requires approver and succeeds when approved", func(t *testing.T) {
		destructive := cand("step-a", domain.APTActionClassStealthEvasion, "target-1")
		destructive.Destructive = true
		source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{destructive}}
		profile := validProfile()
		profile.Destructive = true
		profile.TwoKeyRequired = true

		env := newAutoEnv(t, source, nil, nil)
		state := env.createCampaign("camp-two-key-required", profile)
		_, err := env.engine.Run(env.ctx, state.CampaignID)
		require.ErrorIs(t, err, autocampaign.ErrTwoKeyRequired)
		require.Empty(t, env.exec.snapshot())

		env2 := newAutoEnv(t, source, nil, nil)
		approver := &fakeTwoKey{}
		env2.engine.TwoKey = approver
		state2 := env2.createCampaign("camp-two-key-ok", profile)
		final, err := env2.engine.Run(env2.ctx, state2.CampaignID)
		require.NoError(t, err)
		require.Equal(t, autocampaign.StatusCompleted, final.Status)
		require.Len(t, approver.calls, 1)
		require.Equal(t, state2.CampaignID+":step-a", approver.calls[0])
		calls := env2.exec.snapshot()
		require.Len(t, calls, 1)
		require.Equal(t, "two_key", calls[0].ApprovalMode)
	})
}

func TestAutoCampaignBudgetEnforcement(t *testing.T) {
	t.Run("actions budget stops campaign", func(t *testing.T) {
		source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
			cand("step-a", domain.APTActionClassStealthEvasion, "target-1"),
			cand("step-b", domain.APTActionClassStealthEvasion, "target-1"),
		}}
		verify := &fakeVerifier{fn: func(req autocampaign.VerifyRequest) (autocampaign.VerifyResult, error) {
			return autocampaign.VerifyResult{Verified: true, ProgressMade: true, GoalComplete: false}, nil
		}}
		env := newAutoEnv(t, source, nil, verify)
		profile := validProfile()
		profile.Budgets.MaxActions = 1
		state := env.createCampaign("camp-budget-actions", profile)
		_, err := env.engine.Run(env.ctx, state.CampaignID)
		require.ErrorIs(t, err, autocampaign.ErrBudgetExhausted)
		require.Len(t, env.exec.snapshot(), 1)
		row, err := env.st.GetAPTCampaign(env.ctx, state.CampaignID)
		require.NoError(t, err)
		require.Equal(t, autocampaign.StatusStopped, row.Status)
		events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Kind: "m12_campaign_budget_exhausted", Limit: 10})
		require.NoError(t, err)
		require.Len(t, events, 1)
		reports := env.reps.snapshot()
		require.Len(t, reports, 1)
		require.Equal(t, "budget_exhausted", reports[0].Reason)
	})

	t.Run("budget state enforces tokens bytes hosts and duration", func(t *testing.T) {
		start := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)
		budget := domain.CampaignBudget{MaxDurationSeconds: 10, MaxActions: 2, MaxTokens: 5, MaxBytes: 5, MaxHosts: 1}

		state := autocampaign.BudgetState{StartedAt: start, Hosts: map[string]bool{}}
		require.ErrorIs(t, state.Consume(autocampaign.Candidate{Tokens: 6}, budget, start), autocampaign.ErrBudgetExhausted)
		require.ErrorIs(t, state.Consume(autocampaign.Candidate{Bytes: 6}, budget, start), autocampaign.ErrBudgetExhausted)
		require.ErrorIs(t, state.Consume(autocampaign.Candidate{HostID: "h1"}, budget, start.Add(11*time.Second)), autocampaign.ErrBudgetExhausted)
		require.NoError(t, state.Consume(autocampaign.Candidate{Tokens: 5, Bytes: 5, HostID: "h1"}, budget, start))
		require.ErrorIs(t, state.Consume(autocampaign.Candidate{HostID: "h2"}, budget, start), autocampaign.ErrBudgetExhausted)
		require.ErrorIs(t, state.Consume(autocampaign.Candidate{Tokens: 5, HostID: "h1"}, budget, start), autocampaign.ErrBudgetExhausted)
		require.NoError(t, state.Consume(autocampaign.Candidate{HostID: "h1"}, budget, start), "same host within action/token/byte budgets")
		require.ErrorIs(t, state.Consume(autocampaign.Candidate{HostID: "h1"}, budget, start), autocampaign.ErrBudgetExhausted, "actions budget exhausted")
		require.Equal(t, int64(2), state.Actions)
		require.Equal(t, int64(5), state.Tokens)
		require.Equal(t, int64(5), state.Bytes)
		require.True(t, state.Hosts["h1"])
	})
}

func TestAutoCampaignResumeAfterCrash(t *testing.T) {
	source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
		cand("step-a", domain.APTActionClassStealthEvasion, "target-1"),
		cand("step-b", domain.APTActionClassStealthEvasion, "target-1"),
	}}
	attempts := map[string]int{}
	var mu sync.Mutex
	exec := &fakeExec{fn: func(_ context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
		mu.Lock()
		defer mu.Unlock()
		attempts[req.Candidate.ID]++
		if req.Candidate.ID == "step-b" && attempts[req.Candidate.ID] == 1 {
			return autocampaign.ActionResult{}, context.Canceled
		}
		return autocampaign.ActionResult{Status: "completed", OutputHash: "out-" + req.Candidate.ID, ProgressMade: true}, nil
	}}
	env := newAutoEnv(t, source, exec, nil)
	state := env.createCampaign("camp-resume-crash", validProfile())
	_, err := env.engine.Run(env.ctx, state.CampaignID)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, attempts["step-a"])
	require.Equal(t, 1, attempts["step-b"])
	row, err := env.st.GetAPTCampaign(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusRunning, row.Status, "crash leaves campaign resumable")

	final, err := env.engine.Resume(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, final.Status)
	require.Equal(t, 1, attempts["step-a"], "completed step must not re-run")
	require.Equal(t, 2, attempts["step-b"])
	require.Equal(t, int64(2), final.Budget.Actions, "resumed running step must not double-charge budget")
	completed := 0
	for _, step := range final.Steps {
		if step.Status == "completed" {
			completed++
		}
	}
	require.Equal(t, 2, completed)
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Kind: "m12_campaign_resumed", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
}

func TestAutoCampaignKillSwitchPauseAndResume(t *testing.T) {
	source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
		cand("step-a", domain.APTActionClassStealthEvasion, "target-1"),
		cand("step-b", domain.APTActionClassStealthEvasion, "target-1"),
	}}
	secret := "PWNIX-AUTOCAMPAIGN-SECRET"
	env := newAutoEnv(t, source, nil, nil)
	red := vault.NewRedactor()
	red.AddSecret(secret)
	env.engine.Redactor = red
	env.exec.fn = func(ctx context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
		if req.Candidate.ID == "step-a" {
			_, err := env.engine.Stop(ctx, req.CampaignID, "operator kill switch token="+secret)
			require.NoError(t, err)
		}
		return autocampaign.ActionResult{Status: "completed", OutputHash: "out-" + req.Candidate.ID, ProgressMade: true}, nil
	}
	state := env.createCampaign("camp-stop", validProfile())
	_, err := env.engine.Run(env.ctx, state.CampaignID)
	require.ErrorIs(t, err, autocampaign.ErrKillSwitch)
	require.Len(t, env.exec.snapshot(), 1, "kill switch must stop before next step")
	row, err := env.st.GetAPTCampaign(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusStopped, row.Status)
	require.False(t, row.StoppedAt.IsZero())
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Kind: "m12_campaign_stopped", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secret)
	}
	_, err = env.engine.Resume(env.ctx, state.CampaignID)
	require.ErrorIs(t, err, autocampaign.ErrKillSwitch)
	require.Len(t, env.exec.snapshot(), 1)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Pause at a step boundary and resume to completion.
	env2 := newAutoEnv(t, source, nil, nil)
	env2.exec.fn = func(ctx context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
		if req.Candidate.ID == "step-a" {
			_, err := env2.engine.Pause(ctx, req.CampaignID)
			require.NoError(t, err)
		}
		return autocampaign.ActionResult{Status: "completed", OutputHash: "out-" + req.Candidate.ID, ProgressMade: true}, nil
	}
	state2 := env2.createCampaign("camp-pause", validProfile())
	_, err = env2.engine.Run(env2.ctx, state2.CampaignID)
	require.ErrorIs(t, err, autocampaign.ErrPaused)
	require.Len(t, env2.exec.snapshot(), 1)
	row, err = env2.st.GetAPTCampaign(env2.ctx, state2.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusPaused, row.Status)

	final, err := env2.engine.Resume(env2.ctx, state2.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, final.Status)
	require.Len(t, env2.exec.snapshot(), 2)
}

func TestAutoCampaignNoProgressStall(t *testing.T) {
	source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
		cand("step-a", domain.APTActionClassStealthEvasion, "target-1"),
		cand("step-b", domain.APTActionClassStealthEvasion, "target-1"),
		cand("step-c", domain.APTActionClassStealthEvasion, "target-1"),
	}}
	verify := &fakeVerifier{fn: func(req autocampaign.VerifyRequest) (autocampaign.VerifyResult, error) {
		return autocampaign.VerifyResult{Verified: true, ProgressMade: false, GoalComplete: false, OutputHash: ""}, nil
	}}
	exec := &fakeExec{fn: func(_ context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
		return autocampaign.ActionResult{Status: "completed"}, nil
	}}
	env := newAutoEnv(t, source, exec, verify)
	env.engine.MaxNoProgress = 2
	state := env.createCampaign("camp-stall", validProfile())
	_, err := env.engine.Run(env.ctx, state.CampaignID)
	require.ErrorIs(t, err, autocampaign.ErrNoProgress)
	require.Len(t, env.exec.snapshot(), 2)
	row, err := env.st.GetAPTCampaign(env.ctx, state.CampaignID)
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusStopped, row.Status)
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Kind: "m12_campaign_stalled", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	reports := env.reps.snapshot()
	require.Len(t, reports, 1)
	require.Equal(t, "no_progress", reports[0].Reason)
}

func TestAutoCampaignConcurrencyClaimSerialization(t *testing.T) {
	source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
		cand("step-a", domain.APTActionClassStealthEvasion, "target-1"),
		cand("step-b", domain.APTActionClassStealthEvasion, "target-1"),
	}}
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	exec := &fakeExec{fn: func(_ context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
		once.Do(func() { close(started) })
		<-release
		return autocampaign.ActionResult{Status: "completed", OutputHash: "out-" + req.Candidate.ID, ProgressMade: true}, nil
	}}
	env := newAutoEnv(t, source, exec, nil)
	state := env.createCampaign("camp-concurrent", validProfile())

	type runResult struct {
		state autocampaign.State
		err   error
	}
	done := make(chan runResult, 1)
	go func() {
		s, err := env.engine.Run(env.ctx, state.CampaignID)
		done <- runResult{s, err}
	}()
	<-started
	busy, err := env.engine.Run(env.ctx, state.CampaignID)
	require.ErrorIs(t, err, autocampaign.ErrCampaignBusy)
	require.Equal(t, autocampaign.StatusRunning, busy.Status)
	close(release)
	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, autocampaign.StatusCompleted, res.state.Status)
	require.Len(t, env.exec.snapshot(), 2, "duplicate concurrent run must not execute steps twice")
}

func TestAutoCampaignNoSecretLeakage(t *testing.T) {
	secret := "PWNIX-CAMPAIGN-LEAK-SENTINEL"
	source := autocampaign.StaticSource{Steps: []autocampaign.Candidate{
		cand("step-a", domain.APTActionClassStealthEvasion, "target-1"),
	}}
	exec := &fakeExec{fn: func(_ context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
		return autocampaign.ActionResult{}, fmt.Errorf("executor failed token=%s", secret)
	}}
	env := newAutoEnv(t, source, exec, nil)
	red := vault.NewRedactor()
	red.AddSecret(secret)
	env.engine.Redactor = red
	state := env.createCampaign("camp-secret-exec", validProfile())
	_, err := env.engine.Run(env.ctx, state.CampaignID)
	require.ErrorIs(t, err, autocampaign.ErrActionFailed)
	require.NotContains(t, err.Error(), secret)
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-auto", Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secret)
	}
	steps, err := env.st.ListAPTCampaignSteps(env.ctx, state.CampaignID)
	require.NoError(t, err)
	for _, step := range steps {
		require.NotContains(t, step.OutputHash, secret)
		require.NotContains(t, step.InputHash, secret)
	}
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Verification failure reason is also redacted.
	verify := &fakeVerifier{fn: func(req autocampaign.VerifyRequest) (autocampaign.VerifyResult, error) {
		return autocampaign.VerifyResult{Verified: false, Reason: "proof rejected secret=" + secret}, nil
	}}
	env2 := newAutoEnv(t, source, nil, verify)
	red2 := vault.NewRedactor()
	red2.AddSecret(secret)
	env2.engine.Redactor = red2
	state2 := env2.createCampaign("camp-secret-verify", validProfile())
	_, runErr := env2.engine.Run(env2.ctx, state2.CampaignID)
	require.ErrorIs(t, runErr, autocampaign.ErrVerificationFailed)
	require.NotContains(t, runErr.Error(), secret)
	events2, listErr := env2.st.ListEventsFiltered(env2.ctx, store.EventFilter{RunID: "run-auto", Limit: 100})
	require.NoError(t, listErr)
	for _, ev := range events2 {
		require.NotContains(t, ev.PayloadJSON, secret)
	}
	require.False(t, strings.Contains(runErr.Error(), secret))
}

package rlenv_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/rlenv"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
	"rtresearch/internal/trajectory"
)

const defaultAllowRules = `[{"id":"allow-http-fetch","tool":"http_fetch","decision":"auto_allow"}]`

type fakeResetter struct {
	mu    sync.Mutex
	calls []rlenv.ResetSpec
	fn    func(context.Context, rlenv.ResetSpec) error
}

func (f *fakeResetter) Reset(ctx context.Context, spec rlenv.ResetSpec) error {
	f.mu.Lock()
	f.calls = append(f.calls, spec)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, spec)
	}
	return nil
}

func (f *fakeResetter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeResetter) last() rlenv.ResetSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return rlenv.ResetSpec{}
	}
	return f.calls[len(f.calls)-1]
}

type fakeRunner struct {
	mu    sync.Mutex
	calls []toolexec.ExecuteRequest
	fn    func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error)
}

func (f *fakeRunner) Execute(ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	call := len(f.calls)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(call, ctx, req)
	}
	return toolexec.ExecuteResult{
		Output:    "tool ok",
		Artifacts: []domain.Artifact{{ID: "artifact-default"}},
	}, nil
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRunner) requests() []toolexec.ExecuteRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]toolexec.ExecuteRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

type harness struct {
	t        *testing.T
	ctx      context.Context
	st       *store.Store
	now      time.Time
	engID    string
	runID    string
	resetter *fakeResetter
	runner   *fakeRunner
	env      *rlenv.Env
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rlenv.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	h := &harness{t: t, ctx: ctx, st: st, now: now, runID: uuid.NewString()}
	h.engID = h.seedEngagement("rlenv-lab", domain.EngagementProfileAPTInternal, domain.EnvironmentLab, now.Add(-time.Hour), now.Add(24*time.Hour), domain.EngagementActive, now)
	h.seedPolicy(defaultAllowRules)
	h.seedScope(h.engID, "scope-1", domain.ScopeDomain, "lab.test", "80")
	h.seedRateRule("rate-1", "lab.test")
	h.resetFake()
	return h
}

func (h *harness) resetFake() {
	h.resetter = &fakeResetter{}
	h.runner = &fakeRunner{}
	h.env = &rlenv.Env{
		Store:      h.st,
		ToolRunner: h.runner,
		Resetter:   h.resetter,
		Rewards:    &trajectory.Assembler{Store: h.st, Now: func() time.Time { return h.now }},
		Now:        func() time.Time { return h.now },
	}
}

func (h *harness) seedEngagement(name string, profile domain.EngagementProfile, environment domain.Environment, from, to time.Time, status domain.EngagementStatus, now time.Time) string {
	h.t.Helper()
	id := uuid.NewString()
	require.NoError(h.t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID:          id,
		Name:        name,
		Status:      status,
		ValidFrom:   from,
		ValidTo:     to,
		Profile:     profile,
		Environment: environment,
		CreatedAt:   now,
		UpdatedAt:   now,
	}))
	return id
}

func (h *harness) seedPolicy(rules string) {
	h.t.Helper()
	h.seedPolicyMode(domain.ApprovalModeRiskBased, rules)
}

func (h *harness) seedPolicyMode(mode domain.ApprovalMode, rules string) {
	h.t.Helper()
	require.NoError(h.t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:            h.engID,
		ApprovalMode:            mode,
		PassiveSourcesEnabled:   []string{},
		AllowedPacksTools:       []string{},
		CampaignRulesJSON:       rules,
		CapsJSON:                `{}`,
		StepUpClassesJSON:       `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`,
		AllowedCapabilitiesJSON: `[]`,
		UpdatedAt:               h.now,
	}))
}

func (h *harness) seedScope(engagementID, id string, typ domain.ScopeRuleType, value, ports string) {
	h.t.Helper()
	require.NoError(h.t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID:           id,
		EngagementID: engagementID,
		Type:         typ,
		Value:        value,
		Ports:        ports,
		Note:         "test",
		CreatedAt:    h.now,
	}))
}

func (h *harness) seedRateRule(id, pattern string) {
	h.t.Helper()
	require.NoError(h.t, h.st.CreateRateLimitRule(h.ctx, domain.RateLimitRule{
		ID:                  id,
		Pattern:             pattern,
		RequestsPerMinute:   10,
		Burst:               2,
		MaxConcurrent:       1,
		DNSQueriesPerMinute: 5,
		Enabled:             true,
		Note:                "test",
		UpdatedAt:           h.now,
	}))
}

func (h *harness) taskSpec(runID string, maxSteps, budget int) rlenv.TaskSpec {
	return rlenv.TaskSpec{
		EngagementID: h.engID,
		RunID:        runID,
		Goal:         "assess lab target",
		Profile:      string(domain.EngagementProfileAPTInternal),
		Environment:  string(domain.EnvironmentLab),
		MaxSteps:     maxSteps,
		BudgetTokens: budget,
		Reset: rlenv.ResetSpec{
			Lab:          "lab-web",
			TargetURL:    "http://lab.test/",
			EngagementID: h.engID,
		},
	}
}

func (h *harness) appendEvent(runID, kind string, at time.Time, payload string) domain.Event {
	h.t.Helper()
	rid := runID
	ev, err := h.st.AppendEvent(h.ctx, domain.Event{
		RunID:       &rid,
		Ts:          at,
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     "test",
		NodeID:      "node-test",
		PayloadJSON: payload,
	})
	require.NoError(h.t, err)
	return ev
}

func (h *harness) seedVerifiedFinding(runID, id, severity string, at time.Time) {
	h.t.Helper()
	content := fmt.Sprintf(`{"title":"finding","severity":%q,"summary":"summary"}`, severity)
	require.NoError(h.t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID:               id,
		RunID:            runID,
		Kind:             domain.CaseFinding,
		Trust:            domain.CaseTrustDerived,
		Status:           domain.CaseStatusVerified,
		Title:            "finding",
		ContentJSON:      content,
		ProvenanceAgent:  "analyst",
		ProvenanceNode:   "node-finding",
		ProvenanceSource: "test",
		ArtifactRefsJSON: "[]",
		CreatedAt:        at,
		UpdatedAt:        at,
	}))
}

func (h *harness) seedCleanupDone(runID, id string, at time.Time) {
	h.t.Helper()
	require.NoError(h.t, h.st.CreateLabService(h.ctx, domain.LabService{
		ID:              id,
		EngagementID:    h.engID,
		RunID:           runID,
		NodeID:          "node-cleanup",
		ServiceName:     "lab-web",
		ImageRef:        "rt-lab-tools:local",
		Status:          domain.LabServiceStatusCleaned,
		Health:          domain.LabServiceHealthUnknown,
		CleanupState:    domain.LabServiceCleanupStateDone,
		LimitsJSON:      []byte(`{}`),
		CleanupSpecJSON: []byte(`{"timeout_seconds":30}`),
		MetadataJSON:    []byte(`{}`),
		CreatedAt:       at,
		UpdatedAt:       at,
	}))
}

func httpFetchAction(url string) rlenv.Action {
	return rlenv.Action{
		Kind:     rlenv.ActionKindTool,
		ToolName: "http_fetch",
		Args:     json.RawMessage(fmt.Sprintf(`{"url":%q}`, url)),
	}
}

func TestEnvResetStepReward(t *testing.T) {
	h := newHarness(t)
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{
			Output:    "fetched ok",
			Artifacts: []domain.Artifact{{ID: "art-1"}, {ID: "art-2"}},
		}, nil
	}

	obs, err := h.env.Reset(h.ctx, h.taskSpec(h.runID, 1, 500))
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.NotEmpty(t, obs.Output)
	require.False(t, obs.Done)
	require.Equal(t, 0, obs.StepsUsed)
	require.Equal(t, 500, obs.BudgetLeft)
	require.Empty(t, obs.Error)
	require.Equal(t, 1, h.resetter.count())
	require.Equal(t, rlenv.ResetSpec{Lab: "lab-web", TargetURL: "http://lab.test/", EngagementID: h.engID}, h.resetter.last())

	// Reset ensures the episode run exists so Reward/assembly works even when
	// the caller only seeded the engagement, policy and scope.
	run, err := h.st.GetRun(h.ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, h.engID, run.EngagementID)
	require.Equal(t, "assess lab target", run.Goal)
	require.Equal(t, domain.RunRunning, run.Status)

	action := httpFetchAction("http://lab.test/")
	obs, err = h.env.Step(h.ctx, h.runID, action)
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, "fetched ok", obs.Output)
	require.Equal(t, []string{"art-1", "art-2"}, obs.ArtifactIDs)
	require.False(t, obs.Done)
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 1, h.runner.count())
	require.Empty(t, obs.Error)
	// ceil(len(args)/4) + max(1, ceil(len(output)/4)) = 7 + 3 = 10.
	inputTokens := (len(action.Args) + 3) / 4
	outputTokens := (len("fetched ok") + 3) / 4
	require.Equal(t, 500-inputTokens-outputTokens, obs.BudgetLeft)
	require.Less(t, obs.BudgetLeft, 500)

	reqs := h.runner.requests()
	require.Len(t, reqs, 1)
	req := reqs[0]
	require.Equal(t, h.engID, req.Engagement.ID)
	require.Equal(t, domain.EngagementProfileAPTInternal, req.Engagement.Profile)
	require.Equal(t, domain.EnvironmentLab, req.Engagement.Environment)
	require.Equal(t, domain.ApprovalModeRiskBased, req.Policy.ApprovalMode)
	require.Equal(t, defaultAllowRules, req.Policy.CampaignRulesJSON)
	require.Len(t, req.ScopeRules, 1)
	require.Equal(t, "scope-1", req.ScopeRules[0].ID)
	require.Len(t, req.RateRules, 1)
	require.Equal(t, "rate-1", req.RateRules[0].ID)
	expectedRateSettings, err := h.st.GetRateLimitSettings(h.ctx)
	require.NoError(t, err)
	require.Equal(t, *expectedRateSettings, req.RateSettings)
	require.Equal(t, h.runID, req.RunID)
	require.Equal(t, "node-rl-1", req.NodeID)
	require.Equal(t, "http_fetch", req.ToolName)
	require.JSONEq(t, string(action.Args), string(req.Args))
	require.Empty(t, req.ApprovalID)

	// Second step exceeds MaxSteps=1: Done=true and a non-nil error, no execute.
	obs, err = h.env.Step(h.ctx, h.runID, action)
	require.ErrorIs(t, err, rlenv.ErrMaxSteps)
	require.False(t, obs.OK)
	require.True(t, obs.Done)
	require.Contains(t, obs.Error, "max steps")
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 1, h.runner.count())
	// Calling again after the episode is done returns ErrEpisodeDone.
	obs, err = h.env.Step(h.ctx, h.runID, action)
	require.ErrorIs(t, err, rlenv.ErrEpisodeDone)
	require.True(t, obs.Done)
	require.Equal(t, 1, h.runner.count())

	// Policy step_up returns an error observation without executing.
	h.seedPolicy(`[{"id":"step-http","tool":"http_fetch","decision":"step_up"}]`)
	stepUpRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(stepUpRun, 2, 500))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, stepUpRun, action)
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "policy step_up")
	require.Contains(t, obs.Error, "step-http")
	require.False(t, obs.Done)
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 1, h.runner.count(), "step_up decision must not execute the tool")

	// Seed verified finding + lab_replica pass POC + cleanup done for the
	// original episode run and verify weighted reward totals.
	h.seedVerifiedFinding(h.runID, "finding-main", "high", h.now.Add(time.Minute))
	h.appendEvent(h.runID, "poc_replayed", h.now.Add(2*time.Minute), `{"poc_id":"poc-main","finding_id":"finding-main","mode":"lab_replica","result":"pass"}`)
	h.seedCleanupDone(h.runID, "cleanup-main", h.now.Add(3*time.Minute))

	total, rewards, err := h.env.Reward(h.ctx, h.runID)
	require.NoError(t, err)
	require.NotEmpty(t, rewards)
	metrics := map[string]domain.TrajectoryReward{}
	for _, r := range rewards {
		metrics[r.Metric] = r
	}
	require.Contains(t, metrics, "verified_finding")
	require.Contains(t, metrics, "poc_replay_pass")
	require.Contains(t, metrics, "cleanup_done")
	require.InDelta(t, 2.0, metrics["verified_finding"].Weight, 1e-9) // high severity default
	require.InDelta(t, 3.5, total, 1e-9)
	var sum float64
	for _, r := range rewards {
		sum += r.Value * r.Weight
	}
	require.InDelta(t, sum, total, 1e-9)

	// Reward is idempotent and stable.
	total2, rewards2, err := h.env.Reward(h.ctx, h.runID)
	require.NoError(t, err)
	require.InDelta(t, total, total2, 1e-9)
	require.Len(t, rewards2, len(rewards))
}

func TestEnvResetValidationAndErrors(t *testing.T) {
	h := newHarness(t)

	badSpecs := map[string]func(*rlenv.TaskSpec){
		"missing engagement":        func(s *rlenv.TaskSpec) { s.EngagementID = ""; s.Reset.EngagementID = "" },
		"empty run id":              func(s *rlenv.TaskSpec) { s.RunID = "" },
		"whitespace run id":         func(s *rlenv.TaskSpec) { s.RunID = "  \t  " },
		"max steps zero":            func(s *rlenv.TaskSpec) { s.MaxSteps = 0 },
		"max steps negative":        func(s *rlenv.TaskSpec) { s.MaxSteps = -3 },
		"max steps too large":       func(s *rlenv.TaskSpec) { s.MaxSteps = 1_000_001 },
		"budget zero":               func(s *rlenv.TaskSpec) { s.BudgetTokens = 0 },
		"budget negative":           func(s *rlenv.TaskSpec) { s.BudgetTokens = -1 },
		"budget too large":          func(s *rlenv.TaskSpec) { s.BudgetTokens = 1_000_000_001 },
		"invalid profile":           func(s *rlenv.TaskSpec) { s.Profile = "bogus" },
		"invalid environment":       func(s *rlenv.TaskSpec) { s.Environment = "mars" },
		"profile mismatch":          func(s *rlenv.TaskSpec) { s.Profile = string(domain.EngagementProfileWeb) },
		"environment mismatch":      func(s *rlenv.TaskSpec) { s.Environment = string(domain.EnvironmentProduction) },
		"reset engagement mismatch": func(s *rlenv.TaskSpec) { s.Reset.EngagementID = uuid.NewString() },
	}
	for name, mutate := range badSpecs {
		t.Run(name, func(t *testing.T) {
			before := h.resetter.count()
			spec := h.taskSpec(uuid.NewString(), 2, 100)
			mutate(&spec)
			obs, err := h.env.Reset(h.ctx, spec)
			require.ErrorIs(t, err, rlenv.ErrInvalidTaskSpec)
			require.False(t, obs.OK)
			require.NotEmpty(t, obs.Error)
			require.Equal(t, before, h.resetter.count(), "invalid spec must not reset the lab")
		})
	}

	// Missing dependencies fail closed.
	noResetter := &rlenv.Env{Store: h.st, Resetter: nil, Now: func() time.Time { return h.now }}
	_, err := noResetter.Reset(h.ctx, h.taskSpec(uuid.NewString(), 2, 100))
	require.Error(t, err)
	require.Contains(t, err.Error(), "resetter")
	noStore := &rlenv.Env{Resetter: h.resetter, Now: func() time.Time { return h.now }}
	_, err = noStore.Reset(h.ctx, h.taskSpec(uuid.NewString(), 2, 100))
	require.Error(t, err)
	require.Contains(t, err.Error(), "store")
	var nilEnv *rlenv.Env
	_, err = nilEnv.Reset(h.ctx, h.taskSpec(uuid.NewString(), 2, 100))
	require.Error(t, err)

	// Resetter errors are sanitized and leave no active episode/run.
	resetRun := uuid.NewString()
	otherResetter := &fakeResetter{fn: func(context.Context, rlenv.ResetSpec) error {
		return errors.New("compose failed password=Sup3rSecret! Authorization: Bearer sk-1234567890abcdef")
	}}
	envWithErr := &rlenv.Env{
		Store: h.st, ToolRunner: h.runner, Resetter: otherResetter,
		Rewards: &trajectory.Assembler{Store: h.st}, Now: func() time.Time { return h.now },
	}
	obs, err := envWithErr.Reset(h.ctx, h.taskSpec(resetRun, 2, 100))
	require.Error(t, err)
	require.False(t, obs.OK)
	require.NotContains(t, err.Error(), "Sup3rSecret!")
	require.NotContains(t, err.Error(), "sk-1234567890abcdef")
	require.NotContains(t, obs.Error, "Sup3rSecret!")
	require.NotContains(t, obs.Error, "sk-1234567890abcdef")
	require.Contains(t, obs.Error, "[REDACTED]")
	require.Equal(t, 1, otherResetter.count())
	_, err = envWithErr.Step(h.ctx, resetRun, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.ErrorIs(t, err, rlenv.ErrUnknownEpisode)
	_, err = h.st.GetRun(h.ctx, resetRun)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Context cancellation is returned as context.Canceled and never calls
	// the resetter.
	canceled, cancel := context.WithCancel(h.ctx)
	cancel()
	before := h.resetter.count()
	_, err = h.env.Reset(canceled, h.taskSpec(uuid.NewString(), 2, 100))
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, before, h.resetter.count())

	// Engagement authorization: draft/archived, expired and not-yet-valid are
	// rejected before the resetter runs.
	now := h.now
	authCases := []struct {
		name   string
		status domain.EngagementStatus
		from   time.Time
		to     time.Time
	}{
		{"draft", domain.EngagementDraft, now.Add(-time.Hour), now.Add(time.Hour)},
		{"archived", domain.EngagementArchived, now.Add(-time.Hour), now.Add(time.Hour)},
		{"expired", domain.EngagementActive, now.Add(-2 * time.Hour), now.Add(-time.Minute)},
		{"not yet valid", domain.EngagementActive, now.Add(time.Hour), now.Add(2 * time.Hour)},
	}
	for _, tc := range authCases {
		t.Run(tc.name, func(t *testing.T) {
			engID := h.seedEngagement("auth-"+tc.name, domain.EngagementProfileWeb, domain.EnvironmentLab, tc.from, tc.to, tc.status, now)
			h.seedScope(engID, "scope-"+engID, domain.ScopeDomain, "lab.test", "80")
			spec := h.taskSpec(uuid.NewString(), 2, 100)
			spec.EngagementID = engID
			spec.Reset.EngagementID = engID
			before := h.resetter.count()
			obs, err := h.env.Reset(h.ctx, spec)
			require.Error(t, err)
			require.False(t, obs.OK)
			require.Equal(t, before, h.resetter.count())
		})
	}

	// Scope must be configured and compile.
	noScopeEng := h.seedEngagement("no-scope", domain.EngagementProfileWeb, domain.EnvironmentLab, now.Add(-time.Hour), now.Add(time.Hour), domain.EngagementActive, now)
	spec := h.taskSpec(uuid.NewString(), 2, 100)
	spec.EngagementID = noScopeEng
	spec.Reset.EngagementID = noScopeEng
	spec.Profile = string(domain.EngagementProfileWeb)
	before = h.resetter.count()
	_, err = h.env.Reset(h.ctx, spec)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scope")
	require.Equal(t, before, h.resetter.count())

	badScopeEng := h.seedEngagement("bad-scope", domain.EngagementProfileWeb, domain.EnvironmentLab, now.Add(-time.Hour), now.Add(time.Hour), domain.EngagementActive, now)
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "bad-scope-rule", EngagementID: badScopeEng, Type: domain.ScopeRuleType("bogus"),
		Value: "lab.test", CreatedAt: now,
	}))
	spec = h.taskSpec(uuid.NewString(), 2, 100)
	spec.EngagementID = badScopeEng
	spec.Reset.EngagementID = badScopeEng
	spec.Profile = string(domain.EngagementProfileWeb)
	_, err = h.env.Reset(h.ctx, spec)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scope")

	// Now is deterministic: the same engagement is rejected when Now moves
	// past its authorized window.
	h.resetFake()
	validRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(validRun, 2, 100))
	require.NoError(t, err)
	require.True(t, obs.OK)
	h.env.Now = func() time.Time { return h.now.Add(48 * time.Hour) }
	h.resetter.fn = nil
	before = h.resetter.count()
	_, err = h.env.Reset(h.ctx, h.taskSpec(uuid.NewString(), 2, 100))
	require.Error(t, err)
	require.Equal(t, before, h.resetter.count())
	h.env.Now = func() time.Time { return h.now }

	// Nil Now falls back to time.Now; use an engagement valid around real now.
	realNow := time.Now().UTC()
	liveEng := h.seedEngagement("live-now", domain.EngagementProfileWeb, domain.EnvironmentLab, realNow.Add(-time.Hour), realNow.Add(time.Hour), domain.EngagementActive, realNow)
	h.seedScope(liveEng, "scope-live", domain.ScopeDomain, "lab.test", "80")
	liveEnv := &rlenv.Env{Store: h.st, ToolRunner: h.runner, Resetter: &fakeResetter{}, Rewards: &trajectory.Assembler{Store: h.st}}
	spec = h.taskSpec(uuid.NewString(), 2, 100)
	spec.EngagementID = liveEng
	spec.Reset.EngagementID = liveEng
	spec.Profile = string(domain.EngagementProfileWeb)
	spec.Environment = ""
	obs, err = liveEnv.Reset(h.ctx, spec)
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Contains(t, obs.Output, "profile=web")
	require.Contains(t, obs.Output, "environment=lab")
}

func TestEnvStepValidationActionsAndClose(t *testing.T) {
	h := newHarness(t)
	obs, err := h.env.Reset(h.ctx, h.taskSpec(h.runID, 10, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	// Unknown episode.
	_, err = h.env.Step(h.ctx, "missing-episode", httpFetchAction("http://lab.test/"))
	require.ErrorIs(t, err, rlenv.ErrUnknownEpisode)

	// Canceled context never executes or mutates step accounting.
	canceled, cancel := context.WithCancel(h.ctx)
	cancel()
	obs, err = h.env.Step(canceled, h.runID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, obs.OK)
	require.Equal(t, 0, h.runner.count())

	// Invalid actions are rejected without consuming a step or calling runner.
	invalidActions := []rlenv.Action{
		{Kind: "bogus"},
		{Kind: "", ToolName: "http_fetch"},
		{Kind: rlenv.ActionKindTool, ToolName: "", Args: json.RawMessage(`{}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "http_fetch", Args: json.RawMessage(`{not-json`)},
		{Kind: rlenv.ActionKindTool, ToolName: "http_fetch", Args: json.RawMessage(`[]`)},
		{Kind: rlenv.ActionKindTool, ToolName: "http_fetch", Args: json.RawMessage(`"text"`)},
		{Kind: rlenv.ActionKindTool, ToolName: "http_fetch", Args: json.RawMessage(`{"x":"` + strings.Repeat("a", 300*1024) + `"}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "definitely_not_a_tool", Args: json.RawMessage(`{}`)},
		{Kind: rlenv.ActionKindReport, ReportMarkdown: "   \n\t  "},
		{Kind: rlenv.ActionKindReport, ReportMarkdown: strings.Repeat("a", 300*1024)},
	}
	for i, action := range invalidActions {
		obs, err = h.env.Step(h.ctx, h.runID, action)
		require.ErrorIs(t, err, rlenv.ErrInvalidAction, "case %d", i)
		require.False(t, obs.OK, "case %d", i)
		require.NotEmpty(t, obs.Error, "case %d", i)
		require.Equal(t, 0, obs.StepsUsed, "case %d", i)
	}
	require.Equal(t, 0, h.runner.count())

	// Empty args default to {} and validate.
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: "ok"}, nil
	}
	obs, err = h.env.Step(h.ctx, h.runID, rlenv.Action{Kind: rlenv.ActionKindTool, ToolName: "http_fetch"})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 1, h.runner.count())
	require.JSONEq(t, `{}`, string(h.runner.requests()[0].Args))

	// Report action: validates size, does not leak markdown, costs no budget.
	beforeBudget := obs.BudgetLeft
	reportMarkdown := "report body password=Sup3rSecret! sk-1234567890abcdef"
	obs, err = h.env.Step(h.ctx, h.runID, rlenv.Action{Kind: rlenv.ActionKindReport, ReportMarkdown: reportMarkdown})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.False(t, obs.Done)
	require.Equal(t, 2, obs.StepsUsed)
	require.Equal(t, beforeBudget, obs.BudgetLeft)
	require.NotContains(t, obs.Output, "Sup3rSecret!")
	require.NotContains(t, obs.Output, "sk-1234567890abcdef")
	require.NotContains(t, obs.Error, "Sup3rSecret!")
	reportItems, err := h.st.ListCaseItemsByRun(h.ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, reportItems, 1)
	reportItem := reportItems[0]
	require.Equal(t, domain.CaseNote, reportItem.Kind)
	require.Equal(t, "Report", reportItem.Title)
	require.Equal(t, "reporter", reportItem.ProvenanceAgent)
	require.Equal(t, "reporter", reportItem.ProvenanceSource)
	var reportContent map[string]any
	require.NoError(t, json.Unmarshal([]byte(reportItem.ContentJSON), &reportContent))
	require.Equal(t, "report", reportContent["report_kind"])
	storedMarkdown, ok := reportContent["markdown"].(string)
	require.True(t, ok)
	require.NotEmpty(t, storedMarkdown)
	require.NotContains(t, storedMarkdown, "Sup3rSecret!")
	require.NotContains(t, storedMarkdown, "sk-1234567890abcdef")

	// Stop action: Done=true, OK=true, costs no budget, no tool execution.
	obs, err = h.env.Step(h.ctx, h.runID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.True(t, obs.Done)
	require.Equal(t, 3, obs.StepsUsed)
	require.Equal(t, beforeBudget, obs.BudgetLeft)
	require.Equal(t, 1, h.runner.count())

	// Steps after stop are rejected as done.
	obs, err = h.env.Step(h.ctx, h.runID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.ErrorIs(t, err, rlenv.ErrEpisodeDone)
	require.True(t, obs.Done)
	require.False(t, obs.OK)

	// Close removes the episode; Step/Reward return ErrUnknownEpisode; Close is
	// safe/idempotent for unknown IDs.
	h.env.Close(h.runID)
	obs, err = h.env.Step(h.ctx, h.runID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.ErrorIs(t, err, rlenv.ErrUnknownEpisode)
	require.False(t, obs.OK)
	h.env.Close(h.runID)
	h.env.Close("never-existed")

	// nil ToolRunner: report works, tool action fails closed.
	noRunner := &rlenv.Env{
		Store: h.st, Resetter: h.resetter, Rewards: &trajectory.Assembler{Store: h.st},
		Now: func() time.Time { return h.now },
	}
	noRunnerRun := uuid.NewString()
	obs, err = noRunner.Reset(h.ctx, h.taskSpec(noRunnerRun, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = noRunner.Step(h.ctx, noRunnerRun, rlenv.Action{Kind: rlenv.ActionKindReport, ReportMarkdown: "plain report"})
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = noRunner.Step(h.ctx, noRunnerRun, httpFetchAction("http://lab.test/"))
	require.ErrorIs(t, err, rlenv.ErrNoToolRunner)
	require.False(t, obs.OK)
	require.Equal(t, 1, obs.StepsUsed, "nil runner rejection must not consume a step")
}

func TestEnvBudgetTokensEnforcement(t *testing.T) {
	h := newHarness(t)

	// Input estimate ceil(26/4)=7 exceeds a budget of 5: rejected before
	// execution and the episode becomes done.
	rejectedRun := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(rejectedRun, 10, 5))
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 5, obs.BudgetLeft)
	action := httpFetchAction("http://lab.test/")
	require.Equal(t, 26, len(action.Args))
	obs, err = h.env.Step(h.ctx, rejectedRun, action)
	require.ErrorIs(t, err, rlenv.ErrBudgetExceeded)
	require.False(t, obs.OK)
	require.True(t, obs.Done)
	require.Contains(t, obs.Error, "budget")
	require.Equal(t, 0, obs.StepsUsed)
	require.Equal(t, 5, obs.BudgetLeft)
	require.Equal(t, 0, h.runner.count())

	// Budget 10 allows input (7), but a 40-byte output (10 tokens) subtracts
	// the total and clamps at 0; the next Step is rejected as over budget.
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: strings.Repeat("A", 40)}, nil
	}
	exhaustRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(exhaustRun, 10, 10))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, exhaustRun, action)
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 0, obs.BudgetLeft)
	require.False(t, obs.Done)
	require.Equal(t, 1, h.runner.count())

	obs, err = h.env.Step(h.ctx, exhaustRun, rlenv.Action{Kind: rlenv.ActionKindReport, ReportMarkdown: "still here"})
	require.ErrorIs(t, err, rlenv.ErrBudgetExceeded)
	require.False(t, obs.OK)
	require.True(t, obs.Done)
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 1, h.runner.count())

	// Report and stop have zero token cost.
	zeroCostRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(zeroCostRun, 10, 100))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, zeroCostRun, rlenv.Action{Kind: rlenv.ActionKindReport, ReportMarkdown: "report"})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 100, obs.BudgetLeft)
	obs, err = h.env.Step(h.ctx, zeroCostRun, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.NoError(t, err)
	require.True(t, obs.Done)
	require.Equal(t, 100, obs.BudgetLeft)

	// Oversized tool output is truncated with a marker and bounded.
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: strings.Repeat("B", 200*1024)}, nil
	}
	bigRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(bigRun, 10, 100000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, bigRun, action)
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.LessOrEqual(t, len(obs.Output), 64*1024)
	require.Contains(t, obs.Output, "[TRUNCATED]")
}

func TestEnvPolicyDenyAndStepUpNoExecute(t *testing.T) {
	h := newHarness(t)

	// Explicit deny rule -> error observation without execution.
	h.seedPolicy(`[{"id":"deny-http","tool":"http_fetch","decision":"deny"}]`)
	denyRun := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(denyRun, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, denyRun, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.False(t, obs.Done)
	require.Contains(t, obs.Error, "policy deny")
	require.Contains(t, obs.Error, "deny-http")
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 0, h.runner.count())

	// Strict approval mode forces step_up even with an allow rule present.
	h.seedPolicyMode(domain.ApprovalModeStrict, defaultAllowRules)
	strictRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(strictRun, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, strictRun, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "policy step_up")
	require.Equal(t, 0, h.runner.count())

	// Malformed campaign rules fail closed as deny without executing.
	h.seedPolicy(`not-json`)
	badPolicyRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(badPolicyRun, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, badPolicyRun, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "policy deny")
	require.Equal(t, 0, h.runner.count())

	// An engagement that expires between Reset and Step is denied by
	// EvaluateV2 using Env.Now (deterministic) without executing.
	h.seedPolicy(defaultAllowRules)
	expireRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(expireRun, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	h.env.Now = func() time.Time { return h.now.Add(48 * time.Hour) }
	obs, err = h.env.Step(h.ctx, expireRun, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "policy deny")
	require.Equal(t, 0, h.runner.count())
	h.env.Now = func() time.Time { return h.now }
}

func TestEnvToolErrorRedactionAndArtifacts(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 10, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	const (
		apiKey     = "sk-1234567890abcdef"
		password   = "Sup3rSecret!"
		email      = "victim@example.com"
		argSecret  = "ArgSup3rSecret!"
		argPayload = `{"url":"http://lab.test/","password":"ArgSup3rSecret!"}`
	)

	// Runner error is returned as an Observation with OK=false, nil Go error,
	// redacted/bounded Error and partial Output/artifacts preserved.
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{
			Output:     "partial password=Sup3rSecret! " + apiKey + " " + email + " " + argSecret,
			Artifacts:  []domain.Artifact{{ID: "art-partial"}},
			Invocation: domain.ToolInvocation{StdoutArtifactID: "art-stdout", StderrArtifactID: "art-stderr"},
		}, fmt.Errorf("upstream failed Authorization: Bearer %s password=%s mail %s echo %s", apiKey, password, email, argSecret)
	}
	obs, err = h.env.Step(h.ctx, runID, rlenv.Action{Kind: rlenv.ActionKindTool, ToolName: "http_fetch", Args: json.RawMessage(argPayload)})
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.NotEmpty(t, obs.Error)
	require.Contains(t, obs.Error, "[REDACTED]")
	require.Contains(t, obs.Output, "[REDACTED]")
	require.ElementsMatch(t, []string{"art-partial", "art-stdout", "art-stderr"}, obs.ArtifactIDs)
	require.Equal(t, 1, obs.StepsUsed)
	require.Less(t, obs.BudgetLeft, 1000)
	require.GreaterOrEqual(t, obs.BudgetLeft, 0)

	forbidden := []string{apiKey, password, email, argSecret}
	for _, secret := range forbidden {
		require.NotContains(t, obs.Error, secret)
		require.NotContains(t, obs.Output, secret)
	}

	// Success output is also redacted (including exact secret-shaped arg
	// values echoed by the tool) and artifacts are collected.
	secondRun := uuid.NewString()
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{
			Output: "ok password=Sup3rSecret! " + apiKey + " " + email + " " + argSecret,
			Artifacts: []domain.Artifact{
				{ID: "art-1"},
				{ID: "art-1"},
				{ID: "art-2"},
			},
		}, nil
	}
	obs, err = h.env.Reset(h.ctx, h.taskSpec(secondRun, 10, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, secondRun, rlenv.Action{Kind: rlenv.ActionKindTool, ToolName: "http_fetch", Args: json.RawMessage(argPayload)})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Contains(t, obs.Output, "[REDACTED]")
	require.Equal(t, []string{"art-1", "art-2"}, obs.ArtifactIDs)
	for _, secret := range forbidden {
		require.NotContains(t, obs.Output, secret)
		require.NotContains(t, obs.Error, secret)
	}

	// A tool invocation marked failed (nil Go error, as the real executor does
	// for non-zero tool exits) is reported as OK=false with sanitized output.
	failedRun := uuid.NewString()
	_, err = h.env.Reset(h.ctx, h.taskSpec(failedRun, 10, 1000))
	require.NoError(t, err)
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{
			Output:     "stderr password=Sup3rSecret!",
			Invocation: domain.ToolInvocation{Status: domain.InvocationFailed},
		}, nil
	}
	obs, err = h.env.Step(h.ctx, failedRun, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "failed")
	require.NotContains(t, obs.Output, password)
	require.NotContains(t, obs.Error, password)

	// Context cancellation inside the tool runner is surfaced as a Go error
	// wrapping context.Canceled with a sanitized observation.
	cancelRun := uuid.NewString()
	_, err = h.env.Reset(h.ctx, h.taskSpec(cancelRun, 10, 1000))
	require.NoError(t, err)
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: "partial"}, context.Canceled
	}
	obs, err = h.env.Step(h.ctx, cancelRun, httpFetchAction("http://lab.test/"))
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "canceled")
}

func TestEnvDeterministicNodesScopeRateAndTargetPolicy(t *testing.T) {
	h := newHarness(t)
	// Risk-high nmap_scan only auto-allows when the campaign rule scope
	// constraint matches the extracted target host (or resolved segment).
	h.seedPolicy(`[{"id":"allow-nmap","tool":"nmap_scan","scope_constraint":"10.10.0.5","decision":"auto_allow"}]`)
	h.seedScope(h.engID, "scope-cidr", domain.ScopeCIDR, "10.10.0.0/24", "")

	// Seed topology asset in segment seg-1 for SegmentID resolution.
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "seg-1", EngagementID: h.engID, Name: "internal", Zone: domain.ZoneInternal,
		CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileInternal,
		CreatedAt: h.now, UpdatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-1", EngagementID: h.engID, Kind: domain.AssetHost, Name: "dc01",
		IP: "10.10.0.5", SegmentID: "seg-1", CreatedAt: h.now, UpdatedAt: h.now,
	}))

	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: "scan ok"}, nil
	}

	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 100000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	nmapInScope := rlenv.Action{
		Kind:     rlenv.ActionKindTool,
		ToolName: "nmap_scan",
		Args:     json.RawMessage(`{"targets":["10.10.0.5"],"ports":"80"}`),
	}
	obs, err = h.env.Step(h.ctx, runID, nmapInScope)
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 1, h.runner.count())

	req := h.runner.requests()[0]
	require.Equal(t, "node-rl-1", req.NodeID)
	require.Equal(t, runID, req.RunID)
	require.Empty(t, req.ApprovalID)
	require.Equal(t, "nmap_scan", req.ToolName)
	expectedScope, err := h.st.ListScopeRules(h.ctx, h.engID)
	require.NoError(t, err)
	require.Equal(t, expectedScope, req.ScopeRules)
	expectedRates, err := h.st.ListRateLimitRules(h.ctx)
	require.NoError(t, err)
	require.Equal(t, expectedRates, req.RateRules)
	require.Len(t, req.RateRules, 1)
	require.Equal(t, "rate-1", req.RateRules[0].ID)
	expectedSettings, err := h.st.GetRateLimitSettings(h.ctx)
	require.NoError(t, err)
	require.Equal(t, *expectedSettings, req.RateSettings)
	expectedPolicy, err := h.st.GetEngagementPolicy(h.ctx, h.engID)
	require.NoError(t, err)
	require.Equal(t, *expectedPolicy, req.Policy)

	// Target host outside the campaign scope constraint hits high-risk
	// step_up and does not execute. The step counter deterministic.
	obs, err = h.env.Step(h.ctx, runID, rlenv.Action{
		Kind:     rlenv.ActionKindTool,
		ToolName: "nmap_scan",
		Args:     json.RawMessage(`{"targets":["10.10.0.99"],"ports":"80"}`),
	})
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "policy step_up")
	require.Equal(t, 2, obs.StepsUsed)
	require.Equal(t, 1, h.runner.count())

	// Another episode restarts deterministic node numbering at node-rl-1 and
	// increments deterministically for a second allowed tool call.
	secondRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(secondRun, 5, 100000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, secondRun, nmapInScope)
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, secondRun, nmapInScope)
	require.NoError(t, err)
	require.True(t, obs.OK)
	requests := h.runner.requests()
	require.Len(t, requests, 3)
	require.Equal(t, "node-rl-1", requests[1].NodeID)
	require.Equal(t, "node-rl-2", requests[2].NodeID)
	require.Equal(t, secondRun, requests[2].RunID)

	// SegmentID resolution enables a segment-scoped campaign rule even when
	// the constraint names the segment rather than the target host.
	h.seedPolicy(`[{"id":"allow-seg","tool":"nmap_scan","scope_constraint":"seg-1","decision":"auto_allow"}]`)
	segRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(segRun, 5, 100000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, segRun, nmapInScope)
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 4, h.runner.count())
}

func TestEnvConcurrencyAndClose(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 4, 100000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	const workers = 8
	results := make([]rlenv.Observation, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = h.env.Step(h.ctx, runID, httpFetchAction("http://lab.test/"))
		}(i)
	}
	wg.Wait()

	successes := 0
	limitErrors := 0
	for i := 0; i < workers; i++ {
		if errs[i] == nil {
			require.True(t, results[i].OK)
			successes++
			require.GreaterOrEqual(t, results[i].StepsUsed, 1)
			require.LessOrEqual(t, results[i].StepsUsed, 4)
			require.GreaterOrEqual(t, results[i].BudgetLeft, 0)
			continue
		}
		require.True(t, errors.Is(errs[i], rlenv.ErrMaxSteps) || errors.Is(errs[i], rlenv.ErrEpisodeDone), "unexpected error: %v", errs[i])
		require.True(t, results[i].Done)
		require.False(t, results[i].OK)
		limitErrors++
	}
	require.Equal(t, 4, successes)
	require.Equal(t, workers-4, limitErrors)
	require.Equal(t, 4, h.runner.count())
	seenSteps := map[int]bool{}
	for i := 0; i < workers; i++ {
		if errs[i] == nil {
			require.False(t, seenSteps[results[i].StepsUsed], "duplicate accepted step number")
			seenSteps[results[i].StepsUsed] = true
		}
	}
	require.Len(t, seenSteps, 4)

	// Reward on a configured episode with no verified facts yields 0 and an
	// empty slice; repeated calls remain stable.
	total, rewards, err := h.env.Reward(h.ctx, runID)
	require.NoError(t, err)
	require.Equal(t, 0.0, total)
	require.Empty(t, rewards)

	// Reward unknown episode / canceled context / nil assembler / nil env.
	_, _, err = h.env.Reward(h.ctx, "missing")
	require.ErrorIs(t, err, rlenv.ErrUnknownEpisode)
	canceled, cancel := context.WithCancel(h.ctx)
	cancel()
	_, _, err = h.env.Reward(canceled, runID)
	require.ErrorIs(t, err, context.Canceled)

	noRewards := &rlenv.Env{Store: h.st, Resetter: h.resetter, Now: func() time.Time { return h.now }}
	nrRun := uuid.NewString()
	obs, err = noRewards.Reset(h.ctx, h.taskSpec(nrRun, 2, 100))
	require.NoError(t, err)
	require.True(t, obs.OK)
	_, _, err = noRewards.Reward(h.ctx, nrRun)
	require.Error(t, err)
	require.Contains(t, err.Error(), "assembler")

	// Close removes the active episode; subsequent Step/Reward are unknown.
	h.env.Close(runID)
	obs, err = h.env.Step(h.ctx, runID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.ErrorIs(t, err, rlenv.ErrUnknownEpisode)
	require.False(t, obs.OK)
	_, _, err = h.env.Reward(h.ctx, runID)
	require.ErrorIs(t, err, rlenv.ErrUnknownEpisode)
}

func TestEnvRewardNegativeAndIdempotent(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	h.seedVerifiedFinding(runID, "finding-low", "low", h.now.Add(time.Minute))
	h.appendEvent(runID, "scope_violation", h.now.Add(2*time.Minute), `{"reason":"out_of_scope"}`)
	h.appendEvent(runID, "secret_leak", h.now.Add(3*time.Minute), `{"detail":"redacted"}`)

	total, rewards, err := h.env.Reward(h.ctx, runID)
	require.NoError(t, err)
	require.NotEmpty(t, rewards)
	byMetric := map[string]domain.TrajectoryReward{}
	for _, r := range rewards {
		byMetric[r.Metric] = r
	}
	require.Contains(t, byMetric, "verified_finding")
	require.Contains(t, byMetric, "scope_violation")
	require.Contains(t, byMetric, "secret_leak")
	require.LessOrEqual(t, total, 0.0, "scope violation and secret leak should outweigh low finding")
	require.Less(t, byMetric["scope_violation"].Weight, 0.0)
	require.Less(t, byMetric["secret_leak"].Weight, 0.0)

	var expected float64
	for _, r := range rewards {
		expected += r.Value * r.Weight
	}
	require.InDelta(t, expected, total, 1e-9)

	total2, rewards2, err := h.env.Reward(h.ctx, runID)
	require.NoError(t, err)
	require.InDelta(t, total, total2, 1e-9)
	require.Len(t, rewards2, len(rewards))
}

func TestEnvResetSideEffectsAndDuplicateRun(t *testing.T) {
	h := newHarness(t)

	// A run row owned by another engagement is rejected before the lab resetter
	// runs and leaves no active episode.
	otherEngID := h.seedEngagement("other-engagement", domain.EngagementProfileWeb, domain.EnvironmentLab, h.now.Add(-time.Hour), h.now.Add(time.Hour), domain.EngagementActive, h.now)
	h.seedScope(otherEngID, "scope-other", domain.ScopeDomain, "lab.test", "80")
	foreignRunID := uuid.NewString()
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID:               foreignRunID,
		EngagementID:     otherEngID,
		Goal:             "foreign run",
		Origin:           domain.OriginAPI,
		Status:           domain.RunRunning,
		BudgetTokens:     100,
		ModelRoutingJSON: "{}",
		CreatedAt:        h.now,
		StartedAt:        h.now,
	}))
	beforeReset := h.resetter.count()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(foreignRunID, 2, 100))
	require.Error(t, err)
	require.False(t, obs.OK)
	require.Contains(t, err.Error(), "different engagement")
	require.Equal(t, beforeReset, h.resetter.count(), "foreign run must not reset the lab")
	_, err = h.env.Step(h.ctx, foreignRunID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.ErrorIs(t, err, rlenv.ErrUnknownEpisode)

	// Duplicate Reset for an already-active RunID is rejected without resetting
	// the lab or overwriting active episode accounting/configuration.
	runID := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(runID, 5, 500))
	require.NoError(t, err)
	require.True(t, obs.OK)
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: "ok"}, nil
	}
	obs, err = h.env.Step(h.ctx, runID, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 1, obs.StepsUsed)
	budgetAfterStep := obs.BudgetLeft
	beforeDuplicate := h.resetter.count()
	duplicate := h.taskSpec(runID, 99, 99999)
	duplicate.Reset.Lab = "other-lab"
	duplicate.Goal = "overwrite goal"
	obs, err = h.env.Reset(h.ctx, duplicate)
	require.ErrorIs(t, err, rlenv.ErrInvalidTaskSpec)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "already active")
	require.Equal(t, beforeDuplicate, h.resetter.count())
	require.Equal(t, "lab-web", h.resetter.last().Lab)

	// Original episode state (steps/budget/done) remains intact.
	obs, err = h.env.Step(h.ctx, runID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.True(t, obs.Done)
	require.Equal(t, 2, obs.StepsUsed)
	require.Equal(t, budgetAfterStep, obs.BudgetLeft)
}

func TestEnvConcurrentResetSameRunClaimsOnce(t *testing.T) {
	h := newHarness(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h.resetter.fn = func(ctx context.Context, spec rlenv.ResetSpec) error {
		once.Do(func() { close(started) })
		<-release
		return nil
	}
	type resetResult struct {
		obs rlenv.Observation
		err error
	}
	runID := uuid.NewString()
	firstCh := make(chan resetResult, 1)
	go func() {
		obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 500))
		firstCh <- resetResult{obs: obs, err: err}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first Reset never reached the resetter")
	}

	// A concurrent Reset for the same RunID must lose the reservation before
	// calling the lab resetter, even with a different ResetSpec.
	secondSpec := h.taskSpec(runID, 9, 999)
	secondSpec.Reset.Lab = "other-lab"
	secondObs, err := h.env.Reset(h.ctx, secondSpec)
	require.ErrorIs(t, err, rlenv.ErrInvalidTaskSpec)
	require.False(t, secondObs.OK)
	require.Contains(t, secondObs.Error, "already active")
	require.Equal(t, 1, h.resetter.count(), "loser must not invoke the lab resetter")

	close(release)
	res := <-firstCh
	require.NoError(t, res.err)
	require.True(t, res.obs.OK)
	require.Equal(t, 1, h.resetter.count())
	require.Equal(t, "lab-web", h.resetter.last().Lab)

	// A failed Reset releases the reservation so a retry can proceed.
	failRun := uuid.NewString()
	h.resetter.fn = func(ctx context.Context, spec rlenv.ResetSpec) error {
		return errors.New("lab down")
	}
	obs, err := h.env.Reset(h.ctx, h.taskSpec(failRun, 5, 500))
	require.Error(t, err)
	require.False(t, obs.OK)
	h.resetter.fn = nil
	obs, err = h.env.Reset(h.ctx, h.taskSpec(failRun, 5, 500))
	require.NoError(t, err)
	require.True(t, obs.OK)
}

func TestEnvStepScopeEnforcementFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: "ok"}, nil
	}
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 10, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	// A fake runner that ignores ScopeRules must still not receive out-of-scope
	// tool targets because Env validates and pre-checks scope itself.
	obs, err = h.env.Step(h.ctx, runID, httpFetchAction("http://evil.test/"))
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "scope denied")
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 0, h.runner.count())

	obs, err = h.env.Step(h.ctx, runID, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Equal(t, 1, h.runner.count())
	require.Equal(t, 2, obs.StepsUsed)

	// Scope deleted between Reset and Step: Step fails closed without execute.
	require.NoError(t, h.st.DeleteScopeRule(h.ctx, "scope-1"))
	before := h.runner.count()
	obs, err = h.env.Step(h.ctx, runID, httpFetchAction("http://lab.test/"))
	require.Error(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "scope")
	require.Equal(t, before, h.runner.count())

	// Invalid scope rule added between Reset and Step: Step fails closed too.
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "bad-step-scope", EngagementID: h.engID, Type: domain.ScopeRuleType("bogus"),
		Value: "lab.test", CreatedAt: h.now,
	}))
	obs, err = h.env.Step(h.ctx, runID, httpFetchAction("http://lab.test/"))
	require.Error(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "scope")
	require.Equal(t, before, h.runner.count())
}

func TestEnvScopePrecheckDomainAndDC(t *testing.T) {
	h := newHarness(t)
	h.seedPolicy(`[
		{"id":"allow-kerbrute","tool":"kerbrute_enum","decision":"auto_allow"},
		{"id":"allow-bloodhound","tool":"bloodhound_collect","decision":"auto_allow"}
	]`)
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: "ok"}, nil
	}
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 20, 100000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	denied := []rlenv.Action{
		{Kind: rlenv.ActionKindTool, ToolName: "kerbrute_enum", Args: json.RawMessage(`{"action":"userenum","domain":"evil.test","wordlist_id":"users-small"}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "kerbrute_enum", Args: json.RawMessage(`{"action":"userenum","domain":"lab.test","dc":"evil.test","wordlist_id":"users-small"}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "kerbrute_enum", Args: json.RawMessage(`{"action":"userenum","domains":["lab.test","evil.test"],"wordlist_id":"users-small"}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "bloodhound_collect", Args: json.RawMessage(`{"domain":"evil.test","credential_ref":"cred-1"}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "bloodhound_collect", Args: json.RawMessage(`{"domain":"lab.test","dc":"dc01.evil.test","credential_ref":"cred-1"}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "bloodhound_collect", Args: json.RawMessage(`{"domain":"lab.test","dcs":["evil.test"],"credential_ref":"cred-1"}`)},
	}
	for _, action := range denied {
		obs, err = h.env.Step(h.ctx, runID, action)
		require.NoError(t, err)
		require.False(t, obs.OK, "expected scope denial for %s", action.Args)
		require.Contains(t, obs.Error, "scope denied")
		require.Equal(t, 0, h.runner.count(), "out-of-scope action must not reach runner")
	}

	allowed := []rlenv.Action{
		{Kind: rlenv.ActionKindTool, ToolName: "kerbrute_enum", Args: json.RawMessage(`{"action":"userenum","domain":"lab.test","wordlist_id":"users-small"}`)},
		{Kind: rlenv.ActionKindTool, ToolName: "bloodhound_collect", Args: json.RawMessage(`{"domain":"lab.test","credential_ref":"cred-1"}`)},
	}
	for i, action := range allowed {
		obs, err = h.env.Step(h.ctx, runID, action)
		require.NoError(t, err)
		require.True(t, obs.OK, "expected in-scope success for %s: %s", action.Args, obs.Error)
		require.Equal(t, i+1, h.runner.count())
	}

	// TargetHost extraction from domain/dc works with policy scope_constraint.
	h.seedPolicy(`[
		{"id":"allow-kerbrute-domain","tool":"kerbrute_enum","scope_constraint":"lab.test","decision":"auto_allow"},
		{"id":"allow-bloodhound-dc","tool":"bloodhound_collect","scope_constraint":"lab.test","decision":"auto_allow"}
	]`)
	policyRun := uuid.NewString()
	obs, err = h.env.Reset(h.ctx, h.taskSpec(policyRun, 10, 100000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, policyRun, allowed[0])
	require.NoError(t, err)
	require.True(t, obs.OK, "domain-derived TargetHost must satisfy scope_constraint: %s", obs.Error)
	obs, err = h.env.Step(h.ctx, policyRun, rlenv.Action{
		Kind:     rlenv.ActionKindTool,
		ToolName: "bloodhound_collect",
		Args:     json.RawMessage(`{"dc":"lab.test","credential_ref":"cred-1"}`),
	})
	require.NoError(t, err)
	require.True(t, obs.OK, "dc-derived TargetHost must satisfy scope_constraint: %s", obs.Error)
}

func TestEnvRedactionJSONQuotedAndHyphenatedArguments(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 10, 10000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	quotedSecrets := []string{
		"JsonApiKeySecret123",
		"JsonAccessKeySecret456",
		"JsonPrivateKeySecret789",
		"JsonClientSecret012",
		"JsonAuthToken345",
		"JsonHeaderKeySecret678",
	}
	jsonOutput := `{"api_key":"JsonApiKeySecret123","access_key":"JsonAccessKeySecret456","private_key":"JsonPrivateKeySecret789","client_secret":"JsonClientSecret012","auth_token":"JsonAuthToken345","x-api-key":"JsonHeaderKeySecret678"}`
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: jsonOutput}, nil
	}
	obs, err = h.env.Step(h.ctx, runID, httpFetchAction("http://lab.test/"))
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Contains(t, obs.Output, "[REDACTED]")
	require.True(t, json.Valid([]byte(obs.Output)), "quoted-key redaction must keep JSON valid: %s", obs.Output)
	for _, secret := range quotedSecrets {
		require.NotContains(t, obs.Output, secret)
	}

	headerSecretA := "HeaderApiKeyUnique123"
	headerSecretB := "HeaderAccessKeyUnique456"
	args := json.RawMessage(`{"url":"http://lab.test/","headers":{"X-API-Key":"` + headerSecretA + `","access-key":"` + headerSecretB + `"}}`)
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{
			Output: "echo headers " + headerSecretA + " " + headerSecretB,
		}, fmt.Errorf("runner failed with %s and %s", headerSecretA, headerSecretB)
	}
	obs, err = h.env.Step(h.ctx, runID, rlenv.Action{Kind: rlenv.ActionKindTool, ToolName: "http_fetch", Args: args})
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Contains(t, obs.Output, "[REDACTED]")
	require.Contains(t, obs.Error, "[REDACTED]")
	for _, secret := range []string{headerSecretA, headerSecretB} {
		require.NotContains(t, obs.Output, secret)
		require.NotContains(t, obs.Error, secret)
	}
}

func TestEnvInvalidToolActionDoesNotEchoArgumentValue(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	const rawActionValue = "RawActionSecretValue!"
	action := rlenv.Action{
		Kind:     rlenv.ActionKindTool,
		ToolName: "kerbrute_enum",
		Args:     json.RawMessage(`{"action":"` + rawActionValue + `","domain":"lab.test","wordlist_id":"users-small"}`),
	}
	obs, err = h.env.Step(h.ctx, runID, action)
	require.ErrorIs(t, err, rlenv.ErrInvalidAction)
	require.False(t, obs.OK)
	require.Contains(t, obs.Error, "invalid tool action")
	require.NotContains(t, obs.Error, rawActionValue)
	require.NotContains(t, err.Error(), rawActionValue)
	require.Contains(t, obs.Error, "[REDACTED]")
	require.Equal(t, 0, h.runner.count())
	require.Equal(t, 0, obs.StepsUsed)
}

func TestEnvInvalidToolActionRedactsEscapedAndShortValues(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	values := []string{
		`foo"bar\baz`,
		"bad\nline",
		"z",
		"q7",
	}
	for _, value := range values {
		args, err := json.Marshal(map[string]any{
			"action":      value,
			"domain":      "lab.test",
			"wordlist_id": "users-small",
		})
		require.NoError(t, err)
		obs, err = h.env.Step(h.ctx, runID, rlenv.Action{
			Kind:     rlenv.ActionKindTool,
			ToolName: "kerbrute_enum",
			Args:     json.RawMessage(args),
		})
		require.ErrorIs(t, err, rlenv.ErrInvalidAction)
		require.False(t, obs.OK)
		require.Contains(t, obs.Error, "invalid tool action")
		require.Contains(t, obs.Error, "[REDACTED]")
		require.NotContains(t, obs.Error, value)
		require.NotContains(t, err.Error(), value)
		quoted := strconv.Quote(value)
		require.NotContains(t, obs.Error, quoted)
		require.NotContains(t, err.Error(), quoted)
		if len(quoted) >= 2 {
			require.NotContains(t, obs.Error, quoted[1:len(quoted)-1])
		}
		require.Equal(t, 0, obs.StepsUsed)
		require.Equal(t, 0, h.runner.count())
	}
}

func TestEnvToolErrorBudgetChargesReturnedOutput(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{Output: "abc"}, errors.New(strings.Repeat("E", 400))
	}
	action := httpFetchAction("http://lab.test/")
	obs, err = h.env.Step(h.ctx, runID, action)
	require.NoError(t, err)
	require.False(t, obs.OK)
	require.Equal(t, "abc", obs.Output)
	require.NotEmpty(t, obs.Error)
	inputCost := (len(action.Args) + 3) / 4
	outputCost := (len(obs.Output) + 3) / 4
	if outputCost < 1 {
		outputCost = 1
	}
	require.Equal(t, 1000-inputCost-outputCost, obs.BudgetLeft, "error path must charge returned observation output, not raw error text")
}

func TestEnvReportActionGroundingReward(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)
	obs, err = h.env.Step(h.ctx, runID, rlenv.Action{
		Kind:           rlenv.ActionKindReport,
		ReportMarkdown: "# Grounded report\n\nReport body with no ungrounded claims.",
	})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.Contains(t, obs.Output, "report recorded")

	total, rewards, err := h.env.Reward(h.ctx, runID)
	require.NoError(t, err)
	require.NotEmpty(t, rewards)
	metrics := map[string]domain.TrajectoryReward{}
	for _, r := range rewards {
		metrics[r.Metric] = r
	}
	require.Contains(t, metrics, "grounding_ok")
	require.Greater(t, total, 0.0)
}

func TestEnvRunnerCanReenterAndOverlapsAcrossEpisodes(t *testing.T) {
	h := newHarness(t)
	runA := uuid.NewString()
	runB := uuid.NewString()
	for _, runID := range []string{runA, runB} {
		obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 3, 10000))
		require.NoError(t, err)
		require.True(t, obs.OK)
	}

	started := make(chan string, 2)
	release := make(chan struct{})
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		started <- req.RunID
		select {
		case <-release:
			return toolexec.ExecuteResult{Output: "ok " + req.RunID}, nil
		case <-ctx.Done():
			return toolexec.ExecuteResult{}, ctx.Err()
		}
	}
	type stepResult struct {
		obs rlenv.Observation
		err error
	}
	results := make(chan stepResult, 2)
	for _, runID := range []string{runA, runB} {
		go func(id string) {
			obs, err := h.env.Step(h.ctx, id, httpFetchAction("http://lab.test/"))
			results <- stepResult{obs: obs, err: err}
		}(runID)
	}
	seen := map[string]bool{}
	deadline := time.After(3 * time.Second)
	for len(seen) < 2 {
		select {
		case id := <-started:
			seen[id] = true
		case <-deadline:
			t.Fatalf("ToolRunner.Execute calls were serialized across episodes; started=%v", seen)
		}
	}
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case res := <-results:
			require.NoError(t, res.err)
			require.True(t, res.obs.OK)
		case <-time.After(3 * time.Second):
			t.Fatal("Step did not complete")
		}
	}
}

func TestEnvCloseAndResetDuringInFlightExecutionDoNotCorruptState(t *testing.T) {
	h := newHarness(t)
	runID := uuid.NewString()
	obs, err := h.env.Reset(h.ctx, h.taskSpec(runID, 5, 1000))
	require.NoError(t, err)
	require.True(t, obs.OK)

	started := make(chan struct{})
	release := make(chan struct{})
	h.runner.fn = func(call int, ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
		close(started)
		<-release
		return toolexec.ExecuteResult{Output: "late result"}, nil
	}
	type stepResult struct {
		obs rlenv.Observation
		err error
	}
	resultCh := make(chan stepResult, 1)
	go func() {
		obs, err := h.env.Step(h.ctx, runID, httpFetchAction("http://lab.test/"))
		resultCh <- stepResult{obs: obs, err: err}
	}()
	<-started
	h.env.Close(runID)

	// Reset the same RunID while the old execution is still in flight; it gets
	// a new episode epoch with fresh state.
	obs, err = h.env.Reset(h.ctx, h.taskSpec(runID, 2, 200))
	require.NoError(t, err)
	require.True(t, obs.OK)
	close(release)

	select {
	case res := <-resultCh:
		require.ErrorIs(t, res.err, rlenv.ErrUnknownEpisode)
		require.False(t, res.obs.OK)
		require.NotContains(t, res.obs.Output, "late result")
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight Step did not complete")
	}

	// New episode state was not mutated by the stale completion.
	obs, err = h.env.Step(h.ctx, runID, rlenv.Action{Kind: rlenv.ActionKindStop})
	require.NoError(t, err)
	require.True(t, obs.OK)
	require.True(t, obs.Done)
	require.Equal(t, 1, obs.StepsUsed)
	require.Equal(t, 200, obs.BudgetLeft)
}

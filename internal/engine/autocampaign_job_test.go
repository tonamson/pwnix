package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/autocampaign"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type fakeAutoRunner struct {
	creates []autocampaign.CampaignRequest
	runs    []string
	resumes []string
	pauses  []string
	stops   []string
	err     error
}

func (f *fakeAutoRunner) Create(_ context.Context, req autocampaign.CampaignRequest) (autocampaign.State, error) {
	f.creates = append(f.creates, req)
	if f.err != nil {
		return autocampaign.State{}, f.err
	}
	return autocampaign.State{CampaignID: req.CampaignID, EngagementID: req.EngagementID, Status: autocampaign.StatusPlanned}, nil
}

func (f *fakeAutoRunner) Run(_ context.Context, campaignID string) (autocampaign.State, error) {
	f.runs = append(f.runs, campaignID)
	if f.err != nil {
		return autocampaign.State{}, f.err
	}
	return autocampaign.State{CampaignID: campaignID, Status: autocampaign.StatusCompleted}, nil
}

func (f *fakeAutoRunner) Resume(_ context.Context, campaignID string) (autocampaign.State, error) {
	f.resumes = append(f.resumes, campaignID)
	if f.err != nil {
		return autocampaign.State{}, f.err
	}
	return autocampaign.State{CampaignID: campaignID, Status: autocampaign.StatusCompleted}, nil
}

func (f *fakeAutoRunner) Pause(_ context.Context, campaignID string) (autocampaign.State, error) {
	f.pauses = append(f.pauses, campaignID)
	if f.err != nil {
		return autocampaign.State{}, f.err
	}
	return autocampaign.State{CampaignID: campaignID, Status: autocampaign.StatusPaused}, nil
}

func (f *fakeAutoRunner) Stop(_ context.Context, campaignID, reason string) (autocampaign.State, error) {
	f.stops = append(f.stops, campaignID+":"+reason)
	if f.err != nil {
		return autocampaign.State{}, f.err
	}
	return autocampaign.State{CampaignID: campaignID, Status: autocampaign.StatusStopped}, nil
}

func autoJobTestProfileJSON(t *testing.T) json.RawMessage {
	t.Helper()
	profile := domain.AutonomousAPTProfile{
		Goal:                 "validate job payload",
		AllowedActionClasses: []string{domain.APTActionClassStealthEvasion},
		TargetIDs:            []string{"target-1"},
		Budgets: domain.CampaignBudget{
			MaxDurationSeconds: 600, MaxActions: 5, MaxTokens: 100, MaxBytes: 1024, MaxHosts: 1,
		},
		RetentionHours: 12,
		KillSwitch:     true,
	}
	raw, err := json.Marshal(profile)
	require.NoError(t, err)
	return raw
}

func TestAutoCampaignJobPayloadValidationFailClosed(t *testing.T) {
	profile := autoJobTestProfileJSON(t)
	confirmedAt := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC).Format(time.RFC3339)
	bad := []string{
		``,
		`{}`,
		`{"operation":"bogus"}`,
		`{"operation":"run"}`,
		`{"operation":"run","campaign_id":"c1","profile_json":` + string(profile) + `}`,
		`{"operation":"start","engagement_id":"e1","run_id":"r1","profile_json":` + string(profile) + `}`,
		`{"operation":"start","engagement_id":"e1","run_id":"r1","profile_json":` + string(profile) + `,"confirmed_by":"model","confirmed_at":"` + confirmedAt + `"}`,
		`{"operation":"start","engagement_id":"e1","run_id":"r1","profile_json":` + string(profile) + `,"confirmed_by":"operator","confirmed_at":"not-time"}`,
		`{"operation":"start","engagement_id":"e1","run_id":"r1","profile_json":{"bad":true},"confirmed_by":"operator","confirmed_at":"` + confirmedAt + `"}`,
		`{"operation":"stop","campaign_id":"c1","unknown":true}`,
		`{"operation":"stop","campaign_id":"c1"} trailing`,
		strings.Repeat("a", 65<<10),
	}
	for _, raw := range bad {
		_, err := decodeAutoCampaignJobPayload([]byte(raw))
		require.Error(t, err, raw)
	}

	h := newHarness(t)
	// Missing runner fails closed.
	_, err := h.eng.ExecuteAutoCampaignJob(h.ctx, AutoCampaignJobPayload{Operation: "run", CampaignID: "camp-1"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not configured")
	// Bad operation fails closed even with runner configured.
	h.eng.AutoCampaign = &fakeAutoRunner{}
	_, err = h.eng.ExecuteAutoCampaignJob(h.ctx, AutoCampaignJobPayload{Operation: "destroy", CampaignID: "camp-1"})
	require.Error(t, err)
	_, err = h.eng.EnqueueAutoCampaign(h.ctx, AutoCampaignJobPayload{Operation: "run"})
	require.Error(t, err)
}

func TestAutoCampaignJobWiringDispatchAllOperations(t *testing.T) {
	h := newHarness(t)
	profile := autoJobTestProfileJSON(t)
	confirmedAt := (*h.now).Format(time.RFC3339)
	runner := &fakeAutoRunner{}
	h.eng.AutoCampaign = runner

	startPayload := AutoCampaignJobPayload{
		Operation: "start", CampaignID: "camp-job-1", EngagementID: testEngagementID,
		RunID: "run-job-1", ProfileJSON: profile, ConfirmedBy: "operator", ConfirmedAt: confirmedAt,
	}
	id, err := h.eng.EnqueueAutoCampaign(h.ctx, startPayload)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	job := h.claimJob("test-worker")
	require.Equal(t, JobKindAutoCampaign, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))
	require.Len(t, runner.creates, 1)
	require.Equal(t, "camp-job-1", runner.creates[0].CampaignID)
	require.Equal(t, testEngagementID, runner.creates[0].EngagementID)
	require.Equal(t, "run-job-1", runner.creates[0].RunID)
	require.Equal(t, "operator", runner.creates[0].Confirmed.ConfirmedBy)
	require.Equal(t, []string{"camp-job-1"}, runner.runs)

	for _, tc := range []struct {
		payload AutoCampaignJobPayload
		check   func()
	}{
		{AutoCampaignJobPayload{Operation: "run", CampaignID: "camp-run"}, func() { require.Equal(t, []string{"camp-job-1", "camp-run"}, runner.runs) }},
		{AutoCampaignJobPayload{Operation: "resume", CampaignID: "camp-resume"}, func() { require.Equal(t, []string{"camp-resume"}, runner.resumes) }},
		{AutoCampaignJobPayload{Operation: "pause", CampaignID: "camp-pause"}, func() { require.Equal(t, []string{"camp-pause"}, runner.pauses) }},
		{AutoCampaignJobPayload{Operation: "stop", CampaignID: "camp-stop", Reason: "operator stop"}, func() {
			require.Equal(t, []string{"camp-stop:operator stop"}, runner.stops)
		}},
	} {
		_, err := h.eng.EnqueueAutoCampaign(h.ctx, tc.payload)
		require.NoError(t, err)
		job := h.claimJob("test-worker")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))
		tc.check()
	}

	// Dispatch strictly rejects unknown/trailing JSON and runner errors propagate.
	_, err = decodeAutoCampaignJobPayload([]byte(`{"operation":"run","campaign_id":"c1","extra":1}`))
	require.Error(t, err)
	runner.err = context.Canceled
	_, err = h.eng.ExecuteAutoCampaignJob(h.ctx, AutoCampaignJobPayload{Operation: "run", CampaignID: "camp-err"})
	require.ErrorIs(t, err, context.Canceled)
}

type jobTestExec struct {
	calls []string
}

func (f *jobTestExec) ExecuteAction(_ context.Context, req autocampaign.ActionRequest) (autocampaign.ActionResult, error) {
	f.calls = append(f.calls, req.CampaignID+":"+req.Candidate.ID)
	return autocampaign.ActionResult{Status: "completed", OutputHash: "out-" + req.Candidate.ID, ProgressMade: true}, nil
}

func TestAutoCampaignJobRealEngineStartCompletes(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-auto-job", EngagementID: testEngagementID, Goal: "auto campaign",
		Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: *h.now,
	}))
	planner, err := autocampaign.NewPlanner(autocampaign.StaticSource{Steps: []autocampaign.Candidate{{
		ID: "step-a", Kind: "action", ActionClass: domain.APTActionClassStealthEvasion,
		Tool: "stealth_action", TargetID: "target-1",
	}}})
	require.NoError(t, err)
	exec := &jobTestExec{}
	acEngine, err := autocampaign.NewEngine(h.st, planner, exec, nil, func() time.Time { return *h.now })
	require.NoError(t, err)
	h.eng.AutoCampaign = acEngine

	_, err = h.eng.EnqueueAutoCampaign(h.ctx, AutoCampaignJobPayload{
		Operation: "start", CampaignID: "camp-job-real", EngagementID: testEngagementID,
		RunID: "run-auto-job", ProfileJSON: autoJobTestProfileJSON(t),
		ConfirmedBy: "operator", ConfirmedAt: (*h.now).Format(time.RFC3339),
	})
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	row, err := h.st.GetAPTCampaign(h.ctx, "camp-job-real")
	require.NoError(t, err)
	require.Equal(t, autocampaign.StatusCompleted, row.Status)
	require.Equal(t, []string{"camp-job-real:step-a"}, exec.calls)
	events, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{RunID: "run-auto-job", Limit: 100})
	require.NoError(t, err)
	foundCompleted := false
	for _, ev := range events {
		if ev.Kind == "m12_campaign_completed" {
			foundCompleted = true
		}
	}
	require.True(t, foundCompleted)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

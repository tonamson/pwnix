package curator

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/intel"
	"rtresearch/internal/store"
)

func TestPipelineHonorsOperatorPauseAndResume(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-6001", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-6002", []string{srv.URL + "/writeup"})
	recB.Description = "Second distinct CVE description."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	calls := 0
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		calls++
		if calls == 1 {
			ok, err := env.st.PauseKBCurationRunIfRunning(ctx, req.RunID, "paused by operator")
			require.NoError(t, err)
			require.True(t, ok)
		}
		return gateway.CallResult{Text: validExtractionText()}, nil
	}

	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, run.Status)
	assert.Equal(t, "paused by operator", run.Error)
	assert.True(t, run.EndedAt.IsZero())
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.Ready)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6001")
	require.NoError(t, err)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6002")
	assert.ErrorIs(t, err, store.ErrNotFound)

	// Resume the paused run: remaining entry is processed and run completes.
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		return gateway.CallResult{Text: validExtractionText()}, nil
	}
	resumed, err := env.p.Run(ctx, run.ID, "")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, resumed.Status)
	require.Empty(t, resumed.Error)
	counters = parseCounters(t, resumed)
	assert.Equal(t, 2, counters.Processed)
	assert.Equal(t, 2, counters.Ready)
	entryB, err := env.st.GetKBEntry(ctx, "CVE-2026-6002")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, entryB.CVE.Status)
}

func TestPipelineHonorsOperatorStop(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-6101", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-6102", []string{srv.URL + "/writeup"})
	recB.Description = "Second distinct CVE description."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	calls := 0
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		calls++
		if calls == 1 {
			ok, err := env.st.StopKBCurationRunIfActive(ctx, req.RunID, "stopped by operator", env.clock.Now())
			require.NoError(t, err)
			require.True(t, ok)
		}
		return gateway.CallResult{Text: validExtractionText()}, nil
	}

	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusStopped, run.Status)
	assert.Equal(t, "stopped by operator", run.Error)
	assert.False(t, run.EndedAt.IsZero())
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Processed)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6101")
	require.NoError(t, err)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-6102")
	assert.ErrorIs(t, err, store.ErrNotFound)

	// Stop never clobbers a completed run; conditional helpers report false.
	ok, err := env.st.StopKBCurationRunIfActive(ctx, run.ID, "again", env.clock.Now())
	require.NoError(t, err)
	assert.False(t, ok)
	completed, err := env.st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		ID: "run-complete-control", Trigger: domain.KBCurationTriggerManual,
		Status: domain.KBCurationStatusCompleted, StartedAt: now,
	})
	require.NoError(t, err)
	ok, err = env.st.StopKBCurationRunIfActive(ctx, completed.ID, "again", env.clock.Now())
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = env.st.PauseKBCurationRunIfRunning(ctx, completed.ID, "again")
	require.NoError(t, err)
	assert.False(t, ok)
	stored, err := env.st.GetKBCurationRun(ctx, completed.ID)
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusCompleted, stored.Status)
}

func TestPipelinePausedBookkeepingPreservesOperatorPauseAndStopMetadata(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()

	_, err := env.st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		ID: "run-operator-pause-meta", Trigger: domain.KBCurationTriggerScheduled,
		Status: domain.KBCurationStatusPaused, Error: "paused by operator",
		StartedAt: now.Add(-time.Hour), CountersJSON: `{"processed":1}`, UsageJSON: `{"tokens":5}`, CursorJSON: "{}",
	})
	require.NoError(t, err)
	pausedRun, err := env.st.GetKBCurationRun(ctx, "run-operator-pause-meta")
	require.NoError(t, err)
	state := &pipelineRun{p: env.p, run: pausedRun, nowFn: env.p.now}
	state.counters = RunCounters{Processed: 2}
	state.usage = RunUsage{Tokens: 9}
	require.NoError(t, state.persist(ctx, domain.KBCurationStatusPaused, "curator paused", false))
	stored, err := env.st.GetKBCurationRun(ctx, "run-operator-pause-meta")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusPaused, stored.Status)
	assert.Equal(t, "paused by operator", stored.Error, "paused bookkeeping must preserve operator pause reason")
	assert.True(t, stored.EndedAt.IsZero())
	assert.Equal(t, domain.KBCurationTriggerScheduled, stored.Trigger)
	counters := parseCounters(t, *stored)
	assert.Equal(t, 2, counters.Processed, "progress must still be refreshed")
	assert.Contains(t, stored.UsageJSON, `"tokens":9`)

	stoppedAt := now.Add(-time.Minute)
	_, err = env.st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		ID: "run-operator-stop-meta", Trigger: domain.KBCurationTriggerManual,
		Status: domain.KBCurationStatusStopped, Error: "stopped by operator",
		StartedAt: now.Add(-time.Hour), EndedAt: stoppedAt,
		CountersJSON: `{"processed":1}`, UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)
	stoppedRun, err := env.st.GetKBCurationRun(ctx, "run-operator-stop-meta")
	require.NoError(t, err)
	state2 := &pipelineRun{p: env.p, run: stoppedRun, nowFn: env.p.now}
	state2.counters = RunCounters{Processed: 3}
	require.NoError(t, state2.persist(ctx, domain.KBCurationStatusPaused, "curator paused", false))
	stored, err = env.st.GetKBCurationRun(ctx, "run-operator-stop-meta")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusStopped, stored.Status)
	assert.Equal(t, "stopped by operator", stored.Error, "stopped metadata must not be clobbered")
	assert.True(t, stoppedAt.Equal(stored.EndedAt))
	assert.Equal(t, domain.KBCurationTriggerManual, stored.Trigger)
	counters = parseCounters(t, *stored)
	assert.Equal(t, 3, counters.Processed)
}

func TestPipelineResumeTerminalRunDoesNotRestart(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		t.Fatal("discovery must not run for a terminal run")
		return nil, 0, nil
	}
	cases := []struct {
		id     string
		status domain.KBCurationStatus
		errMsg string
	}{
		{"run-terminal-stopped", domain.KBCurationStatusStopped, "stopped by operator"},
		{"run-terminal-completed", domain.KBCurationStatusCompleted, ""},
		{"run-terminal-failed", domain.KBCurationStatusFailed, "fatal"},
	}
	for _, tc := range cases {
		ended := now.Add(-time.Minute)
		_, err := env.st.CreateKBCurationRun(ctx, domain.KBCurationRun{
			ID: tc.id, Trigger: domain.KBCurationTriggerManual, Status: tc.status,
			Error: tc.errMsg, StartedAt: now.Add(-time.Hour), EndedAt: ended,
			CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
		})
		require.NoError(t, err)
		got, err := env.p.Run(ctx, tc.id, "manual")
		require.NoError(t, err)
		assert.Equal(t, tc.status, got.Status, tc.id)
		assert.Equal(t, tc.errMsg, got.Error, tc.id)
		assert.Equal(t, ended, got.EndedAt, tc.id)
		stored, err := env.st.GetKBCurationRun(ctx, tc.id)
		require.NoError(t, err)
		assert.Equal(t, tc.status, stored.Status, tc.id)
		assert.Equal(t, tc.errMsg, stored.Error, tc.id)
		assert.Equal(t, ended, stored.EndedAt, tc.id)
	}
	assert.Zero(t, env.gateway.callCount())
}

func TestPipelineStopRacingResumeStartPreventsProcessing(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		t.Fatal("discovery must not run when stop wins the resume race")
		return nil, 0, nil
	}
	_, err := env.st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		ID: "run-resume-race", Trigger: domain.KBCurationTriggerManual,
		Status: domain.KBCurationStatusPaused, Error: "paused by operator",
		StartedAt:    now.Add(-time.Hour),
		CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
	})
	require.NoError(t, err)
	// Settings load happens after the atomic paused->running transition and
	// before the first running checkpoint; simulate an operator stop there.
	env.p.Settings = func(ctx context.Context) (*domain.CuratorSettings, error) {
		ok, serr := env.st.StopKBCurationRunIfActive(ctx, "run-resume-race", "stopped by operator", env.clock.Now())
		require.NoError(t, serr)
		require.True(t, ok)
		cp := env.settings
		return &cp, nil
	}
	got, err := env.p.Run(ctx, "run-resume-race", "manual")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusStopped, got.Status)
	assert.Equal(t, "stopped by operator", got.Error)
	assert.False(t, got.EndedAt.IsZero())
	stored, err := env.st.GetKBCurationRun(ctx, "run-resume-race")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusStopped, stored.Status)
	assert.Equal(t, "stopped by operator", stored.Error)
	assert.Equal(t, got.EndedAt, stored.EndedAt)
	assert.Zero(t, env.gateway.callCount())
	assert.Zero(t, env.adapter.callCount("SearchNVD"))
}

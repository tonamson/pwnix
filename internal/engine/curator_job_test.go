package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/curator"
	"rtresearch/internal/domain"
	"rtresearch/internal/queue"
)

func seedCurateRun(t *testing.T, st interface {
	CreateKBCurationRun(context.Context, domain.KBCurationRun) (*domain.KBCurationRun, error)
}, run domain.KBCurationRun) {
	t.Helper()
	_, err := st.CreateKBCurationRun(context.Background(), run)
	require.NoError(t, err)
}

type fakeCurateCall struct {
	RunID    string
	Trigger  string
	MaxItems int
	UsedOpts bool
}

type fakeCurateRunner struct {
	mu    sync.Mutex
	calls []fakeCurateCall
	run   domain.KBCurationRun
	err   error
	fn    func(ctx context.Context, runID, trigger string, maxItems int) (domain.KBCurationRun, error)
}

func (f *fakeCurateRunner) Run(ctx context.Context, runID, trigger string) (domain.KBCurationRun, error) {
	return f.RunWithOptions(ctx, runID, trigger, 0)
}

func (f *fakeCurateRunner) RunWithOptions(ctx context.Context, runID, trigger string, maxItems int) (domain.KBCurationRun, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCurateCall{RunID: runID, Trigger: trigger, MaxItems: maxItems, UsedOpts: true})
	fn := f.fn
	run := f.run
	err := f.err
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, runID, trigger, maxItems)
	}
	if run.ID == "" {
		run = domain.KBCurationRun{
			ID: "curate-run-fake", Trigger: domain.KBCurationTrigger(trigger),
			Status: domain.KBCurationStatusCompleted, CountersJSON: "{}", UsageJSON: "{}", CursorJSON: "{}",
			StartedAt: *hNowForCurateTest(),
		}
	}
	return run, err
}

func (f *fakeCurateRunner) snapshot() []fakeCurateCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeCurateCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func hNowForCurateTest() *time.Time {
	t := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	return &t
}

func seedCuratorSettings(t *testing.T, h *harness, mutate func(*domain.CuratorSettings)) {
	t.Helper()
	st := domain.CuratorSettings{
		Enabled:             true,
		IntervalMinutes:     60,
		InitialBackfillDays: 30,
		PendingRecheckDays:  30,
		MaxItemsPerRun:      100,
		TokenBudgetPerRun:   200000,
		ModelRoutingJSON:    "{}",
		EnabledSourcesJSON:  "[]",
	}
	if mutate != nil {
		mutate(&st)
	}
	require.NoError(t, h.st.UpsertCuratorSettings(h.ctx, st))
}

func curateEvents(t *testing.T, h *harness) []domain.Event {
	t.Helper()
	evs, err := h.st.ListEventsByKindAndActor(h.ctx, EventCVECurateRun, "curator")
	require.NoError(t, err)
	return evs
}

func decodeCurateEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &m))
	return m
}

func TestCVECurateJobDispatchAndEventSummary(t *testing.T) {
	h := newHarness(t)
	fake := &fakeCurateRunner{
		run: domain.KBCurationRun{
			ID:           "run-curate-1",
			Trigger:      domain.KBCurationTriggerManual,
			Status:       domain.KBCurationStatusCompleted,
			CountersJSON: `{"discovered":3,"processed":2,"ready":1,"pending":1,"warning_details":["raw warning text should not be in event"]}`,
			UsageJSON:    `{"tokens":123,"extraction_attempts":2}`,
			CursorJSON:   `{"nvd_published":{"watermark":"2026-12-18T00:00:00Z"}}`,
			Error:        "line one\nline two",
		},
	}
	h.eng.Curator = fake

	id, err := h.eng.EnqueueCVECurate(h.ctx, CVECurateJobPayload{Trigger: "manual", MaxItems: 7})
	require.NoError(t, err)
	require.NotEmpty(t, id)
	job := h.claimJob("worker-curate")
	require.Equal(t, id, job.ID)
	require.Equal(t, JobKindCVECurate, job.Kind)
	var payload CVECurateJobPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	assert.Equal(t, "manual", payload.Trigger)
	assert.Equal(t, 7, payload.MaxItems)

	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "worker-curate"))

	calls := fake.snapshot()
	require.Len(t, calls, 1)
	assert.Equal(t, "manual", calls[0].Trigger)
	assert.Equal(t, 7, calls[0].MaxItems)
	assert.Equal(t, "", calls[0].RunID)

	// LastRunAt is updated after a successful run.
	st, err := h.st.GetCuratorSettings(h.ctx)
	require.NoError(t, err)
	require.Equal(t, *h.now, st.LastRunAt)

	evs := curateEvents(t, h)
	require.Len(t, evs, 1)
	ev := decodeCurateEventPayload(t, evs[0])
	assert.Equal(t, "run-curate-1", ev["run_id"])
	assert.Equal(t, "completed", ev["status"])
	assert.Equal(t, "manual", ev["trigger"])
	assert.EqualValues(t, 123, ev["tokens"])
	assert.EqualValues(t, 2, ev["extraction_attempts"])
	counters, ok := ev["counters"].(map[string]any)
	require.True(t, ok)
	assert.EqualValues(t, 3, counters["discovered"])
	assert.EqualValues(t, 2, counters["processed"])
	assert.EqualValues(t, 1, counters["ready"])
	assert.EqualValues(t, 1, counters["pending"])
	assert.NotContains(t, evs[0].PayloadJSON, "raw warning text")
	assert.NotContains(t, evs[0].PayloadJSON, "\n")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestCVECuratePayloadValidationAndNilCurator(t *testing.T) {
	h := newHarness(t)
	fake := &fakeCurateRunner{}
	h.eng.Curator = fake

	badPayloads := []CVECurateJobPayload{
		{Trigger: ""},
		{Trigger: "nope"},
		{Trigger: "manual", MaxItems: -1},
		{Trigger: "manual", MaxItems: 501},
		{Trigger: "manual", RunID: "has space"},
		{Trigger: "manual", RunID: "tab\tid"},
		{Trigger: "manual", RunID: "ctrl\x01id"},
		{Trigger: "manual", RunID: "del\x7fid"},
		{Trigger: "manual", RunID: "c1\u0085id"},
		{Trigger: "manual", RunID: "sep\u2028id"},
		{Trigger: "manual", RunID: "nbsp\u00a0id"},
		{Trigger: "manual", RunID: strings.Repeat("a", 129)},
	}
	for _, p := range badPayloads {
		_, err := h.eng.EnqueueCVECurate(h.ctx, p)
		require.Error(t, err, "payload %+v should be rejected", p)
	}
	_, err := ValidateCVECuratePayload(CVECurateJobPayload{Trigger: "manual", MaxItems: -1})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "0 (unset)")
	require.Error(t, h.eng.ExecuteCVECurate(h.ctx, "", "bad-trigger"))
	require.Empty(t, fake.snapshot())

	// Strict job payload decoding rejects unknown fields, trailing JSON and
	// missing trigger.
	for _, raw := range []string{
		`{"trigger":"manual","bogus":true}`,
		`{"trigger":"manual"} trailing`,
		`{}`,
		`{"trigger":"manual","max_items":-3}`,
	} {
		h2 := newHarness(t)
		h2.eng.Curator = &fakeCurateRunner{}
		err := h2.eng.HandleJob(h2.ctx, queue.Job{ID: "j1", Kind: JobKindCVECurate, Payload: []byte(raw), LeaseOwner: "w"})
		require.Error(t, err, raw)
		require.Contains(t, err.Error(), "cve_curate job payload")
	}

	// Nil curator fails with a clear configuration error.
	h3 := newHarness(t)
	err = h3.eng.ExecuteCVECurate(h3.ctx, "", "manual")
	require.Error(t, err)
	require.Contains(t, err.Error(), "curator is not configured")

	// Known fields in a raw job payload are accepted.
	h4 := newHarness(t)
	fake4 := &fakeCurateRunner{}
	h4.eng.Curator = fake4
	require.NoError(t, h4.eng.HandleJob(h4.ctx, queue.Job{
		ID: "j4", Kind: JobKindCVECurate, LeaseOwner: "w",
		Payload: []byte(`{"trigger":"recheck","max_items":3,"run_id":""}`),
	}))
	require.Len(t, fake4.snapshot(), 1)
	assert.Equal(t, "recheck", fake4.snapshot()[0].Trigger)
	assert.Equal(t, 3, fake4.snapshot()[0].MaxItems)
}

func TestEnqueueCVECurateIdempotentAndAtomic(t *testing.T) {
	h := newHarness(t)
	seedCuratorSettings(t, h, nil)

	const workers = 16
	ids := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ids[i], errs[i] = h.eng.EnqueueCVECurate(h.ctx, CVECurateJobPayload{Trigger: "scheduled"})
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.NotEmpty(t, ids[i])
		require.Equal(t, ids[0], ids[i])
	}
	active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVECurate)
	require.NoError(t, err)
	require.Len(t, active, 1)

	// A different trigger does not duplicate while a cve_curate job is active.
	otherID, err := h.eng.EnqueueCVECurate(h.ctx, CVECurateJobPayload{Trigger: "manual"})
	require.NoError(t, err)
	require.Equal(t, ids[0], otherID)

	// Once leased the job is still active; once completed a new job is created.
	job := h.claimJob("w")
	require.Equal(t, ids[0], job.ID)
	leasedID, err := h.eng.EnqueueCVECurate(h.ctx, CVECurateJobPayload{Trigger: "recheck"})
	require.NoError(t, err)
	require.Equal(t, ids[0], leasedID)
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "w"))
	newID, err := h.eng.EnqueueCVECurate(h.ctx, CVECurateJobPayload{Trigger: "manual"})
	require.NoError(t, err)
	require.NotEqual(t, ids[0], newID)
}

func TestCVECurateJobOutcomesAndResumeTerminal(t *testing.T) {
	t.Run("paused nil error succeeds and updates last run", func(t *testing.T) {
		h := newHarness(t)
		seedCuratorSettings(t, h, nil)
		h.eng.Curator = &fakeCurateRunner{run: domain.KBCurationRun{
			ID: "r-paused", Trigger: domain.KBCurationTriggerScheduled,
			Status: domain.KBCurationStatusPaused, Error: "token budget exceeded",
			CountersJSON: `{"processed":1}`, UsageJSON: `{"tokens":50}`, CursorJSON: "{}",
		}}
		require.NoError(t, h.eng.ExecuteCVECurate(h.ctx, "", "scheduled"))
		st, err := h.st.GetCuratorSettings(h.ctx)
		require.NoError(t, err)
		require.Equal(t, *h.now, st.LastRunAt)
		evs := curateEvents(t, h)
		require.Len(t, evs, 1)
		ev := decodeCurateEventPayload(t, evs[0])
		assert.Equal(t, "paused", ev["status"])
		assert.Equal(t, "token budget exceeded", ev["error"])
	})

	t.Run("disabled is graceful job success", func(t *testing.T) {
		h := newHarness(t)
		seedCuratorSettings(t, h, nil)
		h.eng.Curator = &fakeCurateRunner{run: domain.KBCurationRun{
			ID: "r-disabled", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusStopped, Error: "curator disabled",
		}, err: curator.ErrCuratorDisabled}
		require.NoError(t, h.eng.ExecuteCVECurate(h.ctx, "", "manual"))
		st, err := h.st.GetCuratorSettings(h.ctx)
		require.NoError(t, err)
		require.True(t, st.LastRunAt.IsZero())
		evs := curateEvents(t, h)
		require.Len(t, evs, 1)
		ev := decodeCurateEventPayload(t, evs[0])
		assert.Equal(t, "stopped", ev["status"])
		assert.Equal(t, true, ev["disabled"])
	})

	t.Run("fatal error fails job and emits sanitized event", func(t *testing.T) {
		h := newHarness(t)
		seedCuratorSettings(t, h, nil)
		h.eng.Curator = &fakeCurateRunner{run: domain.KBCurationRun{
			ID: "r-failed", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusFailed, Error: "store exploded\nsecret-like-value",
		}, err: errors.New("store exploded\nsecret-like-value")}
		err := h.eng.ExecuteCVECurate(h.ctx, "", "manual")
		require.Error(t, err)
		require.Contains(t, err.Error(), "store exploded")
		require.NotContains(t, err.Error(), "\n")
		evs := curateEvents(t, h)
		require.Len(t, evs, 1)
		ev := decodeCurateEventPayload(t, evs[0])
		assert.Equal(t, "failed", ev["status"])
		assert.NotContains(t, ev["error"].(string), "\n")
		st, serr := h.st.GetCuratorSettings(h.ctx)
		require.NoError(t, serr)
		assert.Equal(t, *h.now, st.LastRunAt, "failed run attempts must still throttle the scheduler")
	})

	t.Run("context cancellation returns context error", func(t *testing.T) {
		h := newHarness(t)
		seedCuratorSettings(t, h, nil)
		h.eng.Curator = &fakeCurateRunner{run: domain.KBCurationRun{
			ID: "r-cancel", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusPaused, Error: "context canceled",
		}, err: context.Canceled}
		err := h.eng.ExecuteCVECurate(h.ctx, "", "manual")
		require.ErrorIs(t, err, context.Canceled)
		require.Len(t, curateEvents(t, h), 1)
	})

	t.Run("genuinely canceled context still persists run event", func(t *testing.T) {
		h := newHarness(t)
		seedCuratorSettings(t, h, nil)
		fake := &fakeCurateRunner{
			run: domain.KBCurationRun{
				ID: "r-cancel-real", Trigger: domain.KBCurationTriggerManual,
				Status: domain.KBCurationStatusPaused, Error: "context canceled",
				CountersJSON: `{"processed":1}`, UsageJSON: `{"tokens":11}`, CursorJSON: "{}",
			},
		}
		ctx, cancel := context.WithCancel(h.ctx)
		fake.fn = func(runCtx context.Context, runID, trigger string, maxItems int) (domain.KBCurationRun, error) {
			cancel()
			return fake.run, runCtx.Err()
		}
		h.eng.Curator = fake
		err := h.eng.ExecuteCVECurate(ctx, "", "manual")
		require.ErrorIs(t, err, context.Canceled)
		evs := curateEvents(t, h)
		require.Len(t, evs, 1)
		ev := decodeCurateEventPayload(t, evs[0])
		assert.Equal(t, "r-cancel-real", ev["run_id"])
		assert.Equal(t, "paused", ev["status"])
		st, serr := h.st.GetCuratorSettings(h.ctx)
		require.NoError(t, serr)
		assert.True(t, st.LastRunAt.IsZero(), "canceled run must not advance LastRunAt")
	})

	t.Run("stopped run resume job is skipped", func(t *testing.T) {
		h := newHarness(t)
		seedCuratorSettings(t, h, nil)
		fake := &fakeCurateRunner{}
		h.eng.Curator = fake
		seedCurateRun(t, h.st, domain.KBCurationRun{
			ID: "r-stopped", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusStopped, Error: "stopped by operator",
			StartedAt: *h.now,
		})
		require.NoError(t, h.eng.ExecuteCVECurate(h.ctx, "r-stopped", "manual"))
		require.Empty(t, fake.snapshot())
		evs := curateEvents(t, h)
		require.Len(t, evs, 1)
		ev := decodeCurateEventPayload(t, evs[0])
		assert.Equal(t, true, ev["skipped"])
		assert.Equal(t, "run_terminal", ev["reason"])

		// Paused run resumes through the same run id.
		seedCurateRun(t, h.st, domain.KBCurationRun{
			ID: "r-paused", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusPaused, StartedAt: *h.now,
		})
		fake.run = domain.KBCurationRun{
			ID: "r-paused", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusCompleted,
		}
		require.NoError(t, h.eng.ExecuteCVECurate(h.ctx, "r-paused", "manual"))
		calls := fake.snapshot()
		require.Len(t, calls, 1)
		assert.Equal(t, "r-paused", calls[0].RunID)
	})

	t.Run("active or paused run blocks a new run", func(t *testing.T) {
		h := newHarness(t)
		seedCuratorSettings(t, h, nil)
		fake := &fakeCurateRunner{}
		h.eng.Curator = fake
		seedCurateRun(t, h.st, domain.KBCurationRun{
			ID: "r-running", Trigger: domain.KBCurationTriggerScheduled,
			Status: domain.KBCurationStatusRunning, StartedAt: *h.now,
		})
		require.NoError(t, h.eng.ExecuteCVECurate(h.ctx, "", "scheduled"))
		require.Empty(t, fake.snapshot())
		ev := decodeCurateEventPayload(t, curateEvents(t, h)[0])
		assert.Equal(t, "active_run", ev["reason"])

		h2 := newHarness(t)
		seedCuratorSettings(t, h2, nil)
		fake2 := &fakeCurateRunner{}
		h2.eng.Curator = fake2
		seedCurateRun(t, h2.st, domain.KBCurationRun{
			ID: "r-paused2", Trigger: domain.KBCurationTriggerScheduled,
			Status: domain.KBCurationStatusPaused, StartedAt: *h2.now,
		})
		require.NoError(t, h2.eng.ExecuteCVECurate(h2.ctx, "", "scheduled"))
		require.Empty(t, fake2.snapshot())
		ev2 := decodeCurateEventPayload(t, curateEvents(t, h2)[0])
		assert.Equal(t, "paused_run", ev2["reason"])
	})
}

func finishActiveCurateJob(t *testing.T, h *harness) {
	t.Helper()
	job, err := h.q.Claim(h.ctx, "test-worker", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, JobKindCVECurate, job.Kind)
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "test-worker"))
}

func TestScheduleCuratorDueNotDueDisabledPausedActiveAndRecheck(t *testing.T) {
	h := newHarness(t)
	seedCuratorSettings(t, h, func(st *domain.CuratorSettings) {
		st.Enabled = false
	})
	n, err := h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Zero(t, n, "disabled curator never schedules")

	seedCuratorSettings(t, h, func(st *domain.CuratorSettings) {
		st.Paused = true
	})
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Zero(t, n, "paused curator never schedules")

	// Enabled and due (LastRunAt zero) -> one scheduled job.
	seedCuratorSettings(t, h, nil)
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVECurate)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	var payload CVECurateJobPayload
	require.NoError(t, json.Unmarshal(jobs[0].Payload, &payload))
	assert.Equal(t, "scheduled", payload.Trigger)

	// Idempotent while job is active; manual enqueue does not duplicate.
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Zero(t, n)
	manualID, err := h.eng.EnqueueCVECurate(h.ctx, CVECurateJobPayload{Trigger: "manual"})
	require.NoError(t, err)
	require.Equal(t, jobs[0].ID, manualID)

	// Not due within interval.
	finishActiveCurateJob(t, h)
	st, err := h.st.GetCuratorSettings(h.ctx)
	require.NoError(t, err)
	st.LastRunAt = *h.now
	require.NoError(t, h.st.UpsertCuratorSettings(h.ctx, *st))
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Zero(t, n)
	*h.now = h.now.Add(59 * time.Minute)
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Zero(t, n)
	*h.now = h.now.Add(1 * time.Minute)
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	finishActiveCurateJob(t, h)

	// Recheck due: scheduled not due (LastRunAt recent), pending entry old.
	st, err = h.st.GetCuratorSettings(h.ctx)
	require.NoError(t, err)
	st.LastRunAt = *h.now
	st.PendingRecheckDays = 7
	require.NoError(t, h.st.UpsertCuratorSettings(h.ctx, *st))
	old := h.now.Add(-8 * 24 * time.Hour)
	_, err = h.st.UpsertKBCVE(h.ctx, domain.KBCVE{
		CVEID: "CVE-2026-5001", Title: "Pending old", Summary: "old pending",
		Description: "old pending", Status: domain.KBStatusPending,
		LastCheckedAt: old, UpdatedAt: old, CreatedAt: old, ContentHash: "pending-old-hash",
	})
	require.NoError(t, err)
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	jobs, err = h.st.ListActiveJobsByKind(h.ctx, JobKindCVECurate)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	require.NoError(t, json.Unmarshal(jobs[0].Payload, &payload))
	assert.Equal(t, "recheck", payload.Trigger)
	finishActiveCurateJob(t, h)

	// Pending entry not due yet -> nothing scheduled.
	st, err = h.st.GetCuratorSettings(h.ctx)
	require.NoError(t, err)
	st.LastRunAt = *h.now
	require.NoError(t, h.st.UpsertCuratorSettings(h.ctx, *st))
	entry, err := h.st.GetKBCVE(h.ctx, "CVE-2026-5001")
	require.NoError(t, err)
	entry.LastCheckedAt = h.now.Add(-2 * 24 * time.Hour)
	_, err = h.st.UpsertKBCVE(h.ctx, *entry)
	require.NoError(t, err)
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Zero(t, n)

	// Active run blocks scheduling even when due.
	*h.now = h.now.Add(2 * time.Hour)
	seedCurateRun(t, h.st, domain.KBCurationRun{
		ID: "r-active-sched", Trigger: domain.KBCurationTriggerScheduled,
		Status: domain.KBCurationStatusRunning, StartedAt: *h.now,
	})
	n, err = h.eng.ScheduleCurator(h.ctx)
	require.NoError(t, err)
	require.Zero(t, n)
}

func TestRunCuratorSchedulerStopsOnCancel(t *testing.T) {
	h := newHarness(t)
	seedCuratorSettings(t, h, func(st *domain.CuratorSettings) {
		st.IntervalMinutes = 1
	})
	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.eng.RunCuratorScheduler(ctx, time.Millisecond, nil)
	}()
	select {
	case <-done:
		t.Fatal("scheduler returned before context cancellation")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop on context cancellation")
	}
	// Non-positive interval is disabled and returns immediately.
	h.eng.RunCuratorScheduler(context.Background(), 0, nil)
}

func TestScheduleCuratorSkipsWhenQueueMissing(t *testing.T) {
	h := newHarness(t)
	h.eng.Queue = nil
	_, err := h.eng.ScheduleCurator(h.ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "queue is not configured")
}

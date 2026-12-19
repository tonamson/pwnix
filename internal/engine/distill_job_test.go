package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/distill"
	"rtresearch/internal/domain"
	"rtresearch/internal/queue"
	"rtresearch/internal/store"
)

type fakeDistillCall struct {
	CVEID string
	Opts  distill.CompileOptions
}

type fakeDistiller struct {
	mu    sync.Mutex
	calls []fakeDistillCall
	fn    func(ctx context.Context, cveID string, opts distill.CompileOptions) (distill.CompileResult, error)
}

func (f *fakeDistiller) Compile(ctx context.Context, cveID string, opts distill.CompileOptions) (distill.CompileResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeDistillCall{CVEID: cveID, Opts: opts})
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveID, opts)
	}
	return distill.CompileResult{CVEID: cveID, Status: domain.DistillStatusReady, Version: 1}, nil
}

func (f *fakeDistiller) snapshot() []fakeDistillCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeDistillCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func seedDistillSettings(t *testing.T, h *harness, mutate func(*domain.DistillSettings)) {
	t.Helper()
	settings := domain.DefaultDistillSettings()
	settings.Enabled = true
	settings.ProviderProfileID = "profile-d1"
	settings.Model = "distill-model"
	settings.UpdatedAt = *h.now
	settings.UpdatedBy = "test"
	if mutate != nil {
		mutate(&settings)
	}
	require.NoError(t, h.st.UpsertDistillSettings(h.ctx, settings))
	if settings.Paused {
		require.NoError(t, h.st.SetDistillSettingsPaused(h.ctx, true, *h.now, "test"))
	}
}

func seedDistillCandidate(t *testing.T, h *harness, cveID string) {
	t.Helper()
	_, err := h.st.UpsertKBCVE(h.ctx, domain.KBCVE{
		CVEID:     cveID,
		Title:     "Candidate " + cveID,
		Status:    domain.KBStatusReady,
		UpdatedAt: *h.now,
	})
	require.NoError(t, err)
}

func seedDistillDocState(t *testing.T, h *harness, cveID string, status domain.DistillStatus, attempts int, updated time.Time) {
	t.Helper()
	require.NoError(t, h.st.UpdateDistillDocState(h.ctx, domain.DistillDoc{
		CVEID:     cveID,
		Status:    status,
		Attempts:  attempts,
		LastError: "prior failure",
		CreatedAt: *h.now,
	}))
	_, err := h.st.DB().ExecContext(h.ctx,
		`UPDATE cve_distill_docs SET updated_at=? WHERE cve_id=?`,
		updated.UTC().Format("2006-01-02T15:04:05.000000000Z"), cveID)
	require.NoError(t, err)
}

func seedDistillRun(t *testing.T, h *harness, id string, cves []string, tokensIn, tokensOut int64, docs int) {
	t.Helper()
	raw, err := json.Marshal(cves)
	require.NoError(t, err)
	require.NoError(t, h.st.CreateDistillRun(h.ctx, domain.DistillRun{
		ID: id, Trigger: domain.DistillTriggerBatch, Status: domain.DistillRunCompleted,
		RequestedBy: "test", Model: "distill-model", PromptVersion: domain.DistillPromptVersionV1,
		CVEIDsJSON: string(raw), DocsCompiled: docs, TokensInput: tokensIn, TokensOutput: tokensOut,
		CreatedAt: *h.now, StartedAt: *h.now, CompletedAt: *h.now,
	}))
}

func insertDistillUsage(t *testing.T, h *harness, runID string, in, out int) int64 {
	t.Helper()
	id, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: runID, AgentRole: agents.RoleDistiller, ProviderProfileID: "profile-d1",
		Model: "distill-model", InputTokens: in, OutputTokens: out, TotalTokens: in + out,
		CreatedAt: time.Now().UTC(),
	})
	require.NoError(t, err)
	return id
}

func distillEvents(t *testing.T, h *harness) []domain.Event {
	t.Helper()
	evs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEDistillRun, Limit: 100})
	require.NoError(t, err)
	return evs
}

func decodeDistillEvent(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func TestCVEDistillPayloadValidation(t *testing.T) {
	normalized, err := ValidateCVEDistillPayload(CVEDistillJobPayload{
		CVEID: "  cve-2025-1234 ", Trigger: " AUTO ", RunID: " drun_abc ", Force: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "CVE-2025-1234", normalized.CVEID)
	assert.Equal(t, "auto", normalized.Trigger)
	assert.Equal(t, "drun_abc", normalized.RunID)
	assert.True(t, normalized.Force)

	bad := []CVEDistillJobPayload{
		{CVEID: "", Trigger: "auto"},
		{CVEID: "CVE-25-1234", Trigger: "auto"},
		{CVEID: "CVE-2025-12", Trigger: "auto"},
		{CVEID: "CVE-2025-1234", Trigger: ""},
		{CVEID: "CVE-2025-1234", Trigger: "scheduled"},
		{CVEID: "CVE-2025-1234", Trigger: "auto", RunID: "has space"},
		{CVEID: "CVE-2025-1234", Trigger: "auto", RunID: "tab\tid"},
		{CVEID: "CVE-2025-1234", Trigger: "auto", RunID: "ctrl\x01id"},
		{CVEID: "CVE-2025-1234", Trigger: "auto", RunID: "nbsp\u00a0id"},
		{CVEID: "CVE-2025-1234", Trigger: "auto", RunID: strings.Repeat("a", distillMaxRunIDLen+1)},
	}
	for _, p := range bad {
		_, err := ValidateCVEDistillPayload(p)
		require.Error(t, err, "payload %+v should be rejected", p)
	}

	h := newHarness(t)
	fake := &fakeDistiller{}
	h.eng.Distiller = fake
	for _, raw := range []string{
		`{"cve_id":"CVE-2025-1234","trigger":"auto","bogus":true}`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto"} trailing`,
		`{"trigger":"auto"}`,
		`{"cve_id":"CVE-2025-1234","trigger":"scheduled"}`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto","force":"yes"}`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto","run_id":"has space"}`,
	} {
		h2 := newHarness(t)
		h2.eng.Distiller = fake
		err := h2.eng.HandleJob(h2.ctx, queue.Job{
			ID: "j1", Kind: JobKindCVEDistill, Payload: []byte(raw), LeaseOwner: "w",
		})
		require.Error(t, err, raw)
		require.Contains(t, err.Error(), "cve_distill job payload")
	}
	require.Empty(t, fake.snapshot())

	require.NoError(t, h.eng.HandleJob(h.ctx, queue.Job{
		ID: "j2", Kind: JobKindCVEDistill, LeaseOwner: "w",
		Payload: []byte(`{"cve_id":"cve-2025-9999","trigger":"manual","force":true}`),
	}))
	calls := fake.snapshot()
	require.Len(t, calls, 1)
	assert.Equal(t, "CVE-2025-9999", calls[0].CVEID)
	assert.Equal(t, domain.DistillTriggerManual, calls[0].Opts.Trigger)
	assert.True(t, calls[0].Opts.Force)
}

func TestEnqueueDistillIdempotentAndBatch(t *testing.T) {
	t.Run("same cve and run is idempotent", func(t *testing.T) {
		h := newHarness(t)
		id, created, err := h.eng.EnqueueDistill(h.ctx, "cve-2025-1001", "manual", "drun_a", true)
		require.NoError(t, err)
		require.True(t, created)
		again, created, err := h.eng.EnqueueDistill(h.ctx, "CVE-2025-1001", "manual", "drun_a", false)
		require.NoError(t, err)
		require.False(t, created)
		require.Equal(t, id, again)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 1)

		// A different run for the same CVE is separate work.
		other, created, err := h.eng.EnqueueDistill(h.ctx, "CVE-2025-1001", "batch", "drun_b", false)
		require.NoError(t, err)
		require.True(t, created)
		require.NotEqual(t, id, other)
		active, err = h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 2)

		var payload CVEDistillJobPayload
		var forced *CVEDistillJobPayload
		for _, job := range active {
			var candidate CVEDistillJobPayload
			require.NoError(t, json.Unmarshal(job.Payload, &candidate))
			if candidate.RunID == "drun_a" {
				candidateCopy := candidate
				forced = &candidateCopy
			}
		}
		require.NotNil(t, forced)
		payload = *forced
		assert.Equal(t, "CVE-2025-1001", payload.CVEID)
		assert.True(t, payload.Force)
		require.Error(t, func() error {
			_, _, err := h.eng.EnqueueDistill(h.ctx, "CVE-2025-1", "auto", "", false)
			return err
		}())
	})

	t.Run("concurrent same pair enqueues once", func(t *testing.T) {
		h := newHarness(t)
		const workers = 12
		ids := make([]string, workers)
		created := make([]bool, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				ids[i], created[i], errs[i] = h.eng.EnqueueDistill(h.ctx, "CVE-2025-1002", "auto", "drun_c", false)
			}(i)
		}
		close(start)
		wg.Wait()
		createdCount := 0
		for i := range ids {
			require.NoError(t, errs[i])
			require.Equal(t, ids[0], ids[i])
			if created[i] {
				createdCount++
			}
		}
		require.Equal(t, 1, createdCount)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 1)
	})

	t.Run("batch dedupes creates run and caps at 50", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, nil)
		runID, enqueued, skipped, err := h.eng.EnqueueDistillBatch(h.ctx,
			[]string{"cve-2025-2001", "CVE-2025-2001", "CVE-2025-2002", "CVE-2025-2003"},
			"batch", 2, true)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(runID, "drun_"))
		require.Equal(t, 2, enqueued)
		require.Equal(t, 2, skipped)
		run, err := h.st.GetDistillRun(h.ctx, runID)
		require.NoError(t, err)
		assert.Equal(t, domain.DistillRunQueued, run.Status)
		assert.Equal(t, domain.DistillTriggerBatch, run.Trigger)
		assert.Equal(t, 0, run.DocsCompiled)
		assert.JSONEq(t, `["CVE-2025-2001","CVE-2025-2002"]`, run.CVEIDsJSON)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 2)
		for _, job := range active {
			var p CVEDistillJobPayload
			require.NoError(t, json.Unmarshal(job.Payload, &p))
			assert.Equal(t, runID, p.RunID)
			assert.True(t, p.Force)
		}

		h2 := newHarness(t)
		seedDistillSettings(t, h2, nil)
		ids := make([]string, 60)
		for i := range ids {
			ids[i] = fmt.Sprintf("CVE-2025-%04d", 3000+i)
		}
		_, enqueued, skipped, err = h2.eng.EnqueueDistillBatch(h2.ctx, ids, "batch", 100, false)
		require.NoError(t, err)
		require.Equal(t, 50, enqueued)
		require.Equal(t, 10, skipped)
		active, err = h2.st.ListActiveJobsByKind(h2.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 50)

		require.Error(t, func() error {
			_, _, _, err := h2.eng.EnqueueDistillBatch(h2.ctx, []string{"CVE-2025-9999"}, "scheduled", 2, false)
			return err
		}())
		require.Error(t, func() error {
			_, _, _, err := h2.eng.EnqueueDistillBatch(h2.ctx, nil, "batch", 2, false)
			return err
		}())
	})
}

func TestExecuteDistillJobUpdatesRunAndDoc(t *testing.T) {
	t.Run("counters events and partial finalization", func(t *testing.T) {
		h := newHarness(t)
		fake := &fakeDistiller{}
		usageID := int64(0)
		fake.fn = func(ctx context.Context, cveID string, opts distill.CompileOptions) (distill.CompileResult, error) {
			if cveID == "CVE-2025-5001" {
				usageID = insertDistillUsage(t, h, "drun_job1", 30, 12)
				return distill.CompileResult{
					CVEID: cveID, DocID: "kdoc_1", Status: domain.DistillStatusReady,
					Version: 2, UsageRecordIDs: []int64{usageID},
				}, nil
			}
			return distill.CompileResult{
				CVEID: cveID, DocID: "kdoc_1", Status: domain.DistillStatusReady,
				Version: 2, Skipped: true, Reason: "cache_hit",
			}, nil
		}
		h.eng.Distiller = fake
		require.NoError(t, h.st.CreateDistillRun(h.ctx, domain.DistillRun{
			ID: "drun_job1", Trigger: domain.DistillTriggerBatch, Status: domain.DistillRunQueued,
			CVEIDsJSON: `["CVE-2025-5001","CVE-2025-5002"]`, CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
		require.NoError(t, h.eng.HandleJob(h.ctx, queue.Job{
			ID: "job-1", Kind: JobKindCVEDistill, LeaseOwner: "w",
			Payload: []byte(`{"cve_id":"CVE-2025-5001","trigger":"batch","run_id":"drun_job1"}`),
		}))
		run, err := h.st.GetDistillRun(h.ctx, "drun_job1")
		require.NoError(t, err)
		assert.Equal(t, domain.DistillRunRunning, run.Status)
		assert.Equal(t, 1, run.DocsCompiled)
		assert.EqualValues(t, 30, run.TokensInput)
		assert.EqualValues(t, 12, run.TokensOutput)
		assert.False(t, run.StartedAt.IsZero())

		require.NoError(t, h.eng.HandleJob(h.ctx, queue.Job{
			ID: "job-2", Kind: JobKindCVEDistill, LeaseOwner: "w",
			Payload: []byte(`{"cve_id":"CVE-2025-5002","trigger":"batch","run_id":"drun_job1"}`),
		}))
		run, err = h.st.GetDistillRun(h.ctx, "drun_job1")
		require.NoError(t, err)
		assert.Equal(t, domain.DistillRunCompleted, run.Status)
		assert.Equal(t, 1, run.DocsCompiled)
		assert.Equal(t, 1, run.DocsSkipped)
		assert.False(t, run.CompletedAt.IsZero())

		evs := distillEvents(t, h)
		require.Len(t, evs, 2)
		first := decodeDistillEvent(t, evs[0])
		assert.Equal(t, "CVE-2025-5001", first["cve_id"])
		assert.Equal(t, "ready", first["status"])
		assert.Equal(t, false, first["skipped"])
		assert.EqualValues(t, 2, first["version"])
		assert.EqualValues(t, 1, first["usage_records"])
		assert.EqualValues(t, 30, first["tokens_input"])
		assert.EqualValues(t, 12, first["tokens_output"])
		second := decodeDistillEvent(t, evs[1])
		assert.Equal(t, true, second["skipped"])
		assert.Equal(t, "cache_hit", second["reason"])
		assert.NotContains(t, evs[0].PayloadJSON, "http")
		assert.NotContains(t, evs[0].PayloadJSON, "\n")
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("missing run row is created and completed", func(t *testing.T) {
		h := newHarness(t)
		h.eng.Distiller = &fakeDistiller{}
		require.NoError(t, h.eng.HandleJob(h.ctx, queue.Job{
			ID: "job-3", Kind: JobKindCVEDistill, LeaseOwner: "w",
			Payload: []byte(`{"cve_id":"CVE-2025-5100","trigger":"manual","run_id":"drun_missing"}`),
		}))
		run, err := h.st.GetDistillRun(h.ctx, "drun_missing")
		require.NoError(t, err)
		assert.Equal(t, domain.DistillRunCompleted, run.Status)
		assert.Equal(t, 1, run.DocsCompiled)
		assert.JSONEq(t, `["CVE-2025-5100"]`, run.CVEIDsJSON)
	})

	t.Run("failed compile records failed run and backoff state without leaking", func(t *testing.T) {
		h := newHarness(t)
		seedDistillCandidate(t, h, "CVE-2025-5201")
		h.eng.Distiller = &fakeDistiller{fn: func(ctx context.Context, cveID string, opts distill.CompileOptions) (distill.CompileResult, error) {
			return distill.CompileResult{CVEID: cveID, Status: domain.DistillStatusFailed}, errors.New("provider failed\napi_key=sk-live-CONTENT_SECRET")
		}}
		require.NoError(t, h.st.CreateDistillRun(h.ctx, domain.DistillRun{
			ID: "drun_fail", Trigger: domain.DistillTriggerManual, Status: domain.DistillRunQueued,
			CVEIDsJSON: `["CVE-2025-5201"]`, CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
		err := h.eng.HandleJob(h.ctx, queue.Job{
			ID: "job-4", Kind: JobKindCVEDistill, LeaseOwner: "w",
			Payload: []byte(`{"cve_id":"CVE-2025-5201","trigger":"manual","run_id":"drun_fail"}`),
		})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "\n")
		require.NotContains(t, err.Error(), "CONTENT_SECRET")
		run, gerr := h.st.GetDistillRun(h.ctx, "drun_fail")
		require.NoError(t, gerr)
		assert.Equal(t, domain.DistillRunFailed, run.Status)
		assert.Equal(t, 1, run.DocsFailed)
		assert.NotContains(t, run.Error, "\n")
		doc, derr := h.st.GetDistillDocByCVE(h.ctx, "CVE-2025-5201")
		require.NoError(t, derr)
		assert.Equal(t, domain.DistillStatusFailed, doc.Status)
		assert.Equal(t, 1, doc.Attempts)
		assert.Equal(t, "drun_fail", doc.LastRunID)
		ev := decodeDistillEvent(t, distillEvents(t, h)[0])
		assert.Equal(t, "failed", ev["status"])
		assert.NotContains(t, ev["error"].(string), "CONTENT_SECRET")
		assert.NotContains(t, ev["error"].(string), "\n")
	})

	t.Run("distiller-recorded failure is not double counted", func(t *testing.T) {
		h := newHarness(t)
		seedDistillCandidate(t, h, "CVE-2025-5251")
		h.eng.Distiller = &fakeDistiller{fn: func(ctx context.Context, cveID string, opts distill.CompileOptions) (distill.CompileResult, error) {
			require.NoError(t, h.st.UpdateDistillDocState(ctx, domain.DistillDoc{
				CVEID: cveID, Status: domain.DistillStatusFailed, Attempts: 1,
				LastError: "provider failed", LastRunID: opts.RunID,
			}))
			return distill.CompileResult{CVEID: cveID, Status: domain.DistillStatusFailed}, errors.New("provider failed")
		}}
		err := h.eng.HandleJob(h.ctx, queue.Job{
			ID: "job-5b", Kind: JobKindCVEDistill, LeaseOwner: "w",
			Payload: []byte(`{"cve_id":"CVE-2025-5251","trigger":"manual","run_id":"drun_service"}`),
		})
		require.Error(t, err)
		doc, derr := h.st.GetDistillDocByCVE(h.ctx, "CVE-2025-5251")
		require.NoError(t, derr)
		assert.Equal(t, 1, doc.Attempts, "service-recorded failure must not be incremented twice")
	})

	t.Run("visible doc is preserved on failure", func(t *testing.T) {
		h := newHarness(t)
		seedDistillCandidate(t, h, "CVE-2025-5301")
		h.eng.Distiller = &fakeDistiller{fn: func(ctx context.Context, cveID string, opts distill.CompileOptions) (distill.CompileResult, error) {
			return distill.CompileResult{CVEID: cveID, Status: domain.DistillStatusFailed}, errors.New("boom")
		}}
		seedDistillDocState(t, h, "CVE-2025-5301", domain.DistillStatusStale, 2, time.Now().UTC())
		err := h.eng.HandleJob(h.ctx, queue.Job{
			ID: "job-5", Kind: JobKindCVEDistill, LeaseOwner: "w",
			Payload: []byte(`{"cve_id":"CVE-2025-5301","trigger":"auto"}`),
		})
		require.Error(t, err)
		doc, derr := h.st.GetDistillDocByCVE(h.ctx, "CVE-2025-5301")
		require.NoError(t, derr)
		assert.Equal(t, domain.DistillStatusStale, doc.Status)
		assert.Equal(t, 2, doc.Attempts)
	})

	t.Run("nil distiller fails without fake success", func(t *testing.T) {
		h := newHarness(t)
		err := h.eng.HandleJob(h.ctx, queue.Job{
			ID: "job-6", Kind: JobKindCVEDistill, LeaseOwner: "w",
			Payload: []byte(`{"cve_id":"CVE-2025-5401","trigger":"manual"}`),
		})
		require.ErrorIs(t, err, distill.ErrDistillerUnavailable)
		ev := decodeDistillEvent(t, distillEvents(t, h)[0])
		assert.Equal(t, "failed", ev["status"])
	})
}

func TestScheduleDistillRespectsSettingsBacklogAndBackoff(t *testing.T) {
	t.Run("disabled paused and nil distiller", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, func(s *domain.DistillSettings) { s.Enabled = false })
		seedDistillCandidate(t, h, "CVE-2025-6001")
		h.eng.Distiller = &fakeDistiller{}
		n, err := h.eng.ScheduleDistill(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n)

		h2 := newHarness(t)
		seedDistillSettings(t, h2, func(s *domain.DistillSettings) { s.Paused = true })
		seedDistillCandidate(t, h2, "CVE-2025-6001")
		h2.eng.Distiller = &fakeDistiller{}
		n, err = h2.eng.ScheduleDistill(h2.ctx)
		require.NoError(t, err)
		require.Zero(t, n)

		h3 := newHarness(t)
		seedDistillSettings(t, h3, nil)
		seedDistillCandidate(t, h3, "CVE-2025-6001")
		n, err = h3.eng.ScheduleDistill(h3.ctx)
		require.NoError(t, err)
		require.Zero(t, n, "nil distiller disables auto scheduling")
	})

	t.Run("batch size and active job skip", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, func(s *domain.DistillSettings) { s.BatchSize = 2 })
		h.eng.Distiller = &fakeDistiller{}
		for _, cve := range []string{"CVE-2025-6101", "CVE-2025-6102", "CVE-2025-6103"} {
			seedDistillCandidate(t, h, cve)
		}
		_, _, err := h.eng.EnqueueDistill(h.ctx, "CVE-2025-6101", "auto", "", false)
		require.NoError(t, err)
		n, err := h.eng.ScheduleDistill(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 2, n)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 3)
		for _, job := range active {
			var p CVEDistillJobPayload
			require.NoError(t, json.Unmarshal(job.Payload, &p))
			assert.Equal(t, "auto", p.Trigger)
			assert.False(t, p.Force)
			assert.Empty(t, p.RunID)
		}
		n, err = h.eng.ScheduleDistill(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n, "all candidates already active")
	})

	t.Run("max backlog", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, func(s *domain.DistillSettings) { s.MaxBacklog = 2 })
		h.eng.Distiller = &fakeDistiller{}
		seedDistillCandidate(t, h, "CVE-2025-6201")
		_, _, err := h.eng.EnqueueDistill(h.ctx, "CVE-2025-6298", "auto", "", false)
		require.NoError(t, err)
		_, _, err = h.eng.EnqueueDistill(h.ctx, "CVE-2025-6299", "auto", "", false)
		require.NoError(t, err)
		n, err := h.eng.ScheduleDistill(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n)
	})

	t.Run("backoff and max attempts", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, nil)
		h.eng.Distiller = &fakeDistiller{}
		seedDistillCandidate(t, h, "CVE-2025-6301")
		seedDistillCandidate(t, h, "CVE-2025-6302")
		seedDistillCandidate(t, h, "CVE-2025-6303")
		seedDistillDocState(t, h, "CVE-2025-6301", domain.DistillStatusFailed, 1, time.Now().UTC())
		seedDistillDocState(t, h, "CVE-2025-6302", domain.DistillStatusFailed, 1, time.Now().UTC().Add(-16*time.Minute))
		seedDistillDocState(t, h, "CVE-2025-6303", domain.DistillStatusFailed, 3, time.Now().UTC().Add(-24*time.Hour))
		n, err := h.eng.ScheduleDistill(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 1)
		var p CVEDistillJobPayload
		require.NoError(t, json.Unmarshal(active[0].Payload, &p))
		assert.Equal(t, "CVE-2025-6302", p.CVEID)
	})

	t.Run("token budget uses recent average per doc", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, func(s *domain.DistillSettings) { s.TokenBudgetPerRun = 100 })
		h.eng.Distiller = &fakeDistiller{}
		seedDistillCandidate(t, h, "CVE-2025-6401")
		seedDistillCandidate(t, h, "CVE-2025-6402")
		seedDistillRun(t, h, "drun_prev", []string{"CVE-2025-6099"}, 30, 10, 1)
		insertDistillUsage(t, h, "drun_prev", 25, 15)
		require.NoError(t, h.st.UpdateDistillSettingsLastRun(h.ctx, time.Now().UTC().Add(-time.Hour)))
		n, err := h.eng.ScheduleDistill(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n, "second job would exceed the remaining token budget")
	})

	t.Run("zero token budget is unlimited", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, nil)
		h.eng.Distiller = &fakeDistiller{}
		for _, cve := range []string{"CVE-2025-6501", "CVE-2025-6502"} {
			seedDistillCandidate(t, h, cve)
		}
		n, err := h.eng.ScheduleDistill(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 2, n)
	})
}

func TestCurateCompletionTriggersDistillSchedule(t *testing.T) {
	curateCompleted := func(t *testing.T, h *harness) {
		t.Helper()
		seedCuratorSettings(t, h, nil)
		h.eng.Curator = &fakeCurateRunner{run: domain.KBCurationRun{
			ID: "r-distill-hook", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusCompleted,
		}}
		require.NoError(t, h.eng.ExecuteCVECurate(h.ctx, "", "manual"))
	}

	t.Run("enabled distiller schedules after success", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, nil)
		h.eng.Distiller = &fakeDistiller{}
		seedDistillCandidate(t, h, "CVE-2025-7001")
		curateCompleted(t, h)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Len(t, active, 1)
		var p CVEDistillJobPayload
		require.NoError(t, json.Unmarshal(active[0].Payload, &p))
		assert.Equal(t, "CVE-2025-7001", p.CVEID)
		assert.Equal(t, "auto", p.Trigger)
	})

	t.Run("disabled distiller does not schedule", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, func(s *domain.DistillSettings) { s.Enabled = false })
		h.eng.Distiller = &fakeDistiller{}
		seedDistillCandidate(t, h, "CVE-2025-7002")
		curateCompleted(t, h)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Empty(t, active)
	})

	t.Run("nil distiller never fails curation", func(t *testing.T) {
		h := newHarness(t)
		seedDistillSettings(t, h, nil)
		seedDistillCandidate(t, h, "CVE-2025-7003")
		curateCompleted(t, h)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEDistill)
		require.NoError(t, err)
		require.Empty(t, active)
	})
}

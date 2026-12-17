package engine

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/queue"
	"rtresearch/internal/store"
)

type fakeWatchIntel struct {
	mu    sync.Mutex
	calls []intel.FreshRequest
	fn    func(ctx context.Context, req intel.FreshRequest, index int) (intel.FreshResult, error)
}

func (f *fakeWatchIntel) CVEFresh(ctx context.Context, req intel.FreshRequest) (intel.FreshResult, error) {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, idx)
	}
	return intel.FreshResult{SourcesQueried: []string{}}, nil
}

func (f *fakeWatchIntel) snapshot() []intel.FreshRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]intel.FreshRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

func seedWatchEngagement(t *testing.T, h *harness, enabled bool) {
	t.Helper()
	h.seedEngagement()
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:          testEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{},
		CVEWatchEnabled:       enabled,
		UpdatedAt:             *h.now,
	}))
}

func seedWatchRun(t *testing.T, h *harness, runID string) {
	t.Helper()
	now := *h.now
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID:               runID,
		EngagementID:     testEngagementID,
		Goal:             "recon",
		Origin:           domain.OriginAPI,
		Status:           domain.RunCompleted,
		ModelRoutingJSON: "{}",
		CreatedAt:        now,
		StartedAt:        now,
		EndedAt:          now,
	}))
}

func seedWatchCaseItem(t *testing.T, h *harness, id, runID, content string, createdAt time.Time) {
	t.Helper()
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID:               id,
		RunID:            runID,
		Kind:             domain.CaseObservation,
		Trust:            domain.CaseTrustDerived,
		Status:           domain.CaseStatusOpen,
		Title:            "recon observation",
		ContentJSON:      content,
		ProvenanceAgent:  "recon",
		ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]",
		CreatedAt:        createdAt,
		UpdatedAt:        createdAt,
	}))
}

func watchEventsByKind(t *testing.T, h *harness, kind string) []domain.Event {
	t.Helper()
	evs, err := h.st.ListEventsByKindAndActor(h.ctx, kind, testEngagementID)
	require.NoError(t, err)
	return evs
}

func parseWatchEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &out))
	return out
}

func makeFreshCandidate(cveID, confidence, reason, severity string, score float64, matched []string) intel.FreshCandidate {
	return intel.FreshCandidate{
		CVE: intel.CVERecord{
			CVEID:       cveID,
			ID:          cveID,
			Description: "description for " + cveID,
			CVSSScore:   score,
			Severity:    severity,
			Source:      "nvd",
			LicenseNote: "NVD public domain",
		},
		CVEID:       cveID,
		Status:      intel.CandidateStatus,
		Confidence:  confidence,
		MatchReason: reason,
		MatchedTech: matched,
		Sources:     []string{"nvd"},
		Citations: []intel.Citation{{
			Source:      "nvd",
			URL:         "https://nvd.nist.gov/vuln/detail/" + cveID,
			RefID:       cveID,
			LicenseNote: "NVD public domain",
		}},
	}
}

func TestCVEWatchCreatesDedupedMatchesAndNotifies(t *testing.T) {
	h := newHarness(t)
	seedWatchEngagement(t, h, true)
	seedWatchRun(t, h, "run-watch-1")
	seedWatchCaseItem(t, h, "case-tech-1", "run-watch-1",
		`{"technologies":[{"name":"Apache HTTP Server","vendor":"Apache","version":"2.4.49"}]}`, *h.now)

	fake := &fakeWatchIntel{
		fn: func(ctx context.Context, req intel.FreshRequest, _ int) (intel.FreshResult, error) {
			return intel.FreshResult{
				Total:          2,
				Since:          "2026-12-10T12:00:00Z",
				SourcesQueried: []string{"nvd", "kev"},
				Warnings:       []string{"nvd partial"},
				Candidates: []intel.FreshCandidate{
					makeFreshCandidate("CVE-2021-41773", intel.ConfidenceHigh, "version 2.4.49 matches affected range", "CRITICAL", 9.8, []string{"Apache HTTP Server"}),
					makeFreshCandidate("CVE-2022-0001", intel.ConfidenceMedium, "product match", "HIGH", 7.5, []string{"Apache HTTP Server"}),
				},
			}, nil
		},
	}
	h.eng.WatchIntel = fake

	var hookCalls int
	var hookEngagement string
	var hookMatches []WatchMatch
	h.eng.NotifyCVEWatch = func(ctx context.Context, engagementID string, matches []WatchMatch) error {
		hookCalls++
		hookEngagement = engagementID
		hookMatches = append(hookMatches, matches...)
		return nil
	}

	require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))

	reqs := fake.snapshot()
	require.Len(t, reqs, 1)
	require.Equal(t, 7, reqs[0].SinceDays)
	require.True(t, reqs[0].MatchObservedTech)
	require.Equal(t, cveWatchFreshLimit, reqs[0].Limit)
	require.Len(t, reqs[0].ObservedTech, 1)
	require.Equal(t, intel.TechSpec{Name: "Apache HTTP Server", Vendor: "Apache", Version: "2.4.49"}, reqs[0].ObservedTech[0])

	items, err := h.st.ListCaseItemsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	watchItems := []domain.CaseItem{}
	for _, it := range items {
		if it.ProvenanceSource == "cve_watch" {
			watchItems = append(watchItems, it)
		}
	}
	require.Len(t, watchItems, 2)
	seenCVE := map[string]bool{}
	for _, it := range watchItems {
		require.Equal(t, domain.CaseHypothesis, it.Kind)
		require.Equal(t, domain.CaseTrustDerived, it.Trust)
		require.Equal(t, domain.CaseStatusOpen, it.Status)
		require.Equal(t, "run-watch-1", it.RunID)
		require.Equal(t, "cve_watch", it.ProvenanceAgent)
		var content map[string]any
		require.NoError(t, json.Unmarshal([]byte(it.ContentJSON), &content))
		cveID, _ := content["cve_id"].(string)
		require.NotEmpty(t, cveID)
		seenCVE[cveID] = true
		require.Contains(t, content, "match_confidence")
		require.Contains(t, content, "match_reason")
		require.Contains(t, content, "kb_entry_id")
		require.Equal(t, "", content["kb_entry_id"])
		require.Equal(t, true, content["candidate"])
		require.Equal(t, false, content["auto_verified"])
		require.Equal(t, false, content["verified"])
		require.NotEmpty(t, content["matched_tech"])
		require.NotEmpty(t, content["citations"])
		require.NotEmpty(t, content["sources"])
		require.NotEmpty(t, content["provenance"])
	}
	require.True(t, seenCVE["CVE-2021-41773"])
	require.True(t, seenCVE["CVE-2022-0001"])
	require.Equal(t, 1, hookCalls)
	require.Equal(t, testEngagementID, hookEngagement)
	require.Len(t, hookMatches, 2)
	require.Equal(t, "CVE-2021-41773", hookMatches[0].CVEID)
	require.Equal(t, intel.ConfidenceHigh, hookMatches[0].Confidence)
	require.NotEmpty(t, hookMatches[0].CaseItemID)

	matchEvents := watchEventsByKind(t, h, EventCVEWatchMatch)
	require.Len(t, matchEvents, 2)
	payload := parseWatchEventPayload(t, matchEvents[0])
	require.Equal(t, testEngagementID, payload["engagement_id"])
	require.Equal(t, "CVE-2021-41773", payload["cve_id"])
	require.Equal(t, "high", payload["match_confidence"])
	require.Equal(t, true, payload["candidate"])
	require.Equal(t, false, payload["verified"])

	runEvents := watchEventsByKind(t, h, EventCVEWatchRun)
	require.Len(t, runEvents, 1)
	runPayload := parseWatchEventPayload(t, runEvents[0])
	require.Equal(t, "completed", runPayload["status"])
	require.Equal(t, float64(2), runPayload["scanned"])
	require.Equal(t, float64(2), runPayload["matched"])
	require.Equal(t, float64(2), runPayload["new"])
	require.Equal(t, float64(2), runPayload["new_matches"])
	require.Equal(t, "2026-12-10T12:00:00Z", runPayload["since"])
	require.Equal(t, float64(7), runPayload["since_days"])
	require.Equal(t, false, runPayload["stale"])
	warnings, ok := runPayload["warnings"].([]any)
	require.True(t, ok)
	require.Equal(t, []any{"nvd partial"}, warnings)

	state := h.eng.loadCVEWatchState(h.ctx, testEngagementID)
	require.True(t, state.LastRunAt.Equal(*h.now))
	require.Equal(t, "2026-12-10T12:00:00Z", state.LastSince)

	// Second run after two hours: same candidates must not duplicate items or
	// events, and the notification hook must not fire again.
	*h.now = h.now.Add(2 * time.Hour)
	require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
	reqs = fake.snapshot()
	require.Len(t, reqs, 2)
	require.Equal(t, 1, reqs[1].SinceDays, "2h delta rounds up to 1 day")
	require.Equal(t, 1, hookCalls, "hook must not be called when no new matches")
	require.Len(t, watchEventsByKind(t, h, EventCVEWatchMatch), 2)
	runEvents = watchEventsByKind(t, h, EventCVEWatchRun)
	require.Len(t, runEvents, 2)
	second := parseWatchEventPayload(t, runEvents[1])
	require.Equal(t, float64(0), second["new"])
	require.Equal(t, float64(0), second["new_matches"])
	require.Equal(t, float64(2), second["matched"])
	state = h.eng.loadCVEWatchState(h.ctx, testEngagementID)
	require.True(t, state.LastRunAt.Equal(*h.now))
	items, err = h.st.ListCaseItemsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	watchCount := 0
	for _, it := range items {
		if it.ProvenanceSource == "cve_watch" {
			watchCount++
		}
	}
	require.Equal(t, 2, watchCount)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestCVEWatchSkipsDisabledUnauthorizedAndNoTech(t *testing.T) {
	t.Run("policy disabled", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, false)
		fake := &fakeWatchIntel{}
		h.eng.WatchIntel = fake
		require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
		require.Empty(t, fake.snapshot())
		skips := watchEventsByKind(t, h, EventCVEWatchSkipped)
		require.Len(t, skips, 1)
		require.Equal(t, "policy_disabled", parseWatchEventPayload(t, skips[0])["reason"])
		require.Empty(t, watchEventsByKind(t, h, EventCVEWatchMatch))
	})

	t.Run("out of authorization window", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		eng.ValidTo = h.now.Add(-time.Hour)
		eng.UpdatedAt = *h.now
		require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
		seedWatchRun(t, h, "run-expired")
		seedWatchCaseItem(t, h, "case-expired", "run-expired", `{"technologies":[{"name":"apache","version":"2.4.49"}]}`, *h.now)
		fake := &fakeWatchIntel{}
		h.eng.WatchIntel = fake
		require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
		require.Empty(t, fake.snapshot())
		skips := watchEventsByKind(t, h, EventCVEWatchSkipped)
		require.Len(t, skips, 1)
		payload := parseWatchEventPayload(t, skips[0])
		require.Equal(t, "engagement_not_authorized", payload["reason"])
		require.Equal(t, "active", payload["engagement_status"])
	})

	t.Run("archived engagement", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		eng.Status = domain.EngagementArchived
		eng.UpdatedAt = *h.now
		require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
		fake := &fakeWatchIntel{}
		h.eng.WatchIntel = fake
		require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
		require.Empty(t, fake.snapshot())
		skips := watchEventsByKind(t, h, EventCVEWatchSkipped)
		require.Len(t, skips, 1)
		require.Equal(t, "engagement_not_authorized", parseWatchEventPayload(t, skips[0])["reason"])
	})

	t.Run("no observed tech", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		fake := &fakeWatchIntel{}
		h.eng.WatchIntel = fake
		require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
		require.Empty(t, fake.snapshot())
		skips := watchEventsByKind(t, h, EventCVEWatchSkipped)
		require.Len(t, skips, 1)
		require.Equal(t, "no_observed_tech", parseWatchEventPayload(t, skips[0])["reason"])
		require.Empty(t, watchEventsByKind(t, h, EventCVEWatchMatch))
		_, err := h.st.GetSetting(h.ctx, cveWatchStateKey(testEngagementID))
		require.ErrorIs(t, err, store.ErrNotFound)
	})

	t.Run("nil watch intel configuration errors", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		seedWatchRun(t, h, "run-nil-intel")
		seedWatchCaseItem(t, h, "case-nil-intel", "run-nil-intel", `{"technologies":[{"name":"apache","version":"2.4.49"}]}`, *h.now)
		h.eng.WatchIntel = nil
		err := h.eng.ExecuteCVEWatch(h.ctx, testEngagementID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "intel is not configured")
	})

	t.Run("missing engagement errors", func(t *testing.T) {
		h := newHarness(t)
		require.ErrorIs(t, h.eng.ExecuteCVEWatch(h.ctx, "missing-engagement"), store.ErrNotFound)
		require.Error(t, h.eng.ExecuteCVEWatch(h.ctx, "  "))
	})
}

func TestObservedTechExtractionFromCaseItemsAndReconEvents(t *testing.T) {
	h := newHarness(t)
	seedWatchEngagement(t, h, true)
	seedWatchRun(t, h, "run-extract-1")
	seedWatchCaseItem(t, h, "case-a", "run-extract-1",
		`{"technologies":[{"name":"Apache HTTP Server","vendor":"Apache","version":"2.4.49"}]}`, *h.now)
	seedWatchCaseItem(t, h, "case-b", "run-extract-1",
		`{"tech":[{"name":"apache http server","vendor":"apache","version":"2.4.49"},{"name":"nginx","version":"1.18.1"}]}`, h.now.Add(time.Second))
	seedWatchCaseItem(t, h, "case-c", "run-extract-1",
		`{"text":"plain observation without structured technology"}`, h.now.Add(2*time.Second))
	runID := "run-extract-1"
	_, err := h.st.AppendEvent(h.ctx, domain.Event{
		RunID:       &runID,
		Ts:          *h.now,
		Kind:        "recon_observation",
		ActorType:   domain.EventActorSystem,
		ActorID:     "recon",
		PayloadJSON: `{"observed_tech":[{"name":"OpenSSL","version":"1.1.1"}]}`,
	})
	require.NoError(t, err)

	fake := &fakeWatchIntel{
		fn: func(ctx context.Context, req intel.FreshRequest, _ int) (intel.FreshResult, error) {
			return intel.FreshResult{SourcesQueried: []string{}}, nil
		},
	}
	h.eng.WatchIntel = fake
	require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))

	reqs := fake.snapshot()
	require.Len(t, reqs, 1)
	require.Equal(t, []intel.TechSpec{
		{Name: "Apache HTTP Server", Vendor: "Apache", Version: "2.4.49"},
		{Name: "nginx", Version: "1.18.1"},
		{Name: "OpenSSL", Version: "1.1.1"},
	}, reqs[0].ObservedTech)
}

func TestCVEWatchSinceWindowCursorAndScheduler(t *testing.T) {
	h := newHarness(t)
	seedWatchEngagement(t, h, true)
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.ValidTo = h.now.Add(365 * 24 * time.Hour)
	eng.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
	require.NoError(t, h.st.UpsertIntelSettings(h.ctx, domain.IntelSettings{
		EnabledSourcesJSON:    "[]",
		CacheTTLSec:           3600,
		FreshSinceDays:        10,
		WatchIntervalHours:    24,
		ResearchAllowlistJSON: "[]",
		DefaultQuotaPerMinute: 30,
		UpdatedAt:             *h.now,
	}))
	seedWatchRun(t, h, "run-sched-1")
	seedWatchCaseItem(t, h, "case-sched-1", "run-sched-1", `{"technologies":[{"name":"apache","version":"2.4.49"}]}`, *h.now)

	fake := &fakeWatchIntel{
		fn: func(ctx context.Context, req intel.FreshRequest, _ int) (intel.FreshResult, error) {
			return intel.FreshResult{SourcesQueried: []string{}}, nil
		},
	}
	h.eng.WatchIntel = fake

	// Due engagement enqueued once; second tick does not duplicate the active job.
	n, err := h.eng.ScheduleCVEWatches(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = h.eng.ScheduleCVEWatches(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 0, n)
	jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEWatch)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	var payload CVEWatchJobPayload
	require.NoError(t, json.Unmarshal(jobs[0].Payload, &payload))
	require.Equal(t, testEngagementID, payload.EngagementID)

	// Manual enqueue while the job is active is idempotent and returns the
	// existing job ID.
	existingID, err := h.eng.EnqueueCVEWatch(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, jobs[0].ID, existingID)
	aliasID, err := h.eng.ScheduleCVEWatch(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, jobs[0].ID, aliasID)
	jobs, err = h.st.ListActiveJobsByKind(h.ctx, JobKindCVEWatch)
	require.NoError(t, err)
	require.Len(t, jobs, 1)

	// Execute the claimed job; first run uses FreshSinceDays=10 and advances
	// the watch cursor.
	job := h.claimJob("test-worker")
	require.Equal(t, JobKindCVEWatch, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "test-worker"))
	reqs := fake.snapshot()
	require.Len(t, reqs, 1)
	require.Equal(t, 10, reqs[0].SinceDays)

	// Interval not elapsed -> skipped, even with no active job.
	*h.now = h.now.Add(23 * time.Hour)
	n, err = h.eng.ScheduleCVEWatches(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 0, n)

	// Interval elapsed -> due again; second tick dedupes active job.
	*h.now = h.now.Add(2 * time.Hour)
	n, err = h.eng.ScheduleCVEWatches(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = h.eng.ScheduleCVEWatches(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 0, n)
	job2 := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job2))
	require.NoError(t, h.q.Complete(h.ctx, job2.ID, "test-worker"))
	reqs = fake.snapshot()
	require.Len(t, reqs, 2)
	require.Equal(t, 2, reqs[1].SinceDays, "25h since cursor rounds up to 2 days")

	// Manual trigger after completion bypasses the scheduler interval.
	manualID, err := h.eng.EnqueueCVEWatch(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.NotEmpty(t, manualID)
	manualJob := h.claimJob("test-worker")
	require.Equal(t, manualID, manualJob.ID)
	require.Equal(t, JobKindCVEWatch, manualJob.Kind)
	require.NoError(t, h.q.Complete(h.ctx, manualJob.ID, "test-worker"))

	// Cursor delta larger than FreshSinceDays is clamped.
	*h.now = h.now.Add(15 * 24 * time.Hour)
	require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
	reqs = fake.snapshot()
	require.Len(t, reqs, 3)
	require.Equal(t, 10, reqs[2].SinceDays)
}

func TestCVEWatchSchedulerSkipsIneligibleEngagements(t *testing.T) {
	t.Run("disabled policy", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, false)
		n, err := h.eng.ScheduleCVEWatches(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 0, n)
	})

	t.Run("expired engagement", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		eng.ValidTo = h.now.Add(-time.Minute)
		eng.UpdatedAt = *h.now
		require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
		n, err := h.eng.ScheduleCVEWatches(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 0, n)
	})

	t.Run("draft engagement", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		eng.Status = domain.EngagementDraft
		eng.UpdatedAt = *h.now
		require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
		n, err := h.eng.ScheduleCVEWatches(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 0, n)
	})

	t.Run("manual enqueue idempotent and validates engagement", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		id1, err := h.eng.EnqueueCVEWatch(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.NotEmpty(t, id1)
		id2, err := h.eng.EnqueueCVEWatch(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Equal(t, id1, id2)
		jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEWatch)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		_, err = h.eng.EnqueueCVEWatch(h.ctx, "missing-engagement")
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = h.eng.EnqueueCVEWatch(h.ctx, "")
		require.Error(t, err)
	})
}

func TestCVEWatchIntelErrorAndStaleWarnings(t *testing.T) {
	t.Run("CVEFresh error fails and does not advance cursor", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		seedWatchRun(t, h, "run-err-1")
		seedWatchCaseItem(t, h, "case-err-1", "run-err-1", `{"technologies":[{"name":"apache","version":"2.4.49"}]}`, *h.now)
		fake := &fakeWatchIntel{
			fn: func(ctx context.Context, req intel.FreshRequest, _ int) (intel.FreshResult, error) {
				return intel.FreshResult{}, errors.New("nvd unavailable password=supersecret")
			},
		}
		h.eng.WatchIntel = fake
		err := h.eng.ExecuteCVEWatch(h.ctx, testEngagementID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "nvd unavailable")
		require.NotContains(t, err.Error(), "supersecret")
		failed := watchEventsByKind(t, h, EventCVEWatchFailed)
		require.Len(t, failed, 1)
		require.NotContains(t, failed[0].PayloadJSON, "supersecret")
		require.Empty(t, watchEventsByKind(t, h, EventCVEWatchMatch))
		require.Empty(t, watchEventsByKind(t, h, EventCVEWatchRun))
		_, err = h.st.GetSetting(h.ctx, cveWatchStateKey(testEngagementID))
		require.ErrorIs(t, err, store.ErrNotFound)
		items, err := h.st.ListCaseItemsByEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Len(t, items, 1)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("stale result processed with warnings", func(t *testing.T) {
		h := newHarness(t)
		seedWatchEngagement(t, h, true)
		seedWatchRun(t, h, "run-stale-1")
		seedWatchCaseItem(t, h, "case-stale-1", "run-stale-1", `{"technologies":[{"name":"apache","version":"2.4.49"}]}`, *h.now)
		fake := &fakeWatchIntel{
			fn: func(ctx context.Context, req intel.FreshRequest, _ int) (intel.FreshResult, error) {
				return intel.FreshResult{
					Total:          1,
					Stale:          true,
					SourcesQueried: []string{"nvd"},
					Warnings:       []string{"nvd partial", "kev timeout"},
					Candidates: []intel.FreshCandidate{
						makeFreshCandidate("CVE-2021-41773", intel.ConfidenceHigh, "version match", "CRITICAL", 9.8, []string{"apache"}),
					},
				}, nil
			},
		}
		h.eng.WatchIntel = fake
		require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
		require.Len(t, watchEventsByKind(t, h, EventCVEWatchMatch), 1)
		runs := watchEventsByKind(t, h, EventCVEWatchRun)
		require.Len(t, runs, 1)
		payload := parseWatchEventPayload(t, runs[0])
		require.Equal(t, true, payload["stale"])
		warnings, ok := payload["warnings"].([]any)
		require.True(t, ok)
		require.Equal(t, []any{"nvd partial", "kev timeout"}, warnings)
		state := h.eng.loadCVEWatchState(h.ctx, testEngagementID)
		require.True(t, state.LastRunAt.Equal(*h.now))
	})
}

func TestCVEWatchNotificationFailureIsBestEffortAndRedacted(t *testing.T) {
	h := newHarness(t)
	seedWatchEngagement(t, h, true)
	seedWatchRun(t, h, "run-notify-1")
	seedWatchCaseItem(t, h, "case-notify-1", "run-notify-1", `{"technologies":[{"name":"apache","version":"2.4.49"}]}`, *h.now)
	fake := &fakeWatchIntel{
		fn: func(ctx context.Context, req intel.FreshRequest, _ int) (intel.FreshResult, error) {
			return intel.FreshResult{
				Total: 1,
				Candidates: []intel.FreshCandidate{
					makeFreshCandidate("CVE-2021-41773", intel.ConfidenceHigh, "version match", "CRITICAL", 9.8, []string{"apache"}),
				},
			}, nil
		},
	}
	h.eng.WatchIntel = fake
	h.eng.NotifyCVEWatch = func(ctx context.Context, engagementID string, matches []WatchMatch) error {
		return errors.New("telegram token=supersecret failed")
	}
	require.NoError(t, h.eng.ExecuteCVEWatch(h.ctx, testEngagementID))
	require.Len(t, watchEventsByKind(t, h, EventCVEWatchMatch), 1)
	notifyFailed := watchEventsByKind(t, h, EventCVEWatchNotifyFailed)
	require.Len(t, notifyFailed, 1)
	require.NotContains(t, notifyFailed[0].PayloadJSON, "supersecret")
	runs := watchEventsByKind(t, h, EventCVEWatchRun)
	require.Len(t, runs, 1)
	require.NotContains(t, runs[0].PayloadJSON, "supersecret")
	payload := parseWatchEventPayload(t, runs[0])
	warnings, ok := payload["warnings"].([]any)
	require.True(t, ok)
	require.Len(t, warnings, 1)
	require.Contains(t, warnings[0], "notify failed")
	state := h.eng.loadCVEWatchState(h.ctx, testEngagementID)
	require.True(t, state.LastRunAt.Equal(*h.now))

	allEvents, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, "supersecret")
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestHandleJobCVEWatchDispatchAndValidation(t *testing.T) {
	h := newHarness(t)
	seedWatchEngagement(t, h, true)
	seedWatchRun(t, h, "run-job-1")
	seedWatchCaseItem(t, h, "case-job-1", "run-job-1", `{"technologies":[{"name":"apache","version":"2.4.49"}]}`, *h.now)
	fake := &fakeWatchIntel{
		fn: func(ctx context.Context, req intel.FreshRequest, _ int) (intel.FreshResult, error) {
			return intel.FreshResult{
				Total: 1,
				Candidates: []intel.FreshCandidate{
					makeFreshCandidate("CVE-2021-41773", intel.ConfidenceHigh, "version match", "CRITICAL", 9.8, []string{"apache"}),
				},
			}, nil
		},
	}
	h.eng.WatchIntel = fake

	err := h.eng.HandleJob(h.ctx, queue.Job{ID: "job-bad-json", Kind: JobKindCVEWatch, Payload: []byte("{")})
	require.Error(t, err)
	require.Contains(t, err.Error(), "decode cve_watch job payload")

	err = h.eng.HandleJob(h.ctx, queue.Job{ID: "job-missing-id", Kind: JobKindCVEWatch, Payload: []byte(`{"engagement_id":"  "}`)})
	require.Error(t, err)
	require.Contains(t, err.Error(), "missing engagement_id")

	err = h.eng.HandleJob(h.ctx, queue.Job{ID: "job-unknown-eng", Kind: JobKindCVEWatch, Payload: []byte(`{"engagement_id":"missing-engagement"}`)})
	require.ErrorIs(t, err, store.ErrNotFound)

	_, err = h.eng.EnqueueCVEWatch(h.ctx, testEngagementID)
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.Equal(t, JobKindCVEWatch, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "test-worker"))
	require.Len(t, fake.snapshot(), 1)
	require.Len(t, watchEventsByKind(t, h, EventCVEWatchMatch), 1)
	require.Len(t, watchEventsByKind(t, h, EventCVEWatchRun), 1)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestRunCVEWatchSchedulerStopsOnCancel(t *testing.T) {
	h := newHarness(t)
	seedWatchEngagement(t, h, true)
	ctx, cancel := context.WithCancel(h.ctx)
	cancel()
	done := make(chan struct{})
	go func() {
		h.eng.RunCVEWatchScheduler(ctx, time.Millisecond, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop on context cancellation")
	}
}

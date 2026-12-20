package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/cveauto"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func TestScheduleCVEResearchBacklogBudgetBackoffAndVerifiedSkip(t *testing.T) {
	t.Run("disabled and paused schedule nothing", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoCandidate(t, h, "CVE-2025-1801")
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) { s.Enabled = false })
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) { s.Paused = true })
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		assert.Empty(t, active)
	})

	t.Run("batch size backlog capacity", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.MaxBacklog = 2
			s.BatchSize = 10
		})
		seedAutoCandidate(t, h, "CVE-2025-1811")
		seedAutoCandidate(t, h, "CVE-2025-1812")
		seedAutoCandidate(t, h, "CVE-2025-1813")
		seedAutoCandidate(t, h, "CVE-2025-1899")
		// One active job consumes one backlog slot, leaving capacity 1.
		_, _, err := h.eng.EnqueueCVEResearch(h.ctx, "CVE-2025-1899", "manual", "cres_"+uuid.NewString(), false)
		require.NoError(t, err)
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 2)
		var scheduled []string
		for _, job := range active {
			if job.Payload == nil {
				continue
			}
			var p CVEResearchJobPayload
			require.NoError(t, json.Unmarshal(job.Payload, &p))
			scheduled = append(scheduled, p.CVEID)
		}
		assert.Contains(t, scheduled, "CVE-2025-1811", "lowest fair keyset candidate enqueued first")
		// Backlog is now full (2/2): next tick enqueues nothing.
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
	})

	t.Run("candidate exclusions backoff verified verify and promotion retry", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.BatchSize = 50
			s.MaxBacklog = 50
			s.MaxAttempts = 3
		})
		now := *h.now

		// A: backoff not elapsed -> excluded.
		seedAutoCandidate(t, h, "CVE-2025-1821")
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1821", Stage: domain.AutoVerifyStageResearchFailed,
			Attempts: 1, NextRetryAt: now.Add(10 * time.Minute),
		})
		// B: backoff elapsed -> research included.
		seedAutoCandidate(t, h, "CVE-2025-1822")
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1822", Stage: domain.AutoVerifyStageResearchFailed,
			Attempts: 1, NextRetryAt: now.Add(-time.Minute),
			WarningCodesJSON: `["timeout"]`, WarningCount: 1,
		})
		// C: max attempts reached -> excluded.
		seedAutoCandidate(t, h, "CVE-2025-1823")
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1823", Stage: domain.AutoVerifyStageResearchFailed,
			Attempts: 3, NextRetryAt: now.Add(-time.Minute),
		})
		// D: terminal rejected state -> excluded (no force).
		seedAutoCandidate(t, h, "CVE-2025-1824")
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1824", Stage: domain.AutoVerifyStageRejected,
			Attempts: 2, LastAttemptedAt: now.Add(-time.Hour),
		})
		// E: stale/recheck candidate -> research included.
		seedAutoCandidate(t, h, "CVE-2025-1825")
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1825", Stage: domain.AutoVerifyStageStale,
			Attempts: 1, NextRetryAt: now.Add(-time.Minute),
		})
		// F: verified doc -> skipped.
		seedAutoCandidate(t, h, "CVE-2025-1826")
		seedAutoReadyDoc(t, h, "CVE-2025-1826", "verified", "ai_verifier", hash64("a"), hash64("b"))
		// G: derived ready doc with research_ready state -> verify action.
		seedAutoCandidate(t, h, "CVE-2025-1827")
		seedAutoReadyDoc(t, h, "CVE-2025-1827", "derived", "", hash64("c"), hash64("d"))
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1827", Stage: domain.AutoVerifyStageResearchReady,
			Attempts: 1,
		})
		// H: promotion_pending with gate-passed unpromoted verification -> retry promotion.
		verID := "ver_" + uuid.NewString()
		seedAutoCandidate(t, h, "CVE-2025-1828")
		seedAutoVerification(t, h, verID, "CVE-2025-1828", "kdoc_CVE-2025-1828", true, false)
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1828", Stage: domain.AutoVerifyStagePromotionPending,
			Attempts: 1, NextRetryAt: now.Add(-time.Minute), LastVerificationID: verID,
		})
		// I: research_ready state without a ready derived doc -> skipped safely.
		seedAutoCandidate(t, h, "CVE-2025-1829")
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-1829", Stage: domain.AutoVerifyStageResearchReady,
		})

		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 4, n)

		rjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		var researchCVEs []string
		for _, job := range rjobs {
			var p CVEResearchJobPayload
			require.NoError(t, json.Unmarshal(job.Payload, &p))
			researchCVEs = append(researchCVEs, p.CVEID)
			assert.Equal(t, "auto", p.Trigger)
		}
		assert.ElementsMatch(t, []string{"CVE-2025-1822", "CVE-2025-1825"}, researchCVEs)

		vjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEVerify)
		require.NoError(t, err)
		require.Len(t, vjobs, 2)
		var verifyIDs []string
		for _, job := range vjobs {
			var p CVEVerifyJobPayload
			require.NoError(t, json.Unmarshal(job.Payload, &p))
			if p.CVEID == "CVE-2025-1828" {
				assert.Equal(t, verID, p.VerificationID)
			}
			if p.CVEID == "CVE-2025-1827" {
				assert.Empty(t, p.VerificationID)
			}
			verifyIDs = append(verifyIDs, p.CVEID)
		}
		assert.ElementsMatch(t, []string{"CVE-2025-1827", "CVE-2025-1828"}, verifyIDs)

		// Excluded states are untouched.
		aState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1821")
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageResearchFailed, aState.Stage)
		assert.True(t, aState.LastAttemptedAt.IsZero())
		cState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1823")
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageResearchFailed, cState.Stage)
		assert.True(t, cState.LastAttemptedAt.IsZero())
		dState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1824")
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageRejected, dState.Stage)
		assert.True(t, dState.LastAttemptedAt.Equal(now.Add(-time.Hour)))
		fState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1826")
		require.ErrorIs(t, err, store.ErrNotFound)
		_ = fState
		// Included candidates have last_attempted_at advanced at enqueue.
		bState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1822")
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageResearchQueued, bState.Stage)
		assert.Equal(t, now, bState.LastAttemptedAt)
		assert.Equal(t, `["timeout"]`, bState.WarningCodesJSON)
		assert.Equal(t, 1, bState.WarningCount)
		gState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1827")
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageVerifyQueued, gState.Stage)
		assert.False(t, gState.LastAttemptedAt.IsZero())
	})
}

type captureLogHandler struct {
	mu      sync.Mutex
	records []map[string]any
}

func (h *captureLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureLogHandler) Handle(_ context.Context, r slog.Record) error {
	m := map[string]any{}
	r.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, m)
	h.mu.Unlock()
	return nil
}

func (h *captureLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureLogHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureLogHandler) snapshot() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]map[string]any, len(h.records))
	copy(out, h.records)
	return out
}

func TestScheduleCVEResearchFairnessAndBudgetStarvation(t *testing.T) {
	t.Run("fair keyset pages past ineligible candidates without starvation", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.BatchSize = 1
			s.MaxBacklog = 50
			s.MaxAttempts = 3
			s.TokenBudgetPerRun = 0
		})
		// First keyset page (50 rows) is all max-attempt ineligible work.
		for i := 0; i < 50; i++ {
			cve := "CVE-2025-" + formatCVE4(3001+i)
			seedAutoCandidate(t, h, cve)
			seedAutoState(t, h, domain.AutoVerifyState{
				CVEID: cve, Stage: domain.AutoVerifyStageResearchFailed,
				Attempts: 3,
			})
		}
		// Older/eligible candidate lives on the second keyset page.
		seedAutoCandidate(t, h, "CVE-2025-3099")
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		var p CVEResearchJobPayload
		require.NoError(t, json.Unmarshal(jobs[0].Payload, &p))
		assert.Equal(t, "CVE-2025-3099", p.CVEID)
	})

	t.Run("round-robin fairness advances across unattempted CVEs", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.BatchSize = 1
		})
		seedAutoCandidate(t, h, "CVE-2025-3101")
		seedAutoCandidate(t, h, "CVE-2025-3102")
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		first, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-3101")
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageResearchQueued, first.Stage)
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		second, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-3102")
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageResearchQueued, second.Stage)
	})

	t.Run("budget exhaustion leaves cursor state attempts untouched and recovers", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		oldNow := *h.now
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.TokenBudgetPerRun = 100
			s.MaxOutputTokens = 1024
			s.LastRunAt = oldNow.Add(-time.Hour)
			s.BatchSize = 10
		})
		seedAutoCandidate(t, h, "CVE-2025-4000")
		// Recent average = 60 tokens per CVE (research run only).
		require.NoError(t, h.st.CreateResearchRun(h.ctx, domain.ResearchRun{
			ID: "cres_" + uuid.NewString(), CVEID: "CVE-2025-4000", Trigger: domain.DistillTriggerAuto,
			Status: domain.ResearchRunCompleted, RequestedBy: "cve_auto",
			TokensInput: 40, TokensOutput: 20,
			CreatedAt: oldNow.Add(-2 * time.Hour), StartedAt: oldNow.Add(-2 * time.Hour),
			CompletedAt: oldNow.Add(-2 * time.Hour), UpdatedAt: oldNow.Add(-2 * time.Hour),
		}))
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: "CVE-2025-4000", Stage: domain.AutoVerifyStageResearchFailed,
			Attempts: 3,
		})
		// Current window usage exhausts the 100-token budget.
		_, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
			RunID: "cres_usage", AgentRole: agents.RoleCVEResearcher, ProviderProfileID: "profile-1",
			Model: "research-model", InputTokens: 80, OutputTokens: 30, TotalTokens: 110,
			CreatedAt: oldNow.Add(-30 * time.Minute),
		})
		require.NoError(t, err)
		cveID := "CVE-2025-4099"
		seedAutoCandidate(t, h, cveID)
		nextRetry := oldNow.Add(-time.Minute)
		lastAttempted := oldNow.Add(-2 * time.Hour)
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStageResearchFailed,
			Attempts: 2, NextRetryAt: nextRetry, LastError: "research_failed",
			WarningCodesJSON: `["timeout"]`, WarningCount: 1,
			LastAttemptedAt: lastAttempted, CreatedAt: oldNow.Add(-3 * time.Hour),
			UpdatedAt: oldNow.Add(-2 * time.Hour),
		})
		beforeState, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		beforeEvents, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Limit: 100})
		require.NoError(t, err)
		_, totalRunsBefore, err := h.st.ListResearchRuns(h.ctx, "", "", "", 50, 0)
		require.NoError(t, err)

		capHandler := &captureLogHandler{}
		prevDefault := slog.Default()
		slog.SetDefault(slog.New(capHandler))
		t.Cleanup(func() { slog.SetDefault(prevDefault) })

		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Zero(t, n)

		settings, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, oldNow, settings.LastRunAt, "budget skip advances the window anchor")

		afterState, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, beforeState.Stage, afterState.Stage)
		assert.Equal(t, beforeState.Attempts, afterState.Attempts)
		assert.Equal(t, beforeState.WarningCodesJSON, afterState.WarningCodesJSON)
		assert.Equal(t, beforeState.WarningCount, afterState.WarningCount)
		assert.Equal(t, beforeState.LastAttemptedAt, afterState.LastAttemptedAt)
		assert.Equal(t, beforeState.NextRetryAt, afterState.NextRetryAt)
		assert.Equal(t, beforeState.LastError, afterState.LastError)
		assert.Equal(t, beforeState.UpdatedAt, afterState.UpdatedAt)
		jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		assert.Empty(t, jobs)
		afterEvents, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Limit: 100})
		require.NoError(t, err)
		assert.Len(t, afterEvents, len(beforeEvents), "budget skip is not an audit event")
		_, totalRunsAfter, err := h.st.ListResearchRuns(h.ctx, "", "", "", 50, 0)
		require.NoError(t, err)
		assert.Equal(t, totalRunsBefore, totalRunsAfter, "budget skip writes no run row")

		records := capHandler.snapshot()
		require.NotEmpty(t, records)
		found := false
		for _, rec := range records {
			if rec["code"] == "budget_skipped" {
				found = true
				assert.EqualValues(t, 1, rec["window_skipped_count"])
				assert.Equal(t, true, rec["anchor_advanced"])
				for key := range rec {
					switch key {
					case "code", "window_skipped_count", "anchor_advanced":
					default:
						t.Fatalf("unexpected budget_skipped log field %q", key)
					}
				}
			}
		}
		require.True(t, found, "structured budget_skipped slog record expected: %+v", records)

		// Next window: the old usage is before the advanced anchor, so budget
		// recovers and the same fair candidate is enqueued.
		*h.now = oldNow.Add(time.Minute)
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		recoveredState, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageResearchQueued, recoveredState.Stage)
		jobs, err = h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
	})
}

func formatCVE4(n int) string {
	d := [4]byte{'0', '0', '0', '0'}
	for i := 3; i >= 0; i-- {
		d[i] = byte('0' + n%10)
		n /= 10
	}
	return string(d[:])
}

func TestScheduleCVEResearchPrefetchBatch(t *testing.T) {
	h := newHarness(t)
	h.eng.CVEResearch = &fakeCVEResearchRunner{}
	h.eng.CVEVerify = &fakeCVEVerifyRunner{}
	prefetch := &fakeCVEResearchPrefetcher{fn: func(ctx context.Context, cveIDs []string, opts cveauto.FetchOptions) (cveauto.BatchFetchResult, error) {
		return cveauto.BatchFetchResult{
			Ready:   []string{"CVE-2025-5001"},
			Blocked: []string{"CVE-2025-5003"},
			Deferred: []cveauto.DeferredCVE{
				{CVEID: "CVE-2025-5002", ReasonCode: domain.AutoWarningSourceQuotaDeferred, RetryAfter: 10 * time.Minute},
			},
			Warnings: []domain.AutoWarning{{Code: domain.AutoWarningRateLimited, SourceKey: "nvd", Detail: "SECRET_PREFETCH_DETAIL"}},
		}, nil
	}}
	h.eng.CVEResearchPrefetch = prefetch
	seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
		s.BatchSize = 10
		s.MaxBacklog = 50
		s.EvidenceTTLHours = 24
	})
	for _, cve := range []string{"CVE-2025-5001", "CVE-2025-5002", "CVE-2025-5003", "CVE-2025-5004"} {
		seedAutoCandidate(t, h, cve)
	}
	now := *h.now
	n, err := h.eng.ScheduleCVEResearch(h.ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	calls, opts := prefetch.snapshot()
	require.Len(t, calls, 1)
	assert.LessOrEqual(t, len(calls[0]), 50)
	assert.Equal(t, []string{"CVE-2025-5001", "CVE-2025-5002", "CVE-2025-5003", "CVE-2025-5004"}, calls[0])
	require.Len(t, opts, 1)
	assert.Equal(t, domain.DistillTriggerAuto, opts[0].Trigger)
	assert.Equal(t, 24*time.Hour, opts[0].TTL)

	jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	var p CVEResearchJobPayload
	require.NoError(t, json.Unmarshal(jobs[0].Payload, &p))
	assert.Equal(t, "CVE-2025-5001", p.CVEID)

	readyState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-5001")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageResearchQueued, readyState.Stage)
	assert.Equal(t, now, readyState.LastAttemptedAt)

	deferredState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-5002")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageBlocked, deferredState.Stage)
	assert.Equal(t, `["source_quota_deferred"]`, deferredState.WarningCodesJSON)
	assert.Equal(t, 1, deferredState.WarningCount)
	assert.Equal(t, "source_quota_deferred", deferredState.LastError)
	assert.Equal(t, 0, deferredState.Attempts)
	assert.True(t, deferredState.LastAttemptedAt.IsZero())
	assert.Equal(t, now.Add(10*time.Minute), deferredState.NextRetryAt)
	assertNoSecretInAutoState(t, h, "CVE-2025-5002", "SECRET_PREFETCH_DETAIL")

	blockedState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-5003")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageBlocked, blockedState.Stage)
	assert.Equal(t, `["blocked"]`, blockedState.WarningCodesJSON)
	assert.Equal(t, 1, blockedState.WarningCount)
	assert.Equal(t, "blocked", blockedState.LastError)
	assert.Equal(t, 0, blockedState.Attempts)
	assert.True(t, blockedState.LastAttemptedAt.IsZero())
	assert.True(t, blockedState.NextRetryAt.After(now))
	assertNoSecretInAutoState(t, h, "CVE-2025-5003", "SECRET_PREFETCH_DETAIL")

	// Candidate omitted from Ready/Blocked/Deferred is never enqueued.
	unknownState, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-5004")
	require.ErrorIs(t, err, store.ErrNotFound)
	_ = unknownState
}

type staleDocFixtureOptions struct {
	Stage       domain.AutoVerifyStage
	ExpiresAt   time.Time
	Trust       string
	VerifiedBy  string
	TechniqueID string
	ProbeTools  []string
}

func seedStaleDocFixture(t *testing.T, h *harness, cveID string, opts staleDocFixtureOptions) *cveauto.Service {
	t.Helper()
	if opts.Stage == "" {
		opts.Stage = domain.AutoVerifyStageRejected
	}
	if opts.Trust == "" {
		opts.Trust = "derived"
	}
	if opts.ExpiresAt.IsZero() {
		opts.ExpiresAt = h.now.Add(24 * time.Hour)
	}
	if opts.TechniqueID == "" {
		opts.TechniqueID = "T1190"
	}
	if opts.ProbeTools == nil {
		opts.ProbeTools = []string{"nmap"}
	}
	svc := &cveauto.Service{
		Techniques: func(context.Context) ([]agents.DistillerTechnique, error) {
			return []agents.DistillerTechnique{{ID: opts.TechniqueID, Name: "Exploit " + opts.TechniqueID}}, nil
		},
		ProbeTools: func() []string { return append([]string(nil), opts.ProbeTools...) },
	}
	techHash, probeHash, err := svc.ResearchCatalogHashes(h.ctx)
	require.NoError(t, err)

	now := *h.now
	seedAutoCandidate(t, h, cveID)
	seedAutoReadyDoc(t, h, cveID, opts.Trust, opts.VerifiedBy, hash64("b"), hash64("c"))
	artID := "art_" + uuid.NewString()
	require.NoError(t, h.st.CreateArtifact(h.ctx, domain.Artifact{
		ID: artID, RunID: "", Path: "", MediaType: "application/json", Size: 10,
		SHA256: hash64("d"), Provenance: "", Trust: "untrusted", CreatedAt: now,
	}))
	urlHash := hash64("1")
	rawSHA, textSHA := hash64("e"), hash64("f")
	runID := "cres_" + uuid.NewString()
	evidenceID := "ev_" + uuid.NewString()
	require.NoError(t, h.st.UpsertAutoEvidence(h.ctx, domain.AutoEvidence{
		ID: evidenceID, CVEID: cveID, SourceKey: "nvd",
		URL: "https://nvd.nist.gov/vuln/detail/" + cveID, URLHash: urlHash,
		Title: "NVD record " + cveID, MediaType: "application/json", ArtifactID: artID,
		RawSHA256: rawSHA, TextSHA256: textSHA, TextBytes: 10,
		Truncated: false, Stale: false, HTTPStatus: 200, LicenseNote: "",
		WarningsJSON: "[]", ProvenanceJSON: "{}",
		FetchedAt: now.Add(-2 * time.Hour), ExpiresAt: opts.ExpiresAt,
		CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
	}))
	prov, err := json.Marshal(map[string]any{
		"auto_verify": map[string]any{
			"research": map[string]any{
				"research_run_id":         runID,
				"evidence_manifest_hash":  hash64("b"),
				"research_schema_version": agents.CVEResearchSchemaVersion,
				"prompt_sha256":           agents.CVEResearchPromptHash(),
				"skill_hashes":            []string{},
				"source_hashes": []map[string]string{{
					"source_key": "nvd", "url_hash": urlHash,
					"raw_sha256": rawSHA, "text_sha256": textSHA,
				}},
				"catalog_hashes": map[string]string{
					"technique_catalog_hash": techHash,
					"probe_tools_hash":       probeHash,
				},
			},
		},
	})
	require.NoError(t, err)
	_, err = h.st.DB().ExecContext(h.ctx, `UPDATE cve_distill_docs SET provenance_json=? WHERE cve_id=?`, string(prov), cveID)
	require.NoError(t, err)
	require.NoError(t, h.st.CreateResearchRun(h.ctx, domain.ResearchRun{
		ID: runID, CVEID: cveID, Trigger: domain.DistillTriggerAuto,
		Status: domain.ResearchRunCompleted, RequestedBy: "cve_auto",
		ResearchProviderProfileID: "profile-1", ResearchModel: "research-model",
		ResearchPromptVersion: domain.AutoVerifyResearchPromptVersion,
		ResearchSchemaVersion: agents.CVEResearchSchemaVersion,
		PromptSHA256:          agents.CVEResearchPromptHash(), SkillHashesJSON: "[]",
		EvidenceManifestHash: hash64("b"), EvidenceIDsJSON: `["` + evidenceID + `"]`,
		DocID: "kdoc_" + cveID, DocVersion: 1, DocContentHash: hash64("c"),
		ClaimsJSON: "[]", WarningsJSON: "[]", UsageRecordIDsJSON: "[]",
		CreatedAt: now.Add(-2 * time.Hour), StartedAt: now.Add(-2 * time.Hour),
		CompletedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
	}))
	seedAutoState(t, h, domain.AutoVerifyState{
		CVEID: cveID, Stage: opts.Stage, Attempts: 1,
		WarningCodesJSON: "[]", WarningCount: 0,
		CreatedAt: now.Add(-4 * time.Hour), UpdatedAt: now.Add(-3 * time.Hour),
		LastAttemptedAt: now.Add(-3 * time.Hour),
	})
	return svc
}

func TestScheduleCVEResearchStalenessReopensTerminalDocs(t *testing.T) {
	t.Run("expired evidence reopens terminal outcome stages", func(t *testing.T) {
		for i, stage := range []domain.AutoVerifyStage{
			domain.AutoVerifyStageRejected, domain.AutoVerifyStageInconclusive,
			domain.AutoVerifyStageVerificationPassed,
		} {
			h := newHarness(t)
			seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) { s.BatchSize = 10 })
			cveID := fmt.Sprintf("CVE-2025-980%d", i+1)
			svc := seedStaleDocFixture(t, h, cveID, staleDocFixtureOptions{
				Stage: stage, ExpiresAt: h.now.Add(-time.Hour),
			})
			h.eng.CVEResearch = svc
			h.eng.CVEVerify = &fakeCVEVerifyRunner{}
			n, err := h.eng.ScheduleCVEResearch(h.ctx)
			require.NoError(t, err)
			assert.Equal(t, 1, n, "stage %s must reopen after evidence expiry", stage)
			jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
			require.NoError(t, err)
			require.Len(t, jobs, 1)
			var p CVEResearchJobPayload
			require.NoError(t, json.Unmarshal(jobs[0].Payload, &p))
			assert.Equal(t, cveID, p.CVEID)
			assert.Equal(t, "auto", p.Trigger)
		}
	})

	t.Run("fresh evidence unchanged terminal remains excluded", func(t *testing.T) {
		h := newHarness(t)
		seedAutoVerifySettings(t, h, nil)
		svc := seedStaleDocFixture(t, h, "CVE-2025-9811", staleDocFixtureOptions{
			Stage: domain.AutoVerifyStageRejected,
		})
		h.eng.CVEResearch = svc
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		assert.Empty(t, jobs)
	})

	t.Run("verified doc never auto recompiled even when stale", func(t *testing.T) {
		for _, by := range []string{"operator", "ai_verifier"} {
			h := newHarness(t)
			seedAutoVerifySettings(t, h, nil)
			svc := seedStaleDocFixture(t, h, "CVE-2025-9812", staleDocFixtureOptions{
				Stage: domain.AutoVerifyStageRejected, Trust: "verified", VerifiedBy: by,
				ExpiresAt: h.now.Add(-time.Hour),
			})
			h.eng.CVEResearch = svc
			h.eng.CVEVerify = &fakeCVEVerifyRunner{}
			n, err := h.eng.ScheduleCVEResearch(h.ctx)
			require.NoError(t, err)
			assert.Zero(t, n, "verified_by=%s must never auto-recompile", by)
		}
	})

	t.Run("config model change reopens rejected doc", func(t *testing.T) {
		h := newHarness(t)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) { s.BatchSize = 10 })
		svc := seedStaleDocFixture(t, h, "CVE-2025-9813", staleDocFixtureOptions{
			Stage: domain.AutoVerifyStageRejected,
		})
		h.eng.CVEResearch = svc
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		// Fresh evidence/provenance but a changed research model config.
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.BatchSize = 10
			s.ResearchModel = "new-research-model"
		})
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
	})

	t.Run("catalog change reopens inconclusive doc", func(t *testing.T) {
		h := newHarness(t)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) { s.BatchSize = 10 })
		svc := seedStaleDocFixture(t, h, "CVE-2025-9814", staleDocFixtureOptions{
			Stage: domain.AutoVerifyStageInconclusive, TechniqueID: "T1190",
		})
		h.eng.CVEResearch = svc
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		// Current catalog differs from the persisted provenance catalog hash.
		svc.Techniques = func(context.Context) ([]agents.DistillerTechnique, error) {
			return []agents.DistillerTechnique{{ID: "T1059", Name: "Command Execution"}}, nil
		}
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
	})

	t.Run("shorter evidence TTL reopens rejected doc", func(t *testing.T) {
		h := newHarness(t)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.BatchSize = 10
			s.EvidenceTTLHours = 1
		})
		svc := seedStaleDocFixture(t, h, "CVE-2025-9815", staleDocFixtureOptions{
			Stage: domain.AutoVerifyStageRejected,
		})
		h.eng.CVEResearch = svc
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n, "evidence older than current TTL setting must refresh")
	})

	t.Run("derived verify stage with expired evidence re-researches not verifies", func(t *testing.T) {
		h := newHarness(t)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) { s.BatchSize = 10 })
		svc := seedStaleDocFixture(t, h, "CVE-2025-9816", staleDocFixtureOptions{
			Stage: domain.AutoVerifyStageResearchReady, ExpiresAt: h.now.Add(-time.Hour),
		})
		h.eng.CVEResearch = svc
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		rjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, rjobs, 1)
		vjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEVerify)
		require.NoError(t, err)
		assert.Empty(t, vjobs)
	})
}

func TestCuratorCompletionTriggersCVEResearch(t *testing.T) {
	h := newHarness(t)
	fakeResearch := &fakeCVEResearchRunner{}
	h.eng.CVEResearch = fakeResearch
	h.eng.CVEVerify = &fakeCVEVerifyRunner{}
	h.eng.Curator = &fakeCurateRunner{}
	seedCuratorSettings(t, h, nil)
	seedAutoVerifySettings(t, h, nil)
	seedAutoCandidate(t, h, "CVE-2025-5101")

	require.NoError(t, h.eng.ExecuteCVECurate(h.ctx, "", "manual"))
	evs := curateEvents(t, h)
	require.Len(t, evs, 1)
	jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	var p CVEResearchJobPayload
	require.NoError(t, json.Unmarshal(jobs[0].Payload, &p))
	assert.Equal(t, "CVE-2025-5101", p.CVEID)
	assert.Equal(t, "auto", p.Trigger)
	assert.Empty(t, fakeResearch.snapshot(), "curator hook only enqueues, never runs research")
}

func TestScheduleCVEResearchRetriesPromotionPendingAIVerifiedDoc(t *testing.T) {
	h := newHarness(t)
	h.eng.CVEResearch = &fakeCVEResearchRunner{}
	verify := &fakeCVEVerifyRunner{}
	h.eng.CVEVerify = verify
	seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
		s.BatchSize = 10
		s.MaxBacklog = 50
	})
	cveID := "CVE-2026-8801"
	seedAutoCandidate(t, h, cveID)
	seedAutoReadyDoc(t, h, cveID, "verified", "ai_verifier", hash64("b"), hash64("c"))
	verID := "ver_" + uuid.NewString()
	seedAutoVerification(t, h, verID, cveID, "kdoc_"+cveID, true, false)
	seedAutoState(t, h, domain.AutoVerifyState{
		CVEID: cveID, Stage: domain.AutoVerifyStagePromotionPending, Attempts: 1,
		NextRetryAt: h.now.Add(-time.Minute), LastVerificationID: verID,
		WarningCodesJSON: `[]`, WarningCount: 0,
	})

	cands, _, _, err := h.st.ListAutoResearchCandidateCVEs(h.ctx, *h.now, domain.AutoResearchCursor{}, 10)
	require.NoError(t, err)
	actions := map[string]string{}
	for _, cand := range cands {
		actions[cand.CVEID] = cand.Action
	}
	require.Equal(t, "retry_promotion", actions[cveID], "verified doc with promotion_pending state stays selectable for repair")

	n, err := h.eng.ScheduleCVEResearch(h.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	researchJobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
	require.NoError(t, err)
	require.Empty(t, researchJobs)
	vjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEVerify)
	require.NoError(t, err)
	require.Len(t, vjobs, 1)
	var payload CVEVerifyJobPayload
	require.NoError(t, json.Unmarshal(vjobs[0].Payload, &payload))
	require.Equal(t, verID, payload.VerificationID)
	state, err := h.st.GetAutoVerifyState(h.ctx, cveID)
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStagePromotionPending, state.Stage, "enqueue preserves promotion_pending for RetryPromotion dispatch")

	verify.retryFn = func(_ context.Context, id string) (cveauto.VerifyResult, error) {
		return cveauto.VerifyResult{
			CVEID: cveID, VerificationID: id, Verdict: domain.VerificationVerdictVerified,
			GatePassed: true, Promoted: true, Score: 1,
		}, nil
	}
	job := h.claimJob("worker-promotion-retry")
	require.Equal(t, JobKindCVEVerify, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))
	assert.Empty(t, verify.verifySnapshot(), "promotion repair must not call the verifier")
	assert.Equal(t, []string{verID}, verify.retrySnapshot())
	state, err = h.st.GetAutoVerifyState(h.ctx, cveID)
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageVerifiedAI, state.Stage)
}

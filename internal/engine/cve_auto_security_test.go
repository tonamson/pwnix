package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/cveauto"
	"pwnix/internal/domain"
	"pwnix/internal/queue"
	"pwnix/internal/store"
)

func secEngResearchEventAllowed() map[string]bool {
	return map[string]bool{
		"cve_id": true, "run_id": true, "status": true, "skipped": true,
		"doc_id": true, "doc_version": true, "doc_content_hash": true,
		"evidence_manifest_hash": true, "attempts": true, "usage_records": true,
		"tokens_input": true, "tokens_output": true, "warning_codes": true,
		"warning_count": true, "reason_codes": true,
	}
}

func secEngVerifyEventAllowed() map[string]bool {
	return map[string]bool{
		"cve_id": true, "verification_id": true, "research_run_id": true,
		"doc_id": true, "doc_version": true, "doc_content_hash": true,
		"evidence_manifest_hash": true, "verdict": true, "gate_passed": true,
		"promoted": true, "claims_total": true, "claims_supported": true,
		"claims_unsupported": true, "claims_contradicted": true,
		"claims_unclear": true, "verifier_confidence": true, "verifier_score": true,
		"reason_codes": true, "warning_codes": true, "warning_count": true,
	}
}

func secEngAssertWarningState(t *testing.T, st *domain.AutoVerifyState) []string {
	t.Helper()
	require.NotNil(t, st)
	require.NoError(t, st.Validate())
	var codes []string
	require.NoError(t, json.Unmarshal([]byte(st.WarningCodesJSON), &codes))
	prev := ""
	for _, code := range codes {
		require.True(t, domain.AutoWarningCode(code).Valid(), "invalid warning code %q", code)
		require.Greater(t, code, prev, "warning codes must be sorted and unique")
		prev = code
	}
	if len(codes) == 0 {
		require.Zero(t, st.WarningCount)
	}
	require.GreaterOrEqual(t, st.WarningCount, len(codes))
	require.NotContains(t, st.WarningCodesJSON, `"detail"`)
	for _, col := range []string{st.LastError, st.WarningCodesJSON, st.DocID, st.DocContentHash, st.EvidenceManifestHash} {
		require.NotContains(t, col, "SECRET_")
		require.NotContains(t, col, "password")
	}
	return codes
}

func TestAutoVerifySecurityPayloadBindingIdempotentRaceAndDispatch(t *testing.T) {
	t.Run("strict payload validation rejects malformed unknown partial and bad ids before runners", func(t *testing.T) {
		h := newHarness(t)
		research := &fakeCVEResearchRunner{}
		verify := &fakeCVEVerifyRunner{}
		h.eng.CVEResearch = research
		h.eng.CVEVerify = verify
		goodVer := "ver_" + uuid.NewString()
		goodRun := "cres_" + uuid.NewString()

		for name, raw := range map[string]string{
			"unknown field":    `{"cve_id":"CVE-2025-1001","trigger":"auto","bogus":true}`,
			"trailing data":    `{"cve_id":"CVE-2025-1001","trigger":"auto"} trailing`,
			"bad cve":          `{"cve_id":"not-a-cve","trigger":"auto"}`,
			"bad trigger":      `{"cve_id":"CVE-2025-1001","trigger":"cron"}`,
			"bad run prefix":   `{"cve_id":"CVE-2025-1001","trigger":"auto","run_id":"drun_123"}`,
			"bad run chars":    `{"cve_id":"CVE-2025-1001","trigger":"auto","run_id":"cres_bad id"}`,
			"oversized run id": `{"cve_id":"CVE-2025-1001","trigger":"auto","run_id":"cres_` + strings.Repeat("a", 200) + `"}`,
		} {
			err := h.eng.HandleJob(h.ctx, queue.Job{ID: "bad-research", Kind: JobKindCVEResearch, LeaseOwner: "w", Payload: []byte(raw)})
			require.Error(t, err, name)
		}
		require.Empty(t, research.snapshot())

		partialBindings := []CVEVerifyJobPayload{
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "kdoc_x"},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocVersion: 1},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocContentHash: hash64("a")},
			{CVEID: "CVE-2025-1001", Trigger: "auto", EvidenceManifestHash: hash64("b")},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: hash64("a")},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "kdoc_x", DocVersion: 0, DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b")},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "bad_doc", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b")},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: strings.Repeat("A", 64), EvidenceManifestHash: hash64("b")},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: "short", EvidenceManifestHash: hash64("b")},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: "bad"},
			{CVEID: "CVE-2025-1001", Trigger: "auto", VerificationID: "cres_aaaa"},
			{CVEID: "CVE-2025-1001", Trigger: "auto", VerificationID: "ver_not-uuid"},
			{CVEID: "CVE-2025-1001", Trigger: "auto", VerificationID: goodVer, DocVersion: -1},
			{CVEID: "CVE-2025-1001", Trigger: "auto", DocID: "kdoc_x", DocVersion: -1},
		}
		for i, p := range partialBindings {
			raw, err := json.Marshal(p)
			require.NoError(t, err)
			err = h.eng.HandleJob(h.ctx, queue.Job{ID: "bad-verify", Kind: JobKindCVEVerify, LeaseOwner: "w", Payload: raw})
			require.Error(t, err, "case %d: %+v", i, p)
		}
		for _, raw := range []string{
			`{"cve_id":"CVE-2025-1001","trigger":"auto","unknown":1}`,
			`{"cve_id":"CVE-2025-1001","trigger":"auto"} trailing`,
		} {
			require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{ID: "bad-verify", Kind: JobKindCVEVerify, LeaseOwner: "w", Payload: []byte(raw)}))
		}
		require.Empty(t, verify.verifySnapshot())
		require.Empty(t, verify.retrySnapshot())

		// Canonical normalization and full valid binding.
		normR, err := ValidateCVEResearchPayload(CVEResearchJobPayload{CVEID: " cve-2025-1001 ", Trigger: " Manual ", RunID: " " + goodRun + " ", Force: true})
		require.NoError(t, err)
		require.Equal(t, CVEResearchJobPayload{CVEID: "CVE-2025-1001", Trigger: "manual", RunID: goodRun, Force: true}, normR)
		normV, err := ValidateCVEVerifyPayload(CVEVerifyJobPayload{
			CVEID: " cve-2025-1001 ", Trigger: " AUTO ", VerificationID: " " + goodVer + " ",
			DocID: " kdoc_abc ", DocVersion: 2, DocContentHash: " " + hash64("a") + " ", EvidenceManifestHash: " " + hash64("b") + " ",
		})
		require.NoError(t, err)
		require.Equal(t, "CVE-2025-1001", normV.CVEID)
		require.Equal(t, "auto", normV.Trigger)
		require.Equal(t, goodVer, normV.VerificationID)
		require.Equal(t, "kdoc_abc", normV.DocID)
		require.Equal(t, 2, normV.DocVersion)
		require.Equal(t, hash64("a"), normV.DocContentHash)
		require.Equal(t, hash64("b"), normV.EvidenceManifestHash)
	})

	t.Run("concurrent enqueue is idempotent per cve and run or verification id", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-1101"
		seedAutoCandidate(t, h, cveID)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		runID := "cres_" + uuid.NewString()
		const workers = 8
		var wg sync.WaitGroup
		start := make(chan struct{})
		type outcome struct {
			id      string
			created bool
			err     error
		}
		out := make(chan outcome, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				id, created, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", runID, false)
				out <- outcome{id: id, created: created, err: err}
			}()
		}
		close(start)
		wg.Wait()
		close(out)
		createdCount := 0
		jobID := ""
		for o := range out {
			require.NoError(t, o.err)
			require.NotEmpty(t, o.id)
			if jobID == "" {
				jobID = o.id
			}
			require.Equal(t, jobID, o.id)
			if o.created {
				createdCount++
			}
		}
		require.Equal(t, 1, createdCount, "exactly one concurrent enqueue may create the job")
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 1)
		state, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageResearchQueued, state.Stage)
		require.Equal(t, runID, state.LastResearchRunID)
		secEngAssertWarningState(t, state)

		// Same run id is idempotent; a different run id gets its own job/run.
		againID, created, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", runID, false)
		require.NoError(t, err)
		require.False(t, created)
		require.Equal(t, jobID, againID)
		otherRun := "cres_" + uuid.NewString()
		otherID, created, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", otherRun, false)
		require.NoError(t, err)
		require.True(t, created)
		require.NotEqual(t, jobID, otherID)
		active, err = h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 2)

		h2 := newHarness(t)
		cve2 := "CVE-2025-1102"
		seedAutoCandidate(t, h2, cve2)
		h2.eng.CVEVerify = &fakeCVEVerifyRunner{}
		verID := "ver_" + uuid.NewString()
		binding := &cveauto.VerificationBinding{
			DocID: "kdoc_cve_2025_1102", DocVersion: 1,
			DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b"),
		}
		vID, created, err := h2.eng.EnqueueCVEVerify(h2.ctx, cve2, "auto", verID, binding, false)
		require.NoError(t, err)
		require.True(t, created)
		vID2, created, err := h2.eng.EnqueueCVEVerify(h2.ctx, cve2, "auto", verID, binding, false)
		require.NoError(t, err)
		require.False(t, created)
		require.Equal(t, vID, vID2)
		otherVer := "ver_" + uuid.NewString()
		vOther, created, err := h2.eng.EnqueueCVEVerify(h2.ctx, cve2, "auto", otherVer, binding, false)
		require.NoError(t, err)
		require.True(t, created)
		require.NotEqual(t, vID, vOther)
		activeV, err := h2.st.ListActiveJobsByKind(h2.ctx, JobKindCVEVerify)
		require.NoError(t, err)
		require.Len(t, activeV, 2)
		for _, job := range activeV {
			var p CVEVerifyJobPayload
			require.NoError(t, json.Unmarshal(job.Payload, &p))
			require.Regexp(t, `^ver_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, p.VerificationID)
			require.Equal(t, binding.DocID, p.DocID)
			require.Equal(t, binding.DocVersion, p.DocVersion)
			require.Equal(t, binding.DocContentHash, p.DocContentHash)
			require.Equal(t, binding.EvidenceManifestHash, p.EvidenceManifestHash)
		}
		// Partial or malformed binding pointers fail closed at enqueue.
		_, _, err = h2.eng.EnqueueCVEVerify(h2.ctx, cve2, "auto", "ver_"+uuid.NewString(), &cveauto.VerificationBinding{DocID: "kdoc_x", DocVersion: 1}, false)
		require.Error(t, err)
	})

	t.Run("dispatch forwards verification binding and missing/mismatched binding fails closed", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-1201"
		seedAutoCandidate(t, h, cveID)
		hashA, hashB := hash64("a"), hash64("b")
		runID := "cres_" + uuid.NewString()
		h.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
			return cveauto.ResearchResult{
				CVEID: cveID, RunID: opts.RunID, DocID: "kdoc_cve_2025_1201", DocVersion: 2,
				DocContentHash: hashA, EvidenceManifestHash: hashB, Status: domain.DistillStatusReady,
				Warnings: []domain.AutoWarning{
					{Code: domain.AutoWarningRateLimited, SourceKey: "nvd", Detail: "SECRET_RESEARCH_DETAIL_123"},
					{Code: domain.AutoWarningRateLimited, SourceKey: "epss", Detail: "duplicate code"},
					{Code: domain.AutoWarningTimeout, SourceKey: "ghsa", Detail: "SECRET_RESEARCH_DETAIL_456"},
				},
			}, nil
		}}
		verify := &fakeCVEVerifyRunner{}
		h.eng.CVEVerify = verify
		jobID, created, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", runID, false)
		require.NoError(t, err)
		require.True(t, created)
		job := h.claimJob("worker-sec")
		require.Equal(t, jobID, job.ID)
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))

		// Research completion produced a bound verify job with ver_<uuid> and sorted unique warning codes.
		vjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEVerify)
		require.NoError(t, err)
		require.Len(t, vjobs, 1)
		var vp CVEVerifyJobPayload
		require.NoError(t, json.Unmarshal(vjobs[0].Payload, &vp))
		require.Regexp(t, `^ver_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, vp.VerificationID)
		require.Equal(t, "kdoc_cve_2025_1201", vp.DocID)
		require.Equal(t, 2, vp.DocVersion)
		require.Equal(t, hashA, vp.DocContentHash)
		require.Equal(t, hashB, vp.EvidenceManifestHash)
		state, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageVerifyQueued, state.Stage)
		require.Equal(t, `["rate_limited","timeout"]`, state.WarningCodesJSON)
		require.Equal(t, 3, state.WarningCount)
		secEngAssertWarningState(t, state)
		revs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, revs, 1)
		assertEventAllowlist(t, revs[0].PayloadJSON, secEngResearchEventAllowed())
		require.NotContains(t, revs[0].PayloadJSON, "SECRET_RESEARCH_DETAIL")
		require.NotContains(t, revs[0].PayloadJSON, `"warnings"`)

		// Verify job receives full Expected binding.
		verify.verifyFn = func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
			return cveauto.VerifyResult{
				CVEID: cveID, VerificationID: opts.VerificationID,
				DocID: vp.DocID, DocVersion: vp.DocVersion, DocContentHash: vp.DocContentHash,
				EvidenceManifestHash: vp.EvidenceManifestHash,
				Verdict:              domain.VerificationVerdictVerified, GatePassed: true, Promoted: true,
				Confidence: 0.95, Score: 1,
				Warnings: []domain.AutoWarning{{Code: domain.AutoWarningTruncated, SourceKey: "nvd", Detail: "SECRET_VERIFY_DETAIL_789"}},
			}, nil
		}
		vjob := h.claimJob("worker-sec")
		require.Equal(t, JobKindCVEVerify, vjob.Kind)
		require.NoError(t, h.eng.HandleJob(h.ctx, *vjob))
		require.NoError(t, h.q.Complete(h.ctx, vjob.ID, vjob.LeaseOwner))
		vcalls := verify.verifySnapshot()
		require.Len(t, vcalls, 1)
		require.Equal(t, vp.VerificationID, vcalls[0].Opts.VerificationID)
		require.NotNil(t, vcalls[0].Opts.Expected)
		require.Equal(t, vp.DocID, vcalls[0].Opts.Expected.DocID)
		require.Equal(t, vp.DocVersion, vcalls[0].Opts.Expected.DocVersion)
		require.Equal(t, vp.DocContentHash, vcalls[0].Opts.Expected.DocContentHash)
		require.Equal(t, vp.EvidenceManifestHash, vcalls[0].Opts.Expected.EvidenceManifestHash)
		state, err = h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageVerifiedAI, state.Stage)
		require.Equal(t, `["truncated"]`, state.WarningCodesJSON)
		require.Equal(t, 1, state.WarningCount)
		secEngAssertWarningState(t, state)
		vevs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEVerifyRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, vevs, 1)
		assertEventAllowlist(t, vevs[0].PayloadJSON, secEngVerifyEventAllowed())
		require.NotContains(t, vevs[0].PayloadJSON, "SECRET_VERIFY_DETAIL")
		require.NotContains(t, vevs[0].PayloadJSON, `"warnings"`)

		// Mismatched binding on a fresh job fails closed and never invokes promotion retry.
		h2 := newHarness(t)
		cve2 := "CVE-2025-1202"
		seedAutoCandidate(t, h2, cve2)
		badVerify := &fakeCVEVerifyRunner{verifyFn: func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
			return cveauto.VerifyResult{CVEID: cveID, VerificationID: opts.VerificationID}, cveauto.ErrVerificationBindingMismatch
		}}
		h2.eng.CVEVerify = badVerify
		verID := "ver_" + uuid.NewString()
		_, _, err = h2.eng.EnqueueCVEVerify(h2.ctx, cve2, "auto", verID, &cveauto.VerificationBinding{
			DocID: "kdoc_cve_2025_1202", DocVersion: 1, DocContentHash: hashA, EvidenceManifestHash: hashB,
		}, false)
		require.NoError(t, err)
		job2 := h2.claimJob("worker-sec")
		err = h2.eng.HandleJob(h2.ctx, *job2)
		require.ErrorIs(t, err, cveauto.ErrVerificationBindingMismatch)
		require.Len(t, badVerify.verifySnapshot(), 1)
		require.Empty(t, badVerify.retrySnapshot())
		require.NoError(t, h2.q.Complete(h2.ctx, job2.ID, job2.LeaseOwner))
		st2, err := h2.st.GetAutoVerifyState(h2.ctx, cve2)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageBlocked, st2.Stage)
		require.Equal(t, "verification_binding_mismatch", st2.LastError)
		secEngAssertWarningState(t, st2)
		evs2, err := h2.st.ListEventsFiltered(h2.ctx, store.EventFilter{Kind: EventCVEVerifyRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, evs2, 1)
		assertEventAllowlist(t, evs2[0].PayloadJSON, secEngVerifyEventAllowed())
		require.NotContains(t, evs2[0].PayloadJSON, "warnings")
		require.NotContains(t, evs2[0].PayloadJSON, `"error":`)
	})
}

func TestAutoVerifySecuritySchedulerCapsBudgetFairnessAndPrefetch(t *testing.T) {
	t.Run("backlog and batch caps bound scheduler enqueues", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.MaxBacklog = 2
			s.BatchSize = 50
			s.MaxAttempts = 3
		})
		for i := 0; i < 3; i++ {
			seedAutoCandidate(t, h, "CVE-2025-"+formatCVE4(2101+i))
		}
		seedAutoCandidate(t, h, "CVE-2025-2199")
		// One active job consumes one backlog slot.
		_, _, err := h.eng.EnqueueCVEResearch(h.ctx, "CVE-2025-2199", "manual", "cres_"+uuid.NewString(), false)
		require.NoError(t, err)
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 2)
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n, "backlog at max_backlog must enqueue nothing")

		hBatch := newHarness(t)
		hBatch.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, hBatch, func(s *domain.AutoVerifySettings) {
			s.MaxBacklog = 100
			s.BatchSize = 2
			s.MaxAttempts = 3
		})
		for i := 0; i < 4; i++ {
			seedAutoCandidate(t, hBatch, "CVE-2025-"+formatCVE4(2201+i))
		}
		n, err = hBatch.eng.ScheduleCVEResearch(hBatch.ctx)
		require.NoError(t, err)
		require.Equal(t, 2, n, "batch_size=2 caps one scheduler tick")
	})
	t.Run("fair keyset pagination reaches older eligible CVE past ineligible page", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.MaxBacklog = 50
			s.BatchSize = 1
			s.MaxAttempts = 3
		})
		for i := 0; i < 50; i++ {
			cve := "CVE-2025-" + formatCVE4(3001+i)
			seedAutoCandidate(t, h, cve)
			seedAutoState(t, h, domain.AutoVerifyState{
				CVEID: cve, Stage: domain.AutoVerifyStageResearchFailed, Attempts: 3,
			})
		}
		seedAutoCandidate(t, h, "CVE-2025-3099")
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		jobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		var p CVEResearchJobPayload
		require.NoError(t, json.Unmarshal(jobs[0].Payload, &p))
		require.Equal(t, "CVE-2025-3099", p.CVEID, "scheduler must page past 50 ineligible candidates")
	})
	t.Run("least-recently-attempted rotation advances without starvation", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.MaxBacklog = 50
			s.BatchSize = 1
			s.MaxAttempts = 3
		})
		now := *h.now
		items := []struct {
			id   string
			last time.Time
		}{
			{"CVE-2025-4001", now.Add(-3 * time.Hour)},
			{"CVE-2025-4002", now.Add(-2 * time.Hour)},
			{"CVE-2025-4003", now.Add(-time.Hour)},
		}
		for _, it := range items {
			seedAutoCandidate(t, h, it.id)
			seedAutoState(t, h, domain.AutoVerifyState{
				CVEID: it.id, Stage: domain.AutoVerifyStageResearchFailed, Attempts: 1,
				NextRetryAt: now.Add(-time.Minute), LastAttemptedAt: it.last,
			})
		}
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 1)
		var first CVEResearchJobPayload
		require.NoError(t, json.Unmarshal(active[0].Payload, &first))
		require.Equal(t, "CVE-2025-4001", first.CVEID, "least recently attempted CVE must go first")
		// Next tick picks the next least-recently-attempted candidate.
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		active, err = h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 2)
		picked := map[string]bool{}
		for _, j := range active {
			var p CVEResearchJobPayload
			require.NoError(t, json.Unmarshal(j.Payload, &p))
			picked[p.CVEID] = true
		}
		require.True(t, picked["CVE-2025-4002"])
	})
	t.Run("budget exhaustion skips with structured log and leaves fairness state untouched then recovers", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		oldNow := *h.now
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.TokenBudgetPerRun = 100
			s.MaxOutputTokens = 1024
			s.LastRunAt = oldNow.Add(-time.Hour)
			s.BatchSize = 10
		})
		cveID := "CVE-2025-4099"
		seedAutoCandidate(t, h, cveID)
		nextRetry := oldNow.Add(-time.Minute)
		lastAttempted := oldNow.Add(-2 * time.Hour)
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStageResearchFailed, Attempts: 2,
			NextRetryAt: nextRetry, LastError: "research_failed",
			WarningCodesJSON: `["rate_limited","timeout"]`, WarningCount: 2,
			LastAttemptedAt: lastAttempted, CreatedAt: oldNow.Add(-3 * time.Hour), UpdatedAt: oldNow.Add(-2 * time.Hour),
		})
		require.NoError(t, h.st.CreateResearchRun(h.ctx, domain.ResearchRun{
			ID: "cres_" + uuid.NewString(), CVEID: cveID, Trigger: domain.DistillTriggerAuto,
			Status: domain.ResearchRunCompleted, RequestedBy: "cve_auto", TokensInput: 40, TokensOutput: 20,
			CreatedAt: oldNow.Add(-2 * time.Hour), StartedAt: oldNow.Add(-2 * time.Hour),
			CompletedAt: oldNow.Add(-2 * time.Hour), UpdatedAt: oldNow.Add(-2 * time.Hour),
		}))
		_, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
			RunID: "cres_usage", AgentRole: agents.RoleCVEResearcher, ProviderProfileID: "profile-1",
			Model: "research-model", InputTokens: 80, OutputTokens: 30, TotalTokens: 110,
			CreatedAt: oldNow.Add(-30 * time.Minute),
		})
		require.NoError(t, err)
		beforeState, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		beforeEvents, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Limit: 100})
		require.NoError(t, err)
		_, beforeRuns, err := h.st.ListResearchRuns(h.ctx, "", "", "", 50, 0)
		require.NoError(t, err)

		handler := &captureLogHandler{}
		prevDefault := slog.Default()
		slog.SetDefault(slog.New(handler))
		t.Cleanup(func() { slog.SetDefault(prevDefault) })
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n)
		settings, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		require.True(t, settings.LastRunAt.Equal(oldNow), "budget skip advances anchor to current window")
		afterState, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, beforeState.Stage, afterState.Stage)
		require.Equal(t, beforeState.Attempts, afterState.Attempts)
		require.Equal(t, beforeState.WarningCodesJSON, afterState.WarningCodesJSON)
		require.Equal(t, beforeState.WarningCount, afterState.WarningCount)
		require.Equal(t, beforeState.LastAttemptedAt, afterState.LastAttemptedAt)
		require.Equal(t, beforeState.NextRetryAt, afterState.NextRetryAt)
		require.Equal(t, beforeState.UpdatedAt, afterState.UpdatedAt)
		afterEvents, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Limit: 100})
		require.NoError(t, err)
		require.Len(t, afterEvents, len(beforeEvents), "budget skip is not an audit event")
		_, afterRuns, err := h.st.ListResearchRuns(h.ctx, "", "", "", 50, 0)
		require.NoError(t, err)
		require.Equal(t, beforeRuns, afterRuns, "budget skip writes no run row")
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Empty(t, active)
		records := handler.snapshot()
		found := false
		for _, rec := range records {
			if rec["code"] == "budget_skipped" {
				found = true
				require.EqualValues(t, 1, rec["window_skipped_count"])
				require.Equal(t, true, rec["anchor_advanced"])
				for k := range rec {
					require.Contains(t, []string{"code", "window_skipped_count", "anchor_advanced"}, k)
				}
			}
		}
		require.True(t, found, "structured budget_skipped log expected: %+v", records)

		// Next window recovers and enqueues fair candidate without permanent latch.
		*h.now = oldNow.Add(time.Minute)
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		active, err = h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 1)
		recovered, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageResearchQueued, recovered.Stage)
		secEngAssertWarningState(t, recovered)
	})
	t.Run("manual batch bypasses exhausted budget and records budget anchor overage", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		cveID := "CVE-2025-4199"
		seedAutoCandidate(t, h, cveID)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.Enabled = false
			s.TokenBudgetPerRun = 10
			s.LastRunAt = h.now.Add(-time.Hour)
		})
		_, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
			RunID: "cres_budget_overage", AgentRole: agents.RoleCVEResearcher,
			ProviderProfileID: "profile-1", Model: "research-model",
			InputTokens: 1000, OutputTokens: 100, TotalTokens: 1100,
			CreatedAt: h.now.Add(-30 * time.Minute),
		})
		require.NoError(t, err)
		activeBefore, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Empty(t, activeBefore, "scheduler automatic budget must be exhausted")
		batchID, enqueued, skipped, err := h.eng.EnqueueCVEResearchBatch(h.ctx, []string{cveID}, "batch", 1, false)
		require.NoError(t, err)
		require.NotEmpty(t, batchID)
		require.Equal(t, 1, enqueued)
		require.Zero(t, skipped)
		activeAfter, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, activeAfter, 1)
		settings, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		require.Equal(t, *h.now, settings.LastRunAt, "manual overage records anchor advancement")
	})

	t.Run("prefetch batch routes ready blocked and quota deferred states without fake failures or attempts", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		settings := func(s *domain.AutoVerifySettings) {
			s.BatchSize = 10
			s.MaxBacklog = 50
			s.MaxAttempts = 3
		}
		seedAutoVerifySettings(t, h, settings)
		ids := []string{"CVE-2025-4201", "CVE-2025-4202", "CVE-2025-4203"}
		for _, id := range ids {
			seedAutoCandidate(t, h, id)
		}
		pf := &fakeCVEResearchPrefetcher{fn: func(ctx context.Context, cveIDs []string, opts cveauto.FetchOptions) (cveauto.BatchFetchResult, error) {
			require.LessOrEqual(t, len(cveIDs), 50)
			return cveauto.BatchFetchResult{
				Ready:    []string{ids[0]},
				Blocked:  []string{ids[1]},
				Deferred: []cveauto.DeferredCVE{{CVEID: ids[2], ReasonCode: domain.AutoWarningSourceQuotaDeferred, RetryAfter: 2 * time.Minute}},
				Warnings: []domain.AutoWarning{{Code: domain.AutoWarningSourceQuotaDeferred, SourceKey: "nvd", Detail: "SECRET_DETAIL_PREFETCH"}},
			}, nil
		}}
		h.eng.CVEResearchPrefetch = pf
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		calls, opts := pf.snapshot()
		require.Len(t, calls, 1)
		require.ElementsMatch(t, ids, calls[0])
		require.Len(t, opts, 1)
		require.Equal(t, domain.DistillTriggerAuto, opts[0].Trigger)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 1)
		var p CVEResearchJobPayload
		require.NoError(t, json.Unmarshal(active[0].Payload, &p))
		require.Equal(t, ids[0], p.CVEID)

		blocked, err := h.st.GetAutoVerifyState(h.ctx, ids[1])
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageBlocked, blocked.Stage)
		require.Equal(t, "blocked", blocked.LastError)
		require.Equal(t, `["blocked"]`, blocked.WarningCodesJSON)
		require.Equal(t, 1, blocked.WarningCount)
		require.Zero(t, blocked.Attempts)
		require.True(t, blocked.LastAttemptedAt.IsZero(), "prefetch blocked is not an attempted failure")
		secEngAssertWarningState(t, blocked)

		deferred, err := h.st.GetAutoVerifyState(h.ctx, ids[2])
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageBlocked, deferred.Stage)
		require.Equal(t, "source_quota_deferred", deferred.LastError)
		require.Equal(t, `["source_quota_deferred"]`, deferred.WarningCodesJSON)
		require.Equal(t, 1, deferred.WarningCount)
		require.Zero(t, deferred.Attempts)
		require.True(t, deferred.LastAttemptedAt.IsZero(), "quota deferral is not an attempted failure")
		require.False(t, deferred.NextRetryAt.IsZero())
		secEngAssertWarningState(t, deferred)
		events, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
		require.NoError(t, err)
		require.Empty(t, events, "prefetch path must not emit run events or model calls")
	})
}

func TestAutoVerifySecurityBackoffVerifiedSkipPromotionRetryAndRepair(t *testing.T) {
	t.Run("403 failure records backoff no tight loop attempt cap and code-only state", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-5101"
		seedAutoCandidate(t, h, cveID)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) { s.MaxAttempts = 3 })
		h.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
			return cveauto.ResearchResult{
				CVEID: cveID, RunID: opts.RunID,
				Warnings: []domain.AutoWarning{{Code: domain.AutoWarningHTTPStatus, SourceKey: "nvd", Detail: "SECRET_FORBIDDEN_DETAIL password=x"}},
			}, errors.New("upstream 403 password=SECRET_FORBIDDEN_ERROR")
		}}
		runID := "cres_" + uuid.NewString()
		_, _, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "auto", runID, false)
		require.NoError(t, err)
		job := h.claimJob("worker-sec")
		err = h.eng.HandleJob(h.ctx, *job)
		require.Error(t, err)
		require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))
		state, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageResearchFailed, state.Stage)
		require.Equal(t, 1, state.Attempts)
		require.Equal(t, "research_failed", state.LastError)
		require.Equal(t, h.now.Add(cveAutoBackoff(1)), state.NextRetryAt)
		require.Equal(t, `["http_status"]`, state.WarningCodesJSON)
		require.Equal(t, 1, state.WarningCount)
		secEngAssertWarningState(t, state)
		run, err := h.st.GetResearchRun(h.ctx, runID)
		require.NoError(t, err)
		require.NotContains(t, run.Error, "SECRET_FORBIDDEN_ERROR")
		require.NotContains(t, run.Error, "\n")
		require.Contains(t, run.WarningsJSON, "SECRET_FORBIDDEN_DETAIL")
		events, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, events, 1)
		assertEventAllowlist(t, events[0].PayloadJSON, secEngResearchEventAllowed())
		require.NotContains(t, events[0].PayloadJSON, "SECRET_FORBIDDEN_DETAIL")
		require.NotContains(t, events[0].PayloadJSON, "SECRET_FORBIDDEN_ERROR")
		require.Contains(t, events[0].PayloadJSON, `"warning_codes":["http_status"]`)
		// Backoff prevents re-enqueue while NextRetryAt is in the future.
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n, "backoff must prevent tight retry loop")
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Empty(t, active)
		// Max attempts reached: candidate is excluded even after backoff elapses.
		require.NoError(t, h.st.UpsertAutoVerifyState(h.ctx, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStageResearchFailed, Attempts: 3,
			NextRetryAt: h.now.Add(-time.Minute), WarningCodesJSON: "[]", WarningCount: 0,
			CreatedAt: h.now.Add(-time.Hour), UpdatedAt: *h.now,
		}))
		n, err = h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n)
	})
	require.Equal(t, 15*time.Minute, cveAutoBackoff(1))
	require.Equal(t, 30*time.Minute, cveAutoBackoff(2))
	require.Equal(t, 6*time.Hour, cveAutoBackoff(24))
	require.Equal(t, 6*time.Hour, cveAutoBackoff(99))

	t.Run("verified docs skip and promotion pending retries without verifier call", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, nil)
		seedAutoCandidate(t, h, "CVE-2025-5201")
		seedAutoReadyDoc(t, h, "CVE-2025-5201", "verified", "ai_verifier", hash64("a"), hash64("b"))
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n, "verified docs must be skipped by scheduler")
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Empty(t, active)

		h2 := newHarness(t)
		cveID := "CVE-2025-5202"
		seedAutoCandidate(t, h2, cveID)
		h2.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h2, nil)
		verID := "ver_" + uuid.NewString()
		seedAutoVerification(t, h2, verID, cveID, "kdoc_cve_2025_5202", true, false)
		seedAutoState(t, h2, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStagePromotionPending, Attempts: 1,
			NextRetryAt: h2.now.Add(-time.Minute), LastVerificationID: verID,
			LastAttemptedAt: h2.now.Add(-time.Hour), WarningCodesJSON: `["rate_limited"]`, WarningCount: 1,
		})
		verify := &fakeCVEVerifyRunner{retryFn: func(ctx context.Context, verificationID string) (cveauto.VerifyResult, error) {
			require.Equal(t, verID, verificationID)
			return cveauto.VerifyResult{
				CVEID: cveID, VerificationID: verificationID,
				DocID: "kdoc_cve_2025_5202", DocVersion: 1,
				DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b"),
				Verdict: domain.VerificationVerdictVerified, GatePassed: true, Promoted: true,
				Warnings: []domain.AutoWarning{{Code: domain.AutoWarningStaleCacheFallback, Detail: "SECRET_RETRY_DETAIL"}},
			}, nil
		}}
		h2.eng.CVEVerify = verify
		n, err = h2.eng.ScheduleCVEResearch(h2.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		jobs, err := h2.st.ListActiveJobsByKind(h2.ctx, JobKindCVEVerify)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		var vp CVEVerifyJobPayload
		require.NoError(t, json.Unmarshal(jobs[0].Payload, &vp))
		require.Equal(t, verID, vp.VerificationID)
		require.Equal(t, "auto", vp.Trigger)
		job := h2.claimJob("worker-sec")
		require.Equal(t, jobs[0].ID, job.ID)
		require.NoError(t, h2.eng.HandleJob(h2.ctx, *job))
		require.NoError(t, h2.q.Complete(h2.ctx, job.ID, job.LeaseOwner))
		require.Empty(t, verify.verifySnapshot(), "promotion retry must not call verifier")
		require.Len(t, verify.retrySnapshot(), 1)
		st, err := h2.st.GetAutoVerifyState(h2.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
		require.Equal(t, `["stale_cache_fallback"]`, st.WarningCodesJSON)
		require.Equal(t, 1, st.WarningCount)
		secEngAssertWarningState(t, st)
		events, err := h2.st.ListEventsFiltered(h2.ctx, store.EventFilter{Kind: EventCVEVerifyRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, events, 1)
		assertEventAllowlist(t, events[0].PayloadJSON, secEngVerifyEventAllowed())
		require.NotContains(t, events[0].PayloadJSON, "SECRET_RETRY_DETAIL")
	})

	t.Run("abandoned running state repairs at bounded timeout preserving code-only warnings", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-5301"
		seedAutoCandidate(t, h, cveID)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		seedAutoVerifySettings(t, h, nil)
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStageResearchRunning, Attempts: 1,
			CreatedAt: h.now.Add(-3 * time.Hour),
			UpdatedAt: h.now.Add(-2 * time.Hour), LastAttemptedAt: h.now.Add(-2 * time.Hour),
			WarningCodesJSON: `["rate_limited","timeout"]`, WarningCount: 2,
		})
		n, err := h.eng.ScheduleCVEResearch(h.ctx)
		require.NoError(t, err)
		require.Zero(t, n, "repaired abandoned run enters backoff")
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		require.Equal(t, domain.AutoVerifyStageResearchFailed, st.Stage)
		require.Equal(t, "run_abandoned", st.LastError)
		require.Equal(t, `["rate_limited","timeout"]`, st.WarningCodesJSON)
		require.Equal(t, 2, st.WarningCount)
		secEngAssertWarningState(t, st)
	})
}

func TestAutoVerifySecurityProductionWiringNoTestHatches(t *testing.T) {
	for _, path := range []string{"../../cmd/pwnixw/main.go", "../../cmd/pwnixd/main.go"} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		src := string(data)
		require.NotContains(t, src, "AllowHTTPTestOnly")
		require.NotContains(t, src, "AllowHTTP:")
		require.NotContains(t, src, "AllowPrivateHosts")
	}
	mainW, err := os.ReadFile("../../cmd/pwnixw/main.go")
	require.NoError(t, err)
	for _, want := range []string{
		"intelClient := &intel.Client{}",
		"Promoter:   distillSvc",
		"RunCVEResearchScheduler",
		"CVEResearchPrefetch: cveAutoSvc",
		"CVEResearch:         cveAutoSvc",
		"CVEVerify:           cveAutoSvc",
	} {
		require.Contains(t, string(mainW), want)
	}
	mainD, err := os.ReadFile("../../cmd/pwnixd/main.go")
	require.NoError(t, err)
	for _, want := range []string{"AutoVerify:", "AutoVerifyEnqueuer:"} {
		require.Contains(t, string(mainD), want)
	}
	// Production structured source adapters stay on cached service APIs; no
	// OSV/CVEEnrich/direct Sources bypass is wired for bare CVE research.
	sources, err := os.ReadFile("../../internal/cveauto/sources.go")
	require.NoError(t, err)
	src := string(sources)
	for _, want := range []string{"FetchCVEs", "NVDWindow", "GHSAAdvisories", "KEVCatalog", "EPSSBatch"} {
		require.Contains(t, src, want)
	}
	require.NotContains(t, src, "QueryOSV")
	require.NotContains(t, src, "CVEEnrich")
	require.NotContains(t, src, "AdvisorySearch")
	require.NotContains(t, src, "Sources.GetCVEs")
}

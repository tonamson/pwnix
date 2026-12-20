package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/attackkb"
	"pwnix/internal/cveauto"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/queue"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeCVEResearchCall struct {
	CVEID string
	Opts  cveauto.ResearchOptions
}

type fakeCVEResearchRunner struct {
	mu    sync.Mutex
	calls []fakeCVEResearchCall
	fn    func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error)
}

func (f *fakeCVEResearchRunner) Research(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCVEResearchCall{CVEID: cveID, Opts: opts})
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveID, opts)
	}
	return cveauto.ResearchResult{CVEID: cveID, RunID: opts.RunID, Status: domain.DistillStatusReady}, nil
}

func (f *fakeCVEResearchRunner) snapshot() []fakeCVEResearchCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeCVEResearchCall, len(f.calls))
	copy(out, f.calls)
	return out
}

type fakeCVEVerifyCall struct {
	CVEID string
	Opts  cveauto.VerifyOptions
}

type fakeCVEVerifyRunner struct {
	mu          sync.Mutex
	verifyCalls []fakeCVEVerifyCall
	retryCalls  []string
	verifyFn    func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error)
	retryFn     func(ctx context.Context, verificationID string) (cveauto.VerifyResult, error)
}

func (f *fakeCVEVerifyRunner) Verify(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
	f.mu.Lock()
	f.verifyCalls = append(f.verifyCalls, fakeCVEVerifyCall{CVEID: cveID, Opts: opts})
	fn := f.verifyFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveID, opts)
	}
	return cveauto.VerifyResult{CVEID: cveID, VerificationID: opts.VerificationID, Verdict: domain.VerificationVerdictVerified}, nil
}

func (f *fakeCVEVerifyRunner) RetryPromotion(ctx context.Context, verificationID string) (cveauto.VerifyResult, error) {
	f.mu.Lock()
	f.retryCalls = append(f.retryCalls, verificationID)
	fn := f.retryFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, verificationID)
	}
	return cveauto.VerifyResult{VerificationID: verificationID}, nil
}

func (f *fakeCVEVerifyRunner) verifySnapshot() []fakeCVEVerifyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeCVEVerifyCall, len(f.verifyCalls))
	copy(out, f.verifyCalls)
	return out
}

func (f *fakeCVEVerifyRunner) retrySnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.retryCalls))
	copy(out, f.retryCalls)
	return out
}

type fakeCVEResearchPrefetcher struct {
	mu    sync.Mutex
	calls [][]string
	opts  []cveauto.FetchOptions
	fn    func(ctx context.Context, cveIDs []string, opts cveauto.FetchOptions) (cveauto.BatchFetchResult, error)
}

func (f *fakeCVEResearchPrefetcher) PrefetchEvidence(ctx context.Context, cveIDs []string, opts cveauto.FetchOptions) (cveauto.BatchFetchResult, error) {
	f.mu.Lock()
	cp := append([]string(nil), cveIDs...)
	f.calls = append(f.calls, cp)
	f.opts = append(f.opts, opts)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs, opts)
	}
	return cveauto.BatchFetchResult{Ready: cp, Blocked: []string{}, Deferred: []cveauto.DeferredCVE{}, Warnings: []domain.AutoWarning{}}, nil
}

func (f *fakeCVEResearchPrefetcher) snapshot() ([][]string, []cveauto.FetchOptions) {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := make([][]string, len(f.calls))
	copy(calls, f.calls)
	opts := append([]cveauto.FetchOptions(nil), f.opts...)
	return calls, opts
}

func seedAutoVerifySettings(t *testing.T, h *harness, mutate func(*domain.AutoVerifySettings)) {
	t.Helper()
	st := domain.DefaultAutoVerifySettings()
	st.Enabled = true
	st.ResearchProviderProfileID = "profile-1"
	st.ResearchModel = "research-model"
	st.UpdatedAt = *h.now
	st.UpdatedBy = "test"
	if mutate != nil {
		mutate(&st)
	}
	require.NoError(t, h.st.UpsertAutoVerifySettings(h.ctx, st))
	if st.Paused {
		require.NoError(t, h.st.SetAutoVerifyPaused(h.ctx, true, *h.now, "test"))
	}
}

func seedAutoCandidate(t *testing.T, h *harness, cveID string) {
	t.Helper()
	_, err := h.st.UpsertKBCVE(h.ctx, domain.KBCVE{
		CVEID:     cveID,
		Title:     "Auto candidate " + cveID,
		Status:    domain.KBStatusReady,
		UpdatedAt: *h.now,
	})
	require.NoError(t, err)
}

func seedAutoState(t *testing.T, h *harness, st domain.AutoVerifyState) {
	t.Helper()
	if st.CVEID == "" {
		t.Fatal("seedAutoState requires CVEID")
	}
	if st.Stage == "" {
		st.Stage = domain.AutoVerifyStageIdle
	}
	if st.WarningCodesJSON == "" {
		st.WarningCodesJSON = "[]"
	}
	if st.CreatedAt.IsZero() {
		st.CreatedAt = *h.now
	}
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = *h.now
	}
	require.NoError(t, h.st.UpsertAutoVerifyState(h.ctx, st))
}

func seedAutoReadyDoc(t *testing.T, h *harness, cveID, trust, verifiedBy, sourceHash, contentHash string) {
	t.Helper()
	now := h.now.UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err := h.st.DB().ExecContext(h.ctx, `INSERT INTO cve_distill_docs
		(id,cve_id,status,version,source_hash,model,prompt_version,schema_version,provider_profile_id,
		 trust,verified_by,content_hash,knowledge_item_id,title,created_at,updated_at,completed_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"kdoc_"+cveID, cveID, "ready", 1, sourceHash, "research-model", domain.AutoVerifyResearchPromptVersion, "1", "profile-1",
		trust, verifiedBy, contentHash, "kitem_"+cveID, "Doc "+cveID, now, now, now)
	require.NoError(t, err)
}

func hash64(ch string) string {
	return strings.Repeat(ch, 64)
}

func seedAutoVerification(t *testing.T, h *harness, id, cveID, docID string, gatePassed, promoted bool) {
	t.Helper()
	now := *h.now
	v := domain.Verification{
		ID: id, CVEID: cveID, DocID: docID, DocVersion: 1,
		DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b"),
		Verdict: domain.VerificationVerdictVerified, GatePassed: gatePassed,
		Promoted: promoted, GatePolicyVersion: "cve_verify_gate_v1",
		GateConfigHash: hash64("c"), CreatedAt: now, UpdatedAt: now, CompletedAt: now,
	}
	require.NoError(t, h.st.CreateVerification(h.ctx, v))
}

func TestCVEResearchVerifyPayloadValidation(t *testing.T) {
	verID := "ver_" + uuid.NewString()
	runID := "cres_" + uuid.NewString()
	research, err := ValidateCVEResearchPayload(CVEResearchJobPayload{
		CVEID: " cve-2025-1234 ", Trigger: " Auto ", RunID: " " + runID + " ", Force: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "CVE-2025-1234", research.CVEID)
	assert.Equal(t, "auto", research.Trigger)
	assert.Equal(t, runID, research.RunID)
	assert.True(t, research.Force)

	for name, p := range map[string]CVEResearchJobPayload{
		"bad cve":         {CVEID: "not-a-cve", Trigger: "auto"},
		"bad trigger":     {CVEID: "CVE-2025-1234", Trigger: "scheduled"},
		"missing trigger": {CVEID: "CVE-2025-1234"},
		"bad run prefix":  {CVEID: "CVE-2025-1234", Trigger: "auto", RunID: "drun_123"},
		"bad run chars":   {CVEID: "CVE-2025-1234", Trigger: "auto", RunID: "cres_bad id"},
		"long run":        {CVEID: "CVE-2025-1234", Trigger: "auto", RunID: "cres_" + strings.Repeat("a", 200)},
	} {
		_, err := ValidateCVEResearchPayload(p)
		require.Error(t, err, name)
	}

	verify, err := ValidateCVEVerifyPayload(CVEVerifyJobPayload{
		CVEID: "CVE-2025-1234", Trigger: "MANUAL", VerificationID: " " + verID + " ",
		DocID: "kdoc_" + uuid.NewString(), DocVersion: 2,
		DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b"), Force: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "manual", verify.Trigger)
	assert.Equal(t, verID, verify.VerificationID)
	assert.Equal(t, 2, verify.DocVersion)

	// Current-doc target without binding is valid.
	_, err = ValidateCVEVerifyPayload(CVEVerifyJobPayload{
		CVEID: "CVE-2025-1234", Trigger: "auto",
	})
	require.NoError(t, err)

	badVerify := map[string]CVEVerifyJobPayload{
		"bad cve":            {CVEID: "CVE-1", Trigger: "auto"},
		"bad trigger":        {CVEID: "CVE-2025-1234", Trigger: "nope"},
		"bad verification":   {CVEID: "CVE-2025-1234", Trigger: "auto", VerificationID: "ver_not-a-uuid"},
		"wrong ver prefix":   {CVEID: "CVE-2025-1234", Trigger: "auto", VerificationID: "cres_" + uuid.NewString()},
		"negative version":   {CVEID: "CVE-2025-1234", Trigger: "auto", DocVersion: -1},
		"partial binding":    {CVEID: "CVE-2025-1234", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: hash64("a")},
		"partial version":    {CVEID: "CVE-2025-1234", Trigger: "auto", DocContentHash: hash64("a")},
		"bad doc prefix":     {CVEID: "CVE-2025-1234", Trigger: "auto", DocID: "doc_x", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b")},
		"bad content hash":   {CVEID: "CVE-2025-1234", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: "abc", EvidenceManifestHash: hash64("b")},
		"uppercase hash":     {CVEID: "CVE-2025-1234", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: strings.ToUpper(hash64("a")), EvidenceManifestHash: hash64("b")},
		"bad manifest hash":  {CVEID: "CVE-2025-1234", Trigger: "auto", DocID: "kdoc_x", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: "sha256:zz"},
		"zero doc id w/ ver": {CVEID: "CVE-2025-1234", Trigger: "auto", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b")},
	}
	for name, p := range badVerify {
		_, err := ValidateCVEVerifyPayload(p)
		require.Error(t, err, name)
	}

	// Strict job payload decoding rejects unknown fields and trailing JSON.
	for _, raw := range []string{
		`{"cve_id":"CVE-2025-1234","trigger":"auto","bogus":true}`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto"} trailing`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto","run_id":"drun_x"}`,
	} {
		_, err := decodeCVEResearchJobPayload([]byte(raw))
		require.Error(t, err, raw)
	}
	for _, raw := range []string{
		`{"cve_id":"CVE-2025-1234","trigger":"auto","bogus":true}`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto"} trailing`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto","doc_id":"kdoc_x"}`,
		`{"cve_id":"CVE-2025-1234","trigger":"auto","verification_id":"bad"}`,
	} {
		_, err := decodeCVEVerifyJobPayload([]byte(raw))
		require.Error(t, err, raw)
	}
}

func TestEnqueueCVEResearchIdempotentAndBatch(t *testing.T) {
	h := newHarness(t)
	h.eng.CVEResearch = &fakeCVEResearchRunner{}
	h.eng.CVEVerify = &fakeCVEVerifyRunner{}
	seedAutoCandidate(t, h, "CVE-2025-1301")

	runA := "cres_" + uuid.NewString()
	runB := "cres_" + uuid.NewString()
	jobA, created, err := h.eng.EnqueueCVEResearch(h.ctx, "CVE-2025-1301", "manual", runA, false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotEmpty(t, jobA)
	same, created, err := h.eng.EnqueueCVEResearch(h.ctx, "cve-2025-1301", "manual", runA, true)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, jobA, same)
	jobB, created, err := h.eng.EnqueueCVEResearch(h.ctx, "CVE-2025-1301", "manual", runB, false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotEqual(t, jobA, jobB)
	active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
	require.NoError(t, err)
	require.Len(t, active, 2, "separate run ids get separate active jobs")

	state, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1301")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageResearchQueued, state.Stage)
	assert.False(t, state.LastAttemptedAt.IsZero())
	assert.Equal(t, `[]`, state.WarningCodesJSON)
	assert.Equal(t, 0, state.WarningCount)

	verA := "ver_" + uuid.NewString()
	verB := "ver_" + uuid.NewString()
	vjobA, created, err := h.eng.EnqueueCVEVerify(h.ctx, "CVE-2025-1301", "manual", verA, nil, false)
	require.NoError(t, err)
	require.True(t, created)
	vsame, created, err := h.eng.EnqueueCVEVerify(h.ctx, "CVE-2025-1301", "manual", verA, nil, true)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, vjobA, vsame)
	vjobB, created, err := h.eng.EnqueueCVEVerify(h.ctx, "CVE-2025-1301", "manual", verB, nil, false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotEqual(t, vjobA, vjobB)

	// Nil services fail closed with ErrAutoVerifyUnavailable.
	hNil := newHarness(t)
	_, _, err = hNil.eng.EnqueueCVEResearch(hNil.ctx, "CVE-2025-1301", "manual", "", false)
	require.ErrorIs(t, err, cveauto.ErrAutoVerifyUnavailable)
	_, _, err = hNil.eng.EnqueueCVEVerify(hNil.ctx, "CVE-2025-1301", "manual", "", nil, false)
	require.ErrorIs(t, err, cveauto.ErrAutoVerifyUnavailable)
	_, _, _, err = hNil.eng.EnqueueCVEResearchBatch(hNil.ctx, []string{"CVE-2025-1301"}, "batch", 1, false)
	require.ErrorIs(t, err, cveauto.ErrAutoVerifyUnavailable)

	// Manual batch works while auto scheduling is disabled, dedupes, caps at limit
	// and creates distinct queued run rows with shared batch_id.
	hBatch := newHarness(t)
	hBatch.eng.CVEResearch = &fakeCVEResearchRunner{}
	for _, cve := range []string{"CVE-2025-1401", "CVE-2025-1402", "CVE-2025-1403"} {
		seedAutoCandidate(t, hBatch, cve)
	}
	seedAutoVerifySettings(t, hBatch, func(s *domain.AutoVerifySettings) {
		s.Enabled = false
		s.BatchSize = 2
	})
	batchID, enqueued, skipped, err := hBatch.eng.EnqueueCVEResearchBatch(hBatch.ctx,
		[]string{"CVE-2025-1401", "cve-2025-1401", "CVE-2025-1402", "CVE-2025-1403"}, "batch", 2, false)
	require.NoError(t, err)
	assert.NotEmpty(t, batchID)
	assert.Equal(t, 2, enqueued)
	assert.Equal(t, 2, skipped)
	runs, total, err := hBatch.st.ListResearchRuns(hBatch.ctx, batchID, "", "", 50, 0)
	require.NoError(t, err)
	require.Equal(t, 2, total)
	require.Len(t, runs, 2)
	seenRun := map[string]bool{}
	for _, run := range runs {
		assert.Equal(t, batchID, run.BatchID)
		assert.Equal(t, domain.ResearchRunQueued, run.Status)
		assert.True(t, strings.HasPrefix(run.ID, "cres_"))
		assert.False(t, seenRun[run.ID])
		seenRun[run.ID] = true
	}
	activeBatch, err := hBatch.st.ListActiveJobsByKind(hBatch.ctx, JobKindCVEResearch)
	require.NoError(t, err)
	require.Len(t, activeBatch, 2)

	// Hard cap at 50 even when a larger limit is requested.
	hCap := newHarness(t)
	hCap.eng.CVEResearch = &fakeCVEResearchRunner{}
	cves := make([]string, 0, 52)
	for i := 0; i < 52; i++ {
		cve := fmt.Sprintf("CVE-2025-%04d", 2000+i)
		seedAutoCandidate(t, hCap, cve)
		cves = append(cves, cve)
	}
	_, enqueued, skipped, err = hCap.eng.EnqueueCVEResearchBatch(hCap.ctx, cves, "batch", 100, false)
	require.NoError(t, err)
	assert.Equal(t, 50, enqueued)
	assert.Equal(t, 2, skipped)
}

func TestExecuteCVEResearchVerifyJobsAndEvents(t *testing.T) {
	h := newHarness(t)
	seedAutoCandidate(t, h, "CVE-2025-1501")
	docID := "kdoc_" + uuid.NewString()
	hashA, hashB := hash64("a"), hash64("b")
	research := &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
		return cveauto.ResearchResult{
			CVEID: cveID, RunID: opts.RunID, DocID: docID, DocVersion: 3,
			DocContentHash: hashA, EvidenceManifestHash: hashB,
			Status: domain.DistillStatusReady,
			Warnings: []domain.AutoWarning{
				{Code: domain.AutoWarningRateLimited, SourceKey: "nvd", Detail: "SECRET_WARNING_DETAIL_RESEARCH"},
				{Code: domain.AutoWarningTimeout, SourceKey: "ghsa", Detail: "SECRET_WARNING_DETAIL_RESEARCH_2"},
				{Code: domain.AutoWarningRateLimited, SourceKey: "epss", Detail: "duplicate code"},
			},
		}, nil
	}}
	verify := &fakeCVEVerifyRunner{}
	h.eng.CVEResearch = research
	h.eng.CVEVerify = verify

	runID := "cres_" + uuid.NewString()
	jobID, created, err := h.eng.EnqueueCVEResearch(h.ctx, "CVE-2025-1501", "manual", runID, true)
	require.NoError(t, err)
	require.True(t, created)
	job := h.claimJob("worker-cve")
	require.Equal(t, jobID, job.ID)
	require.Equal(t, JobKindCVEResearch, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))

	calls := research.snapshot()
	require.Len(t, calls, 1)
	assert.Equal(t, runID, calls[0].Opts.RunID)
	assert.Equal(t, domain.DistillTriggerManual, calls[0].Opts.Trigger)
	assert.True(t, calls[0].Opts.Force)

	// Research job enqueued a bound verify job with a new verification id.
	vjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEVerify)
	require.NoError(t, err)
	require.Len(t, vjobs, 1)
	var vp CVEVerifyJobPayload
	require.NoError(t, json.Unmarshal(vjobs[0].Payload, &vp))
	assert.Equal(t, "CVE-2025-1501", vp.CVEID)
	assert.Equal(t, "manual", vp.Trigger)
	assert.True(t, cveAutoVerificationIDPattern.MatchString(vp.VerificationID))
	assert.Equal(t, docID, vp.DocID)
	assert.Equal(t, 3, vp.DocVersion)
	assert.Equal(t, hashA, vp.DocContentHash)
	assert.Equal(t, hashB, vp.EvidenceManifestHash)
	assert.True(t, vp.Force)

	state, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1501")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageVerifyQueued, state.Stage)
	assert.Equal(t, 1, state.Attempts)
	assert.Equal(t, vp.VerificationID, state.LastVerificationID)
	assert.Equal(t, `["rate_limited","timeout"]`, state.WarningCodesJSON)
	assert.Equal(t, 3, state.WarningCount)
	assert.NotContains(t, state.LastError, "SECRET_WARNING_DETAIL")
	assert.NoError(t, state.Validate())

	run, err := h.st.GetResearchRun(h.ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, domain.ResearchRunCompleted, run.Status)
	assert.Equal(t, docID, run.DocID)
	assert.Equal(t, 3, run.DocVersion)
	assert.Equal(t, hashA, run.DocContentHash)
	assert.Equal(t, hashB, run.EvidenceManifestHash)
	assert.Equal(t, 1, run.Attempts)

	revs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
	require.NoError(t, err)
	require.Len(t, revs, 1)
	assertEventAllowlist(t, revs[0].PayloadJSON, map[string]bool{
		"cve_id": true, "run_id": true, "status": true, "skipped": true,
		"doc_id": true, "doc_version": true, "doc_content_hash": true,
		"evidence_manifest_hash": true, "attempts": true, "usage_records": true,
		"tokens_input": true, "tokens_output": true, "warning_codes": true,
		"warning_count": true, "reason_codes": true,
	})
	assert.NotContains(t, revs[0].PayloadJSON, "SECRET_WARNING_DETAIL")
	assert.NotContains(t, revs[0].PayloadJSON, `"warnings"`)
	assert.NotContains(t, revs[0].PayloadJSON, `"error"`)
	revPayload := decodeEventMap(t, revs[0].PayloadJSON)
	assert.Equal(t, []any{"rate_limited", "timeout"}, revPayload["warning_codes"])
	assert.EqualValues(t, 3, revPayload["warning_count"])
	assert.EqualValues(t, 1, revPayload["attempts"])

	// Execute the verify job: binding flows into VerifyOptions.Expected.
	verify.verifyFn = func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
		return cveauto.VerifyResult{
			CVEID: cveID, VerificationID: opts.VerificationID, DocID: docID, DocVersion: 3,
			DocContentHash: hashA, EvidenceManifestHash: hashB,
			Verdict: domain.VerificationVerdictVerified, GatePassed: true, Promoted: true,
			Confidence: 0.95, Score: 1.0,
			Warnings: []domain.AutoWarning{{Code: domain.AutoWarningTruncated, Detail: "SECRET_WARNING_DETAIL_VERIFY"}},
		}, nil
	}
	vjob := h.claimJob("worker-cve")
	require.Equal(t, JobKindCVEVerify, vjob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *vjob))
	require.NoError(t, h.q.Complete(h.ctx, vjob.ID, vjob.LeaseOwner))
	vcalls := verify.verifySnapshot()
	require.Len(t, vcalls, 1)
	require.NotNil(t, vcalls[0].Opts.Expected)
	assert.Equal(t, vp.VerificationID, vcalls[0].Opts.VerificationID)
	assert.Equal(t, cveauto.VerificationBinding{
		DocID: docID, DocVersion: 3, DocContentHash: hashA, EvidenceManifestHash: hashB,
	}, *vcalls[0].Opts.Expected)

	state, err = h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1501")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageVerifiedAI, state.Stage)
	assert.Equal(t, `["truncated"]`, state.WarningCodesJSON)
	assert.Equal(t, 1, state.WarningCount)
	assert.NoError(t, state.Validate())
	assertNoSecretInAutoState(t, h, "CVE-2025-1501", "SECRET_WARNING_DETAIL")

	vevs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEVerifyRun, Limit: 20})
	require.NoError(t, err)
	require.Len(t, vevs, 1)
	assertEventAllowlist(t, vevs[0].PayloadJSON, map[string]bool{
		"cve_id": true, "verification_id": true, "research_run_id": true,
		"doc_id": true, "doc_version": true, "doc_content_hash": true,
		"evidence_manifest_hash": true, "verdict": true, "gate_passed": true,
		"promoted": true, "claims_total": true, "claims_supported": true,
		"claims_unsupported": true, "claims_contradicted": true, "claims_unclear": true,
		"verifier_confidence": true, "verifier_score": true,
		"reason_codes": true, "warning_codes": true, "warning_count": true,
	})
	assert.NotContains(t, vevs[0].PayloadJSON, "SECRET_WARNING_DETAIL")
	vev := decodeEventMap(t, vevs[0].PayloadJSON)
	assert.Equal(t, "verified", vev["verdict"])
	assert.Equal(t, true, vev["gate_passed"])
	assert.Equal(t, true, vev["promoted"])
	assert.Equal(t, []any{"truncated"}, vev["warning_codes"])
	assert.EqualValues(t, 1, vev["warning_count"])

	// Rejected verification path updates state and emits a gate-failed event.
	hRej := newHarness(t)
	seedAutoCandidate(t, hRej, "CVE-2025-1502")
	fakeRej := &fakeCVEVerifyRunner{verifyFn: func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
		return cveauto.VerifyResult{
			CVEID: cveID, VerificationID: opts.VerificationID, DocID: docID, DocVersion: 1,
			DocContentHash: hashA, EvidenceManifestHash: hashB,
			Verdict: domain.VerificationVerdictRejected, GatePassed: false, Promoted: false,
			Reasons: []string{"claim_unsupported"}, Confidence: 0.4, Score: 0.5,
			Warnings: []domain.AutoWarning{{Code: domain.AutoWarningSourceUnavailable, Detail: "SECRET_REJ_DETAIL"}},
		}, nil
	}}
	hRej.eng.CVEVerify = fakeRej
	rejVer := "ver_" + uuid.NewString()
	_, _, err = hRej.eng.EnqueueCVEVerify(hRej.ctx, "CVE-2025-1502", "auto", rejVer, &cveauto.VerificationBinding{
		DocID: docID, DocVersion: 1, DocContentHash: hashA, EvidenceManifestHash: hashB,
	}, false)
	require.NoError(t, err)
	rjob := hRej.claimJob("worker-cve")
	require.NoError(t, hRej.eng.HandleJob(hRej.ctx, *rjob))
	rst, err := hRej.st.GetAutoVerifyState(hRej.ctx, "CVE-2025-1502")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageRejected, rst.Stage)
	assert.Equal(t, `["source_unavailable"]`, rst.WarningCodesJSON)
	assert.Equal(t, 1, rst.WarningCount)
	assertNoSecretInAutoState(t, hRej, "CVE-2025-1502", "SECRET_REJ_DETAIL")
	rvevs, err := hRej.st.ListEventsFiltered(hRej.ctx, store.EventFilter{Kind: EventCVEVerifyRun, Limit: 20})
	require.NoError(t, err)
	require.Len(t, rvevs, 1)
	assert.NotContains(t, rvevs[0].PayloadJSON, "SECRET_REJ_DETAIL")
	rm := decodeEventMap(t, rvevs[0].PayloadJSON)
	assert.Equal(t, "rejected", rm["verdict"])
	assert.Equal(t, false, rm["gate_passed"])

	// Research validation failure -> needs_review with backoff and code-only
	// event/state (no free-form warning/error fields).
	hFail := newHarness(t)
	seedAutoCandidate(t, hFail, "CVE-2025-1503")
	hFail.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
		return cveauto.ResearchResult{
			CVEID: cveID, RunID: opts.RunID,
			Warnings: []domain.AutoWarning{{Code: domain.AutoWarningRateLimited, Detail: "SECRET_FAIL_WARNING_DETAIL"}},
		}, agents.ErrCVEResearchNeedsReview
	}}
	failRun := "cres_" + uuid.NewString()
	_, _, err = hFail.eng.EnqueueCVEResearch(hFail.ctx, "CVE-2025-1503", "auto", failRun, false)
	require.NoError(t, err)
	fjob := hFail.claimJob("worker-cve")
	err = hFail.eng.HandleJob(hFail.ctx, *fjob)
	require.Error(t, err)
	require.ErrorIs(t, err, agents.ErrCVEResearchNeedsReview)
	fst, err := hFail.st.GetAutoVerifyState(hFail.ctx, "CVE-2025-1503")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageNeedsReview, fst.Stage)
	assert.Equal(t, "research_rejected", fst.LastError)
	assert.Equal(t, `["rate_limited"]`, fst.WarningCodesJSON)
	assert.Equal(t, 1, fst.WarningCount)
	assert.Equal(t, hFail.now.Add(15*time.Minute), fst.NextRetryAt)
	assertNoSecretInAutoState(t, hFail, "CVE-2025-1503", "SECRET_FAIL_WARNING_DETAIL")
	frun, err := hFail.st.GetResearchRun(hFail.ctx, failRun)
	require.NoError(t, err)
	assert.Equal(t, domain.ResearchRunNeedsReview, frun.Status)
	assert.NotEmpty(t, frun.Error)
	assert.NotContains(t, frun.Error, "\n")
	ferns, err := hFail.st.ListEventsFiltered(hFail.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
	require.NoError(t, err)
	require.Len(t, ferns, 1)
	assert.NotContains(t, ferns[0].PayloadJSON, "SECRET_FAIL_WARNING_DETAIL")
	assert.NotContains(t, ferns[0].PayloadJSON, `"error"`)
	assert.NotContains(t, ferns[0].PayloadJSON, `"warnings"`)
	fm := decodeEventMap(t, ferns[0].PayloadJSON)
	assert.Equal(t, "needs_review", fm["status"])
	assert.Equal(t, []any{"research_rejected"}, fm["reason_codes"])
	assert.Equal(t, []any{"rate_limited"}, fm["warning_codes"])
	assert.EqualValues(t, 1, fm["warning_count"])

	// Cancellation never reports ready and does not enqueue verify.
	hCancel := newHarness(t)
	seedAutoCandidate(t, hCancel, "CVE-2025-1504")
	hCancel.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
		return cveauto.ResearchResult{CVEID: cveID, RunID: opts.RunID}, context.Canceled
	}}
	hCancel.eng.CVEVerify = &fakeCVEVerifyRunner{}
	cancelRun := "cres_" + uuid.NewString()
	_, _, err = hCancel.eng.EnqueueCVEResearch(hCancel.ctx, "CVE-2025-1504", "manual", cancelRun, false)
	require.NoError(t, err)
	cjob := hCancel.claimJob("worker-cve")
	err = hCancel.eng.HandleJob(hCancel.ctx, *cjob)
	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled)
	cst, err := hCancel.st.GetAutoVerifyState(hCancel.ctx, "CVE-2025-1504")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageResearchFailed, cst.Stage)
	assert.Equal(t, "context_canceled", cst.LastError)
	assert.NotEqual(t, domain.AutoVerifyStageResearchReady, cst.Stage)
	assert.NotEqual(t, domain.AutoVerifyStageVerifyQueued, cst.Stage)
	activeV, err := hCancel.st.ListActiveJobsByKind(hCancel.ctx, JobKindCVEVerify)
	require.NoError(t, err)
	assert.Empty(t, activeV)

	// Research skipped because doc already verified skips verify enqueue too.
	hSkip := newHarness(t)
	seedAutoCandidate(t, hSkip, "CVE-2025-1505")
	seedAutoReadyDoc(t, hSkip, "CVE-2025-1505", "verified", "ai_verifier", hashA, hashB)
	hSkip.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
		return cveauto.ResearchResult{
			CVEID: cveID, RunID: opts.RunID, DocID: "kdoc_CVE-2025-1505", DocVersion: 1,
			DocContentHash: hashA, EvidenceManifestHash: hashB,
			Status: domain.DistillStatusReady, Skipped: true, Reason: "verified",
		}, nil
	}}
	hSkip.eng.CVEVerify = &fakeCVEVerifyRunner{}
	skipRun := "cres_" + uuid.NewString()
	_, _, err = hSkip.eng.EnqueueCVEResearch(hSkip.ctx, "CVE-2025-1505", "manual", skipRun, false)
	require.NoError(t, err)
	sjob := hSkip.claimJob("worker-cve")
	require.NoError(t, hSkip.eng.HandleJob(hSkip.ctx, *sjob))
	activeV, err = hSkip.st.ListActiveJobsByKind(hSkip.ctx, JobKindCVEVerify)
	require.NoError(t, err)
	assert.Empty(t, activeV)
	sst, err := hSkip.st.GetAutoVerifyState(hSkip.ctx, "CVE-2025-1505")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageVerifiedAI, sst.Stage)
	sevs, err := hSkip.st.ListEventsFiltered(hSkip.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
	require.NoError(t, err)
	require.Len(t, sevs, 1)
	sm := decodeEventMap(t, sevs[0].PayloadJSON)
	assert.Equal(t, true, sm["skipped"])
	assert.Contains(t, sm["reason_codes"], "verified")
}

type failingCVEJobPromoter struct {
	err error
}

func (p *failingCVEJobPromoter) PromoteAIVerified(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
	return domain.DistillDoc{}, p.err
}

type realCVEVerifyFixture struct {
	h       *harness
	svc     *cveauto.Service
	cveID   string
	docID   string
	runID   string
	binding *cveauto.VerificationBinding
}

func setupRealCVEVerifyFixture(t *testing.T, cveID string) *realCVEVerifyFixture {
	t.Helper()
	h := newHarness(t)
	seedAutoCandidate(t, h, cveID)
	seedAutoVerifySettings(t, h, nil)
	now := *h.now
	require.NoError(t, h.st.CreateProviderProfile(h.ctx, domain.ProviderProfile{
		ID: "profile-1", Name: "Provider 1", Protocol: domain.ProtocolOpenAIChat,
		BaseURL: "https://provider.example.test/v1", DefaultModel: "research-model",
		Models: []string{"research-model"}, Status: "active", CreatedAt: now, UpdatedAt: now,
	}))
	arts := &artifacts.Store{
		Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"),
		Now: func() time.Time { return *h.now },
	}
	text := []byte("Authoritative NVD advisory for " + cveID + ": an HTTP parameter reaches a shell sink.")
	art, err := arts.PutOrReuse(h.ctx, "run-cve-verify", "cve_auto:"+cveID+":nvd:1", "untrusted", "application/json", text)
	require.NoError(t, err)
	manifest := hash64("b")
	evidenceID := "ev_" + uuid.NewString()
	evidenceURL := "https://nvd.nist.gov/vuln/detail/" + cveID
	require.NoError(t, h.st.UpsertAutoEvidence(h.ctx, domain.AutoEvidence{
		ID: evidenceID, CVEID: cveID, SourceKey: "nvd", URL: evidenceURL, URLHash: hash64("1"),
		Title: "NVD record " + cveID, MediaType: "application/json", ArtifactID: art.ID,
		RawSHA256: art.SHA256, TextSHA256: art.SHA256, TextBytes: len(text),
		Truncated: false, Stale: false, HTTPStatus: 200, LicenseNote: "",
		WarningsJSON: "[]", ProvenanceJSON: "{}",
		FetchedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	citation := agents.DistillerCitation{
		Title: "NVD record " + cveID, URL: evidenceURL, ArtifactID: art.ID, SHA256: art.SHA256,
	}
	claims := []agents.ResearchClaim{{
		ClaimID: "clm_root_cause", Target: "root_cause",
		Statement:   "The request parameter reaches a shell sink without validation.",
		EvidenceIDs: []string{evidenceID}, Citations: []agents.DistillerCitation{citation}, Confidence: 0.9,
	}}
	claimsRaw, err := json.Marshal(claims)
	require.NoError(t, err)
	out := agents.DistillerOutput{
		SchemaVersion: "1", CVEID: cveID, Title: "Command injection " + cveID,
		VulnClass: "command_injection", CWE: []string{"CWE-78"}, CAPEC: []string{"CAPEC-88"},
		RootCause:         "The request parameter reaches a shell sink without validation.",
		AffectedComponent: "Example Server /api/run", Preconditions: []string{"Network access"},
		AttackPrimitive: "Command injection", DataFlow: "HTTP parameter to shell command",
		ExploitationMethodology: []string{"Identify the forwarding endpoint."},
		Constraints:             []string{"Handler reachable."}, FailureModes: []string{"Parameter escaped."},
		Detection: "Unexpected shell process creation.", Remediation: "Upgrade and avoid shell invocation.",
		References: []agents.DistillerReference{{Title: citation.Title, URL: citation.URL, ArtifactID: citation.ArtifactID, SHA256: citation.SHA256}},
		Confidence: 0.82, UnresolvedGaps: []string{"No public exploit reviewed."},
		AttackIdeas: []agents.DistillerIdea{}, FutureTargetHypotheses: []string{"Other CGI handlers."},
	}
	outRaw, err := json.Marshal(out)
	require.NoError(t, err)
	docID := "kdoc_" + cveID
	knowledgeID := "ki_" + cveID
	_, err = h.st.DB().ExecContext(h.ctx, `INSERT INTO knowledge_items
		(id, kind, title, trust, created_at, updated_at, visibility) VALUES (?,?,?,?,?,?,?)`,
		knowledgeID, "kb_cve", "Item "+cveID, "derived",
		now.UTC().Format(cveAutoSQLTimeLayout), now.UTC().Format(cveAutoSQLTimeLayout), "provisional")
	require.NoError(t, err)
	doc := domain.DistillDoc{
		ID: docID, CVEID: cveID, Status: domain.DistillStatusReady, Version: 1,
		SourceHash: manifest, Model: "research-model",
		PromptVersion: domain.AutoVerifyResearchPromptVersion, SchemaVersion: domain.DistillSchemaVersion,
		ProviderProfileID: "profile-1", Trust: domain.KnowledgeTrustDerived,
		KnowledgeItemID: knowledgeID,
		Title:           out.Title, VulnClass: out.VulnClass, RootCause: out.RootCause,
		AffectedComponent: out.AffectedComponent, AttackPrimitive: out.AttackPrimitive,
		DataFlow: out.DataFlow, Detection: out.Detection, Remediation: out.Remediation,
		Confidence: out.Confidence, DocJSON: string(outRaw),
		CreatedAt: now, UpdatedAt: now, CompletedAt: now,
	}
	doc.ContentHash = attackkb.ContentHashForDoc(doc)
	require.NotEmpty(t, doc.ContentHash)
	require.NoError(t, h.st.PublishDistillDoc(h.ctx, doc, nil))
	runID := "cres_" + uuid.NewString()
	require.NoError(t, h.st.CreateResearchRun(h.ctx, domain.ResearchRun{
		ID: runID, CVEID: cveID, Trigger: domain.DistillTriggerAuto,
		Status: domain.ResearchRunCompleted, RequestedBy: "cve_auto",
		ResearchProviderProfileID: "profile-1", ResearchModel: "research-model",
		ResearchPromptVersion: domain.AutoVerifyResearchPromptVersion,
		ResearchSchemaVersion: agents.CVEResearchSchemaVersion,
		PromptSHA256:          agents.CVEResearchPromptHash(), SkillHashesJSON: "[]",
		EvidenceManifestHash: manifest, EvidenceIDsJSON: `["` + evidenceID + `"]`,
		DocID: docID, DocVersion: 1, DocContentHash: doc.ContentHash,
		ClaimsJSON: string(claimsRaw), WarningsJSON: "[]", UsageRecordIDsJSON: "[]",
		CreatedAt: now, StartedAt: now, CompletedAt: now, UpdatedAt: now,
	}))
	verOut := agents.VerificationOutput{
		SchemaVersion: agents.CVEVerifySchemaVersion, CVEID: cveID,
		DocContentHash: doc.ContentHash, EvidenceManifestHash: manifest,
		Verdict: "verified", Confidence: 0.95,
		Claims: []agents.VerificationClaim{{
			ClaimID: "clm_root_cause", Verdict: "supported",
			Explanation: "The supplied evidence supports the claim.",
			EvidenceIDs: []string{evidenceID},
			Citations:   []agents.DistillerCitation{citation}, Confidence: 0.9,
		}},
		Contradictions: []string{}, Hallucinations: []string{},
		CitationErrors: []string{}, CatalogErrors: []string{}, Notes: []string{},
	}
	verRaw, err := json.Marshal(verOut)
	require.NoError(t, err)
	gw := &fakeGateway{script: func(req gateway.CallRequest, index int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: string(verRaw), StopReason: "stop"}, nil
	}}
	set := agents.NewSet(gw)
	set.Now = func() time.Time { return *h.now }
	set.Nonce = func() string { return "nonce-real-cve-verify" }
	svc := &cveauto.Service{
		Store: h.st, Artifacts: arts, Agents: set,
		Redactor: vault.NewRedactor(), Now: func() time.Time { return *h.now },
	}
	h.eng.CVEVerify = svc
	return &realCVEVerifyFixture{
		h: h, svc: svc, cveID: cveID, docID: docID, runID: runID,
		binding: &cveauto.VerificationBinding{
			DocID: docID, DocVersion: 1,
			DocContentHash: doc.ContentHash, EvidenceManifestHash: manifest,
		},
	}
}

func countCVEVerifyEventsForID(t *testing.T, st *store.Store, verificationID string) int {
	t.Helper()
	rows, err := st.DB().Query(`SELECT payload_json FROM events WHERE kind=?`, EventCVEVerifyRun)
	require.NoError(t, err)
	defer rows.Close()
	count := 0
	for rows.Next() {
		var raw string
		require.NoError(t, rows.Scan(&raw))
		var payload cveVerifyEventPayload
		if json.Unmarshal([]byte(raw), &payload) == nil && payload.VerificationID == verificationID {
			count++
		}
	}
	require.NoError(t, rows.Err())
	return count
}

func TestCVEVerifyRealServicePromotionFailureEmitsSingleEvent(t *testing.T) {
	t.Run("promoter failure", func(t *testing.T) {
		fx := setupRealCVEVerifyFixture(t, "CVE-2025-9901")
		fx.svc.Promoter = &failingCVEJobPromoter{err: errors.New("promoter unavailable for test")}
		verID := "ver_" + uuid.NewString()
		_, created, err := fx.h.eng.EnqueueCVEVerify(fx.h.ctx, fx.cveID, "manual", verID, fx.binding, false)
		require.NoError(t, err)
		require.True(t, created)
		job := fx.h.claimJob("worker-cve")
		err = fx.h.eng.HandleJob(fx.h.ctx, *job)
		require.Error(t, err)
		require.ErrorIs(t, err, cveauto.ErrPromotionPending)
		assert.Equal(t, 1, countCVEVerifyEventsForID(t, fx.h.st, verID))
		st, serr := fx.h.st.GetAutoVerifyState(fx.h.ctx, fx.cveID)
		require.NoError(t, serr)
		assert.Equal(t, domain.AutoVerifyStagePromotionPending, st.Stage)
		assert.Equal(t, "promotion_pending", st.LastError)
		assert.False(t, st.NextRetryAt.IsZero())
	})
	t.Run("nil promoter", func(t *testing.T) {
		fx := setupRealCVEVerifyFixture(t, "CVE-2025-9902")
		verID := "ver_" + uuid.NewString()
		_, created, err := fx.h.eng.EnqueueCVEVerify(fx.h.ctx, fx.cveID, "manual", verID, fx.binding, false)
		require.NoError(t, err)
		require.True(t, created)
		job := fx.h.claimJob("worker-cve")
		err = fx.h.eng.HandleJob(fx.h.ctx, *job)
		require.Error(t, err)
		require.ErrorIs(t, err, cveauto.ErrAutoVerifyUnavailable)
		assert.Equal(t, 1, countCVEVerifyEventsForID(t, fx.h.st, verID))
		st, serr := fx.h.st.GetAutoVerifyState(fx.h.ctx, fx.cveID)
		require.NoError(t, serr)
		assert.Equal(t, domain.AutoVerifyStagePromotionPending, st.Stage)
		assert.Equal(t, "promoter_unavailable", st.LastError)
		assert.False(t, st.NextRetryAt.IsZero())
	})
}

func TestCVEResearchVerifyVerifiedDocSkips(t *testing.T) {
	hashA, hashB := hash64("a"), hash64("b")

	t.Run("research operator verified skip", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9501"
		seedAutoCandidate(t, h, cveID)
		seedAutoReadyDoc(t, h, cveID, "verified", "operator", hashA, hashB)
		h.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
			return cveauto.ResearchResult{
				CVEID: cveID, RunID: opts.RunID, DocID: "kdoc_" + cveID, DocVersion: 1,
				DocContentHash: hashA, EvidenceManifestHash: hashB,
				Status: domain.DistillStatusReady, Skipped: true, Reason: "verified",
			}, nil
		}}
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		_, _, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", "cres_"+uuid.NewString(), false)
		require.NoError(t, err)
		job := h.claimJob("worker-cve")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageVerificationPassed, st.Stage)
		assert.NotEqual(t, domain.AutoVerifyStageInconclusive, st.Stage)
		assert.NotEqual(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
		vjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEVerify)
		require.NoError(t, err)
		assert.Empty(t, vjobs)
		evs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, evs, 1)
		payload := decodeEventMap(t, evs[0].PayloadJSON)
		assert.Contains(t, payload["reason_codes"], "verified_operator")
	})

	t.Run("research ai verified skip", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9502"
		seedAutoCandidate(t, h, cveID)
		seedAutoReadyDoc(t, h, cveID, "verified", "ai_verifier", hashA, hashB)
		h.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
			return cveauto.ResearchResult{
				CVEID: cveID, RunID: opts.RunID, DocID: "kdoc_" + cveID, DocVersion: 1,
				DocContentHash: hashA, EvidenceManifestHash: hashB,
				Status: domain.DistillStatusReady, Skipped: true, Reason: "verified",
			}, nil
		}}
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		_, _, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", "cres_"+uuid.NewString(), false)
		require.NoError(t, err)
		job := h.claimJob("worker-cve")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
		evs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEResearchRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, evs, 1)
		payload := decodeEventMap(t, evs[0].PayloadJSON)
		assert.Contains(t, payload["reason_codes"], "verified_ai")
	})

	t.Run("verify operator verified skip", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9503"
		seedAutoCandidate(t, h, cveID)
		seedAutoReadyDoc(t, h, cveID, "verified", "operator", hashA, hashB)
		verify := &fakeCVEVerifyRunner{verifyFn: func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
			return cveauto.VerifyResult{
				CVEID: cveID, VerificationID: opts.VerificationID,
				Skipped: true, Reasons: []string{"verified_operator"},
			}, nil
		}}
		h.eng.CVEVerify = verify
		verID := "ver_" + uuid.NewString()
		_, _, err := h.eng.EnqueueCVEVerify(h.ctx, cveID, "manual", verID, &cveauto.VerificationBinding{
			DocID: "kdoc_" + cveID, DocVersion: 1, DocContentHash: hashA, EvidenceManifestHash: hashB,
		}, false)
		require.NoError(t, err)
		job := h.claimJob("worker-cve")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageVerificationPassed, st.Stage)
		assert.NotEqual(t, domain.AutoVerifyStageInconclusive, st.Stage)
		assert.NotEqual(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
		vevs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEVerifyRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, vevs, 1)
		ev := decodeEventMap(t, vevs[0].PayloadJSON)
		assert.Equal(t, "verified", ev["verdict"])
		assert.Equal(t, true, ev["gate_passed"])
		assert.Equal(t, false, ev["promoted"])
		assert.Contains(t, ev["reason_codes"], "verified_operator")
	})

	t.Run("verify ai verified skip and race promotion", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9504"
		seedAutoCandidate(t, h, cveID)
		seedAutoReadyDoc(t, h, cveID, "derived", "", hashA, hashB)
		verify := &fakeCVEVerifyRunner{verifyFn: func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
			// Simulate another worker promoting the doc concurrently while this
			// verifier attempt was in flight; service returns Skipped with empty
			// verdict.
			_, uerr := h.st.DB().ExecContext(ctx, `UPDATE cve_distill_docs
				SET trust='verified', verified_by='ai_verifier', verified_at=?
				WHERE cve_id=?`, h.now.UTC().Format(cveAutoSQLTimeLayout), cveID)
			require.NoError(t, uerr)
			return cveauto.VerifyResult{CVEID: cveID, VerificationID: opts.VerificationID, Skipped: true}, nil
		}}
		h.eng.CVEVerify = verify
		verID := "ver_" + uuid.NewString()
		_, _, err := h.eng.EnqueueCVEVerify(h.ctx, cveID, "manual", verID, &cveauto.VerificationBinding{
			DocID: "kdoc_" + cveID, DocVersion: 1, DocContentHash: hashA, EvidenceManifestHash: hashB,
		}, false)
		require.NoError(t, err)
		job := h.claimJob("worker-cve")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
		assert.NotEqual(t, domain.AutoVerifyStageInconclusive, st.Stage)
		vevs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: EventCVEVerifyRun, Limit: 20})
		require.NoError(t, err)
		require.Len(t, vevs, 1)
		ev := decodeEventMap(t, vevs[0].PayloadJSON)
		assert.Equal(t, "verified", ev["verdict"])
		assert.Equal(t, true, ev["gate_passed"])
		assert.Equal(t, true, ev["promoted"])
		assert.Contains(t, ev["reason_codes"], "verified_ai")
	})
}

func TestCVEResearchRecheckReopensTerminalStates(t *testing.T) {
	hashA, hashB := hash64("a"), hash64("b")
	for i, stage := range []domain.AutoVerifyStage{
		domain.AutoVerifyStageRejected, domain.AutoVerifyStageInconclusive, domain.AutoVerifyStageVerificationPassed,
	} {
		t.Run(string(stage), func(t *testing.T) {
			h := newHarness(t)
			cveID := fmt.Sprintf("CVE-2025-960%d", i+1)
			seedAutoCandidate(t, h, cveID)
			seedAutoState(t, h, domain.AutoVerifyState{
				CVEID: cveID, Stage: stage, Attempts: 2, LastError: "prior",
				WarningCodesJSON: `["timeout"]`, WarningCount: 1,
			})
			research := &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
				return cveauto.ResearchResult{
					CVEID: cveID, RunID: opts.RunID, DocID: "kdoc_" + cveID, DocVersion: 1,
					DocContentHash: hashA, EvidenceManifestHash: hashB,
					Status: domain.DistillStatusReady, Skipped: true, Reason: "research_cache",
				}, nil
			}}
			h.eng.CVEResearch = research
			h.eng.CVEVerify = &fakeCVEVerifyRunner{}
			runID := "cres_" + uuid.NewString()
			payload, err := json.Marshal(CVEResearchJobPayload{CVEID: cveID, Trigger: "recheck", RunID: runID})
			require.NoError(t, err)
			require.NoError(t, h.eng.HandleJob(h.ctx, queue.Job{
				ID: "j-recheck", Kind: JobKindCVEResearch, LeaseOwner: "w", Payload: payload,
			}))
			calls := research.snapshot()
			require.Len(t, calls, 1)
			assert.True(t, calls[0].Opts.Force, "recheck must bypass research cache/force")
			vjobs, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEVerify)
			require.NoError(t, err)
			require.Len(t, vjobs, 1, "recheck must revisit terminal states by enqueueing verify")
			var vp CVEVerifyJobPayload
			require.NoError(t, json.Unmarshal(vjobs[0].Payload, &vp))
			assert.True(t, vp.Force)
			assert.Equal(t, "recheck", vp.Trigger)
			st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
			require.NoError(t, err)
			assert.Equal(t, domain.AutoVerifyStageVerifyQueued, st.Stage)
		})
	}

	t.Run("verify recheck passes force", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9610"
		seedAutoCandidate(t, h, cveID)
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStageRejected, Attempts: 1,
		})
		verify := &fakeCVEVerifyRunner{verifyFn: func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
			return cveauto.VerifyResult{
				CVEID: cveID, VerificationID: opts.VerificationID,
				Verdict: domain.VerificationVerdictRejected, GatePassed: false,
			}, nil
		}}
		h.eng.CVEVerify = verify
		payload, err := json.Marshal(CVEVerifyJobPayload{CVEID: cveID, Trigger: "recheck"})
		require.NoError(t, err)
		require.NoError(t, h.eng.HandleJob(h.ctx, queue.Job{
			ID: "j-vrecheck", Kind: JobKindCVEVerify, LeaseOwner: "w", Payload: payload,
		}))
		calls := verify.verifySnapshot()
		require.Len(t, calls, 1)
		assert.True(t, calls[0].Opts.Force, "recheck must force Verify")
	})
}

func TestCVEVerifyCrossCVEPromotionRetryRejected(t *testing.T) {
	h := newHarness(t)
	seedAutoCandidate(t, h, "CVE-2025-9651")
	seedAutoCandidate(t, h, "CVE-2025-9652")
	verID := "ver_" + uuid.NewString()
	seedAutoVerification(t, h, verID, "CVE-2025-9652", "kdoc_CVE-2025-9652", true, false)
	seedAutoState(t, h, domain.AutoVerifyState{
		CVEID: "CVE-2025-9651", Stage: domain.AutoVerifyStagePromotionPending,
		Attempts: 1, LastVerificationID: verID, LastError: "promotion_pending",
	})
	before, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-9651")
	require.NoError(t, err)
	verify := &fakeCVEVerifyRunner{}
	h.eng.CVEVerify = verify
	payload, err := json.Marshal(CVEVerifyJobPayload{
		CVEID: "CVE-2025-9651", Trigger: "auto", VerificationID: verID,
	})
	require.NoError(t, err)
	err = h.eng.HandleJob(h.ctx, queue.Job{
		ID: "j-cross", Kind: JobKindCVEVerify, LeaseOwner: "w", Payload: payload,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, cveauto.ErrVerificationBindingMismatch)
	assert.Empty(t, verify.verifySnapshot())
	assert.Empty(t, verify.retrySnapshot())
	after, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-9651")
	require.NoError(t, err)
	assert.Equal(t, before.Stage, after.Stage)
	assert.Equal(t, before.Attempts, after.Attempts)
	assert.Equal(t, before.LastVerificationID, after.LastVerificationID)
	assert.Equal(t, before.LastError, after.LastError)
	assert.Equal(t, before.UpdatedAt, after.UpdatedAt)

	// Non-promotion path with a cross-CVE verification id also fails closed
	// without mutating state or invoking the verifier.
	h2 := newHarness(t)
	seedAutoCandidate(t, h2, "CVE-2025-9653")
	seedAutoCandidate(t, h2, "CVE-2025-9654")
	ver2 := "ver_" + uuid.NewString()
	seedAutoVerification(t, h2, ver2, "CVE-2025-9654", "kdoc_CVE-2025-9654", true, false)
	seedAutoState(t, h2, domain.AutoVerifyState{
		CVEID: "CVE-2025-9653", Stage: domain.AutoVerifyStageVerifyQueued, LastVerificationID: ver2,
	})
	before2, err := h2.st.GetAutoVerifyState(h2.ctx, "CVE-2025-9653")
	require.NoError(t, err)
	verify2 := &fakeCVEVerifyRunner{}
	h2.eng.CVEVerify = verify2
	payload2, err := json.Marshal(CVEVerifyJobPayload{
		CVEID: "CVE-2025-9653", Trigger: "auto", VerificationID: ver2,
	})
	require.NoError(t, err)
	err = h2.eng.HandleJob(h2.ctx, queue.Job{
		ID: "j-cross2", Kind: JobKindCVEVerify, LeaseOwner: "w", Payload: payload2,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, cveauto.ErrVerificationBindingMismatch)
	assert.Empty(t, verify2.verifySnapshot())
	assert.Empty(t, verify2.retrySnapshot())
	after2, err := h2.st.GetAutoVerifyState(h2.ctx, "CVE-2025-9653")
	require.NoError(t, err)
	assert.Equal(t, before2.Stage, after2.Stage)
	assert.Equal(t, before2.LastVerificationID, after2.LastVerificationID)
}

func TestCVEResearchBackoffProgressionAndManualBatchBudgetOverage(t *testing.T) {
	t.Run("failure backoff scales with attempts", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9751"
		seedAutoCandidate(t, h, cveID)
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStageResearchFailed, Attempts: 1,
			WarningCodesJSON: `[]`, WarningCount: 0,
		})
		h.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
			return cveauto.ResearchResult{
				CVEID: cveID, RunID: opts.RunID,
				Warnings: []domain.AutoWarning{{Code: domain.AutoWarningTimeout}},
			}, errors.New("research transport failure")
		}}
		_, _, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "auto", "cres_"+uuid.NewString(), false)
		require.NoError(t, err)
		job := h.claimJob("worker-cve")
		err = h.eng.HandleJob(h.ctx, *job)
		require.Error(t, err)
		st, serr := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, serr)
		assert.Equal(t, domain.AutoVerifyStageResearchFailed, st.Stage)
		assert.Equal(t, 2, st.Attempts)
		assert.Equal(t, "research_failed", st.LastError)
		assert.Equal(t, h.now.Add(30*time.Minute), st.NextRetryAt)
		assert.Equal(t, `["timeout"]`, st.WarningCodesJSON)
		assert.Equal(t, 1, st.WarningCount)
	})

	t.Run("manual batch bypasses exhausted budget and records anchor overage", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		cveID := "CVE-2025-9752"
		seedAutoCandidate(t, h, cveID)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.Enabled = false
			s.TokenBudgetPerRun = 10
			s.LastRunAt = h.now.Add(-time.Hour)
		})
		_, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
			RunID: "cres_budget", AgentRole: agents.RoleCVEResearcher,
			ProviderProfileID: "profile-1", Model: "research-model",
			InputTokens: 1000, OutputTokens: 100, TotalTokens: 1100,
			CreatedAt: h.now.Add(-30 * time.Minute),
		})
		require.NoError(t, err)
		batchID, enqueued, skipped, err := h.eng.EnqueueCVEResearchBatch(h.ctx, []string{cveID}, "batch", 1, false)
		require.NoError(t, err)
		assert.NotEmpty(t, batchID)
		assert.Equal(t, 1, enqueued)
		assert.Zero(t, skipped)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 1)
		settings, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, *h.now, settings.LastRunAt, "manual overage advances the budget anchor")
	})

	t.Run("manual single bypasses exhausted budget and records anchor overage", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		cveID := "CVE-2025-9753"
		seedAutoCandidate(t, h, cveID)
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.Enabled = false
			s.TokenBudgetPerRun = 10
			s.LastRunAt = h.now.Add(-time.Hour)
		})
		_, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
			RunID: "cres_budget_single", AgentRole: agents.RoleCVEResearcher,
			ProviderProfileID: "profile-1", Model: "research-model",
			InputTokens: 1000, OutputTokens: 100, TotalTokens: 1100,
			CreatedAt: h.now.Add(-30 * time.Minute),
		})
		require.NoError(t, err)
		runID := "cres_" + uuid.NewString()
		_, created, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", runID, false)
		require.NoError(t, err)
		require.True(t, created)
		active, err := h.st.ListActiveJobsByKind(h.ctx, JobKindCVEResearch)
		require.NoError(t, err)
		require.Len(t, active, 1)
		settings, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, *h.now, settings.LastRunAt, "manual single overage advances the budget anchor")
		st, sterr := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, sterr)
		assert.Equal(t, domain.AutoVerifyStageResearchQueued, st.Stage)

		// Idempotent duplicate (created=false) must not advance the anchor again.
		*h.now = h.now.Add(2 * time.Minute)
		_, created, err = h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", runID, false)
		require.NoError(t, err)
		assert.False(t, created)
		settings, err = h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		assert.True(t, settings.LastRunAt.Equal(h.now.Add(-2*time.Minute)), "duplicate manual enqueue must not advance the anchor")
	})

	t.Run("non-manual enqueue does not advance budget anchor by itself", func(t *testing.T) {
		h := newHarness(t)
		h.eng.CVEResearch = &fakeCVEResearchRunner{}
		cveID := "CVE-2025-9754"
		seedAutoCandidate(t, h, cveID)
		oldNow := *h.now
		seedAutoVerifySettings(t, h, func(s *domain.AutoVerifySettings) {
			s.TokenBudgetPerRun = 10
			s.LastRunAt = oldNow.Add(-time.Hour)
		})
		_, created, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "auto", "cres_"+uuid.NewString(), false)
		require.NoError(t, err)
		require.True(t, created)
		settings, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		assert.Equal(t, oldNow.Add(-time.Hour), settings.LastRunAt, "scheduler-owned auto enqueue leaves anchor accounting to scheduler")
	})
}

func TestCVEStateRacesDoNotClobberTerminalStates(t *testing.T) {
	hashA, hashB := hash64("a"), hash64("b")

	t.Run("research completion preserves concurrent verified_ai state", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9701"
		seedAutoCandidate(t, h, cveID)
		h.eng.CVEVerify = &fakeCVEVerifyRunner{}
		h.eng.CVEResearch = &fakeCVEResearchRunner{fn: func(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error) {
			now := *h.now
			require.NoError(t, h.st.UpsertAutoVerifyState(ctx, domain.AutoVerifyState{
				CVEID: cveID, Stage: domain.AutoVerifyStageVerifiedAI, Attempts: 3,
				LastVerificationID: "ver_" + uuid.NewString(), WarningCodesJSON: "[]", WarningCount: 0,
				CreatedAt: now, UpdatedAt: now,
			}))
			return cveauto.ResearchResult{
				CVEID: cveID, RunID: opts.RunID, DocID: "kdoc_" + cveID, DocVersion: 1,
				DocContentHash: hashA, EvidenceManifestHash: hashB, Status: domain.DistillStatusReady,
			}, nil
		}}
		_, _, err := h.eng.EnqueueCVEResearch(h.ctx, cveID, "manual", "cres_"+uuid.NewString(), false)
		require.NoError(t, err)
		job := h.claimJob("worker-cve")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
		assert.Equal(t, 3, st.Attempts)
	})

	t.Run("mark running aborts on protected terminal state", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9702"
		seedAutoCandidate(t, h, cveID)
		seedAutoState(t, h, domain.AutoVerifyState{
			CVEID: cveID, Stage: domain.AutoVerifyStageRejected, Attempts: 2,
			WarningCodesJSON: `["timeout"]`, WarningCount: 1,
		})
		research := &fakeCVEResearchRunner{}
		h.eng.CVEResearch = research
		payload, err := json.Marshal(CVEResearchJobPayload{
			CVEID: cveID, Trigger: "manual", RunID: "cres_" + uuid.NewString(),
		})
		require.NoError(t, err)
		err = h.eng.HandleJob(h.ctx, queue.Job{
			ID: "j-race-run", Kind: JobKindCVEResearch, LeaseOwner: "w", Payload: payload,
		})
		require.Error(t, err)
		require.ErrorIs(t, err, errCVEStateConflict)
		assert.Empty(t, research.snapshot(), "must abort before invoking research")
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageRejected, st.Stage)
		assert.Equal(t, 2, st.Attempts)
		assert.Equal(t, `["timeout"]`, st.WarningCodesJSON)
	})

	t.Run("verify completion preserves concurrent terminal verification", func(t *testing.T) {
		h := newHarness(t)
		cveID := "CVE-2025-9703"
		seedAutoCandidate(t, h, cveID)
		otherVer := "ver_" + uuid.NewString()
		verify := &fakeCVEVerifyRunner{verifyFn: func(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error) {
			now := *h.now
			require.NoError(t, h.st.UpsertAutoVerifyState(ctx, domain.AutoVerifyState{
				CVEID: cveID, Stage: domain.AutoVerifyStageVerifiedAI, Attempts: 5,
				LastVerificationID: otherVer, WarningCodesJSON: "[]", WarningCount: 0,
				CreatedAt: now, UpdatedAt: now,
			}))
			return cveauto.VerifyResult{
				CVEID: cveID, VerificationID: opts.VerificationID,
				Verdict: domain.VerificationVerdictRejected, GatePassed: false,
			}, nil
		}}
		h.eng.CVEVerify = verify
		verID := "ver_" + uuid.NewString()
		_, _, err := h.eng.EnqueueCVEVerify(h.ctx, cveID, "manual", verID, nil, false)
		require.NoError(t, err)
		job := h.claimJob("worker-cve")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		st, err := h.st.GetAutoVerifyState(h.ctx, cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
		assert.Equal(t, otherVer, st.LastVerificationID)
		assert.Equal(t, 5, st.Attempts)
	})
}

func TestCVEResearchPromotionRetryAndAbandonedRepair(t *testing.T) {
	h := newHarness(t)
	seedAutoCandidate(t, h, "CVE-2025-1601")
	verID := "ver_" + uuid.NewString()
	seedAutoVerification(t, h, verID, "CVE-2025-1601", "kdoc_CVE-2025-1601", true, false)
	seedAutoState(t, h, domain.AutoVerifyState{
		CVEID: "CVE-2025-1601", Stage: domain.AutoVerifyStagePromotionPending,
		Attempts: 1, NextRetryAt: h.now.Add(-time.Minute), LastVerificationID: verID,
		LastAttemptedAt: h.now.Add(-time.Hour),
	})
	verify := &fakeCVEVerifyRunner{retryFn: func(ctx context.Context, verificationID string) (cveauto.VerifyResult, error) {
		return cveauto.VerifyResult{
			CVEID: "CVE-2025-1601", VerificationID: verificationID,
			DocID: "kdoc_CVE-2025-1601", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b"),
			Verdict: domain.VerificationVerdictVerified, GatePassed: true, Promoted: true,
			Warnings: []domain.AutoWarning{{Code: domain.AutoWarningStaleCacheFallback, Detail: "SECRET_RETRY_DETAIL"}},
		}, nil
	}}
	h.eng.CVEVerify = verify
	jobID, created, err := h.eng.EnqueueCVEVerify(h.ctx, "CVE-2025-1601", "auto", verID, nil, false)
	require.NoError(t, err)
	require.True(t, created)
	job := h.claimJob("worker-cve")
	require.Equal(t, jobID, job.ID)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))
	assert.Empty(t, verify.verifySnapshot(), "promotion retry must not call verifier")
	retries := verify.retrySnapshot()
	require.Len(t, retries, 1)
	assert.Equal(t, verID, retries[0])
	st, err := h.st.GetAutoVerifyState(h.ctx, "CVE-2025-1601")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageVerifiedAI, st.Stage)
	assert.Equal(t, `["stale_cache_fallback"]`, st.WarningCodesJSON)
	assert.Equal(t, 1, st.WarningCount)
	assertNoSecretInAutoState(t, h, "CVE-2025-1601", "SECRET_RETRY_DETAIL")

	// Promotion retry determined solely by state promotion_pending (no persisted
	// verification row, e.g. fake runner) still invokes RetryPromotion.
	hStateRetry := newHarness(t)
	seedAutoCandidate(t, hStateRetry, "CVE-2025-1606")
	stateRetryID := "ver_" + uuid.NewString()
	seedAutoState(t, hStateRetry, domain.AutoVerifyState{
		CVEID: "CVE-2025-1606", Stage: domain.AutoVerifyStagePromotionPending,
		Attempts: 1, LastVerificationID: stateRetryID,
	})
	stateRetryVerify := &fakeCVEVerifyRunner{retryFn: func(ctx context.Context, verificationID string) (cveauto.VerifyResult, error) {
		return cveauto.VerifyResult{
			CVEID: "CVE-2025-1606", VerificationID: verificationID,
			DocID: "kdoc_CVE-2025-1606", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b"),
			Verdict: domain.VerificationVerdictVerified, GatePassed: true, Promoted: true,
		}, nil
	}}
	hStateRetry.eng.CVEVerify = stateRetryVerify
	_, created, err = hStateRetry.eng.EnqueueCVEVerify(hStateRetry.ctx, "CVE-2025-1606", "auto", stateRetryID, nil, false)
	require.NoError(t, err)
	require.True(t, created)
	stateJob := hStateRetry.claimJob("worker-cve")
	require.NoError(t, hStateRetry.eng.HandleJob(hStateRetry.ctx, *stateJob))
	assert.Empty(t, stateRetryVerify.verifySnapshot())
	require.Len(t, stateRetryVerify.retrySnapshot(), 1)
	require.Equal(t, stateRetryID, stateRetryVerify.retrySnapshot()[0])
	stateRetryResult, err := hStateRetry.st.GetAutoVerifyState(hStateRetry.ctx, "CVE-2025-1606")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageVerifiedAI, stateRetryResult.Stage)

	// Promotion retry failure leaves promotion_pending with backoff; no model call.
	hFail := newHarness(t)
	seedAutoCandidate(t, hFail, "CVE-2025-1602")
	verFail := "ver_" + uuid.NewString()
	seedAutoVerification(t, hFail, verFail, "CVE-2025-1602", "kdoc_CVE-2025-1602", true, false)
	failVerify := &fakeCVEVerifyRunner{retryFn: func(ctx context.Context, verificationID string) (cveauto.VerifyResult, error) {
		return cveauto.VerifyResult{
			CVEID: "CVE-2025-1602", VerificationID: verificationID,
			DocID: "kdoc_CVE-2025-1602", DocVersion: 1, DocContentHash: hash64("a"), EvidenceManifestHash: hash64("b"),
			Verdict: domain.VerificationVerdictVerified, GatePassed: true, Promoted: false,
			Reasons: []string{"promotion_pending"},
		}, cveauto.ErrPromotionPending
	}}
	hFail.eng.CVEVerify = failVerify
	_, _, err = hFail.eng.EnqueueCVEVerify(hFail.ctx, "CVE-2025-1602", "auto", verFail, nil, false)
	require.NoError(t, err)
	fjob := hFail.claimJob("worker-cve")
	err = hFail.eng.HandleJob(hFail.ctx, *fjob)
	require.Error(t, err)
	require.ErrorIs(t, err, cveauto.ErrPromotionPending)
	fst, err := hFail.st.GetAutoVerifyState(hFail.ctx, "CVE-2025-1602")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStagePromotionPending, fst.Stage)
	assert.Equal(t, "promotion_pending", fst.LastError)
	assert.Equal(t, hFail.now.Add(15*time.Minute), fst.NextRetryAt)
	assert.Empty(t, failVerify.verifySnapshot())

	// Abandoned research_running state/run repair without enqueuing a repair job.
	hRepair := newHarness(t)
	hRepair.eng.CVEResearch = &fakeCVEResearchRunner{}
	now := *hRepair.now
	seedAutoCandidate(t, hRepair, "CVE-2025-1603")
	oldRunID := "cres_" + uuid.NewString()
	require.NoError(t, hRepair.st.CreateResearchRun(hRepair.ctx, domain.ResearchRun{
		ID: oldRunID, CVEID: "CVE-2025-1603", Trigger: domain.DistillTriggerAuto,
		Status: domain.ResearchRunRunning, RequestedBy: "cve_auto",
		CreatedAt: now.Add(-2 * time.Hour), StartedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
	}))
	seedAutoState(t, hRepair, domain.AutoVerifyState{
		CVEID: "CVE-2025-1603", Stage: domain.AutoVerifyStageResearchRunning,
		Attempts: 1, LastResearchRunID: oldRunID,
		WarningCodesJSON: `["rate_limited"]`, WarningCount: 1,
		UpdatedAt: now.Add(-2 * time.Hour), CreatedAt: now.Add(-2 * time.Hour),
	})
	// State with an active live queued job must not be repaired.
	seedAutoCandidate(t, hRepair, "CVE-2025-1604")
	seedAutoState(t, hRepair, domain.AutoVerifyState{
		CVEID: "CVE-2025-1604", Stage: domain.AutoVerifyStageVerifyRunning,
		UpdatedAt: now.Add(-2 * time.Hour), CreatedAt: now.Add(-2 * time.Hour),
	})
	_, err = hRepair.q.Enqueue(hRepair.ctx, JobKindCVEVerify, []byte(`{"cve_id":"CVE-2025-1604","trigger":"auto"}`), now)
	require.NoError(t, err)
	beforeJobs, err := hRepair.st.ListActiveJobsByKind(hRepair.ctx, JobKindCVEVerify)
	require.NoError(t, err)
	require.Len(t, beforeJobs, 1)

	// Disabled scheduling still repairs lost states and never enqueues repairs.
	seedAutoVerifySettings(t, hRepair, func(s *domain.AutoVerifySettings) { s.Enabled = false })
	n, err := hRepair.eng.ScheduleCVEResearch(hRepair.ctx)
	require.NoError(t, err)
	assert.Zero(t, n)
	rst, err := hRepair.st.GetAutoVerifyState(hRepair.ctx, "CVE-2025-1603")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageResearchFailed, rst.Stage)
	assert.Equal(t, "run_abandoned", rst.LastError)
	assert.Equal(t, now.Add(15*time.Minute), rst.NextRetryAt)
	assert.Equal(t, `["rate_limited"]`, rst.WarningCodesJSON)
	assert.Equal(t, 1, rst.WarningCount)
	failedRun, err := hRepair.st.GetResearchRun(hRepair.ctx, oldRunID)
	require.NoError(t, err)
	assert.Equal(t, domain.ResearchRunFailed, failedRun.Status)
	assert.NotEmpty(t, failedRun.Error)
	liveState, err := hRepair.st.GetAutoVerifyState(hRepair.ctx, "CVE-2025-1604")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageVerifyRunning, liveState.Stage)
	jobsAfter, err := hRepair.st.ListActiveJobsByKind(hRepair.ctx, JobKindCVEVerify)
	require.NoError(t, err)
	assert.Len(t, jobsAfter, 1, "repair must not enqueue duplicate jobs")

	// Verify_running with no active job is requeued safely after backoff.
	hVR := newHarness(t)
	hVR.eng.CVEResearch = &fakeCVEResearchRunner{}
	seedAutoCandidate(t, hVR, "CVE-2025-1605")
	seedAutoReadyDoc(t, hVR, "CVE-2025-1605", "derived", "", hash64("a"), hash64("b"))
	seedAutoState(t, hVR, domain.AutoVerifyState{
		CVEID: "CVE-2025-1605", Stage: domain.AutoVerifyStageVerifyRunning,
		Attempts: 1, UpdatedAt: hVR.now.Add(-2 * time.Hour), CreatedAt: hVR.now.Add(-2 * time.Hour),
		WarningCodesJSON: `["timeout"]`, WarningCount: 1,
	})
	seedAutoVerifySettings(t, hVR, nil)
	n, err = hVR.eng.ScheduleCVEResearch(hVR.ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "verify_running repair sets future retry backoff before requeueing")
	vrst, err := hVR.st.GetAutoVerifyState(hVR.ctx, "CVE-2025-1605")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStageResearchReady, vrst.Stage)
	assert.Equal(t, "verify_run_abandoned", vrst.LastError)
	assert.Equal(t, `["timeout"]`, vrst.WarningCodesJSON)
	assert.Equal(t, 1, vrst.WarningCount)
	assert.True(t, vrst.NextRetryAt.After(*hVR.now))
}

func TestCVEJobsNilServiceFailClosed(t *testing.T) {
	h := newHarness(t)
	err := h.eng.HandleJob(h.ctx, queue.Job{
		ID: "j-nil-research", Kind: JobKindCVEResearch, LeaseOwner: "w",
		Payload: []byte(`{"cve_id":"CVE-2025-1701","trigger":"auto"}`),
	})
	require.ErrorIs(t, err, cveauto.ErrAutoVerifyUnavailable)
	err = h.eng.HandleJob(h.ctx, queue.Job{
		ID: "j-nil-verify", Kind: JobKindCVEVerify, LeaseOwner: "w",
		Payload: []byte(`{"cve_id":"CVE-2025-1701","trigger":"auto"}`),
	})
	require.ErrorIs(t, err, cveauto.ErrAutoVerifyUnavailable)
	_, err = h.eng.ScheduleCVEResearch(h.ctx)
	require.ErrorIs(t, err, cveauto.ErrAutoVerifyUnavailable)

	// Strict dispatch decoding rejects unknown/trailing/partial payloads.
	for _, raw := range []string{
		`{}`,
		`{"cve_id":"CVE-2025-1701","trigger":"auto","bogus":1}`,
		`{"cve_id":"CVE-2025-1701","trigger":"auto"} trailing`,
	} {
		err := h.eng.HandleJob(h.ctx, queue.Job{ID: "j-bad", Kind: JobKindCVEResearch, LeaseOwner: "w", Payload: []byte(raw)})
		require.Error(t, err)
	}
	for _, raw := range []string{
		`{}`,
		`{"cve_id":"CVE-2025-1701","trigger":"auto","doc_id":"kdoc_x"}`,
		`{"cve_id":"CVE-2025-1701","trigger":"auto","verification_id":"bad"}`,
	} {
		err := h.eng.HandleJob(h.ctx, queue.Job{ID: "j-bad", Kind: JobKindCVEVerify, LeaseOwner: "w", Payload: []byte(raw)})
		require.Error(t, err)
	}
}

func assertEventAllowlist(t *testing.T, raw string, allowed map[string]bool) {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &m))
	for key := range m {
		require.True(t, allowed[key], "unexpected event payload field %q (payload=%s)", key, raw)
	}
	for _, forbidden := range []string{"warnings", "error", "errors", "detail", "message", "content", "prompt", "note", "secrets", "text", "warning_detail", "warning_details"} {
		_, exists := m[forbidden]
		require.False(t, exists, "forbidden event field %q", forbidden)
	}
}

func decodeEventMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &m))
	return m
}

func assertNoSecretInAutoState(t *testing.T, h *harness, cveID, secret string) {
	t.Helper()
	row := h.st.DB().QueryRow(`SELECT stage, COALESCE(last_error,''), COALESCE(warning_codes_json,''),
		COALESCE(doc_id,''), COALESCE(doc_content_hash,''), COALESCE(evidence_manifest_hash,'')
		FROM cve_auto_states WHERE cve_id=?`, cveID)
	var stage, lastErr, codes, docID, contentHash, manifestHash string
	require.NoError(t, row.Scan(&stage, &lastErr, &codes, &docID, &contentHash, &manifestHash))
	for _, value := range []string{stage, lastErr, codes, docID, contentHash, manifestHash} {
		require.NotContains(t, value, secret)
	}
	var parsed []string
	require.NoError(t, json.Unmarshal([]byte(codes), &parsed))
	prev := ""
	for _, code := range parsed {
		require.True(t, domain.AutoWarningCode(code).Valid())
		if prev != "" {
			require.Greater(t, code, prev, "warning codes must be sorted and unique")
		}
		prev = code
	}
}

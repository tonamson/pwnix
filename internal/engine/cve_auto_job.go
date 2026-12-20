package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/cveauto"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Queue job kinds for the automated CVE research/verification pipeline.
const (
	JobKindCVEResearch = "cve_research"
	JobKindCVEVerify   = "cve_verify"
)

// Event kinds emitted by the CVE auto-verify queue jobs. Payloads contain only
// IDs, hashes, statuses/enums, counts, numeric scores and stable codes.
const (
	EventCVEResearchRun = "cve_research_run"
	EventCVEVerifyRun   = "cve_verify_run"
)

const (
	cveAutoMaxRunIDLen      = 128
	researchCacheReason     = "research_cache"
	cveAutoMaxErrorRunes    = 500
	cveAutoDefaultBatchSize = 10
	cveAutoDefaultMaxOutput = 16384
	cveAutoSQLTimeLayout    = "2006-01-02T15:04:05.000000000Z"
)

var (
	cveAutoResearchRunIDPattern  = regexp.MustCompile(`^cres_[A-Za-z0-9_-]+$`)
	cveAutoVerificationIDPattern = regexp.MustCompile(`^ver_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	cveAutoDocIDPattern          = regexp.MustCompile(`^kdoc_[A-Za-z0-9_-]+$`)
	cveAutoSHA256Pattern         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cveAutoReasonCodePattern     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)
)

// CVEResearchJobPayload is the strict payload of a "cve_research" job.
type CVEResearchJobPayload struct {
	CVEID   string `json:"cve_id"`
	Trigger string `json:"trigger"`
	RunID   string `json:"run_id,omitempty"`
	Force   bool   `json:"force,omitempty"`
}

// CVEVerifyJobPayload is the strict payload of a "cve_verify" job. The four
// binding fields (doc_id, doc_version, doc_content_hash, evidence_manifest_hash)
// are all-or-none.
type CVEVerifyJobPayload struct {
	CVEID                string `json:"cve_id"`
	Trigger              string `json:"trigger"`
	VerificationID       string `json:"verification_id,omitempty"`
	DocID                string `json:"doc_id,omitempty"`
	DocVersion           int    `json:"doc_version,omitempty"`
	DocContentHash       string `json:"doc_content_hash,omitempty"`
	EvidenceManifestHash string `json:"evidence_manifest_hash,omitempty"`
	Force                bool   `json:"force,omitempty"`
}

// CVEResearchRunner runs the research orchestration service. *cveauto.Service
// satisfies it; tests inject fakes.
type CVEResearchRunner interface {
	Research(ctx context.Context, cveID string, opts cveauto.ResearchOptions) (cveauto.ResearchResult, error)
}

// CVEVerifyRunner runs independent verification and promotion repair.
// *cveauto.Service satisfies it; tests inject fakes.
type CVEVerifyRunner interface {
	Verify(ctx context.Context, cveID string, opts cveauto.VerifyOptions) (cveauto.VerifyResult, error)
	RetryPromotion(ctx context.Context, verificationID string) (cveauto.VerifyResult, error)
}

// CVEResearchPrefetcher runs deterministic bounded evidence prefetch for the
// scheduler batch. *cveauto.Service satisfies it.
type CVEResearchPrefetcher interface {
	PrefetchEvidence(ctx context.Context, cveIDs []string, opts cveauto.FetchOptions) (cveauto.BatchFetchResult, error)
}

var (
	_ CVEResearchRunner     = (*cveauto.Service)(nil)
	_ CVEVerifyRunner       = (*cveauto.Service)(nil)
	_ CVEResearchPrefetcher = (*cveauto.Service)(nil)
)

// ValidateCVEResearchPayload normalizes and strictly validates a cve_research
// payload: canonical CVE id, auto|manual|batch|recheck trigger, optional
// cres_<token> run id, bool force flag.
func ValidateCVEResearchPayload(p CVEResearchJobPayload) (CVEResearchJobPayload, error) {
	p.CVEID = strings.ToUpper(strings.TrimSpace(p.CVEID))
	p.Trigger = strings.ToLower(strings.TrimSpace(p.Trigger))
	p.RunID = strings.TrimSpace(p.RunID)
	if !distillJobCVEPattern.MatchString(p.CVEID) {
		return p, fmt.Errorf("engine: cve_research cve_id %q must match CVE-YYYY-NNNN", p.CVEID)
	}
	switch domain.DistillTrigger(p.Trigger) {
	case domain.DistillTriggerAuto, domain.DistillTriggerManual,
		domain.DistillTriggerBatch, domain.DistillTriggerRecheck:
	default:
		return p, fmt.Errorf("engine: invalid cve_research trigger %q (must be auto|manual|batch|recheck)", p.Trigger)
	}
	if p.RunID != "" {
		if len(p.RunID) > cveAutoMaxRunIDLen || !cveAutoResearchRunIDPattern.MatchString(p.RunID) {
			return p, fmt.Errorf("engine: cve_research run_id %q must match cres_<id>", p.RunID)
		}
	}
	return p, nil
}

// ValidateCVEVerifyPayload normalizes and strictly validates a cve_verify
// payload: canonical CVE id, valid trigger, optional strict ver_<uuid>
// verification id, all-or-none binding group with valid prefixes/lowercase
// SHA-256 hashes and bool force flag.
func ValidateCVEVerifyPayload(p CVEVerifyJobPayload) (CVEVerifyJobPayload, error) {
	p.CVEID = strings.ToUpper(strings.TrimSpace(p.CVEID))
	p.Trigger = strings.ToLower(strings.TrimSpace(p.Trigger))
	p.VerificationID = strings.TrimSpace(p.VerificationID)
	p.DocID = strings.TrimSpace(p.DocID)
	p.DocContentHash = strings.TrimSpace(p.DocContentHash)
	p.EvidenceManifestHash = strings.TrimSpace(p.EvidenceManifestHash)
	if !distillJobCVEPattern.MatchString(p.CVEID) {
		return p, fmt.Errorf("engine: cve_verify cve_id %q must match CVE-YYYY-NNNN", p.CVEID)
	}
	switch domain.DistillTrigger(p.Trigger) {
	case domain.DistillTriggerAuto, domain.DistillTriggerManual,
		domain.DistillTriggerBatch, domain.DistillTriggerRecheck:
	default:
		return p, fmt.Errorf("engine: invalid cve_verify trigger %q (must be auto|manual|batch|recheck)", p.Trigger)
	}
	if p.VerificationID != "" && !cveAutoVerificationIDPattern.MatchString(p.VerificationID) {
		return p, fmt.Errorf("engine: cve_verify verification_id %q must match ver_<uuid>", p.VerificationID)
	}
	if p.DocVersion < 0 {
		return p, errors.New("engine: cve_verify doc_version must be >= 1 when binding is present")
	}
	docSet := p.DocID != ""
	versionSet := p.DocVersion != 0
	hashSet := p.DocContentHash != ""
	manifestSet := p.EvidenceManifestHash != ""
	anyBinding := docSet || versionSet || hashSet || manifestSet
	allBinding := docSet && versionSet && hashSet && manifestSet
	if anyBinding && !allBinding {
		return p, errors.New("engine: cve_verify binding fields doc_id, doc_version, doc_content_hash and evidence_manifest_hash must be provided together")
	}
	if allBinding {
		if len(p.DocID) > 128 || !cveAutoDocIDPattern.MatchString(p.DocID) {
			return p, fmt.Errorf("engine: cve_verify doc_id %q must match kdoc_<id>", p.DocID)
		}
		if p.DocVersion < 1 {
			return p, errors.New("engine: cve_verify doc_version must be >= 1")
		}
		if !cveAutoSHA256Pattern.MatchString(p.DocContentHash) {
			return p, errors.New("engine: cve_verify doc_content_hash must be 64 lowercase hex characters")
		}
		if !cveAutoSHA256Pattern.MatchString(p.EvidenceManifestHash) {
			return p, errors.New("engine: cve_verify evidence_manifest_hash must be 64 lowercase hex characters")
		}
	} else {
		p.DocID = ""
		p.DocVersion = 0
		p.DocContentHash = ""
		p.EvidenceManifestHash = ""
	}
	return p, nil
}

func decodeCVEResearchJobPayload(raw []byte) (CVEResearchJobPayload, error) {
	var p CVEResearchJobPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return p, errors.New("unexpected trailing JSON")
		}
		return p, fmt.Errorf("unexpected trailing data: %w", err)
	}
	return ValidateCVEResearchPayload(p)
}

func decodeCVEVerifyJobPayload(raw []byte) (CVEVerifyJobPayload, error) {
	var p CVEVerifyJobPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return p, errors.New("unexpected trailing JSON")
		}
		return p, fmt.Errorf("unexpected trailing data: %w", err)
	}
	return ValidateCVEVerifyPayload(p)
}

type cveAutoAtomicEnqueuer interface {
	EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
}

func sameCVEResearchJob(cveID, runID string) func([]byte) bool {
	return func(raw []byte) bool {
		var p CVEResearchJobPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(p.CVEID), cveID) &&
			strings.TrimSpace(p.RunID) == runID
	}
}

func sameCVEVerifyJob(cveID, verificationID string) func([]byte) bool {
	return func(raw []byte) bool {
		var p CVEVerifyJobPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(p.CVEID), cveID) &&
			strings.TrimSpace(p.VerificationID) == verificationID
	}
}

// EnqueueCVEResearch enqueues one cve_research job idempotently per
// (cve_id, run_id). An active queued/leased job for the same pair returns its
// ID with created=false; a different run id gets its own job/run row.
func (e *Engine) EnqueueCVEResearch(ctx context.Context, cveID, trigger, runID string, force bool) (string, bool, error) {
	if e == nil || e.Queue == nil {
		return "", false, errors.New("engine: queue is not configured")
	}
	if e.CVEResearch == nil {
		return "", false, cveauto.ErrAutoVerifyUnavailable
	}
	p, err := ValidateCVEResearchPayload(CVEResearchJobPayload{
		CVEID: cveID, Trigger: trigger, RunID: runID, Force: force,
	})
	if err != nil {
		return "", false, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", false, fmt.Errorf("engine: encode cve_research job payload: %w", err)
	}
	now := e.now().UTC()
	e.cveAutoEnqueueMu.Lock()
	defer e.cveAutoEnqueueMu.Unlock()
	var jobID string
	var created bool
	if atomicQ, ok := e.Queue.(cveAutoAtomicEnqueuer); ok {
		id, wasCreated, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCVEResearch, raw, e.now(), sameCVEResearchJob(p.CVEID, p.RunID))
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_research job: %w", qerr)
		}
		jobID, created = id, wasCreated
	} else {
		if e.Store == nil {
			return "", false, errors.New("engine: store is not configured")
		}
		active, aerr := e.Store.ListActiveJobsByKind(ctx, JobKindCVEResearch)
		if aerr != nil {
			return "", false, fmt.Errorf("engine: list active cve_research jobs: %w", aerr)
		}
		same := sameCVEResearchJob(p.CVEID, p.RunID)
		for _, job := range active {
			if same(job.Payload) {
				return job.ID, false, nil
			}
		}
		id, qerr := e.Queue.Enqueue(ctx, JobKindCVEResearch, raw, e.now())
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_research job: %w", qerr)
		}
		jobID, created = id, true
	}
	if created {
		if err := e.markCVEStateQueued(ctx, p.CVEID, domain.AutoVerifyStageResearchQueued, p.RunID, "", nil, now); err != nil {
			return jobID, true, err
		}
		// Manual single research bypasses scheduler pause/backlog/budget gates
		// and records budget anchor overage like manual batch/D1 manual compile.
		if p.Trigger == string(domain.DistillTriggerManual) {
			if err := e.recordManualCVEResearchOverage(ctx); err != nil {
				return jobID, true, err
			}
		}
	}
	return jobID, created, nil
}

// recordManualCVEResearchOverage advances the auto-verify budget anchor when a
// manual single-CVE research job is created under a positive token budget.
// It deliberately does not run for scheduler enqueues (the scheduler manages
// its own window anchor) or for idempotent duplicates (created=false).
func (e *Engine) recordManualCVEResearchOverage(ctx context.Context) error {
	if e == nil || e.Store == nil {
		return nil
	}
	settings, err := e.Store.GetAutoVerifySettings(ctx)
	if err != nil {
		return fmt.Errorf("engine: load auto verify settings: %w", err)
	}
	if settings == nil || settings.TokenBudgetPerRun <= 0 {
		return nil
	}
	if err := e.Store.UpdateAutoVerifyLastRun(ctx, e.now()); err != nil {
		return fmt.Errorf("engine: update auto verify budget anchor: %w", err)
	}
	return nil
}

// EnqueueCVEResearchBatch creates one batch_id and enqueues deduplicated CVE
// research jobs with distinct cres_ run rows/counters (hard cap 50). Manual
// batches bypass scheduler pause/backlog/budget gates and record their
// budget anchor overage like D1 manual compile.
func (e *Engine) EnqueueCVEResearchBatch(ctx context.Context, cveIDs []string, trigger string, limit int, force bool) (string, int, int, error) {
	if e == nil || e.Store == nil {
		return "", 0, 0, errors.New("engine: store is not configured")
	}
	if e.Queue == nil {
		return "", 0, 0, errors.New("engine: queue is not configured")
	}
	if e.CVEResearch == nil {
		return "", 0, 0, cveauto.ErrAutoVerifyUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	trigger = strings.ToLower(strings.TrimSpace(trigger))
	if trigger == "" {
		trigger = string(domain.DistillTriggerBatch)
	}
	if !domain.DistillTrigger(trigger).Valid() {
		return "", 0, 0, fmt.Errorf("engine: invalid cve_research trigger %q (must be auto|manual|batch|recheck)", trigger)
	}
	if len(cveIDs) == 0 {
		return "", 0, 0, errors.New("engine: cve_research batch requires at least one CVE id")
	}
	settings, err := e.Store.GetAutoVerifySettings(ctx)
	if err != nil {
		return "", 0, 0, fmt.Errorf("engine: load auto verify settings: %w", err)
	}
	if limit <= 0 {
		limit = settings.BatchSize
	}
	if limit <= 0 {
		limit = cveAutoDefaultBatchSize
	}
	if limit > 50 {
		limit = 50
	}
	seen := make(map[string]struct{}, len(cveIDs))
	selected := make([]string, 0, limit)
	skipped := 0
	for _, raw := range cveIDs {
		p, verr := ValidateCVEResearchPayload(CVEResearchJobPayload{
			CVEID: raw, Trigger: trigger, Force: force,
		})
		if verr != nil {
			return "", 0, 0, verr
		}
		if _, ok := seen[p.CVEID]; ok {
			skipped++
			continue
		}
		seen[p.CVEID] = struct{}{}
		if len(selected) >= limit {
			skipped++
			continue
		}
		selected = append(selected, p.CVEID)
	}
	if len(selected) == 0 {
		return "", 0, 0, errors.New("engine: cve_research batch requires at least one CVE id")
	}
	batchID := "cbatch_" + uuid.NewString()
	now := e.now().UTC()
	enqueued := 0
	for _, cveID := range selected {
		runID := "cres_" + uuid.NewString()
		run := domain.ResearchRun{
			ID:          runID,
			BatchID:     batchID,
			CVEID:       cveID,
			Trigger:     domain.DistillTrigger(trigger),
			Status:      domain.ResearchRunQueued,
			RequestedBy: "operator",
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if cerr := e.Store.CreateResearchRun(ctx, run); cerr != nil {
			return batchID, enqueued, skipped, fmt.Errorf("engine: create cve_research run for %s: %w", cveID, cerr)
		}
		_, created, qerr := e.EnqueueCVEResearch(ctx, cveID, trigger, runID, force)
		if qerr != nil {
			if runPtr, gerr := e.Store.GetResearchRun(ctx, runID); gerr == nil && runPtr != nil {
				runPtr.Status = domain.ResearchRunFailed
				runPtr.Error = "enqueue failed"
				completed := e.now().UTC()
				runPtr.CompletedAt = completed
				runPtr.UpdatedAt = completed
				if runPtr.StartedAt.IsZero() {
					runPtr.StartedAt = runPtr.CreatedAt
				}
				_ = e.Store.UpdateResearchRun(ctx, *runPtr)
			}
			return batchID, enqueued, skipped, qerr
		}
		if created {
			enqueued++
		} else {
			skipped++
		}
	}
	if enqueued > 0 && settings.TokenBudgetPerRun > 0 {
		if uerr := e.Store.UpdateAutoVerifyLastRun(ctx, e.now()); uerr != nil {
			return batchID, enqueued, skipped, fmt.Errorf("engine: update auto verify budget anchor: %w", uerr)
		}
	}
	return batchID, enqueued, skipped, nil
}

// EnqueueCVEVerify enqueues one cve_verify job idempotently per (cve_id,
// verification_id). verification_id may be empty for current-doc scheduler /
// manual verification; binding may be nil for the same current-doc target.
func (e *Engine) EnqueueCVEVerify(ctx context.Context, cveID, trigger, verificationID string, binding *cveauto.VerificationBinding, force bool) (string, bool, error) {
	return e.enqueueCVEVerify(ctx, cveID, trigger, verificationID, binding, force, nil)
}

func (e *Engine) enqueueCVEVerify(ctx context.Context, cveID, trigger, verificationID string, binding *cveauto.VerificationBinding, force bool, stateGuard func(*domain.AutoVerifyState) bool) (string, bool, error) {
	if e == nil || e.Queue == nil {
		return "", false, errors.New("engine: queue is not configured")
	}
	if e.CVEVerify == nil {
		return "", false, cveauto.ErrAutoVerifyUnavailable
	}
	payload := CVEVerifyJobPayload{
		CVEID: cveID, Trigger: trigger, VerificationID: verificationID, Force: force,
	}
	if binding != nil {
		payload.DocID = binding.DocID
		payload.DocVersion = binding.DocVersion
		payload.DocContentHash = binding.DocContentHash
		payload.EvidenceManifestHash = binding.EvidenceManifestHash
	}
	p, err := ValidateCVEVerifyPayload(payload)
	if err != nil {
		return "", false, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", false, fmt.Errorf("engine: encode cve_verify job payload: %w", err)
	}
	now := e.now().UTC()
	e.cveAutoEnqueueMu.Lock()
	defer e.cveAutoEnqueueMu.Unlock()
	var jobID string
	var created bool
	if atomicQ, ok := e.Queue.(cveAutoAtomicEnqueuer); ok {
		id, wasCreated, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCVEVerify, raw, e.now(), sameCVEVerifyJob(p.CVEID, p.VerificationID))
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_verify job: %w", qerr)
		}
		jobID, created = id, wasCreated
	} else {
		if e.Store == nil {
			return "", false, errors.New("engine: store is not configured")
		}
		active, aerr := e.Store.ListActiveJobsByKind(ctx, JobKindCVEVerify)
		if aerr != nil {
			return "", false, fmt.Errorf("engine: list active cve_verify jobs: %w", aerr)
		}
		same := sameCVEVerifyJob(p.CVEID, p.VerificationID)
		for _, job := range active {
			if same(job.Payload) {
				return job.ID, false, nil
			}
		}
		id, qerr := e.Queue.Enqueue(ctx, JobKindCVEVerify, raw, e.now())
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_verify job: %w", qerr)
		}
		jobID, created = id, true
	}
	if created {
		var b *cveauto.VerificationBinding
		if p.DocID != "" {
			b = &cveauto.VerificationBinding{
				DocID: p.DocID, DocVersion: p.DocVersion,
				DocContentHash: p.DocContentHash, EvidenceManifestHash: p.EvidenceManifestHash,
			}
		}
		if stateGuard != nil {
			// Internal pipeline enqueue: only mark verify_queued while the
			// state is still a research completion stage; a concurrent worker
			// may already have advanced it to verify_running/terminal.
			if _, serr := e.casAutoState(ctx, p.CVEID, now, stateGuard, func(st *domain.AutoVerifyState) {
				st.Stage = domain.AutoVerifyStageVerifyQueued
				st.LastError = ""
				st.NextRetryAt = time.Time{}
				st.LastAttemptedAt = now
				if p.VerificationID != "" {
					st.LastVerificationID = p.VerificationID
				}
				if b != nil {
					st.DocID = b.DocID
					st.DocVersion = b.DocVersion
					st.DocContentHash = b.DocContentHash
					st.EvidenceManifestHash = b.EvidenceManifestHash
				}
			}); serr != nil {
				return jobID, true, serr
			}
		} else if err := e.markCVEStateQueued(ctx, p.CVEID, domain.AutoVerifyStageVerifyQueued, "", p.VerificationID, b, now); err != nil {
			return jobID, true, err
		}
	}
	return jobID, created, nil
}

// --- Auto-verify state helpers ---

func normalizeAutoStateWarningFields(st *domain.AutoVerifyState) {
	if st == nil {
		return
	}
	codes := []string{}
	if trimmed := strings.TrimSpace(st.WarningCodesJSON); strings.HasPrefix(trimmed, "[") {
		var raw []string
		if err := json.Unmarshal([]byte(trimmed), &raw); err == nil {
			seen := map[string]bool{}
			for _, code := range raw {
				if domain.AutoWarningCode(code).Valid() && !seen[code] {
					seen[code] = true
					codes = append(codes, code)
				}
			}
		}
	}
	sort.Strings(codes)
	encoded, err := json.Marshal(codes)
	if err != nil {
		encoded = []byte("[]")
	}
	st.WarningCodesJSON = string(encoded)
	if len(codes) == 0 {
		st.WarningCount = 0
	} else if st.WarningCount < len(codes) {
		st.WarningCount = len(codes)
	}
}

func setAutoStateWarnings(st *domain.AutoVerifyState, warnings []domain.AutoWarning) {
	if st == nil {
		return
	}
	valid := make([]domain.AutoWarning, 0, len(warnings))
	for _, w := range warnings {
		if w.Code.Valid() {
			valid = append(valid, w)
		}
	}
	codes := domain.WarningCodes(valid)
	if codes == nil {
		codes = []string{}
	}
	encoded, err := json.Marshal(codes)
	if err != nil {
		encoded = []byte("[]")
	}
	st.WarningCodesJSON = string(encoded)
	st.WarningCount = len(valid)
}

func cookAutoWarningCodes(warnings []domain.AutoWarning) []string {
	valid := make([]domain.AutoWarning, 0, len(warnings))
	for _, w := range warnings {
		if w.Code.Valid() {
			valid = append(valid, w)
		}
	}
	return domain.WarningCodes(valid)
}

func normalizeStableCodes(codes []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range codes {
		code := strings.ToLower(strings.TrimSpace(raw))
		if !cveAutoReasonCodePattern.MatchString(code) || seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

func (e *Engine) loadAutoState(ctx context.Context, cveID string) (*domain.AutoVerifyState, error) {
	st, err := e.Store.GetAutoVerifyState(ctx, cveID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("engine: load auto verify state %s: %w", cveID, err)
	}
	return st, nil
}

func (e *Engine) updateAutoState(ctx context.Context, cveID string, existing *domain.AutoVerifyState, now time.Time, mutate func(*domain.AutoVerifyState)) error {
	now = now.UTC()
	var st domain.AutoVerifyState
	if existing != nil {
		st = *existing
	} else {
		st = domain.AutoVerifyState{CVEID: cveID, Stage: domain.AutoVerifyStageIdle, WarningCodesJSON: "[]"}
	}
	st.CVEID = cveID
	if st.CreatedAt.IsZero() {
		st.CreatedAt = now
	} else {
		st.CreatedAt = st.CreatedAt.UTC()
	}
	if now.Before(st.CreatedAt) {
		now = st.CreatedAt
	}
	if mutate != nil {
		mutate(&st)
	}
	if st.Stage == "" {
		st.Stage = domain.AutoVerifyStageIdle
	}
	st.UpdatedAt = now
	if !st.NextRetryAt.IsZero() {
		st.NextRetryAt = st.NextRetryAt.UTC()
		if st.NextRetryAt.Before(st.CreatedAt) {
			st.NextRetryAt = st.CreatedAt
		}
	}
	if !st.LastAttemptedAt.IsZero() {
		st.LastAttemptedAt = st.LastAttemptedAt.UTC()
		if st.LastAttemptedAt.Before(st.CreatedAt) {
			st.LastAttemptedAt = st.CreatedAt
		}
	}
	if st.Attempts < 0 {
		st.Attempts = 0
	}
	normalizeAutoStateWarningFields(&st)
	return e.Store.UpsertAutoVerifyState(ctx, st)
}

func (e *Engine) markCVEStateQueued(ctx context.Context, cveID string, stage domain.AutoVerifyStage, runID, verificationID string, binding *cveauto.VerificationBinding, now time.Time) error {
	existing, err := e.loadAutoState(ctx, cveID)
	if err != nil {
		return err
	}
	targetStage := stage
	// A promotion retry job keeps the promotion_pending stage so the verify
	// handler recognizes the RetryPromotion path even when no verification row
	// has been persisted yet (for example with a fake runner in unit tests).
	if stage == domain.AutoVerifyStageVerifyQueued && verificationID != "" &&
		existing != nil && existing.Stage == domain.AutoVerifyStagePromotionPending {
		targetStage = domain.AutoVerifyStagePromotionPending
	}
	return e.updateAutoState(ctx, cveID, existing, now, func(st *domain.AutoVerifyState) {
		st.Stage = targetStage
		st.LastError = ""
		st.NextRetryAt = time.Time{}
		st.LastAttemptedAt = now
		if stage == domain.AutoVerifyStageResearchQueued {
			if runID != "" {
				st.LastResearchRunID = runID
			}
		} else if verificationID != "" {
			st.LastVerificationID = verificationID
		}
		if binding != nil {
			st.DocID = binding.DocID
			st.DocVersion = binding.DocVersion
			st.DocContentHash = binding.DocContentHash
			st.EvidenceManifestHash = binding.EvidenceManifestHash
		}
		// Queued transitions carry no free-form warnings; normalization always
		// writes sorted unique stable codes + count.
	})
}

var errCVEStateConflict = errors.New("engine: cve auto state transition conflict")

func cveAutoTerminalVerificationStage(stage domain.AutoVerifyStage) bool {
	switch stage {
	case domain.AutoVerifyStageVerifiedAI, domain.AutoVerifyStageRejected,
		domain.AutoVerifyStageInconclusive, domain.AutoVerifyStageVerificationPassed:
		return true
	}
	return false
}

func cveAutoProtectedStateStage(stage domain.AutoVerifyStage) bool {
	if cveAutoTerminalVerificationStage(stage) {
		return true
	}
	return stage == domain.AutoVerifyStagePromotionPending
}

func (e *Engine) casAutoState(ctx context.Context, cveID string, now time.Time, allow func(*domain.AutoVerifyState) bool, mutate func(*domain.AutoVerifyState)) (bool, error) {
	existing, err := e.loadAutoState(ctx, cveID)
	if err != nil {
		return false, err
	}
	if existing == nil {
		var blank domain.AutoVerifyState
		if allow != nil && !allow(&blank) {
			return false, nil
		}
		if mutate == nil {
			return false, errors.New("engine: auto verify state mutation is required")
		}
		return true, e.updateAutoState(ctx, cveID, nil, now, mutate)
	}
	if allow != nil && !allow(existing) {
		return false, nil
	}
	patch := *existing
	if mutate == nil {
		return false, errors.New("engine: auto verify state mutation is required")
	}
	mutate(&patch)
	if patch.Stage == "" || !patch.Stage.Valid() {
		return false, fmt.Errorf("engine: invalid auto verify target stage %q", patch.Stage)
	}
	patch.CVEID = cveID
	nowUTC := now.UTC()
	if patch.CreatedAt.IsZero() {
		patch.CreatedAt = nowUTC
	} else {
		patch.CreatedAt = patch.CreatedAt.UTC()
	}
	if nowUTC.Before(patch.CreatedAt) {
		nowUTC = patch.CreatedAt
	}
	patch.UpdatedAt = nowUTC
	if !patch.NextRetryAt.IsZero() {
		patch.NextRetryAt = patch.NextRetryAt.UTC()
		if patch.NextRetryAt.Before(patch.CreatedAt) {
			patch.NextRetryAt = patch.CreatedAt
		}
	}
	if !patch.LastAttemptedAt.IsZero() {
		patch.LastAttemptedAt = patch.LastAttemptedAt.UTC()
		if patch.LastAttemptedAt.Before(patch.CreatedAt) {
			patch.LastAttemptedAt = patch.CreatedAt
		}
	}
	if patch.Attempts < 0 {
		patch.Attempts = 0
	}
	normalizeAutoStateWarningFields(&patch)
	ok, terr := e.Store.TransitionAutoVerifyState(ctx, cveID, []domain.AutoVerifyStage{existing.Stage}, patch.Stage, patch)
	if terr != nil {
		return false, fmt.Errorf("engine: transition auto verify state %s: %w", cveID, terr)
	}
	return ok, nil
}

func (e *Engine) markCVEStateRunning(ctx context.Context, cveID string, queued, running domain.AutoVerifyStage, runID, verificationID string, binding *cveauto.VerificationBinding, now time.Time, allowReopenFlag ...bool) error {
	allowReopen := len(allowReopenFlag) > 0 && allowReopenFlag[0]
	existing, err := e.loadAutoState(ctx, cveID)
	if err != nil {
		return err
	}
	applyRunning := func(st *domain.AutoVerifyState) {
		st.Stage = running
		st.LastError = ""
		st.LastAttemptedAt = now
		if runID != "" {
			st.LastResearchRunID = runID
		}
		if verificationID != "" {
			st.LastVerificationID = verificationID
		}
		if binding != nil {
			st.DocID = binding.DocID
			st.DocVersion = binding.DocVersion
			st.DocContentHash = binding.DocContentHash
			st.EvidenceManifestHash = binding.EvidenceManifestHash
		}
	}
	if existing == nil {
		return e.updateAutoState(ctx, cveID, nil, now, applyRunning)
	}
	if existing.Stage == running && (running == domain.AutoVerifyStageVerifyRunning || running == domain.AutoVerifyStageResearchRunning) {
		// Already running; keep attempt counters untouched.
		return nil
	}
	allowed := !cveAutoProtectedStateStage(existing.Stage) || existing.Stage == queued
	if allowReopen && cveAutoProtectedStateStage(existing.Stage) && existing.Stage != domain.AutoVerifyStagePromotionPending {
		allowed = true
	}
	if running == domain.AutoVerifyStageVerifyRunning && existing.Stage == domain.AutoVerifyStagePromotionPending {
		allowed = true
	}
	// Never let one job kind overwrite the other kind's active/queued stage.
	if running == domain.AutoVerifyStageResearchRunning &&
		(existing.Stage == domain.AutoVerifyStageVerifyQueued || existing.Stage == domain.AutoVerifyStageVerifyRunning) {
		allowed = false
	}
	if running == domain.AutoVerifyStageVerifyRunning && existing.Stage == domain.AutoVerifyStageResearchRunning {
		allowed = false
	}
	if !allowed {
		return fmt.Errorf("%w: %s is %s", errCVEStateConflict, cveID, existing.Stage)
	}
	fromStage := existing.Stage
	ok, terr := e.casAutoState(ctx, cveID, now, func(cur *domain.AutoVerifyState) bool {
		return cur != nil && cur.Stage == fromStage
	}, applyRunning)
	if terr != nil {
		return terr
	}
	if ok {
		return nil
	}
	// CAS lost: reload and abort when another worker advanced the state to a
	// terminal/advanced stage; never fall through to an unconditional write.
	fresh, lerr := e.loadAutoState(ctx, cveID)
	if lerr != nil {
		return lerr
	}
	if fresh == nil {
		return fmt.Errorf("%w: %s state disappeared", errCVEStateConflict, cveID)
	}
	if fresh.Stage == running {
		return nil
	}
	return fmt.Errorf("%w: %s advanced to %s", errCVEStateConflict, cveID, fresh.Stage)
}

func (e *Engine) loadVerifiedDoc(ctx context.Context, cveID, docID string) (*domain.DistillDoc, error) {
	if strings.TrimSpace(docID) != "" {
		if doc, err := e.Store.GetDistillDocByID(ctx, docID); err == nil && doc != nil {
			return doc, nil
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("engine: load distill doc %s: %w", docID, err)
		}
	}
	doc, err := e.Store.GetDistillDocByCVE(ctx, cveID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("engine: load distill doc for %s: %w", cveID, err)
	}
	return doc, nil
}

func cveAutoStageForVerifiedDoc(doc *domain.DistillDoc) domain.AutoVerifyStage {
	if doc != nil && doc.EffectiveTrust() == domain.KnowledgeTrustVerified &&
		doc.EffectiveVerifiedBy() == domain.VerifiedByAIVerifier {
		return domain.AutoVerifyStageVerifiedAI
	}
	// The state stage enum has no verified_operator value; a terminal
	// verification_passed stage records the non-AI verified skip while the
	// document's verified_by column remains the authoritative operator marker.
	return domain.AutoVerifyStageVerificationPassed
}

func cveAutoVerifiedReason(doc *domain.DistillDoc) string {
	if doc == nil {
		return "verified"
	}
	switch doc.EffectiveVerifiedBy() {
	case domain.VerifiedByAIVerifier:
		return "verified_ai"
	case domain.VerifiedByOperator:
		return "verified_operator"
	default:
		return "verified"
	}
}

func cveAutoBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	d := time.Duration(attempts) * 15 * time.Minute
	if d > 6*time.Hour {
		d = 6 * time.Hour
	}
	return d
}

func sanitizeCVEJobError(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	text := redactWatchText(err.Error())
	text = strings.Join(strings.Fields(text), " ")
	text = truncateRunes(text, cveAutoMaxErrorRunes)
	if text == "" {
		return fallback
	}
	return text
}

func marshalAutoWarningsForRow(ws []domain.AutoWarning) string {
	valid := make([]domain.AutoWarning, 0, len(ws))
	for _, w := range ws {
		if err := w.Validate(); err != nil {
			continue
		}
		valid = append(valid, w)
	}
	if len(valid) > 64 {
		valid = valid[:64]
	}
	raw, err := json.Marshal(valid)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func marshalUsageIDsJSON(ids []int64) string {
	out := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= 100 {
			break
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// --- cve_research job execution ---

type cveResearchEventPayload struct {
	CVEID                string   `json:"cve_id"`
	RunID                string   `json:"run_id"`
	Status               string   `json:"status"`
	Skipped              bool     `json:"skipped"`
	DocID                string   `json:"doc_id"`
	DocVersion           int      `json:"doc_version"`
	DocContentHash       string   `json:"doc_content_hash"`
	EvidenceManifestHash string   `json:"evidence_manifest_hash"`
	Attempts             int      `json:"attempts"`
	UsageRecords         int      `json:"usage_records"`
	TokensInput          int64    `json:"tokens_input"`
	TokensOutput         int64    `json:"tokens_output"`
	WarningCodes         []string `json:"warning_codes"`
	WarningCount         int      `json:"warning_count"`
	ReasonCodes          []string `json:"reason_codes"`
}

func (e *Engine) appendCVEResearchRunEvent(ctx context.Context, payload cveResearchEventPayload) error {
	if payload.WarningCodes == nil {
		payload.WarningCodes = []string{}
	}
	payload.ReasonCodes = normalizeStableCodes(payload.ReasonCodes)
	if ctx == nil {
		ctx = context.Background()
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("engine: encode cve_research_run event: %w", err)
	}
	ectx, cancel := detachedContext(ctx)
	defer cancel()
	_, err = e.Store.AppendEvent(ectx, domain.Event{
		Ts:          e.now().UTC(),
		Kind:        EventCVEResearchRun,
		ActorType:   domain.EventActorSystem,
		ActorID:     "cve_researcher",
		PayloadJSON: string(b),
	})
	if err != nil {
		return fmt.Errorf("engine: append cve_research_run event: %w", err)
	}
	return nil
}

func (e *Engine) executeCVEResearch(ctx context.Context, payload CVEResearchJobPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p, err := ValidateCVEResearchPayload(payload)
	if err != nil {
		return err
	}
	if e.CVEResearch == nil {
		return fmt.Errorf("engine: cve research %s: %w", p.CVEID, cveauto.ErrAutoVerifyUnavailable)
	}
	now := e.now().UTC()
	force := p.Force || strings.EqualFold(p.Trigger, string(domain.DistillTriggerRecheck))
	runID := p.RunID
	if runID == "" {
		runID = "cres_" + uuid.NewString()
	}
	beforeState, err := e.loadAutoState(ctx, p.CVEID)
	if err != nil {
		return err
	}
	beforeAttempts := 0
	beforeStage := domain.AutoVerifyStage("")
	if beforeState != nil {
		beforeAttempts = beforeState.Attempts
		beforeStage = beforeState.Stage
	}
	if err := e.ensureCVEResearchRun(ctx, p, runID, now); err != nil {
		return err
	}
	if err := e.markCVEStateRunning(ctx, p.CVEID, domain.AutoVerifyStageResearchQueued, domain.AutoVerifyStageResearchRunning, runID, "", nil, now, force); err != nil {
		return err
	}
	result, runErr := e.CVEResearch.Research(ctx, p.CVEID, cveauto.ResearchOptions{
		Trigger: domain.DistillTrigger(p.Trigger),
		RunID:   runID,
		Force:   force,
	})
	if result.CVEID == "" {
		result.CVEID = p.CVEID
	}
	if result.RunID == "" {
		result.RunID = runID
	}
	stateAfterRun, _ := e.loadAutoState(ctx, p.CVEID)
	attempts := beforeAttempts + 1
	if stateAfterRun != nil && stateAfterRun.Attempts > beforeAttempts {
		attempts = stateAfterRun.Attempts
	}
	if attempts < 1 {
		attempts = 1
	}
	canceled := runErr != nil && (errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) || ctx.Err() != nil)

	if runErr != nil {
		stage := domain.AutoVerifyStageResearchFailed
		runStatus := domain.ResearchRunFailed
		reason := "research_failed"
		switch {
		case canceled:
			stage = domain.AutoVerifyStageResearchFailed
			runStatus = domain.ResearchRunFailed
			reason = "context_canceled"
		case errors.Is(runErr, agents.ErrCVEResearchNeedsReview):
			stage = domain.AutoVerifyStageNeedsReview
			runStatus = domain.ResearchRunNeedsReview
			reason = "research_rejected"
		case errors.Is(runErr, cveauto.ErrCVEKnowledgeNotFound):
			reason = "cve_not_found"
		case errors.Is(runErr, cveauto.ErrInvalidSettings):
			reason = "invalid_settings"
		case errors.Is(runErr, cveauto.ErrAutoVerifyUnavailable):
			reason = "service_unavailable"
		case errors.Is(runErr, cveauto.ErrPrimarySourceUnavailable):
			reason = "primary_source_unavailable"
		}
		errorText := sanitizeCVEJobError(runErr, reason)
		run, rerr := e.loadOrNewCVEResearchRun(ctx, p, runID, now)
		if rerr != nil {
			return rerr
		}
		inTok, outTok := e.distillUsageTotals(ctx, result.UsageRecordIDs)
		run.Status = runStatus
		run.Error = errorText
		run.WarningsJSON = marshalAutoWarningsForRow(result.Warnings)
		run.UsageRecordIDsJSON = marshalUsageIDsJSON(result.UsageRecordIDs)
		run.TokensInput = inTok
		run.TokensOutput = outTok
		if run.Attempts < attempts {
			run.Attempts = attempts
		}
		if run.StartedAt.IsZero() {
			run.StartedAt = run.CreatedAt
		}
		if run.CompletedAt.IsZero() || run.CompletedAt.Before(run.CreatedAt) {
			run.CompletedAt = now
		}
		run.UpdatedAt = now
		if uerr := e.persistCVEResearchRun(ctx, run); uerr != nil {
			slog.Default().Warn("cve_research run accounting failed", "cve_id", p.CVEID, "run_id", runID, "error", uerr)
		}
		if _, suerr := e.casAutoState(ctx, p.CVEID, now, func(cur *domain.AutoVerifyState) bool {
			if cur == nil {
				return true
			}
			switch cur.Stage {
			case domain.AutoVerifyStageResearchQueued, domain.AutoVerifyStageResearchRunning:
				return true
			case domain.AutoVerifyStageResearchFailed, domain.AutoVerifyStageNeedsReview:
				return cur.LastResearchRunID == "" || cur.LastResearchRunID == runID
			}
			return false
		}, func(st *domain.AutoVerifyState) {
			st.Stage = stage
			st.Attempts = attempts
			st.LastError = reason
			st.LastResearchRunID = runID
			st.NextRetryAt = now.Add(cveAutoBackoff(attempts))
			st.LastAttemptedAt = now
			setAutoStateWarnings(st, result.Warnings)
		}); suerr != nil {
			slog.Default().Warn("cve_research state update failed", "cve_id", p.CVEID, "run_id", runID, "error", suerr)
		}
		ev := cveResearchEventPayload{
			CVEID:                p.CVEID,
			RunID:                runID,
			Status:               string(runStatus),
			Skipped:              false,
			DocID:                run.DocID,
			DocVersion:           run.DocVersion,
			DocContentHash:       run.DocContentHash,
			EvidenceManifestHash: run.EvidenceManifestHash,
			Attempts:             attempts,
			UsageRecords:         len(result.UsageRecordIDs),
			TokensInput:          inTok,
			TokensOutput:         outTok,
			WarningCodes:         cookAutoWarningCodes(result.Warnings),
			WarningCount:         warningCountValid(result.Warnings),
			ReasonCodes:          []string{reason},
		}
		if eerr := e.appendCVEResearchRunEvent(ctx, ev); eerr != nil {
			slog.Default().Warn("cve_research event append failed", "cve_id", p.CVEID, "run_id", runID, "error", eerr)
		}
		if canceled {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return runErr
		}
		return fmt.Errorf("engine: cve research %s: %s: %w", p.CVEID, reason, &redactedWatchError{msg: reason, cause: runErr})
	}

	// Success or cache/verified skip.
	verifiedReason := strings.ToLower(strings.TrimSpace(result.Reason))
	verifiedSkip := result.Skipped && (verifiedReason == "verified" || verifiedReason == "verified_ai" || verifiedReason == "verified_operator")
	var verifiedDoc *domain.DistillDoc
	if verifiedSkip {
		if doc, derr := e.loadVerifiedDoc(ctx, p.CVEID, result.DocID); derr != nil {
			return derr
		} else {
			verifiedDoc = doc
		}
	}
	run, err := e.loadOrNewCVEResearchRun(ctx, p, runID, now)
	if err != nil {
		return err
	}
	// A research_cache skip returns the existing completed run's ID but the
	// job may carry a fresh run_id. Copy the source run's claim ledger/evidence
	// binding and research provenance onto this run row so Verify's
	// latest-completed-run lookup cannot pick an incomplete row.
	if result.Skipped && strings.EqualFold(strings.TrimSpace(result.Reason), researchCacheReason) &&
		strings.TrimSpace(result.RunID) != "" && result.RunID != runID {
		if source, serr := e.Store.GetResearchRun(ctx, result.RunID); serr == nil && source != nil {
			run.ClaimsJSON = source.ClaimsJSON
			run.EvidenceIDsJSON = source.EvidenceIDsJSON
			run.ResearchProviderProfileID = source.ResearchProviderProfileID
			run.ResearchModel = source.ResearchModel
			run.ResearchPromptVersion = source.ResearchPromptVersion
			run.ResearchSchemaVersion = source.ResearchSchemaVersion
			run.PromptSHA256 = source.PromptSHA256
			run.SkillHashesJSON = source.SkillHashesJSON
			if strings.TrimSpace(run.EvidenceManifestHash) == "" {
				run.EvidenceManifestHash = source.EvidenceManifestHash
			}
		}
	}
	inTok, outTok := e.distillUsageTotals(ctx, result.UsageRecordIDs)
	run.Status = domain.ResearchRunCompleted
	run.DocID = result.DocID
	run.DocVersion = result.DocVersion
	run.DocContentHash = result.DocContentHash
	if result.EvidenceManifestHash != "" {
		run.EvidenceManifestHash = result.EvidenceManifestHash
	}
	run.WarningsJSON = marshalAutoWarningsForRow(result.Warnings)
	run.UsageRecordIDsJSON = marshalUsageIDsJSON(result.UsageRecordIDs)
	run.TokensInput = inTok
	run.TokensOutput = outTok
	if run.Attempts < attempts {
		run.Attempts = attempts
	}
	run.Error = ""
	if run.StartedAt.IsZero() {
		run.StartedAt = run.CreatedAt
	}
	run.CompletedAt = now
	if run.CompletedAt.Before(run.CreatedAt) {
		run.CompletedAt = run.CreatedAt
	}
	run.UpdatedAt = now
	if uerr := e.persistCVEResearchRun(ctx, run); uerr != nil {
		return fmt.Errorf("engine: record cve_research run %s: %w", runID, uerr)
	}

	verificationID := ""
	enqueuedVerify := false
	skipVerify := verifiedSkip
	if !verifiedSkip && !force && result.Skipped && beforeState != nil {
		switch beforeState.Stage {
		case domain.AutoVerifyStageVerifiedAI, domain.AutoVerifyStageRejected,
			domain.AutoVerifyStageInconclusive, domain.AutoVerifyStageVerificationPassed:
			skipVerify = true
		}
	}
	var stageErr error
	if !skipVerify {
		bindingComplete := cveAutoDocIDPattern.MatchString(result.DocID) &&
			result.DocVersion >= 1 &&
			cveAutoSHA256Pattern.MatchString(result.DocContentHash) &&
			cveAutoSHA256Pattern.MatchString(result.EvidenceManifestHash)
		if !bindingComplete {
			_, _ = e.casAutoState(ctx, p.CVEID, now, func(cur *domain.AutoVerifyState) bool {
				if cur == nil {
					return true
				}
				switch cur.Stage {
				case domain.AutoVerifyStageResearchQueued, domain.AutoVerifyStageResearchRunning,
					domain.AutoVerifyStageResearchReady:
					return true
				}
				return false
			}, func(st *domain.AutoVerifyState) {
				st.Stage = domain.AutoVerifyStageNeedsReview
				st.Attempts = attempts
				st.LastError = "verification_binding_invalid"
				st.LastResearchRunID = runID
				st.NextRetryAt = now.Add(cveAutoBackoff(attempts))
				st.LastAttemptedAt = now
				setAutoStateWarnings(st, result.Warnings)
			})
			stageErr = errors.New("verification_binding_invalid")
		} else {
			verificationID = "ver_" + uuid.NewString()
			binding := &cveauto.VerificationBinding{
				DocID:                result.DocID,
				DocVersion:           result.DocVersion,
				DocContentHash:       result.DocContentHash,
				EvidenceManifestHash: result.EvidenceManifestHash,
			}
			_, _, qerr := e.enqueueCVEVerify(ctx, p.CVEID, p.Trigger, verificationID, binding, force, func(cur *domain.AutoVerifyState) bool {
				if cur == nil {
					return true
				}
				switch cur.Stage {
				case domain.AutoVerifyStageResearchQueued, domain.AutoVerifyStageResearchRunning,
					domain.AutoVerifyStageResearchReady:
					return true
				}
				return false
			})
			if qerr != nil {
				_, _ = e.casAutoState(ctx, p.CVEID, now, func(cur *domain.AutoVerifyState) bool {
					if cur == nil {
						return true
					}
					switch cur.Stage {
					case domain.AutoVerifyStageResearchQueued, domain.AutoVerifyStageResearchRunning,
						domain.AutoVerifyStageResearchReady:
						return true
					}
					return false
				}, func(st *domain.AutoVerifyState) {
					st.Stage = domain.AutoVerifyStageNeedsReview
					st.Attempts = attempts
					st.LastError = "verify_enqueue_failed"
					st.LastResearchRunID = runID
					st.LastVerificationID = verificationID
					st.NextRetryAt = now.Add(cveAutoBackoff(attempts))
					st.LastAttemptedAt = now
					setAutoStateWarnings(st, result.Warnings)
				})
				stageErr = fmt.Errorf("engine: enqueue cve_verify for %s: %w", p.CVEID, qerr)
			} else {
				enqueuedVerify = true
			}
		}
	}

	if stageErr == nil {
		// Only advance a state that is still a research completion stage; a
		// concurrent worker may already have moved it to verify_running /
		// verified_ai / rejected, which must never be clobbered.
		if _, serr := e.casAutoState(ctx, p.CVEID, now, func(cur *domain.AutoVerifyState) bool {
			if cur == nil {
				return true
			}
			switch cur.Stage {
			case domain.AutoVerifyStageResearchQueued, domain.AutoVerifyStageResearchRunning,
				domain.AutoVerifyStageResearchReady:
				return true
			case domain.AutoVerifyStageVerifyQueued:
				// EnqueueCVEVerify above may have moved our own state to
				// verify_queued for this exact verification id; never touch a
				// different worker's queued/running/terminal verify state.
				return enqueuedVerify && verificationID != "" && cur.LastVerificationID == verificationID
			}
			return false
		}, func(st *domain.AutoVerifyState) {
			switch {
			case verifiedSkip:
				st.Stage = cveAutoStageForVerifiedDoc(verifiedDoc)
				st.LastError = ""
				st.NextRetryAt = time.Time{}
			case enqueuedVerify:
				st.Stage = domain.AutoVerifyStageVerifyQueued
				st.LastError = ""
				st.NextRetryAt = time.Time{}
				st.LastVerificationID = verificationID
			case skipVerify:
				stage := beforeStage
				if stage == "" || stage == domain.AutoVerifyStageResearchQueued || stage == domain.AutoVerifyStageResearchRunning {
					stage = domain.AutoVerifyStageResearchReady
				}
				st.Stage = stage
				st.LastError = ""
				st.NextRetryAt = time.Time{}
			default:
				st.Stage = domain.AutoVerifyStageResearchReady
				st.LastError = ""
				st.NextRetryAt = time.Time{}
			}
			st.Attempts = attempts
			st.LastResearchRunID = runID
			st.LastAttemptedAt = now
			if result.DocID != "" {
				st.DocID = result.DocID
				st.DocVersion = result.DocVersion
				st.DocContentHash = result.DocContentHash
			}
			if result.EvidenceManifestHash != "" {
				st.EvidenceManifestHash = result.EvidenceManifestHash
			}
			setAutoStateWarnings(st, result.Warnings)
		}); serr != nil {
			slog.Default().Warn("cve_research state update failed", "cve_id", p.CVEID, "run_id", runID, "error", serr)
		}
	}

	reasonCodes := []string{}
	if result.Skipped && result.Reason != "" {
		reasonCodes = append(reasonCodes, result.Reason)
	}
	if verifiedSkip {
		reasonCodes = append(reasonCodes, "verified", cveAutoVerifiedReason(verifiedDoc))
	}
	status := string(domain.ResearchRunCompleted)
	ev := cveResearchEventPayload{
		CVEID:                p.CVEID,
		RunID:                runID,
		Status:               status,
		Skipped:              result.Skipped,
		DocID:                result.DocID,
		DocVersion:           result.DocVersion,
		DocContentHash:       result.DocContentHash,
		EvidenceManifestHash: result.EvidenceManifestHash,
		Attempts:             attempts,
		UsageRecords:         len(result.UsageRecordIDs),
		TokensInput:          inTok,
		TokensOutput:         outTok,
		WarningCodes:         cookAutoWarningCodes(result.Warnings),
		WarningCount:         warningCountValid(result.Warnings),
		ReasonCodes:          reasonCodes,
	}
	if eerr := e.appendCVEResearchRunEvent(ctx, ev); eerr != nil {
		slog.Default().Warn("cve_research event append failed", "cve_id", p.CVEID, "run_id", runID, "error", eerr)
	}
	if stageErr != nil {
		return stageErr
	}
	return nil
}

func warningCountValid(ws []domain.AutoWarning) int {
	n := 0
	for _, w := range ws {
		if w.Code.Valid() {
			n++
		}
	}
	return n
}

func (e *Engine) ensureCVEResearchRun(ctx context.Context, p CVEResearchJobPayload, runID string, now time.Time) error {
	run, err := e.Store.GetResearchRun(ctx, runID)
	if errors.Is(err, store.ErrNotFound) {
		run := domain.ResearchRun{
			ID:          runID,
			CVEID:       p.CVEID,
			Trigger:     domain.DistillTrigger(p.Trigger),
			Status:      domain.ResearchRunQueued,
			RequestedBy: "cve_auto",
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if cerr := e.Store.CreateResearchRun(ctx, run); cerr != nil {
			return fmt.Errorf("engine: create cve_research run %s: %w", runID, cerr)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("engine: load cve_research run %s: %w", runID, err)
	}
	if !strings.EqualFold(run.CVEID, p.CVEID) {
		return fmt.Errorf("%w: research run %s belongs to another CVE", cveauto.ErrInvalidSettings, runID)
	}
	if run.Status == domain.ResearchRunQueued {
		run.Status = domain.ResearchRunRunning
		if run.StartedAt.IsZero() {
			run.StartedAt = now
		}
		if run.CreatedAt.IsZero() {
			run.CreatedAt = now
		}
		if run.StartedAt.Before(run.CreatedAt) {
			run.StartedAt = run.CreatedAt
		}
		run.UpdatedAt = now
		if uerr := e.Store.UpdateResearchRun(ctx, *run); uerr != nil {
			return fmt.Errorf("engine: start cve_research run %s: %w", runID, uerr)
		}
	}
	return nil
}

func (e *Engine) loadOrNewCVEResearchRun(ctx context.Context, p CVEResearchJobPayload, runID string, now time.Time) (domain.ResearchRun, error) {
	run, err := e.Store.GetResearchRun(ctx, runID)
	if err == nil {
		return *run, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return domain.ResearchRun{}, fmt.Errorf("engine: load cve_research run %s: %w", runID, err)
	}
	return domain.ResearchRun{
		ID:          runID,
		CVEID:       p.CVEID,
		Trigger:     domain.DistillTrigger(p.Trigger),
		Status:      domain.ResearchRunQueued,
		RequestedBy: "cve_auto",
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

func (e *Engine) persistCVEResearchRun(ctx context.Context, run domain.ResearchRun) error {
	if run.CreatedAt.IsZero() {
		run.CreatedAt = e.now().UTC()
	}
	if run.UpdatedAt.IsZero() {
		run.UpdatedAt = run.CreatedAt
	}
	if run.UpdatedAt.Before(run.CreatedAt) {
		run.UpdatedAt = run.CreatedAt
	}
	if !run.StartedAt.IsZero() && run.StartedAt.Before(run.CreatedAt) {
		run.StartedAt = run.CreatedAt
	}
	if !run.CompletedAt.IsZero() && run.CompletedAt.Before(run.CreatedAt) {
		run.CompletedAt = run.CreatedAt
	}
	if run.Status == "" {
		run.Status = domain.ResearchRunQueued
	}
	if existing, err := e.Store.GetResearchRun(ctx, run.ID); err == nil && existing != nil {
		if run.CreatedAt.IsZero() {
			run.CreatedAt = existing.CreatedAt
		}
		return e.Store.UpdateResearchRun(ctx, run)
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if run.ID == "" {
		run.ID = "cres_" + uuid.NewString()
	}
	return e.Store.CreateResearchRun(ctx, run)
}

// --- cve_verify job execution ---

type cveVerifyEventPayload struct {
	CVEID                string   `json:"cve_id"`
	VerificationID       string   `json:"verification_id"`
	ResearchRunID        string   `json:"research_run_id,omitempty"`
	DocID                string   `json:"doc_id"`
	DocVersion           int      `json:"doc_version"`
	DocContentHash       string   `json:"doc_content_hash"`
	EvidenceManifestHash string   `json:"evidence_manifest_hash"`
	Verdict              string   `json:"verdict"`
	GatePassed           bool     `json:"gate_passed"`
	Promoted             bool     `json:"promoted"`
	ClaimsTotal          int      `json:"claims_total"`
	ClaimsSupported      int      `json:"claims_supported"`
	ClaimsUnsupported    int      `json:"claims_unsupported"`
	ClaimsContradicted   int      `json:"claims_contradicted"`
	ClaimsUnclear        int      `json:"claims_unclear"`
	VerifierConfidence   float64  `json:"verifier_confidence"`
	VerifierScore        float64  `json:"verifier_score"`
	ReasonCodes          []string `json:"reason_codes"`
	WarningCodes         []string `json:"warning_codes"`
	WarningCount         int      `json:"warning_count"`
}

func (e *Engine) verifyRunEventAlreadyRecorded(ctx context.Context, payload cveVerifyEventPayload) bool {
	rows, err := e.Store.DB().QueryContext(ctx, `SELECT payload_json FROM events WHERE kind=? ORDER BY seq DESC LIMIT 200`, EventCVEVerifyRun)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var existing cveVerifyEventPayload
		if err := json.Unmarshal([]byte(raw), &existing); err != nil {
			continue
		}
		// Event ownership is keyed by the verification outcome identity, not
		// free-form reason/warning code lists: the real cveauto service emits
		// its event with gate reasons while the engine error path may add
		// promotion_pending/promoter_unavailable, which must not duplicate it.
		if payload.VerificationID == "" || existing.VerificationID != payload.VerificationID ||
			existing.CVEID != payload.CVEID ||
			existing.DocID != payload.DocID ||
			existing.DocVersion != payload.DocVersion ||
			existing.DocContentHash != payload.DocContentHash ||
			existing.EvidenceManifestHash != payload.EvidenceManifestHash ||
			existing.Verdict != payload.Verdict ||
			existing.GatePassed != payload.GatePassed ||
			existing.Promoted != payload.Promoted {
			continue
		}
		return true
	}
	return false
}

func (e *Engine) appendCVEVerifyRunEvent(ctx context.Context, payload cveVerifyEventPayload) error {
	payload.ReasonCodes = normalizeStableCodes(payload.ReasonCodes)
	if payload.WarningCodes == nil {
		payload.WarningCodes = []string{}
	}
	payload.WarningCodes = normalizeStableCodes(payload.WarningCodes)
	if ctx == nil {
		ctx = context.Background()
	}
	if e.verifyRunEventAlreadyRecorded(ctx, payload) {
		return nil
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("engine: encode cve_verify_run event: %w", err)
	}
	var runIDPtr *string
	if payload.VerificationID != "" {
		id := payload.VerificationID
		runIDPtr = &id
	}
	ectx, cancel := detachedContext(ctx)
	defer cancel()
	_, err = e.Store.AppendEvent(ectx, domain.Event{
		RunID:       runIDPtr,
		Ts:          e.now().UTC(),
		Kind:        EventCVEVerifyRun,
		ActorType:   domain.EventActorSystem,
		ActorID:     "cve_verifier",
		PayloadJSON: string(b),
	})
	if err != nil {
		return fmt.Errorf("engine: append cve_verify_run event: %w", err)
	}
	return nil
}

func (e *Engine) executeCVEVerify(ctx context.Context, payload CVEVerifyJobPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p, err := ValidateCVEVerifyPayload(payload)
	if err != nil {
		return err
	}
	if e.CVEVerify == nil {
		return fmt.Errorf("engine: cve verify %s: %w", p.CVEID, cveauto.ErrAutoVerifyUnavailable)
	}
	now := e.now().UTC()
	beforeState, err := e.loadAutoState(ctx, p.CVEID)
	if err != nil {
		return err
	}
	beforeAttempts := 0
	if beforeState != nil {
		beforeAttempts = beforeState.Attempts
	}
	var binding *cveauto.VerificationBinding
	if p.DocID != "" {
		binding = &cveauto.VerificationBinding{
			DocID: p.DocID, DocVersion: p.DocVersion,
			DocContentHash: p.DocContentHash, EvidenceManifestHash: p.EvidenceManifestHash,
		}
	}

	verificationID := strings.TrimSpace(p.VerificationID)
	forceVerify := p.Force || strings.EqualFold(p.Trigger, string(domain.DistillTriggerRecheck))
	retryPromotion := false
	var modeErr error
	var existingVerification *domain.Verification
	if beforeState != nil && beforeState.Stage == domain.AutoVerifyStagePromotionPending {
		id := verificationID
		if id == "" {
			id = strings.TrimSpace(beforeState.LastVerificationID)
		}
		if id == "" || !cveAutoVerificationIDPattern.MatchString(id) {
			modeErr = errors.New("promotion retry requires verification_id")
		} else {
			verificationID = id
			v, verr := e.Store.GetVerification(ctx, id)
			switch {
			case verr == nil && v != nil:
				if !strings.EqualFold(v.CVEID, p.CVEID) {
					return fmt.Errorf("engine: cve verify %s: verification %s belongs to another CVE: %w",
						p.CVEID, id, cveauto.ErrVerificationBindingMismatch)
				}
				existingVerification = v
				retryPromotion = true
			case verr == nil && v == nil:
				retryPromotion = true
			case errors.Is(verr, store.ErrNotFound):
				retryPromotion = true
			default:
				return fmt.Errorf("engine: load verification %s: %w", id, verr)
			}
		}
	}
	if modeErr == nil && !retryPromotion && verificationID != "" {
		v, verr := e.Store.GetVerification(ctx, verificationID)
		if verr == nil && v != nil {
			if !strings.EqualFold(v.CVEID, p.CVEID) {
				return fmt.Errorf("engine: cve verify %s: verification %s belongs to another CVE: %w",
					p.CVEID, verificationID, cveauto.ErrVerificationBindingMismatch)
			}
			existingVerification = v
			if v.GatePassed && !v.Promoted {
				retryPromotion = true
			}
		} else if verr != nil && !errors.Is(verr, store.ErrNotFound) {
			return fmt.Errorf("engine: load verification %s: %w", verificationID, verr)
		}
	}
	if modeErr != nil {
		// Fail closed without a model call; record stable state and error event
		// only when the state is still one of ours (CAS).
		_, _ = e.casAutoState(ctx, p.CVEID, now, func(cur *domain.AutoVerifyState) bool {
			if cur == nil {
				return true
			}
			switch cur.Stage {
			case domain.AutoVerifyStageVerifyQueued, domain.AutoVerifyStageVerifyRunning,
				domain.AutoVerifyStageResearchReady, domain.AutoVerifyStagePromotionPending:
				return true
			}
			return false
		}, func(st *domain.AutoVerifyState) {
			st.Stage = domain.AutoVerifyStagePromotionPending
			st.Attempts = beforeAttempts
			st.LastError = "promotion_pending"
			st.LastVerificationID = verificationID
			st.NextRetryAt = now.Add(cveAutoBackoff(maxInt(beforeAttempts, 1)))
			st.LastAttemptedAt = now
			setAutoStateWarnings(st, nil)
		})
		ev := cveVerifyEventPayload{
			CVEID: p.CVEID, VerificationID: verificationID, DocID: p.DocID,
			DocVersion: p.DocVersion, DocContentHash: p.DocContentHash,
			EvidenceManifestHash: p.EvidenceManifestHash, Verdict: "error",
			ReasonCodes: []string{"promotion_pending"}, WarningCodes: []string{}, WarningCount: 0,
		}
		if eerr := e.appendCVEVerifyRunEvent(ctx, ev); eerr != nil {
			slog.Default().Warn("cve_verify event append failed", "cve_id", p.CVEID, "error", eerr)
		}
		return fmt.Errorf("engine: cve verify %s: %w", p.CVEID, modeErr)
	}
	_ = existingVerification

	// Mark the verify attempt running (CAS verify_queued -> verify_running) with
	// stable warning codes/count only.
	if err := e.markCVEStateRunning(ctx, p.CVEID, domain.AutoVerifyStageVerifyQueued, domain.AutoVerifyStageVerifyRunning, "", verificationID, binding, now, forceVerify); err != nil {
		return err
	}
	// Capture state before invocation for restore/attempt accounting.
	preState, _ := e.loadAutoState(ctx, p.CVEID)

	var result cveauto.VerifyResult
	var verifyErr error
	if retryPromotion {
		result, verifyErr = e.CVEVerify.RetryPromotion(ctx, verificationID)
	} else {
		opts := cveauto.VerifyOptions{
			Trigger:        domain.DistillTrigger(p.Trigger),
			VerificationID: verificationID,
			Expected:       binding,
			Force:          forceVerify,
		}
		result, verifyErr = e.CVEVerify.Verify(ctx, p.CVEID, opts)
	}
	if result.CVEID == "" {
		result.CVEID = p.CVEID
	}
	if result.VerificationID == "" {
		result.VerificationID = verificationID
	}
	verificationID = result.VerificationID

	// Persisted verification row (real service or fake tests) fills missing
	// event/state metadata; result fields take precedence.
	var storedVerification *domain.Verification
	if verificationID != "" {
		if v, verr := e.Store.GetVerification(ctx, verificationID); verr == nil && v != nil {
			storedVerification = v
		}
	}
	var eventWarnings []domain.AutoWarning
	if len(result.Warnings) > 0 {
		eventWarnings = result.Warnings
	} else if storedVerification != nil && strings.TrimSpace(storedVerification.WarningsJSON) != "" {
		var parsed []domain.AutoWarning
		if json.Unmarshal([]byte(storedVerification.WarningsJSON), &parsed) == nil {
			eventWarnings = parsed
		}
	}

	docID := firstNonEmptyString(result.DocID, p.DocID)
	docVersion := result.DocVersion
	if docVersion == 0 {
		docVersion = p.DocVersion
	}
	docContentHash := firstNonEmptyString(result.DocContentHash, p.DocContentHash)
	manifestHash := firstNonEmptyString(result.EvidenceManifestHash, p.EvidenceManifestHash)
	researchRunID := ""
	if storedVerification != nil {
		if docID == "" {
			docID = storedVerification.DocID
		}
		if docVersion == 0 {
			docVersion = storedVerification.DocVersion
		}
		if docContentHash == "" {
			docContentHash = storedVerification.DocContentHash
		}
		if manifestHash == "" {
			manifestHash = storedVerification.EvidenceManifestHash
		}
		researchRunID = storedVerification.ResearchRunID
	}
	stateMeta, _ := e.loadAutoState(ctx, p.CVEID)
	if researchRunID == "" && stateMeta != nil {
		researchRunID = strings.TrimSpace(stateMeta.LastResearchRunID)
	}
	if researchRunID == "" && preState != nil {
		researchRunID = strings.TrimSpace(preState.LastResearchRunID)
	}
	if researchRunID == "" && beforeState != nil {
		researchRunID = strings.TrimSpace(beforeState.LastResearchRunID)
	}
	verdict := result.Verdict
	if verdict == "" && storedVerification != nil {
		verdict = storedVerification.Verdict
	}
	var verifiedDoc *domain.DistillDoc
	verifiedSkipOutcome := false
	if verifyErr == nil && result.Skipped {
		reasonVerified := false
		for _, reason := range result.Reasons {
			switch strings.ToLower(strings.TrimSpace(reason)) {
			case "verified", "verified_ai", "verified_operator":
				reasonVerified = true
			}
		}
		if !verdict.Valid() || reasonVerified {
			doc, derr := e.loadVerifiedDoc(ctx, p.CVEID, docID)
			if derr != nil {
				return derr
			}
			if doc != nil && doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
				verifiedDoc = doc
				verifiedSkipOutcome = true
			}
		}
	}
	if verifiedSkipOutcome {
		verdict = domain.VerificationVerdictVerified
	}
	if !verdict.Valid() {
		if verifyErr != nil {
			verdict = domain.VerificationVerdictError
		} else if verdict == "" {
			verdict = domain.VerificationVerdictInconclusive
		} else {
			verdict = domain.VerificationVerdictInconclusive
		}
	}
	confidence := result.Confidence
	score := result.Score
	gatePassed := result.GatePassed
	promoted := result.Promoted
	if verifiedSkipOutcome {
		gatePassed = true
		promoted = verifiedDoc.EffectiveVerifiedBy() == domain.VerifiedByAIVerifier
	}
	claimsTotal, claimsSupported, claimsUnsupported, claimsContradicted, claimsUnclear := 0, 0, 0, 0, 0
	if storedVerification != nil {
		if confidence == 0 {
			confidence = storedVerification.VerifierConfidence
		}
		if score == 0 {
			score = storedVerification.VerifierScore
		}
		if !gatePassed && storedVerification.GatePassed {
			gatePassed = true
		}
		if !promoted && storedVerification.Promoted {
			promoted = true
		}
		claimsTotal = storedVerification.ClaimsTotal
		claimsSupported = storedVerification.ClaimsSupported
		claimsUnsupported = storedVerification.ClaimsUnsupported
		claimsContradicted = storedVerification.ClaimsContradicted
		claimsUnclear = storedVerification.ClaimsUnclear
	}
	if result.CVEID != "" && result.CVEID != p.CVEID {
		// Defensive: ignore mismatched fake result CVE ids for event IDs.
		result.CVEID = p.CVEID
	}

	stateAfterCall, _ := e.loadAutoState(ctx, p.CVEID)
	attempts := beforeAttempts + 1
	if stateAfterCall != nil && stateAfterCall.Attempts > beforeAttempts {
		attempts = stateAfterCall.Attempts
	}
	if attempts < 1 {
		attempts = 1
	}
	baseWarnings := eventWarnings
	if baseWarnings == nil {
		baseWarnings = []domain.AutoWarning{}
	}
	allowVerifyStateWrite := func(cur *domain.AutoVerifyState) bool {
		if cur == nil {
			return true
		}
		if cur.Stage == domain.AutoVerifyStageVerifiedAI {
			return verificationID != "" && cur.LastVerificationID == verificationID
		}
		if cveAutoTerminalVerificationStage(cur.Stage) || cur.Stage == domain.AutoVerifyStageNeedsReview ||
			cur.Stage == domain.AutoVerifyStageStale || cur.Stage == domain.AutoVerifyStageBlocked {
			if verificationID == "" {
				return cur.LastVerificationID == ""
			}
			return cur.LastVerificationID == "" || cur.LastVerificationID == verificationID
		}
		return true
	}

	if verifyErr != nil {
		reason := "verify_failed"
		stage := domain.AutoVerifyStageNeedsReview
		switch {
		case errors.Is(verifyErr, context.Canceled) || errors.Is(verifyErr, context.DeadlineExceeded) || ctx.Err() != nil:
			reason = "context_canceled"
			stage = domain.AutoVerifyStageResearchReady
			// Restore prior ready stage for cancellation without fake success.
			if beforeState != nil && beforeState.Stage != domain.AutoVerifyStageVerifyQueued && beforeState.Stage != domain.AutoVerifyStageVerifyRunning && beforeState.Stage != "" {
				stage = beforeState.Stage
			}
		case errors.Is(verifyErr, cveauto.ErrPromotionPending) ||
			(errors.Is(verifyErr, cveauto.ErrAutoVerifyUnavailable) && gatePassed):
			stage = domain.AutoVerifyStagePromotionPending
			reason = "promotion_pending"
			if errors.Is(verifyErr, cveauto.ErrAutoVerifyUnavailable) && !errors.Is(verifyErr, cveauto.ErrPromotionPending) {
				reason = "promoter_unavailable"
			}
		case errors.Is(verifyErr, cveauto.ErrVerificationBindingMismatch):
			stage = domain.AutoVerifyStageBlocked
			reason = "verification_binding_mismatch"
		case errors.Is(verifyErr, cveauto.ErrEvidenceStale):
			stage = domain.AutoVerifyStageStale
			reason = "evidence_stale"
		case errors.Is(verifyErr, cveauto.ErrPrimarySourceUnavailable):
			stage = domain.AutoVerifyStageBlocked
			reason = "primary_source_missing"
		case errors.Is(verifyErr, agents.ErrCVEVerifyNeedsReview):
			stage = domain.AutoVerifyStageNeedsReview
			reason = "verifier_verdict_not_verified"
		case errors.Is(verifyErr, cveauto.ErrAutoVerifyUnavailable):
			stage = domain.AutoVerifyStageNeedsReview
			reason = "service_unavailable"
		case errors.Is(verifyErr, cveauto.ErrVerificationNotReady):
			stage = domain.AutoVerifyStageStale
			reason = "verification_not_ready"
		}
		if _, suerr := e.casAutoState(ctx, p.CVEID, now, allowVerifyStateWrite, func(st *domain.AutoVerifyState) {
			st.Stage = stage
			st.Attempts = attempts
			st.LastError = reason
			if verificationID != "" {
				st.LastVerificationID = verificationID
			}
			if docID != "" {
				st.DocID = docID
				st.DocVersion = docVersion
				st.DocContentHash = docContentHash
			}
			if manifestHash != "" {
				st.EvidenceManifestHash = manifestHash
			}
			st.NextRetryAt = now.Add(cveAutoBackoff(attempts))
			st.LastAttemptedAt = now
			setAutoStateWarnings(st, baseWarnings)
		}); suerr != nil {
			slog.Default().Warn("cve_verify state update failed", "cve_id", p.CVEID, "error", suerr)
		}
		eventVerdict := string(verdict)
		if eventVerdict == "" {
			eventVerdict = string(domain.VerificationVerdictError)
		}
		reasonCodes := append([]string{reason}, result.Reasons...)
		ev := cveVerifyEventPayload{
			CVEID: p.CVEID, VerificationID: verificationID, ResearchRunID: researchRunID,
			DocID: docID, DocVersion: docVersion, DocContentHash: docContentHash,
			EvidenceManifestHash: manifestHash, Verdict: eventVerdict,
			GatePassed: gatePassed, Promoted: promoted,
			ClaimsTotal: claimsTotal, ClaimsSupported: claimsSupported,
			ClaimsUnsupported: claimsUnsupported, ClaimsContradicted: claimsContradicted,
			ClaimsUnclear: claimsUnclear, VerifierConfidence: confidence,
			VerifierScore: score, ReasonCodes: reasonCodes,
			WarningCodes: cookAutoWarningCodes(baseWarnings),
			WarningCount: warningCountValid(baseWarnings),
		}
		if eerr := e.appendCVEVerifyRunEvent(ctx, ev); eerr != nil {
			slog.Default().Warn("cve_verify event append failed", "cve_id", p.CVEID, "error", eerr)
		}
		if canceledErr(verifyErr) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return verifyErr
		}
		return fmt.Errorf("engine: cve verify %s: %s: %w", p.CVEID, reason, &redactedWatchError{msg: reason, cause: verifyErr})
	}

	// Success result: derive terminal stage from server result fields only.
	stage := domain.AutoVerifyStageVerificationPassed
	reasonCodes := append([]string{}, result.Reasons...)
	if verifiedSkipOutcome {
		reasonCodes = append(reasonCodes, cveAutoVerifiedReason(verifiedDoc))
	}
	switch {
	case verifiedSkipOutcome:
		stage = cveAutoStageForVerifiedDoc(verifiedDoc)
	case promoted:
		stage = domain.AutoVerifyStageVerifiedAI
	case gatePassed:
		if result.Skipped {
			// auto_promote disabled / superseded / skipped promotion outcome.
			if beforeState != nil && isRestorableVerifyStage(beforeState.Stage) {
				stage = beforeState.Stage
			} else {
				stage = domain.AutoVerifyStageVerificationPassed
			}
		} else {
			stage = domain.AutoVerifyStageVerificationPassed
		}
	default:
		if result.Skipped {
			// Cached previous verdict: restore terminal prior stage after our
			// pre-invocation verify_running transition.
			if beforeState != nil && isRestorableVerifyStage(beforeState.Stage) {
				stage = beforeState.Stage
			} else if verdict == domain.VerificationVerdictRejected {
				stage = domain.AutoVerifyStageRejected
			} else if verdict == domain.VerificationVerdictInconclusive || verdict == domain.VerificationVerdictError {
				stage = domain.AutoVerifyStageInconclusive
			} else {
				stage = domain.AutoVerifyStageVerificationPassed
			}
		} else {
			switch verdict {
			case domain.VerificationVerdictRejected:
				stage = domain.AutoVerifyStageRejected
			case domain.VerificationVerdictVerified:
				// The model verdict passed validation but a deterministic gate
				// invariant/threshold failed (for example a reported
				// hallucination); the server-owned outcome is rejected.
				stage = domain.AutoVerifyStageRejected
			case domain.VerificationVerdictInconclusive:
				stage = domain.AutoVerifyStageInconclusive
			case domain.VerificationVerdictError:
				stage = domain.AutoVerifyStageNeedsReview
			default:
				stage = domain.AutoVerifyStageInconclusive
			}
		}
	}
	if stage == domain.AutoVerifyStageNeedsReview {
		// Error-verdict success results still carry a retry backoff.
		if _, suerr := e.casAutoState(ctx, p.CVEID, now, allowVerifyStateWrite, func(st *domain.AutoVerifyState) {
			st.Stage = stage
			st.Attempts = attempts
			st.LastError = "verifier_verdict_not_verified"
			st.NextRetryAt = now.Add(cveAutoBackoff(attempts))
			st.LastAttemptedAt = now
			if verificationID != "" {
				st.LastVerificationID = verificationID
			}
			if researchRunID != "" {
				st.LastResearchRunID = researchRunID
			}
			if docID != "" {
				st.DocID = docID
				st.DocVersion = docVersion
				st.DocContentHash = docContentHash
			}
			if manifestHash != "" {
				st.EvidenceManifestHash = manifestHash
			}
			setAutoStateWarnings(st, baseWarnings)
		}); suerr != nil {
			slog.Default().Warn("cve_verify state update failed", "cve_id", p.CVEID, "error", suerr)
		}
	} else {
		if _, suerr := e.casAutoState(ctx, p.CVEID, now, allowVerifyStateWrite, func(st *domain.AutoVerifyState) {
			st.Stage = stage
			st.Attempts = attempts
			st.LastError = ""
			st.NextRetryAt = time.Time{}
			st.LastAttemptedAt = now
			if verificationID != "" {
				st.LastVerificationID = verificationID
			}
			if researchRunID != "" {
				st.LastResearchRunID = researchRunID
			}
			if docID != "" {
				st.DocID = docID
				st.DocVersion = docVersion
				st.DocContentHash = docContentHash
			}
			if manifestHash != "" {
				st.EvidenceManifestHash = manifestHash
			}
			setAutoStateWarnings(st, baseWarnings)
		}); suerr != nil {
			slog.Default().Warn("cve_verify state update failed", "cve_id", p.CVEID, "error", suerr)
		}
	}
	eventVerdict := string(verdict)
	if eventVerdict == "" {
		eventVerdict = string(domain.VerificationVerdictInconclusive)
	}
	ev := cveVerifyEventPayload{
		CVEID: p.CVEID, VerificationID: verificationID, ResearchRunID: researchRunID,
		DocID: docID, DocVersion: docVersion, DocContentHash: docContentHash,
		EvidenceManifestHash: manifestHash, Verdict: eventVerdict,
		GatePassed: gatePassed, Promoted: promoted,
		ClaimsTotal: claimsTotal, ClaimsSupported: claimsSupported,
		ClaimsUnsupported: claimsUnsupported, ClaimsContradicted: claimsContradicted,
		ClaimsUnclear: claimsUnclear, VerifierConfidence: confidence,
		VerifierScore: score, ReasonCodes: reasonCodes,
		WarningCodes: cookAutoWarningCodes(baseWarnings),
		WarningCount: warningCountValid(baseWarnings),
	}
	if eerr := e.appendCVEVerifyRunEvent(ctx, ev); eerr != nil {
		slog.Default().Warn("cve_verify event append failed", "cve_id", p.CVEID, "error", eerr)
	}
	return nil
}

func canceledErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func isRestorableVerifyStage(stage domain.AutoVerifyStage) bool {
	switch stage {
	case domain.AutoVerifyStageVerifiedAI, domain.AutoVerifyStageRejected,
		domain.AutoVerifyStageInconclusive, domain.AutoVerifyStageVerificationPassed,
		domain.AutoVerifyStageStale, domain.AutoVerifyStageBlocked,
		domain.AutoVerifyStageNeedsReview:
		return true
	}
	return false
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

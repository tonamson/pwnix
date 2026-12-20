package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/cveauto"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	cveAutoBatchCap           = 50
	cveAutoBacklogCap         = 500
	cveAutoDefaultMaxBacklog  = 50
	cveAutoDefaultMaxAttempts = 3
	cveAutoBackoffStep        = 15 * time.Minute
	cveAutoBackoffCap         = 6 * time.Hour
	cveAutoRunAbandonAfter    = time.Hour
	cveAutoCandidatePageLimit = 50
	cveAutoPrefetchReadyCap   = 50
)

type cveAutoActiveJob struct {
	ID             string
	Kind           string
	CVEID          string
	RunID          string
	VerificationID string
	Status         string
	LeaseExpiresAt time.Time
}

func (j cveAutoActiveJob) leaseLive(now time.Time) bool {
	if j.Status == "queued" {
		return true
	}
	if j.Status == "leased" && !j.LeaseExpiresAt.IsZero() {
		return j.LeaseExpiresAt.After(now)
	}
	// Unknown lease expiry is treated as live so an active row is never
	// repaired out from under a running worker.
	return true
}

func (e *Engine) listActiveCVEJobs(ctx context.Context) ([]cveAutoActiveJob, error) {
	rows, err := e.Store.DB().QueryContext(ctx, `SELECT id, kind, payload, status, lease_expires_at
		FROM jobs WHERE kind IN (?,?) AND status IN ('queued','leased') ORDER BY created_at, id`,
		JobKindCVEResearch, JobKindCVEVerify)
	if err != nil {
		return nil, fmt.Errorf("engine: list active cve research/verify jobs: %w", err)
	}
	defer rows.Close()
	out := []cveAutoActiveJob{}
	for rows.Next() {
		var j cveAutoActiveJob
		var payload []byte
		var lease string
		if err := rows.Scan(&j.ID, &j.Kind, &payload, &j.Status, &lease); err != nil {
			return nil, fmt.Errorf("engine: scan active cve job: %w", err)
		}
		if lease != "" {
			if t, perr := time.Parse(cveAutoSQLTimeLayout, lease); perr == nil {
				j.LeaseExpiresAt = t.UTC()
			}
		}
		switch j.Kind {
		case JobKindCVEResearch:
			var p CVEResearchJobPayload
			if json.Unmarshal(payload, &p) == nil {
				j.CVEID = strings.ToUpper(strings.TrimSpace(p.CVEID))
				j.RunID = strings.TrimSpace(p.RunID)
			}
		case JobKindCVEVerify:
			var p CVEVerifyJobPayload
			if json.Unmarshal(payload, &p) == nil {
				j.CVEID = strings.ToUpper(strings.TrimSpace(p.CVEID))
				j.VerificationID = strings.TrimSpace(p.VerificationID)
			}
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// repairAbandonedCVERuns repairs research_running/verify_running states that
// have exceeded the bounded abandon timeout and have no live active job/lease.
// It never enqueues repair jobs (no duplicate abandoned repair work) and every
// state write keeps only sorted unique stable warning codes/count.
func (e *Engine) repairAbandonedCVERuns(ctx context.Context, now time.Time, active []cveAutoActiveJob) error {
	liveCVEs := map[string]bool{}
	for _, j := range active {
		if j.CVEID != "" && j.leaseLive(now) {
			liveCVEs[j.CVEID] = true
		}
	}
	rows, err := e.Store.DB().QueryContext(ctx, `SELECT cve_id, updated_at FROM cve_auto_states
		WHERE stage IN ('research_running','verify_running')`)
	if err != nil {
		return fmt.Errorf("engine: list running auto verify states: %w", err)
	}
	type runningState struct {
		cveID     string
		updatedAt string
	}
	running := []runningState{}
	for rows.Next() {
		var r runningState
		if err := rows.Scan(&r.cveID, &r.updatedAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("engine: scan running auto verify state: %w", err)
		}
		running = append(running, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("engine: list running auto verify states: %w", err)
	}
	_ = rows.Close()
	for _, r := range running {
		cveID := strings.ToUpper(strings.TrimSpace(r.cveID))
		if cveID == "" {
			continue
		}
		updated, perr := time.Parse(cveAutoSQLTimeLayout, strings.TrimSpace(r.updatedAt))
		if perr != nil || updated.IsZero() {
			continue
		}
		if now.Sub(updated.UTC()) < cveAutoRunAbandonAfter {
			continue
		}
		if liveCVEs[cveID] {
			continue
		}
		st, lerr := e.loadAutoState(ctx, cveID)
		if lerr != nil {
			return lerr
		}
		if st == nil || (st.Stage != domain.AutoVerifyStageResearchRunning && st.Stage != domain.AutoVerifyStageVerifyRunning) {
			continue
		}
		if st.Stage == domain.AutoVerifyStageResearchRunning {
			if err := e.repairAbandonedResearchState(ctx, st, now); err != nil {
				return err
			}
			continue
		}
		if err := e.repairAbandonedVerifyState(ctx, st, now); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) repairAbandonedResearchState(ctx context.Context, st *domain.AutoVerifyState, now time.Time) error {
	cveID := st.CVEID
	runID := strings.TrimSpace(st.LastResearchRunID)
	var run *domain.ResearchRun
	if runID != "" && cveAutoResearchRunIDPattern.MatchString(runID) {
		if loaded, err := e.Store.GetResearchRun(ctx, runID); err == nil {
			run = loaded
		} else if !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("engine: load abandoned research run %s: %w", runID, err)
		}
	}
	if run != nil && run.Status == domain.ResearchRunCompleted && run.DocID != "" &&
		run.DocVersion >= 1 && cveAutoSHA256Pattern.MatchString(run.DocContentHash) {
		// The publish committed before the state transition was lost; reconcile
		// truthfully to the real completed document binding.
		return e.updateAutoState(ctx, cveID, st, now, func(s *domain.AutoVerifyState) {
			s.Stage = domain.AutoVerifyStageResearchReady
			s.LastError = "run_reconciled"
			s.NextRetryAt = time.Time{}
			s.DocID = run.DocID
			s.DocVersion = run.DocVersion
			s.DocContentHash = run.DocContentHash
			if run.EvidenceManifestHash != "" {
				s.EvidenceManifestHash = run.EvidenceManifestHash
			}
		})
	}
	if run != nil && (run.Status == domain.ResearchRunQueued || run.Status == domain.ResearchRunRunning) {
		run.Status = domain.ResearchRunFailed
		run.Error = "run abandoned"
		if run.CreatedAt.IsZero() {
			run.CreatedAt = now
		}
		if run.StartedAt.IsZero() {
			run.StartedAt = run.CreatedAt
		}
		if run.StartedAt.Before(run.CreatedAt) {
			run.StartedAt = run.CreatedAt
		}
		run.CompletedAt = now
		if run.CompletedAt.Before(run.CreatedAt) {
			run.CompletedAt = run.CreatedAt
		}
		run.UpdatedAt = now
		if err := e.Store.UpdateResearchRun(ctx, *run); err != nil {
			return fmt.Errorf("engine: fail abandoned research run %s: %w", run.ID, err)
		}
	}
	stage := domain.AutoVerifyStageResearchFailed
	if run != nil && run.Status == domain.ResearchRunNeedsReview {
		stage = domain.AutoVerifyStageNeedsReview
	}
	return e.updateAutoState(ctx, cveID, st, now, func(s *domain.AutoVerifyState) {
		s.Stage = stage
		s.LastError = "run_abandoned"
		s.NextRetryAt = now.Add(cveAutoBackoff(maxInt(s.Attempts, 1)))
	})
}

func (e *Engine) repairAbandonedVerifyState(ctx context.Context, st *domain.AutoVerifyState, now time.Time) error {
	cveID := st.CVEID
	verificationID := strings.TrimSpace(st.LastVerificationID)
	if verificationID != "" && cveAutoVerificationIDPattern.MatchString(verificationID) {
		if v, err := e.Store.GetVerification(ctx, verificationID); err == nil && v != nil {
			stages := domain.AutoVerifyStageNeedsReview
			switch {
			case v.Promoted:
				stages = domain.AutoVerifyStageVerifiedAI
			case v.GatePassed:
				stages = domain.AutoVerifyStagePromotionPending
			case v.Verdict == domain.VerificationVerdictRejected:
				stages = domain.AutoVerifyStageRejected
			case v.Verdict == domain.VerificationVerdictInconclusive:
				stages = domain.AutoVerifyStageInconclusive
			case v.Verdict == domain.VerificationVerdictVerified:
				stages = domain.AutoVerifyStageVerificationPassed
			}
			return e.updateAutoState(ctx, cveID, st, now, func(s *domain.AutoVerifyState) {
				s.Stage = stages
				s.LastError = "verify_run_abandoned"
				if stages == domain.AutoVerifyStageVerifiedAI {
					s.LastError = ""
					s.NextRetryAt = time.Time{}
				} else if stages == domain.AutoVerifyStageRejected || stages == domain.AutoVerifyStageInconclusive || stages == domain.AutoVerifyStageVerificationPassed {
					s.NextRetryAt = time.Time{}
				} else {
					s.NextRetryAt = now.Add(cveAutoBackoff(maxInt(s.Attempts, 1)))
				}
				s.DocID = firstNonEmptyString(v.DocID, s.DocID)
				if v.DocVersion > 0 {
					s.DocVersion = v.DocVersion
				}
				s.DocContentHash = firstNonEmptyString(v.DocContentHash, s.DocContentHash)
				s.EvidenceManifestHash = firstNonEmptyString(v.EvidenceManifestHash, s.EvidenceManifestHash)
			})
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("engine: load abandoned verification %s: %w", verificationID, err)
		}
	}
	// No committed verification row: make the derived document eligible for a
	// fresh verify attempt after the bounded backoff (never fake verified).
	return e.updateAutoState(ctx, cveID, st, now, func(s *domain.AutoVerifyState) {
		s.Stage = domain.AutoVerifyStageResearchReady
		s.LastError = "verify_run_abandoned"
		s.NextRetryAt = now.Add(cveAutoBackoff(maxInt(s.Attempts, 1)))
	})
}

type cveAutoScheduleCandidate struct {
	CVEID          string
	Action         string
	Stage          domain.AutoVerifyStage
	VerificationID string
}

// ScheduleCVEResearch enqueues due automated CVE research/verification work.
// It uses fair keyset pagination over (COALESCE(last_attempted_at,”), cve_id),
// enforces batch_size/max_backlog/token_budget_per_run, repairs abandoned
// running states, and returns the number of newly enqueued jobs.
func (e *Engine) ScheduleCVEResearch(ctx context.Context) (int, error) {
	return e.scheduleCVEResearch(ctx, slog.Default())
}

func (e *Engine) scheduleCVEResearch(ctx context.Context, logger *slog.Logger) (int, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if e == nil || e.Store == nil {
		return 0, errors.New("engine: store is not configured")
	}
	if e.Queue == nil {
		return 0, errors.New("engine: queue is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := e.now().UTC()
	active, err := e.listActiveCVEJobs(ctx)
	if err != nil {
		return 0, err
	}
	// Repair lost running states even while disabled/paused/backlogged.
	if err := e.repairAbandonedCVERuns(ctx, now, active); err != nil {
		return 0, err
	}
	if e.CVEResearch == nil {
		return 0, cveauto.ErrAutoVerifyUnavailable
	}
	settingsPtr, err := e.Store.GetAutoVerifySettings(ctx)
	if err != nil {
		return 0, fmt.Errorf("engine: load auto verify settings: %w", err)
	}
	settings := domain.NormalizeAutoVerifySettings(*settingsPtr)
	if err := settings.Validate(); err != nil {
		return 0, fmt.Errorf("engine: invalid auto verify settings: %w", err)
	}
	if !settings.Enabled || settings.Paused {
		return 0, nil
	}
	maxBacklog := settings.MaxBacklog
	if maxBacklog <= 0 {
		maxBacklog = cveAutoDefaultMaxBacklog
	}
	if maxBacklog > cveAutoBacklogCap {
		maxBacklog = cveAutoBacklogCap
	}
	activeCVEs := make(map[string]bool, len(active))
	for _, j := range active {
		if j.CVEID != "" {
			activeCVEs[j.CVEID] = true
		}
	}
	if len(active) >= maxBacklog {
		return 0, nil
	}
	capacity := maxBacklog - len(active)
	batchSize := settings.BatchSize
	if batchSize <= 0 {
		batchSize = cveAutoDefaultBatchSize
	}
	if batchSize > cveAutoBatchCap {
		batchSize = cveAutoBatchCap
	}
	if batchSize > capacity {
		batchSize = capacity
	}
	if batchSize <= 0 {
		return 0, nil
	}
	maxAttempts := settings.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = cveAutoDefaultMaxAttempts
	}
	catalog := cveAutoCatalogHashes{}
	if hasher, ok := e.CVEResearch.(interface {
		ResearchCatalogHashes(ctx context.Context) (string, string, error)
	}); ok {
		techniqueHash, probeHash, herr := hasher.ResearchCatalogHashes(ctx)
		if herr != nil {
			logger.Warn("cve auto research catalog hashes unavailable; catalog staleness check skipped", "error", herr)
		} else if techniqueHash != "" || probeHash != "" {
			catalog = cveAutoCatalogHashes{technique: techniqueHash, probe: probeHash, ok: true}
		}
	}
	selected, err := e.collectCVEResearchCandidates(ctx, now, batchSize, maxAttempts, activeCVEs, &settings, catalog)
	if err != nil {
		return 0, err
	}
	if len(selected) == 0 {
		return 0, nil
	}

	if settings.TokenBudgetPerRun > 0 {
		remaining, average, berr := e.cveAutoBudgetSnapshot(ctx, &settings)
		if berr != nil {
			return 0, berr
		}
		if remaining <= 0 || average <= 0 || remaining < average {
			// Advance the window anchor like D1 so budget exhaustion cannot
			// latch scheduling off forever. No state/attempt/cursor mutation and
			// no audit event or run row are written for a budget skip.
			if uerr := e.Store.UpdateAutoVerifyLastRun(ctx, now); uerr != nil {
				return 0, fmt.Errorf("engine: advance auto verify budget anchor: %w", uerr)
			}
			logger.Info("cve auto research scheduler budget skipped",
				"code", "budget_skipped",
				"window_skipped_count", len(selected),
				"anchor_advanced", true)
			return 0, nil
		}
		maxFit := int(remaining / average)
		if maxFit < 1 {
			maxFit = 1
		}
		if len(selected) > maxFit {
			selected = selected[:maxFit]
		}
	}

	prefetched := false
	prefetchReady := map[string]bool{}
	prefetchBlocked := map[string]bool{}
	prefetchDeferred := map[string]cveauto.DeferredCVE{}
	if e.CVEResearchPrefetch != nil {
		researchIDs := make([]string, 0, len(selected))
		for _, cand := range selected {
			if cand.Action == "research" {
				researchIDs = append(researchIDs, cand.CVEID)
				if len(researchIDs) >= cveAutoPrefetchReadyCap {
					break
				}
			}
		}
		if len(researchIDs) > 0 {
			ttl := time.Duration(settings.EvidenceTTLHours) * time.Hour
			if settings.EvidenceTTLHours <= 0 {
				ttl = time.Duration(domain.AutoVerifyDefaultEvidenceTTLHours) * time.Hour
			}
			pf, perr := e.CVEResearchPrefetch.PrefetchEvidence(ctx, researchIDs, cveauto.FetchOptions{
				Trigger: domain.DistillTriggerAuto,
				TTL:     ttl,
			})
			if perr != nil {
				return 0, fmt.Errorf("engine: prefetch cve auto evidence: %w", perr)
			}
			prefetched = true
			for _, id := range pf.Blocked {
				key := strings.ToUpper(strings.TrimSpace(id))
				if key != "" {
					prefetchBlocked[key] = true
				}
			}
			for _, d := range pf.Deferred {
				key := strings.ToUpper(strings.TrimSpace(d.CVEID))
				if key != "" {
					prefetchDeferred[key] = d
				}
			}
			for _, id := range pf.Ready {
				key := strings.ToUpper(strings.TrimSpace(id))
				if key != "" {
					prefetchReady[key] = true
				}
			}
		}
	}

	enqueued := 0
	for _, cand := range selected {
		if err := ctx.Err(); err != nil {
			return enqueued, err
		}
		switch cand.Action {
		case "research":
			if prefetched {
				if prefetchBlocked[cand.CVEID] {
					if serr := e.recordCVEPrefetchBlockedState(ctx, cand.CVEID, now, domain.AutoWarningBlocked, "blocked"); serr != nil {
						return enqueued, serr
					}
					continue
				}
				if deferred, ok := prefetchDeferred[cand.CVEID]; ok {
					code := deferred.ReasonCode
					if !code.Valid() {
						code = domain.AutoWarningSourceQuotaDeferred
					}
					if serr := e.recordCVEPrefetchDeferredState(ctx, cand.CVEID, now, code, deferred.RetryAfter); serr != nil {
						return enqueued, serr
					}
					continue
				}
				if !prefetchReady[cand.CVEID] {
					// Not reported ready: never fake success or enqueue.
					continue
				}
			}
			_, created, qerr := e.EnqueueCVEResearch(ctx, cand.CVEID, string(domain.DistillTriggerAuto), "", false)
			if qerr != nil {
				return enqueued, qerr
			}
			if created {
				enqueued++
			}
		case "verify":
			if e.CVEVerify == nil {
				continue
			}
			_, created, qerr := e.EnqueueCVEVerify(ctx, cand.CVEID, string(domain.DistillTriggerAuto), "", nil, false)
			if qerr != nil {
				return enqueued, qerr
			}
			if created {
				enqueued++
			}
		case "retry_promotion":
			if e.CVEVerify == nil || cand.VerificationID == "" {
				continue
			}
			_, created, qerr := e.EnqueueCVEVerify(ctx, cand.CVEID, string(domain.DistillTriggerAuto), cand.VerificationID, nil, false)
			if qerr != nil {
				return enqueued, qerr
			}
			if created {
				enqueued++
			}
		}
	}
	if enqueued > 0 && settings.TokenBudgetPerRun > 0 {
		if uerr := e.Store.UpdateAutoVerifyLastRun(ctx, now); uerr != nil {
			return enqueued, fmt.Errorf("engine: update auto verify budget anchor: %w", uerr)
		}
	}
	return enqueued, nil
}

func (e *Engine) collectCVEResearchCandidates(ctx context.Context, now time.Time, limit, maxAttempts int, activeCVEs map[string]bool, settings *domain.AutoVerifySettings, catalog cveAutoCatalogHashes) ([]cveAutoScheduleCandidate, error) {
	selected := make([]cveAutoScheduleCandidate, 0, limit)
	cursor := domain.AutoResearchCursor{}
	for len(selected) < limit {
		cands, next, hasMore, err := e.Store.ListAutoResearchCandidateCVEs(ctx, now, cursor, cveAutoCandidatePageLimit)
		if err != nil {
			return nil, fmt.Errorf("engine: list auto research candidates: %w", err)
		}
		if len(cands) == 0 {
			break
		}
		for _, cand := range cands {
			if len(selected) >= limit {
				break
			}
			cveID := strings.ToUpper(strings.TrimSpace(cand.CVEID))
			if cveID == "" || activeCVEs[cveID] {
				continue
			}
			doc, derr := e.Store.GetDistillDocByCVE(ctx, cveID)
			if derr != nil && !errors.Is(derr, store.ErrNotFound) {
				return nil, fmt.Errorf("engine: load distill doc %s: %w", cveID, derr)
			}
			if doc != nil && doc.EffectiveTrust() == domain.KnowledgeTrustVerified &&
				cand.Action != "retry_promotion" {
				continue
			}
			st, serr := e.loadAutoState(ctx, cveID)
			if serr != nil {
				return nil, serr
			}
			if st != nil {
				if !st.NextRetryAt.IsZero() && now.Before(st.NextRetryAt) {
					continue
				}
				switch st.Stage {
				case domain.AutoVerifyStageVerifiedAI, domain.AutoVerifyStageRejected,
					domain.AutoVerifyStageInconclusive, domain.AutoVerifyStageVerificationPassed,
					domain.AutoVerifyStageResearchQueued, domain.AutoVerifyStageResearchRunning,
					domain.AutoVerifyStageVerifyRunning:
					continue
				}
			}
			action := cand.Action
			switch action {
			case "research":
				if st != nil && st.Attempts >= maxAttempts &&
					(st.Stage == domain.AutoVerifyStageResearchFailed ||
						st.Stage == domain.AutoVerifyStageBlocked ||
						st.Stage == domain.AutoVerifyStageNeedsReview) {
					continue
				}
				stage := cand.Stage
				if st != nil {
					stage = st.Stage
				}
				selected = append(selected, cveAutoScheduleCandidate{
					CVEID: cveID, Action: "research", Stage: stage,
				})
			case "verify":
				if doc == nil || doc.Status != domain.DistillStatusReady ||
					doc.EffectiveTrust() != domain.KnowledgeTrustDerived {
					continue
				}
				needsResearch, nerr := e.cveAutoDocNeedsResearch(ctx, settings, doc, now, catalog)
				if nerr != nil {
					return nil, nerr
				}
				if needsResearch {
					stage := domain.AutoVerifyStageStale
					if st != nil {
						stage = st.Stage
					}
					selected = append(selected, cveAutoScheduleCandidate{
						CVEID: cveID, Action: "research", Stage: stage,
					})
					continue
				}
				if e.CVEVerify == nil || st == nil {
					continue
				}
				selected = append(selected, cveAutoScheduleCandidate{
					CVEID: cveID, Action: "verify", Stage: st.Stage,
				})
			case "retry_promotion":
				if e.CVEVerify == nil || st == nil {
					continue
				}
				if st.Attempts >= maxAttempts {
					continue
				}
				verificationID := strings.TrimSpace(st.LastVerificationID)
				if verificationID == "" || !cveAutoVerificationIDPattern.MatchString(verificationID) {
					continue
				}
				v, verr := e.Store.GetVerification(ctx, verificationID)
				if verr != nil {
					if errors.Is(verr, store.ErrNotFound) {
						continue
					}
					return nil, fmt.Errorf("engine: load verification %s: %w", verificationID, verr)
				}
				if v == nil || !v.GatePassed || v.Promoted || !strings.EqualFold(v.CVEID, cveID) {
					continue
				}
				selected = append(selected, cveAutoScheduleCandidate{
					CVEID: cveID, Action: "retry_promotion", Stage: st.Stage,
					VerificationID: verificationID,
				})
			}
		}
		if !hasMore || !next.Valid {
			break
		}
		cursor = next
	}

	// Terminal verification outcomes are excluded from the primary candidate
	// query; reopen them only when their evidence or research configuration
	// changed since the recorded research (never for unchanged terminal work).
	if len(selected) < limit {
		reopenCursor := domain.AutoResearchCursor{}
		for len(selected) < limit {
			cands, next, hasMore, err := e.Store.ListAutoResearchReopenCandidateStates(ctx, now, reopenCursor, cveAutoCandidatePageLimit)
			if err != nil {
				return nil, fmt.Errorf("engine: list reopen auto research candidates: %w", err)
			}
			if len(cands) == 0 {
				break
			}
			for _, cand := range cands {
				if len(selected) >= limit {
					break
				}
				cveID := strings.ToUpper(strings.TrimSpace(cand.CVEID))
				if cveID == "" || activeCVEs[cveID] {
					continue
				}
				doc, derr := e.Store.GetDistillDocByCVE(ctx, cveID)
				if derr != nil && !errors.Is(derr, store.ErrNotFound) {
					return nil, fmt.Errorf("engine: load distill doc %s: %w", cveID, derr)
				}
				if doc == nil || doc.Status != domain.DistillStatusReady ||
					doc.EffectiveTrust() != domain.KnowledgeTrustDerived {
					continue
				}
				st, serr := e.loadAutoState(ctx, cveID)
				if serr != nil {
					return nil, serr
				}
				if st == nil || !cveAutoTerminalVerificationStage(st.Stage) {
					continue
				}
				if !st.NextRetryAt.IsZero() && now.Before(st.NextRetryAt) {
					continue
				}
				needsResearch, nerr := e.cveAutoDocNeedsResearch(ctx, settings, doc, now, catalog)
				if nerr != nil {
					return nil, nerr
				}
				if !needsResearch {
					continue
				}
				selected = append(selected, cveAutoScheduleCandidate{
					CVEID: cveID, Action: "research", Stage: st.Stage,
				})
			}
			if !hasMore || !next.Valid {
				break
			}
			reopenCursor = next
		}
	}
	return selected, nil
}

type cveAutoCatalogHashes struct {
	technique string
	probe     string
	ok        bool
}

type cveResearchProvenance struct {
	ResearchRunID         string   `json:"research_run_id"`
	EvidenceManifestHash  string   `json:"evidence_manifest_hash"`
	ResearchSchemaVersion string   `json:"research_schema_version"`
	PromptSHA256          string   `json:"prompt_sha256"`
	SkillHashes           []string `json:"skill_hashes"`
	SourceHashes          []struct {
		SourceKey  string `json:"source_key"`
		URLHash    string `json:"url_hash"`
		RawSHA256  string `json:"raw_sha256"`
		TextSHA256 string `json:"text_sha256"`
	} `json:"source_hashes"`
	CatalogHashes struct {
		TechniqueCatalogHash string `json:"technique_catalog_hash"`
		ProbeToolsHash       string `json:"probe_tools_hash"`
	} `json:"catalog_hashes"`
}

type cveDocProvenanceEnvelope struct {
	AutoVerify struct {
		Research *cveResearchProvenance `json:"research"`
	} `json:"auto_verify"`
}

func parseCVEResearchProvenance(raw string) (*cveResearchProvenance, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return nil, false
	}
	var env cveDocProvenanceEnvelope
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil || env.AutoVerify.Research == nil {
		return nil, false
	}
	return env.AutoVerify.Research, true
}

func (e *Engine) cveAutoDocNeedsResearch(ctx context.Context, settings *domain.AutoVerifySettings, doc *domain.DistillDoc, now time.Time, catalog cveAutoCatalogHashes) (bool, error) {
	if doc == nil || settings == nil {
		return false, nil
	}
	if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
		return false, nil
	}
	if provider := strings.TrimSpace(settings.ResearchProviderProfileID); provider != "" &&
		strings.TrimSpace(doc.ProviderProfileID) != "" &&
		strings.TrimSpace(doc.ProviderProfileID) != provider {
		return true, nil
	}
	if model := strings.TrimSpace(settings.ResearchModel); model != "" &&
		strings.TrimSpace(doc.Model) != "" &&
		strings.TrimSpace(doc.Model) != model {
		return true, nil
	}
	if pv := strings.TrimSpace(doc.PromptVersion); pv != "" &&
		pv != settings.ResearchPromptVersion {
		return true, nil
	}
	if strings.TrimSpace(doc.SchemaVersion) != "" &&
		strings.TrimSpace(doc.SchemaVersion) != domain.DistillSchemaVersion {
		return true, nil
	}
	prov, provOK := parseCVEResearchProvenance(doc.ProvenanceJSON)

	runs, _, err := e.Store.ListResearchRuns(ctx, "", doc.CVEID, string(domain.ResearchRunCompleted), 20, 0)
	if err != nil {
		return false, fmt.Errorf("engine: list research runs for staleness %s: %w", doc.CVEID, err)
	}
	var run *domain.ResearchRun
	for i := range runs {
		r := runs[i]
		if r.Status != domain.ResearchRunCompleted || r.DocID != doc.ID ||
			r.DocVersion != doc.Version || r.DocContentHash != doc.ContentHash {
			continue
		}
		if strings.TrimSpace(doc.SourceHash) != "" && r.EvidenceManifestHash != doc.SourceHash {
			continue
		}
		run = &r
		break
	}
	if run == nil && !provOK {
		// Legacy/synthetic derived docs without research provenance: only a
		// present-but-expired evidence cache is a deterministic staleness
		// signal; absent rows leave normal verify flow untouched.
		rows, rerr := e.Store.ListAutoEvidenceByCVE(ctx, doc.CVEID)
		if rerr != nil {
			return false, fmt.Errorf("engine: list auto evidence for staleness %s: %w", doc.CVEID, rerr)
		}
		if len(rows) == 0 {
			return false, nil
		}
		ttl := time.Duration(settings.EvidenceTTLHours) * time.Hour
		if ttl <= 0 {
			ttl = time.Duration(domain.AutoVerifyDefaultEvidenceTTLHours) * time.Hour
		}
		for _, row := range rows {
			if row.Stale || row.ExpiresAt.IsZero() || !now.Before(row.ExpiresAt) {
				continue
			}
			if !row.FetchedAt.IsZero() && !now.Before(row.FetchedAt.Add(ttl)) {
				continue
			}
			if policy, ok := cveauto.SourcePolicyFor(row.SourceKey); ok && policy.Primary {
				return false, nil
			}
		}
		return true, nil
	}
	if run != nil {
		if provider := strings.TrimSpace(settings.ResearchProviderProfileID); provider != "" &&
			strings.TrimSpace(run.ResearchProviderProfileID) != "" &&
			strings.TrimSpace(run.ResearchProviderProfileID) != provider {
			return true, nil
		}
		if model := strings.TrimSpace(settings.ResearchModel); model != "" &&
			strings.TrimSpace(run.ResearchModel) != "" &&
			strings.TrimSpace(run.ResearchModel) != model {
			return true, nil
		}
		if rp := strings.TrimSpace(run.ResearchPromptVersion); rp != "" &&
			rp != strings.TrimSpace(settings.ResearchPromptVersion) {
			return true, nil
		}
		if rs := strings.TrimSpace(run.ResearchSchemaVersion); rs != "" && rs != agents.CVEResearchSchemaVersion {
			return true, nil
		}
		if hash := strings.TrimSpace(run.PromptSHA256); hash != "" && hash != agents.CVEResearchPromptHash() {
			return true, nil
		}
		if trimmed := strings.TrimSpace(run.SkillHashesJSON); trimmed != "" && trimmed != "[]" {
			return true, nil
		}
		if doc.SourceHash != "" && run.EvidenceManifestHash != doc.SourceHash {
			return true, nil
		}
	}
	if provOK {
		if (prov.EvidenceManifestHash != "" && prov.EvidenceManifestHash != doc.SourceHash) ||
			(prov.ResearchSchemaVersion != "" && prov.ResearchSchemaVersion != agents.CVEResearchSchemaVersion) ||
			(prov.PromptSHA256 != "" && prov.PromptSHA256 != agents.CVEResearchPromptHash()) ||
			len(prov.SkillHashes) != 0 {
			return true, nil
		}
		if catalog.ok {
			if prov.CatalogHashes.TechniqueCatalogHash == "" || prov.CatalogHashes.ProbeToolsHash == "" {
				return true, nil
			}
			if prov.CatalogHashes.TechniqueCatalogHash != catalog.technique ||
				prov.CatalogHashes.ProbeToolsHash != catalog.probe {
				return true, nil
			}
		}
	}

	rows, err := e.Store.ListAutoEvidenceByCVE(ctx, doc.CVEID)
	if err != nil {
		return false, fmt.Errorf("engine: list auto evidence for staleness %s: %w", doc.CVEID, err)
	}
	if len(rows) == 0 {
		return true, nil
	}
	byID := make(map[string]domain.AutoEvidence, len(rows))
	byURLHash := make(map[string]domain.AutoEvidence, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
		byURLHash[row.URLHash] = row
	}
	ttl := time.Duration(settings.EvidenceTTLHours) * time.Hour
	if ttl <= 0 {
		ttl = time.Duration(domain.AutoVerifyDefaultEvidenceTTLHours) * time.Hour
	}
	fresh := func(row domain.AutoEvidence) bool {
		if row.Stale || row.ExpiresAt.IsZero() || !now.Before(row.ExpiresAt) {
			return false
		}
		if !row.FetchedAt.IsZero() && !now.Before(row.FetchedAt.Add(ttl)) {
			return false
		}
		return true
	}
	if run != nil {
		var ids []string
		if trimmed := strings.TrimSpace(run.EvidenceIDsJSON); trimmed != "" && trimmed != "[]" {
			if err := json.Unmarshal([]byte(trimmed), &ids); err != nil {
				return true, nil
			}
		}
		for _, id := range ids {
			row, ok := byID[strings.TrimSpace(id)]
			if !ok || !fresh(row) {
				return true, nil
			}
		}
	}
	if provOK && len(prov.SourceHashes) > 0 {
		for _, sh := range prov.SourceHashes {
			row, ok := byURLHash[strings.TrimSpace(sh.URLHash)]
			if !ok || !fresh(row) {
				return true, nil
			}
			if sh.RawSHA256 != "" && row.RawSHA256 != sh.RawSHA256 {
				return true, nil
			}
			if sh.TextSHA256 != "" && row.TextSHA256 != sh.TextSHA256 {
				return true, nil
			}
		}
	}
	primaryFresh := false
	for _, row := range rows {
		if policy, ok := cveauto.SourcePolicyFor(row.SourceKey); ok && policy.Primary && fresh(row) {
			primaryFresh = true
			break
		}
	}
	if !primaryFresh {
		return true, nil
	}
	return false, nil
}

func (e *Engine) cveAutoBudgetSnapshot(ctx context.Context, settings *domain.AutoVerifySettings) (int64, int64, error) {
	if settings == nil || settings.TokenBudgetPerRun <= 0 {
		return -1, 0, nil
	}
	var used int64
	if !settings.LastRunAt.IsZero() {
		at := settings.LastRunAt
		for _, role := range []string{agents.RoleCVEResearcher, agents.RoleCVEVerifier} {
			totals, err := e.Store.UsageTotal(ctx, store.UsageFilter{AgentRole: role, Since: &at})
			if err != nil {
				return 0, 0, fmt.Errorf("engine: load cve auto token usage: %w", err)
			}
			used += totals.InputTokens + totals.OutputTokens
		}
	}
	average, err := e.cveAutoAverageTokensPerCVE(ctx, settings)
	if err != nil {
		return 0, 0, err
	}
	return int64(settings.TokenBudgetPerRun) - used, average, nil
}

func (e *Engine) cveAutoAverageTokensPerCVE(ctx context.Context, settings *domain.AutoVerifySettings) (int64, error) {
	runs, _, err := e.Store.ListResearchRuns(ctx, "", "", "", 20, 0)
	if err != nil {
		return 0, fmt.Errorf("engine: list research runs for budget average: %w", err)
	}
	verifications, _, err := e.Store.ListVerifications(ctx, "", "", 20, 0)
	if err != nil {
		return 0, fmt.Errorf("engine: list verifications for budget average: %w", err)
	}
	var total int64
	cves := map[string]struct{}{}
	for _, r := range runs {
		tok := r.TokensInput + r.TokensOutput
		if tok <= 0 {
			continue
		}
		total += tok
		cves[strings.ToUpper(strings.TrimSpace(r.CVEID))] = struct{}{}
	}
	for _, v := range verifications {
		tok := v.TokensInput + v.TokensOutput
		if tok <= 0 {
			continue
		}
		total += tok
		cves[strings.ToUpper(strings.TrimSpace(v.CVEID))] = struct{}{}
	}
	if total > 0 && len(cves) > 0 {
		denom := int64(len(cves))
		avg := total / denom
		if total%denom != 0 {
			avg++
		}
		return avg, nil
	}
	if settings != nil && settings.MaxOutputTokens > 0 {
		return int64(settings.MaxOutputTokens), nil
	}
	return int64(cveAutoDefaultMaxOutput), nil
}

func (e *Engine) recordCVEPrefetchDeferredState(ctx context.Context, cveID string, now time.Time, code domain.AutoWarningCode, retryAfter time.Duration) error {
	existing, err := e.loadAutoState(ctx, cveID)
	if err != nil {
		return err
	}
	return e.updateAutoState(ctx, cveID, existing, now, func(st *domain.AutoVerifyState) {
		st.Stage = domain.AutoVerifyStageBlocked
		st.LastError = string(code)
		if retryAfter <= 0 {
			retryAfter = cveAutoBackoff(st.Attempts)
		}
		if retryAfter > cveAutoBackoffCap {
			retryAfter = cveAutoBackoffCap
		}
		st.NextRetryAt = now.Add(retryAfter)
		setAutoStateWarnings(st, []domain.AutoWarning{{Code: code}})
		// Attempts and LastAttemptedAt are intentionally untouched: a quota
		// deferral is not an attempted research failure.
	})
}

func (e *Engine) recordCVEPrefetchBlockedState(ctx context.Context, cveID string, now time.Time, code domain.AutoWarningCode, reason string) error {
	existing, err := e.loadAutoState(ctx, cveID)
	if err != nil {
		return err
	}
	return e.updateAutoState(ctx, cveID, existing, now, func(st *domain.AutoVerifyState) {
		st.Stage = domain.AutoVerifyStageBlocked
		st.LastError = reason
		st.NextRetryAt = now.Add(cveAutoBackoff(st.Attempts))
		setAutoStateWarnings(st, []domain.AutoWarning{{Code: code}})
		// Attempts and LastAttemptedAt are untouched; no model call happens.
	})
}

// RunCVEResearchScheduler runs ScheduleCVEResearch immediately and then every
// interval until ctx is cancelled. Non-positive intervals disable scheduling.
func (e *Engine) RunCVEResearchScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 || e == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = slog.Default()
	}
	tick := func() {
		if ctx.Err() != nil {
			return
		}
		n, err := e.scheduleCVEResearch(ctx, logger)
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("cve auto research scheduler tick failed", "error", err)
			}
			return
		}
		if n > 0 {
			logger.Info("cve auto research jobs enqueued", "count", n)
		}
	}
	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}

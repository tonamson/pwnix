package cveauto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/attackkb"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/kb"
	"pwnix/internal/providers"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

type researchFailureSpec struct {
	Stage         domain.AutoVerifyStage
	RunStatus     domain.ResearchRunStatus
	ReasonCode    string
	SafeError     string
	Warnings      []domain.AutoWarning
	Attempts      int
	UsageIDs      []int64
	TokensInput   int64
	TokensOutput  int64
	StartedAt     time.Time
	Bundle        *EvidenceBundle
	RunID         string
	Trigger       domain.DistillTrigger
	BatchID       string
	Eff           EffectiveAutoVerifyConfig
	ExistingRun   *domain.ResearchRun
	ExistingDoc   *domain.DistillDoc
	ExistingState *domain.AutoVerifyState
}

// Research runs the evidence-grounded research pipeline for one CVE:
// validation, shared per-CVE lock, verified/cache skip, bounded evidence
// collection, strict research agent call, sanitization/redaction,
// server-side validation, D1 derived publish and run/state accounting.
func (s *Service) Research(ctx context.Context, cveID string, opts ResearchOptions) (ResearchResult, error) {
	var result ResearchResult
	if s == nil || s.Store == nil || s.KB == nil || s.Fetcher == nil || s.Distiller == nil || s.Agents == nil || s.Agents.Gateway == nil {
		return result, ErrAutoVerifyUnavailable
	}
	if s.Redactor == nil {
		return result, fmt.Errorf("%w: %w", ErrAutoVerifyUnavailable, trajectory.ErrRedactorRequired)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	result.CVEID = cveID
	if !cveIDPattern.MatchString(cveID) {
		return result, fmt.Errorf("%w: invalid cve_id", ErrCVEKnowledgeNotFound)
	}
	if _, err := s.KB.Get(ctx, cveID); err != nil {
		if errors.Is(err, kb.ErrNotFound) || errors.Is(err, store.ErrNotFound) {
			return result, fmt.Errorf("%w: %s", ErrCVEKnowledgeNotFound, cveID)
		}
		return result, errors.New(s.safeErrorText(providers.Credentials{}, fmt.Errorf("cveauto: load KB entry: %w", err)))
	}
	trigger := opts.Trigger
	if trigger == "" {
		trigger = domain.DistillTriggerManual
	}
	if !trigger.Valid() {
		return result, fmt.Errorf("%w: invalid trigger %q", ErrInvalidSettings, trigger)
	}
	runIDSupplied := strings.TrimSpace(opts.RunID)
	if runIDSupplied != "" && !validResearchRunIDToken(runIDSupplied) {
		return result, fmt.Errorf("%w: invalid run_id", ErrInvalidSettings)
	}
	batchID := strings.TrimSpace(opts.BatchID)
	if !validResearchBatchID(batchID) {
		return result, fmt.Errorf("%w: invalid batch_id", ErrInvalidSettings)
	}

	settingsPtr, err := s.Store.GetAutoVerifySettings(ctx)
	if err != nil {
		return result, fmt.Errorf("%w: load settings", ErrAutoVerifyUnavailable)
	}
	if settingsPtr == nil {
		return result, fmt.Errorf("%w: settings unavailable", ErrAutoVerifyUnavailable)
	}
	settings := domain.NormalizeAutoVerifySettings(*settingsPtr)
	eff, err := s.ResolveSettings(ctx, settings)
	if err != nil {
		return result, err
	}

	release, err := s.acquireCVELock(ctx, cveID)
	if err != nil {
		return result, err
	}
	defer release()

	var existingDoc *domain.DistillDoc
	docPtr, err := s.Store.GetDistillDocByCVE(ctx, cveID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return result, fmt.Errorf("cveauto: load document: %w", err)
	}
	if docPtr != nil {
		existingDoc = docPtr
		fillResearchResultDoc(&result, existingDoc)
	}
	var existingState *domain.AutoVerifyState
	statePtr, err := s.Store.GetAutoVerifyState(ctx, cveID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return result, fmt.Errorf("cveauto: load state: %w", err)
	}
	if statePtr != nil {
		existingState = statePtr
	}
	completedRuns, _, err := s.Store.ListResearchRuns(ctx, "", cveID, string(domain.ResearchRunCompleted), 20, 0)
	if err != nil {
		return result, fmt.Errorf("cveauto: load research runs: %w", err)
	}
	var existingRun *domain.ResearchRun
	if runIDSupplied != "" {
		runRow, rerr := s.Store.GetResearchRun(ctx, runIDSupplied)
		if rerr != nil && !errors.Is(rerr, store.ErrNotFound) {
			return result, fmt.Errorf("cveauto: load research run: %w", rerr)
		}
		if rerr == nil {
			if !strings.EqualFold(runRow.CVEID, cveID) {
				return result, fmt.Errorf("%w: run_id belongs to another CVE", ErrInvalidSettings)
			}
			existingRun = runRow
		}
	}

	// Step 2: an existing ready verified document is never refetched or
	// recompiled unless Force/recheck was explicitly requested.
	if existingDoc != nil && existingDoc.Status == domain.DistillStatusReady &&
		existingDoc.EffectiveTrust() == domain.KnowledgeTrustVerified && !opts.Force {
		result.Skipped = true
		result.Reason = researchReasonVerified
		result.Status = existingDoc.Status
		result.DocID = existingDoc.ID
		result.DocVersion = existingDoc.Version
		result.DocContentHash = existingDoc.ContentHash
		result.EvidenceManifestHash = researchManifestForDoc(existingDoc, existingState, completedRuns)
		result.RunID = runIDSupplied
		result.Warnings = []domain.AutoWarning{}
		return result, nil
	}

	fetchOpts := FetchOptions{
		Trigger: trigger,
		Force:   opts.Force,
		TTL:     time.Duration(eff.EvidenceTTLHours) * time.Hour,
	}
	bundle, fetchErr := s.Fetcher.Collect(ctx, cveID, fetchOpts)
	if fetchErr != nil {
		warnings := normalizeResearchWarnings(bundle.Warnings)
		failureRunID := runIDSupplied
		if failureRunID == "" {
			failureRunID = "cres_" + uuid.NewString()
		}
		spec := researchFailureSpec{
			Warnings:      warnings,
			Bundle:        &bundle,
			RunID:         failureRunID,
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   existingRun,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		if ctxErr := ctx.Err(); ctxErr != nil || errors.Is(fetchErr, context.Canceled) || errors.Is(fetchErr, context.DeadlineExceeded) {
			if ctxErr == nil {
				ctxErr = fetchErr
			}
			spec.Stage = domain.AutoVerifyStageResearchFailed
			spec.RunStatus = domain.ResearchRunFailed
			spec.ReasonCode = researchReasonCanceled
			spec.SafeError = s.safeErrorText(providers.Credentials{}, ctxErr)
			failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
			if acctErr != nil {
				return failResult, ctxErr
			}
			return failResult, ctxErr
		}
		if errors.Is(fetchErr, ErrPrimarySourceUnavailable) {
			safe := s.safeErrorText(providers.Credentials{}, fetchErr)
			spec.Stage = domain.AutoVerifyStageBlocked
			spec.RunStatus = domain.ResearchRunFailed
			spec.ReasonCode = researchReasonPrimarySourceUnavailable
			spec.SafeError = safe
			failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
			if acctErr != nil {
				return failResult, fetchErr
			}
			return failResult, fetchErr
		}
		safe := s.safeErrorText(providers.Credentials{}, fetchErr)
		spec.Stage = domain.AutoVerifyStageResearchFailed
		spec.RunStatus = domain.ResearchRunFailed
		spec.ReasonCode = researchReasonFailed
		spec.SafeError = safe
		failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
		primaryErr := errors.New(safe)
		if acctErr != nil {
			return failResult, primaryErr
		}
		return failResult, primaryErr
	}

	warnings := normalizeResearchWarnings(bundle.Warnings)
	if !isLowerHexSHA256(bundle.ManifestHash) {
		spec := researchFailureSpec{
			Stage:         domain.AutoVerifyStageResearchFailed,
			RunStatus:     domain.ResearchRunFailed,
			ReasonCode:    researchReasonFailed,
			SafeError:     "invalid evidence manifest hash",
			Warnings:      warnings,
			Bundle:        &bundle,
			RunID:         firstNonEmpty(runIDSupplied, "cres_"+uuid.NewString()),
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   existingRun,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
		if acctErr != nil {
			return failResult, errors.New("cveauto: invalid evidence manifest hash")
		}
		return failResult, errors.New("cveauto: invalid evidence manifest hash")
	}

	evidenceRows, err := s.Store.ListAutoEvidenceByCVE(ctx, cveID)
	if err != nil {
		safe := s.safeErrorText(providers.Credentials{}, fmt.Errorf("cveauto: list evidence: %w", err))
		spec := researchFailureSpec{
			Stage:         domain.AutoVerifyStageResearchFailed,
			RunStatus:     domain.ResearchRunFailed,
			ReasonCode:    researchReasonFailed,
			SafeError:     safe,
			Warnings:      warnings,
			Bundle:        &bundle,
			RunID:         firstNonEmpty(runIDSupplied, "cres_"+uuid.NewString()),
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   existingRun,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
		if acctErr != nil {
			return failResult, errors.New(safe)
		}
		return failResult, errors.New(safe)
	}
	sourceHashes := buildSourceHashProvenance(bundle, evidenceRows)
	techniques, probeTools, err := s.loadResearchCatalogs(ctx)
	if err != nil {
		safe := s.safeErrorText(providers.Credentials{}, err)
		spec := researchFailureSpec{
			Stage:         domain.AutoVerifyStageResearchFailed,
			RunStatus:     domain.ResearchRunFailed,
			ReasonCode:    researchReasonFailed,
			SafeError:     safe,
			Warnings:      warnings,
			Bundle:        &bundle,
			RunID:         firstNonEmpty(runIDSupplied, "cres_"+uuid.NewString()),
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   existingRun,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
		if acctErr != nil {
			return failResult, errors.New(safe)
		}
		return failResult, errors.New(safe)
	}
	catalogHashes, err := computeResearchCatalogHashes(techniques, probeTools)
	if err != nil {
		safe := s.safeErrorText(providers.Credentials{}, err)
		spec := researchFailureSpec{
			Stage:         domain.AutoVerifyStageResearchFailed,
			RunStatus:     domain.ResearchRunFailed,
			ReasonCode:    researchReasonFailed,
			SafeError:     safe,
			Warnings:      warnings,
			Bundle:        &bundle,
			RunID:         firstNonEmpty(runIDSupplied, "cres_"+uuid.NewString()),
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   existingRun,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
		if acctErr != nil {
			return failResult, errors.New(safe)
		}
		return failResult, errors.New(safe)
	}

	// Step 4: model-output cache skip keyed by evidence manifest, research
	// configuration, prompt/schema hashes, skill hashes, catalogs and content
	// hash integrity.
	if !opts.Force && existingDoc != nil && existingDoc.Status == domain.DistillStatusReady &&
		existingDoc.EffectiveTrust() == domain.KnowledgeTrustDerived {
		if prov, ok := researchDocCacheMatches(existingDoc, eff, bundle.ManifestHash, catalogHashes); ok {
			if run, ok := s.provenanceMatchingCompletedRun(ctx, completedRuns, existingDoc, eff, bundle.ManifestHash, prov.ResearchRunID); ok {
				cacheResult := ResearchResult{
					CVEID:                cveID,
					RunID:                run.ID,
					DocID:                existingDoc.ID,
					DocVersion:           existingDoc.Version,
					DocContentHash:       existingDoc.ContentHash,
					EvidenceManifestHash: bundle.ManifestHash,
					Status:               existingDoc.Status,
					Skipped:              true,
					Reason:               researchReasonResearchCache,
				}
				cacheResult.Warnings = parseWarnings(run.WarningsJSON)
				if len(cacheResult.Warnings) == 0 {
					cacheResult.Warnings = warnings
				}
				return cacheResult, nil
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return result, err
	}

	// Step 5: queued -> running run row and strict research agent call.
	runID := runIDSupplied
	if runID == "" {
		runID = "cres_" + uuid.NewString()
	}
	result.RunID = runID
	now := s.nowUTC()
	run := domain.ResearchRun{
		ID:                        runID,
		BatchID:                   batchID,
		CVEID:                     cveID,
		Trigger:                   trigger,
		Status:                    domain.ResearchRunQueued,
		RequestedBy:               "cve_auto",
		ResearchProviderProfileID: eff.ResearchProviderProfileID,
		ResearchModel:             eff.ResearchModel,
		ResearchPromptVersion:     eff.ResearchPromptVersion,
		ResearchSchemaVersion:     agents.CVEResearchSchemaVersion,
		PromptSHA256:              agents.CVEResearchPromptHash(),
		SkillHashesJSON:           "[]",
		EvidenceManifestHash:      bundle.ManifestHash,
		EvidenceIDsJSON:           researchEvidenceIDsJSON(bundle.EvidenceIDs),
		DocID:                     "",
		DocVersion:                0,
		DocContentHash:            "",
		ClaimsJSON:                "[]",
		WarningsJSON:              "[]",
		UsageRecordIDsJSON:        "[]",
		StartedAt:                 time.Time{},
		CompletedAt:               time.Time{},
		CreatedAt:                 now,
		UpdatedAt:                 now,
	}
	if existingRun != nil {
		if !existingRun.CreatedAt.IsZero() {
			run.CreatedAt = existingRun.CreatedAt
		}
		if strings.TrimSpace(existingRun.RequestedBy) != "" {
			run.RequestedBy = existingRun.RequestedBy
		}
		if batchID == "" {
			run.BatchID = existingRun.BatchID
		}
	}
	if existingRun == nil {
		if err := s.Store.CreateResearchRun(ctx, run); err != nil {
			return result, errors.New(s.safeErrorText(providers.Credentials{}, fmt.Errorf("cveauto: create research run: %w", err)))
		}
	} else {
		if err := s.Store.UpdateResearchRun(ctx, run); err != nil {
			return result, errors.New(s.safeErrorText(providers.Credentials{}, fmt.Errorf("cveauto: update research run: %w", err)))
		}
	}
	startedAt := s.nowUTC()
	run.Status = domain.ResearchRunRunning
	run.StartedAt = startedAt
	run.UpdatedAt = startedAt
	if err := s.Store.UpdateResearchRun(ctx, run); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			spec := researchFailureSpec{
				Stage:         domain.AutoVerifyStageResearchFailed,
				RunStatus:     domain.ResearchRunFailed,
				ReasonCode:    researchReasonCanceled,
				SafeError:     s.safeErrorText(providers.Credentials{}, ctxErr),
				Warnings:      warnings,
				Bundle:        &bundle,
				RunID:         runID,
				Trigger:       trigger,
				BatchID:       batchID,
				Eff:           eff,
				ExistingRun:   &run,
				ExistingDoc:   existingDoc,
				ExistingState: existingState,
			}
			failResult, _ := s.recordResearchFailure(ctx, cveID, spec)
			return failResult, ctxErr
		}
		return result, errors.New(s.safeErrorText(providers.Credentials{}, fmt.Errorf("cveauto: start research run: %w", err)))
	}

	profile, err := s.Store.GetProviderProfile(ctx, eff.ResearchProviderProfileID)
	if err != nil || profile == nil {
		safe := s.safeErrorText(providers.Credentials{}, fmt.Errorf("%w: research provider profile unavailable", ErrInvalidSettings))
		spec := researchFailureSpec{
			Stage:         domain.AutoVerifyStageResearchFailed,
			RunStatus:     domain.ResearchRunFailed,
			ReasonCode:    researchReasonFailed,
			SafeError:     safe,
			Warnings:      warnings,
			Bundle:        &bundle,
			RunID:         runID,
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   &run,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		failResult, _ := s.recordResearchFailure(ctx, cveID, spec)
		return failResult, fmt.Errorf("%w: research provider profile unavailable", ErrInvalidSettings)
	}
	creds, err := s.decryptProviderCredentials(profile)
	if err != nil {
		safe := s.safeErrorText(providers.Credentials{}, err)
		spec := researchFailureSpec{
			Stage:         domain.AutoVerifyStageResearchFailed,
			RunStatus:     domain.ResearchRunFailed,
			ReasonCode:    researchReasonFailed,
			SafeError:     safe,
			Warnings:      warnings,
			Bundle:        &bundle,
			RunID:         runID,
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   &run,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		failResult, _ := s.recordResearchFailure(ctx, cveID, spec)
		return failResult, err
	}

	call := agents.CallContext{
		Profile:       *profile,
		Creds:         creds,
		RunID:         runID,
		AgentRole:     agents.RoleCVEResearcher,
		Model:         eff.ResearchModel,
		MaxTokens:     settings.MaxOutputTokens,
		MaxAttempts:   settings.MaxAttempts,
		PromptVersion: eff.ResearchPromptVersion,
	}
	usageIDs := []int64{}
	attempts := []agents.DistillerAttempt{}
	req := agents.ResearchRequest{
		Call:             call,
		CVEID:            cveID,
		CVEData:          bundle.CVEData,
		Evidence:         bundle.Evidence,
		TechniqueCatalog: techniques,
		ProbeTools:       probeTools,
		MaxAttempts:      settings.MaxAttempts,
		MaxTokens:        settings.MaxOutputTokens,
		OnAttempt: func(a agents.DistillerAttempt) {
			attempts = append(attempts, a)
		},
		OnUsage: func(id int64) {
			if id != 0 {
				usageIDs = append(usageIDs, id)
			}
		},
	}
	out, researchErr := s.Agents.Research(ctx, req)
	failure := func(stage domain.AutoVerifyStage, runStatus domain.ResearchRunStatus, reason, safe string, creds providers.Credentials) (ResearchResult, error, error) {
		acctCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		tokensIn, tokensOut := s.usageTokens(acctCtx, usageIDs)
		spec := researchFailureSpec{
			Stage:         stage,
			RunStatus:     runStatus,
			ReasonCode:    reason,
			SafeError:     safe,
			Warnings:      warnings,
			Attempts:      len(attempts),
			UsageIDs:      usageIDs,
			TokensInput:   tokensIn,
			TokensOutput:  tokensOut,
			StartedAt:     startedAt,
			Bundle:        &bundle,
			RunID:         runID,
			Trigger:       trigger,
			BatchID:       batchID,
			Eff:           eff,
			ExistingRun:   &run,
			ExistingDoc:   existingDoc,
			ExistingState: existingState,
		}
		failResult, acctErr := s.recordResearchFailure(ctx, cveID, spec)
		if acctErr != nil {
			return failResult, errors.New("cveauto: research failure accounting failed"), acctErr
		}
		return failResult, nil, nil
	}

	if researchErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil || errors.Is(researchErr, context.Canceled) || errors.Is(researchErr, context.DeadlineExceeded) {
			if ctxErr == nil {
				ctxErr = researchErr
			}
			safe := s.safeErrorText(creds, ctxErr)
			failResult, _, _ := failure(domain.AutoVerifyStageResearchFailed, domain.ResearchRunFailed, researchReasonCanceled, safe, creds)
			return failResult, ctxErr
		}
		safe := s.safeErrorText(creds, researchErr)
		if errors.Is(researchErr, agents.ErrCVEResearchNeedsReview) {
			failResult, _, _ := failure(domain.AutoVerifyStageNeedsReview, domain.ResearchRunNeedsReview, researchReasonRejected, safe, creds)
			return failResult, fmt.Errorf("%w: %s", agents.ErrCVEResearchNeedsReview, safe)
		}
		failResult, _, _ := failure(domain.AutoVerifyStageResearchFailed, domain.ResearchRunFailed, researchReasonFailed, safe, creds)
		return failResult, errors.New(safe)
	}

	// Step 6: sanitize/redact and server-side revalidate the model output.
	validated, err := s.sanitizeAndValidateResearchOutput(out, req, creds)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			safe := s.safeErrorText(creds, ctxErr)
			failResult, _, _ := failure(domain.AutoVerifyStageResearchFailed, domain.ResearchRunFailed, researchReasonCanceled, safe, creds)
			return failResult, ctxErr
		}
		safe := s.safeErrorText(creds, err)
		failResult, _, _ := failure(domain.AutoVerifyStageNeedsReview, domain.ResearchRunNeedsReview, researchReasonRejected, safe, creds)
		return failResult, fmt.Errorf("%w: %s", agents.ErrCVEResearchNeedsReview, safe)
	}
	d1Out, err := validated.ToDistillerOutput()
	if err != nil {
		safe := s.safeErrorText(creds, err)
		failResult, _, _ := failure(domain.AutoVerifyStageNeedsReview, domain.ResearchRunNeedsReview, researchReasonRejected, safe, creds)
		return failResult, fmt.Errorf("%w: %s", agents.ErrCVEResearchNeedsReview, safe)
	}
	claimsRaw, err := json.Marshal(validated.Claims)
	if err != nil || len(claimsRaw) > 60*1024 {
		reasonErr := errors.New("claims ledger exceeds bounds")
		if err != nil {
			reasonErr = err
		}
		safe := s.safeErrorText(creds, reasonErr)
		failResult, _, _ := failure(domain.AutoVerifyStageNeedsReview, domain.ResearchRunNeedsReview, researchReasonRejected, safe, creds)
		return failResult, fmt.Errorf("%w: %s", agents.ErrCVEResearchNeedsReview, safe)
	}
	warningsJSON, err := marshalWarnings(warnings)
	if err != nil {
		safe := s.safeErrorText(creds, err)
		failResult, _, _ := failure(domain.AutoVerifyStageNeedsReview, domain.ResearchRunNeedsReview, researchReasonRejected, safe, creds)
		return failResult, fmt.Errorf("%w: %s", agents.ErrCVEResearchNeedsReview, safe)
	}
	provenanceExtra, err := buildResearchProvenanceExtraJSON(
		runID, bundle.ManifestHash, agents.CVEResearchSchemaVersion,
		agents.CVEResearchPromptHash(), sourceHashes, catalogHashes,
	)
	if err != nil {
		safe := s.safeErrorText(creds, err)
		failResult, _, _ := failure(domain.AutoVerifyStageResearchFailed, domain.ResearchRunFailed, researchReasonFailed, safe, creds)
		return failResult, errors.New(safe)
	}
	acctCtxForTokens, cancelTokens := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	tokensIn, tokensOut := s.usageTokens(acctCtxForTokens, usageIDs)
	cancelTokens()
	usageJSON := researchUsageIDsJSON(usageIDs)
	evidenceIDsJSON := researchEvidenceIDsJSON(bundle.EvidenceIDs)
	attemptsCount := len(attempts)
	if attemptsCount == 0 {
		attemptsCount = 1
	}

	publishDoc, _, publishErr := s.Distiller.PublishResearch(ctx, distill.ResearchPublishInput{
		CVEID:               cveID,
		SourceHash:          bundle.ManifestHash,
		ProviderProfileID:   eff.ResearchProviderProfileID,
		Model:               eff.ResearchModel,
		PromptVersion:       eff.ResearchPromptVersion,
		RunID:               runID,
		Output:              d1Out,
		ProvenanceExtraJSON: provenanceExtra,
		Warnings:            warnings,
	})
	if publishErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil || errors.Is(publishErr, context.Canceled) || errors.Is(publishErr, context.DeadlineExceeded) {
			if ctxErr == nil {
				ctxErr = publishErr
			}
			safe := s.safeErrorText(creds, ctxErr)
			failResult, _, _ := failure(domain.AutoVerifyStageResearchFailed, domain.ResearchRunFailed, researchReasonCanceled, safe, creds)
			return failResult, ctxErr
		}
		safe := s.safeErrorText(creds, publishErr)
		failResult, _, _ := failure(domain.AutoVerifyStageResearchFailed, domain.ResearchRunFailed, researchReasonFailed, safe, creds)
		primaryErr := errors.New(safe)
		if errors.Is(publishErr, distill.ErrDistillPublishConflict) {
			primaryErr = fmt.Errorf("%w: %s", distill.ErrDistillPublishConflict, safe)
		}
		return failResult, primaryErr
	}

	// Step 6 continued: terminal accounting uses a detached context so a
	// committed publish is never reported as a failed/cancelled fake outcome.
	acctCtx, cancelAcct := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelAcct()
	completedAt := s.nowUTC()
	run.Status = domain.ResearchRunCompleted
	run.DocID = publishDoc.ID
	run.DocVersion = publishDoc.Version
	run.DocContentHash = publishDoc.ContentHash
	run.ClaimsJSON = string(claimsRaw)
	run.EvidenceIDsJSON = evidenceIDsJSON
	run.WarningsJSON = warningsJSON
	run.UsageRecordIDsJSON = usageJSON
	run.TokensInput = tokensIn
	run.TokensOutput = tokensOut
	run.Attempts = attemptsCount
	run.Error = ""
	run.CompletedAt = completedAt
	run.UpdatedAt = completedAt
	if err := s.Store.UpdateResearchRun(acctCtx, run); err != nil {
		safe := s.safeErrorText(creds, fmt.Errorf("cveauto: record completed research run: %w", err))
		return result, errors.New(safe)
	}
	var state domain.AutoVerifyState
	if existingState != nil {
		state = *existingState
	}
	state.CVEID = cveID
	state.Stage = domain.AutoVerifyStageResearchReady
	state.Attempts = 1
	if existingState != nil {
		state.Attempts = existingState.Attempts + 1
	}
	state.LastError = ""
	state.NextRetryAt = time.Time{}
	state.LastResearchRunID = runID
	state.DocID = publishDoc.ID
	state.DocVersion = publishDoc.Version
	state.DocContentHash = publishDoc.ContentHash
	state.EvidenceManifestHash = bundle.ManifestHash
	state.WarningCodesJSON = researchWarningCodesJSON(warnings)
	state.WarningCount = len(warnings)
	state.LastAttemptedAt = completedAt
	state.UpdatedAt = completedAt
	if state.CreatedAt.IsZero() {
		state.CreatedAt = completedAt
	}
	if state.UpdatedAt.Before(state.CreatedAt) {
		state.UpdatedAt = state.CreatedAt
	}
	if err := s.Store.UpsertAutoVerifyState(acctCtx, state); err != nil {
		safe := s.safeErrorText(creds, fmt.Errorf("cveauto: record research state: %w", err))
		return result, errors.New(safe)
	}

	result.CVEID = cveID
	result.RunID = runID
	result.DocID = publishDoc.ID
	result.DocVersion = publishDoc.Version
	result.DocContentHash = publishDoc.ContentHash
	result.EvidenceManifestHash = bundle.ManifestHash
	result.Status = domain.DistillStatusReady
	result.Skipped = false
	result.Reason = ""
	result.Warnings = warnings
	result.UsageRecordIDs = normalizeUsageRecordIDs(usageIDs)
	return result, nil
}

func (s *Service) recordResearchFailure(ctx context.Context, cveID string, spec researchFailureSpec) (ResearchResult, error) {
	acctCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	result := ResearchResult{CVEID: cveID, RunID: spec.RunID}
	warnings := normalizeResearchWarnings(spec.Warnings)
	if result.RunID == "" {
		result.RunID = "cres_" + uuid.NewString()
		spec.RunID = result.RunID
	}
	if spec.ExistingDoc != nil {
		fillResearchResultDoc(&result, spec.ExistingDoc)
	} else if spec.ExistingState != nil && spec.ExistingState.DocID != "" {
		result.DocID = spec.ExistingState.DocID
		result.DocVersion = spec.ExistingState.DocVersion
		result.DocContentHash = spec.ExistingState.DocContentHash
	}
	if spec.Bundle != nil {
		result.EvidenceManifestHash = spec.Bundle.ManifestHash
	} else if spec.ExistingState != nil {
		result.EvidenceManifestHash = spec.ExistingState.EvidenceManifestHash
	} else if spec.ExistingDoc != nil {
		result.EvidenceManifestHash = spec.ExistingDoc.SourceHash
	}
	result.Warnings = warnings
	result.UsageRecordIDs = normalizeUsageRecordIDs(spec.UsageIDs)

	now := s.nowUTC()
	warningsJSON, werr := marshalWarnings(warnings)
	if werr != nil {
		warningsJSON = "[]"
	}
	errorText := strings.TrimSpace(spec.SafeError)
	if spec.ReasonCode != "" && !strings.HasPrefix(errorText, spec.ReasonCode) {
		if errorText == "" {
			errorText = spec.ReasonCode
		} else {
			errorText = spec.ReasonCode + ": " + errorText
		}
	}
	errorText = strings.Join(strings.Fields(cleanEvidenceControls(errorText)), " ")
	errorText, _ = truncateUTF8Bytes(errorText, 2000)
	if errorText == "" {
		errorText = "research error"
	}

	var run domain.ResearchRun
	rowExists := false
	if spec.ExistingRun != nil {
		run = *spec.ExistingRun
		rowExists = true
	} else {
		run = domain.ResearchRun{
			ID:          spec.RunID,
			CVEID:       cveID,
			Trigger:     spec.Trigger,
			RequestedBy: "cve_auto",
			CreatedAt:   now,
		}
	}
	if !run.Trigger.Valid() {
		run.Trigger = domain.DistillTriggerManual
	}
	if spec.Trigger.Valid() {
		run.Trigger = spec.Trigger
	}
	run.ID = spec.RunID
	run.CVEID = cveID
	if spec.BatchID != "" {
		run.BatchID = spec.BatchID
	}
	run.Status = spec.RunStatus
	run.ResearchProviderProfileID = spec.Eff.ResearchProviderProfileID
	run.ResearchModel = spec.Eff.ResearchModel
	run.ResearchPromptVersion = spec.Eff.ResearchPromptVersion
	run.ResearchSchemaVersion = agents.CVEResearchSchemaVersion
	run.PromptSHA256 = agents.CVEResearchPromptHash()
	run.SkillHashesJSON = "[]"
	if spec.Bundle != nil {
		run.EvidenceManifestHash = spec.Bundle.ManifestHash
		run.EvidenceIDsJSON = researchEvidenceIDsJSON(spec.Bundle.EvidenceIDs)
	} else {
		if run.EvidenceIDsJSON == "" {
			run.EvidenceIDsJSON = "[]"
		}
	}
	run.DocID = ""
	run.DocVersion = 0
	run.DocContentHash = ""
	run.ClaimsJSON = "[]"
	run.WarningsJSON = warningsJSON
	run.UsageRecordIDsJSON = researchUsageIDsJSON(spec.UsageIDs)
	run.TokensInput = spec.TokensInput
	run.TokensOutput = spec.TokensOutput
	run.Attempts = spec.Attempts
	run.Error = errorText
	if run.CreatedAt.IsZero() {
		run.CreatedAt = now
	}
	if spec.StartedAt.IsZero() {
		if run.StartedAt.IsZero() {
			run.StartedAt = now
		}
	} else {
		run.StartedAt = spec.StartedAt
	}
	if run.StartedAt.Before(run.CreatedAt) {
		run.StartedAt = run.CreatedAt
	}
	run.CompletedAt = now
	if run.CompletedAt.Before(run.CreatedAt) {
		run.CompletedAt = run.CreatedAt
	}
	run.UpdatedAt = now
	if run.UpdatedAt.Before(run.CreatedAt) {
		run.UpdatedAt = run.CreatedAt
	}
	var acctErr error
	if rowExists {
		if err := s.Store.UpdateResearchRun(acctCtx, run); err != nil {
			acctErr = err
		}
	} else if err := s.Store.CreateResearchRun(acctCtx, run); err != nil {
		acctErr = err
	}

	var state domain.AutoVerifyState
	if spec.ExistingState != nil {
		state = *spec.ExistingState
	}
	state.CVEID = cveID
	state.Stage = spec.Stage
	state.Attempts = 1
	if spec.ExistingState != nil {
		state.Attempts = spec.ExistingState.Attempts + 1
	}
	state.LastError = errorText
	state.LastResearchRunID = spec.RunID
	state.WarningCodesJSON = researchWarningCodesJSON(warnings)
	state.WarningCount = len(warnings)
	state.LastAttemptedAt = now
	state.UpdatedAt = now
	if state.CreatedAt.IsZero() {
		state.CreatedAt = now
	}
	if state.UpdatedAt.Before(state.CreatedAt) {
		state.UpdatedAt = state.CreatedAt
	}
	if state.LastAttemptedAt.Before(state.CreatedAt) {
		state.LastAttemptedAt = state.CreatedAt
	}
	if state.DocID == "" && spec.ExistingDoc != nil {
		state.DocID = spec.ExistingDoc.ID
		state.DocVersion = spec.ExistingDoc.Version
		state.DocContentHash = spec.ExistingDoc.ContentHash
		if state.EvidenceManifestHash == "" {
			state.EvidenceManifestHash = spec.ExistingDoc.SourceHash
		}
	}
	if state.DocID == "" && state.EvidenceManifestHash == "" && spec.Bundle != nil {
		state.EvidenceManifestHash = spec.Bundle.ManifestHash
	}
	if err := s.Store.UpsertAutoVerifyState(acctCtx, state); err != nil {
		if acctErr == nil {
			acctErr = err
		}
	}
	if acctErr != nil {
		return result, errors.New("cveauto: research failure accounting failed")
	}
	return result, nil
}

func fillResearchResultDoc(result *ResearchResult, doc *domain.DistillDoc) {
	if result == nil || doc == nil {
		return
	}
	result.DocID = doc.ID
	result.DocVersion = doc.Version
	result.DocContentHash = doc.ContentHash
	result.Status = doc.Status
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func validResearchRunIDToken(id string) bool {
	if len(id) <= len("cres_") || len(id) > 128 || !strings.HasPrefix(id, "cres_") {
		return false
	}
	for _, r := range id[len("cres_"):] {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func validResearchBatchID(id string) bool {
	if id == "" {
		return true
	}
	if strings.TrimSpace(id) != id || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func isLowerHexSHA256(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, r := range v {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			continue
		}
		return false
	}
	return true
}

func researchManifestForDoc(doc *domain.DistillDoc, state *domain.AutoVerifyState, completedRuns []domain.ResearchRun) string {
	if doc == nil {
		return ""
	}
	for i := range completedRuns {
		run := completedRuns[i]
		if run.Status == domain.ResearchRunCompleted && run.DocID == doc.ID &&
			run.DocVersion == doc.Version && run.DocContentHash == doc.ContentHash &&
			isLowerHexSHA256(run.EvidenceManifestHash) {
			return run.EvidenceManifestHash
		}
	}
	if state != nil && state.DocID == doc.ID && state.DocVersion == doc.Version &&
		state.DocContentHash == doc.ContentHash && isLowerHexSHA256(state.EvidenceManifestHash) {
		return state.EvidenceManifestHash
	}
	if isLowerHexSHA256(doc.SourceHash) {
		return doc.SourceHash
	}
	return ""
}

func researchDocCacheMatches(doc *domain.DistillDoc, eff EffectiveAutoVerifyConfig, manifest string, catalogHashes researchCatalogHashesProvenance) (*researchProvenanceExtra, bool) {
	if doc == nil || doc.Status != domain.DistillStatusReady || doc.EffectiveTrust() != domain.KnowledgeTrustDerived {
		return nil, false
	}
	if doc.SourceHash != manifest ||
		doc.ProviderProfileID != eff.ResearchProviderProfileID ||
		doc.Model != eff.ResearchModel ||
		doc.PromptVersion != eff.ResearchPromptVersion ||
		doc.SchemaVersion != domain.DistillSchemaVersion {
		return nil, false
	}
	if !isLowerHexSHA256(doc.ContentHash) || attackkb.ContentHashForDoc(*doc) != doc.ContentHash {
		return nil, false
	}
	for _, idea := range doc.Ideas {
		if !isLowerHexSHA256(idea.ContentHash) || attackkb.ContentHashForIdeaWithDoc(idea, *doc) != idea.ContentHash {
			return nil, false
		}
	}
	prov, ok := extractDocResearchProvenance(doc.ProvenanceJSON)
	if !ok {
		return nil, false
	}
	if prov.ResearchRunID == "" || prov.EvidenceManifestHash != manifest ||
		prov.ResearchSchemaVersion != agents.CVEResearchSchemaVersion ||
		prov.PromptSHA256 != agents.CVEResearchPromptHash() ||
		len(prov.SkillHashes) != 0 ||
		prov.CatalogHashes != catalogHashes {
		return nil, false
	}
	return prov, true
}

func researchRunMatchesCache(run *domain.ResearchRun, doc *domain.DistillDoc, eff EffectiveAutoVerifyConfig, manifest string) bool {
	if run == nil || doc == nil {
		return false
	}
	return run.Status == domain.ResearchRunCompleted &&
		strings.EqualFold(run.CVEID, doc.CVEID) &&
		run.DocID == doc.ID &&
		run.DocVersion == doc.Version &&
		run.DocContentHash == doc.ContentHash &&
		run.EvidenceManifestHash == manifest &&
		run.ResearchProviderProfileID == eff.ResearchProviderProfileID &&
		run.ResearchModel == eff.ResearchModel &&
		run.ResearchPromptVersion == eff.ResearchPromptVersion &&
		run.ResearchSchemaVersion == agents.CVEResearchSchemaVersion &&
		run.PromptSHA256 == agents.CVEResearchPromptHash() &&
		researchRunSkillHashesEmpty(run.SkillHashesJSON)
}

func researchRunSkillHashesEmpty(raw string) bool {
	if trimmed := strings.TrimSpace(raw); trimmed != "" && trimmed != "[]" {
		var hashes []string
		if err := json.Unmarshal([]byte(trimmed), &hashes); err != nil || len(hashes) != 0 {
			return false
		}
	}
	return true
}

// provenanceMatchingCompletedRun finds a completed research run that matches
// the document's cache criteria and provenance research_run_id. Looking up the
// provenance run directly keeps repeated non-force research cache hits working
// after a cache-skip job records a newer equivalent completed run row.
func (s *Service) provenanceMatchingCompletedRun(ctx context.Context, runs []domain.ResearchRun, doc *domain.DistillDoc, eff EffectiveAutoVerifyConfig, manifest, provenanceRunID string) (*domain.ResearchRun, bool) {
	provenanceRunID = strings.TrimSpace(provenanceRunID)
	if provenanceRunID == "" {
		return nil, false
	}
	if s != nil && s.Store != nil {
		if run, err := s.Store.GetResearchRun(ctx, provenanceRunID); err == nil && run != nil &&
			researchRunMatchesCache(run, doc, eff, manifest) {
			return run, true
		}
	}
	for i := range runs {
		if runs[i].ID == provenanceRunID && researchRunMatchesCache(&runs[i], doc, eff, manifest) {
			return &runs[i], true
		}
	}
	return nil, false
}

func (s *Service) sanitizeAndValidateResearchOutput(out agents.ResearchOutput, req agents.ResearchRequest, creds providers.Credentials) (agents.ResearchOutput, error) {
	var zero agents.ResearchOutput
	redactor := s.redactorWithCreds(creds)
	if redactor == nil {
		return zero, trajectory.ErrRedactorRequired
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return zero, fmt.Errorf("cveauto: encode research output: %w", err)
	}
	clean, err := trajectory.SanitizeForCapture(redactor, raw)
	if err != nil {
		return zero, fmt.Errorf("cveauto: sanitize research output: %w", err)
	}
	var sanitized agents.ResearchOutput
	if err := json.Unmarshal(clean, &sanitized); err != nil {
		return zero, errors.New("cveauto: sanitized research output is not valid JSON")
	}
	validated, _, err := agents.ValidateResearchOutput(sanitized, req)
	if err != nil {
		return zero, err
	}
	return validated, nil
}

func (s *Service) redactorWithCreds(creds providers.Credentials) *vault.Redactor {
	if s == nil || s.Redactor == nil {
		return nil
	}
	redactor := s.Redactor.Clone()
	if creds.APIKey != "" {
		redactor.AddSecret(creds.APIKey)
	}
	for _, value := range creds.ExtraHeaders {
		if value != "" {
			redactor.AddSecret(value)
		}
	}
	return redactor
}

func (s *Service) safeErrorText(creds providers.Credentials, err error) string {
	if err == nil {
		return "research error"
	}
	redactor := s.redactorWithCreds(creds)
	if redactor == nil {
		return "research error"
	}
	clean, cleanErr := trajectory.SanitizeForCapture(redactor, []byte(err.Error()))
	if cleanErr != nil {
		return "research error"
	}
	text := strings.ToValidUTF8(string(clean), "")
	text = strings.Join(strings.Fields(cleanEvidenceControls(text)), " ")
	text, _ = truncateUTF8Bytes(text, 2000)
	if text == "" {
		return "research error"
	}
	return text
}

func (s *Service) decryptProviderCredentials(profile *domain.ProviderProfile) (providers.Credentials, error) {
	var creds providers.Credentials
	if profile == nil {
		return creds, fmt.Errorf("%w: provider profile is missing: %w", ErrInvalidSettings, distill.ErrProviderNotFound)
	}
	if len(profile.APIKeyEncrypted) > 0 {
		if s.Sealer == nil {
			return creds, fmt.Errorf("%w: sealer is not configured", ErrAutoVerifyUnavailable)
		}
		plain, err := s.Sealer.Open(profile.APIKeyEncrypted)
		if err != nil {
			return creds, fmt.Errorf("%w: provider profile %s credentials are not decryptable: %w", ErrInvalidSettings, profile.ID, distill.ErrProviderInvalid)
		}
		creds.APIKey = string(plain)
	}
	if len(profile.ExtraHeadersEncrypted) > 0 {
		if s.Sealer == nil {
			return creds, fmt.Errorf("%w: sealer is not configured", ErrAutoVerifyUnavailable)
		}
		plain, err := s.Sealer.Open(profile.ExtraHeadersEncrypted)
		if err != nil {
			return creds, fmt.Errorf("%w: provider profile %s extra headers are not decryptable: %w", ErrInvalidSettings, profile.ID, distill.ErrProviderInvalid)
		}
		if len(strings.TrimSpace(string(plain))) > 0 {
			var headers map[string]string
			if err := json.Unmarshal(plain, &headers); err != nil {
				return creds, fmt.Errorf("%w: provider profile %s extra headers are invalid: %w", ErrInvalidSettings, profile.ID, distill.ErrProviderInvalid)
			}
			if len(headers) > 0 {
				creds.ExtraHeaders = headers
			}
		}
	}
	return creds, nil
}

func (s *Service) usageTokens(ctx context.Context, ids []int64) (int64, int64) {
	ids = normalizeUsageRecordIDs(ids)
	if len(ids) == 0 || s == nil || s.Store == nil {
		return 0, 0
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	var input, output int64
	if err := s.Store.DB().QueryRowContext(ctx,
		`SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) FROM usage_records WHERE id IN (`+placeholders+`)`,
		args...).Scan(&input, &output); err != nil {
		return 0, 0
	}
	return input, output
}

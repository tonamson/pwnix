package distill

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/kb"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Distiller pipeline sentinels. API handlers map these with errors.Is; the
// provider key never appears in any error.
var (
	ErrProviderNotFound       = errors.New("distill: provider profile not found")
	ErrProviderInvalid        = errors.New("distill: provider profile invalid or inactive")
	ErrDistillerUnavailable   = errors.New("distill: service unavailable")
	ErrDistillInputTooLarge   = errors.New("distill: source bundle exceeds limits")
	ErrDistillCVENotFound     = errors.New("distill: CVE not found")
	ErrDistillPublishConflict = errors.New("distill: publish conflict")
)

var distillCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// Service compiles local KB CVEs into derived distiller documents and
// publishes them with the U7 knowledge lake in one coordinated transaction.
// Every dependency is optional only for the methods that do not use it.
type Service struct {
	Store      *store.Store
	KB         *kb.Service
	Artifacts  *artifacts.Store
	Lake       *LakeIngestor
	Agents     *agents.Set
	Sealer     *secrets.Sealer
	Redactor   *vault.Redactor
	ProbeTools func() []string
	Techniques func(ctx context.Context) ([]agents.DistillerTechnique, error)
	Now        func() time.Time

	compileLocks *compileLockRegistry
}

var compileLocksInit sync.Mutex

type compileLockRegistry struct {
	mu      sync.Mutex
	entries map[string]*compileLock
}

type compileLock struct {
	sem  chan struct{}
	refs int
}

func (s *Service) acquireCompileLock(ctx context.Context, cveID string) (func(), error) {
	if s == nil {
		return nil, ErrDistillerUnavailable
	}
	compileLocksInit.Lock()
	if s.compileLocks == nil {
		s.compileLocks = &compileLockRegistry{entries: make(map[string]*compileLock)}
	}
	reg := s.compileLocks
	compileLocksInit.Unlock()
	return reg.acquire(ctx, cveID)
}

type cveLockHeldContextKey struct{}

type cveLockHeldMarker struct {
	svc   *Service
	cveID string
}

// WithCVELockHeld returns a context marked as already holding this service's
// per-CVE lock for cveID. Its only intended caller is the shared-lock owner
// (for example cveauto Verify/RetryPromotion) so a nested promotion call does
// not self-deadlock on the same lock.
func (s *Service) WithCVELockHeld(ctx context.Context, cveID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, cveLockHeldContextKey{}, cveLockHeldMarker{svc: s, cveID: normalizeDistillCVE(cveID)})
}

func cveLockHeldByContext(ctx context.Context, s *Service, cveID string) bool {
	if ctx == nil || s == nil {
		return false
	}
	marker, ok := ctx.Value(cveLockHeldContextKey{}).(cveLockHeldMarker)
	return ok && marker.svc == s && marker.cveID == cveID
}

// AcquireCVELock acquires the shared in-process per-CVE lock used by D1
// Compile, PromoteTrust and DeleteDoc. Automated research callers use the same
// registry on a shared Service instance so research, verification and D1
// operations for one CVE are serialized. The returned function is idempotent
// and must be called to release the lock.
func (s *Service) AcquireCVELock(ctx context.Context, cveID string) (func(), error) {
	if s == nil {
		return nil, ErrDistillerUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cveID = normalizeDistillCVE(cveID)
	if cveID == "" {
		return nil, fmt.Errorf("distill: cve_id is required")
	}
	release, err := s.acquireCompileLock(ctx, cveID)
	if err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(release)
	}, nil
}

func (r *compileLockRegistry) acquire(ctx context.Context, key string) (func(), error) {
	r.mu.Lock()
	lock := r.entries[key]
	if lock == nil {
		lock = &compileLock{sem: make(chan struct{}, 1)}
		r.entries[key] = lock
	}
	lock.refs++
	r.mu.Unlock()
	select {
	case lock.sem <- struct{}{}:
		return func() {
			<-lock.sem
			r.release(key, lock)
		}, nil
	case <-ctx.Done():
		r.release(key, lock)
		return nil, ctx.Err()
	}
}

func (r *compileLockRegistry) release(key string, lock *compileLock) {
	r.mu.Lock()
	lock.refs--
	if lock.refs == 0 {
		delete(r.entries, key)
	}
	r.mu.Unlock()
}

// CompileOptions controls one compile attempt. Force recompiles even a
// verified document; RunID is the optional queued run attribution.
type CompileOptions struct {
	Force   bool
	Trigger domain.DistillTrigger
	RunID   string
}

// CompileResult is the bounded outcome of one compile attempt.
type CompileResult struct {
	CVEID          string
	DocID          string
	Status         domain.DistillStatus
	Version        int
	Skipped        bool
	Reason         string
	UsageRecordIDs []int64
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) requireCompileDeps() error {
	if s == nil || s.Store == nil || s.KB == nil || s.Lake == nil || s.Agents == nil || s.Agents.Gateway == nil || s.Redactor == nil {
		return ErrDistillerUnavailable
	}
	return nil
}

// Compile is the fail-closed distiller pipeline: settings/provider validation,
// cached source bundle, strict extraction, redaction, server-side revalidation,
// provisional lake ingest and a single publish transaction. No failure path
// publishes a partial document or leaves a searchable provisional row.
func (s *Service) Compile(ctx context.Context, cveID string, opts CompileOptions) (CompileResult, error) {
	result := CompileResult{}
	if err := s.requireCompileDeps(); err != nil {
		return result, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	cveID = normalizeDistillCVE(cveID)
	result.CVEID = cveID
	if !distillCVEPattern.MatchString(cveID) {
		return result, fmt.Errorf("%w: %s", ErrDistillCVENotFound, cveID)
	}
	trigger := opts.Trigger
	if trigger == "" {
		trigger = domain.DistillTriggerManual
	}
	if !trigger.Valid() {
		return result, fmt.Errorf("distill: invalid trigger %q", trigger)
	}
	runID := strings.TrimSpace(opts.RunID)
	if err := validateRunID(runID); err != nil {
		return result, err
	}

	settings, err := s.loadSettings(ctx)
	if err != nil {
		return result, err
	}
	if strings.TrimSpace(settings.ProviderProfileID) == "" {
		return result, fmt.Errorf("%w: provider_profile_id is required", ErrProviderNotFound)
	}
	if err := s.ValidateSettings(ctx, settings); err != nil {
		if errors.Is(err, ErrProviderNotFound) || errors.Is(err, ErrProviderInvalid) || errors.Is(err, ErrDistillerUnavailable) {
			return result, err
		}
		return result, fmt.Errorf("%w: %v", ErrProviderInvalid, err)
	}

	release, err := s.acquireCompileLock(ctx, cveID)
	if err != nil {
		return result, err
	}
	defer release()

	existing, err := s.Store.GetDistillDocByCVE(ctx, cveID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return result, fmt.Errorf("distill: load document: %w", err)
	}
	if existing != nil {
		result.DocID = existing.ID
		result.Version = existing.Version
		result.Status = existing.Status
		if existing.EffectiveTrust() == domain.KnowledgeTrustVerified && !opts.Force && existing.Status.Visible() {
			result.Skipped = true
			result.Reason = "verified"
			return result, nil
		}
	}

	bundle, err := s.BuildSourceBundle(ctx, cveID)
	if err != nil {
		return result, err
	}
	if existing != nil && !opts.Force && existing.Status == domain.DistillStatusReady &&
		validSHA256(existing.ContentHash) && compileCacheKeyMatches(existing, settings, bundle.SourceHash) {
		result.Skipped = true
		result.Reason = "cache_hit"
		return result, nil
	}

	profile, err := s.providerProfile(ctx, settings.ProviderProfileID)
	if err != nil {
		return result, err
	}
	if err := validateProviderModel(profile, settings.Model); err != nil {
		return result, err
	}
	call, err := s.callContextForProfile(profile, settings, runID)
	if err != nil {
		return result, err
	}

	usageIDs := make([]int64, 0, settings.MaxAttempts)
	req := agents.DistillerRequest{
		Call:             call,
		CVEID:            cveID,
		CVEData:          bundle.CVEData,
		Sources:          bundle.Sources,
		TechniqueCatalog: bundle.TechniqueCatalog,
		ProbeTools:       bundle.ProbeTools,
		MaxAttempts:      settings.MaxAttempts,
		MaxTokens:        settings.MaxOutputTokens,
		OnUsage: func(id int64) {
			if id != 0 {
				usageIDs = append(usageIDs, id)
			}
		},
	}

	out, distillErr := s.Agents.Distill(ctx, req)
	if distillErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, ctxErr
		}
		status := domain.DistillStatusFailed
		if errors.Is(distillErr, agents.ErrDistillNeedsReview) {
			status = domain.DistillStatusNeedsReview
		}
		return s.failCompile(ctx, result, existing, status, distillErr, runID, cveID, usageIDs, call.Creds.APIKey, call.Creds.ExtraHeaders)
	}

	sanitized, err := s.sanitizeDistillerOutput(out, call.Creds.APIKey, call.Creds.ExtraHeaders)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, ctxErr
		}
		status := domain.DistillStatusNeedsReview
		reviewErr := fmt.Errorf("%w: %v", agents.ErrDistillNeedsReview, err)
		return s.failCompile(ctx, result, existing, status, reviewErr, runID, cveID, usageIDs, call.Creds.APIKey, call.Creds.ExtraHeaders)
	}
	sanitized, _, err = agents.ValidateDistillerOutput(sanitized, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, ctxErr
		}
		reviewErr := fmt.Errorf("%w: %v", agents.ErrDistillNeedsReview, err)
		return s.failCompile(ctx, result, existing, domain.DistillStatusNeedsReview, reviewErr, runID, cveID, usageIDs, call.Creds.APIKey, call.Creds.ExtraHeaders)
	}
	if len(bundle.Sources) == 0 && !containsMetadataOnlyGap(sanitized.UnresolvedGaps) {
		sanitized.UnresolvedGaps = append([]string{distillMetadataOnlyGap}, sanitized.UnresolvedGaps...)
		if len(sanitized.UnresolvedGaps) > 20 {
			sanitized.UnresolvedGaps = sanitized.UnresolvedGaps[:20]
		}
	}

	doc, ideas, err := s.buildPublishedDoc(existing, settings, bundle, sanitized, runID)
	if err != nil {
		reviewErr := fmt.Errorf("%w: %v", agents.ErrDistillNeedsReview, err)
		return s.failCompile(ctx, result, existing, domain.DistillStatusNeedsReview, reviewErr, runID, cveID, usageIDs, call.Creds.APIKey, call.Creds.ExtraHeaders)
	}

	docItemID, ideaItemIDs, err := s.Lake.IngestDocAndIdeas(ctx, doc, ideas)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, ctxErr
		}
		return s.failCompile(ctx, result, existing, domain.DistillStatusFailed, err, runID, cveID, usageIDs, call.Creds.APIKey, call.Creds.ExtraHeaders)
	}
	doc.KnowledgeItemID = docItemID
	for idx := range ideas {
		if id := strings.TrimSpace(ideaItemIDs[ideas[idx].ID]); id != "" {
			ideas[idx].KnowledgeItemID = id
		}
	}
	doc.Ideas = ideas

	if err := s.Store.PublishDistillDoc(ctx, doc, ideas); err != nil {
		s.cleanupNewLakeItems(doc, ideas)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, ctxErr
		}
		publishErr := fmt.Errorf("%w: %w", ErrDistillPublishConflict, err)
		return s.failCompile(ctx, result, existing, domain.DistillStatusFailed, publishErr, runID, cveID, usageIDs, call.Creds.APIKey, call.Creds.ExtraHeaders)
	}

	if existing != nil {
		s.cleanupSupersededLakeItems(existing)
	}
	result.DocID = doc.ID
	result.Status = domain.DistillStatusReady
	result.Version = doc.Version
	result.UsageRecordIDs = usageIDs
	return result, nil
}

// Status returns the bounded corpus counters used by the admin surface.
func (s *Service) Status(ctx context.Context) (domain.DistillCorpusStats, error) {
	var stats domain.DistillCorpusStats
	if s == nil || s.Store == nil {
		return stats, ErrDistillerUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.Store.DistillCorpusStats(ctx)
}
func compileCacheKeyMatches(existing *domain.DistillDoc, settings domain.DistillSettings, sourceHash string) bool {
	if existing == nil {
		return false
	}
	return existing.SourceHash == sourceHash &&
		existing.Model == strings.TrimSpace(settings.Model) &&
		existing.PromptVersion == settings.PromptVersion &&
		existing.SchemaVersion == domain.DistillSchemaVersion
}

func validSHA256(raw string) bool {
	raw = strings.TrimSpace(raw)
	return normalizeSHA(raw) == raw && len(raw) == 64
}

func validateRunID(runID string) error {
	if runID == "" {
		return nil
	}
	if len(runID) > 128 {
		return fmt.Errorf("distill: run_id exceeds 128 bytes")
	}
	for _, r := range runID {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("distill: run_id contains control characters")
		}
	}
	return nil
}

func docRunID(runID string) string {
	runID = strings.TrimSpace(runID)
	if strings.HasPrefix(runID, "drun_") {
		return runID
	}
	return ""
}

func containsMetadataOnlyGap(gaps []string) bool {
	for _, gap := range gaps {
		lower := strings.ToLower(gap)
		if strings.Contains(lower, "metadata-only") || strings.Contains(lower, "metadata only") || strings.Contains(lower, "no local kb sources") {
			return true
		}
	}
	return false
}

func (s *Service) failCompile(ctx context.Context, result CompileResult, existing *domain.DistillDoc, status domain.DistillStatus, cause error, runID, cveID string, usageIDs []int64, apiKey string, headers map[string]string) (CompileResult, error) {
	if cause == nil {
		cause = errors.New("distill: compile failed")
	}
	safeErr := sanitizeErrorText(s.Redactor, apiKey, headers, cause)
	docID, version, finalStatus, err := s.recordCompileFailure(ctx, existing, cveID, status, safeErr, docRunID(runID))
	if err != nil {
		return result, errors.Join(cause, err)
	}
	result.DocID = docID
	result.Version = version
	result.Status = finalStatus
	result.UsageRecordIDs = usageIDs
	return result, sanitizedCause(cause, safeErr)
}

func sanitizedCause(cause error, safe string) error {
	if cause == nil {
		return errors.New(safe)
	}
	switch {
	case errors.Is(cause, agents.ErrDistillNeedsReview):
		if safe != "" && safe != cause.Error() {
			return fmt.Errorf("%w: %s", agents.ErrDistillNeedsReview, safe)
		}
		return cause
	case errors.Is(cause, ErrDistillPublishConflict):
		if safe != "" && safe != cause.Error() {
			return fmt.Errorf("%w: %s", ErrDistillPublishConflict, safe)
		}
		return cause
	default:
		if safe == "" {
			return errors.New("distiller error")
		}
		return errors.New(safe)
	}
}

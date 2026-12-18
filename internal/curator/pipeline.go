package curator

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/kb"
	"rtresearch/internal/providers"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

const (
	defaultMaxItemsPerRun       = 100
	maxItemsPerRunCap           = 500
	defaultMaxCandidatesPerItem = 12
	defaultFetchMaxBytes        = 2 << 20
	maxExtractedTextRunes       = 32 * 1024
	maxPOCTextRunes             = 256 * 1024
	defaultPendingRecheckDays   = 30
	defaultBackfillDays         = 30
	maxWarningDetails           = 100
	maxRunUsageAttempts         = 500
)

var (
	// ErrCuratorDisabled is returned when Run is invoked while the curator is
	// disabled in settings. The run is persisted with status stopped.
	ErrCuratorDisabled = errors.New("curator: pipeline disabled")
	// ErrPipelinePaused is a sentinel callers may use from PauseCheck to
	// request a graceful pause. Any non-nil PauseCheck error pauses the run.
	ErrPipelinePaused = errors.New("curator: pipeline paused")
)

// OSVPackage is an optional watched ecosystem package for OSV discovery.
type OSVPackage struct {
	Ecosystem string
	Name      string
	Version   string
}

// Pipeline orchestrates the CVE curation pipeline: incremental discovery from
// intel sources, enrichment, PoC/writeup discovery and safe fetching, strict
// LLM extraction, KB normalization/dedupe/publication, and run bookkeeping.
//
// Pipeline is stateless between Run calls; all progress is persisted in the
// store (kb_curation_runs, kb_cursors, kb_* tables). Fetching and PoC handling
// are text-only and never execute fetched code. All externally fetched content
// is stored and treated as untrusted.
type Pipeline struct {
	Store     *store.Store
	Intel     *intel.Service
	Artifacts *artifacts.Store
	Agents    *agents.Set
	KB        *kb.Service
	HTTP      *intel.Client
	// Sealer is optional and used to decrypt provider credentials (e.g. the
	// GitHub API token) for authorized provider API requests. If nil, Intel.Sealer
	// is used when available. Decrypted keys are only placed in request headers
	// and are never persisted or logged.
	Sealer *secrets.Sealer

	// Settings optionally overrides loading curator settings from the store.
	Settings func(ctx context.Context) (*domain.CuratorSettings, error)
	// Now is the clock used for cursors/timestamps; nil defaults to time.Now.
	Now func() time.Time
	// PauseCheck is called between items and before extraction batches. Any
	// non-nil error pauses the run gracefully (status paused, nil error return).
	PauseCheck func(ctx context.Context) error
	// ResolveCall optionally resolves the curator model call context (profile,
	// decrypted credentials, model). When nil, the pipeline resolves the
	// curator/default route from settings.ModelRoutingJSON and active provider
	// profiles, falling back to an empty call context when no profiles exist
	// (useful for scripted gateways in tests).
	ResolveCall func(ctx context.Context, run domain.KBCurationRun, settings domain.CuratorSettings) (agents.CallContext, error)

	// ResearchAllowlist optionally overrides the fetch host allowlist. When
	// empty, intel.LoadResearchAllowlist (intel settings or built-in defaults)
	// is used.
	ResearchAllowlist []string
	// OSVPackages optionally configures OSV ecosystem/package discovery queries.
	OSVPackages []OSVPackage
	// ExtractMaxRetries overrides the curator extraction retry count (default
	// agents.DefaultCuratorMaxRetries when <= 0).
	ExtractMaxRetries int
	// FetchMaxBytes caps fetched source body size (default 2 MiB; the effective
	// cap is the smaller of this and the HTTP client MaxBytes).
	FetchMaxBytes int64
	// MaxCandidatesPerItem bounds writeup/PoC candidate URLs fetched per CVE.
	MaxCandidatesPerItem int
	// MaxItemsOverride optionally overrides settings.MaxItemsPerRun (capped).
	MaxItemsOverride int
}

// RunCounters is the counters_json payload persisted on each curation run.
type RunCounters struct {
	Discovered         int      `json:"discovered"`
	New                int      `json:"new"`
	Updated            int      `json:"updated"`
	Processed          int      `json:"processed"`
	Enriched           int      `json:"enriched"`
	Fetched            int      `json:"fetched"`
	Writeups           int      `json:"writeups"`
	POCs               int      `json:"pocs"`
	KBSources          int      `json:"kb_sources"`
	Sources            int      `json:"sources"`
	Ready              int      `json:"ready"`
	Pending            int      `json:"pending"`
	NeedsReview        int      `json:"needs_review"`
	Failed             int      `json:"failed"`
	Skipped            int      `json:"skipped"`
	SourceErrors       int      `json:"source_errors"`
	Stale              int      `json:"stale"`
	Warnings           int      `json:"warnings"`
	Rechecked          int      `json:"rechecked,omitempty"`
	CandidatesDeferred int      `json:"candidates_deferred,omitempty"`
	WarningDetails     []string `json:"warning_details,omitempty"`
}

// RunItemAttempt records one curator extraction attempt in usage_json.
type RunItemAttempt struct {
	CVEID         string `json:"cve_id"`
	Attempt       int    `json:"attempt"`
	Valid         bool   `json:"valid"`
	Error         string `json:"error,omitempty"`
	UsageRecordID int64  `json:"usage_record_id,omitempty"`
}

// RunInProgress records the counters snapshot taken at the start of the item
// currently being processed so a paused/crashed item can be reconciled on
// resume without double-counting partial counters.
type RunInProgress struct {
	CVEID    string      `json:"cve_id"`
	Counters RunCounters `json:"counters"`
}

// RunUsage is the usage_json payload persisted on each curation run.
type RunUsage struct {
	Tokens             int64            `json:"tokens"`
	BudgetBaseline     int64            `json:"budget_baseline,omitempty"`
	UsageRecordIDs     []int64          `json:"usage_record_ids"`
	ExtractionAttempts int              `json:"extraction_attempts"`
	ExtractionFailures int              `json:"extraction_failures"`
	ExtractionRetries  int              `json:"extraction_retries"`
	ItemAttempts       []RunItemAttempt `json:"item_attempts,omitempty"`
	InProgress         *RunInProgress   `json:"in_progress,omitempty"`
}

// SourceCursorState is the JSON stored in kb_cursors.cursor_json and summarized
// in the run's cursor_json. Watermark is the last successfully processed
// discovery window end; it only advances once every CVE discovered from that
// source in the window has been processed.
type SourceCursorState struct {
	Watermark       time.Time `json:"watermark,omitempty"`
	LastCheckedAt   time.Time `json:"last_checked_at,omitempty"`
	WindowStart     time.Time `json:"window_start,omitempty"`
	WindowEnd       time.Time `json:"window_end,omitempty"`
	InitialBackfill bool      `json:"initial_backfill,omitempty"`
	LastStatus      string    `json:"last_status,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
	Pending         int       `json:"pending,omitempty"`
}

// RunCursorSummary is the cursor_json payload persisted on a curation run.
type RunCursorSummary map[string]SourceCursorState

// Run executes one curation run. If runID is empty a new run is created with
// the supplied trigger (scheduled|manual|recheck; empty defaults to
// scheduled). If runID refers to an existing paused/stopped/running run it is
// resumed, preserving its persisted counters/usage.
//
// Return contract:
//   - completed, paused (PauseCheck, external pause, token budget, quota
//     exhaustion, settings.Paused) and stopped (external stop) runs return
//     (run, nil). Quota exhaustion persists status paused with a sanitized
//     error and a curator_quota_exhausted event; budget exhaustion emits a
//     budget_exceeded event.
//   - fatal store/configuration errors persist status failed (when possible)
//     and return an error.
//   - disabled curator persists status stopped and returns ErrCuratorDisabled.
//   - context cancellation persists status paused and returns the context error.
func (p *Pipeline) Run(ctx context.Context, runID string, trigger string) (domain.KBCurationRun, error) {
	return p.RunWithOptions(ctx, runID, trigger, 0)
}

// RunWithOptions is Run with a per-call max_items override. A non-zero
// maxItems overrides settings.MaxItemsPerRun and Pipeline.MaxItemsOverride
// without mutating the shared Pipeline, so concurrent callers stay race-free.
func (p *Pipeline) RunWithOptions(ctx context.Context, runID string, trigger string, maxItems int) (domain.KBCurationRun, error) {
	var zero domain.KBCurationRun
	if p == nil || p.Store == nil {
		return zero, errors.New("curator: pipeline store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runID = strings.TrimSpace(runID)
	trig, err := normalizeTrigger(trigger)
	if err != nil {
		return zero, err
	}

	now := p.now()
	var run domain.KBCurationRun
	resuming := false
	if runID == "" {
		created, cerr := p.Store.CreateKBCurationRun(ctx, domain.KBCurationRun{
			Trigger:      trig,
			Status:       domain.KBCurationStatusRunning,
			CountersJSON: "{}",
			UsageJSON:    "{}",
			CursorJSON:   "{}",
			StartedAt:    now,
		})
		if cerr != nil {
			return zero, fmt.Errorf("curator: create run: %w", cerr)
		}
		run = *created
	} else {
		loaded, lerr := p.Store.GetKBCurationRun(ctx, runID)
		if lerr != nil {
			return zero, fmt.Errorf("curator: load run %q: %w", runID, lerr)
		}
		run = *loaded
		resuming = true
		if run.Status != domain.KBCurationStatusPaused && run.Status != domain.KBCurationStatusRunning {
			// Terminal runs are never restarted or resurrected, even when a
			// resume job races an operator stop/completion.
			return run, nil
		}
		run.Status = domain.KBCurationStatusRunning
		run.Error = ""
		run.EndedAt = time.Time{}
		if run.Trigger == "" {
			run.Trigger = trig
		}
		// Atomically transition the loaded active status -> running. A
		// concurrent stop/pause/terminal transition wins: rows affected 0
		// reloads the current state and aborts without processing.
		allowedFrom := domain.KBCurationStatusPaused
		if loaded.Status == domain.KBCurationStatusRunning {
			allowedFrom = domain.KBCurationStatusRunning
		}
		ok, terr := p.Store.UpdateKBCurationRunIfStatus(ctx, run, allowedFrom)
		if terr != nil {
			return zero, fmt.Errorf("curator: resume run %q: %w", runID, terr)
		}
		if !ok {
			latest, lerr := p.Store.GetKBCurationRun(ctx, runID)
			if lerr != nil {
				return zero, fmt.Errorf("curator: reload run %q: %w", runID, lerr)
			}
			return *latest, nil
		}
	}

	state := &pipelineRun{
		p:       p,
		run:     &run,
		cursors: RunCursorSummary{},
		nowFn:   p.now,
	}
	if resuming {
		if strings.TrimSpace(run.CountersJSON) != "" && run.CountersJSON != "{}" {
			_ = json.Unmarshal([]byte(run.CountersJSON), &state.counters)
		}
		if strings.TrimSpace(run.UsageJSON) != "" && run.UsageJSON != "{}" {
			_ = json.Unmarshal([]byte(run.UsageJSON), &state.usage)
		}
		if state.usage.InProgress != nil {
			// The previous execution was aborted mid-item; discard partial
			// counter increments so reprocessing the item remains accurate.
			state.counters = state.usage.InProgress.Counters
			state.usage.InProgress = nil
		}
		if strings.TrimSpace(run.CursorJSON) != "" && run.CursorJSON != "{}" {
			_ = json.Unmarshal([]byte(run.CursorJSON), &state.cursors)
		}
		// A manual resume gets a fresh token-budget window while cumulative
		// usage counters/tokens are preserved. BudgetBaseline records the
		// cumulative token total at the start of this resume.
		if tokens, terr := state.sumUsageTokens(ctx); terr == nil {
			state.usage.Tokens = tokens
			state.usage.BudgetBaseline = tokens
		} else if state.usage.Tokens > 0 {
			state.usage.BudgetBaseline = state.usage.Tokens
		}
	}

	settings, serr := p.loadSettings(ctx)
	if serr != nil {
		msg := sanitizeMessage("load curator settings: "+serr.Error(), 500)
		_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, msg, true)
		return *state.run, fmt.Errorf("curator: load settings: %w", serr)
	}
	state.settings = *settings

	if !state.settings.Enabled {
		_ = state.persistDetached(ctx, domain.KBCurationStatusStopped, "curator disabled", true)
		return *state.run, ErrCuratorDisabled
	}
	if state.settings.Paused {
		_ = state.persistDetached(ctx, domain.KBCurationStatusPaused, "curator paused", false)
		return *state.run, nil
	}
	if p.Intel == nil {
		msg := "curator: intel service is not configured"
		_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, msg, true)
		return *state.run, errors.New(msg)
	}
	if err := state.persist(ctx, domain.KBCurationStatusRunning, "", false); err != nil {
		return *state.run, err
	}
	if state.run.Status != domain.KBCurationStatusRunning {
		return *state.run, nil
	}

	maxItemsOverride := p.MaxItemsOverride
	if maxItems > 0 {
		maxItemsOverride = maxItems
	}
	itemLimit := effectiveMaxItems(state.settings, maxItemsOverride)

	var disc *discoveryResult
	var abort *controlOutcome
	var derr error
	if trig == domain.KBCurationTriggerRecheck {
		disc, abort, derr = state.discoverRecheckDue(ctx, itemLimit)
	} else {
		disc, abort, derr = state.discover(ctx, itemLimit)
	}
	if derr != nil {
		_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(derr.Error(), 500), true)
		return *state.run, derr
	}
	state.disc = disc
	if disc != nil {
		state.initCursorSummary()
	}
	if abort != nil {
		return state.finishAbort(ctx, abort, map[string]bool{})
	}

	enrich, eabort, eerr := state.prefetchEnrichment(ctx, disc, itemLimit)
	if eerr != nil {
		_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(eerr.Error(), 500), true)
		return *state.run, eerr
	}
	state.enrich = enrich
	if eabort != nil {
		return state.finishAbort(ctx, eabort, map[string]bool{})
	}

	processed := map[string]bool{}
	processedThisRun := 0
	var outcome *controlOutcome
	for _, cand := range disc.Candidates {
		// Candidates already completed in this uncommitted discovery batch
		// (persisted backlog from a prior run or a paused run) are skipped
		// without consuming the per-run item quota or counters.
		if state.candidateAlreadyDone(cand) {
			continue
		}
		if processedThisRun >= itemLimit {
			state.counters.CandidatesDeferred++
			continue
		}
		if out, cerr := state.checkControl(ctx); cerr != nil {
			_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(cerr.Error(), 500), true)
			return *state.run, cerr
		} else if out != nil {
			outcome = out
			break
		}

		// Snapshot counters at item start and persist it so a mid-item
		// pause/quota/context abort can reconcile counters on resume without
		// double-counting the partially processed item.
		itemStartCounters := cloneCounters(state.counters)
		state.usage.InProgress = &RunInProgress{CVEID: cand.CVEID, Counters: itemStartCounters}
		if err := state.persist(ctx, domain.KBCurationStatusRunning, "", false); err != nil {
			if ctx.Err() != nil {
				state.usage.InProgress = nil
				outcome = &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: ctx.Err()}
				break
			}
			_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(err.Error(), 500), true)
			return *state.run, err
		}
		if state.run.Status != domain.KBCurationStatusRunning {
			outcome = &controlOutcome{status: state.run.Status, errMsg: state.run.Error}
			break
		}

		itemErr := state.processItem(ctx, cand)
		if itemErr != nil {
			if ctx.Err() != nil {
				outcome = &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: ctx.Err()}
				break
			}
			if out := state.quotaOutcome(itemErr); out != nil {
				outcome = out
				break
			}
			if errors.Is(itemErr, context.Canceled) || errors.Is(itemErr, context.DeadlineExceeded) {
				retErr := itemErr
				if ctx.Err() != nil {
					retErr = ctx.Err()
				}
				outcome = &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: retErr}
				break
			}
			if isStoreError(itemErr) {
				_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(itemErr.Error(), 500), true)
				return *state.run, itemErr
			}
			// Non-fatal item error: roll back partial counters, mark failed,
			// record a warning, skip the item and continue processing others.
			state.counters = cloneCounters(itemStartCounters)
			state.usage.InProgress = nil
			state.counters.Failed++
			state.counters.Skipped++
			state.addWarning("item %s failed: %s", cand.CVEID, itemErr.Error())
		} else {
			state.usage.InProgress = nil
		}
		processed[cand.CVEID] = true
		state.markCandidateProcessed(cand)
		processedThisRun++
		state.counters.Processed++

		if ctx.Err() != nil {
			outcome = &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: ctx.Err()}
			break
		}
		if err := state.refreshTokens(ctx); err != nil {
			if ctx.Err() != nil {
				outcome = &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: ctx.Err()}
				break
			}
			_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(err.Error(), 500), true)
			return *state.run, err
		}
		state.updateCursorSummaryPending(processed)
		if err := state.persist(ctx, domain.KBCurationStatusRunning, "", false); err != nil {
			if ctx.Err() != nil {
				outcome = &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: ctx.Err()}
				break
			}
			return *state.run, err
		}
		if state.run.Status != domain.KBCurationStatusRunning {
			outcome = &controlOutcome{status: state.run.Status, errMsg: state.run.Error}
			break
		}
	}

	if outcome == nil && ctx.Err() != nil {
		outcome = &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: ctx.Err()}
	}
	if outcome != nil {
		return state.finishAbort(ctx, outcome, processed)
	}

	if err := state.commitCursors(ctx, processed); err != nil {
		_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(err.Error(), 500), true)
		return *state.run, err
	}
	if err := state.refreshTokens(ctx); err != nil {
		_ = state.persistDetached(ctx, domain.KBCurationStatusFailed, sanitizeMessage(err.Error(), 500), true)
		return *state.run, err
	}
	if err := state.persist(ctx, domain.KBCurationStatusCompleted, "", true); err != nil {
		return *state.run, err
	}
	return *state.run, nil
}

func normalizeTrigger(trigger string) (domain.KBCurationTrigger, error) {
	v := strings.ToLower(strings.TrimSpace(trigger))
	if v == "" || v == "schedule" {
		return domain.KBCurationTriggerScheduled, nil
	}
	tr := domain.KBCurationTrigger(v)
	if !tr.Valid() {
		return "", fmt.Errorf("curator: invalid run trigger %q", trigger)
	}
	return tr, nil
}

func effectiveMaxItems(st domain.CuratorSettings, override int) int {
	limit := st.MaxItemsPerRun
	if limit <= 0 {
		limit = defaultMaxItemsPerRun
	}
	if override > 0 {
		limit = override
	}
	if limit > maxItemsPerRunCap {
		limit = maxItemsPerRunCap
	}
	if limit < 1 {
		limit = 1
	}
	return limit
}

func (p *Pipeline) now() time.Time {
	if p != nil && p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *Pipeline) loadSettings(ctx context.Context) (*domain.CuratorSettings, error) {
	if p.Settings != nil {
		st, err := p.Settings(ctx)
		if err != nil {
			return nil, err
		}
		if st == nil {
			return nil, errors.New("curator: settings provider returned nil")
		}
		cp := *st
		return &cp, nil
	}
	st, err := p.Store.GetCuratorSettings(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return &domain.CuratorSettings{
			Enabled:             false,
			IntervalMinutes:     360,
			InitialBackfillDays: defaultBackfillDays,
			PendingRecheckDays:  defaultPendingRecheckDays,
			MaxItemsPerRun:      defaultMaxItemsPerRun,
			TokenBudgetPerRun:   200000,
			ModelRoutingJSON:    "{}",
			EnabledSourcesJSON:  "[]",
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return st, nil
}

// storeError marks fatal persistence errors so item loops fail the run instead
// of skipping the item.
type storeError struct{ err error }

func (e *storeError) Error() string { return e.err.Error() }
func (e *storeError) Unwrap() error { return e.err }

func wrapStoreError(err error) error {
	if err == nil {
		return nil
	}
	return &storeError{err: err}
}

func isStoreError(err error) bool {
	var se *storeError
	return errors.As(err, &se)
}

type controlOutcome struct {
	status       domain.KBCurationStatus
	errMsg       string
	eventKind    string
	eventPayload any
	retErr       error
}

type pipelineRun struct {
	p        *Pipeline
	run      *domain.KBCurationRun
	settings domain.CuratorSettings
	counters RunCounters
	usage    RunUsage
	cursors  RunCursorSummary
	disc     *discoveryResult
	enrich   *enrichmentData
	backlog  *DiscoveryBacklog
	nowFn    func() time.Time

	persistErr error
}

func (s *pipelineRun) now() time.Time {
	if s.p != nil && s.p.Now != nil {
		return s.p.Now().UTC()
	}
	return time.Now().UTC()
}

// allowedPreviousRunStatuses defines the conditional transition table for run
// persistence. Routine running checkpoints only write while the row is still
// running, so a concurrent operator pause/stop or terminal state can never be
// clobbered. Paused bookkeeping may refresh an already-paused run (preserving
// operator pause metadata) but terminal writes require a running row.
func allowedPreviousRunStatuses(status domain.KBCurationStatus) []domain.KBCurationStatus {
	switch status {
	case domain.KBCurationStatusRunning:
		return []domain.KBCurationStatus{domain.KBCurationStatusRunning}
	case domain.KBCurationStatusPaused:
		return []domain.KBCurationStatus{domain.KBCurationStatusRunning, domain.KBCurationStatusPaused}
	default:
		return []domain.KBCurationStatus{domain.KBCurationStatusRunning}
	}
}

func (s *pipelineRun) persist(ctx context.Context, status domain.KBCurationStatus, errMsg string, ended bool) error {
	s.run.Status = status
	s.run.Error = ""
	if strings.TrimSpace(errMsg) != "" {
		s.run.Error = sanitizeMessage(errMsg, 500)
	}
	if ended {
		s.run.EndedAt = s.now()
	} else if status == domain.KBCurationStatusPaused || status == domain.KBCurationStatusRunning {
		s.run.EndedAt = time.Time{}
	}
	countersJSON, _ := json.Marshal(s.counters)
	usageJSON, _ := json.Marshal(s.usage)
	cursorJSON, _ := json.Marshal(s.cursors)
	if s.usage.UsageRecordIDs == nil {
		s.usage.UsageRecordIDs = []int64{}
		usageJSON, _ = json.Marshal(s.usage)
	}
	s.run.CountersJSON = string(countersJSON)
	s.run.UsageJSON = string(usageJSON)
	s.run.CursorJSON = string(cursorJSON)
	ok, err := s.p.Store.UpdateKBCurationRunIfStatus(ctx, *s.run, allowedPreviousRunStatuses(status)...)
	if err != nil {
		return &storeError{err: fmt.Errorf("curator: persist run: %w", err)}
	}
	if !ok {
		// Another transition (operator stop/pause or terminal state) won the
		// race. Reload and adopt the persisted control state without
		// overwriting it; only progress payloads may be refreshed for paused
		// or stopped rows.
		latest, lerr := s.p.Store.GetKBCurationRun(ctx, s.run.ID)
		if lerr != nil {
			return &storeError{err: fmt.Errorf("curator: reload run state: %w", lerr)}
		}
		*s.run = *latest
		if latest.Status == domain.KBCurationStatusPaused || latest.Status == domain.KBCurationStatusStopped {
			progress := *s.run
			progress.CountersJSON = string(countersJSON)
			progress.UsageJSON = string(usageJSON)
			progress.CursorJSON = string(cursorJSON)
			updated, perr := s.p.Store.UpdateKBCurationRunProgress(ctx, progress,
				domain.KBCurationStatusPaused, domain.KBCurationStatusStopped)
			if perr != nil {
				return &storeError{err: fmt.Errorf("curator: persist run progress: %w", perr)}
			}
			if updated {
				s.run.CountersJSON = progress.CountersJSON
				s.run.UsageJSON = progress.UsageJSON
				s.run.CursorJSON = progress.CursorJSON
			} else if newest, gerr := s.p.Store.GetKBCurationRun(ctx, s.run.ID); gerr == nil {
				*s.run = *newest
			}
		}
	}
	return nil
}

func (s *pipelineRun) persistDetached(ctx context.Context, status domain.KBCurationStatus, errMsg string, ended bool) error {
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return s.persist(pctx, status, errMsg, ended)
}

func (s *pipelineRun) finishAbort(ctx context.Context, out *controlOutcome, processed map[string]bool) (domain.KBCurationRun, error) {
	// Final abort bookkeeping must complete even when the caller's context was
	// canceled or its deadline elapsed; use a detached bounded context and
	// still return the original context error to the caller.
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.commitCursors(pctx, processed); err != nil {
		// Preserve the abort outcome status if possible; surface fatal store error.
		_ = s.persist(pctx, domain.KBCurationStatusFailed, sanitizeMessage(err.Error(), 500), true)
		return *s.run, err
	}
	if err := s.refreshTokens(pctx); err != nil {
		_ = s.persist(pctx, domain.KBCurationStatusFailed, sanitizeMessage(err.Error(), 500), true)
		return *s.run, err
	}
	ended := out.status != domain.KBCurationStatusPaused
	if err := s.persist(pctx, out.status, out.errMsg, ended); err != nil {
		return *s.run, err
	}
	if out.eventKind != "" {
		payload := out.eventPayload
		if m, ok := payload.(map[string]any); ok {
			if _, exists := m["run_id"]; !exists {
				m["run_id"] = s.run.ID
			}
			payload = m
		}
		if err := s.appendEvent(pctx, out.eventKind, payload); err != nil {
			return *s.run, err
		}
	}
	return *s.run, out.retErr
}

func (s *pipelineRun) appendEvent(ctx context.Context, kind string, payload any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	runID := s.run.ID
	_, err = s.p.Store.AppendEvent(ctx, domain.Event{
		RunID:       &runID,
		Ts:          s.now(),
		Kind:        kind,
		ActorType:   domain.EventActorCurator,
		ActorID:     "curator",
		PayloadJSON: string(raw),
	})
	if err != nil {
		return &storeError{err: fmt.Errorf("curator: append event %s: %w", kind, err)}
	}
	return nil
}

func (s *pipelineRun) addWarning(format string, args ...any) {
	msg := sanitizeMessage(fmt.Sprintf(format, args...), 300)
	s.counters.Warnings++
	if len(s.counters.WarningDetails) < maxWarningDetails {
		s.counters.WarningDetails = append(s.counters.WarningDetails, msg)
	}
}

func cloneCounters(c RunCounters) RunCounters {
	out := c
	if c.WarningDetails != nil {
		out.WarningDetails = append([]string(nil), c.WarningDetails...)
	}
	return out
}

func (s *pipelineRun) quotaOutcome(err error) *controlOutcome {
	var qe *intel.QuotaError
	if !errors.As(err, &qe) {
		return nil
	}
	retry := qe.RetryAfter.Round(time.Second)
	msg := sanitizeMessage(fmt.Sprintf("quota exhausted for %s (retry after %s)", qe.Source, retry), 300)
	return &controlOutcome{
		status:       domain.KBCurationStatusPaused,
		errMsg:       msg,
		eventKind:    "curator_quota_exhausted",
		eventPayload: map[string]any{"source": qe.Source, "retry_after_seconds": int(qe.RetryAfter.Seconds())},
	}
}

func (s *pipelineRun) checkControl(ctx context.Context) (*controlOutcome, error) {
	if err := ctx.Err(); err != nil {
		return &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: err}, nil
	}
	if s.p.PauseCheck != nil {
		if err := s.p.PauseCheck(ctx); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "context canceled", retErr: err}, nil
			}
			msg := "paused"
			if errText := strings.TrimSpace(err.Error()); errText != "" {
				msg = sanitizeMessage("paused: "+errText, 300)
			}
			return &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: msg}, nil
		}
	}
	latest, err := s.p.Store.GetKBCurationRun(ctx, s.run.ID)
	if err != nil {
		return nil, &storeError{err: fmt.Errorf("curator: load run state: %w", err)}
	}
	switch latest.Status {
	case domain.KBCurationStatusStopped:
		msg := sanitizeMessage(latest.Error, 300)
		if msg == "" {
			msg = "stopped"
		}
		return &controlOutcome{status: domain.KBCurationStatusStopped, errMsg: msg}, nil
	case domain.KBCurationStatusPaused:
		msg := sanitizeMessage(latest.Error, 300)
		if msg == "" {
			msg = "paused"
		}
		return &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: msg}, nil
	}
	st, serr := s.p.loadSettings(ctx)
	if serr != nil {
		return nil, fmt.Errorf("curator: load settings: %w", serr)
	}
	s.settings = *st
	if st.Paused {
		return &controlOutcome{status: domain.KBCurationStatusPaused, errMsg: "curator paused"}, nil
	}
	exceeded, tokens, berr := s.budgetCheck(ctx)
	if berr != nil {
		return nil, berr
	}
	if exceeded {
		return &controlOutcome{
			status:       domain.KBCurationStatusPaused,
			errMsg:       "token budget exceeded",
			eventKind:    "budget_exceeded",
			eventPayload: map[string]any{"run_id": s.run.ID, "tokens": tokens, "budget": s.settings.TokenBudgetPerRun},
		}, nil
	}
	return nil, nil
}

func (s *pipelineRun) budgetCheck(ctx context.Context) (bool, int64, error) {
	budget := s.settings.TokenBudgetPerRun
	if err := s.refreshTokens(ctx); err != nil {
		return false, 0, err
	}
	consumed := s.usage.Tokens - s.usage.BudgetBaseline
	if consumed < 0 {
		consumed = 0
	}
	if budget <= 0 {
		return false, consumed, nil
	}
	return consumed >= int64(budget), consumed, nil
}

func (s *pipelineRun) refreshTokens(ctx context.Context) error {
	tokens, err := s.sumUsageTokens(ctx)
	if err != nil {
		return &storeError{err: fmt.Errorf("curator: sum usage: %w", err)}
	}
	s.usage.Tokens = tokens
	return nil
}

// sumUsageTokens totals token usage for the curation run. It primarily sums
// usage_records attributed to run_id, and also includes any usage records
// referenced by attempt usage record IDs whose run_id was left empty (e.g. a
// scripted gateway in tests). Records attributed to run_id are not
// double-counted.
func (s *pipelineRun) sumUsageTokens(ctx context.Context) (int64, error) {
	total, err := s.p.Store.SumUsageTokensByRun(ctx, s.run.ID)
	if err != nil {
		return 0, err
	}
	if len(s.usage.UsageRecordIDs) == 0 {
		return total, nil
	}
	placeholders := make([]string, 0, len(s.usage.UsageRecordIDs))
	args := make([]any, 0, len(s.usage.UsageRecordIDs)+1)
	for _, id := range s.usage.UsageRecordIDs {
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	args = append(args, s.run.ID)
	q := `SELECT COALESCE(SUM(total_tokens),0) FROM usage_records WHERE id IN (` + strings.Join(placeholders, ",") + `) AND (run_id IS NULL OR run_id = '' OR run_id <> ?)`
	var extra int64
	if err := s.p.Store.DB().QueryRowContext(ctx, q, args...).Scan(&extra); err != nil {
		return 0, err
	}
	return total + extra, nil
}

func (s *pipelineRun) resolveCuratorCall(ctx context.Context, settings domain.CuratorSettings) (agents.CallContext, error) {
	if s.p.ResolveCall != nil {
		cc, err := s.p.ResolveCall(ctx, *s.run, settings)
		if err != nil {
			return agents.CallContext{}, err
		}
		cc.RunID = s.run.ID
		if cc.AgentRole == "" {
			cc.AgentRole = agents.RoleCurator
		}
		return cc, nil
	}
	var routeProvider, routeModel string
	trimmed := strings.TrimSpace(settings.ModelRoutingJSON)
	if trimmed != "" && trimmed != "null" && trimmed != "{}" {
		var routing map[string]struct {
			ProviderProfileID string `json:"provider_profile_id"`
			ProfileID         string `json:"profile_id"`
			Model             string `json:"model"`
		}
		if err := json.Unmarshal([]byte(trimmed), &routing); err != nil {
			return agents.CallContext{}, fmt.Errorf("curator: invalid model_routing_json: %w", err)
		}
		entry, ok := routing["curator"]
		if !ok {
			entry, ok = routing["default"]
		}
		if ok {
			routeProvider = strings.TrimSpace(firstNonEmptyString(entry.ProviderProfileID, entry.ProfileID))
			routeModel = strings.TrimSpace(entry.Model)
		}
	}
	profiles, err := s.p.Store.ListProviderProfiles(ctx)
	if err != nil {
		return agents.CallContext{}, &storeError{err: fmt.Errorf("curator: list provider profiles: %w", err)}
	}
	var profile *domain.ProviderProfile
	if routeProvider != "" {
		found, ferr := s.p.Store.GetProviderProfile(ctx, routeProvider)
		if ferr != nil {
			return agents.CallContext{}, fmt.Errorf("curator: provider profile %q not found", routeProvider)
		}
		if !strings.EqualFold(strings.TrimSpace(found.Status), "active") {
			return agents.CallContext{}, fmt.Errorf("curator: provider profile %q is not active", routeProvider)
		}
		profile = found
	} else {
		for i := range profiles {
			if strings.EqualFold(strings.TrimSpace(profiles[i].Status), "active") {
				cp := profiles[i]
				profile = &cp
				break
			}
		}
	}
	cc := agents.CallContext{RunID: s.run.ID, AgentRole: agents.RoleCurator, Model: routeModel}
	if profile == nil {
		// No provider profile configured: allow scripted/fake gateways in tests;
		// a real gateway will return a sanitized error that marks needs_review.
		return cc, nil
	}
	if cc.Model == "" {
		cc.Model = strings.TrimSpace(profile.DefaultModel)
	}
	if cc.Model == "" {
		return agents.CallContext{}, fmt.Errorf("curator: provider profile %q has no model configured", profile.ID)
	}
	creds, err := s.decryptProfileCredentials(*profile)
	if err != nil {
		return agents.CallContext{}, err
	}
	cc.Profile = *profile
	cc.Creds = creds
	return cc, nil
}

func (s *pipelineRun) decryptProfileCredentials(profile domain.ProviderProfile) (providers.Credentials, error) {
	var creds providers.Credentials
	sealer := s.p.Sealer
	if sealer == nil && s.p.Intel != nil {
		sealer = s.p.Intel.Sealer
	}
	if len(profile.APIKeyEncrypted) > 0 {
		if sealer == nil {
			return creds, fmt.Errorf("curator: sealer is not configured to decrypt provider profile %q", profile.ID)
		}
		plain, err := sealer.Open(profile.APIKeyEncrypted)
		if err != nil {
			return creds, fmt.Errorf("curator: decrypt provider profile %q credentials failed", profile.ID)
		}
		creds.APIKey = string(plain)
	}
	if len(profile.ExtraHeadersEncrypted) > 0 {
		if sealer == nil {
			return creds, fmt.Errorf("curator: sealer is not configured to decrypt provider profile %q", profile.ID)
		}
		plain, err := sealer.Open(profile.ExtraHeadersEncrypted)
		if err != nil {
			return creds, fmt.Errorf("curator: decrypt provider profile %q extra headers failed", profile.ID)
		}
		if strings.TrimSpace(string(plain)) != "" {
			if err := json.Unmarshal(plain, &creds.ExtraHeaders); err != nil {
				return creds, fmt.Errorf("curator: provider profile %q extra headers invalid", profile.ID)
			}
		}
	}
	return creds, nil
}

func (s *pipelineRun) processItem(ctx context.Context, cand *discoveryCandidate) error {
	cveID := cand.CVEID
	now := s.now()

	existingEntry, gerr := s.p.Store.GetKBEntry(ctx, cveID)
	existed := gerr == nil
	if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
		return &storeError{err: fmt.Errorf("curator: load kb entry %s: %w", cveID, gerr)}
	}
	if existed {
		s.counters.Updated++
	} else {
		s.counters.New++
	}

	rec := cand.Record
	if rec.CVEID == "" {
		rec.CVEID = cveID
	}
	if rec.ID == "" {
		rec.ID = cveID
	}

	epssEntry, hasEPSS := s.enrich.epss[cveID]
	kevEntry, hasKEV := s.enrich.kev[cveID]
	var exploitRefs []intel.ExploitRef

	// Fallback per-item enrichment when discovery data lacks CVSS/CPE details
	// (e.g. a KEV-only or minimal record). CVEEnrich is cached/quota-aware and
	// batch-limited to one ID here; richer discovery records avoid redundant
	// NVD per-ID calls and quota use.
	if cand.Recheck || rec.CVSSScore == 0 || len(rec.CPEs) == 0 {
		res, err := s.p.Intel.CVEEnrich(ctx, []string{cveID})
		if err != nil {
			if out := s.quotaOutcome(err); out != nil {
				return err
			}
			if !errors.Is(err, intel.ErrSourceDisabled) {
				s.addWarning("enrich %s: %s", cveID, err.Error())
			}
		} else {
			if res.Stale {
				s.counters.Stale++
				s.addWarning("enrich %s returned stale data", cveID)
			}
			for _, w := range res.Warnings {
				s.addWarning("enrich %s: %s", cveID, w)
			}
			for _, e := range res.Entries {
				if !strings.EqualFold(e.CVEID, cveID) {
					continue
				}
				rec = mergeCVERecords(rec, e.CVE)
				if rec.CVEID == "" {
					rec.CVEID = cveID
				}
				if e.EPSS != nil {
					epssEntry = *e.EPSS
					hasEPSS = true
					s.enrich.epss[cveID] = *e.EPSS
				}
				if e.KEV != nil {
					kevEntry = *e.KEV
					hasKEV = true
					s.enrich.kev[cveID] = *e.KEV
				}
				exploitRefs = append(exploitRefs, e.Exploits...)
			}
		}
	}
	s.counters.Enriched++

	if refs, stale, err := s.p.Intel.ExploitDBSearch(ctx, intel.ExploitDBQuery{CVEID: cveID, Limit: 50}); err != nil {
		if out := s.quotaOutcome(err); out != nil {
			return err
		}
		if !errors.Is(err, intel.ErrSourceDisabled) {
			s.addWarning("exploitdb %s: %s", cveID, err.Error())
		}
	} else {
		if stale {
			s.counters.Stale++
			s.addWarning("exploitdb %s returned stale data", cveID)
		}
		exploitRefs = append(exploitRefs, refs...)
	}

	candidates := collectWriteupPOCCandidates(rec, exploitRefs)
	ghCandidates, ghWarnings, ghErr := s.p.discoverGitHubCandidates(ctx, cveID, now)
	if ghErr != nil {
		if errors.Is(ghErr, context.Canceled) || errors.Is(ghErr, context.DeadlineExceeded) {
			return ghErr
		}
		s.addWarning("github api %s: %s", cveID, ghErr.Error())
	}
	for _, w := range ghWarnings {
		s.addWarning("%s", w)
	}
	candidates = mergeSourceCandidates(candidates, ghCandidates)

	maxCands := s.p.MaxCandidatesPerItem
	if maxCands <= 0 {
		maxCands = defaultMaxCandidatesPerItem
	}
	if len(candidates) > maxCands {
		s.addWarning("candidate sources for %s capped at %d", cveID, maxCands)
		candidates = candidates[:maxCands]
	}

	var fetched []*fetchedSource
	for _, candSrc := range candidates {
		fs, reason, ferr := s.p.fetchCandidate(ctx, s.run.ID, candSrc, now)
		if ferr != nil {
			if errors.Is(ferr, context.Canceled) || errors.Is(ferr, context.DeadlineExceeded) {
				return ferr
			}
			if isStoreError(ferr) {
				return ferr
			}
			return ferr
		}
		if fs == nil {
			s.counters.Skipped++
			host := ""
			if u, perr := parseHTTPURL(candSrc.URL); perr == nil {
				host = strings.ToLower(u.Hostname())
			}
			s.addWarning("fetch skipped for %s (%s): %s", cveID, host, reason)
			if err := s.appendEvent(ctx, "kb_source_skipped", map[string]any{
				"cve_id":   cveID,
				"run_id":   s.run.ID,
				"url_host": host,
				"kind":     candSrc.Kind,
				"reason":   reason,
			}); err != nil {
				return err
			}
			continue
		}
		s.counters.Fetched++
		fetched = append(fetched, fs)
	}

	status := domain.KBStatusPending
	var ext *agents.CuratorExtraction
	var extractionErr string
	if len(fetched) > 0 {
		var err error
		ext, extractionErr, err = s.runExtraction(ctx, cveID, rec, epssEntry, hasEPSS, kevEntry, hasKEV, fetched)
		if err != nil {
			return err
		}
		if extractionErr != "" {
			status = domain.KBStatusNeedsReview
		} else {
			status = domain.KBStatusReady
		}
	}

	if err := s.publishEntry(ctx, cveID, status, rec, ext, extractionErr, epssEntry, hasEPSS, kevEntry, hasKEV, fetched, existingEntry, existed, now); err != nil {
		return err
	}
	switch status {
	case domain.KBStatusReady:
		s.counters.Ready++
	case domain.KBStatusPending:
		s.counters.Pending++
	case domain.KBStatusNeedsReview:
		s.counters.NeedsReview++
	}
	return nil
}

func (s *pipelineRun) runExtraction(ctx context.Context, cveID string, rec intel.CVERecord, epss intel.EPSSEntry, hasEPSS bool, kev intel.KEVEntry, hasKEV bool, fetched []*fetchedSource) (*agents.CuratorExtraction, string, error) {
	if s.p.Agents == nil || s.p.Agents.Gateway == nil {
		return nil, "curator agents are not configured", nil
	}
	cc, err := s.resolveCuratorCall(ctx, s.settings)
	if err != nil {
		if isStoreError(err) {
			return nil, "", err
		}
		return nil, sanitizeMessage("curator model call unavailable: "+err.Error(), 400), nil
	}
	cc.RunID = s.run.ID
	if cc.AgentRole == "" {
		cc.AgentRole = agents.RoleCurator
	}
	if cc.NodeID == "" {
		cc.NodeID = "curator"
	}
	cveData := buildCVEDataPrompt(cveID, rec, epss, hasEPSS, kev, hasKEV)
	sourceText := make([]string, 0, len(fetched))
	for _, fs := range fetched {
		sourceText = append(sourceText, buildSourcePrompt(fs))
	}
	nonce, nerr := randomNonce()
	if nerr != nil {
		return nil, "curator extraction nonce generation failed", nil
	}
	s.persistErr = nil
	req := agents.CuratorRequest{
		Call:        cc,
		CVEData:     cveData,
		SourcesText: sourceText,
		Nonce:       nonce,
		MaxRetries:  s.p.ExtractMaxRetries,
		OnAttempt:   s.extractionAttemptHook(ctx, cveID),
	}
	ext, eerr := s.p.Agents.ExtractCurator(ctx, req)
	if s.persistErr != nil {
		err := s.persistErr
		s.persistErr = nil
		return nil, "", err
	}
	if eerr != nil {
		if errors.Is(eerr, context.Canceled) || errors.Is(eerr, context.DeadlineExceeded) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			return nil, "", eerr
		}
		msg := "extraction failed: " + eerr.Error()
		var ce *agents.CuratorExtractionError
		if errors.As(eerr, &ce) {
			msg = "extraction needs review: " + ce.Error()
		}
		return nil, sanitizeMessage(msg, 400), nil
	}
	validated, warnings, verr := ValidateExtraction(ext)
	if verr != nil {
		return nil, sanitizeMessage("extraction validation failed: "+verr.Error(), 400), nil
	}
	if len(warnings) > 0 {
		s.addWarning("extraction for %s normalized with %d warning(s)", cveID, len(warnings))
	}
	return &validated, "", nil
}

func (s *pipelineRun) extractionAttemptHook(ctx context.Context, cveID string) func(agents.CuratorAttempt) {
	return func(att agents.CuratorAttempt) {
		if s == nil {
			return
		}
		s.usage.ExtractionAttempts++
		if !att.Valid {
			s.usage.ExtractionFailures++
		}
		if att.Attempt > 1 {
			s.usage.ExtractionRetries++
		}
		if att.UsageRecordID != 0 {
			found := false
			for _, id := range s.usage.UsageRecordIDs {
				if id == att.UsageRecordID {
					found = true
					break
				}
			}
			if !found {
				s.usage.UsageRecordIDs = append(s.usage.UsageRecordIDs, att.UsageRecordID)
			}
		}
		if len(s.usage.ItemAttempts) < maxRunUsageAttempts {
			s.usage.ItemAttempts = append(s.usage.ItemAttempts, RunItemAttempt{
				CVEID:         cveID,
				Attempt:       att.Attempt,
				Valid:         att.Valid,
				Error:         sanitizeMessage(att.Error, 400),
				UsageRecordID: att.UsageRecordID,
			})
		}
		if tokens, err := s.sumUsageTokens(ctx); err == nil {
			s.usage.Tokens = tokens
		}
		if err := s.persist(ctx, domain.KBCurationStatusRunning, "", false); err != nil && s.persistErr == nil {
			s.persistErr = err
		}
	}
}

func buildCVEDataPrompt(cveID string, rec intel.CVERecord, epss intel.EPSSEntry, hasEPSS bool, kev intel.KEVEntry, hasKEV bool) string {
	type affected struct {
		Vendor    string   `json:"vendor,omitempty"`
		Product   string   `json:"product,omitempty"`
		Package   string   `json:"package,omitempty"`
		Ecosystem string   `json:"ecosystem,omitempty"`
		Versions  []string `json:"versions,omitempty"`
		CPEs      []string `json:"cpes,omitempty"`
	}
	payload := struct {
		CVEID            string     `json:"cve_id"`
		Description      string     `json:"description,omitempty"`
		CVSSScore        float64    `json:"cvss_score,omitempty"`
		CVSSVector       string     `json:"cvss_vector,omitempty"`
		Severity         string     `json:"severity,omitempty"`
		Published        string     `json:"published,omitempty"`
		Updated          string     `json:"updated,omitempty"`
		CPEs             []string   `json:"cpes,omitempty"`
		AffectedProducts []affected `json:"affected_products,omitempty"`
		References       []string   `json:"references,omitempty"`
		ExploitRefs      []string   `json:"exploit_refs,omitempty"`
		EPSS             *float64   `json:"epss,omitempty"`
		CISAKEV          bool       `json:"cisa_kev"`
		KEVVendor        string     `json:"kev_vendor,omitempty"`
		KEVProduct       string     `json:"kev_product,omitempty"`
		LicenseNote      string     `json:"license_note,omitempty"`
	}{
		CVEID:       cveID,
		Description: rec.Description,
		CVSSScore:   rec.CVSSScore,
		CVSSVector:  rec.CVSSVector,
		Severity:    rec.Severity,
		CPEs:        rec.CPEs,
		References:  rec.References,
		ExploitRefs: rec.ExploitRefs,
		CISAKEV:     hasKEV,
		LicenseNote: rec.LicenseNote,
	}
	if !rec.Published.IsZero() {
		payload.Published = rec.Published.UTC().Format(time.RFC3339)
	}
	if !rec.Updated.IsZero() {
		payload.Updated = rec.Updated.UTC().Format(time.RFC3339)
	}
	for _, ap := range rec.AffectedProducts {
		payload.AffectedProducts = append(payload.AffectedProducts, affected{
			Vendor: ap.Vendor, Product: ap.Product, Package: ap.Package, Ecosystem: ap.Ecosystem,
			Versions: ap.Versions, CPEs: ap.CPEs,
		})
	}
	if hasEPSS {
		v := epss.EPSS
		payload.EPSS = &v
	}
	if hasKEV {
		payload.KEVVendor = kev.Vendor
		payload.KEVProduct = kev.Product
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return cveID
	}
	return string(raw)
}

func buildSourcePrompt(fs *fetchedSource) string {
	var b strings.Builder
	fmt.Fprintf(&b, "URL: %s\nKind: %s\nLicense: %s\n", fs.URL, fs.Kind, fs.LicenseNote)
	if fs.Title != "" {
		fmt.Fprintf(&b, "Title: %s\n", fs.Title)
	}
	b.WriteString("\n")
	b.WriteString(fs.Text)
	return b.String()
}

func randomNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// kbProductDraft is one normalized affected product before persistence.
type kbProductDraft struct {
	Vendor   string
	Product  string
	Versions []string
	CPEs     []string
	Source   string
}

func buildProducts(rec intel.CVERecord, kev intel.KEVEntry, hasKEV bool, ext *agents.CuratorExtraction) []kbProductDraft {
	type acc struct {
		vendor   string
		product  string
		versions []string
		cpes     []string
		source   string
	}
	byKey := map[string]*acc{}
	order := []*acc{}
	add := func(vendor, product string, versions, cpes []string, source string) *acc {
		vendor = strings.TrimSpace(vendor)
		product = strings.TrimSpace(product)
		if vendor == "" && product == "" {
			return nil
		}
		if vendor == "" {
			vendor = "Unknown"
		}
		if product == "" {
			product = "Unknown"
		}
		key := normalizeProductKey(vendor) + "\x00" + normalizeProductKey(product)
		a := byKey[key]
		if a == nil {
			a = &acc{vendor: vendor, product: product, source: source}
			byKey[key] = a
			order = append(order, a)
		}
		for _, v := range versions {
			v = strings.TrimSpace(v)
			if v != "" && !containsString(a.versions, v) {
				a.versions = append(a.versions, v)
			}
		}
		for _, c := range cpes {
			c = strings.TrimSpace(c)
			if c != "" && !containsString(a.cpes, c) {
				a.cpes = append(a.cpes, c)
			}
		}
		if a.source == "" {
			a.source = source
		}
		return a
	}

	for _, ap := range rec.AffectedProducts {
		vendor := firstNonEmptyString(ap.Vendor, ap.Ecosystem)
		product := firstNonEmptyString(ap.Product, ap.Package)
		add(vendor, product, ap.Versions, ap.CPEs, firstNonEmptyString(rec.Source, "cve_record"))
	}
	for _, raw := range rec.CPEs {
		vendor, product, version, ok := parseCPE(raw)
		if !ok {
			continue
		}
		var versions []string
		if version != "" && version != "*" && version != "-" {
			versions = []string{version}
		}
		add(vendor, product, versions, []string{raw}, firstNonEmptyString(rec.Source, "cve_record"))
	}
	if hasKEV && (strings.TrimSpace(kev.Vendor) != "" || strings.TrimSpace(kev.Product) != "") {
		add(kev.Vendor, kev.Product, nil, nil, "kev")
	}
	if ext != nil {
		for _, ap := range ext.AffectedProducts {
			add(ap.Vendor, ap.Product, ap.Versions, nil, "curator_extraction")
		}
	}
	out := make([]kbProductDraft, 0, len(order))
	for _, a := range order {
		out = append(out, kbProductDraft{
			Vendor:   a.vendor,
			Product:  a.product,
			Versions: dedupeStrings(a.versions),
			CPEs:     dedupeStrings(a.cpes),
			Source:   a.source,
		})
	}
	return out
}

func parseCPE(raw string) (vendor, product, version string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", false
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "cpe:2.3:") {
		parts := strings.Split(raw, ":")
		if len(parts) < 6 {
			return "", "", "", false
		}
		vendor, product, version = parts[3], parts[4], parts[5]
	} else if strings.HasPrefix(lower, "cpe:/") {
		parts := strings.Split(raw[len("cpe:/"):], ":")
		if len(parts) < 3 {
			return "", "", "", false
		}
		vendor, product = parts[1], parts[2]
		if len(parts) > 3 {
			version = parts[3]
		}
	} else {
		return "", "", "", false
	}
	clean := func(s string) string {
		s = strings.ReplaceAll(s, "\\:", ":")
		s = strings.ReplaceAll(s, "\\\\", "\\")
		s = strings.TrimSpace(s)
		if s == "*" || s == "-" {
			return ""
		}
		return s
	}
	vendor, product, version = clean(vendor), clean(product), clean(version)
	if vendor == "" && product == "" {
		return "", "", "", false
	}
	return vendor, product, version, true
}

func (s *pipelineRun) publishEntry(ctx context.Context, cveID string, status domain.KBStatus, rec intel.CVERecord, ext *agents.CuratorExtraction, extractionErr string, epss intel.EPSSEntry, hasEPSS bool, kev intel.KEVEntry, hasKEV bool, fetched []*fetchedSource, existing *store.KBEntry, existed bool, now time.Time) error {
	description := strings.TrimSpace(rec.Description)
	summary := ""
	if ext != nil {
		summary = strings.TrimSpace(ext.Summary)
	}
	if summary == "" {
		switch status {
		case domain.KBStatusNeedsReview:
			msg := sanitizeMessage(extractionErr, 400)
			if msg == "" {
				msg = "extraction needs review"
			}
			summary = "Curation needs review: " + msg
		case domain.KBStatusPending:
			if description != "" {
				summary = truncateRunes(description, 600)
			} else {
				summary = cveID + " has no public writeup or PoC yet"
			}
		default:
			summary = description
		}
	}
	if description == "" {
		description = summary
	}
	title := truncateRunes(collapseSpaces(firstLine(summary)), 160)
	if title == "" {
		title = cveID
	}

	var tags, prereqs, steps []string
	if ext != nil {
		tags = ext.Tags
		prereqs = ext.Prerequisites
		steps = ext.ExploitationSteps
	}
	refs := buildReferences(rec.References, ext, fetched)
	products := buildProducts(rec, kev, hasKEV, ext)

	cvss := rec.CVSSScore
	cvssVector := rec.CVSSVector
	severity := normalizeSeverityName(rec.Severity)
	if severity == "" && cvss > 0 {
		severity = severityFromScore(cvss)
	}
	epssScore := 0.0
	if hasEPSS {
		epssScore = epss.EPSS
	}
	published := rec.Published
	updated := rec.Updated
	if updated.IsZero() && !published.IsZero() {
		updated = published
	}
	if updated.IsZero() {
		updated = now
	}

	entry := domain.KBCVE{
		CVEID:                 cveID,
		Title:                 title,
		Summary:               summary,
		Description:           description,
		CVSSScore:             cvss,
		CVSSVector:            cvssVector,
		Severity:              severity,
		CISAKEV:               hasKEV,
		EPSSScore:             epssScore,
		PublishedAt:           published,
		UpdatedAt:             updated,
		Status:                status,
		Confidence:            0,
		LastCheckedAt:         now,
		CreatedAt:             now,
		TagsJSON:              marshalStringList(tags),
		PrerequisitesJSON:     marshalStringList(prereqs),
		ExploitationStepsJSON: marshalStringList(steps),
		ReferencesJSON:        marshalStringList(refs),
		SourcePrimary:         firstNonEmptyString(rec.Source, "curator"),
	}
	if ext != nil {
		entry.VulnClass = ext.VulnClass
		entry.POCSummary = ext.POCSummary
		entry.Detection = ext.Detection
		entry.Remediation = ext.Remediation
		entry.Confidence = ext.Confidence
	}
	if existed && existing != nil {
		entry.ID = existing.CVE.ID
		entry.CreatedAt = existing.CVE.CreatedAt
	}

	hashEntry := entry
	if rec.Updated.IsZero() && rec.Published.IsZero() {
		// The stored fallback updated=now timestamp must not make content_hash
		// unstable across re-runs when upstream has no timestamps.
		hashEntry.UpdatedAt = time.Time{}
	}
	baseHash := computeContentHash(hashEntry, products, fetched)
	hash, herr := s.assignUniqueContentHash(ctx, &entry, baseHash)
	if herr != nil {
		return herr
	}
	entry.ContentHash = hash
	saved, uerr := s.upsertKBCVEWithConflictRetry(ctx, entry, cveID)
	if uerr != nil {
		return uerr
	}
	entry = *saved

	existingProducts := map[string]domain.KBProduct{}
	existingSources := map[string]domain.KBSource{}
	existingWriteups := map[string]domain.KBWriteup{}
	existingPOCs := map[string]domain.KBPOC{}
	oldArtifactIDs := map[string]bool{}
	if existed && existing != nil {
		for _, p := range existing.Products {
			key := normalizeProductKey(p.Vendor) + "\x00" + normalizeProductKey(p.Product)
			if _, ok := existingProducts[key]; !ok {
				existingProducts[key] = p
			}
		}
		for _, src := range existing.Sources {
			key := normalizeURLKey(src.URL)
			if _, ok := existingSources[key]; !ok {
				existingSources[key] = src
			}
			if src.ArtifactID != "" {
				oldArtifactIDs[src.ArtifactID] = true
			}
		}
		for _, w := range existing.Writeups {
			if w.SourceID != "" {
				if _, ok := existingWriteups[w.SourceID]; !ok {
					existingWriteups[w.SourceID] = w
				}
			}
			if w.ArtifactID != "" {
				oldArtifactIDs[w.ArtifactID] = true
			}
		}
		for _, p := range existing.POCs {
			if p.SourceID != "" {
				if _, ok := existingPOCs[p.SourceID]; !ok {
					existingPOCs[p.SourceID] = p
				}
			}
			if p.ArtifactID != "" {
				oldArtifactIDs[p.ArtifactID] = true
			}
		}
	}

	retainedProductIDs := map[string]bool{}
	retainedSourceIDs := map[string]bool{}
	retainedWriteupIDs := map[string]bool{}
	retainedPOCIDs := map[string]bool{}
	for _, p := range products {
		key := normalizeProductKey(p.Vendor) + "\x00" + normalizeProductKey(p.Product)
		id := ""
		if old, ok := existingProducts[key]; ok {
			id = old.ID
		}
		savedProduct, err := s.p.Store.UpsertKBProduct(ctx, domain.KBProduct{
			ID:             id,
			CVEID:          cveID,
			Vendor:         p.Vendor,
			Product:        p.Product,
			VersionsJSON:   marshalStringList(p.Versions),
			CPEEntriesJSON: marshalStringList(p.CPEs),
			Source:         p.Source,
		})
		if err != nil {
			return &storeError{err: fmt.Errorf("curator: upsert kb product for %s: %w", cveID, err)}
		}
		retainedProductIDs[savedProduct.ID] = true
	}

	hasPOC := false
	hasWriteup := false
	for _, fs := range fetched {
		srcID := ""
		if old, ok := existingSources[normalizeURLKey(fs.URL)]; ok {
			srcID = old.ID
		}
		srcSaved, err := s.p.Store.UpsertKBSource(ctx, domain.KBSource{
			ID:          srcID,
			CVEID:       cveID,
			Kind:        fs.Kind,
			URL:         fs.URL,
			Title:       truncateRunes(fs.Title, 200),
			FetchedAt:   fs.FetchedAt,
			ArtifactID:  fs.Artifact.ID,
			SHA256:      fs.SHA256,
			LicenseNote: fs.LicenseNote,
			Trust:       domain.ArtifactUntrusted,
		})
		if err != nil {
			return &storeError{err: fmt.Errorf("curator: upsert kb source for %s: %w", cveID, err)}
		}
		retainedSourceIDs[srcSaved.ID] = true
		s.counters.KBSources++
		summaryText := childSummary(ext, fs.Text)
		if fs.Kind == "poc" {
			hasPOC = true
			id := ""
			if old, ok := existingPOCs[srcSaved.ID]; ok {
				id = old.ID
			}
			savedPOC, err := s.p.Store.UpsertKBPOC(ctx, domain.KBPOC{
				ID:          id,
				CVEID:       cveID,
				SourceID:    srcSaved.ID,
				RepoURL:     firstNonEmptyString(fs.RepoURL, fs.URL),
				FileURL:     firstNonEmptyString(fs.FileURL, fs.URL),
				Language:    fs.Language,
				ArtifactID:  fs.Artifact.ID,
				SHA256:      fs.SHA256,
				LicenseNote: fs.LicenseNote,
				Summary:     summaryText,
				CreatedAt:   now,
			})
			if err != nil {
				return &storeError{err: fmt.Errorf("curator: upsert kb poc for %s: %w", cveID, err)}
			}
			retainedPOCIDs[savedPOC.ID] = true
			s.counters.POCs++
		} else {
			hasWriteup = true
			id := ""
			if old, ok := existingWriteups[srcSaved.ID]; ok {
				id = old.ID
			}
			savedWriteup, err := s.p.Store.UpsertKBWriteup(ctx, domain.KBWriteup{
				ID:                 id,
				CVEID:              cveID,
				SourceID:           srcSaved.ID,
				Title:              truncateRunes(firstNonEmptyString(fs.Title, fs.URL), 200),
				Summary:            summaryText,
				Language:           fs.Language,
				ExtractedStepsJSON: marshalStringList(steps),
				ArtifactID:         fs.Artifact.ID,
				SHA256:             fs.SHA256,
				CreatedAt:          now,
			})
			if err != nil {
				return &storeError{err: fmt.Errorf("curator: upsert kb writeup for %s: %w", cveID, err)}
			}
			retainedWriteupIDs[savedWriteup.ID] = true
			s.counters.Writeups++
		}
	}

	// Reconcile children on re-run: remove any old child rows not produced by
	// the current result so pending entries cannot retain stale sources,
	// writeups, PoCs or products, and flags/FTS reflect only current children.
	if existed && existing != nil {
		for _, old := range existing.Writeups {
			if retainedWriteupIDs[old.ID] {
				continue
			}
			if err := s.p.Store.DeleteKBWriteup(ctx, old.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return &storeError{err: fmt.Errorf("curator: delete stale kb writeup for %s: %w", cveID, err)}
			}
		}
		for _, old := range existing.POCs {
			if retainedPOCIDs[old.ID] {
				continue
			}
			if err := s.p.Store.DeleteKBPOC(ctx, old.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return &storeError{err: fmt.Errorf("curator: delete stale kb poc for %s: %w", cveID, err)}
			}
		}
		for _, old := range existing.Sources {
			if retainedSourceIDs[old.ID] {
				continue
			}
			if err := s.p.Store.DeleteKBSource(ctx, old.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return &storeError{err: fmt.Errorf("curator: delete stale kb source for %s: %w", cveID, err)}
			}
		}
		for _, old := range existing.Products {
			if retainedProductIDs[old.ID] {
				continue
			}
			if err := s.p.Store.DeleteKBProduct(ctx, old.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return &storeError{err: fmt.Errorf("curator: delete stale kb product for %s: %w", cveID, err)}
			}
		}
	}

	entry.HasPOC = hasPOC
	entry.HasWriteup = hasWriteup
	finalSaved, ferr := s.p.Store.UpsertKBCVE(ctx, entry)
	if ferr != nil {
		return &storeError{err: fmt.Errorf("curator: finalize kb cve %s: %w", cveID, ferr)}
	}
	entry = *finalSaved

	// Clean up artifact metadata/files that are no longer referenced by any
	// KB child or external owner after the child reconciliation above.
	if s.p.Artifacts != nil && len(oldArtifactIDs) > 0 {
		ids := make([]string, 0, len(oldArtifactIDs))
		for id := range oldArtifactIDs {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if _, err := s.p.Artifacts.DeleteIfUnreferenced(ctx, id); err != nil {
				return &storeError{err: fmt.Errorf("curator: cleanup artifact %s for %s: %w", id, cveID, err)}
			}
		}
	}

	recheckAfter := ""
	if status == domain.KBStatusPending {
		days := s.settings.PendingRecheckDays
		if days <= 0 {
			days = defaultPendingRecheckDays
		}
		recheckAfter = now.Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	payload := struct {
		CVEID        string  `json:"cve_id"`
		Status       string  `json:"status"`
		Confidence   float64 `json:"confidence"`
		HasPOC       bool    `json:"has_poc"`
		HasWriteup   bool    `json:"has_writeup"`
		Sources      int     `json:"sources"`
		Writeups     int     `json:"writeups"`
		POCs         int     `json:"pocs"`
		RunID        string  `json:"run_id"`
		RecheckAfter string  `json:"recheck_after,omitempty"`
		Error        string  `json:"error,omitempty"`
	}{
		CVEID:        cveID,
		Status:       string(status),
		Confidence:   entry.Confidence,
		HasPOC:       entry.HasPOC,
		HasWriteup:   entry.HasWriteup,
		Sources:      len(fetched),
		Writeups:     writeupCount(fetched),
		POCs:         pocCount(fetched),
		RunID:        s.run.ID,
		RecheckAfter: recheckAfter,
	}
	if status == domain.KBStatusNeedsReview {
		payload.Error = sanitizeMessage(extractionErr, 400)
	}
	if err := s.appendEvent(ctx, "kb_entry_updated", payload); err != nil {
		return err
	}
	return nil
}

func (s *pipelineRun) assignUniqueContentHash(ctx context.Context, entry *domain.KBCVE, baseHash string) (string, error) {
	hash := baseHash
	for i := 0; i < 6; i++ {
		if hash == "" {
			return "", errors.New("curator: empty content hash")
		}
		other, err := s.p.Store.FindKBCVEByContentHash(ctx, hash)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", &storeError{err: fmt.Errorf("curator: lookup content hash: %w", err)}
		}
		if err == nil && other.CVEID != entry.CVEID {
			// Same canonical content but a different CVE: keep both entries by
			// deterministically disambiguating the hash instead of failing with
			// ErrConflict.
			hash = sha256Hex(hash + "\x00" + entry.CVEID + "\x00" + strconv.Itoa(i))
			continue
		}
		return hash, nil
	}
	return "", errors.New("curator: unable to allocate unique content hash")
}

func (s *pipelineRun) upsertKBCVEWithConflictRetry(ctx context.Context, entry domain.KBCVE, cveID string) (*domain.KBCVE, error) {
	for i := 0; i < 3; i++ {
		saved, err := s.p.Store.UpsertKBCVE(ctx, entry)
		if err == nil {
			return saved, nil
		}
		if errors.Is(err, store.ErrConflict) {
			hash, herr := s.assignUniqueContentHash(ctx, &entry, sha256Hex(entry.ContentHash+"\x00"+cveID+"\x00"+strconv.Itoa(i)))
			if herr != nil {
				return nil, herr
			}
			entry.ContentHash = hash
			continue
		}
		return nil, &storeError{err: fmt.Errorf("curator: upsert kb cve %s: %w", cveID, err)}
	}
	return nil, &storeError{err: fmt.Errorf("curator: upsert kb cve %s: content hash conflict", cveID)}
}

func computeContentHash(entry domain.KBCVE, products []kbProductDraft, fetched []*fetchedSource) string {
	type productCanon struct {
		Vendor   string   `json:"vendor"`
		Product  string   `json:"product"`
		Versions []string `json:"versions"`
		CPEs     []string `json:"cpes"`
	}
	pc := make([]productCanon, 0, len(products))
	for _, p := range products {
		pc = append(pc, productCanon{
			Vendor:   strings.ToLower(strings.TrimSpace(p.Vendor)),
			Product:  strings.ToLower(strings.TrimSpace(p.Product)),
			Versions: sortedStrings(dedupeStrings(p.Versions)),
			CPEs:     sortedStrings(dedupeStrings(p.CPEs)),
		})
	}
	sort.Slice(pc, func(i, j int) bool {
		if pc[i].Vendor != pc[j].Vendor {
			return pc[i].Vendor < pc[j].Vendor
		}
		return pc[i].Product < pc[j].Product
	})
	type sourceCanon struct {
		URL  string `json:"url"`
		Kind string `json:"kind"`
		SHA  string `json:"sha256"`
	}
	sc := make([]sourceCanon, 0, len(fetched))
	for _, fs := range fetched {
		sc = append(sc, sourceCanon{URL: fs.URL, Kind: fs.Kind, SHA: fs.SHA256})
	}
	sort.Slice(sc, func(i, j int) bool {
		if sc[i].URL != sc[j].URL {
			return sc[i].URL < sc[j].URL
		}
		return sc[i].Kind < sc[j].Kind
	})
	canon := struct {
		Summary               string         `json:"summary"`
		Description           string         `json:"description"`
		VulnClass             string         `json:"vuln_class"`
		CVSSScore             float64        `json:"cvss_score"`
		CVSSVector            string         `json:"cvss_vector"`
		Severity              string         `json:"severity"`
		CISAKEV               bool           `json:"cisa_kev"`
		EPSSScore             float64        `json:"epss_score"`
		PublishedAt           string         `json:"published_at,omitempty"`
		UpdatedAt             string         `json:"updated_at,omitempty"`
		Products              []productCanon `json:"products"`
		TagsJSON              string         `json:"tags_json"`
		PrerequisitesJSON     string         `json:"prerequisites_json"`
		ExploitationStepsJSON string         `json:"exploitation_steps_json"`
		POCSummary            string         `json:"poc_summary"`
		Detection             string         `json:"detection"`
		Remediation           string         `json:"remediation"`
		ReferencesJSON        string         `json:"references_json"`
		Sources               []sourceCanon  `json:"sources"`
	}{
		Summary:               entry.Summary,
		Description:           entry.Description,
		VulnClass:             entry.VulnClass,
		CVSSScore:             entry.CVSSScore,
		CVSSVector:            entry.CVSSVector,
		Severity:              entry.Severity,
		CISAKEV:               entry.CISAKEV,
		EPSSScore:             entry.EPSSScore,
		Products:              pc,
		TagsJSON:              entry.TagsJSON,
		PrerequisitesJSON:     entry.PrerequisitesJSON,
		ExploitationStepsJSON: entry.ExploitationStepsJSON,
		POCSummary:            entry.POCSummary,
		Detection:             entry.Detection,
		Remediation:           entry.Remediation,
		ReferencesJSON:        entry.ReferencesJSON,
		Sources:               sc,
	}
	if !entry.PublishedAt.IsZero() {
		canon.PublishedAt = entry.PublishedAt.UTC().Format(time.RFC3339)
	}
	if !entry.UpdatedAt.IsZero() {
		canon.UpdatedAt = entry.UpdatedAt.UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(canon)
	if err != nil {
		raw = []byte(entry.Summary)
	}
	return sha256Hex(string(raw))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func buildReferences(base []string, ext *agents.CuratorExtraction, fetched []*fetchedSource) []string {
	out := make([]string, 0, len(base)+8)
	seen := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			return
		}
		u, err := parseHTTPURL(raw)
		if err != nil {
			return
		}
		norm := normalizeURL(u)
		if seen[norm] {
			return
		}
		seen[raw] = true
		seen[norm] = true
		out = append(out, norm)
	}
	for _, r := range base {
		add(r)
	}
	if ext != nil {
		for _, r := range ext.References {
			add(r)
		}
	}
	for _, fs := range fetched {
		add(fs.URL)
	}
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

func childSummary(ext *agents.CuratorExtraction, text string) string {
	if ext != nil && strings.TrimSpace(ext.POCSummary) != "" {
		return truncateRunes(collapseSpaces(ext.POCSummary), 400)
	}
	return truncateRunes(collapseSpaces(text), 400)
}

func writeupCount(fetched []*fetchedSource) int {
	n := 0
	for _, fs := range fetched {
		if fs.Kind != "poc" {
			n++
		}
	}
	return n
}

func pocCount(fetched []*fetchedSource) int {
	n := 0
	for _, fs := range fetched {
		if fs.Kind == "poc" {
			n++
		}
	}
	return n
}

func normalizeProductKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", " ")
	return collapseSpaces(s)
}

func normalizeSeverityName(s string) string {
	v := strings.ToUpper(strings.TrimSpace(s))
	if v == "MODERATE" {
		return "MEDIUM"
	}
	return v
}

func severityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	return ""
}

func sanitizeMessage(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 400
	}
	s = strings.ToValidUTF8(s, "")
	s = intel.RedactSecrets(s, nil)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	out := collapseSpaces(b.String())
	if out == "" {
		return ""
	}
	return truncateRunes(out, maxRunes)
}

func collapseSpaces(s string) string {
	s = strings.ReplaceAll(s, "\u00a0", " ")
	return strings.Join(strings.Fields(s), " ")
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	if max == 1 {
		return "…"
	}
	return string(r[:max-1]) + "…"
}

func marshalStringList(list []string) string {
	if list == nil {
		list = []string{}
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func dedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func containsString(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

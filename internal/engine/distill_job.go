package engine

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"rtresearch/internal/agents"
	"rtresearch/internal/distill"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

// EventCVEDistillRun is emitted after every cve_distill job attempt with a
// sanitized summary (CVE/status/version/usage counters). Source bundle
// content, prompts and secrets are never included.
const EventCVEDistillRun = "cve_distill_run"

const (
	distillBatchCap           = 50
	distillCandidateScanLimit = 100
	distillRunHistoryLimit    = 20
	distillRunPageLimit       = 50
	distillMaxRunIDLen        = 128
	distillRunErrorMaxRunes   = 500
	distillSQLTimeLayout      = "2006-01-02T15:04:05.000000000Z"
	distillDefaultBatchSize   = 10
	distillDefaultMaxBacklog  = 50
	distillDefaultMaxAttempts = 3
	distillDefaultMaxOutput   = 16384
	distillBackoffStep        = 15 * time.Minute
	distillBackoffCap         = 6 * time.Hour
	distillRunAbandonAfter    = time.Hour
)

// DistillSourceHasher computes the current cache key for a CVE source bundle.
// Production *distill.Service satisfies it; when unavailable the scheduler
// still detects model/prompt/schema drift.
type DistillSourceHasher interface {
	ComputeSourceHash(ctx context.Context, cveID string) (string, error)
}

var _ DistillSourceHasher = (*distill.Service)(nil)

var distillJobCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// CVEDistillJobPayload is the payload of a "cve_distill" job.
type CVEDistillJobPayload struct {
	CVEID   string `json:"cve_id"`
	Trigger string `json:"trigger"`
	RunID   string `json:"run_id,omitempty"`
	Force   bool   `json:"force,omitempty"`
}

// Distiller compiles one CVE into a derived distiller document. Production
// wires *distill.Service; tests inject fakes.
type Distiller interface {
	Compile(ctx context.Context, cveID string, opts distill.CompileOptions) (distill.CompileResult, error)
}

var _ Distiller = (*distill.Service)(nil)

// ValidateCVEDistillPayload normalizes and strictly validates a cve_distill
// payload: uppercase CVE pattern, trigger auto|manual|batch|recheck, a bounded
// run identifier without whitespace/control characters, and a bool force flag.
func ValidateCVEDistillPayload(p CVEDistillJobPayload) (CVEDistillJobPayload, error) {
	p.CVEID = strings.ToUpper(strings.TrimSpace(p.CVEID))
	p.Trigger = strings.ToLower(strings.TrimSpace(p.Trigger))
	p.RunID = strings.TrimSpace(p.RunID)
	if !distillJobCVEPattern.MatchString(p.CVEID) {
		return p, fmt.Errorf("engine: cve_distill cve_id %q must match CVE-YYYY-NNNN", p.CVEID)
	}
	switch domain.DistillTrigger(p.Trigger) {
	case domain.DistillTriggerAuto, domain.DistillTriggerManual,
		domain.DistillTriggerBatch, domain.DistillTriggerRecheck:
	default:
		return p, fmt.Errorf("engine: invalid cve_distill trigger %q (must be auto|manual|batch|recheck)", p.Trigger)
	}
	if len(p.RunID) > distillMaxRunIDLen {
		return p, fmt.Errorf("engine: cve_distill run_id exceeds %d characters", distillMaxRunIDLen)
	}
	for _, r := range p.RunID {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return p, errors.New("engine: cve_distill run_id contains unsupported characters")
		}
	}
	return p, nil
}

func decodeCVEDistillJobPayload(raw []byte) (CVEDistillJobPayload, error) {
	var p CVEDistillJobPayload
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
	return ValidateCVEDistillPayload(p)
}

type distillAtomicEnqueuer interface {
	EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
}

// sameCVEDistill reports whether an existing payload targets the same
// (cve_id, run_id) pair. Force is intentionally not part of the identity: an
// active forced compile satisfies a non-forced request and vice versa.
func sameCVEDistill(cveID, runID string) func([]byte) bool {
	return func(raw []byte) bool {
		var p CVEDistillJobPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(p.CVEID), cveID) &&
			strings.TrimSpace(p.RunID) == runID
	}
}

// EnqueueDistill enqueues one cve_distill job idempotently per (cve_id,
// run_id). When an active queued/leased job for the same pair exists its ID is
// returned with created=false; a different run gets its own job.
func (e *Engine) EnqueueDistill(ctx context.Context, cveID, trigger, runID string, force bool) (string, bool, error) {
	if e == nil || e.Queue == nil {
		return "", false, errors.New("engine: queue is not configured")
	}
	p, err := ValidateCVEDistillPayload(CVEDistillJobPayload{
		CVEID: cveID, Trigger: trigger, RunID: runID, Force: force,
	})
	if err != nil {
		return "", false, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if p.RunID != "" && e.Store != nil {
		run, rerr := e.Store.GetDistillRun(ctx, p.RunID)
		switch {
		case rerr == nil:
			if !distillRunContainsCVE(run, p.CVEID) {
				return "", false, fmt.Errorf("engine: cve_distill run %q does not include %s", p.RunID, p.CVEID)
			}
		case errors.Is(rerr, store.ErrNotFound):
		default:
			return "", false, fmt.Errorf("engine: load cve_distill run %q: %w", p.RunID, rerr)
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", false, fmt.Errorf("engine: encode cve_distill job payload: %w", err)
	}
	enqueuedAt := time.Now().UTC()
	e.distillEnqueueMu.Lock()
	defer e.distillEnqueueMu.Unlock()
	if atomicQ, ok := e.Queue.(distillAtomicEnqueuer); ok {
		id, created, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCVEDistill, raw, e.now(), sameCVEDistill(p.CVEID, p.RunID))
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_distill job: %w", qerr)
		}
		if created {
			e.markDistillDocPending(ctx, p, enqueuedAt)
		}
		return id, created, nil
	}
	if e.Store == nil {
		return "", false, errors.New("engine: store is not configured")
	}
	active, aerr := e.Store.ListActiveJobsByKind(ctx, JobKindCVEDistill)
	if aerr != nil {
		return "", false, fmt.Errorf("engine: list active cve_distill jobs: %w", aerr)
	}
	same := sameCVEDistill(p.CVEID, p.RunID)
	for _, job := range active {
		if same(job.Payload) {
			return job.ID, false, nil
		}
	}
	id, qerr := e.Queue.Enqueue(ctx, JobKindCVEDistill, raw, e.now())
	if qerr != nil {
		return "", false, fmt.Errorf("engine: enqueue cve_distill job: %w", qerr)
	}
	e.markDistillDocPending(ctx, p, enqueuedAt)
	return id, true, nil
}

// EnqueueDistillBatch creates a queued cve_distill_runs row and enqueues up to
// limit deduplicated CVEs (hard cap 50). limit <= 0 uses settings.batch_size.
// skipped reports duplicate, over-limit and already-active pairs.
func (e *Engine) EnqueueDistillBatch(ctx context.Context, cveIDs []string, trigger string, limit int, force bool) (string, int, int, error) {
	if e == nil || e.Store == nil {
		return "", 0, 0, errors.New("engine: store is not configured")
	}
	if e.Queue == nil {
		return "", 0, 0, errors.New("engine: queue is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	trigger = strings.ToLower(strings.TrimSpace(trigger))
	if trigger == "" {
		trigger = string(domain.DistillTriggerBatch)
	}
	if !domain.DistillTrigger(trigger).Valid() {
		return "", 0, 0, fmt.Errorf("engine: invalid cve_distill trigger %q (must be auto|manual|batch|recheck)", trigger)
	}
	settings, err := e.Store.GetDistillSettings(ctx)
	if err != nil {
		return "", 0, 0, fmt.Errorf("engine: load distiller settings: %w", err)
	}
	if limit <= 0 {
		limit = settings.BatchSize
	}
	if limit <= 0 {
		limit = distillDefaultBatchSize
	}
	if limit > distillBatchCap {
		limit = distillBatchCap
	}
	if settings.TokenBudgetPerRun > 0 {
		remaining, average, berr := e.distillBudgetSnapshot(ctx, settings)
		if berr != nil {
			return "", 0, 0, berr
		}
		if remaining <= 0 {
			return "", 0, 0, errors.New("engine: cve_distill batch skipped: token budget exhausted")
		}
		if average <= 0 || remaining < average {
			return "", 0, 0, errors.New("engine: cve_distill batch skipped: token budget too small for one document")
		}
		maxFit := int(remaining / average)
		if maxFit < limit {
			limit = maxFit
		}
	}

	seen := make(map[string]struct{}, len(cveIDs))
	selected := make([]string, 0, limit)
	skipped := 0
	for _, raw := range cveIDs {
		p, verr := ValidateCVEDistillPayload(CVEDistillJobPayload{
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
		return "", 0, 0, errors.New("engine: cve_distill batch requires at least one CVE id")
	}
	idsJSON, err := json.Marshal(selected)
	if err != nil {
		return "", 0, 0, fmt.Errorf("engine: encode cve_distill run cve ids: %w", err)
	}
	now := e.now()
	runID := "drun_" + uuid.NewString()
	run := domain.DistillRun{
		ID:            runID,
		Trigger:       domain.DistillTrigger(trigger),
		Status:        domain.DistillRunQueued,
		RequestedBy:   "operator",
		Model:         settings.Model,
		PromptVersion: settings.PromptVersion,
		CVEIDsJSON:    string(idsJSON),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := e.Store.CreateDistillRun(ctx, run); err != nil {
		return "", 0, 0, fmt.Errorf("engine: create cve_distill run: %w", err)
	}
	enqueued := 0
	enqueuedIDs := make([]string, 0, len(selected))
	for _, cveID := range selected {
		_, created, qerr := e.EnqueueDistill(ctx, cveID, trigger, runID, force)
		if qerr != nil {
			terminalErr := e.terminalizeDistillRunFailure(ctx, run, enqueuedIDs, qerr)
			return runID, enqueued, skipped, errors.Join(qerr, terminalErr)
		}
		if created {
			enqueued++
			enqueuedIDs = append(enqueuedIDs, cveID)
		} else {
			skipped++
		}
	}
	if enqueued > 0 && settings.TokenBudgetPerRun > 0 {
		if err := e.Store.UpdateDistillSettingsLastRun(ctx, e.now()); err != nil {
			return runID, enqueued, skipped, fmt.Errorf("engine: update distiller budget anchor: %w", err)
		}
	}
	return runID, enqueued, skipped, nil
}

// terminalizeDistillRunFailure prevents a partially enqueued batch from
// leaving a permanently queued/running run row. Only the CVEs that actually
// got a job stay in cve_ids_json.
func (e *Engine) terminalizeDistillRunFailure(ctx context.Context, run domain.DistillRun, enqueued []string, cause error) error {
	ids, err := json.Marshal(enqueued)
	if err != nil {
		ids = []byte("[]")
	}
	now := e.now()
	run.Status = domain.DistillRunFailed
	run.Error = distillJobErrorText(cause)
	run.CVEIDsJSON = string(ids)
	run.CompletedAt = now
	run.UpdatedAt = now
	if uerr := e.Store.UpdateDistillRun(ctx, run); uerr != nil {
		return fmt.Errorf("engine: terminalize cve_distill run: %w", uerr)
	}
	return nil
}

// finalizeAbandonedDistillRuns closes queued/running runs whose jobs were lost
// (queue cancellation, crash before enqueue) and that have no active job left.
func (e *Engine) finalizeAbandonedDistillRuns(ctx context.Context, active []store.ActiveJob) error {
	activeRuns := make(map[string]struct{}, len(active))
	for _, job := range active {
		var p CVEDistillJobPayload
		if err := json.Unmarshal(job.Payload, &p); err == nil && strings.TrimSpace(p.RunID) != "" {
			activeRuns[strings.TrimSpace(p.RunID)] = struct{}{}
		}
	}
	runs := make([]domain.DistillRun, 0, distillRunPageLimit)
	offset := 0
	for {
		page, total, lerr := e.Store.ListDistillRuns(ctx, distillRunPageLimit, offset)
		if lerr != nil {
			return fmt.Errorf("engine: list distiller runs: %w", lerr)
		}
		runs = append(runs, page...)
		if len(page) == 0 || offset+len(page) >= total {
			break
		}
		offset += len(page)
	}
	now := e.now()
	for _, run := range runs {
		if run.Status != domain.DistillRunQueued && run.Status != domain.DistillRunRunning {
			continue
		}
		if _, ok := activeRuns[run.ID]; ok {
			continue
		}
		if run.UpdatedAt.IsZero() || now.Sub(run.UpdatedAt) < distillRunAbandonAfter {
			continue
		}
		var requestedIDs []string
		if err := json.Unmarshal([]byte(run.CVEIDsJSON), &requestedIDs); err != nil {
			requestedIDs = nil
		}
		requested := len(requestedIDs)
		terminal := run.DocsCompiled + run.DocsSkipped + run.DocsFailed
		if requested == 0 {
			requested = terminal
		}
		status := domain.DistillRunCompleted
		abandoned := requested == 0 || terminal < requested
		switch {
		case terminal == 0:
			status = domain.DistillRunFailed
			abandoned = true
		case terminal < requested:
			status = domain.DistillRunPartial
		case run.DocsFailed > 0 && run.DocsCompiled+run.DocsSkipped > 0:
			status = domain.DistillRunPartial
		case run.DocsFailed > 0:
			status = domain.DistillRunFailed
		}
		if abandoned {
			run.Error = "run abandoned before all requested CVEs completed"
		}
		run.Status = status
		run.CompletedAt = now
		run.UpdatedAt = now
		if err := e.Store.UpdateDistillRun(ctx, run); err != nil {
			return fmt.Errorf("engine: finalize abandoned cve_distill run %s: %w", run.ID, err)
		}
	}
	return nil
}

// ScheduleDistill enqueues due auto cve_distill jobs. It is a no-op unless the
// distiller is wired, settings are enabled/not paused, the active queue is
// below max_backlog and at least one candidate is due. batch_size bounds the
// jobs per tick; token_budget_per_run (0 = unlimited) skips jobs that would
// exceed the remaining budget using the recent average tokens/document.
func (e *Engine) ScheduleDistill(ctx context.Context) (int, error) {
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
	active, err := e.Store.ListActiveJobsByKind(ctx, JobKindCVEDistill)
	if err != nil {
		return 0, fmt.Errorf("engine: list active cve_distill jobs: %w", err)
	}
	// Lost runs are repaired even while the scheduler is disabled, paused,
	// backlogged or has no distiller wired.
	if err := e.finalizeAbandonedDistillRuns(ctx, active); err != nil {
		return 0, err
	}
	if e.Distiller == nil {
		return 0, nil
	}
	settings, err := e.Store.GetDistillSettings(ctx)
	if err != nil {
		return 0, fmt.Errorf("engine: load distiller settings: %w", err)
	}
	if !settings.Enabled || settings.Paused {
		return 0, nil
	}
	maxBacklog := settings.MaxBacklog
	if maxBacklog <= 0 {
		maxBacklog = distillDefaultMaxBacklog
	}
	batchSize := settings.BatchSize
	if batchSize <= 0 {
		batchSize = distillDefaultBatchSize
	}
	if batchSize > distillBatchCap {
		batchSize = distillBatchCap
	}
	if len(active) >= maxBacklog {
		return 0, nil
	}
	capacity := maxBacklog - len(active)
	if capacity < batchSize {
		batchSize = capacity
	}
	activeCVEs := make(map[string]struct{}, len(active))
	for _, job := range active {
		var p CVEDistillJobPayload
		if err := json.Unmarshal(job.Payload, &p); err == nil && strings.TrimSpace(p.CVEID) != "" {
			activeCVEs[strings.ToUpper(strings.TrimSpace(p.CVEID))] = struct{}{}
		}
	}
	if _, err := e.markStaleDistillDocs(ctx, settings); err != nil {
		return 0, err
	}
	candidates, err := e.Store.ListDistillCandidateCVEs(ctx, distillCandidateScanLimit)
	if err != nil {
		return 0, fmt.Errorf("engine: list distill candidates: %w", err)
	}
	if len(candidates) == 0 {
		return 0, nil
	}
	maxAttempts := settings.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = distillDefaultMaxAttempts
	}
	remaining := int64(-1)
	average := int64(0)
	if settings.TokenBudgetPerRun > 0 {
		remaining, average, err = e.distillBudgetSnapshot(ctx, settings)
		if err != nil {
			return 0, err
		}
		if remaining <= 0 {
			// Advance the anchor so an exhausted window cannot latch
			// auto-compile off forever. Usage from this point is the next
			// window; concurrent jobs are counted on the following tick.
			if uerr := e.Store.UpdateDistillSettingsLastRun(ctx, e.now()); uerr != nil {
				return 0, fmt.Errorf("engine: advance distiller budget anchor: %w", uerr)
			}
			return 0, nil
		}
	}

	enqueued := 0
	for _, cveID := range candidates {
		if enqueued >= batchSize {
			break
		}
		cveID = strings.ToUpper(strings.TrimSpace(cveID))
		if _, busy := activeCVEs[cveID]; busy {
			continue
		}
		doc, derr := e.Store.GetDistillDocByCVE(ctx, cveID)
		if derr != nil && !errors.Is(derr, store.ErrNotFound) {
			return enqueued, fmt.Errorf("engine: load distill doc %s: %w", cveID, derr)
		}
		if doc != nil {
			if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
				continue
			}
			if doc.Status == domain.DistillStatusFailed || doc.Status == domain.DistillStatusNeedsReview {
				if doc.Attempts >= maxAttempts {
					continue
				}
			}
			if doc.Status == domain.DistillStatusStale && !distillBackoffElapsed(doc, e.now(), nil) {
				continue
			}
		}
		if remaining >= 0 {
			if average <= 0 {
				continue
			}
			if average > remaining {
				if enqueued == 0 {
					// A positive remainder smaller than one document is an
					// exhausted window, not a permanent stall.
					if uerr := e.Store.UpdateDistillSettingsLastRun(ctx, e.now()); uerr != nil {
						return 0, fmt.Errorf("engine: advance distiller budget anchor: %w", uerr)
					}
					return 0, nil
				}
				break
			}
		}
		created, qerr := e.enqueueDistillAuto(ctx, cveID)
		if qerr != nil {
			return enqueued, qerr
		}
		if !created {
			continue
		}
		enqueued++
		if remaining >= 0 {
			remaining -= average
		}
	}
	if enqueued > 0 {
		if err := e.Store.UpdateDistillSettingsLastRun(ctx, e.now()); err != nil {
			return enqueued, fmt.Errorf("engine: update distiller last run: %w", err)
		}
	}
	return enqueued, nil
}

// distillBudgetSnapshot returns the remaining token budget for the current
// scheduler window and the recent average cost of one document. A zero
// last_run_at starts a fresh window instead of counting all historical usage.
func (e *Engine) distillBudgetSnapshot(ctx context.Context, settings *domain.DistillSettings) (int64, int64, error) {
	if settings == nil || settings.TokenBudgetPerRun <= 0 {
		return -1, 0, nil
	}
	var used int64
	if !settings.LastRunAt.IsZero() {
		at := settings.LastRunAt
		totals, err := e.Store.UsageTotal(ctx, store.UsageFilter{
			AgentRole: agents.RoleDistiller,
			Since:     &at,
		})
		if err != nil {
			return 0, 0, fmt.Errorf("engine: load distiller token usage: %w", err)
		}
		used = totals.InputTokens + totals.OutputTokens
	}
	average, err := e.distillAverageTokensPerDoc(ctx, settings)
	if err != nil {
		return 0, 0, err
	}
	return int64(settings.TokenBudgetPerRun) - used, average, nil
}

func distillBackoffElapsed(doc *domain.DistillDoc, now time.Time, maxAttempts *int) bool {
	if doc == nil || doc.Attempts <= 0 {
		return true
	}
	if maxAttempts != nil && doc.Attempts >= *maxAttempts {
		return false
	}
	backoff := time.Duration(doc.Attempts) * distillBackoffStep
	if backoff < distillBackoffStep {
		backoff = distillBackoffStep
	}
	if backoff > distillBackoffCap {
		backoff = distillBackoffCap
	}
	return !doc.UpdatedAt.Add(backoff).After(now)
}

// markStaleDistillDocs flags ready documents whose model, prompt, schema or
// local source bundle changed. Verified documents are never auto-marked.
// Ready docs are scanned with keyset pagination so every page is checked, not
// only the first updated_at page.
func (e *Engine) markStaleDistillDocs(ctx context.Context, settings *domain.DistillSettings) (int, error) {
	var hasher DistillSourceHasher
	if h, ok := e.Distiller.(DistillSourceHasher); ok {
		hasher = h
	}
	marked := 0
	lastUpdated, lastID := "", ""
	for {
		query := `SELECT id, cve_id, model, prompt_version, schema_version, source_hash,
			last_run_id, attempts, updated_at FROM cve_distill_docs
			WHERE status='ready' AND trust<>'verified'`
		args := []any{}
		if lastID != "" {
			query += ` AND (updated_at>? OR (updated_at=? AND id>?))`
			args = append(args, lastUpdated, lastUpdated, lastID)
		}
		query += ` ORDER BY updated_at, id LIMIT ?`
		args = append(args, distillRunPageLimit)
		rows, err := e.Store.DB().QueryContext(ctx, query, args...)
		if err != nil {
			return marked, fmt.Errorf("engine: list ready distill docs: %w", err)
		}
		type readyDoc struct {
			id, cveID, model, prompt, schema, sourceHash, lastRunID, updated string
			attempts                                                         int
		}
		page := make([]readyDoc, 0, distillRunPageLimit)
		for rows.Next() {
			var d readyDoc
			if err := rows.Scan(&d.id, &d.cveID, &d.model, &d.prompt, &d.schema,
				&d.sourceHash, &d.lastRunID, &d.attempts, &d.updated); err != nil {
				_ = rows.Close()
				return marked, fmt.Errorf("engine: scan ready distill doc: %w", err)
			}
			page = append(page, d)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return marked, fmt.Errorf("engine: list ready distill docs: %w", err)
		}
		_ = rows.Close()
		if len(page) == 0 {
			return marked, nil
		}
		for _, doc := range page {
			lastUpdated, lastID = doc.updated, doc.id
			stale := doc.model != strings.TrimSpace(settings.Model) ||
				doc.prompt != settings.PromptVersion ||
				doc.schema != domain.DistillSchemaVersion
			if !stale && hasher != nil {
				hash, herr := hasher.ComputeSourceHash(ctx, doc.cveID)
				if herr != nil {
					// Retry on a later tick instead of caching a failure.
					slog.Default().Warn("distill source hash unavailable; drift rescan deferred",
						"cve_id", doc.cveID, "error", herr)
				} else if hash != "" && hash != doc.sourceHash {
					stale = true
				}
			}
			if !stale {
				continue
			}
			if err := e.Store.UpdateDistillDocState(ctx, domain.DistillDoc{
				ID:        doc.id,
				CVEID:     doc.cveID,
				Status:    domain.DistillStatusStale,
				Attempts:  doc.attempts,
				LastError: "source or model changed since compile",
				LastRunID: doc.lastRunID,
			}); err != nil {
				return marked, fmt.Errorf("engine: mark distill doc %s stale: %w", doc.cveID, err)
			}
			marked++
		}
		if len(page) < distillRunPageLimit {
			return marked, nil
		}
	}
}

// enqueueDistillAuto is the scheduler path: an active cve_distill job for the
// CVE suppresses a new auto job regardless of its run id, atomically when the
// queue supports EnqueueIfAbsent.
func (e *Engine) enqueueDistillAuto(ctx context.Context, cveID string) (bool, error) {
	p, err := ValidateCVEDistillPayload(CVEDistillJobPayload{
		CVEID: cveID, Trigger: string(domain.DistillTriggerAuto),
	})
	if err != nil {
		return false, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return false, fmt.Errorf("engine: encode cve_distill job payload: %w", err)
	}
	sameCVE := func(raw []byte) bool {
		var existing CVEDistillJobPayload
		if err := json.Unmarshal(raw, &existing); err != nil {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(existing.CVEID), p.CVEID)
	}
	enqueuedAt := time.Now().UTC()
	e.distillEnqueueMu.Lock()
	defer e.distillEnqueueMu.Unlock()
	if atomicQ, ok := e.Queue.(distillAtomicEnqueuer); ok {
		_, created, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCVEDistill, raw, e.now(), sameCVE)
		if qerr != nil {
			return false, fmt.Errorf("engine: enqueue cve_distill job: %w", qerr)
		}
		if created {
			e.markDistillDocPending(ctx, p, enqueuedAt)
		}
		return created, nil
	}
	active, aerr := e.Store.ListActiveJobsByKind(ctx, JobKindCVEDistill)
	if aerr != nil {
		return false, fmt.Errorf("engine: list active cve_distill jobs: %w", aerr)
	}
	for _, job := range active {
		if sameCVE(job.Payload) {
			return false, nil
		}
	}
	if _, qerr := e.Queue.Enqueue(ctx, JobKindCVEDistill, raw, e.now()); qerr != nil {
		return false, fmt.Errorf("engine: enqueue cve_distill job: %w", qerr)
	}
	e.markDistillDocPending(ctx, p, enqueuedAt)
	return true, nil
}

// distillAverageTokensPerDoc estimates the cost of one compile from recent
// runs that compiled at least one document. It falls back to the configured
// max output tokens so a zero budget check never becomes unlimited.
func (e *Engine) distillAverageTokensPerDoc(ctx context.Context, settings *domain.DistillSettings) (int64, error) {
	runs, _, err := e.Store.ListDistillRuns(ctx, distillRunHistoryLimit, 0)
	if err != nil {
		return 0, fmt.Errorf("engine: list distiller runs: %w", err)
	}
	var tokens int64
	var docs int64
	for _, run := range runs {
		if run.DocsCompiled <= 0 {
			continue
		}
		tokens += run.TokensInput + run.TokensOutput
		docs += int64(run.DocsCompiled)
	}
	if docs > 0 && tokens > 0 {
		average := tokens / docs
		if tokens%docs != 0 {
			average++
		}
		return average, nil
	}
	if settings != nil && settings.MaxOutputTokens > 0 {
		return int64(settings.MaxOutputTokens), nil
	}
	return distillDefaultMaxOutput, nil
}

// RunDistillScheduler runs ScheduleDistill immediately and then every interval
// until ctx is cancelled. Non-positive intervals disable scheduling.
func (e *Engine) RunDistillScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger) {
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
		n, err := e.ScheduleDistill(ctx)
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("distill scheduler tick failed", "error", err)
			}
			return
		}
		if n > 0 {
			logger.Info("cve distill jobs enqueued", "count", n)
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

// distillRunAccountingExists reports whether a prior attempt already recorded
// this (run_id, cve_id) in the run counters. The run event is the durable
// per-CVE marker; queue lease reclaims therefore do not double count.
func (e *Engine) distillRunAccountingExists(ctx context.Context, runID, cveID string) (bool, error) {
	if strings.TrimSpace(runID) == "" || e == nil || e.Store == nil {
		return false, nil
	}
	var n int
	err := e.Store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM events
		WHERE kind=? AND json_extract(payload_json,'$.run_id')=?
		AND json_extract(payload_json,'$.cve_id')=?
		AND json_extract(payload_json,'$.accounted')=1`,
		EventCVEDistillRun, runID, cveID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("engine: check cve_distill accounting: %w", err)
	}
	return n > 0, nil
}

func (e *Engine) executeCVEDistill(ctx context.Context, payload CVEDistillJobPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p, err := ValidateCVEDistillPayload(payload)
	if err != nil {
		return err
	}
	if p.RunID != "" {
		accounted, aerr := e.distillRunAccountingExists(ctx, p.RunID, p.CVEID)
		if aerr != nil {
			return aerr
		}
		if accounted {
			return nil
		}
	}
	var before *domain.DistillDoc
	if doc, derr := e.Store.GetDistillDocByCVE(ctx, p.CVEID); derr == nil {
		before = doc
	} else if !errors.Is(derr, store.ErrNotFound) {
		return fmt.Errorf("engine: load distill doc %s: %w", p.CVEID, derr)
	}
	tracked := false
	if p.RunID != "" {
		tracked, err = e.beginDistillRun(ctx, p)
		if err != nil {
			return err
		}
	}
	if e.Distiller != nil {
		e.markDistillDocRunning(ctx, p, before)
	}

	result := distill.CompileResult{CVEID: p.CVEID}
	var compileErr error
	started := e.now()
	if e.Distiller == nil {
		compileErr = distill.ErrDistillerUnavailable
	} else {
		result, compileErr = e.Distiller.Compile(ctx, p.CVEID, distill.CompileOptions{
			Force:   p.Force,
			Trigger: domain.DistillTrigger(p.Trigger),
			RunID:   p.RunID,
		})
	}
	inputTokens, outputTokens := e.distillUsageTotals(ctx, result.UsageRecordIDs)
	errText := distillJobErrorText(compileErr)
	canceled := errors.Is(compileErr, context.Canceled) ||
		errors.Is(compileErr, context.DeadlineExceeded) ||
		ctx.Err() != nil
	accounted := tracked && !canceled
	if tracked && !canceled {
		if rerr := e.recordDistillRunResult(ctx, p.RunID, result.Skipped, inputTokens, outputTokens, errText); rerr != nil {
			accounted = false
			if compileErr != nil {
				compileErr = errors.Join(compileErr, rerr)
			} else {
				compileErr = rerr
				errText = distillJobErrorText(rerr)
			}
		}
	}
	if compileErr != nil {
		if canceled {
			e.restoreDistillDocAfterCancel(ctx, p, before)
		} else if e.Distiller != nil {
			if derr := e.recordDistillDocFailure(ctx, p, before, result, compileErr, started); derr != nil {
				compileErr = errors.Join(compileErr, derr)
				errText = distillJobErrorText(compileErr)
			}
		}
	}
	if eerr := e.appendDistillRunEvent(ctx, p, result, inputTokens, outputTokens, errText, accounted); eerr != nil {
		// The compile/publish already committed. A failed audit append must
		// not turn a successful compile into a job failure.
		slog.Default().Warn("cve_distill event append failed", "cve_id", p.CVEID, "error", eerr)
	}
	if compileErr == nil {
		return nil
	}
	if canceled {
		return compileErr
	}
	if errors.Is(compileErr, distill.ErrDistillerUnavailable) {
		return fmt.Errorf("engine: cve distill %s: %w", p.CVEID, distill.ErrDistillerUnavailable)
	}
	if errText == "" {
		errText = "cve distill failed"
	}
	return fmt.Errorf("engine: cve distill %s: %w", p.CVEID, &redactedWatchError{msg: errText, cause: compileErr})
}

// beginDistillRun creates a missing drun_ run row or marks an existing queued
// run running without rewriting its counters. It reports whether the job
// should account into a run row.
func (e *Engine) beginDistillRun(ctx context.Context, p CVEDistillJobPayload) (bool, error) {
	runID := strings.TrimSpace(p.RunID)
	if runID == "" {
		return false, nil
	}
	now := e.now()
	run, err := e.Store.GetDistillRun(ctx, runID)
	if errors.Is(err, store.ErrNotFound) {
		if !strings.HasPrefix(runID, "drun_") {
			return false, nil
		}
		settings, serr := e.Store.GetDistillSettings(ctx)
		if serr != nil {
			return false, fmt.Errorf("engine: load distiller settings: %w", serr)
		}
		ids, merr := json.Marshal([]string{p.CVEID})
		if merr != nil {
			return false, merr
		}
		run := domain.DistillRun{
			ID:            runID,
			Trigger:       domain.DistillTrigger(p.Trigger),
			Status:        domain.DistillRunRunning,
			RequestedBy:   "operator",
			Model:         settings.Model,
			PromptVersion: settings.PromptVersion,
			CVEIDsJSON:    string(ids),
			StartedAt:     now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if cerr := e.Store.CreateDistillRun(ctx, run); cerr != nil {
			return false, fmt.Errorf("engine: create cve_distill run: %w", cerr)
		}
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("engine: load cve_distill run %q: %w", runID, err)
	}
	if !distillRunContainsCVE(run, p.CVEID) {
		return false, fmt.Errorf("engine: cve_distill run %q does not include %s", runID, p.CVEID)
	}
	switch run.Status {
	case domain.DistillRunCompleted, domain.DistillRunFailed, domain.DistillRunPartial:
		return false, nil
	}
	_, uerr := e.Store.DB().ExecContext(ctx, `UPDATE cve_distill_runs
		SET status='running',
			started_at=CASE WHEN started_at='' THEN ? ELSE started_at END,
			updated_at=?
		WHERE id=? AND status='queued'`, now.UTC().Format(distillSQLTimeLayout),
		now.UTC().Format(distillSQLTimeLayout), runID)
	if uerr != nil {
		return false, fmt.Errorf("engine: start cve_distill run: %w", uerr)
	}
	return true, nil
}

func distillRunContainsCVE(run *domain.DistillRun, cveID string) bool {
	if run == nil {
		return false
	}
	var ids []string
	if err := json.Unmarshal([]byte(run.CVEIDsJSON), &ids); err != nil {
		return false
	}
	for _, id := range ids {
		if strings.EqualFold(strings.TrimSpace(id), cveID) {
			return true
		}
	}
	return false
}

// recordDistillRunResult atomically increments one run's counters and
// finalizes it when every requested CVE reached a terminal job outcome.
func (e *Engine) recordDistillRunResult(ctx context.Context, runID string, skipped bool, inputTokens, outputTokens int64, errText string) error {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil
	}
	now := e.now()
	compiledInc, skippedInc, failedInc := 1, 0, 0
	if skipped {
		compiledInc, skippedInc = 0, 1
	}
	if errText != "" {
		compiledInc, skippedInc, failedInc = 0, 0, 1
	}
	if compiledInc == 0 && skippedInc == 0 && failedInc == 0 {
		return nil
	}
	return e.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var priorCompiled, priorSkipped, priorFailed int
		var priorCVEIDs string
		if err := conn.QueryRowContext(ctx, `SELECT docs_compiled, docs_skipped, docs_failed,
			cve_ids_json FROM cve_distill_runs WHERE id=?`, runID).
			Scan(&priorCompiled, &priorSkipped, &priorFailed, &priorCVEIDs); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return err
		}
		var priorIDs []string
		if json.Unmarshal([]byte(priorCVEIDs), &priorIDs) == nil && len(priorIDs) > 0 {
			if priorCompiled+priorSkipped+priorFailed >= len(priorIDs) {
				// The run is already fully accounted. A retry (for example
				// after a failed event append) must not increment again.
				return nil
			}
		}
		res, err := conn.ExecContext(ctx, `UPDATE cve_distill_runs SET
			docs_compiled=docs_compiled+?, docs_skipped=docs_skipped+?, docs_failed=docs_failed+?,
			tokens_input=tokens_input+?, tokens_output=tokens_output+?,
			error=CASE WHEN ?<>'' THEN ? ELSE error END, updated_at=?
			WHERE id=?`,
			compiledInc, skippedInc, failedInc, inputTokens, outputTokens,
			errText, errText, now.UTC().Format(distillSQLTimeLayout), runID)
		if err != nil {
			return err
		}
		if n, rerr := res.RowsAffected(); rerr != nil {
			return rerr
		} else if n == 0 {
			return store.ErrNotFound
		}
		var compiled, skipped, failed int
		var status, cveIDs string
		if err := conn.QueryRowContext(ctx, `SELECT docs_compiled, docs_skipped, docs_failed,
			status, cve_ids_json FROM cve_distill_runs WHERE id=?`, runID).
			Scan(&compiled, &skipped, &failed, &status, &cveIDs); err != nil {
			return err
		}
		requested := 0
		var ids []string
		if json.Unmarshal([]byte(cveIDs), &ids) == nil {
			requested = len(ids)
		}
		terminal := compiled + skipped + failed
		final := requested <= 0 || terminal >= requested
		finalStatus := status
		completedAt := ""
		if final {
			switch {
			case failed > 0 && compiled+skipped > 0:
				finalStatus = string(domain.DistillRunPartial)
			case failed > 0:
				finalStatus = string(domain.DistillRunFailed)
			default:
				finalStatus = string(domain.DistillRunCompleted)
			}
			completedAt = now.UTC().Format(distillSQLTimeLayout)
		}
		if _, err := conn.ExecContext(ctx, `UPDATE cve_distill_runs SET status=?, completed_at=?, updated_at=? WHERE id=?`,
			finalStatus, completedAt, now.UTC().Format(distillSQLTimeLayout), runID); err != nil {
			return err
		}
		return nil
	})
}

// markDistillDocPending records the queue transition without touching visible
// content. The conditional update will not overwrite a worker that already
// moved the doc to running/failed, so a fast consumer cannot be clobbered by
// the enqueue path. Missing local KB CVEs cannot own a placeholder row.
func (e *Engine) markDistillDocPending(ctx context.Context, p CVEDistillJobPayload, enqueuedAt time.Time) {
	if e == nil || e.Store == nil {
		return
	}
	now := time.Now().UTC()
	stamp := now.Format(distillSQLTimeLayout)
	doc, err := e.Store.GetDistillDocByCVE(ctx, p.CVEID)
	switch {
	case err == nil:
		if doc.Status == domain.DistillStatusRunning || doc.Status.Visible() {
			return
		}
		_, _ = e.Store.DB().ExecContext(ctx, `UPDATE cve_distill_docs
			SET status='pending', updated_at=?
			WHERE id=? AND status IN ('pending','failed','needs_review') AND updated_at < ?`,
			stamp, doc.ID, enqueuedAt.UTC().Format(distillSQLTimeLayout))
	case errors.Is(err, store.ErrNotFound):
		if _, kerr := e.Store.GetKBEntry(ctx, p.CVEID); kerr != nil {
			return
		}
		_, _ = e.Store.DB().ExecContext(ctx, `INSERT INTO cve_distill_docs
			(id,cve_id,status,version,created_at,updated_at) VALUES (?,?,'pending',1,?,?)
			ON CONFLICT(cve_id) DO NOTHING`,
			"kdoc_"+uuid.NewString(), p.CVEID, stamp, stamp)
	}
}

// markDistillDocRunning moves a non-visible placeholder to running while
// preserving ready/stale content for readers until publish.
func (e *Engine) markDistillDocRunning(ctx context.Context, p CVEDistillJobPayload, before *domain.DistillDoc) {
	if e == nil || e.Store == nil {
		return
	}
	if before != nil {
		if before.Status.Visible() || before.Status == domain.DistillStatusRunning {
			return
		}
		_ = e.Store.UpdateDistillDocState(ctx, domain.DistillDoc{
			ID: before.ID, CVEID: before.CVEID, Status: domain.DistillStatusRunning,
			Attempts: before.Attempts, LastError: before.LastError, LastRunID: distillDocRunID(p.RunID),
			CreatedAt: before.CreatedAt,
		})
		return
	}
	if _, kerr := e.Store.GetKBEntry(ctx, p.CVEID); kerr != nil {
		return
	}
	_ = e.Store.UpdateDistillDocState(ctx, domain.DistillDoc{
		CVEID: p.CVEID, Status: domain.DistillStatusRunning, LastRunID: distillDocRunID(p.RunID),
	})
}

// restoreDistillDocAfterCancel undoes the running transition so cancellation
// leaves pending/previous state exactly as the compile service contract says.
func (e *Engine) restoreDistillDocAfterCancel(ctx context.Context, p CVEDistillJobPayload, before *domain.DistillDoc) {
	if e == nil || e.Store == nil {
		return
	}
	current, err := e.Store.GetDistillDocByCVE(ctx, p.CVEID)
	if err != nil || current.Status != domain.DistillStatusRunning {
		return
	}
	status := domain.DistillStatusPending
	attempts := current.Attempts
	created := current.CreatedAt
	if before != nil {
		if before.Status.Visible() {
			return
		}
		status = before.Status
		attempts = before.Attempts
		created = before.CreatedAt
	}
	_ = e.Store.UpdateDistillDocState(ctx, domain.DistillDoc{
		ID: current.ID, CVEID: current.CVEID, Status: status, Attempts: attempts,
		LastError: current.LastError, LastRunID: current.LastRunID, CreatedAt: created,
	})
}

// recordDistillDocFailure keeps the Task 4 document contract: a failed compile
// leaves ready/stale/verified content untouched. When the configured distiller
// did not update a non-visible placeholder, the job increments attempts and
// records failed/needs_review so the scheduler applies backoff.
func (e *Engine) recordDistillDocFailure(ctx context.Context, p CVEDistillJobPayload, before *domain.DistillDoc, result distill.CompileResult, cause error, started time.Time) error {
	status := result.Status
	if status == "" || status.Visible() || status == domain.DistillStatusRunning || status == domain.DistillStatusPending {
		if errors.Is(cause, agents.ErrDistillNeedsReview) {
			status = domain.DistillStatusNeedsReview
		} else {
			status = domain.DistillStatusFailed
		}
	}
	if !status.Valid() {
		status = domain.DistillStatusFailed
	}
	current, err := e.Store.GetDistillDocByCVE(ctx, p.CVEID)
	if errors.Is(err, store.ErrNotFound) {
		return e.Store.UpdateDistillDocState(ctx, domain.DistillDoc{
			CVEID:     p.CVEID,
			Status:    status,
			Attempts:  1,
			LastError: distillJobErrorText(cause),
			LastRunID: distillDocRunID(p.RunID),
		})
	}
	if err != nil {
		return fmt.Errorf("engine: load distill doc %s: %w", p.CVEID, err)
	}
	if current.Status.Visible() {
		if current.Status != domain.DistillStatusStale {
			return nil
		}
		// Keep stale content visible but track the failed retry so the
		// scheduler can apply backoff instead of retrying every tick.
		if before != nil && current.Attempts > before.Attempts {
			return nil
		}
		attempts := current.Attempts + 1
		if attempts < 1 {
			attempts = 1
		}
		return e.Store.UpdateDistillDocState(ctx, domain.DistillDoc{
			ID: current.ID, CVEID: current.CVEID, Status: domain.DistillStatusStale,
			Attempts: attempts, LastError: distillJobErrorText(cause),
			LastRunID: distillDocRunID(p.RunID), CreatedAt: current.CreatedAt,
		})
	}
	if before == nil && current.Status != domain.DistillStatusRunning &&
		!current.CreatedAt.IsZero() && !current.CreatedAt.Before(started) {
		// The distiller created and recorded the failure row itself.
		return nil
	}
	if before == nil && current.Status != domain.DistillStatusRunning &&
		distillDocRunID(p.RunID) != "" && current.LastRunID == distillDocRunID(p.RunID) {
		// The row is already attributed to this compile attempt.
		return nil
	}
	if before != nil && current.Attempts > before.Attempts {
		// The distiller recorded the failure itself.
		return nil
	}
	attempts := current.Attempts + 1
	if attempts < 1 {
		attempts = 1
	}
	return e.Store.UpdateDistillDocState(ctx, domain.DistillDoc{
		ID:        current.ID,
		CVEID:     current.CVEID,
		Status:    status,
		Attempts:  attempts,
		LastError: distillJobErrorText(cause),
		LastRunID: distillDocRunID(p.RunID),
		CreatedAt: current.CreatedAt,
	})
}

func distillDocRunID(runID string) string {
	runID = strings.TrimSpace(runID)
	if strings.HasPrefix(runID, "drun_") {
		return runID
	}
	return ""
}

// distillUsageTotals sums the exact usage records returned by one compile
// attempt. Run-wide usage is intentionally not added: batch jobs share a run,
// so summing the run would count every earlier job again on each attempt.
func (e *Engine) distillUsageTotals(ctx context.Context, ids []int64) (int64, int64) {
	if len(ids) == 0 {
		return 0, 0
	}
	seen := make(map[int64]struct{}, len(ids))
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	if len(args) == 0 {
		return 0, 0
	}
	q := `SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
		FROM usage_records WHERE id IN (` + strings.Join(placeholders, ",") + `)`
	var input, output int64
	if err := e.Store.DB().QueryRowContext(ctx, q, args...).Scan(&input, &output); err != nil {
		return 0, 0
	}
	return input, output
}

func distillJobErrorText(err error) string {
	if err == nil {
		return ""
	}
	text := redactWatchText(err.Error())
	text = strings.Join(strings.Fields(text), " ")
	return truncateRunes(text, distillRunErrorMaxRunes)
}

func (e *Engine) appendDistillRunEvent(ctx context.Context, p CVEDistillJobPayload, result distill.CompileResult, inputTokens, outputTokens int64, errText string, accounted bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	status := string(result.Status)
	if status == "" {
		if errText != "" {
			status = string(domain.DistillStatusFailed)
		} else {
			status = string(domain.DistillStatusReady)
		}
	}
	payload := map[string]any{
		"cve_id":        p.CVEID,
		"trigger":       p.Trigger,
		"run_id":        p.RunID,
		"status":        status,
		"skipped":       result.Skipped,
		"version":       result.Version,
		"usage_records": len(result.UsageRecordIDs),
		"tokens_input":  inputTokens,
		"tokens_output": outputTokens,
		"accounted":     accounted,
	}
	if result.Reason != "" && len(result.Reason) <= 64 {
		payload["reason"] = result.Reason
	}
	if errText != "" {
		payload["error"] = errText
	}
	ectx, cancel := detachedContext(ctx)
	defer cancel()
	return e.appendEvent(ectx, nil, "", EventCVEDistillRun, domain.EventActorCurator, "distiller", payload)
}

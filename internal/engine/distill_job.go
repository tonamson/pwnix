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
	distillMaxRunIDLen        = 128
	distillRunErrorMaxRunes   = 500
	distillSQLTimeLayout      = "2006-01-02T15:04:05.000000000Z"
	distillDefaultBatchSize   = 10
	distillDefaultMaxBacklog  = 50
	distillDefaultMaxAttempts = 3
	distillDefaultMaxOutput   = 16384
)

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
	raw, err := json.Marshal(p)
	if err != nil {
		return "", false, fmt.Errorf("engine: encode cve_distill job payload: %w", err)
	}
	e.distillEnqueueMu.Lock()
	defer e.distillEnqueueMu.Unlock()
	if atomicQ, ok := e.Queue.(distillAtomicEnqueuer); ok {
		id, created, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCVEDistill, raw, e.now(), sameCVEDistill(p.CVEID, p.RunID))
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_distill job: %w", qerr)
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
	for _, cveID := range selected {
		_, created, qerr := e.EnqueueDistill(ctx, cveID, trigger, runID, force)
		if qerr != nil {
			return runID, enqueued, skipped, qerr
		}
		if created {
			enqueued++
		} else {
			skipped++
		}
	}
	return runID, enqueued, skipped, nil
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
	if e.Distiller == nil {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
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
	active, err := e.Store.ListActiveJobsByKind(ctx, JobKindCVEDistill)
	if err != nil {
		return 0, fmt.Errorf("engine: list active cve_distill jobs: %w", err)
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
		var since *time.Time
		if !settings.LastRunAt.IsZero() {
			at := settings.LastRunAt
			since = &at
		}
		totals, uerr := e.Store.UsageTotal(ctx, store.UsageFilter{
			AgentRole: agents.RoleDistiller,
			Since:     since,
		})
		if uerr != nil {
			return 0, fmt.Errorf("engine: load distiller token usage: %w", uerr)
		}
		used := totals.InputTokens + totals.OutputTokens
		remaining = int64(settings.TokenBudgetPerRun) - used
		average, err = e.distillAverageTokensPerDoc(ctx, settings)
		if err != nil {
			return 0, err
		}
		if remaining <= 0 {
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
		if doc != nil && (doc.Status == domain.DistillStatusFailed || doc.Status == domain.DistillStatusNeedsReview) {
			if doc.Attempts >= maxAttempts {
				continue
			}
		}
		if remaining >= 0 {
			if average <= 0 {
				continue
			}
			if average > remaining {
				break
			}
		}
		_, created, qerr := e.EnqueueDistill(ctx, cveID, string(domain.DistillTriggerAuto), "", false)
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
	inputTokens, outputTokens := e.distillUsageTotals(ctx, p.RunID, result.UsageRecordIDs)
	errText := distillJobErrorText(compileErr)
	if tracked {
		if rerr := e.recordDistillRunResult(ctx, p.RunID, result.Skipped, inputTokens, outputTokens, errText); rerr != nil {
			if compileErr != nil {
				compileErr = errors.Join(compileErr, rerr)
			} else {
				compileErr = rerr
				errText = distillJobErrorText(rerr)
			}
		}
	}
	if compileErr != nil && e.Distiller != nil {
		if derr := e.recordDistillDocFailure(ctx, p, before, result, compileErr, started); derr != nil {
			compileErr = errors.Join(compileErr, derr)
			errText = distillJobErrorText(compileErr)
		}
	}
	if eerr := e.appendDistillRunEvent(ctx, p, result, inputTokens, outputTokens, errText); eerr != nil {
		if compileErr != nil {
			return errors.Join(compileErr, eerr)
		}
		return eerr
	}
	if compileErr == nil {
		return nil
	}
	if errors.Is(compileErr, context.Canceled) || errors.Is(compileErr, context.DeadlineExceeded) {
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
		return nil
	}
	if before == nil && !current.CreatedAt.IsZero() && !current.CreatedAt.Before(started) {
		// The distiller created and recorded the failure row itself.
		return nil
	}
	if before == nil && distillDocRunID(p.RunID) != "" && current.LastRunID == distillDocRunID(p.RunID) {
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

func (e *Engine) distillUsageTotals(ctx context.Context, runID string, ids []int64) (int64, int64) {
	var input, output int64
	if strings.TrimSpace(runID) != "" {
		if totals, err := e.Store.UsageTotal(ctx, store.UsageFilter{RunID: runID}); err == nil {
			input += totals.InputTokens
			output += totals.OutputTokens
		}
	}
	if len(ids) == 0 {
		return input, output
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids)+1)
	for _, id := range ids {
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	args = append(args, runID)
	q := `SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
		FROM usage_records WHERE id IN (` + strings.Join(placeholders, ",") + `)
		AND (run_id IS NULL OR run_id='' OR run_id<>?)`
	var extraIn, extraOut int64
	if err := e.Store.DB().QueryRowContext(ctx, q, args...).Scan(&extraIn, &extraOut); err != nil {
		return input, output
	}
	return input + extraIn, output + extraOut
}

func distillJobErrorText(err error) string {
	if err == nil {
		return ""
	}
	text := redactWatchText(err.Error())
	text = strings.Join(strings.Fields(text), " ")
	return truncateRunes(text, distillRunErrorMaxRunes)
}

func (e *Engine) appendDistillRunEvent(ctx context.Context, p CVEDistillJobPayload, result distill.CompileResult, inputTokens, outputTokens int64, errText string) error {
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

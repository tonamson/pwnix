package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"pwnix/internal/curator"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// EventCVECurateRun is emitted after every cve_curate job attempt with a
// sanitized summary (run id/status/counters/tokens/error). No raw KB content,
// fetched text, prompts or secrets are included.
const EventCVECurateRun = "cve_curate_run"

const (
	defaultCuratorIntervalMinutes = 360
	defaultCuratorRecheckDays     = 30
	curateMaxItemsCap             = 500
	maxCurateRunIDLength          = 128
)

// CVECurateJobPayload is the payload of a "cve_curate" job.
type CVECurateJobPayload struct {
	RunID    string `json:"run_id,omitempty"`
	Trigger  string `json:"trigger"`
	MaxItems int    `json:"max_items,omitempty"`
}

// Curator is the narrow pipeline dependency needed by cve_curate jobs.
// *curator.Pipeline satisfies it; tests inject fakes.
type Curator interface {
	Run(ctx context.Context, runID string, trigger string) (domain.KBCurationRun, error)
}

// CuratorMaxItemsRunner is an optional Curator extension for per-job
// max_items overrides without mutating shared pipeline state.
type CuratorMaxItemsRunner interface {
	RunWithOptions(ctx context.Context, runID string, trigger string, maxItems int) (domain.KBCurationRun, error)
}

var (
	_ Curator               = (*curator.Pipeline)(nil)
	_ CuratorMaxItemsRunner = (*curator.Pipeline)(nil)
)

// ErrCuratorBusy is returned when a curator execution is already running in
// this Engine process. Callers should treat it as duplicate work already in
// flight, not as a curation failure.
var ErrCuratorBusy = errors.New("engine: curator is busy")

type curateAtomicEnqueuer interface {
	EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
}

type curateCountersSummary struct {
	Discovered   int `json:"discovered"`
	New          int `json:"new"`
	Updated      int `json:"updated"`
	Processed    int `json:"processed"`
	Enriched     int `json:"enriched"`
	Fetched      int `json:"fetched"`
	Writeups     int `json:"writeups"`
	POCs         int `json:"pocs"`
	Ready        int `json:"ready"`
	Pending      int `json:"pending"`
	NeedsReview  int `json:"needs_review"`
	Failed       int `json:"failed"`
	Skipped      int `json:"skipped"`
	SourceErrors int `json:"source_errors"`
	Stale        int `json:"stale"`
	Warnings     int `json:"warnings"`
	Rechecked    int `json:"rechecked,omitempty"`
}

type curateUsageSummary struct {
	Tokens             int64 `json:"tokens"`
	ExtractionAttempts int   `json:"extraction_attempts"`
	ExtractionFailures int   `json:"extraction_failures"`
	ExtractionRetries  int   `json:"extraction_retries"`
}

// ValidateCVECuratePayload normalizes and strictly validates a cve_curate
// payload: trigger must be scheduled|manual|recheck, run_id is an optional
// bounded identifier without whitespace/control characters, and max_items is 0
// (unset) or 1..500.
func ValidateCVECuratePayload(p CVECurateJobPayload) (CVECurateJobPayload, error) {
	p.RunID = strings.TrimSpace(p.RunID)
	p.Trigger = strings.ToLower(strings.TrimSpace(p.Trigger))
	if p.RunID != "" {
		if len(p.RunID) > maxCurateRunIDLength {
			return p, fmt.Errorf("engine: cve_curate run_id exceeds %d characters", maxCurateRunIDLength)
		}
		for _, r := range p.RunID {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return p, errors.New("engine: cve_curate run_id contains unsupported characters")
			}
		}
	}
	switch p.Trigger {
	case string(domain.KBCurationTriggerScheduled), string(domain.KBCurationTriggerManual), string(domain.KBCurationTriggerRecheck):
	default:
		return p, fmt.Errorf("engine: invalid cve_curate trigger %q (must be scheduled|manual|recheck)", p.Trigger)
	}
	if p.MaxItems < 0 || p.MaxItems > curateMaxItemsCap {
		return p, fmt.Errorf("engine: cve_curate max_items must be 0 (unset) or between 1 and %d", curateMaxItemsCap)
	}
	return p, nil
}

func decodeCVECurateJobPayload(raw []byte) (CVECurateJobPayload, error) {
	var p CVECurateJobPayload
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
	return ValidateCVECuratePayload(p)
}

// EventKBPackRefresh is emitted for every kb_pack_refresh job attempt with a
// sanitized summary. Pack content and host paths are never included.
const EventKBPackRefresh = "kb_pack_refresh"

// KBPackRefreshJobPayload is the payload of a "kb_pack_refresh" job. PackDir
// must match the configured PWNIX_KB_PACKS_DIR; arbitrary paths are rejected.
type KBPackRefreshJobPayload struct {
	PackDir string `json:"pack_dir,omitempty"`
}

func decodeKBPackRefreshJobPayload(raw []byte) (KBPackRefreshJobPayload, error) {
	var p KBPackRefreshJobPayload
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return p, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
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
	p.PackDir = strings.TrimSpace(p.PackDir)
	if len(p.PackDir) > 4096 {
		return p, errors.New("pack_dir exceeds 4096 characters")
	}
	for _, r := range p.PackDir {
		if unicode.IsControl(r) {
			return p, errors.New("pack_dir contains control characters")
		}
	}
	return p, nil
}

// EnqueueKBPackRefresh enqueues one offline KB pack refresh. The configured
// pack directory travels in the payload only so the worker can verify it
// matches its own configuration; requests cannot supply a path.
func (e *Engine) EnqueueKBPackRefresh(ctx context.Context) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if e.KBPacks == nil {
		return "", errors.New("engine: kb pack store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := json.Marshal(KBPackRefreshJobPayload{PackDir: strings.TrimSpace(e.KBPacks.Dir)})
	if err != nil {
		return "", fmt.Errorf("engine: encode kb_pack_refresh job payload: %w", err)
	}
	e.kbPackEnqueueMu.Lock()
	defer e.kbPackEnqueueMu.Unlock()
	if atomicQ, ok := e.Queue.(curateAtomicEnqueuer); ok {
		same := func(existing []byte) bool {
			return bytes.Equal(bytes.TrimSpace(existing), bytes.TrimSpace(raw))
		}
		id, _, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindKBPackRefresh, raw, e.now(), same)
		return id, qerr
	}
	if e.Store == nil {
		return "", errors.New("engine: store is not configured for deduplicated enqueue")
	}
	active, aerr := e.Store.ListActiveJobsByKind(ctx, JobKindKBPackRefresh)
	if aerr != nil {
		return "", aerr
	}
	if len(active) > 0 {
		return active[0].ID, nil
	}
	return e.Queue.Enqueue(ctx, JobKindKBPackRefresh, raw, e.now())
}

func (e *Engine) executeKBPackRefresh(ctx context.Context, p KBPackRefreshJobPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if e.KBPacks == nil {
		return errors.New("engine: kb pack store is not configured")
	}
	if p.PackDir != "" && filepath.Clean(p.PackDir) != filepath.Clean(e.KBPacks.Dir) {
		return errors.New("engine: kb_pack_refresh pack_dir does not match the configured directory")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	result, refreshErr := e.KBPacks.Refresh(ctx)
	payload := map[string]any{
		"status":                  "completed",
		"files":                   result.Files,
		"ttps_created":            result.TTPs.Created,
		"ttps_updated":            result.TTPs.Updated,
		"ttps_skipped":            result.TTPs.Skipped,
		"detection_rules_created": result.DetectionRules.Created,
		"detection_rules_updated": result.DetectionRules.Updated,
		"detection_rules_skipped": result.DetectionRules.Skipped,
		"playbooks_created":       result.Playbooks.Created,
		"playbooks_updated":       result.Playbooks.Updated,
		"playbooks_skipped":       result.Playbooks.Skipped,
	}
	if refreshErr != nil {
		payload["status"] = "failed"
		payload["error"] = "kb pack refresh failed"
	}
	if err := e.appendEvent(ctx, nil, "", EventKBPackRefresh, domain.EventActorCurator, "curator", payload); err != nil {
		if refreshErr != nil {
			return errors.Join(refreshErr, err)
		}
		return err
	}
	return refreshErr
}

// EnqueueCVECurate enqueues a cve_curate job idempotently. If any queued or
// leased cve_curate job already exists its ID is returned without enqueueing a
// duplicate (the SQLite queue provides an atomic transactional check; non-atomic
// queues fall back to an active-job listing guarded by a mutex).
func (e *Engine) EnqueueCVECurate(ctx context.Context, payload CVECurateJobPayload) (string, error) {
	id, _, err := e.enqueueCVECurate(ctx, payload)
	return id, err
}

func (e *Engine) enqueueCVECurate(ctx context.Context, payload CVECurateJobPayload) (string, bool, error) {
	if e == nil || e.Queue == nil {
		return "", false, errors.New("engine: queue is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p, err := ValidateCVECuratePayload(payload)
	if err != nil {
		return "", false, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", false, fmt.Errorf("engine: encode cve_curate job payload: %w", err)
	}
	e.curateEnqueueMu.Lock()
	defer e.curateEnqueueMu.Unlock()
	if atomicQ, ok := e.Queue.(curateAtomicEnqueuer); ok {
		id, created, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCVECurate, raw, e.now(), func([]byte) bool { return true })
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_curate job: %w", qerr)
		}
		return id, created, nil
	}
	if e.Store == nil {
		return "", false, errors.New("engine: store is not configured")
	}
	active, aerr := e.Store.ListActiveJobsByKind(ctx, JobKindCVECurate)
	if aerr != nil {
		return "", false, fmt.Errorf("engine: list active cve_curate jobs: %w", aerr)
	}
	if len(active) > 0 {
		return active[0].ID, false, nil
	}
	id, qerr := e.Queue.Enqueue(ctx, JobKindCVECurate, raw, e.now())
	if qerr != nil {
		return "", false, fmt.Errorf("engine: enqueue cve_curate job: %w", qerr)
	}
	return id, true, nil
}

// ExecuteCVECurate runs one curation pass through the configured Curator
// (the brief's engine entry point). A runID resumes/loads that run; empty
// creates a new run with trigger. Invalid trigger returns an error.
func (e *Engine) ExecuteCVECurate(ctx context.Context, runID, trigger string) error {
	p, err := ValidateCVECuratePayload(CVECurateJobPayload{RunID: runID, Trigger: trigger})
	if err != nil {
		return err
	}
	return e.executeCVECurate(ctx, p)
}

func (e *Engine) executeCVECurate(ctx context.Context, payload CVECurateJobPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.Curator == nil {
		return errors.New("engine: curator is not configured")
	}
	p, err := ValidateCVECuratePayload(payload)
	if err != nil {
		return err
	}

	e.activeCurateMu.Lock()
	if e.activeCurate {
		e.activeCurateMu.Unlock()
		return ErrCuratorBusy
	}
	e.activeCurate = true
	e.activeCurateMu.Unlock()
	defer func() {
		e.activeCurateMu.Lock()
		e.activeCurate = false
		e.activeCurateMu.Unlock()
	}()

	if p.RunID != "" {
		existing, gerr := e.Store.GetKBCurationRun(ctx, p.RunID)
		if gerr != nil {
			return fmt.Errorf("engine: load curator run %q: %w", p.RunID, gerr)
		}
		// A stop racing a queued resume job must not restart the run; terminal
		// runs are idempotent no-ops for resume jobs.
		switch existing.Status {
		case domain.KBCurationStatusStopped, domain.KBCurationStatusCompleted, domain.KBCurationStatusFailed:
			ev := curateRunEventPayload(*existing, p, nil, nil)
			ev["skipped"] = true
			ev["reason"] = "run_terminal"
			if eerr := e.appendCurateRunEvent(ctx, ev); eerr != nil {
				return eerr
			}
			return nil
		}
	} else {
		if running, rerr := e.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusRunning); rerr == nil {
			if eerr := e.appendCurateRunEvent(ctx, map[string]any{
				"run_id": running.ID, "trigger": p.Trigger, "requested_trigger": p.Trigger,
				"status": "skipped", "skipped": true, "reason": "active_run",
			}); eerr != nil {
				return eerr
			}
			return nil
		} else if !errors.Is(rerr, store.ErrNotFound) {
			return fmt.Errorf("engine: check active curator run: %w", rerr)
		}
		if paused, perr := e.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusPaused); perr == nil {
			if eerr := e.appendCurateRunEvent(ctx, map[string]any{
				"run_id": paused.ID, "trigger": p.Trigger, "requested_trigger": p.Trigger,
				"status": "skipped", "skipped": true, "reason": "paused_run",
			}); eerr != nil {
				return eerr
			}
			return nil
		} else if !errors.Is(perr, store.ErrNotFound) {
			return fmt.Errorf("engine: check paused curator run: %w", perr)
		}
	}

	var run domain.KBCurationRun
	var runErr error
	if p.MaxItems > 0 {
		if runner, ok := e.Curator.(CuratorMaxItemsRunner); ok {
			run, runErr = runner.RunWithOptions(ctx, p.RunID, p.Trigger, p.MaxItems)
		} else {
			run, runErr = e.Curator.Run(ctx, p.RunID, p.Trigger)
		}
	} else {
		run, runErr = e.Curator.Run(ctx, p.RunID, p.Trigger)
	}
	disabled := errors.Is(runErr, curator.ErrCuratorDisabled)

	if run.ID != "" && !disabled && ctx.Err() == nil &&
		!errors.Is(runErr, context.Canceled) && !errors.Is(runErr, context.DeadlineExceeded) {
		dctx, cancel := detachedContext(ctx)
		uerr := e.Store.UpdateCuratorSettingsLastRun(dctx, e.now())
		cancel()
		if uerr != nil {
			return fmt.Errorf("engine: update curator last_run_at: %w", uerr)
		}
	}

	ev := curateRunEventPayload(run, p, runErr, nil)
	if disabled {
		ev["disabled"] = true
	}
	if eerr := e.appendCurateRunEvent(ctx, ev); eerr != nil {
		if runErr != nil {
			return errors.Join(runErr, eerr)
		}
		return eerr
	}
	if disabled {
		return nil
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
			return runErr
		}
		msg := redactCurateText(runErr.Error())
		if msg == "" {
			msg = "cve curate failed"
		}
		return fmt.Errorf("engine: cve curate: %w", &redactedWatchError{msg: msg, cause: runErr})
	}
	// Newly ready CVEs become distiller candidates. This is best effort: a
	// scheduler problem must never turn a successful curation into a failure.
	if !disabled {
		sctx, cancel := detachedContext(ctx)
		n, serr := e.ScheduleDistill(sctx)
		cancel()
		if serr != nil {
			slog.Default().Warn("distill auto-schedule after curator failed", "error", serr)
		} else if n > 0 {
			slog.Default().Info("distill auto-schedule after curator enqueued", "count", n)
		}
		// CVE auto research/verification scheduling runs after the D1 hook and
		// is equally best effort; its failure never changes the curator result.
		actx, acancel := detachedContext(ctx)
		an, aerr := e.ScheduleCVEResearch(actx)
		acancel()
		if aerr != nil {
			slog.Default().Warn("cve auto research schedule after curator failed", "error", aerr)
		} else if an > 0 {
			slog.Default().Info("cve auto research schedule after curator enqueued", "count", an)
		}
	}
	return nil
}

func (e *Engine) appendCurateRunEvent(ctx context.Context, payload map[string]any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// Run result/terminal events are durable bookkeeping and must still persist
	// when the job context was canceled or its deadline elapsed.
	ectx, cancel := detachedContext(ctx)
	defer cancel()
	return e.appendEvent(ectx, nil, "", EventCVECurateRun, domain.EventActorCurator, "curator", payload)
}

func curateRunEventPayload(run domain.KBCurationRun, p CVECurateJobPayload, runErr error, extra map[string]any) map[string]any {
	var counters curateCountersSummary
	if strings.TrimSpace(run.CountersJSON) != "" {
		_ = json.Unmarshal([]byte(run.CountersJSON), &counters)
	}
	var usage curateUsageSummary
	if strings.TrimSpace(run.UsageJSON) != "" {
		_ = json.Unmarshal([]byte(run.UsageJSON), &usage)
	}
	trigger := string(run.Trigger)
	if trigger == "" {
		trigger = p.Trigger
	}
	status := string(run.Status)
	errText := run.Error
	if errText == "" && runErr != nil {
		errText = runErr.Error()
	}
	if errors.Is(runErr, curator.ErrCuratorDisabled) {
		status = string(domain.KBCurationStatusStopped)
		if errText == "" {
			errText = "curator disabled"
		}
	}
	payload := map[string]any{
		"run_id":              run.ID,
		"trigger":             trigger,
		"requested_trigger":   p.Trigger,
		"status":              status,
		"counters":            counters,
		"tokens":              usage.Tokens,
		"extraction_attempts": usage.ExtractionAttempts,
		"extraction_failures": usage.ExtractionFailures,
		"extraction_retries":  usage.ExtractionRetries,
	}
	if errText != "" {
		payload["error"] = redactCurateText(errText)
	}
	for k, v := range extra {
		payload[k] = v
	}
	return payload
}

func redactCurateText(s string) string {
	s = redactWatchText(s)
	return strings.Join(strings.Fields(s), " ")
}

// ScheduleCurator enqueues at most one due cve_curate job per call. It checks
// curator settings (enabled, paused), active queued/leased jobs and active
// running/paused runs first, then either enqueues a scheduled job when
// interval_minutes has elapsed since settings.LastRunAt (falling back to the
// most recent run start) or a recheck job when pending KB entries are due past
// pending_recheck_days. Returns the number of newly enqueued jobs.
func (e *Engine) ScheduleCurator(ctx context.Context) (int, error) {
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
	settings, err := e.Store.GetCuratorSettings(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("engine: load curator settings: %w", err)
	}
	if !settings.Enabled || settings.Paused {
		return 0, nil
	}
	active, err := e.Store.ListActiveJobsByKind(ctx, JobKindCVECurate)
	if err != nil {
		return 0, fmt.Errorf("engine: list active cve_curate jobs: %w", err)
	}
	if len(active) > 0 {
		return 0, nil
	}
	if _, err := e.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusRunning, domain.KBCurationStatusPaused); err == nil {
		return 0, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return 0, fmt.Errorf("engine: check active curator runs: %w", err)
	}

	now := e.now()
	interval := time.Duration(settings.IntervalMinutes) * time.Minute
	if interval <= 0 {
		interval = defaultCuratorIntervalMinutes * time.Minute
	}
	last := settings.LastRunAt
	if last.IsZero() {
		runs, lerr := e.Store.ListKBCurationRuns(ctx, store.KBCurationRunFilter{Limit: 1})
		if lerr != nil {
			return 0, fmt.Errorf("engine: list curator runs: %w", lerr)
		}
		if len(runs) > 0 && !runs[0].StartedAt.IsZero() {
			last = runs[0].StartedAt
		}
	}
	if last.IsZero() || !now.Before(last.Add(interval)) {
		_, created, qerr := e.enqueueCVECurate(ctx, CVECurateJobPayload{Trigger: string(domain.KBCurationTriggerScheduled)})
		if qerr != nil {
			return 0, qerr
		}
		if created {
			return 1, nil
		}
		return 0, nil
	}

	days := settings.PendingRecheckDays
	if days <= 0 {
		days = defaultCuratorRecheckDays
	}
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
	due, derr := e.Store.ListPendingKBCVEsDueRecheck(ctx, cutoff, 1)
	if derr != nil {
		return 0, fmt.Errorf("engine: find pending kb entries due for recheck: %w", derr)
	}
	if len(due) == 0 {
		return 0, nil
	}
	_, created, qerr := e.enqueueCVECurate(ctx, CVECurateJobPayload{Trigger: string(domain.KBCurationTriggerRecheck)})
	if qerr != nil {
		return 0, qerr
	}
	if created {
		return 1, nil
	}
	return 0, nil
}

// ScheduleCVECurate is an alias for ScheduleCurator.
func (e *Engine) ScheduleCVECurate(ctx context.Context) (int, error) {
	return e.ScheduleCurator(ctx)
}

// RunCuratorScheduler runs ScheduleCurator immediately and then every interval
// until ctx is cancelled. Non-positive intervals disable scheduling.
func (e *Engine) RunCuratorScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger) {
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
		n, err := e.ScheduleCurator(ctx)
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("curator scheduler tick failed", "error", err)
			}
			return
		}
		if n > 0 {
			logger.Info("curator job enqueued", "count", n)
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

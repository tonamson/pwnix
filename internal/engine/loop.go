package engine

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"pwnix/internal/queue"
)

const (
	defaultWorkerPollInterval    = 500 * time.Millisecond
	defaultWorkerReclaimInterval = 30 * time.Second
	defaultWorkerLeaseTTL        = 30 * time.Second
	defaultWorkerShutdownTimeout = 45 * time.Second
	workerCompleteTimeout        = 10 * time.Second
	// workerDrainCancelGrace bounds how long the loop waits for an in-flight
	// job to return after its context is cancelled during shutdown drain. If
	// the handler ignores cancellation past this grace the lease is left for
	// expiry/reclaim rather than blocking shutdown forever.
	workerDrainCancelGrace   = 5 * time.Second
	maxWorkerClaimBackoff    = 5 * time.Second
	maxJobFailureReasonRunes = 500
)

// WorkerLoop polls the queue for jobs, runs each through Engine.HandleJob
// (which owns the job lease heartbeat), completes or fails the queue lease,
// and periodically reclaims expired job leases.
type WorkerLoop struct {
	Engine *Engine
	Logger *slog.Logger
	// PollInterval is how long the loop waits after an empty claim or a
	// transient claim error before polling again. Zero means 500ms.
	PollInterval time.Duration
	// ReclaimInterval is how often expired job leases are reclaimed. Zero
	// means 30s.
	ReclaimInterval time.Duration
	// LeaseTTL is the lease duration requested when claiming a job. Zero means
	// 30s.
	LeaseTTL time.Duration
	// ShutdownTimeout bounds how long a graceful drain waits for the in-flight
	// job to finish on its own after the run context is cancelled, before the
	// job's own context is cancelled. Zero means 45s. rtw sets this from
	// config PWNIX_SHUTDOWN_TIMEOUT.
	ShutdownTimeout time.Duration
	// OnStart, when set, is called once after the loop validates its
	// configuration and before the first claim/reclaim pass. It is used by rtw
	// to signal that the worker readiness heartbeat may begin.
	OnStart func()
	// MaxConcurrentJobs bounds how many claimed jobs run at once, so different
	// projects/targets (each a run-driver job) execute in parallel instead of
	// queueing behind one another. Zero or 1 means serial (one job at a time);
	// rtw sets it from config PWNIX_MAX_CONCURRENT_RUNS. The queue's Claim is
	// atomic, so concurrent claims under the same owner take distinct jobs.
	MaxConcurrentJobs int
}

// NewWorkerLoop constructs a worker loop with default intervals.
func NewWorkerLoop(e *Engine, logger *slog.Logger) *WorkerLoop {
	return &WorkerLoop{Engine: e, Logger: logger}
}

func (w *WorkerLoop) pollInterval() time.Duration {
	if w != nil && w.PollInterval > 0 {
		return w.PollInterval
	}
	return defaultWorkerPollInterval
}

func (w *WorkerLoop) reclaimInterval() time.Duration {
	if w != nil && w.ReclaimInterval > 0 {
		return w.ReclaimInterval
	}
	return defaultWorkerReclaimInterval
}

func (w *WorkerLoop) leaseTTL() time.Duration {
	if w != nil && w.LeaseTTL > 0 {
		return w.LeaseTTL
	}
	return defaultWorkerLeaseTTL
}

func (w *WorkerLoop) maxConcurrentJobs() int {
	if w != nil && w.MaxConcurrentJobs > 1 {
		return w.MaxConcurrentJobs
	}
	return 1
}

func (w *WorkerLoop) shutdownTimeout() time.Duration {
	if w != nil && w.ShutdownTimeout > 0 {
		return w.ShutdownTimeout
	}
	return defaultWorkerShutdownTimeout
}

func (w *WorkerLoop) logger() *slog.Logger {
	if w != nil && w.Logger != nil {
		return w.Logger
	}
	return slog.Default()
}

// Run blocks until ctx is cancelled or the loop hits a fatal configuration
// error. Claim, reclaim, heartbeat-lease-loss and completion failures are
// logged and the loop keeps running. On ctx cancellation the loop stops
// claiming and drains the in-flight job: it waits up to ShutdownTimeout for the
// job to finish on its own (heartbeat continues), then cancels the job and, if
// the handler honors cancellation within a bounded grace, releases the lease so
// another worker reclaims it immediately; a handler that ignores cancellation
// leaves its lease for expiry/reclaim. Run returns nil on graceful shutdown.
func (w *WorkerLoop) Run(ctx context.Context) error {
	if w == nil || w.Engine == nil {
		return errors.New("engine: worker loop engine is not configured")
	}
	e := w.Engine
	if e.Queue == nil {
		return errors.New("engine: queue is not configured")
	}
	logger := w.logger()
	owner := strings.TrimSpace(e.WorkerID)
	if owner == "" {
		owner = "worker"
	}
	poll := w.pollInterval()
	reclaimEvery := w.reclaimInterval()
	leaseTTL := w.leaseTTL()
	claimBackoff := poll
	if w.OnStart != nil {
		w.OnStart()
	}

	// A buffered semaphore caps in-flight jobs; a slot is held from before the
	// claim until the job's goroutine returns. maxJobs == 1 is serial (one job
	// at a time), identical to the single-worker behavior. wg.Wait drains any
	// in-flight jobs (each honoring the shutdown drain in processJob) before Run
	// returns on cancellation.
	sem := make(chan struct{}, w.maxConcurrentJobs())
	var wg sync.WaitGroup
	defer wg.Wait()

	var nextReclaim time.Time
	for {
		if ctx.Err() != nil {
			return nil
		}
		if nextReclaim.IsZero() || !time.Now().Before(nextReclaim) {
			reclaimed, err := e.Queue.ReclaimExpired(ctx)
			switch {
			case err != nil:
				if ctx.Err() != nil {
					return nil
				}
				logger.Warn("reclaim expired jobs failed", "worker_id", owner, "error", err)
			case reclaimed > 0:
				logger.Info("reclaimed expired jobs", "worker_id", owner, "count", reclaimed)
			}
			nextReclaim = time.Now().Add(reclaimEvery)
		}

		// Hold a slot before claiming so at most maxJobs run concurrently.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}

		job, err := e.Queue.Claim(ctx, owner, leaseTTL)
		if err != nil {
			<-sem
			if ctx.Err() != nil {
				return nil
			}
			logger.Error("claim job failed", "worker_id", owner, "error", err, "retry_in", claimBackoff.String())
			if !sleepContext(ctx, claimBackoff) {
				return nil
			}
			claimBackoff = nextClaimBackoff(claimBackoff)
			continue
		}
		claimBackoff = poll
		if job == nil {
			<-sem
			if !sleepContext(ctx, poll) {
				return nil
			}
			continue
		}
		wg.Add(1)
		go func(j queue.Job) {
			defer wg.Done()
			defer func() { <-sem }()
			// processJob returns stop on shutdown; the loop exits via ctx.Err()
			// and defer wg.Wait, so the return value is not needed here.
			w.processJob(ctx, j, owner, logger)
		}(*job)
	}
}

// processJob runs one claimed job and reports whether the loop should stop
// because a graceful shutdown occurred while the job was in flight.
//
// The job runs under jobCtx, which is detached from the run ctx so a shutdown
// does not yank the handler mid-flight. Normal (non-shutdown) completion is
// unchanged. On shutdown the loop waits ShutdownTimeout for the job to finish
// on its own, then cancels jobCtx and waits a bounded grace: a handler that
// returns is released back to queued; one that ignores cancellation keeps its
// lease for expiry/reclaim. A second handler is never run concurrently.
func (w *WorkerLoop) processJob(ctx context.Context, job queue.Job, owner string, logger *slog.Logger) (stop bool) {
	e := w.Engine
	logger.Info("job claimed",
		"worker_id", owner,
		"job_id", job.ID,
		"kind", job.Kind,
		"attempts", job.Attempts,
	)
	start := time.Now()
	jobCtx, cancelJob := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelJob()
	result := make(chan error, 1)
	go func() { result <- e.HandleJob(jobCtx, job) }()

	var err error
	select {
	case err = <-result:
		// Job finished before any shutdown; fall through to complete/fail.
	case <-ctx.Done():
		stop = true
		released, drainErr, ok := w.drainJob(ctx, cancelJob, result, job, owner, start, logger)
		if !ok {
			return true
		}
		if released {
			return true
		}
		// Job finished on its own within the drain window; record its outcome.
		err = drainErr
	}

	// Durable completion/failure writes must not be aborted by parent
	// cancellation (for example a signal arriving just after HandleJob
	// returned).
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), workerCompleteTimeout)
	defer cancel()
	if err == nil {
		if cerr := e.Queue.Complete(dctx, job.ID, owner); cerr != nil {
			if errors.Is(cerr, queue.ErrLeaseLost) {
				logger.Warn("complete job lease lost", "worker_id", owner, "job_id", job.ID, "kind", job.Kind)
			} else {
				logger.Error("complete job failed", "worker_id", owner, "job_id", job.ID, "kind", job.Kind, "error", cerr)
			}
		} else {
			logger.Info("job completed", "worker_id", owner, "job_id", job.ID, "kind", job.Kind)
		}
		return false
	}

	reason := jobFailureReason(err)
	if ferr := e.Queue.Fail(dctx, job.ID, owner, reason); ferr != nil {
		if errors.Is(ferr, queue.ErrLeaseLost) {
			logger.Warn("fail job lease lost", "worker_id", owner, "job_id", job.ID, "kind", job.Kind)
		} else {
			logger.Error("fail job failed", "worker_id", owner, "job_id", job.ID, "kind", job.Kind, "error", ferr)
		}
	} else {
		logger.Warn("job failed", "worker_id", owner, "job_id", job.ID, "kind", job.Kind, "error", reason)
	}
	return false
}

// drainJob handles an in-flight job once the run context is cancelled. It
// first waits ShutdownTimeout for the job to finish on its own (returning
// ok=true, released=false and the job's own outcome so the caller completes or
// fails it normally). On timeout it cancels the job and waits a bounded grace:
// if the handler returns it releases the lease (released=true) so a peer
// reclaims it promptly; if the handler ignores cancellation it returns ok=false
// to signal the lease is left for expiry/reclaim. A second handler is never
// started.
func (w *WorkerLoop) drainJob(ctx context.Context, cancelJob context.CancelFunc, result <-chan error, job queue.Job, owner string, start time.Time, logger *slog.Logger) (released bool, drainErr error, ok bool) {
	e := w.Engine
	timer := time.NewTimer(w.shutdownTimeout())
	defer timer.Stop()
	select {
	case err := <-result:
		// Finished on its own within the drain window: normal outcome.
		return false, err, true
	case <-timer.C:
	}

	logger.Info("shutdown drain timeout; cancelling in-flight job",
		"worker_id", owner, "job_id", job.ID, "kind", job.Kind,
		"timeout", w.shutdownTimeout().String())
	cancelJob()
	grace := time.NewTimer(workerDrainCancelGrace)
	defer grace.Stop()
	select {
	case <-result:
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), workerCompleteTimeout)
		defer cancel()
		if rerr := e.Queue.Release(dctx, job.ID, owner); rerr != nil {
			if errors.Is(rerr, queue.ErrLeaseLost) {
				logger.Warn("release drained job lease lost", "worker_id", owner, "job_id", job.ID, "kind", job.Kind)
			} else {
				logger.Error("release drained job failed", "worker_id", owner, "job_id", job.ID, "kind", job.Kind, "error", rerr)
			}
		} else {
			logger.Info("drained in-flight job released to queue",
				"worker_id", owner, "job_id", job.ID, "kind", job.Kind,
				"duration", time.Since(start).String(), "outcome", "released")
		}
		return true, nil, true
	case <-grace.C:
		logger.Warn("in-flight job ignored cancellation; leaving lease for reclaim",
			"worker_id", owner, "job_id", job.ID, "kind", job.Kind,
			"duration", time.Since(start).String(), "outcome", "lease_left")
		return false, nil, false
	}
}

// jobFailureReason produces a concise single-line queue failure reason.
func jobFailureReason(err error) string {
	if err == nil {
		return "job failed"
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if msg == "" {
		return "job failed"
	}
	return truncateRunes(msg, maxJobFailureReasonRunes)
}

func nextClaimBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		current = defaultWorkerPollInterval
	}
	next := current * 2
	if next > maxWorkerClaimBackoff {
		return maxWorkerClaimBackoff
	}
	return next
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

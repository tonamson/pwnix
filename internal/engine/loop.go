package engine

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"pwnix/internal/queue"
)

const (
	defaultWorkerPollInterval    = 500 * time.Millisecond
	defaultWorkerReclaimInterval = 30 * time.Second
	defaultWorkerLeaseTTL        = 30 * time.Second
	workerCompleteTimeout        = 10 * time.Second
	maxWorkerClaimBackoff        = 5 * time.Second
	maxJobFailureReasonRunes     = 500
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
	// OnStart, when set, is called once after the loop validates its
	// configuration and before the first claim/reclaim pass. It is used by rtw
	// to signal that the worker readiness heartbeat may begin.
	OnStart func()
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

func (w *WorkerLoop) logger() *slog.Logger {
	if w != nil && w.Logger != nil {
		return w.Logger
	}
	return slog.Default()
}

// Run blocks until ctx is cancelled or the loop hits a fatal configuration
// error. Claim, reclaim, heartbeat-lease-loss and completion failures are
// logged and the loop keeps running. Graceful shutdown leaves any in-flight
// job lease untouched so another worker can reclaim it, and returns nil.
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

		job, err := e.Queue.Claim(ctx, owner, leaseTTL)
		if err != nil {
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
			if !sleepContext(ctx, poll) {
				return nil
			}
			continue
		}
		if w.processJob(ctx, *job, owner, logger) {
			return nil
		}
	}
}

// processJob runs one claimed job and reports whether the loop should stop
// because a graceful shutdown cancelled the job context.
func (w *WorkerLoop) processJob(ctx context.Context, job queue.Job, owner string, logger *slog.Logger) (stop bool) {
	e := w.Engine
	logger.Info("job claimed",
		"worker_id", owner,
		"job_id", job.ID,
		"kind", job.Kind,
		"attempts", job.Attempts,
	)
	err := e.HandleJob(ctx, job)
	if err != nil && ctx.Err() != nil {
		logger.Info("job interrupted by shutdown; leaving lease for reclaim",
			"worker_id", owner,
			"job_id", job.ID,
			"kind", job.Kind,
		)
		return true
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

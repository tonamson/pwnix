package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"pwnix/internal/retention"
)

// RetentionJobPayload is the strict payload of a "retention" queue job.
type RetentionJobPayload struct {
	DryRun bool `json:"dry_run"`
}

func decodeRetentionJobPayload(raw []byte) (RetentionJobPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return RetentionJobPayload{}, errors.New("engine: retention job payload is required")
	}
	var wire struct {
		DryRun *bool `json:"dry_run"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return RetentionJobPayload{}, fmt.Errorf("engine: decode retention job payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return RetentionJobPayload{}, errors.New("engine: decode retention job payload: trailing data")
	}
	if wire.DryRun == nil {
		return RetentionJobPayload{}, errors.New("engine: retention job payload missing dry_run")
	}
	return RetentionJobPayload{DryRun: *wire.DryRun}, nil
}

func sameRetentionPayload(dryRun bool) func([]byte) bool {
	return func(raw []byte) bool {
		p, err := decodeRetentionJobPayload(raw)
		return err == nil && p.DryRun == dryRun
	}
}

// EnqueueRetention enqueues one retention job. Active (queued or leased)
// retention jobs with the same dry_run value are coalesced atomically through
// the queue's EnqueueIfAbsent (or the store-backed fallback).
func (e *Engine) EnqueueRetention(ctx context.Context, dryRun bool) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	payload, err := json.Marshal(RetentionJobPayload{DryRun: dryRun})
	if err != nil {
		return "", fmt.Errorf("engine: encode retention job payload: %w", err)
	}
	type atomicEnqueuer interface {
		EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
	}
	if atomicQ, ok := e.Queue.(atomicEnqueuer); ok {
		id, _, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindRetention, payload, e.now(), sameRetentionPayload(dryRun))
		if qerr != nil {
			return "", fmt.Errorf("engine: enqueue retention job: %w", qerr)
		}
		return id, nil
	}
	e.retentionEnqueueMu.Lock()
	defer e.retentionEnqueueMu.Unlock()
	if e.Store != nil {
		active, lerr := e.Store.ListActiveJobsByKind(ctx, JobKindRetention)
		if lerr != nil {
			return "", fmt.Errorf("engine: list active retention jobs: %w", lerr)
		}
		same := sameRetentionPayload(dryRun)
		for _, job := range active {
			if same(job.Payload) {
				return job.ID, nil
			}
		}
	}
	id, err := e.Queue.Enqueue(ctx, JobKindRetention, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue retention job: %w", err)
	}
	return id, nil
}

func (e *Engine) executeRetentionJob(ctx context.Context, payload RetentionJobPayload) error {
	if e == nil || e.Retention == nil {
		return errors.New("engine: retention service is not configured")
	}
	if e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	policy, err := retention.LoadPolicy(ctx, e.Store)
	if err != nil {
		return fmt.Errorf("engine: load retention policy: %w", err)
	}
	report, err := e.Retention.Run(ctx, policy, payload.DryRun)
	if err != nil {
		return fmt.Errorf("engine: run retention: %w", err)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("engine: encode retention report: %w", err)
	}
	if err := e.Store.PutRetentionLastRun(ctx, string(raw), e.now()); err != nil {
		return fmt.Errorf("engine: store retention last run: %w", err)
	}
	// Apply runs append their chained retention_completed event inside
	// Service.Run. Dry-run jobs record only the sanitized job summary event so
	// the operator receives a completion audit without mutating retained data.
	if payload.DryRun {
		if err := e.Retention.AppendCompletedEvent(ctx, report); err != nil {
			return err
		}
	}
	return nil
}

// RunRetentionScheduler runs the scheduling check immediately and then every
// interval until ctx is cancelled. Non-positive intervals disable scheduling.
// Each tick obeys the stored policy schedule_enabled switch and coalesces an
// already queued/leased retention job.
func (e *Engine) RunRetentionScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger) {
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
		if e.Store == nil {
			logger.Warn("retention scheduler tick failed", "error", "store is not configured")
			return
		}
		policy, err := retention.LoadPolicy(ctx, e.Store)
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("retention scheduler tick failed", "error", "load retention policy failed")
			}
			return
		}
		if !policy.ScheduleEnabled {
			return
		}
		if _, err := e.EnqueueRetention(ctx, false); err != nil {
			if ctx.Err() == nil {
				logger.Warn("retention scheduler tick failed", "error", "enqueue retention job failed")
			}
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

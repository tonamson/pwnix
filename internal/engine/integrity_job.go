package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/ops"
)

// IntegrityJobPayload is the strict payload of an "integrity_check" queue job.
// It is intentionally empty today; the decoder accepts an empty object so the
// coalescing key is stable.
type IntegrityJobPayload struct{}

func sameIntegrityPayload() func([]byte) bool {
	return func([]byte) bool { return true }
}

// EnqueueIntegrity enqueues one coalesced integrity_check job. Active
// (queued/leased) integrity jobs are collapsed so ticks never pile up.
func (e *Engine) EnqueueIntegrity(ctx context.Context) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	payload := []byte("{}")
	type atomicEnqueuer interface {
		EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
	}
	if atomicQ, ok := e.Queue.(atomicEnqueuer); ok {
		id, _, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindIntegrity, payload, e.now(), sameIntegrityPayload())
		if qerr != nil {
			return "", fmt.Errorf("engine: enqueue integrity job: %w", qerr)
		}
		return id, nil
	}
	e.integrityEnqueueMu.Lock()
	defer e.integrityEnqueueMu.Unlock()
	if e.Store != nil {
		active, lerr := e.Store.ListActiveJobsByKind(ctx, JobKindIntegrity)
		if lerr != nil {
			return "", fmt.Errorf("engine: list active integrity jobs: %w", lerr)
		}
		if len(active) > 0 {
			return active[0].ID, nil
		}
	}
	id, err := e.Queue.Enqueue(ctx, JobKindIntegrity, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue integrity job: %w", err)
	}
	return id, nil
}

// executeIntegrityJob runs a read-only integrity verification and records a
// sanitized completion event. It never deletes or mutates data. A verification
// failure is surfaced as an event + error so the worker logs/alerts, but the
// job itself does not corrupt or remove anything.
func (e *Engine) executeIntegrityJob(ctx context.Context, _ []byte) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	artifactsDir := ""
	if e.Artifacts != nil {
		artifactsDir = e.Artifacts.Dir
	}
	dataDir := e.IntegrityDataDir
	if dataDir == "" && artifactsDir != "" {
		dataDir = filepath.Dir(artifactsDir)
	}
	rep, err := ops.VerifyIntegrity(ctx, ops.IntegrityOptions{
		Store:        e.Store,
		ArtifactsDir: artifactsDir,
		DataDir:      dataDir,
		Sealer:       e.IntegritySealer,
		Now:          e.now(),
	})
	if err != nil {
		return fmt.Errorf("engine: integrity verification: %w", err)
	}
	// Record a sanitized completion event (counts/booleans only).
	payload := map[string]any{
		"ok":                  rep.OK,
		"schema_version":      rep.SchemaVersion,
		"chain_ok":            rep.ChainOK,
		"foreign_keys_ok":     rep.ForeignKeysOK,
		"artifact_hashes_ok":  rep.ArtifactHashesOK,
		"blob_hashes_ok":      rep.BlobHashesOK,
		"evidence_decrypt_ok": rep.EvidenceDecryptOK,
		"artifacts":           rep.Artifacts,
		"evidence":            rep.Evidence,
		"error_count":         len(rep.Errors),
	}
	raw, _ := json.Marshal(payload)
	if _, aerr := e.Store.AppendEvent(ctx, domain.Event{
		Ts: e.now(), Kind: "integrity_check_completed",
		ActorType: "system", ActorID: "integrity_scheduler", PayloadJSON: string(raw),
	}); aerr != nil {
		return fmt.Errorf("engine: append integrity event: %w", aerr)
	}
	if !rep.OK {
		return fmt.Errorf("engine: integrity verification failed (%d issues)", len(rep.Errors))
	}
	return nil
}

// RunIntegrityScheduler enqueues a coalesced integrity_check immediately and
// then every interval until ctx is cancelled. Non-positive intervals disable it.
func (e *Engine) RunIntegrityScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger) {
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
		if _, err := e.EnqueueIntegrity(ctx); err != nil {
			if ctx.Err() == nil {
				logger.Warn("integrity scheduler tick failed", "error", "enqueue integrity job failed")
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

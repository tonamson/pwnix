package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/runtime"
	"rtresearch/internal/store"
)

// orphanReconcileActor identifies runtime orphan reconciliation events in the
// hash-chained audit log.
const orphanReconcileActor = "reconcile"

// ReconcileOrphans sweeps runtime workloads that no longer belong to a
// non-terminal session. It lists active engagements, asks every configured
// runtime provider to Reconcile the engagement, compares the returned
// workload IDs against sessions in creating|running (both container_id and
// vm_id) and protects workloads whose session ID (ref.SessionID or session
// labels) belongs to a non-terminal session, force-cleans workloads with no
// matching non-terminal session, and records one hash-chained orphan_cleaned
// event per cleaned workload.
//
// Fail-closed details:
//   - terminal (stopped|failed|cleaned) and missing sessions never protect a
//     container, so leaked workloads from crashed or stopped sessions are
//     reclaimed;
//   - if sessions for an engagement cannot be listed the engagement is skipped
//     (no container is deleted without knowing the active session set);
//   - provider list/cleanup and event append failures are aggregated and
//     returned while remaining providers/engagements continue;
//   - runtime cleanup and audit event append use detached bounded contexts so
//     shutdown cancellation cannot abandon a cleanup halfway or drop its
//     event.
func ReconcileOrphans(
	ctx context.Context,
	st *store.Store,
	runtimes map[string]runtime.RuntimeProvider,
	logger *slog.Logger,
	now time.Time,
) error {
	if st == nil {
		return errors.New("engine: reconcile orphans requires a store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = slog.Default()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	engagements, err := st.ListEngagements(ctx)
	if err != nil {
		return fmt.Errorf("engine: reconcile list engagements: %w", err)
	}

	providerNames := make([]string, 0, len(runtimes))
	for name, provider := range runtimes {
		if provider != nil {
			providerNames = append(providerNames, name)
		}
	}
	sort.Strings(providerNames)

	var errs []error
	for _, eng := range engagements {
		if eng.Status != domain.EngagementActive {
			continue
		}
		sessions, err := st.ListSessionsByEngagement(ctx, eng.ID)
		if err != nil {
			werr := fmt.Errorf("engine: reconcile list sessions for engagement %q: %w", eng.ID, err)
			errs = append(errs, werr)
			logger.Warn("orphan reconcile skipped engagement", "engagement_id", eng.ID, "error", err)
			continue
		}
		active := make(map[string]struct{}, len(sessions)*2)
		activeSessions := make(map[string]struct{}, len(sessions))
		for _, sess := range sessions {
			if sess.Status != domain.SessionStatusCreating && sess.Status != domain.SessionStatusRunning {
				continue
			}
			if id := strings.TrimSpace(sess.ID); id != "" {
				activeSessions[id] = struct{}{}
			}
			if id := strings.TrimSpace(sess.ContainerID); id != "" {
				active[id] = struct{}{}
			}
			if id := strings.TrimSpace(sess.VMID); id != "" {
				active[id] = struct{}{}
			}
		}

		for _, providerName := range providerNames {
			provider := runtimes[providerName]
			refs, err := provider.Reconcile(ctx, eng.ID)
			if err != nil {
				werr := fmt.Errorf("engine: reconcile provider %s engagement %q: %w", providerName, eng.ID, err)
				errs = append(errs, werr)
				logger.Warn("orphan reconcile provider failed", "provider", providerName, "engagement_id", eng.ID, "error", err)
				continue
			}
			for _, ref := range refs {
				workloadID := strings.TrimSpace(ref.ID)
				if workloadID == "" {
					continue
				}
				if _, ok := active[workloadID]; ok {
					continue
				}
				// sessionStart creates/starts the runtime workload before it
				// persists ContainerID/VMID and flips status to running, so a
				// creating session can legitimately have no IDs yet. Protect
				// its labeled workload by session ID to avoid a false-delete
				// race during that window.
				if reconcileRefHasActiveSession(ref, activeSessions) {
					continue
				}
				ref.ID = workloadID
				// Orphan cleanup removes both container/runner and provider
				// owned ephemeral disks (QEMU overlay) rather than retaining
				// them. Both concrete providers implement Cleanup as a forced
				// container removal.
				ref.Cleanup.Remove = true

				cleanupCtx, cancelCleanup := detachedContext(ctx)
				cleanupErr := provider.Cleanup(cleanupCtx, ref)
				cancelCleanup()
				if cleanupErr != nil {
					werr := fmt.Errorf("engine: cleanup orphan %s/%s (%s): %w", providerName, workloadID, eng.ID, cleanupErr)
					errs = append(errs, werr)
					logger.Warn("orphan cleanup failed", "provider", providerName, "engagement_id", eng.ID, "container_id", workloadID, "error", cleanupErr)
					continue
				}

				payload := map[string]any{
					"engagement_id": eng.ID,
					"provider":      providerName,
					"container_id":  workloadID,
				}
				if ref.SessionID != "" {
					payload["session_id"] = ref.SessionID
				}
				if ref.RunID != "" {
					payload["run_id"] = ref.RunID
				}
				if ref.NodeID != "" {
					payload["node_id"] = ref.NodeID
				}
				payloadJSON, err := json.Marshal(payload)
				if err != nil {
					werr := fmt.Errorf("engine: encode orphan_cleaned event for %s/%s: %w", providerName, workloadID, err)
					errs = append(errs, werr)
					logger.Warn("orphan event encode failed", "provider", providerName, "container_id", workloadID, "error", err)
					continue
				}
				eventCtx, cancelEvent := detachedContext(ctx)
				_, err = st.AppendEvent(eventCtx, domain.Event{
					Ts:          now,
					Kind:        "orphan_cleaned",
					ActorType:   domain.EventActorSystem,
					ActorID:     orphanReconcileActor,
					PayloadJSON: string(payloadJSON),
				})
				cancelEvent()
				if err != nil {
					werr := fmt.Errorf("engine: append orphan_cleaned event for %s/%s: %w", providerName, workloadID, err)
					errs = append(errs, werr)
					logger.Warn("orphan event append failed", "provider", providerName, "engagement_id", eng.ID, "container_id", workloadID, "error", err)
					continue
				}
				logger.Info("orphan workload cleaned", "provider", providerName, "engagement_id", eng.ID, "container_id", workloadID)
			}
		}
	}
	return errors.Join(errs...)
}

// reconcileRefHasActiveSession reports whether a reconciled workload is
// associated with a non-terminal session through its SessionID field or the
// session labels attached by runtime providers (rt.session and session_id).
func reconcileRefHasActiveSession(ref runtime.WorkloadRef, activeSessions map[string]struct{}) bool {
	if len(activeSessions) == 0 {
		return false
	}
	candidates := []string{ref.SessionID}
	if ref.Labels != nil {
		candidates = append(candidates, ref.Labels[runtime.LabelSession], ref.Labels["session_id"])
	}
	for _, candidate := range candidates {
		id := strings.TrimSpace(candidate)
		if id == "" {
			continue
		}
		if _, ok := activeSessions[id]; ok {
			return true
		}
	}
	return false
}

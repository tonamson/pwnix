package labservice

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/labrunner"
	"rtresearch/internal/store"
)

func nextServiceHealth(info labrunner.ContainerInfo) domain.LabServiceHealth {
	switch strings.ToLower(strings.TrimSpace(info.Health)) {
	case "healthy":
		return domain.LabServiceHealthHealthy
	case "unhealthy":
		return domain.LabServiceHealthUnhealthy
	case "":
		if info.Healthy {
			return domain.LabServiceHealthHealthy
		}
		return domain.LabServiceHealthUnknown
	default:
		if info.Healthy {
			return domain.LabServiceHealthHealthy
		}
		return domain.LabServiceHealthUnhealthy
	}
}

func healthChanged(svc domain.LabService, info labrunner.ContainerInfo) bool {
	return svc.Health != nextServiceHealth(info)
}

type orphanRemovalKind string

const (
	orphanContainer orphanRemovalKind = "container"
	orphanNetwork   orphanRemovalKind = "network"
	orphanVolume    orphanRemovalKind = "volume"
)

func removeWithRetry(fn func() error) (int, error) {
	var lastErr error
	for attempt := 1; attempt <= cleanupAttempts; attempt++ {
		if err := fn(); err == nil {
			return attempt, nil
		} else {
			lastErr = err
		}
	}
	return cleanupAttempts, lastErr
}

// Reconcile removes untracked engine-labelled resources for an engagement
// (containers, then volumes, then networks) with one retry per resource, marks
// active rows whose runtime container is missing as failed with cleanup
// attestation, emits events, and refreshes lab_availability.
func (m *Manager) Reconcile(ctx context.Context, engagementID string) error {
	if err := m.requireDeps(); err != nil {
		return err
	}
	if engagementID == "" {
		return fmt.Errorf("%w: engagement_id is required", ErrInvalidInput)
	}
	var errs []error
	orphans, err := m.Runner.ListOrphans(ctx, engagementID)
	if err != nil {
		_ = m.UpdateAvailability(ctx)
		return fmt.Errorf("list lab orphans: %w", err)
	}
	services, err := m.Store.ListLabServicesByEngagement(ctx, engagementID)
	if err != nil {
		_ = m.UpdateAvailability(ctx)
		return fmt.Errorf("list lab services for reconcile: %w", err)
	}

	keepContainers := map[string]bool{}
	keepNetworks := map[string]bool{}
	keepVolumes := map[string]bool{}
	handledContainers := map[string]bool{}
	handledNetworks := map[string]bool{}
	handledVolumes := map[string]bool{}
	now := m.now()

	// Recover stopping rows whose stop job may have been lost or failed to
	// enqueue. StopService is serialized and idempotent; only rows that
	// actually finished cleanup are removed from active resource protection.
	recovered := map[string]bool{}
	for _, svc := range services {
		if svc.Status != domain.LabServiceStatusStopping {
			continue
		}
		if err := m.StopService(ctx, svc.EngagementID, svc.ID, "reconcile_stop_recovery"); err != nil {
			errs = append(errs, fmt.Errorf("recover stopping lab service %q: %w", svc.ID, err))
		}
		reloaded, loadErr := m.Store.GetLabService(ctx, svc.ID)
		if loadErr != nil {
			if !errors.Is(loadErr, store.ErrNotFound) {
				errs = append(errs, fmt.Errorf("reload recovered lab service %q: %w", svc.ID, loadErr))
			}
			recovered[svc.ID] = true
			continue
		}
		if isActiveStatus(reloaded.Status) {
			// Still active (for example cleanup failed before advancing the
			// row): protect its resources for the active pass / next retry.
			continue
		}
		recovered[svc.ID] = true
		if svc.ContainerID != "" {
			handledContainers[svc.ContainerID] = true
		}
		res := resourcesForService(svc)
		for _, n := range res.Networks {
			handledNetworks[n] = true
		}
		for _, v := range res.Volumes {
			handledVolumes[v] = true
		}
	}

	var active []domain.LabService
	for _, svc := range services {
		if recovered[svc.ID] {
			continue
		}
		if isActiveStatus(svc.Status) {
			active = append(active, svc)
		}
	}
	// Track all active row resources so orphan removal never touches them.
	for _, svc := range active {
		if svc.ContainerID != "" {
			keepContainers[svc.ContainerID] = true
		}
		res := resourcesForService(svc)
		for _, n := range res.Networks {
			keepNetworks[n] = true
		}
		for _, v := range res.Volumes {
			keepVolumes[v] = true
		}
	}

	missingCount := 0
	for _, svc := range active {
		missing := false
		if svc.ContainerID == "" {
			missing = true
		} else {
			info, inspectErr := m.Runner.InspectContainer(ctx, svc.ContainerID)
			if inspectErr != nil {
				if errors.Is(inspectErr, labrunner.ErrContainerNotFound) {
					missing = true
				} else {
					// Fail closed on unexpected inspect failures without
					// deleting resources that might belong to a live service.
					errs = append(errs, fmt.Errorf("inspect lab service %q container: %w", svc.ID, inspectErr))
					continue
				}
			} else if !info.Running {
				missing = true
			} else if healthChanged(svc, info) {
				svc.Health = nextServiceHealth(info)
				svc.UpdatedAt = now
				if err := m.Store.UpdateLabService(ctx, svc); err != nil {
					errs = append(errs, fmt.Errorf("refresh lab service %q health: %w", svc.ID, err))
				}
			}
		}
		if !missing {
			continue
		}
		missingCount++
		res := resourcesForService(svc)
		cleanupErr, _ := m.cleanupWithRetry(ctx, &svc, res)
		cleanupState := domain.LabServiceCleanupStateDone
		errText := "reconcile: active lab service runtime container missing"
		if cleanupErr != nil {
			cleanupState = domain.LabServiceCleanupStateFailed
			errText = safeText(cleanupErr.Error(), maxStoredErrorLen)
			errs = append(errs, fmt.Errorf("cleanup missing lab service %q: %w", svc.ID, cleanupErr))
		}
		svc.Status = domain.LabServiceStatusFailed
		svc.Health = domain.LabServiceHealthUnknown
		svc.CleanupState = cleanupState
		svc.LastError = errText
		svc.StoppedAt = now
		svc.UpdatedAt = now
		if err := m.Store.UpdateLabService(ctx, svc); err != nil {
			errs = append(errs, fmt.Errorf("mark missing lab service %q failed: %w", svc.ID, err))
		}
		if svc.ContainerID != "" {
			handledContainers[svc.ContainerID] = true
		}
		for _, n := range res.Networks {
			handledNetworks[n] = true
		}
		for _, v := range res.Volumes {
			handledVolumes[v] = true
		}
		_ = m.appendEvent(ctx, svc.RunID, svc.NodeID, "lab_service_reconcile_missing", domain.EventActorSystem, "labservice", map[string]any{
			"service_id": svc.ID, "engagement_id": svc.EngagementID, "run_id": svc.RunID,
			"service_name": svc.ServiceName, "container_id": svc.ContainerID,
			"status": svc.Status, "cleanup_state": svc.CleanupState, "error": svc.LastError,
		})
		if cleanupErr != nil {
			_ = m.appendEvent(ctx, svc.RunID, svc.NodeID, "lab_service_cleanup_failed", domain.EventActorSystem, "labservice", map[string]any{
				"service_id": svc.ID, "engagement_id": svc.EngagementID, "service_name": svc.ServiceName,
				"status": svc.Status, "cleanup_state": svc.CleanupState,
				"error": safeText(cleanupErr.Error(), maxStoredErrorLen), "escalation": true,
			})
		}
	}

	removedContainers := []string{}
	removedVolumes := []string{}
	removedNetworks := []string{}
	failures := 0
	remove := func(kind orphanRemovalKind, name string, fn func() error) {
		attempts, removeErr := removeWithRetry(fn)
		if removeErr != nil {
			failures++
			errs = append(errs, fmt.Errorf("remove orphan %s %q: %w", kind, name, removeErr))
			_ = m.appendEvent(ctx, "", "", "lab_orphan_removed", domain.EventActorSystem, "labservice", map[string]any{
				"engagement_id": engagementID, "kind": string(kind), "name": name,
				"removed": false, "attempts": attempts, "escalation": true,
				"error": safeText(removeErr.Error(), maxStoredErrorLen),
			})
			return
		}
		switch kind {
		case orphanContainer:
			removedContainers = append(removedContainers, name)
		case orphanVolume:
			removedVolumes = append(removedVolumes, name)
		case orphanNetwork:
			removedNetworks = append(removedNetworks, name)
		}
		_ = m.appendEvent(ctx, "", "", "lab_orphan_removed", domain.EventActorSystem, "labservice", map[string]any{
			"engagement_id": engagementID, "kind": string(kind), "name": name,
			"removed": true, "attempts": attempts,
		})
	}

	for _, id := range orphans.Containers {
		if keepContainers[id] || handledContainers[id] {
			continue
		}
		containerID := id
		remove(orphanContainer, id, func() error {
			return m.Runner.RemoveContainer(ctx, containerID, true)
		})
	}
	for _, name := range orphans.Volumes {
		if keepVolumes[name] || handledVolumes[name] {
			continue
		}
		volumeName := name
		remove(orphanVolume, name, func() error {
			return m.Runner.VolumeRemove(ctx, volumeName)
		})
	}
	for _, name := range orphans.Networks {
		if keepNetworks[name] || handledNetworks[name] {
			continue
		}
		networkName := name
		remove(orphanNetwork, name, func() error {
			return m.Runner.NetworkRemove(ctx, networkName)
		})
	}

	_ = m.appendEvent(ctx, "", "", "lab_service_reconcile", domain.EventActorSystem, "labservice", map[string]any{
		"engagement_id": engagementID,
		"orphan_counts": map[string]int{
			"containers": len(orphans.Containers),
			"networks":   len(orphans.Networks),
			"volumes":    len(orphans.Volumes),
		},
		"removed": map[string][]string{
			"containers": removedContainers,
			"networks":   removedNetworks,
			"volumes":    removedVolumes,
		},
		"missing_services": missingCount,
		"failures":         failures,
		"reconciled_at":    now.UTC().Format(time.RFC3339Nano),
	})
	if availErr := m.UpdateAvailability(ctx); availErr != nil {
		errs = append(errs, fmt.Errorf("update lab availability: %w", availErr))
	}
	return errors.Join(errs...)
}

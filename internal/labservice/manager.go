package labservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
	"pwnix/internal/store"
)

const (
	// DefaultMaxServicesPerEngagement bounds active lab services per
	// engagement when Manager.MaxServicesPerEngagement is not set.
	DefaultMaxServicesPerEngagement = 4

	cleanupAttempts          = 2
	cleanupOperationTimeout  = 30 * time.Second
	containerStopGracePeriod = 10 * time.Second
	creatingRecoveryMargin   = time.Minute
	maxStoredErrorLen        = 1024

	// Health polling bounds for a container whose HEALTHCHECK is still
	// starting. The overall wait is capped by the descriptor timeout (or an
	// earlier context deadline); the interval backs off from initial to max.
	healthPollInitial = 50 * time.Millisecond
	healthPollMax     = 500 * time.Millisecond
)

// ErrServiceUnavailable indicates a gate, policy, capability, runner or image
// prevents starting a lab service. No container or row is left behind.
type ErrServiceUnavailable struct {
	Reason string
}

func (e ErrServiceUnavailable) Error() string {
	reason := strings.TrimSpace(e.Reason)
	if reason == "" {
		reason = "service unavailable"
	}
	return "lab service unavailable: " + reason
}

// IsServiceUnavailable reports whether err contains ErrServiceUnavailable.
func IsServiceUnavailable(err error) bool {
	var target ErrServiceUnavailable
	return errors.As(err, &target)
}

// ErrActionDenied indicates an action is not allowlisted, lacks approval, or
// has input that fails strict schema validation.
type ErrActionDenied struct {
	Reason string
}

func (e ErrActionDenied) Error() string {
	reason := strings.TrimSpace(e.Reason)
	if reason == "" {
		reason = "action denied"
	}
	return "lab service action denied: " + reason
}

// ErrInvalidInput indicates malformed StartInput or action update input.
var ErrInvalidInput = errors.New("lab service invalid input")

// StartInput identifies an approved lab service start request.
type StartInput struct {
	EngagementID string
	RunID        string
	NodeID       string
	ServiceName  string
	ApprovalID   string
	ActorID      string
}

// ServiceStopper is the narrow U3 services.Manager delegate used for legacy
// M7 lab service teardown after adaptation.
type ServiceStopper interface {
	Stop(ctx context.Context, sessionID, reason string) error
}

// Manager owns Phase 3 lab service lifecycle, policy gates, persisted
// status/availability, cleanup retries and reconciliation.
type Manager struct {
	Store  *store.Store
	Runner labrunner.Runner
	// AuxRunners are additional runner instances whose availability rows are
	// persisted (for example the Wine and QEMU adapters) so rtd can render
	// runner availability without calling dind.
	AuxRunners               []labrunner.Runner
	Now                      func() time.Time
	MaxServicesPerEngagement int
	// Services is the U3 services manager delegate (interface avoids import
	// cycles). When set, mapped legacy services delegate stop operations to U1
	// sessions; legacy writes remain retired after adaptation.
	Services ServiceStopper

	// stopMu serializes StopService cleanup on this manager so a queued stop
	// job, maintenance recovery and reconcile cannot double-remove resources
	// for the same row concurrently.
	stopMu sync.Mutex
}

func (m *Manager) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) requireDeps() error {
	if m == nil || m.Store == nil {
		return errors.New("labservice: store is not configured")
	}
	if m.Runner == nil {
		return ErrServiceUnavailable{Reason: "lab runner is not configured"}
	}
	return nil
}

func (m *Manager) maxServices() int {
	if m.MaxServicesPerEngagement > 0 {
		return m.MaxServicesPerEngagement
	}
	return DefaultMaxServicesPerEngagement
}

func safeText(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > max {
		out = out[:max]
	}
	if out == "" {
		out = "unknown"
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func isActiveStatus(status domain.LabServiceStatus) bool {
	switch status {
	case domain.LabServiceStatusCreating, domain.LabServiceStatusRunning, domain.LabServiceStatusStopping:
		return true
	}
	return false
}

func resourceBase(engagementID, serviceName, serviceID string) string {
	id := strings.ReplaceAll(serviceID, "-", "")
	if len(id) > 8 {
		id = id[:8]
	}
	if id == "" {
		id = "svc"
	}
	return "pwnix-lab-" + sanitizePart(engagementID, 20) + "-" + sanitizePart(serviceName, 20) + "-" + id
}

func sanitizePart(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		out = "lab"
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// ServiceResourceNames returns the deterministic networks and volumes created
// for a service descriptor/network profile.
func ServiceResourceNames(engagementID, serviceName, serviceID, networkProfile string) (networks []string, volumes []string) {
	base := resourceBase(engagementID, serviceName, serviceID)
	switch networkProfile {
	case NetworkProfileIsolated:
		networks = []string{base + "-net"}
	case NetworkProfileIsolatedL2:
		networks = []string{base + "-l2"}
	case NetworkProfileMulti:
		networks = []string{base + "-seg0", base + "-seg1"}
	default:
		networks = []string{base + "-net"}
	}
	return networks, []string{base + "-work"}
}

type resourceList struct {
	Networks []string `json:"networks"`
	Volumes  []string `json:"volumes"`
}

func marshalResourceMetadata(res resourceList) (json.RawMessage, error) {
	b, err := json.Marshal(map[string]any{"networks": res.Networks, "volumes": res.Volumes})
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateMetadataJSON(b); err != nil {
		return nil, err
	}
	return b, nil
}

func resourcesForService(svc domain.LabService) resourceList {
	var meta struct {
		Networks []string `json:"networks"`
		Volumes  []string `json:"volumes"`
	}
	if len(bytes.TrimSpace(svc.MetadataJSON)) > 0 && json.Unmarshal(svc.MetadataJSON, &meta) == nil {
		if len(meta.Networks) > 0 || len(meta.Volumes) > 0 {
			return resourceList{Networks: meta.Networks, Volumes: meta.Volumes}
		}
	}
	if d, ok := LookupDescriptor(svc.ServiceName); ok {
		networks, volumes := ServiceResourceNames(svc.EngagementID, svc.ServiceName, svc.ID, d.NetworkProfile)
		return resourceList{Networks: networks, Volumes: volumes}
	}
	var networks []string
	if svc.NetworkName != "" {
		networks = []string{svc.NetworkName}
	}
	return resourceList{Networks: networks}
}

func descriptorLimitsJSON(limits ResourceLimits) (json.RawMessage, error) {
	ttlSeconds := int64(limits.TTL / time.Second)
	timeoutSeconds := int64(limits.Timeout / time.Second)
	if limits.TTL%time.Second != 0 || limits.Timeout%time.Second != 0 {
		return nil, errors.New("labservice: limits must be whole seconds")
	}
	raw, err := json.Marshal(map[string]any{
		"memory_bytes":    limits.MemoryBytes,
		"nano_cpus":       limits.NanoCPUs,
		"pids_limit":      limits.PidsLimit,
		"ttl_seconds":     ttlSeconds,
		"timeout_seconds": timeoutSeconds,
	})
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateLimitsJSON(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func toRunnerLimits(limits ResourceLimits) labrunner.ResourceLimits {
	return labrunner.ResourceLimits{
		MemoryBytes: limits.MemoryBytes,
		NanoCPUs:    limits.NanoCPUs,
		PidsLimit:   limits.PidsLimit,
		TTL:         limits.TTL,
		Timeout:     limits.Timeout,
	}
}

func (m *Manager) appendEvent(ctx context.Context, runID, nodeID, kind, actorType, actorID string, payload any) error {
	if m == nil || m.Store == nil {
		return errors.New("labservice: store is not configured")
	}
	payloadJSON := "{}"
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("labservice: encode event %s payload: %w", kind, err)
		}
		payloadJSON = string(b)
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		v := runID
		runPtr = &v
	}
	_, err := m.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          m.now(),
		Kind:        kind,
		ActorType:   actorType,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: payloadJSON,
	})
	return err
}

// waitContainerHealthy polls InspectContainer until the container is healthy.
// A HEALTHCHECK in "starting" is pending, not a failure. It fails fast when
// the container is not running or reports unhealthy, and gives up once timeout
// (or an earlier context deadline) elapses.
func (m *Manager) waitContainerHealthy(ctx context.Context, containerID string, timeout time.Duration) (labrunner.ContainerInfo, error) {
	if timeout <= 0 {
		timeout = labrunner.DefaultTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 && remaining < timeout {
			timeout = remaining
		}
	}
	deadline := time.Now().Add(timeout)
	interval := healthPollInitial
	var last labrunner.ContainerInfo
	for {
		info, err := m.Runner.InspectContainer(ctx, containerID)
		if err != nil {
			return labrunner.ContainerInfo{}, err
		}
		last = info
		if !info.Running {
			return info, errors.New("lab container is not running after start")
		}
		switch info.Health {
		case "unhealthy":
			return info, fmt.Errorf("lab container is unhealthy after start: %s", safeText(info.Health, 128))
		case "starting":
			// Healthcheck still pending; keep polling.
		case "", "none":
			// No healthcheck configured: running is the only contract.
			return info, nil
		default:
			if info.Healthy {
				return info, nil
			}
		}
		if !time.Now().Before(deadline) {
			return last, fmt.Errorf("lab container health check timed out after %s (last health %q)", timeout, safeText(last.Health, 128))
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return last, ctx.Err()
		case <-timer.C:
		}
		if interval < healthPollMax {
			interval *= 2
			if interval > healthPollMax {
				interval = healthPollMax
			}
		}
	}
}

// StartService enforces all default-deny gates and starts one lab service.
// Any failure after row creation marks the row failed and cleans up all
// resources with one retry; cleanup failure is escalated and never reported
// as cleaned.
func (m *Manager) StartService(ctx context.Context, input StartInput) (*domain.LabService, error) {
	if err := m.requireDeps(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.EngagementID) == "" || strings.TrimSpace(input.ServiceName) == "" {
		return nil, fmt.Errorf("%w: engagement_id and service_name are required", ErrInvalidInput)
	}
	if strings.TrimSpace(input.ApprovalID) == "" {
		return nil, fmt.Errorf("%w: approval_id is required", ErrInvalidInput)
	}
	descriptor, ok := LookupDescriptor(input.ServiceName)
	if !ok {
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("unknown lab service %q", input.ServiceName)}
	}
	// One service per approval: replaying or reclaiming an approved start job
	// returns the already-bound service idempotently without new side effects,
	// while reusing an approval for a different engagement/run/service fails
	// closed.
	if existing, err := m.Store.GetLabServiceByApproval(ctx, input.ApprovalID); err == nil {
		if existing.EngagementID != input.EngagementID || existing.RunID != input.RunID || existing.ServiceName != descriptor.Name {
			return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("approval_id %q is already bound to another lab service", input.ApprovalID)}
		}
		return existing, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("load lab service by approval: %w", err)
	}
	if !descriptor.LabOnly || descriptor.ProductionAllowable {
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("service %q is not lab-only", descriptor.Name)}
	}
	if reason := strings.TrimSpace(descriptor.UnavailableReason); reason != "" {
		return nil, ErrServiceUnavailable{Reason: safeText(reason, 1024)}
	}
	settings, err := m.Store.GetLabSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("load lab settings: %w", err)
	}
	if !containsString(settings.AllowedLabProfiles, string(descriptor.LabProfile)) {
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("lab profile %q is not allowed by global lab settings", descriptor.LabProfile)}
	}
	if !containsString(settings.EnabledServices, descriptor.Name) {
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("lab service %q is not enabled by global lab settings", descriptor.Name)}
	}
	policy, err := m.Store.GetEngagementPolicy(ctx, input.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("load engagement policy: %w", err)
	}
	if !policy.Phase3Enabled {
		return nil, ErrServiceUnavailable{Reason: "phase3 is not enabled for this engagement"}
	}
	if !containsString(policy.LabProfiles, string(descriptor.LabProfile)) {
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("lab profile %q is not enabled for this engagement", descriptor.LabProfile)}
	}
	if descriptor.LabOnly && len(policy.LabProfiles) == 0 {
		return nil, ErrServiceUnavailable{Reason: "lab-only service requires an enabled engagement lab profile"}
	}
	if descriptor.RequiresPrivilegedNetwork {
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("%s requires a privileged network/TUN; baseline lab runner is unavailable", descriptor.Name)}
	}
	if len(descriptor.Capabilities) > 0 {
		if err := ValidateCapabilitiesAllowlist(descriptor.Capabilities); err != nil {
			return nil, ErrServiceUnavailable{Reason: err.Error()}
		}
		supporter, ok := m.Runner.(labrunner.CapabilitySupporter)
		if !ok {
			return nil, ErrServiceUnavailable{Reason: "runner does not support lab capabilities"}
		}
		if err := supporter.SupportsCapabilities(descriptor.Capabilities); err != nil {
			return nil, ErrServiceUnavailable{Reason: err.Error()}
		}
	}
	active, err := m.Store.ListLabServicesByEngagement(ctx, input.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("list active lab services: %w", err)
	}
	activeCount := 0
	serviceActiveCount := 0
	for _, svc := range active {
		if !isActiveStatus(svc.Status) {
			continue
		}
		activeCount++
		if svc.ServiceName == descriptor.Name {
			serviceActiveCount++
		}
	}
	if activeCount >= m.maxServices() {
		return nil, ErrServiceUnavailable{Reason: "max lab services per engagement reached"}
	}
	if serviceActiveCount >= descriptor.MaxInstancesPerEngagement {
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("max instances for service %q reached", descriptor.Name)}
	}
	avail, err := m.Runner.Available(ctx)
	if err != nil {
		return nil, ErrServiceUnavailable{Reason: "lab runner availability check failed: " + safeText(err.Error(), 512)}
	}
	if !avail.Available {
		reason := safeText(avail.Reason, 512)
		if reason == "unknown" {
			reason = "lab runner unavailable"
		}
		return nil, ErrServiceUnavailable{Reason: reason}
	}
	imgStatus, err := m.Runner.EnsureImage(ctx, descriptor.Image)
	if err != nil {
		reason := safeText(err.Error(), 512)
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("image %q unavailable: %s", descriptor.Image, reason)}
	}
	if !imgStatus.Available {
		reason := safeText(imgStatus.Reason, 512)
		if reason == "unknown" {
			reason = "image unavailable"
		}
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("image %q unavailable: %s", descriptor.Image, reason)}
	}

	now := m.now()
	limitsJSON, err := descriptorLimitsJSON(descriptor.ResourceLimits)
	if err != nil {
		return nil, err
	}
	cleanupSpec := descriptor.CleanupSpec
	if len(bytes.TrimSpace(cleanupSpec)) == 0 {
		cleanupSpec = json.RawMessage(defaultCleanupSpecJSON)
	}
	if err := domain.ValidateCleanupSpecJSON(cleanupSpec); err != nil {
		return nil, err
	}
	serviceID := uuid.NewString()
	networks, volumes := ServiceResourceNames(input.EngagementID, descriptor.Name, serviceID, descriptor.NetworkProfile)
	metaJSON, err := marshalResourceMetadata(resourceList{Networks: networks, Volumes: volumes})
	if err != nil {
		return nil, err
	}
	row := &domain.LabService{
		ID:              serviceID,
		EngagementID:    input.EngagementID,
		RunID:           input.RunID,
		NodeID:          input.NodeID,
		ServiceName:     descriptor.Name,
		ImageRef:        descriptor.Image,
		Status:          domain.LabServiceStatusCreating,
		Health:          domain.LabServiceHealthUnknown,
		CleanupState:    domain.LabServiceCleanupStateNone,
		LabProfile:      descriptor.LabProfile,
		ApprovalID:      input.ApprovalID,
		LimitsJSON:      limitsJSON,
		CleanupSpecJSON: cleanupSpec,
		MetadataJSON:    metaJSON,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	persisted, created, err := m.Store.CreateLabServiceOnce(ctx, *row)
	if err != nil {
		return nil, fmt.Errorf("create lab service row: %w", err)
	}
	if !created {
		if persisted.EngagementID == input.EngagementID && persisted.RunID == input.RunID && persisted.ServiceName == descriptor.Name {
			return persisted, nil
		}
		return nil, ErrServiceUnavailable{Reason: fmt.Sprintf("approval_id %q is already bound to another lab service", input.ApprovalID)}
	}

	res := resourceList{Networks: networks, Volumes: volumes}
	actorID := input.ActorID
	if strings.TrimSpace(actorID) == "" {
		actorID = "operator"
	}
	actorType := domain.EventActorOperator

	fail := func(cause error) (*domain.LabService, error) {
		cleanupErr, _ := m.cleanupWithRetry(ctx, row, res)
		statusCleanup := domain.LabServiceCleanupStateDone
		if cleanupErr != nil {
			statusCleanup = domain.LabServiceCleanupStateFailed
		}
		row.Status = domain.LabServiceStatusFailed
		row.CleanupState = statusCleanup
		row.LastError = safeText(cause.Error(), maxStoredErrorLen)
		row.UpdatedAt = m.now()
		row.StoppedAt = m.now()
		row.Health = domain.LabServiceHealthUnknown
		// Bookkeeping failures must not hide the start/cleanup cause, but they
		// are never silently dropped either: an unwritable escalation event is
		// reported in the joined error.
		var bookkeepingErrs []error
		if err := m.Store.UpdateLabService(ctx, *row); err != nil {
			bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("persist failed lab service state: %w", err))
		}
		if err := m.appendEvent(ctx, row.RunID, row.NodeID, "lab_service_failed", actorType, actorID, map[string]any{
			"service_id": row.ID, "engagement_id": row.EngagementID, "service_name": row.ServiceName,
			"image_ref": row.ImageRef, "lab_profile": row.LabProfile, "status": row.Status,
			"cleanup_state": row.CleanupState, "error": row.LastError,
		}); err != nil {
			bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("record lab_service_failed event: %w", err))
		}
		if cleanupErr != nil {
			if err := m.appendEvent(ctx, row.RunID, row.NodeID, "lab_service_cleanup_failed", actorType, actorID, map[string]any{
				"service_id": row.ID, "engagement_id": row.EngagementID, "service_name": row.ServiceName,
				"status": row.Status, "cleanup_state": row.CleanupState,
				"error": safeText(cleanupErr.Error(), maxStoredErrorLen), "escalation": true,
			}); err != nil {
				bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("record lab_service_cleanup_failed escalation: %w", err))
			}
		}
		if err := m.UpdateAvailability(ctx); err != nil {
			bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("update lab availability: %w", err))
		}
		causeErr := fmt.Errorf("start lab service %q: %w", descriptor.Name, cause)
		if cleanupErr != nil {
			causeErr = errors.Join(causeErr, fmt.Errorf("lab service cleanup failed: %w", cleanupErr))
		}
		return row, errors.Join(append([]error{causeErr}, bookkeepingErrs...)...)
	}

	serviceLabels := map[string]string{
		"rt.m7.service_id": serviceID,
		"rt.m7.service":    descriptor.Name,
	}
	attachments := make([]labrunner.NetworkAttachment, 0, len(networks))
	for i, netName := range networks {
		profile := labrunner.NetworkProfileIsolated
		if descriptor.NetworkProfile == NetworkProfileIsolatedL2 && i == 0 {
			profile = labrunner.NetworkProfileIsolatedL2
		}
		if _, err := m.Runner.NetworkEnsure(ctx, labrunner.NetworkSpec{
			Name: netName, EngagementID: input.EngagementID, Profile: profile, Labels: serviceLabels,
		}); err != nil {
			return fail(fmt.Errorf("ensure lab network %q: %w", netName, err))
		}
		attachments = append(attachments, labrunner.NetworkAttachment{Name: netName, Profile: profile, Internal: true})
	}
	volumeSpecs := make([]labrunner.VolumeSpec, 0, len(volumes))
	for _, volName := range volumes {
		if _, err := m.Runner.VolumeEnsure(ctx, labrunner.VolumeSpec{
			Name: volName, EngagementID: input.EngagementID, Labels: serviceLabels,
		}); err != nil {
			return fail(fmt.Errorf("ensure lab volume %q: %w", volName, err))
		}
		volumeSpecs = append(volumeSpecs, labrunner.VolumeSpec{Name: volName, EngagementID: input.EngagementID, Labels: serviceLabels})
	}
	containerSpec := labrunner.ContainerSpec{
		EngagementID:   input.EngagementID,
		ServiceID:      serviceID,
		RunID:          input.RunID,
		NodeID:         input.NodeID,
		ServiceName:    descriptor.Name,
		Image:          descriptor.Image,
		Networks:       attachments,
		Volumes:        volumeSpecs,
		Labels:         serviceLabels,
		Limits:         toRunnerLimits(descriptor.ResourceLimits),
		ReadOnlyRootfs: true,
		Tmpfs:          labrunner.DefaultTmpfs(),
		Capabilities:   append([]string(nil), descriptor.Capabilities...),
	}
	containerID, err := m.Runner.CreateContainer(ctx, containerSpec)
	if err != nil {
		return fail(fmt.Errorf("create lab container: %w", err))
	}
	row.ContainerID = containerID
	row.NetworkName = networks[0]
	row.UpdatedAt = m.now()
	if err := m.Store.UpdateLabService(ctx, *row); err != nil {
		row.ContainerID = containerID
		return fail(fmt.Errorf("persist container id: %w", err))
	}
	if err := m.Runner.StartContainer(ctx, containerID); err != nil {
		return fail(fmt.Errorf("start lab container: %w", err))
	}
	if _, err := m.waitContainerHealthy(ctx, containerID, descriptor.ResourceLimits.Timeout); err != nil {
		return fail(fmt.Errorf("wait for lab container health: %w", err))
	}
	now = m.now()
	expiresAt := now.Add(descriptor.ResourceLimits.TTL)
	if err := m.Store.UpdateLabServiceRunningIfCreating(ctx, row.ID, now, expiresAt); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// A concurrent stop or reconcile won while the container was
			// starting. Never resurrect the row as running; honor the winner
			// and make sure the resources are cleaned up.
			stopErr := m.StopService(ctx, input.EngagementID, row.ID, "concurrent_stop")
			conflictErr := fmt.Errorf("start lab service %q: concurrent stop won: %w", descriptor.Name, err)
			if stopErr != nil {
				return row, errors.Join(conflictErr, stopErr)
			}
			return row, conflictErr
		}
		return fail(fmt.Errorf("persist running state: %w", err))
	}
	row.Status = domain.LabServiceStatusRunning
	row.Health = domain.LabServiceHealthHealthy
	row.CleanupState = domain.LabServiceCleanupStateNone
	row.LastError = ""
	row.ExpiresAt = expiresAt
	row.UpdatedAt = now
	_ = m.appendEvent(ctx, row.RunID, row.NodeID, "lab_service_started", actorType, actorID, map[string]any{
		"service_id": row.ID, "engagement_id": row.EngagementID, "service_name": row.ServiceName,
		"image_ref": row.ImageRef, "lab_profile": row.LabProfile, "container_id": row.ContainerID,
		"network_name": row.NetworkName, "status": row.Status, "health": row.Health,
		"expires_at": row.ExpiresAt.UTC().Format(time.RFC3339Nano), "approval_id": row.ApprovalID,
	})
	_ = m.UpdateAvailability(ctx)
	return row, nil
}

// cleanupResources removes container, volumes and all networks. It returns
// the joined errors from failed removals.
func (m *Manager) cleanupResources(ctx context.Context, svc *domain.LabService, res resourceList) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupOperationTimeout)
	defer cancel()
	var errs []error
	if svc.ContainerID != "" {
		if err := m.Runner.StopContainer(cleanupCtx, svc.ContainerID, containerStopGracePeriod); err != nil {
			errs = append(errs, fmt.Errorf("stop container: %w", err))
		}
		if err := m.Runner.RemoveContainer(cleanupCtx, svc.ContainerID, true); err != nil {
			errs = append(errs, fmt.Errorf("remove container: %w", err))
		}
	}
	for _, vol := range res.Volumes {
		if err := m.Runner.VolumeRemove(cleanupCtx, vol); err != nil {
			errs = append(errs, fmt.Errorf("remove volume %q: %w", vol, err))
		}
	}
	for _, net := range res.Networks {
		if err := m.Runner.NetworkRemove(cleanupCtx, net); err != nil {
			errs = append(errs, fmt.Errorf("remove network %q: %w", net, err))
		}
	}
	return errors.Join(errs...)
}

// cleanupWithRetry attempts cleanup and retries once on failure.
func (m *Manager) cleanupWithRetry(ctx context.Context, svc *domain.LabService, res resourceList) (error, int) {
	var lastErr error
	for attempt := 1; attempt <= cleanupAttempts; attempt++ {
		if err := m.cleanupResources(ctx, svc, res); err == nil {
			return nil, attempt
		} else {
			lastErr = err
		}
	}
	return lastErr, cleanupAttempts
}

// StopService stops and removes a lab service idempotently. Cleanup is
// retried once; if it still fails the row is marked failed with
// cleanup_state='failed' and a lab_service_cleanup_failed escalation event is
// emitted. Only verified cleanup marks the service cleaned.
func (m *Manager) StopService(ctx context.Context, engagementID, serviceID, reason string) error {
	if err := m.requireDeps(); err != nil {
		return err
	}
	if strings.TrimSpace(engagementID) == "" || strings.TrimSpace(serviceID) == "" {
		return fmt.Errorf("%w: engagement_id and service_id are required", ErrInvalidInput)
	}
	m.stopMu.Lock()
	defer m.stopMu.Unlock()
	svc, err := m.Store.GetLabService(ctx, serviceID)
	if err != nil {
		return err
	}
	if svc.EngagementID != engagementID {
		return fmt.Errorf("%w: lab service not found in engagement", store.ErrNotFound)
	}
	if m.Services != nil {
		if mig, merr := m.Store.GetLabServiceMigration(ctx, svc.ID); merr == nil && strings.TrimSpace(mig.SessionID) != "" {
			return m.Services.Stop(ctx, mig.SessionID, "legacy_labservice_stop")
		}
	}
	alreadyDone := func(s *domain.LabService) bool {
		return (s.Status == domain.LabServiceStatusStopped || s.Status == domain.LabServiceStatusCleaned ||
			(s.Status == domain.LabServiceStatusFailed && s.CleanupState != domain.LabServiceCleanupStateFailed && s.CleanupState != domain.LabServiceCleanupStateRequested)) &&
			s.CleanupState == domain.LabServiceCleanupStateDone
	}
	if alreadyDone(svc) {
		return nil
	}
	if svc.Status == domain.LabServiceStatusCreating || svc.Status == domain.LabServiceStatusRunning {
		err := m.Store.RequestLabServiceStop(ctx, svc.ID, m.now())
		if err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
		reloaded, loadErr := m.Store.GetLabService(ctx, svc.ID)
		if loadErr != nil {
			return loadErr
		}
		svc = reloaded
		if alreadyDone(svc) {
			return nil
		}
		if svc.Status != domain.LabServiceStatusStopping && svc.Status != domain.LabServiceStatusFailed {
			// A concurrent stop completed cleanup.
			if svc.CleanupState == domain.LabServiceCleanupStateDone {
				return nil
			}
		}
	}
	res := resourcesForService(*svc)
	cleanupErr, _ := m.cleanupWithRetry(ctx, svc, res)
	now := m.now()
	reasonText := safeText(reason, 256)
	if reasonText == "unknown" {
		reasonText = "stop_requested"
	}
	if cleanupErr != nil {
		svc.Status = domain.LabServiceStatusFailed
		svc.CleanupState = domain.LabServiceCleanupStateFailed
		svc.Health = domain.LabServiceHealthUnknown
		svc.LastError = safeText(cleanupErr.Error(), maxStoredErrorLen)
		svc.UpdatedAt = now
		svc.StoppedAt = now
		var bookkeepingErrs []error
		if err := m.Store.UpdateLabService(ctx, *svc); err != nil {
			bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("persist failed lab service %q: %w", svc.ID, err))
		}
		if err := m.appendEvent(ctx, svc.RunID, svc.NodeID, "lab_service_cleanup_failed", domain.EventActorSystem, "labservice", map[string]any{
			"service_id": svc.ID, "engagement_id": svc.EngagementID, "run_id": svc.RunID,
			"service_name": svc.ServiceName, "container_id": svc.ContainerID,
			"status": svc.Status, "cleanup_state": svc.CleanupState,
			"reason": reasonText, "error": svc.LastError, "escalation": true,
		}); err != nil {
			bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("record lab_service_cleanup_failed escalation for %q: %w", svc.ID, err))
		}
		if err := m.UpdateAvailability(ctx); err != nil {
			bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("update lab availability: %w", err))
		}
		return errors.Join(append([]error{fmt.Errorf("cleanup lab service %q failed: %w", svc.ID, cleanupErr)}, bookkeepingErrs...)...)
	}
	svc.Status = domain.LabServiceStatusCleaned
	svc.CleanupState = domain.LabServiceCleanupStateDone
	svc.Health = domain.LabServiceHealthUnknown
	svc.LastError = ""
	svc.StoppedAt = now
	svc.UpdatedAt = now
	if err := m.Store.UpdateLabService(ctx, *svc); err != nil {
		return fmt.Errorf("persist cleaned lab service %q: %w", svc.ID, err)
	}
	payload := map[string]any{
		"service_id": svc.ID, "engagement_id": svc.EngagementID, "run_id": svc.RunID,
		"service_name": svc.ServiceName, "container_id": svc.ContainerID,
		"status": svc.Status, "cleanup_state": svc.CleanupState,
		"reason": reasonText, "attestation": true,
	}
	var bookkeepingErrs []error
	if err := m.appendEvent(ctx, svc.RunID, svc.NodeID, "lab_service_stopped", domain.EventActorSystem, "labservice", payload); err != nil {
		bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("record lab_service_stopped event for %q: %w", svc.ID, err))
	}
	cleanupPayload := map[string]any{
		"service_id": svc.ID, "engagement_id": svc.EngagementID, "run_id": svc.RunID,
		"service_name": svc.ServiceName, "status": svc.Status, "cleanup_state": svc.CleanupState,
		"reason": reasonText, "attestation": true,
		"networks": res.Networks, "volumes": res.Volumes, "container_removed": svc.ContainerID != "",
	}
	if err := m.appendEvent(ctx, svc.RunID, svc.NodeID, "lab_service_cleanup", domain.EventActorSystem, "labservice", cleanupPayload); err != nil {
		bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("record lab_service_cleanup event for %q: %w", svc.ID, err))
	}
	if err := m.UpdateAvailability(ctx); err != nil {
		bookkeepingErrs = append(bookkeepingErrs, fmt.Errorf("update lab availability: %w", err))
	}
	return errors.Join(bookkeepingErrs...)
}

// RequestStop atomically transitions an active service to stopping with
// cleanup_state='requested' and records an event. Terminal/stopping services
// are an idempotent no-op.
func (m *Manager) RequestStop(ctx context.Context, engagementID, serviceID, actorID string) error {
	if m == nil || m.Store == nil {
		return errors.New("labservice: store is not configured")
	}
	if strings.TrimSpace(engagementID) == "" || strings.TrimSpace(serviceID) == "" {
		return fmt.Errorf("%w: engagement_id and service_id are required", ErrInvalidInput)
	}
	svc, err := m.Store.GetLabService(ctx, serviceID)
	if err != nil {
		return err
	}
	if svc.EngagementID != engagementID {
		return fmt.Errorf("%w: lab service not found in engagement", store.ErrNotFound)
	}
	if svc.Status != domain.LabServiceStatusCreating && svc.Status != domain.LabServiceStatusRunning {
		return nil
	}
	err = m.Store.RequestLabServiceStop(ctx, svc.ID, m.now())
	if errors.Is(err, store.ErrConflict) {
		reloaded, loadErr := m.Store.GetLabService(ctx, svc.ID)
		if loadErr != nil {
			return loadErr
		}
		if reloaded.Status == domain.LabServiceStatusStopping {
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	actor := strings.TrimSpace(actorID)
	if actor == "" {
		actor = "operator"
	}
	_ = m.appendEvent(ctx, svc.RunID, svc.NodeID, "lab_service_stop_requested", domain.EventActorOperator, actor, map[string]any{
		"service_id": svc.ID, "engagement_id": svc.EngagementID, "service_name": svc.ServiceName,
		"status": domain.LabServiceStatusStopping, "cleanup_state": domain.LabServiceCleanupStateRequested,
	})
	return nil
}

// Status returns one service if it belongs to the engagement.
func (m *Manager) Status(ctx context.Context, engagementID, serviceID string) (*domain.LabService, error) {
	if m == nil || m.Store == nil {
		return nil, errors.New("labservice: store is not configured")
	}
	svc, err := m.Store.GetLabService(ctx, serviceID)
	if err != nil {
		return nil, err
	}
	if svc.EngagementID != engagementID {
		return nil, fmt.Errorf("%w: lab service not found in engagement", store.ErrNotFound)
	}
	return svc, nil
}

// ListByEngagement lists all services for an engagement.
func (m *Manager) ListByEngagement(ctx context.Context, engagementID string) ([]domain.LabService, error) {
	if m == nil || m.Store == nil {
		return nil, errors.New("labservice: store is not configured")
	}
	return m.Store.ListLabServicesByEngagement(ctx, engagementID)
}

// ListByRun lists all services for a run.
func (m *Manager) ListByRun(ctx context.Context, runID string) ([]domain.LabService, error) {
	if m == nil || m.Store == nil {
		return nil, errors.New("labservice: store is not configured")
	}
	return m.Store.ListLabServicesByRun(ctx, runID)
}

// RecordAction records one approvable allowlisted service action with strict
// schema validation. Unknown actions and unapproved requests are denied.
func (m *Manager) RecordAction(ctx context.Context, action domain.LabServiceAction) (*domain.LabServiceAction, error) {
	if m == nil || m.Store == nil {
		return nil, errors.New("labservice: store is not configured")
	}
	if strings.TrimSpace(action.ServiceID) == "" || strings.TrimSpace(action.EngagementID) == "" || strings.TrimSpace(action.Action) == "" {
		return nil, fmt.Errorf("%w: service_id, engagement_id and action are required", ErrInvalidInput)
	}
	svc, err := m.Store.GetLabService(ctx, action.ServiceID)
	if err != nil {
		return nil, err
	}
	if svc.EngagementID != action.EngagementID {
		return nil, fmt.Errorf("%w: lab service not found in engagement", store.ErrNotFound)
	}
	if svc.Status != domain.LabServiceStatusRunning {
		return nil, ErrActionDenied{Reason: fmt.Sprintf("service %q is not running (status %q)", svc.ID, svc.Status)}
	}
	descriptor, ok := LookupDescriptor(svc.ServiceName)
	if !ok {
		return nil, ErrActionDenied{Reason: "service descriptor not found"}
	}
	spec, ok := descriptor.LookupAction(action.Action)
	if !ok {
		return nil, ErrActionDenied{Reason: fmt.Sprintf("action %q is not allowlisted for service %q", action.Action, descriptor.Name)}
	}
	if len(bytes.TrimSpace(action.InputJSON)) == 0 {
		action.InputJSON = json.RawMessage(`{}`)
	}
	if err := domain.ValidateActionInputJSON(spec.InputSchema, action.InputJSON); err != nil {
		return nil, ErrActionDenied{Reason: "action input rejected: " + safeText(err.Error(), 256)}
	}
	if spec.RequiresApproval && strings.TrimSpace(action.ApprovalID) == "" {
		return nil, ErrActionDenied{Reason: "action requires approval"}
	}
	if action.ID == "" {
		action.ID = uuid.NewString()
	}
	if action.RunID == "" {
		action.RunID = svc.RunID
	}
	if action.NodeID == "" {
		action.NodeID = svc.NodeID
	}
	// Creation is always pending: terminal statuses are reachable only through
	// UpdateAction after execution, so a caller-supplied terminal status must
	// not skip the run.
	if action.Status != "" && !action.Status.Valid() {
		return nil, fmt.Errorf("%w: invalid action status %q", ErrInvalidInput, action.Status)
	}
	action.Status = domain.LabServiceActionStatusPending
	action.InputJSON = append(json.RawMessage(nil), action.InputJSON...)
	action.CreatedAt = m.now()
	action.EndedAt = time.Time{}
	if err := m.Store.CreateLabServiceAction(ctx, action, spec.InputSchema); err != nil {
		return nil, err
	}
	_ = m.appendEvent(ctx, action.RunID, action.NodeID, "lab_service_action", domain.EventActorOperator, "labservice", map[string]any{
		"service_id": action.ServiceID, "engagement_id": action.EngagementID, "action": action.Action,
		"action_id": action.ID, "status": action.Status, "approval_id": action.ApprovalID,
	})
	out := action
	return &out, nil
}

// UpdateAction validates and persists an action state transition.
func (m *Manager) UpdateAction(ctx context.Context, action domain.LabServiceAction) (*domain.LabServiceAction, error) {
	if m == nil || m.Store == nil {
		return nil, errors.New("labservice: store is not configured")
	}
	if strings.TrimSpace(action.ID) == "" || strings.TrimSpace(action.ServiceID) == "" || strings.TrimSpace(action.EngagementID) == "" {
		return nil, fmt.Errorf("%w: action id, service_id and engagement_id are required", ErrInvalidInput)
	}
	svc, err := m.Store.GetLabService(ctx, action.ServiceID)
	if err != nil {
		return nil, err
	}
	if svc.EngagementID != action.EngagementID {
		return nil, fmt.Errorf("%w: lab service not found in engagement", store.ErrNotFound)
	}
	// Prove the action belongs to this service before trusting any of its
	// fields; the store update repeats the ownership predicate.
	storedActions, err := m.Store.ListLabServiceActions(ctx, action.ServiceID)
	if err != nil {
		return nil, err
	}
	var stored *domain.LabServiceAction
	for i := range storedActions {
		if storedActions[i].ID == action.ID {
			stored = &storedActions[i]
			break
		}
	}
	if stored == nil {
		return nil, ErrActionDenied{Reason: fmt.Sprintf("action %q does not belong to service %q", action.ID, action.ServiceID)}
	}
	action.Action = stored.Action
	action.RunID = stored.RunID
	action.NodeID = stored.NodeID
	descriptor, ok := LookupDescriptor(svc.ServiceName)
	if !ok {
		return nil, ErrActionDenied{Reason: "service descriptor not found"}
	}
	spec, ok := descriptor.LookupAction(action.Action)
	if !ok {
		return nil, ErrActionDenied{Reason: fmt.Sprintf("action %q is not allowlisted", action.Action)}
	}
	if len(bytes.TrimSpace(action.InputJSON)) == 0 {
		action.InputJSON = json.RawMessage(`{}`)
	}
	if err := domain.ValidateActionInputJSON(spec.InputSchema, action.InputJSON); err != nil {
		return nil, ErrActionDenied{Reason: "action input rejected: " + safeText(err.Error(), 256)}
	}
	if !action.Status.Valid() {
		return nil, fmt.Errorf("%w: invalid action status %q", ErrInvalidInput, action.Status)
	}
	now := m.now()
	if (action.Status == domain.LabServiceActionStatusDone ||
		action.Status == domain.LabServiceActionStatusFailed ||
		action.Status == domain.LabServiceActionStatusDenied) && action.EndedAt.IsZero() {
		action.EndedAt = now
	}
	if action.Error != "" {
		action.Error = safeText(action.Error, maxStoredErrorLen)
	}
	if err := m.Store.UpdateLabServiceAction(ctx, action); err != nil {
		return nil, err
	}
	_ = m.appendEvent(ctx, action.RunID, action.NodeID, "lab_service_action", domain.EventActorOperator, "labservice", map[string]any{
		"service_id": action.ServiceID, "engagement_id": action.EngagementID, "action": action.Action,
		"action_id": action.ID, "status": action.Status, "approval_id": action.ApprovalID,
	})
	out := action
	return &out, nil
}

// CleanupForRun stops all active/cleanup-pending services for a run.
func (m *Manager) CleanupForRun(ctx context.Context, runID string) error {
	if m == nil || m.Store == nil {
		return errors.New("labservice: store is not configured")
	}
	if strings.TrimSpace(runID) == "" {
		return fmt.Errorf("%w: run_id is required", ErrInvalidInput)
	}
	services, err := m.Store.ListLabServicesByRun(ctx, runID)
	if err != nil {
		return err
	}
	var errs []error
	for _, svc := range services {
		if !isActiveStatus(svc.Status) && !(svc.Status == domain.LabServiceStatusFailed &&
			svc.CleanupState == domain.LabServiceCleanupStateRequested) {
			continue
		}
		if err := m.StopService(ctx, svc.EngagementID, svc.ID, "run_cleanup"); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// zeroExpiryIsStale reports whether an active row with no expiry is older
// than its start timeout plus a safety margin. Creating rows normally carry a
// zero expiry while StartService provisions them, so cleanup must not race a
// legitimate in-flight start; truly stuck zero-expiry rows are still reaped.
func zeroExpiryIsStale(svc domain.LabService, now time.Time) bool {
	if svc.UpdatedAt.IsZero() {
		return true
	}
	grace := creatingRecoveryMargin
	if d, ok := LookupDescriptor(svc.ServiceName); ok && d.ResourceLimits.Timeout > 0 {
		grace += d.ResourceLimits.Timeout
	}
	return !now.Before(svc.UpdatedAt.Add(grace))
}

// CleanupExpired stops active services whose TTL has elapsed, recovers rows
// left stopping/requested when stop enqueueing failed or a job was lost, and
// reaps stale creating/active rows with a zero expiry.
func (m *Manager) CleanupExpired(ctx context.Context, now time.Time) error {
	if m == nil || m.Store == nil {
		return errors.New("labservice: store is not configured")
	}
	if now.IsZero() {
		now = m.now()
	}
	services, err := m.Store.ListActiveLabServices(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, svc := range services {
		if svc.Status == domain.LabServiceStatusStopping {
			// Stop requested (possibly enqueue failed/lost); scheduled cleanup
			// must drive the idempotent cleanup regardless of expires_at.
			if err := m.StopService(ctx, svc.EngagementID, svc.ID, "stop_recovery"); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		expired := !svc.ExpiresAt.IsZero() && !now.Before(svc.ExpiresAt)
		staleZero := svc.ExpiresAt.IsZero() && zeroExpiryIsStale(svc, now)
		if !expired && !staleZero {
			continue
		}
		reason := "ttl_expired"
		switch {
		case staleZero && svc.Status == domain.LabServiceStatusCreating:
			reason = "stale_creating"
		case staleZero:
			reason = "stale_no_expiry"
		}
		if err := m.StopService(ctx, svc.EngagementID, svc.ID, reason); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CleanupAll stops every active lab service (operator kill/shutdown cleanup).
func (m *Manager) CleanupAll(ctx context.Context, reason string) error {
	if m == nil || m.Store == nil {
		return errors.New("labservice: store is not configured")
	}
	services, err := m.Store.ListActiveLabServices(ctx)
	if err != nil {
		return err
	}
	reasonText := strings.TrimSpace(reason)
	if reasonText == "" {
		reasonText = "operator_kill"
	}
	var errs []error
	for _, svc := range services {
		if err := m.StopService(ctx, svc.EngagementID, svc.ID, reasonText); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) upsertAvailability(ctx context.Context, kind domain.LabAvailabilityKind, name string, available bool, reason string) error {
	if strings.TrimSpace(name) == "" {
		name = "unknown"
	}
	reason = safeText(reason, 1024)
	if available {
		reason = ""
	}
	return m.Store.UpsertLabAvailability(ctx, domain.LabAvailability{
		ID:        uuid.NewString(),
		Kind:      kind,
		Name:      name,
		Available: available,
		Reason:    reason,
		UpdatedAt: m.now(),
	})
}

// UpdateAvailability persists runner and descriptor image availability rows in
// lab_availability. Unavailable runners/images are persisted with reasons and
// never reported as fake success.
func (m *Manager) UpdateAvailability(ctx context.Context) error {
	if m == nil || m.Store == nil {
		return errors.New("labservice: store is not configured")
	}
	nowImageRefs := DescriptorImageRefs()
	if m.Runner == nil {
		if err := m.upsertAvailability(ctx, domain.LabAvailabilityKindRunner, "none", false, "no lab runner configured"); err != nil {
			return err
		}
		for _, ref := range nowImageRefs {
			if err := m.upsertAvailability(ctx, domain.LabAvailabilityKindImage, ref, false, "no lab runner configured"); err != nil {
				return err
			}
		}
		return nil
	}
	runnerName := strings.TrimSpace(m.Runner.Name())
	if runnerName == "" {
		runnerName = "runner"
	}
	avail, err := m.Runner.Available(ctx)
	if err != nil {
		avail = labrunner.Availability{Available: false, Reason: "availability check failed: " + err.Error()}
	}
	if err := m.upsertAvailability(ctx, domain.LabAvailabilityKindRunner, runnerName, avail.Available, avail.Reason); err != nil {
		return err
	}
	for _, aux := range m.AuxRunners {
		if aux == nil {
			continue
		}
		auxName := strings.TrimSpace(aux.Name())
		if auxName == "" || auxName == runnerName {
			continue
		}
		auxAvail, auxErr := aux.Available(ctx)
		if auxErr != nil {
			auxAvail = labrunner.Availability{Available: false, Reason: "availability check failed: " + auxErr.Error()}
		}
		if err := m.upsertAvailability(ctx, domain.LabAvailabilityKindRunner, auxName, auxAvail.Available, auxAvail.Reason); err != nil {
			return err
		}
	}
	for _, ref := range nowImageRefs {
		status, err := m.Runner.EnsureImage(ctx, ref)
		available := false
		reason := ""
		if err != nil {
			reason = err.Error()
		} else if status.Available {
			available = true
		} else {
			reason = status.Reason
			if reason == "" {
				reason = "image unavailable"
			}
		}
		if err := m.upsertAvailability(ctx, domain.LabAvailabilityKindImage, ref, available, reason); err != nil {
			return err
		}
	}
	return nil
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/inteltools"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	// cleanupMaxAttempts is the global default cleanup policy (V2 U1 §3.11):
	// retry once, then mark the action failed and escalate via cleanup_failed.
	cleanupMaxAttempts = 2
	cleanupEventActor  = "cleanup"
)

// ErrCleanupFailed is returned (wrapped) by CleanupOrchestrator.RunForRun when
// one or more cleanup actions are left in the failed terminal state.
var ErrCleanupFailed = errors.New("engine: cleanup incomplete")

// CleanupExecutor executes one cleanup action kind. Implementations must not
// include secret plaintext in their attestation JSON; the orchestrator also
// redacts obvious secret shapes and rejects secret-like object keys.
type CleanupExecutor interface {
	Execute(ctx context.Context, action domain.CleanupAction) (resultArtifactID, attestationJSON string, err error)
}

// CleanupReport is the result of draining all cleanup actions for a run.
type CleanupReport struct {
	RunID           string                 `json:"run_id"`
	Actions         []domain.CleanupAction `json:"actions"`
	AttestationJSON string                 `json:"attestation_json"`
}

// NodeHandler executes one V2 long-running/research node type. The engine owns
// node status transitions, node_started/node_done events and session/vm cap
// checks (incrementing sessions/vms once per node before Handle is called);
// handlers perform only the side effect for the node and must not increment
// sessions/vms again.
type NodeHandler interface {
	Handle(ctx context.Context, run domain.Run, node domain.Node) error
}

// NodeHandlerFunc adapts a function to NodeHandler.
type NodeHandlerFunc func(ctx context.Context, run domain.Run, node domain.Node) error

func (f NodeHandlerFunc) Handle(ctx context.Context, run domain.Run, node domain.Node) error {
	if f == nil {
		return errors.New("engine: node handler is nil")
	}
	return f(ctx, run, node)
}

// NodeHandlerWithOutput is an optional extension for handlers that produce a
// structured node output JSON (for example report_render). The engine persists
// the returned output on node done.
type NodeHandlerWithOutput interface {
	HandleWithOutput(ctx context.Context, run domain.Run, node domain.Node) (string, error)
}

// VerificationRunner executes a verification node's PoC replay and returns the
// persisted POCRun (the runner is responsible for RecordPOCRun/persistence and
// its verification events).
type VerificationRunner interface {
	Replay(ctx context.Context, runID, nodeID, inputJSON string) (verify.POCRun, error)
}

// CleanupOrchestrator drains cleanup_actions rows for a run exactly once per
// terminal transition, retrying each failed action once before marking it
// failed and escalating. It is safe to re-run: done/failed/skipped actions are
// skipped and no duplicate attestation event is emitted when nothing changed.
type CleanupOrchestrator struct {
	Store     *store.Store
	Runtimes  map[string]runtime.RuntimeProvider
	Executors map[domain.CleanupKind]CleanupExecutor
	// Services is the U3 service manager used to extend the default session
	// executor to service/pivot teardown (routes/listeners removed, session
	// verified cleaned).
	Services *services.Manager
	Now      func() time.Time

	// mu serializes RunForRun calls on this orchestrator instance so two
	// terminal hooks cannot execute the same pending action concurrently.
	mu sync.Mutex
}

type cleanupExecutorCloudDelegate struct {
	inner CleanupExecutor
}

func (d *cleanupExecutorCloudDelegate) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	if d == nil || d.inner == nil {
		return "", "", errors.New("cleanup: delegated cloud cleanup executor is not configured")
	}
	return d.inner.Execute(ctx, action)
}

// RegisterCleanupExecutors registers the U3 attack cleanup registry for
// non-session domain.CleanupKind values without overriding an already
// registered executor. The built-in default session executor is intentionally
// preserved (including QEMU KindVM/remove:false retention and rich service
// attestations); registering an attack session executor would bypass those
// semantics. An existing cloud_resource executor (for example Task 10's cloud
// cleanup executor) is wrapped as the registry's cloud delegate instead.
func (o *CleanupOrchestrator) RegisterCleanupExecutors(ex *attack.CleanupExecutors) error {
	if o == nil {
		return errors.New("cleanup: orchestrator is nil")
	}
	if ex == nil {
		return errors.New("cleanup: cleanup executors are not configured")
	}
	execs, err := ex.Executors()
	if err != nil {
		return err
	}
	if o.Executors == nil {
		o.Executors = map[domain.CleanupKind]CleanupExecutor{}
	}
	for kind, executor := range execs {
		if kind == domain.CleanupKindSession {
			continue
		}
		if existing := o.Executors[kind]; existing != nil {
			if kind == domain.CleanupKindCloudResource && ex.CloudCleanup == nil {
				if _, ours := existing.(*attack.CleanupExecutorBinding); !ours {
					ex.CloudCleanup = &cleanupExecutorCloudDelegate{inner: existing}
				}
			}
			continue
		}
		o.Executors[kind] = executor
	}
	return nil
}

func (o *CleanupOrchestrator) now() time.Time {
	if o != nil && o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// RunForRun processes every pending/running cleanup action registered for
// runID:
//   - pending actions are marked running, then executed;
//   - errors are retried exactly once (two attempts total), then the action is
//     marked failed with a sanitized error attestation and cleanup_failed event;
//   - successes are marked done with the executor's result artifact/attestation
//     JSON and cleanup_action event;
//   - a final cleanup_attestation event containing only run_id, all_done and
//     action {id,kind,status} rows is appended (once per state change);
//   - done/failed/skipped actions are terminal and skipped on re-runs.
//
// The default session executor parses action.CommandJSON metadata
// {"container_id":"...", "provider":"dind"|..., "session_id":"...",
// "node_id":"...", "image_ref":"...", "remove":bool}, selects Runtimes[provider]
// (provider/runtime defaults to "dind" when present, or the sole configured
// runtime), and calls RuntimeProvider.Cleanup. Other kinds require a registered
// Executor and fail closed with no fallback.
//
// Returned errors aggregate store/event failures and failed actions (wrapped
// with ErrCleanupFailed), while the attestation/report is still returned with
// all_done=false.
func (o *CleanupOrchestrator) RunForRun(ctx context.Context, runID string) (CleanupReport, error) {
	runID = strings.TrimSpace(runID)
	report := CleanupReport{RunID: runID, Actions: []domain.CleanupAction{}}
	if ctx == nil {
		ctx = context.Background()
	}
	if o == nil || o.Store == nil {
		return report, errors.New("cleanup: store is not configured")
	}
	if runID == "" {
		return report, errors.New("cleanup: run_id is required")
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	actions, err := o.Store.ListCleanupActionsByRun(ctx, runID)
	if err != nil {
		return report, fmt.Errorf("cleanup: list cleanup actions for run %s: %w", runID, err)
	}
	report.Actions = actions
	processed := false
	var errs []error

	for i := range actions {
		action := actions[i]
		if action.Status != domain.CleanupStatusPending && action.Status != domain.CleanupStatusRunning {
			continue
		}
		processed = true

		if action.Status == domain.CleanupStatusPending {
			if uerr := o.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusRunning, action.ResultArtifactID, action.AttestationJSON); uerr != nil {
				if cur, gerr := o.Store.GetCleanupAction(ctx, action.ID); gerr == nil {
					actions[i] = *cur
					report.Actions = actions
					if cur.Status == domain.CleanupStatusPending || cur.Status == domain.CleanupStatusRunning {
						errs = append(errs, fmt.Errorf("cleanup: mark action %s running: %w", action.ID, uerr))
					}
					continue
				}
				errs = append(errs, fmt.Errorf("cleanup: mark action %s running: %w", action.ID, uerr))
				continue
			}
			action.Status = domain.CleanupStatusRunning
			action.UpdatedAt = o.now()
			actions[i] = action
			report.Actions = actions
		}

		var resultArtifactID, attestationJSON string
		var execErr error
		for attempt := 1; attempt <= cleanupMaxAttempts; attempt++ {
			resultArtifactID, attestationJSON, execErr = o.executeAction(ctx, action)
			if execErr == nil {
				normalized, nerr := normalizeCleanupAttestation(attestationJSON, action)
				if nerr != nil {
					execErr = nerr
					resultArtifactID = ""
					attestationJSON = ""
				} else {
					attestationJSON = normalized
					break
				}
			}
		}

		if execErr == nil {
			artifact := strings.TrimSpace(resultArtifactID)
			if uerr := o.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusDone, artifact, attestationJSON); uerr != nil {
				errs = append(errs, fmt.Errorf("cleanup: mark action %s done: %w", action.ID, uerr))
				if cur, gerr := o.Store.GetCleanupAction(ctx, action.ID); gerr == nil {
					actions[i] = *cur
				}
				continue
			}
			action.Status = domain.CleanupStatusDone
			action.ResultArtifactID = artifact
			action.AttestationJSON = attestationJSON
			action.UpdatedAt = o.now()
			actions[i] = action
			report.Actions = actions
			payload := map[string]any{
				"run_id":             runID,
				"action_id":          action.ID,
				"kind":               string(action.Kind),
				"status":             string(domain.CleanupStatusDone),
				"result_artifact_id": action.ResultArtifactID,
			}
			if eerr := o.appendEvent(ctx, runID, "cleanup_action", payload); eerr != nil {
				errs = append(errs, eerr)
			}
			continue
		}

		safeErr := sanitizeCleanupText(execErr.Error())
		failAtt := map[string]any{"error": safeErr, "attempts": cleanupMaxAttempts}
		failAttJSON, merr := json.Marshal(failAtt)
		if merr != nil {
			failAttJSON = []byte(`{"attempts":2}`)
		}
		if uerr := o.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusFailed, "", string(failAttJSON)); uerr != nil {
			errs = append(errs, fmt.Errorf("cleanup: mark action %s failed: %w", action.ID, uerr))
			if cur, gerr := o.Store.GetCleanupAction(ctx, action.ID); gerr == nil {
				actions[i] = *cur
			}
			continue
		}
		action.Status = domain.CleanupStatusFailed
		action.ResultArtifactID = ""
		action.AttestationJSON = string(failAttJSON)
		action.UpdatedAt = o.now()
		actions[i] = action
		report.Actions = actions
		errs = append(errs, fmt.Errorf("%w: action %s (%s): %s", ErrCleanupFailed, action.ID, action.Kind, safeErr))
		payload := map[string]any{
			"run_id":     runID,
			"action_id":  action.ID,
			"kind":       string(action.Kind),
			"status":     string(domain.CleanupStatusFailed),
			"attempts":   cleanupMaxAttempts,
			"error":      safeErr,
			"escalation": true,
		}
		if eerr := o.appendEvent(ctx, runID, "cleanup_failed", payload); eerr != nil {
			errs = append(errs, eerr)
		}
	}

	if fresh, ferr := o.Store.ListCleanupActionsByRun(ctx, runID); ferr == nil {
		actions = fresh
		report.Actions = actions
	} else {
		report.Actions = actions
		errs = append(errs, fmt.Errorf("cleanup: refresh cleanup actions for run %s: %w", runID, ferr))
	}

	attestationJSON, attErr := BuildCleanupAttestation(runID, actions)
	if attErr != nil {
		errs = append(errs, attErr)
	} else {
		report.AttestationJSON = attestationJSON
		shouldEmit := processed || !o.hasAttestationEvent(ctx, runID)
		if shouldEmit {
			if eerr := o.appendRawEvent(ctx, runID, "cleanup_attestation", attestationJSON); eerr != nil {
				errs = append(errs, eerr)
			}
		}
	}

	hasFailed := false
	for _, action := range actions {
		if action.Status == domain.CleanupStatusFailed {
			hasFailed = true
			break
		}
	}
	if hasFailed && !containsCleanupFailure(errs) {
		errs = append(errs, fmt.Errorf("%w: run %s has failed cleanup actions", ErrCleanupFailed, runID))
	}
	return report, errors.Join(errs...)
}

func containsCleanupFailure(errs []error) bool {
	for _, err := range errs {
		if errors.Is(err, ErrCleanupFailed) {
			return true
		}
	}
	return false
}

func (o *CleanupOrchestrator) executeAction(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	if ex := o.Executors[action.Kind]; ex != nil {
		resultArtifactID, attestationJSON, err := ex.Execute(ctx, action)
		return resultArtifactID, attestationJSON, err
	}
	if action.Kind == domain.CleanupKindSession {
		return o.executeDefaultSessionCleanup(ctx, action)
	}
	return "", "", fmt.Errorf("cleanup: no executor registered for cleanup kind %q", action.Kind)
}

type sessionCleanupMetadata struct {
	ContainerID string `json:"container_id"`
	WorkloadID  string `json:"workload_id"`
	ID          string `json:"id"`
	Provider    string `json:"provider"`
	Runtime     string `json:"runtime"`
	SessionID   string `json:"session_id"`
	NodeID      string `json:"node_id"`
	ImageRef    string `json:"image_ref"`
	Remove      *bool  `json:"remove"`
}

func validateCleanupSessionBinding(action domain.CleanupAction, sess *domain.Session) error {
	if sess == nil {
		return nil
	}
	if action.EngagementID != "" && sess.EngagementID != action.EngagementID {
		return fmt.Errorf("cleanup: session %s does not belong to engagement %s", sess.ID, action.EngagementID)
	}
	if action.RunID != "" && sess.RunID != "" && action.RunID != sess.RunID {
		return fmt.Errorf("cleanup: session %s belongs to run %s, not action run %s", sess.ID, sess.RunID, action.RunID)
	}
	return nil
}

func decodeEngineCleanupAttestation(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("attestation is empty")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("attestation must be an object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("attestation must be a single object")
	}
	return obj, nil
}

func (o *CleanupOrchestrator) serviceSessionCleanupAttestation(ctx context.Context, action domain.CleanupAction, after *domain.Session, profile string) (string, error) {
	stored, err := o.Store.GetCleanupAction(ctx, action.ID)
	if err != nil {
		return "", fmt.Errorf("cleanup: load service cleanup action %s: %w", action.ID, err)
	}
	att, err := decodeEngineCleanupAttestation(stored.AttestationJSON)
	if err != nil {
		return "", fmt.Errorf("cleanup: service cleanup attestation for action %s is invalid: %w", action.ID, err)
	}
	verified, _ := att["verified"].(bool)
	if !verified {
		return "", fmt.Errorf("cleanup: service session %s cleanup action %s is not verified", after.ID, action.ID)
	}
	if tv, ok := att["teardown_verified"].(bool); ok && !tv {
		return "", fmt.Errorf("cleanup: service session %s cleanup teardown is not verified", after.ID)
	}
	if sid, ok := att["session_id"].(string); ok && sid != "" && sid != after.ID {
		return "", fmt.Errorf("cleanup: service cleanup attestation session %s does not match %s", sid, after.ID)
	}
	att["executor"] = "session_service"
	att["kind"] = "session"
	if _, ok := att["target_ref"]; !ok {
		att["target_ref"] = action.TargetRef
	}
	if _, ok := att["session_id"]; !ok {
		att["session_id"] = after.ID
	}
	if _, ok := att["service_profile"]; !ok && profile != "" {
		att["service_profile"] = profile
	}
	if _, ok := att["provider"]; !ok && after.Provider != "" {
		att["provider"] = string(after.Provider)
	}
	if _, ok := att["status"]; !ok {
		att["status"] = string(after.Status)
	}
	b, err := json.Marshal(att)
	if err != nil {
		return "", fmt.Errorf("cleanup: encode session attestation: %w", err)
	}
	return string(b), nil
}

func (o *CleanupOrchestrator) executeDefaultSessionCleanup(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	raw := strings.TrimSpace(action.CommandJSON)
	var meta sessionCleanupMetadata
	if raw != "" && raw != "{}" {
		dec := json.NewDecoder(strings.NewReader(raw))
		if err := dec.Decode(&meta); err != nil {
			return "", "", fmt.Errorf("cleanup: decode session action metadata: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			if err == nil {
				return "", "", errors.New("cleanup: session action metadata has trailing data")
			}
			return "", "", fmt.Errorf("cleanup: decode session action metadata: %w", err)
		}
	}
	sessionID := strings.TrimSpace(meta.SessionID)
	if sessionID == "" && strings.HasPrefix(strings.TrimSpace(action.TargetRef), "session:") {
		sessionID = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(action.TargetRef), "session:"))
	}
	var sess *domain.Session
	if sessionID != "" && o.Store != nil {
		loaded, serr := o.Store.GetSession(ctx, sessionID)
		if serr == nil && loaded != nil {
			if berr := validateCleanupSessionBinding(action, loaded); berr != nil {
				return "", "", berr
			}
			sess = loaded
			if profile := domain.ServiceProfileFromSessionMetadata(sess.MetadataJSON); profile != "" {
				if o.Services == nil {
					return "", "", fmt.Errorf("cleanup: service manager is not configured for service session %s (%s)", sess.ID, profile)
				}
				if err := o.Services.Stop(ctx, sess.ID, "cleanup"); err != nil {
					return "", "", fmt.Errorf("cleanup: stop service session %s: %w", sess.ID, err)
				}
				after, gerr := o.Store.GetSession(ctx, sess.ID)
				if gerr != nil {
					return "", "", fmt.Errorf("cleanup: verify service session %s: %w", sess.ID, gerr)
				}
				if after.Status != domain.SessionStatusCleaned && after.Status != domain.SessionStatusStopped {
					return "", "", fmt.Errorf("cleanup: service session %s not cleaned (status %s)", sess.ID, after.Status)
				}
				attestation, aerr := o.serviceSessionCleanupAttestation(ctx, action, after, profile)
				if aerr != nil {
					return "", "", aerr
				}
				return "", attestation, nil
			}
		} else if serr != nil && !errors.Is(serr, store.ErrNotFound) {
			return "", "", fmt.Errorf("cleanup: load session %s: %w", sessionID, serr)
		}
	}
	containerID := strings.TrimSpace(meta.ContainerID)
	if containerID == "" {
		containerID = strings.TrimSpace(meta.WorkloadID)
	}
	if containerID == "" {
		containerID = strings.TrimSpace(meta.ID)
	}
	if containerID == "" {
		// Optional fallbacks for actions registered with only TargetRef:
		// explicit container:/cid: prefixes, or a session:<id> row whose
		// persisted container_id/vm_id and provider fill the runtime ref.
		target := strings.TrimSpace(action.TargetRef)
		switch {
		case strings.HasPrefix(target, "container:"):
			containerID = strings.TrimSpace(strings.TrimPrefix(target, "container:"))
		case strings.HasPrefix(target, "cid:"):
			containerID = strings.TrimSpace(strings.TrimPrefix(target, "cid:"))
		case strings.HasPrefix(target, "session:") && o.Store != nil:
			sid := strings.TrimSpace(strings.TrimPrefix(target, "session:"))
			if sid != "" && sess == nil {
				loaded, serr := o.Store.GetSession(ctx, sid)
				if serr == nil && loaded != nil {
					if berr := validateCleanupSessionBinding(action, loaded); berr != nil {
						return "", "", berr
					}
					sess = loaded
				} else if serr != nil && !errors.Is(serr, store.ErrNotFound) {
					return "", "", fmt.Errorf("cleanup: load session %s: %w", sid, serr)
				}
			}
		}
	}
	if sess != nil {
		if containerID == "" {
			containerID = strings.TrimSpace(sess.ContainerID)
			if containerID == "" {
				containerID = strings.TrimSpace(sess.VMID)
			}
		}
		if nodeID := strings.TrimSpace(meta.NodeID); nodeID != "" && sess.NodeID != "" && nodeID != sess.NodeID {
			return "", "", fmt.Errorf("cleanup: session %s node_id mismatch (%s != %s)", sess.ID, nodeID, sess.NodeID)
		}
		if imageRef := strings.TrimSpace(meta.ImageRef); imageRef != "" && sess.ImageRef != "" && imageRef != sess.ImageRef {
			return "", "", fmt.Errorf("cleanup: session %s image_ref mismatch", sess.ID)
		}
		metaProvider := strings.TrimSpace(meta.Provider)
		if metaProvider == "" {
			metaProvider = strings.TrimSpace(meta.Runtime)
		}
		if metaProvider != "" && sess.Provider != "" && metaProvider != string(sess.Provider) {
			return "", "", fmt.Errorf("cleanup: session %s provider mismatch (%s != %s)", sess.ID, metaProvider, sess.Provider)
		}
		if strings.TrimSpace(meta.Provider) == "" && strings.TrimSpace(meta.Runtime) == "" {
			meta.Provider = string(sess.Provider)
		}
		if strings.TrimSpace(meta.SessionID) == "" {
			meta.SessionID = sess.ID
		}
		if strings.TrimSpace(meta.NodeID) == "" {
			meta.NodeID = sess.NodeID
		}
		if strings.TrimSpace(meta.ImageRef) == "" {
			meta.ImageRef = sess.ImageRef
		}
	}
	if containerID == "" || strings.ContainsAny(containerID, "\x00\r\n") {
		return "", "", errors.New("cleanup: session action metadata requires container_id")
	}
	providerName := strings.TrimSpace(meta.Provider)
	if providerName == "" {
		providerName = strings.TrimSpace(meta.Runtime)
	}
	if providerName == "" {
		switch {
		case o.Runtimes["dind"] != nil:
			providerName = "dind"
		case len(o.Runtimes) == 1:
			for name := range o.Runtimes {
				providerName = name
			}
		case len(o.Runtimes) == 0:
			return "", "", errors.New("cleanup: no runtime provider configured for session cleanup")
		default:
			return "", "", errors.New("cleanup: session cleanup metadata must name provider when multiple runtimes are configured")
		}
	}
	provider := o.Runtimes[providerName]
	if provider == nil {
		return "", "", fmt.Errorf("cleanup: runtime provider %q is not configured", providerName)
	}
	remove := true
	if meta.Remove != nil {
		remove = *meta.Remove
	}
	kind := runtime.KindSession
	if providerName == runtime.ProviderQEMU {
		kind = runtime.KindVM
	}
	engID := strings.TrimSpace(action.EngagementID)
	runID := strings.TrimSpace(action.RunID)
	nodeID := strings.TrimSpace(meta.NodeID)
	refSessionID := strings.TrimSpace(meta.SessionID)
	if refSessionID == "" {
		refSessionID = sessionID
	}
	imageRef := strings.TrimSpace(meta.ImageRef)
	if sess != nil {
		if engID == "" {
			engID = sess.EngagementID
		}
		if runID == "" {
			runID = sess.RunID
		}
		if nodeID == "" {
			nodeID = sess.NodeID
		}
		if refSessionID == "" {
			refSessionID = sess.ID
		}
		if imageRef == "" {
			imageRef = sess.ImageRef
		}
	}
	if providerName == runtime.ProviderQEMU && remove {
		var missing []string
		if engID == "" {
			missing = append(missing, "engagement_id")
		}
		if runID == "" {
			missing = append(missing, "run_id")
		}
		if nodeID == "" {
			missing = append(missing, "node_id")
		}
		if refSessionID == "" {
			missing = append(missing, "session_id")
		}
		if imageRef == "" {
			missing = append(missing, "image_ref")
		}
		if len(missing) > 0 {
			return "", "", fmt.Errorf("cleanup: qemu session cleanup requires complete workload identity (missing %s)", strings.Join(missing, ", "))
		}
	}
	ref := runtime.WorkloadRef{
		ID:           containerID,
		Provider:     providerName,
		EngagementID: engID,
		RunID:        runID,
		NodeID:       nodeID,
		SessionID:    refSessionID,
		Kind:         kind,
		ImageRef:     imageRef,
		Cleanup:      runtime.CleanupSpec{Remove: remove},
	}
	if err := provider.Cleanup(ctx, ref); err != nil {
		return "", "", fmt.Errorf("cleanup: session runtime cleanup %s: %w", containerID, err)
	}
	att := map[string]any{
		"executor":     "session_runtime",
		"provider":     providerName,
		"container_id": containerID,
		"kind":         string(kind),
		"remove":       remove,
		"status":       string(domain.CleanupStatusDone),
		"verified":     true,
	}
	if nodeID != "" {
		att["node_id"] = nodeID
	}
	if refSessionID != "" {
		att["session_id"] = refSessionID
	}
	if imageRef != "" {
		att["image_ref"] = imageRef
	}
	attestation, err := json.Marshal(att)
	if err != nil {
		return "", "", fmt.Errorf("cleanup: encode session attestation: %w", err)
	}
	return "", string(attestation), nil
}

func redactCleanupJSONValue(v any, redactor *vault.Redactor) any {
	switch value := v.(type) {
	case string:
		return redactor.RedactString(value)
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[key] = redactCleanupJSONValue(item, redactor)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = redactCleanupJSONValue(item, redactor)
		}
		return out
	default:
		return value
	}
}

func normalizeCleanupAttestation(raw string, action domain.CleanupAction) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "{}"
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return "", fmt.Errorf("cleanup: invalid attestation JSON: %w", err)
	}
	if obj == nil {
		return "", errors.New("cleanup: attestation JSON must be an object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return "", errors.New("cleanup: attestation JSON has trailing data")
		}
		return "", fmt.Errorf("cleanup: invalid attestation JSON: %w", err)
	}
	sanitized := redactCleanupJSONValue(obj, vault.NewRedactor())
	b, err := json.Marshal(sanitized)
	if err != nil {
		return "", fmt.Errorf("cleanup: encode sanitized attestation: %w", err)
	}
	redacted := string(b)
	probe := action
	probe.AttestationJSON = redacted
	if err := probe.Validate(); err != nil {
		return "", fmt.Errorf("cleanup: invalid attestation: %w", err)
	}
	return redacted, nil
}

// BuildCleanupAttestation renders the canonical run cleanup attestation summary
// JSON (run_id, all_done and per-action id/kind/status rows). It is shared by
// the cleanup orchestrator and read-only engine tools.
func BuildCleanupAttestation(runID string, actions []domain.CleanupAction) (string, error) {
	type actionSummary struct {
		ID     string               `json:"id"`
		Kind   domain.CleanupKind   `json:"kind"`
		Status domain.CleanupStatus `json:"status"`
	}
	doc := struct {
		RunID   string          `json:"run_id"`
		AllDone bool            `json:"all_done"`
		Actions []actionSummary `json:"actions"`
	}{
		RunID:   runID,
		AllDone: true,
		Actions: make([]actionSummary, 0, len(actions)),
	}
	for _, action := range actions {
		if action.Status != domain.CleanupStatusDone && action.Status != domain.CleanupStatusSkipped {
			doc.AllDone = false
		}
		doc.Actions = append(doc.Actions, actionSummary{
			ID: action.ID, Kind: action.Kind, Status: action.Status,
		})
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("cleanup: encode attestation: %w", err)
	}
	return string(b), nil
}

// RunCleanupAttestation is the read-only cleanup/persistence/ATT&CK snapshot
// for one run shared by engine tools (and available to callers without going
// through HTTP handlers). Callers must redact/bound before exposing it.
type RunCleanupAttestation struct {
	RunID            string
	EngagementID     string
	Actions          []domain.CleanupAction
	PersistenceItems []domain.PersistenceItem
	AttackSteps      []domain.AttackStep
	AttestationJSON  string
	AllDone          bool
	Counts           map[domain.CleanupStatus]int
}

// LoadRunCleanupAttestation reads a run's cleanup actions, persistence items,
// ATT&CK steps and computed cleanup attestation summary without side effects.
func LoadRunCleanupAttestation(ctx context.Context, st *store.Store, runID string) (RunCleanupAttestation, error) {
	var out RunCleanupAttestation
	runID = strings.TrimSpace(runID)
	if st == nil {
		return out, errors.New("cleanup: store is not configured")
	}
	if runID == "" {
		return out, errors.New("cleanup: run_id is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	run, err := st.GetRun(ctx, runID)
	if err != nil {
		return out, fmt.Errorf("cleanup: load run %s: %w", runID, err)
	}
	actions, err := st.ListCleanupActionsByRun(ctx, runID)
	if err != nil {
		return out, fmt.Errorf("cleanup: list cleanup actions for run %s: %w", runID, err)
	}
	items, err := st.ListPersistenceItemsByRun(ctx, runID)
	if err != nil {
		return out, fmt.Errorf("cleanup: list persistence items for run %s: %w", runID, err)
	}
	steps, err := st.ListAttackStepsByRun(ctx, runID)
	if err != nil {
		return out, fmt.Errorf("cleanup: list attack steps for run %s: %w", runID, err)
	}
	attestation, err := BuildCleanupAttestation(runID, actions)
	if err != nil {
		return out, err
	}
	counts := map[domain.CleanupStatus]int{}
	allDone := true
	for _, action := range actions {
		counts[action.Status]++
		if action.Status != domain.CleanupStatusDone && action.Status != domain.CleanupStatusSkipped {
			allDone = false
		}
	}
	out = RunCleanupAttestation{
		RunID:            run.ID,
		EngagementID:     run.EngagementID,
		Actions:          append([]domain.CleanupAction(nil), actions...),
		PersistenceItems: append([]domain.PersistenceItem(nil), items...),
		AttackSteps:      append([]domain.AttackStep(nil), steps...),
		AttestationJSON:  attestation,
		AllDone:          allDone,
		Counts:           counts,
	}
	return out, nil
}

func (o *CleanupOrchestrator) hasAttestationEvent(ctx context.Context, runID string) bool {
	events, err := o.Store.ListEventsFiltered(ctx, store.EventFilter{
		RunID: runID, Kind: "cleanup_attestation", Limit: 1,
	})
	return err == nil && len(events) > 0
}

func (o *CleanupOrchestrator) appendEvent(ctx context.Context, runID, kind string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("cleanup: encode %s event: %w", kind, err)
	}
	return o.appendRawEvent(ctx, runID, kind, string(b))
}

func (o *CleanupOrchestrator) appendRawEvent(ctx context.Context, runID, kind, payloadJSON string) error {
	rid := runID
	_, err := o.Store.AppendEvent(ctx, domain.Event{
		RunID:       &rid,
		Ts:          o.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     cleanupEventActor,
		PayloadJSON: payloadJSON,
	})
	if err != nil {
		return fmt.Errorf("cleanup: append %s event: %w", kind, err)
	}
	return nil
}

// sanitizeCleanupText redacts secret-like shapes and bounds untrusted/error
// text before it enters events, attestations or node failures.
func sanitizeCleanupText(text string) string {
	out := vault.NewRedactor().RedactString(text)
	out = inteltools.RedactText(out)
	return truncateRunes(out, maxEventTextRunes)
}

type redactedError struct {
	err error
	msg string
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func sanitizeEngineError(err error) error {
	if err == nil {
		return nil
	}
	msg := sanitizeCleanupText(err.Error())
	if msg == err.Error() {
		return err
	}
	return &redactedError{err: err, msg: msg}
}

// cleanupOrchestratorTerminal runs the cleanup orchestrator with the
// already-detached terminal cleanup context. Action failures are already
// audited by RunForRun (cleanup_failed + cleanup_attestation); if the
// orchestrator fails before recording an attestation (for example store
// misconfiguration) an engine audit event still records the failure.
func (e *Engine) cleanupOrchestratorTerminal(cleanupCtx context.Context, runID, trigger string) error {
	if e == nil || e.Cleanup == nil {
		return nil
	}
	_, cleanupErr := e.Cleanup.RunForRun(cleanupCtx, runID)
	syncErr := e.syncPersistenceRollbackStatuses(cleanupCtx, runID)
	if cleanupErr != nil {
		if e.Store != nil {
			events, lerr := e.Store.ListEventsFiltered(cleanupCtx, store.EventFilter{
				RunID: runID, Kind: "cleanup_attestation", Limit: 1,
			})
			if lerr != nil || len(events) == 0 {
				_ = e.appendEvent(cleanupCtx, &runID, "", "cleanup_terminal_failed", domain.EventActorSystem, "engine", map[string]any{
					"run_id":   runID,
					"trigger":  trigger,
					"all_done": false,
					"error":    sanitizeCleanupText(cleanupErr.Error()),
				})
			}
		}
		return errors.Join(cleanupErr, syncErr)
	}
	return syncErr
}

// syncPersistenceRollbackStatuses keeps persistence_items.rollback_status in
// step with the cleanup action terminal state after the orchestrator drains.
func (e *Engine) syncPersistenceRollbackStatuses(ctx context.Context, runID string) error {
	if e == nil || e.Store == nil {
		return nil
	}
	items, err := e.Store.ListPersistenceItemsByRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("engine: list persistence items: %w", err)
	}
	var errs []error
	for _, item := range items {
		if strings.TrimSpace(item.CleanupActionID) == "" || item.RollbackStatus.Terminal() {
			continue
		}
		action, aerr := e.Store.GetCleanupAction(ctx, item.CleanupActionID)
		if aerr != nil {
			errs = append(errs, aerr)
			continue
		}
		switch action.Status {
		case domain.CleanupStatusDone:
			if uerr := e.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusDone); uerr != nil {
				errs = append(errs, uerr)
			}
		case domain.CleanupStatusFailed, domain.CleanupStatusSkipped:
			if uerr := e.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr != nil {
				errs = append(errs, uerr)
			}
		}
	}
	return errors.Join(errs...)
}

// OrphanPersistenceSweepReport summarizes Engine.SweepOrphanPersistence.
type OrphanPersistenceSweepReport struct {
	RunsProcessed  int
	ItemsRepaired  int
	ItemsEscalated int
	ActionsDrained int
}

// SweepOrphanPersistence reconciles persistence_items that are out of sync
// with their cleanup actions on terminal runs, escalates orphan persistence
// items with no registered cleanup action, and drains pending/running cleanup
// actions for terminal runs through the cleanup orchestrator (retry once,
// failed escalation, attestation). Active (non-terminal) runs are left alone
// because their actions execute on the normal terminal path. Empty
// engagementID sweeps all engagements.
func (e *Engine) SweepOrphanPersistence(ctx context.Context, engagementID string) (OrphanPersistenceSweepReport, error) {
	report := OrphanPersistenceSweepReport{}
	if e == nil || e.Store == nil {
		return report, errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var engagements []domain.Engagement
	if strings.TrimSpace(engagementID) != "" {
		eng, err := e.Store.GetEngagement(ctx, strings.TrimSpace(engagementID))
		if err != nil {
			return report, fmt.Errorf("engine: load engagement for persistence sweep: %w", err)
		}
		engagements = []domain.Engagement{*eng}
	} else {
		all, err := e.Store.ListEngagements(ctx)
		if err != nil {
			return report, fmt.Errorf("engine: list engagements for persistence sweep: %w", err)
		}
		engagements = all
	}
	var errs []error
	appendFailure := func(runID, itemID, message string) error {
		payload := map[string]any{
			"run_id":              runID,
			"persistence_item_id": itemID,
			"kind":                "persistence",
			"status":              string(domain.CleanupStatusFailed),
			"escalation":          true,
			"error":               sanitizeCleanupText(message),
		}
		return e.appendEvent(ctx, &runID, "", "cleanup_failed", domain.EventActorSystem, cleanupEventActor, payload)
	}
	for _, eng := range engagements {
		runs, err := e.Store.ListRunsByEngagement(ctx, eng.ID)
		if err != nil {
			errs = append(errs, fmt.Errorf("engine: list runs for persistence sweep engagement %s: %w", eng.ID, err))
			continue
		}
		for _, run := range runs {
			if !isTerminalRun(run.Status) {
				continue
			}
			report.RunsProcessed++
			items, err := e.Store.ListPersistenceItemsByRun(ctx, run.ID)
			if err != nil {
				errs = append(errs, fmt.Errorf("engine: list persistence items for run %s: %w", run.ID, err))
				continue
			}
			actions, err := e.Store.ListCleanupActionsByRun(ctx, run.ID)
			if err != nil {
				errs = append(errs, fmt.Errorf("engine: list cleanup actions for run %s: %w", run.ID, err))
				continue
			}
			byID := make(map[string]domain.CleanupAction, len(actions))
			pendingActions := 0
			for _, action := range actions {
				byID[action.ID] = action
				if action.Status == domain.CleanupStatusPending || action.Status == domain.CleanupStatusRunning {
					pendingActions++
				}
			}
			for _, item := range items {
				if item.RollbackStatus.Terminal() {
					continue
				}
				if strings.TrimSpace(item.CleanupActionID) == "" {
					if item.RollbackStatus == domain.RollbackStatusFailed {
						continue
					}
					if item.RollbackStatus.CanTransitionTo(domain.RollbackStatusFailed) {
						if uerr := e.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr != nil {
							errs = append(errs, uerr)
						} else {
							report.ItemsEscalated++
						}
					}
					if eerr := appendFailure(run.ID, item.ID, "orphan persistence item has no registered cleanup action"); eerr != nil {
						errs = append(errs, eerr)
					}
					continue
				}
				action, ok := byID[item.CleanupActionID]
				if !ok {
					if item.RollbackStatus == domain.RollbackStatusFailed {
						continue
					}
					if item.RollbackStatus.CanTransitionTo(domain.RollbackStatusFailed) {
						if uerr := e.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr != nil {
							errs = append(errs, uerr)
						} else {
							report.ItemsEscalated++
						}
					}
					if eerr := appendFailure(run.ID, item.ID, "persistence item references a missing cleanup action"); eerr != nil {
						errs = append(errs, eerr)
					}
					continue
				}
				switch action.Status {
				case domain.CleanupStatusDone:
					if item.RollbackStatus != domain.RollbackStatusDone && item.RollbackStatus.CanTransitionTo(domain.RollbackStatusDone) {
						if uerr := e.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusDone); uerr != nil {
							errs = append(errs, uerr)
						} else {
							report.ItemsRepaired++
						}
					}
				case domain.CleanupStatusFailed, domain.CleanupStatusSkipped:
					if item.RollbackStatus != domain.RollbackStatusFailed && item.RollbackStatus.CanTransitionTo(domain.RollbackStatusFailed) {
						if uerr := e.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr != nil {
							errs = append(errs, uerr)
						} else {
							report.ItemsRepaired++
						}
					}
				}
			}
			if pendingActions > 0 {
				if e.Cleanup == nil {
					// Fail closed: escalate failed actions/items without
					// silently skipping or pretending cleanup succeeded.
					payload := map[string]any{
						"run_id": run.ID, "kind": "persistence", "escalation": true,
						"error": "cleanup orchestrator is not configured for terminal run persistence sweep",
					}
					if eerr := e.appendEvent(ctx, &run.ID, "", "cleanup_failed", domain.EventActorSystem, cleanupEventActor, payload); eerr != nil {
						errs = append(errs, eerr)
					}
					errs = append(errs, fmt.Errorf("engine: cleanup orchestrator is not configured for run %s", run.ID))
					continue
				}
				report.ActionsDrained += pendingActions
				if _, cerr := e.Cleanup.RunForRun(ctx, run.ID); cerr != nil {
					errs = append(errs, cerr)
				}
			}
			if serr := e.syncPersistenceRollbackStatuses(ctx, run.ID); serr != nil {
				errs = append(errs, serr)
			}
		}
	}
	return report, errors.Join(errs...)
}

func validateNodeInputJSON(node *domain.Node) error {
	if node == nil {
		return errors.New("engine: node is nil")
	}
	raw := strings.TrimSpace(node.InputJSON)
	if raw == "" {
		return nil
	}
	if !json.Valid([]byte(raw)) {
		return fmt.Errorf("engine: node %s (%s) has invalid input JSON", node.ID, node.Type)
	}
	return nil
}

func experimentApprovalToolName(call *workerStateToolCall, kind string) string {
	if call != nil && strings.TrimSpace(call.Name) != "" {
		return strings.TrimSpace(call.Name)
	}
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return "atomic_experiment"
	}
	return "atomic_experiment:" + kind
}

func withExperimentApprovalInput(raw, approvalID, approvalHash string) (string, error) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return "", err
	}
	if obj == nil {
		obj = map[string]any{}
	}
	obj["approval_id"] = approvalID
	obj["approval_hash"] = approvalHash
	b, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// handleExperimentStepUp persists the shared approval binding on an experiment
// node and pauses until the operator decides, matching the worker-node
// approval flow instead of reporting a generic node failure.
func (e *Engine) handleExperimentStepUp(ctx context.Context, run *domain.Run, node *domain.Node, kind string, stepErr *emulation.StepUpRequiredError) error {
	if stepErr == nil || strings.TrimSpace(stepErr.ApprovalID) == "" || strings.TrimSpace(stepErr.ApprovalHash) == "" {
		return e.failNode(ctx, run, node.ID, errors.New("engine: experiment step-up response is missing approval_id or approval_hash"))
	}
	toolName := experimentApprovalToolName(nil, kind)
	st := workerNodeState{
		Phase:                "awaiting_approval",
		ApprovalID:           strings.TrimSpace(stepErr.ApprovalID),
		ApprovalHash:         strings.TrimSpace(stepErr.ApprovalHash),
		ApprovalEventPending: isParallelNodeContext(ctx),
		ToolCall:             &workerStateToolCall{ID: node.ID, Name: toolName, Arguments: "{}"},
	}
	b, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("engine: encode awaiting approval experiment state: %w", err)
	}
	node.Status = domain.NodeWaitingApproval
	node.OutputJSON = string(b)
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: persist awaiting approval experiment node: %w", err)
	}
	if isParallelNodeContext(ctx) {
		return &parallelApprovalPause{nodeID: node.ID, approvalID: st.ApprovalID, approvalHash: st.ApprovalHash, toolName: toolName}
	}
	info := approvalWaitInfo{NodeID: node.ID, ApprovalID: st.ApprovalID, ApprovalHash: st.ApprovalHash, ToolName: toolName}
	if err := e.appendApprovalRequestedEvent(ctx, run.ID, info); err != nil {
		return err
	}
	if err := e.saveCheckpoint(ctx, run, "awaiting_approval", approvalCheckpointExtra([]approvalWaitInfo{info})); err != nil {
		return err
	}
	return errWaitingApproval
}

func (e *Engine) markNodeRunning(ctx context.Context, run *domain.Run, node *domain.Node) error {
	node.Status = domain.NodeRunning
	node.Attempts++
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: update node %s running: %w", node.ID, err)
	}
	return e.appendEvent(ctx, &run.ID, node.ID, "node_started", domain.EventActorSystem, "", map[string]any{
		"node_id":    node.ID,
		"type":       string(node.Type),
		"agent_role": node.AgentRole,
		"title":      node.Title,
	})
}

func (e *Engine) markNodeDone(ctx context.Context, run *domain.Run, node *domain.Node, outputJSON string, extra map[string]any) error {
	node.Status = domain.NodeDone
	node.OutputJSON = outputJSON
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: complete node %s: %w", node.ID, err)
	}
	payload := map[string]any{
		"node_id": node.ID,
		"type":    string(node.Type),
		"title":   node.Title,
	}
	for k, v := range extra {
		payload[k] = v
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "node_done", domain.EventActorSystem, "", payload); err != nil {
		return err
	}
	return e.saveCheckpoint(ctx, run, "node_done", map[string]any{"node_id": node.ID})
}

func (e *Engine) handleNodeExecutionError(ctx context.Context, run *domain.Run, node *domain.Node, cause error) error {
	if cause == nil {
		return nil
	}
	if errors.Is(cause, errPaused) || errors.Is(cause, errStopped) {
		return cause
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return e.failNode(ctx, run, node.ID, sanitizeEngineError(cause))
}

func nodeHasCapReservation(node *domain.Node, metric string) bool {
	if node == nil || strings.TrimSpace(node.OutputJSON) == "" {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(node.OutputJSON), &obj); err != nil {
		return false
	}
	reserved, _ := obj["cap_reserved"].(string)
	return reserved == metric
}

func persistNodeCapReservation(ctx context.Context, e *Engine, node *domain.Node, metric string) error {
	obj := map[string]any{}
	if strings.TrimSpace(node.OutputJSON) != "" {
		_ = json.Unmarshal([]byte(node.OutputJSON), &obj)
	}
	if obj == nil {
		obj = map[string]any{}
	}
	obj["cap_reserved"] = metric
	b, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("engine: encode cap reservation for node %s: %w", node.ID, err)
	}
	node.OutputJSON = string(b)
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: persist cap reservation for node %s: %w", node.ID, err)
	}
	return nil
}

func (e *Engine) effectiveCapTracker() *policy.CapTracker {
	if e == nil {
		return nil
	}
	if e.Caps != nil {
		return e.Caps
	}
	return e.CapTracker
}

func (e *Engine) reserveNodeCap(ctx context.Context, run *domain.Run, node *domain.Node, metric string) error {
	tracker := e.effectiveCapTracker()
	if tracker == nil {
		cause := fmt.Errorf("engine: cap tracker is not configured for %s node", node.Type)
		_ = e.appendEvent(ctx, &run.ID, node.ID, "cap_counter_error", domain.EventActorSystem, "", map[string]any{
			"engagement_id": run.EngagementID,
			"run_id":        run.ID,
			"node_id":       node.ID,
			"metric":        metric,
			"error":         sanitizeCleanupText(cause.Error()),
		})
		return e.failNode(ctx, run, node.ID, cause)
	}
	if err := tracker.IncrementAndCheck(ctx, run.EngagementID, run.ID, metric, 1); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			payload := map[string]any{
				"engagement_id": run.EngagementID,
				"run_id":        run.ID,
				"node_id":       node.ID,
				"metric":        metric,
			}
			var capErr *policy.CapExceededError
			if errors.As(err, &capErr) && capErr != nil {
				payload["metric"] = capErr.Metric
				payload["limit"] = capErr.Limit
				payload["value"] = capErr.Value
			}
			if eerr := e.appendEvent(ctx, &run.ID, node.ID, "cap_reached", domain.EventActorSystem, "", payload); eerr != nil {
				return eerr
			}
			if isParallelNodeContext(ctx) {
				return &parallelPauseSignal{reason: "cap_reached"}
			}
			if perr := e.markPaused(ctx, run, "cap_reached"); perr != nil {
				return perr
			}
			return errPaused
		}
		safe := sanitizeCleanupText(err.Error())
		_ = e.appendEvent(ctx, &run.ID, node.ID, "cap_counter_error", domain.EventActorSystem, "", map[string]any{
			"engagement_id": run.EngagementID,
			"run_id":        run.ID,
			"node_id":       node.ID,
			"metric":        metric,
			"error":         safe,
		})
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: cap check failed for %s: %s", metric, safe))
	}
	if err := persistNodeCapReservation(ctx, e, node, metric); err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	return nil
}

// executeVerificationNode calls the configured VerificationRunner with the
// node input JSON, writes the returned verify.POCRun as the node output JSON
// and emits node_started/node_done events. The runner owns persistence of the
// POCRun and any verify.Service events. Missing runner or runner errors fail
// the node closed.
func (e *Engine) executeVerificationNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if err := validateNodeInputJSON(node); err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
			return err
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	if handled, herr := e.executeResearchVerificationNode(ctx, run, node); handled {
		return herr
	}
	if e.VerificationRunner == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: verification runner is not configured"))
	}
	if err := e.markNodeRunning(ctx, run, node); err != nil {
		return err
	}
	pocRun, err := e.VerificationRunner.Replay(ctx, run.ID, node.ID, node.InputJSON)
	if err != nil {
		return e.handleNodeExecutionError(ctx, run, node, err)
	}
	output, err := json.Marshal(pocRun)
	if err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: encode verification output: %w", err))
	}
	return e.markNodeDone(ctx, run, node, string(output), map[string]any{
		"result":            string(pocRun.Result),
		"poc_run_id":        pocRun.ID,
		"poc_id":            pocRun.POCID,
		"finding_id":        pocRun.FindingID,
		"mode":              string(pocRun.Mode),
		"verification_hash": pocRun.VerificationHash,
	})
}

// executeCleanupNode drains the run's cleanup actions through the configured
// CleanupOrchestrator and writes the CleanupReport as node output JSON. An
// incomplete cleanup fails the node (preserving the report in output JSON).
func (e *Engine) executeCleanupNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if err := validateNodeInputJSON(node); err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
			return err
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	if e.Cleanup == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: cleanup orchestrator is not configured"))
	}
	if err := e.markNodeRunning(ctx, run, node); err != nil {
		return err
	}
	report, runErr := e.Cleanup.RunForRun(ctx, run.ID)
	output, err := json.Marshal(report)
	if err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: encode cleanup report output: %w", err))
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		node.OutputJSON = string(output)
		node.UpdatedAt = e.now()
		_ = e.Store.UpdateNode(ctx, *node)
		return e.failNode(ctx, run, node.ID, sanitizeEngineError(runErr))
	}
	return e.markNodeDone(ctx, run, node, string(output), map[string]any{
		"all_done": true,
		"actions":  len(report.Actions),
	})
}

// executeHandlerNode dispatches session/vm/experiment/report_render nodes to
// their registered NodeHandler. Session and VM nodes reserve their shared caps
// counter (sessions/vms) exactly once per node before the handler side effect:
// the reservation is persisted in node.OutputJSON so crash/resume recovery does
// not double-increment. Counter errors fail closed; cap exhaustion emits
// cap_reached and pauses the run without invoking the handler.
func (e *Engine) executeHandlerNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if err := validateNodeInputJSON(node); err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
			return err
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	if node.Type == domain.NodeExperiment && e.ExperimentKinds == nil && e.Research != nil {
		_ = e.registerResearchExperimentNodes()
	}
	if node.Type == domain.NodeExperiment && e.ExperimentKinds != nil {
		var input struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal([]byte(node.InputJSON), &input); err != nil {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: decode experiment input: %w", err))
		}
		dispatchInput := node.InputJSON
		if node.Status == domain.NodeWaitingApproval {
			// A step-up-gated experiment (for example an Atomic atom) returns
			// StepUpRequiredError and waits on its shared approval row. Pending
			// approvals keep the node waiting; approved decisions retry with
			// approval_id/approval_hash injected into the handler input; denied
			// or expired decisions fail the node with the explicit reason.
			var st workerNodeState
			if strings.TrimSpace(node.OutputJSON) == "" {
				return e.failNode(ctx, run, node.ID, errors.New("engine: awaiting-approval experiment node is missing approval state"))
			}
			if err := json.Unmarshal([]byte(node.OutputJSON), &st); err != nil || st.Phase != "awaiting_approval" || strings.TrimSpace(st.ApprovalID) == "" {
				return e.failNode(ctx, run, node.ID, errors.New("engine: awaiting-approval experiment node is missing approval state"))
			}
			if err := e.Store.ExpireApprovals(ctx, e.now()); err != nil {
				return fmt.Errorf("engine: expire approvals: %w", err)
			}
			apr, err := e.Store.GetApproval(ctx, st.ApprovalID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: experiment approval %q not found", st.ApprovalID))
				}
				return fmt.Errorf("engine: load experiment approval: %w", err)
			}
			switch apr.Status {
			case domain.ApprovalPending:
				if isParallelNodeContext(ctx) {
					return &parallelApprovalPause{nodeID: node.ID, approvalID: apr.ID, approvalHash: st.ApprovalHash, toolName: experimentApprovalToolName(st.ToolCall, input.Kind)}
				}
				return errWaitingApproval
			case domain.ApprovalApproved:
				merged, merr := withExperimentApprovalInput(dispatchInput, apr.ID, st.ApprovalHash)
				if merr != nil {
					return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: inject experiment approval: %w", merr))
				}
				dispatchInput = merged
				node.InputJSON = merged
				if err := e.markNodeRunning(ctx, run, node); err != nil {
					return err
				}
			case domain.ApprovalDenied, domain.ApprovalExpired:
				reason := strings.TrimSpace(apr.Reason)
				if reason == "" {
					if apr.Status == domain.ApprovalExpired {
						reason = "approval expired"
					} else {
						reason = "approval denied by operator"
					}
				}
				return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: experiment approval %q was %s: %s", apr.ID, apr.Status, reason))
			default:
				return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: experiment approval %q has unsupported status %q", apr.ID, apr.Status))
			}
		} else if err := e.markNodeRunning(ctx, run, node); err != nil {
			return err
		}
		if err := e.ExperimentKinds.Dispatch(ctx, input.Kind, run, node, dispatchInput); err != nil {
			var stepErr *emulation.StepUpRequiredError
			if errors.As(err, &stepErr) && stepErr != nil {
				return e.handleExperimentStepUp(ctx, run, node, input.Kind, stepErr)
			}
			return e.handleNodeExecutionError(ctx, run, node, err)
		}
		return e.markNodeDone(ctx, run, node, `{"status":"done","node_type":"experiment"}`, map[string]any{
			"experiment_kind": input.Kind,
		})
	}
	var handler NodeHandler
	if e.NodeHandlers != nil {
		handler = e.NodeHandlers[node.Type]
	}
	if handler == nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: no node handler registered for node type %q", node.Type))
	}
	metric := ""
	switch node.Type {
	case domain.NodeSession:
		metric = domain.CapMetricSessions
	case domain.NodeVM:
		metric = domain.CapMetricVMs
	}
	if err := e.markNodeRunning(ctx, run, node); err != nil {
		return err
	}
	if metric != "" && !nodeHasCapReservation(node, metric) {
		if err := e.reserveNodeCap(ctx, run, node, metric); err != nil {
			return err
		}
	}
	var outputJSON string
	if withOut, ok := handler.(NodeHandlerWithOutput); ok {
		out, herr := withOut.HandleWithOutput(ctx, *run, *node)
		if herr != nil {
			return e.handleNodeExecutionError(ctx, run, node, herr)
		}
		if strings.TrimSpace(out) == "" {
			out = `{"status":"done"}`
		}
		outputJSON = out
	} else {
		if err := handler.Handle(ctx, *run, *node); err != nil {
			return e.handleNodeExecutionError(ctx, run, node, err)
		}
		output, err := json.Marshal(map[string]any{
			"status":    "done",
			"node_type": string(node.Type),
		})
		if err != nil {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: encode node handler output: %w", err))
		}
		outputJSON = string(output)
	}
	return e.markNodeDone(ctx, run, node, outputJSON, nil)
}

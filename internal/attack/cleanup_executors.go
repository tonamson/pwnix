package attack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// CleanupExecutor matches the U1 engine.CleanupExecutor contract structurally
// so the attack registry can be registered without an attack<->engine cycle.
type CleanupExecutor interface {
	Execute(ctx context.Context, action domain.CleanupAction) (resultArtifactID, attestationJSON string, err error)
}

type redactedCleanupError struct {
	err error
	msg string
}

func (e *redactedCleanupError) Error() string { return e.msg }
func (e *redactedCleanupError) Unwrap() error { return e.err }

// CleanupExecutorFunc adapts a function to CleanupExecutor.
type CleanupExecutorFunc func(ctx context.Context, action domain.CleanupAction) (string, string, error)

func (f CleanupExecutorFunc) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	if f == nil {
		return "", "", errors.New("cleanup: executor is nil")
	}
	return f(ctx, action)
}

// CleanupCommandRequest is the bounded rollback action passed to a
// CleanupCommandRunner. It carries only non-secret metadata and the validated
// rollback spec; secrets are referenced only by credential_ref IDs resolved by
// the runner at execution time.
type CleanupCommandRequest struct {
	Action      domain.CleanupAction
	Kind        domain.CleanupKind
	SessionID   string
	ContainerID string
	Provider    string
	Platform    string
	Target      string
	Host        string
	Argv        []string
	Command     string
	Script      string
	Verify      bool
	Spec        map[string]any
}

// CleanupCommandResult is the bounded, redacted result of one rollback
// command. Verified means the runner checked the rollback/absence condition;
// Present when non-nil reports whether the target still existed.
type CleanupCommandResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
	Verified bool
	Present  *bool
}

// CleanupCommandRunner executes an approved Linux/Windows session command or
// tool transport rollback. Implementations must be bounded and redact output.
type CleanupCommandRunner interface {
	RunCommand(ctx context.Context, req CleanupCommandRequest) (CleanupCommandResult, error)
}

// CloudCleanupExecutor delegates cloud_resource cleanup to Task 10's cloud
// cleanup executor.
type CloudCleanupExecutor interface {
	Execute(ctx context.Context, action domain.CleanupAction) (string, string, error)
}

// SessionStopper stops/cleans a service session (services.Manager satisfies
// this interface) including pivot routes and C2 teardown verification.
type SessionStopper interface {
	Stop(ctx context.Context, sessionID, reason string) error
}

// CleanupExecutors is the U3 registry implementing rollback/cleanup for all
// domain.CleanupKind values: session, persistence, account, cloud_resource,
// file, dns and other. All executors are idempotent, bounded by Timeout, scope
// validated for host targets, redact outputs/attestations and update linked
// persistence_items.rollback_status.
type CleanupExecutors struct {
	Store          *store.Store
	Redactor       *vault.Redactor
	Now            func() time.Time
	Timeout        time.Duration
	Artifacts      *artifacts.Store
	SessionStopper SessionStopper
	CommandRunner  CleanupCommandRunner
	CloudCleanup   CloudCleanupExecutor
	Runtimes       map[string]runtime.RuntimeProvider
	// AllowedOtherExecutors is the explicit allowlist for CleanupKindOther
	// rollback specs. Nil defaults to {"session_command"}.
	AllowedOtherExecutors map[string]bool
}

// AllCleanupKinds returns every domain.CleanupKind in deterministic order.
func AllCleanupKinds() []domain.CleanupKind {
	return []domain.CleanupKind{
		domain.CleanupKindPersistence,
		domain.CleanupKindAccount,
		domain.CleanupKindCloudResource,
		domain.CleanupKindFile,
		domain.CleanupKindDNS,
		domain.CleanupKindOther,
		domain.CleanupKindSession,
	}
}

// NewCleanupExecutors builds a registry with defaults. Callers inject the
// command runner, session stopper and cloud delegate as wiring becomes
// available; missing required delegates fail closed per kind.
func NewCleanupExecutors(st *store.Store, redactor *vault.Redactor, now func() time.Time) *CleanupExecutors {
	return &CleanupExecutors{Store: st, Redactor: redactor, Now: now}
}

func (c *CleanupExecutors) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *CleanupExecutors) redactor() *vault.Redactor {
	if c != nil && c.Redactor != nil {
		return c.Redactor.Clone()
	}
	return vault.NewRedactor()
}

func (c *CleanupExecutors) timeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return c.Timeout
	}
	return 30 * time.Second
}

// CleanupExecutorBinding is a per-kind executor wrapper returned by
// CleanupExecutors.ExecutorFor. Engine wiring uses it to detect executors that
// already belong to the same registry and must not be re-wrapped as delegates.
type CleanupExecutorBinding struct {
	executors *CleanupExecutors
	kind      domain.CleanupKind
}

func (b *CleanupExecutorBinding) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	if b == nil || b.executors == nil {
		return "", "", errors.New("cleanup: executor binding is not configured")
	}
	if action.Kind != b.kind {
		return "", "", fmt.Errorf("cleanup: executor for kind %q received action kind %q", b.kind, action.Kind)
	}
	return b.executors.Execute(ctx, action)
}

// ExecutorFor returns a CleanupExecutor bound to kind. Unknown kinds fail
// closed with a clear error (never silently skipped).
func (c *CleanupExecutors) ExecutorFor(kind domain.CleanupKind) (CleanupExecutor, error) {
	if !kind.Valid() {
		return nil, fmt.Errorf("cleanup: unknown cleanup kind %q", kind)
	}
	return &CleanupExecutorBinding{executors: c, kind: kind}, nil
}

// Executors returns the registry map for every domain.CleanupKind.
func (c *CleanupExecutors) Executors() (map[domain.CleanupKind]CleanupExecutor, error) {
	out := make(map[domain.CleanupKind]CleanupExecutor, 7)
	for _, kind := range AllCleanupKinds() {
		ex, err := c.ExecutorFor(kind)
		if err != nil {
			return nil, err
		}
		out[kind] = ex
	}
	return out, nil
}

// Execute dispatches one cleanup action by kind. Success/failure updates any
// persistence_item linked to the cleanup action (pending/failed -> done or
// failed). Errors are redacted before return; attestations are secret-free.
func (c *CleanupExecutors) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	if c == nil {
		return "", "", errors.New("cleanup: cleanup executors are not configured")
	}
	if c.Store == nil {
		return "", "", errors.New("cleanup: store is not configured")
	}
	if !action.Kind.Valid() {
		return "", "", fmt.Errorf("cleanup: unknown cleanup kind %q", action.Kind)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	execCtx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	var artifactID, attestation string
	var err error
	switch action.Kind {
	case domain.CleanupKindSession:
		artifactID, attestation, err = c.executeSession(execCtx, action)
	case domain.CleanupKindCloudResource:
		artifactID, attestation, err = c.executeCloudDelegate(execCtx, action)
	case domain.CleanupKindPersistence, domain.CleanupKindAccount, domain.CleanupKindFile, domain.CleanupKindDNS, domain.CleanupKindOther:
		artifactID, attestation, err = c.executeCommandKind(execCtx, action)
	default:
		err = fmt.Errorf("cleanup: unknown cleanup kind %q", action.Kind)
	}
	if err != nil {
		safe := &redactedCleanupError{err: err, msg: sanitizeCleanupText(c.redactor(), err.Error(), 1024)}
		statusCtx, statusCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer statusCancel()
		if serr := c.setRollbackStatus(statusCtx, action, domain.RollbackStatusFailed); serr != nil {
			return "", "", errors.Join(safe, fmt.Errorf("cleanup: update rollback status failed: %w", serr))
		}
		return "", "", safe
	}
	cleanAtt, serr := c.sanitizeAttestation(action, attestation)
	if serr != nil {
		statusCtx, statusCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer statusCancel()
		_ = c.setRollbackStatus(statusCtx, action, domain.RollbackStatusFailed)
		return "", "", serr
	}
	if serr := c.setRollbackStatus(ctx, action, domain.RollbackStatusDone); serr != nil {
		return "", "", fmt.Errorf("cleanup: update rollback status failed: %w", serr)
	}
	return artifactID, cleanAtt, nil
}

// setRollbackStatus keeps persistence_items.rollback_status in sync with the
// cleanup action for this kind. Terminal done/not_required items are never
// downgraded; same-status updates are idempotent.
func (c *CleanupExecutors) setRollbackStatus(ctx context.Context, action domain.CleanupAction, status domain.RollbackStatus) error {
	if c == nil || c.Store == nil || strings.TrimSpace(action.RunID) == "" {
		return nil
	}
	items, err := c.Store.ListPersistenceItemsByRun(ctx, action.RunID)
	if err != nil {
		return fmt.Errorf("cleanup: list persistence items: %w", err)
	}
	for _, item := range items {
		if item.CleanupActionID != action.ID {
			continue
		}
		if item.RollbackStatus == status || item.RollbackStatus == domain.RollbackStatusNotRequired {
			continue
		}
		if item.RollbackStatus == domain.RollbackStatusDone && status == domain.RollbackStatusFailed {
			continue
		}
		if item.RollbackStatus == domain.RollbackStatusPending && status == domain.RollbackStatusPending {
			continue
		}
		if !item.RollbackStatus.CanTransitionTo(status) {
			continue
		}
		if err := c.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, status); err != nil {
			if errors.Is(err, store.ErrConflict) {
				continue
			}
			return fmt.Errorf("cleanup: update persistence item %s rollback status: %w", item.ID, err)
		}
	}
	return nil
}

func (c *CleanupExecutors) sanitizeAttestation(action domain.CleanupAction, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "{}"
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return "", fmt.Errorf("cleanup: invalid attestation JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return "", errors.New("cleanup: attestation JSON must be a single object")
	}
	if obj == nil {
		return "", errors.New("cleanup: attestation JSON must be an object")
	}
	sanitized := redactCleanupJSON(obj, c.redactor())
	b, err := json.Marshal(sanitized)
	if err != nil {
		return "", fmt.Errorf("cleanup: encode attestation: %w", err)
	}
	probe := action
	probe.AttestationJSON = string(b)
	if probe.CommandJSON == "" {
		probe.CommandJSON = "{}"
	}
	if err := probe.Validate(); err != nil {
		return "", fmt.Errorf("cleanup: invalid attestation: %w", err)
	}
	return string(b), nil
}

func (c *CleanupExecutors) writeOutputArtifact(ctx context.Context, action domain.CleanupAction, output map[string]any) (string, error) {
	if c == nil || c.Artifacts == nil {
		return "", nil
	}
	red := c.redactor()
	sanitized := redactCleanupJSONAny(output, red)
	b, err := json.Marshal(sanitized)
	if err != nil {
		return "", fmt.Errorf("cleanup: encode output artifact: %w", err)
	}
	rec, err := c.Artifacts.Put(ctx, action.RunID, "cleanup:"+string(action.Kind), domain.ArtifactUntrusted, "application/json", b)
	if err != nil {
		return "", fmt.Errorf("cleanup: write output artifact: %w", err)
	}
	return rec.ID, nil
}

func (c *CleanupExecutors) executeCloudDelegate(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	if c.CloudCleanup == nil {
		return "", "", fmt.Errorf("cleanup: cloud_resource cleanup executor is not configured")
	}
	artifactID, attestation, err := c.CloudCleanup.Execute(ctx, action)
	if err != nil {
		return "", "", err
	}
	return artifactID, attestation, nil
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

func sessionRemoveFlag(meta map[string]any) (bool, error) {
	raw, ok := meta["remove"]
	if !ok || raw == nil {
		return true, nil
	}
	remove, ok := raw.(bool)
	if !ok {
		return false, errors.New("cleanup: session cleanup remove must be a boolean")
	}
	return remove, nil
}

func decodeCleanupAttestation(raw string) (map[string]any, error) {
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

func (c *CleanupExecutors) serviceSessionAttestation(ctx context.Context, action domain.CleanupAction, after *domain.Session, profile, verifiedAt, artifactID string) (map[string]any, string, error) {
	stored, err := c.Store.GetCleanupAction(ctx, action.ID)
	if err != nil {
		return nil, "", fmt.Errorf("cleanup: load service cleanup action %s: %w", action.ID, err)
	}
	att, err := decodeCleanupAttestation(stored.AttestationJSON)
	if err != nil {
		return nil, "", fmt.Errorf("cleanup: service cleanup attestation for action %s is invalid: %w", action.ID, err)
	}
	verified, _ := att["verified"].(bool)
	if !verified {
		return nil, "", fmt.Errorf("cleanup: service session %s cleanup action %s is not verified", after.ID, action.ID)
	}
	if tv, ok := att["teardown_verified"].(bool); ok && !tv {
		return nil, "", fmt.Errorf("cleanup: service session %s cleanup teardown is not verified", after.ID)
	}
	if sid, ok := att["session_id"].(string); ok && sid != "" && sid != after.ID {
		return nil, "", fmt.Errorf("cleanup: service cleanup attestation session %s does not match %s", sid, after.ID)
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
	if _, ok := att["status"]; !ok {
		att["status"] = string(after.Status)
	}
	if _, ok := att["verified_at"]; !ok {
		att["verified_at"] = verifiedAt
	}
	if artifactID != "" {
		att["output_artifact_id"] = artifactID
	}
	b, err := json.Marshal(att)
	if err != nil {
		return nil, "", fmt.Errorf("cleanup: encode service cleanup attestation: %w", err)
	}
	return att, string(b), nil
}

func (c *CleanupExecutors) executeSession(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	var meta map[string]any
	if strings.TrimSpace(action.CommandJSON) != "" && strings.TrimSpace(action.CommandJSON) != "{}" {
		dec := json.NewDecoder(strings.NewReader(action.CommandJSON))
		dec.UseNumber()
		if err := dec.Decode(&meta); err != nil {
			return "", "", fmt.Errorf("cleanup: decode session cleanup spec: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return "", "", errors.New("cleanup: session cleanup spec has trailing data")
		}
	}
	remove, rerr := sessionRemoveFlag(meta)
	if rerr != nil {
		return "", "", rerr
	}
	sessionID := specStringValue(meta, "session_id")
	if sessionID == "" && strings.HasPrefix(strings.TrimSpace(action.TargetRef), "session:") {
		sessionID = strings.TrimPrefix(strings.TrimSpace(action.TargetRef), "session:")
	}
	containerID := specStringValue(meta, "container_id", "workload_id", "id")
	if containerID == "" {
		target := strings.TrimSpace(action.TargetRef)
		if strings.HasPrefix(target, "container:") {
			containerID = strings.TrimPrefix(target, "container:")
		} else if strings.HasPrefix(target, "cid:") {
			containerID = strings.TrimPrefix(target, "cid:")
		}
	}
	providerName := specStringValue(meta, "provider", "runtime")
	verifiedAt := c.now().Format(time.RFC3339Nano)
	output := map[string]any{
		"kind": "session", "target_ref": action.TargetRef, "verified_at": verifiedAt,
	}

	var sess *domain.Session
	if sessionID != "" {
		loaded, err := c.Store.GetSession(ctx, sessionID)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) || containerID == "" {
				return "", "", fmt.Errorf("cleanup: load session %s: %w", sessionID, err)
			}
		} else {
			sess = loaded
			if berr := validateCleanupSessionBinding(action, sess); berr != nil {
				return "", "", berr
			}
			profile := domain.ServiceProfileFromSessionMetadata(sess.MetadataJSON)
			if sess.Status == domain.SessionStatusCleaned {
				output["executor"] = "session_service"
				output["session_id"] = sess.ID
				output["status"] = "cleaned"
				output["verified"] = true
				output["already_cleaned"] = true
				if profile != "" {
					output["service_profile"] = profile
				}
				artifactID, aerr := c.writeOutputArtifact(ctx, action, output)
				if aerr != nil {
					return "", "", aerr
				}
				att := map[string]any{
					"executor": "session_service", "kind": "session", "target_ref": action.TargetRef,
					"session_id": sess.ID, "status": "cleaned", "verified": true,
					"verified_at": verifiedAt, "already_cleaned": true,
				}
				if profile != "" {
					att["service_profile"] = profile
				}
				if stored, gerr := c.Store.GetCleanupAction(ctx, action.ID); gerr == nil {
					if preserved, derr := decodeCleanupAttestation(stored.AttestationJSON); derr == nil {
						if verified, _ := preserved["verified"].(bool); verified {
							for k, v := range preserved {
								att[k] = v
							}
							att["executor"] = "session_service"
							att["kind"] = "session"
							att["already_cleaned"] = true
							att["verified"] = true
						}
					}
				}
				if artifactID != "" {
					att["output_artifact_id"] = artifactID
				}
				b, _ := json.Marshal(att)
				return artifactID, string(b), nil
			}
			if containerID == "" {
				containerID = sess.ContainerID
				if containerID == "" {
					containerID = sess.VMID
				}
			}
			metaNode := specStringValue(meta, "node_id")
			if metaNode != "" && sess.NodeID != "" && metaNode != sess.NodeID {
				return "", "", fmt.Errorf("cleanup: session %s node_id mismatch (%s != %s)", sess.ID, metaNode, sess.NodeID)
			}
			metaImage := specStringValue(meta, "image_ref")
			if metaImage != "" && sess.ImageRef != "" && metaImage != sess.ImageRef {
				return "", "", fmt.Errorf("cleanup: session %s image_ref mismatch", sess.ID)
			}
			if providerName == "" {
				providerName = string(sess.Provider)
			}
			if profile != "" {
				if c.SessionStopper == nil {
					return "", "", fmt.Errorf("cleanup: session stopper is not configured for service session %s (%s)", sess.ID, profile)
				}
				if err := c.SessionStopper.Stop(ctx, sess.ID, "cleanup"); err != nil {
					return "", "", fmt.Errorf("cleanup: stop service session %s: %w", sess.ID, err)
				}
				after, gerr := c.Store.GetSession(ctx, sess.ID)
				if gerr != nil {
					return "", "", fmt.Errorf("cleanup: verify service session %s: %w", sess.ID, gerr)
				}
				if after.Status != domain.SessionStatusCleaned && after.Status != domain.SessionStatusStopped {
					return "", "", fmt.Errorf("cleanup: service session %s not cleaned (status %s)", sess.ID, after.Status)
				}
				output["executor"] = "session_service"
				output["session_id"] = sess.ID
				output["service_profile"] = profile
				output["status"] = string(after.Status)
				output["verified"] = true
				artifactID, aerr := c.writeOutputArtifact(ctx, action, output)
				if aerr != nil {
					return "", "", aerr
				}
				att, attJSON, aerr := c.serviceSessionAttestation(ctx, action, after, profile, verifiedAt, artifactID)
				if aerr != nil {
					return "", "", aerr
				}
				if routes, _ := att["routes_cleaned"].(bool); routes {
					output["routes_cleaned"] = true
				}
				return artifactID, attJSON, nil
			}
		}
	}
	if containerID == "" {
		return "", "", errors.New("cleanup: session cleanup requires session_id or container_id")
	}
	if providerName == "" {
		providerName = "dind"
	}
	provider := c.Runtimes[providerName]
	if provider == nil {
		return "", "", fmt.Errorf("cleanup: runtime provider %q is not configured", providerName)
	}
	engID := action.EngagementID
	runID := action.RunID
	nodeID := specStringValue(meta, "node_id")
	imageRef := specStringValue(meta, "image_ref")
	refSessionID := sessionID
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
		if imageRef == "" {
			imageRef = sess.ImageRef
		}
		if refSessionID == "" {
			refSessionID = sess.ID
		}
	}
	kind := runtime.KindSession
	if providerName == runtime.ProviderQEMU {
		kind = runtime.KindVM
		if remove {
			var missing []string
			for name, value := range map[string]string{
				"engagement_id": engID, "run_id": runID, "node_id": nodeID,
				"session_id": refSessionID, "image_ref": imageRef,
			} {
				if strings.TrimSpace(value) == "" {
					missing = append(missing, name)
				}
			}
			if len(missing) > 0 {
				return "", "", fmt.Errorf("cleanup: qemu session cleanup requires complete workload identity (missing %s)", strings.Join(sortedStrings(missing), ", "))
			}
		}
	}
	ref := runtime.WorkloadRef{
		ID: containerID, Provider: providerName, EngagementID: engID,
		RunID: runID, NodeID: nodeID, SessionID: refSessionID, Kind: kind,
		ImageRef: imageRef, Cleanup: runtime.CleanupSpec{Remove: remove},
	}
	if err := provider.Cleanup(ctx, ref); err != nil {
		return "", "", fmt.Errorf("cleanup: runtime cleanup %s: %w", containerID, err)
	}
	if sessionID != "" {
		if current, gerr := c.Store.GetSession(ctx, sessionID); gerr == nil && current.Status != domain.SessionStatusCleaned {
			if berr := validateCleanupSessionBinding(action, current); berr != nil {
				return "", "", berr
			}
			now := c.now()
			current.Status = domain.SessionStatusCleaned
			if current.Status.CanTransitionTo(domain.SessionStatusCleaned) {
				current.StoppedAt = now
				current.UpdatedAt = now
				if uerr := c.Store.UpdateSession(ctx, *current); uerr != nil {
					return "", "", fmt.Errorf("cleanup: mark session %s cleaned: %w", sessionID, uerr)
				}
			}
		}
	}
	output["executor"] = "session_runtime"
	output["container_id"] = containerID
	output["provider"] = providerName
	output["kind"] = string(kind)
	output["remove"] = remove
	output["verified"] = true
	if nodeID != "" {
		output["node_id"] = nodeID
	}
	if imageRef != "" {
		output["image_ref"] = imageRef
	}
	artifactID, aerr := c.writeOutputArtifact(ctx, action, output)
	if aerr != nil {
		return "", "", aerr
	}
	att := map[string]any{
		"executor": "session_runtime", "kind": "session", "target_ref": action.TargetRef,
		"container_id": containerID, "provider": providerName, "workload_kind": string(kind),
		"remove": remove, "status": "cleaned", "verified": true, "verified_at": verifiedAt,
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
	if artifactID != "" {
		att["output_artifact_id"] = artifactID
	}
	b, _ := json.Marshal(att)
	return artifactID, string(b), nil
}

func sortedStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

type rollbackVerify struct {
	Type    string
	Value   string
	Argv    []string
	Command string
}

type parsedRollbackSpec struct {
	raw         map[string]any
	Executor    string
	SessionID   string
	ContainerID string
	Provider    string
	Platform    string
	Host        string
	Target      string
	TargetPort  int
	Argv        []string
	Command     string
	Script      string
	Verify      *rollbackVerify
	Marker      string
}

func parseCleanupSpec(kind domain.CleanupKind, raw string, red *vault.Redactor) (*parsedRollbackSpec, string, error) {
	canonical, err := prepareCleanupCommandJSON(kind, raw, red)
	if err != nil {
		return nil, "", err
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(canonical))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return nil, "", fmt.Errorf("cleanup: decode rollback spec: %w", err)
	}
	spec := &parsedRollbackSpec{
		raw:         obj,
		Executor:    strings.ToLower(specStringValue(obj, "executor")),
		SessionID:   specStringValue(obj, "session_id"),
		ContainerID: specStringValue(obj, "container_id", "workload_id"),
		Provider:    specStringValue(obj, "provider"),
		Platform:    strings.ToLower(specStringValue(obj, "platform")),
		Host:        specStringValue(obj, "host", "scope_target", "target_host"),
		Target:      specStringValue(obj, "target"),
		Marker:      specStringValue(obj, "marker", "verify_marker"),
	}
	if spec.Platform != "" && spec.Platform != "linux" && spec.Platform != "windows" {
		return nil, "", fmt.Errorf("cleanup: unsupported rollback platform %q", spec.Platform)
	}
	if rawPort, ok := obj["target_port"]; ok {
		if n, perr := intFromSpec(rawPort); perr == nil {
			spec.TargetPort = int(n)
		} else {
			return nil, "", errors.New("cleanup: target_port must be an integer")
		}
	}
	if rawPort, ok := obj["scope_port"]; ok {
		if n, perr := intFromSpec(rawPort); perr == nil {
			spec.TargetPort = int(n)
		} else {
			return nil, "", errors.New("cleanup: scope_port must be an integer")
		}
	}
	if spec.TargetPort < 0 || spec.TargetPort > 65535 {
		return nil, "", errors.New("cleanup: target port out of range")
	}
	if rawArgv, ok := obj["argv"]; ok {
		argv, aerr := parseSpecArgv(rawArgv)
		if aerr != nil {
			return nil, "", aerr
		}
		spec.Argv = argv
	}
	spec.Command, err = parseSpecText(obj, "command", 8192)
	if err != nil {
		return nil, "", err
	}
	spec.Script, err = parseSpecText(obj, "script", 16384)
	if err != nil {
		return nil, "", err
	}
	if v, verr := parseVerifySpec(obj, spec.Marker); verr != nil {
		return nil, "", verr
	} else {
		spec.Verify = v
	}
	if spec.Executor == "cloud" && !kind.Valid() {
		return nil, "", fmt.Errorf("cleanup: unknown cleanup kind %q", kind)
	}
	return spec, canonical, nil
}

func intFromSpec(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return n.Int64()
	case float64:
		if float64(int64(n)) != n {
			return 0, errors.New("not an integer")
		}
		return int64(n), nil
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	default:
		return 0, errors.New("not an integer")
	}
}

func parseSpecText(obj map[string]any, key string, max int) (string, error) {
	raw, ok := obj[key]
	if !ok || raw == nil {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("cleanup: %s must be a string", key)
	}
	if len(s) > max {
		return "", fmt.Errorf("cleanup: %s exceeds %d bytes", key, max)
	}
	if strings.ContainsRune(s, '\x00') || strings.ContainsAny(s, "\r") {
		return "", fmt.Errorf("cleanup: %s contains control characters", key)
	}
	return s, nil
}

func parseSpecArgv(raw any) ([]string, error) {
	var arr []any
	switch v := raw.(type) {
	case []any:
		arr = v
	case []string:
		arr = make([]any, len(v))
		for i, s := range v {
			arr[i] = s
		}
	default:
		return nil, errors.New("cleanup: argv must be an array of strings")
	}
	if len(arr) == 0 || len(arr) > 32 {
		return nil, errors.New("cleanup: argv must contain between 1 and 32 entries")
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok || s == "" || len(s) > 1024 {
			return nil, errors.New("cleanup: argv entries must be non-empty strings up to 1024 bytes")
		}
		if strings.ContainsRune(s, '\x00') || strings.ContainsAny(s, "\r\n") {
			return nil, errors.New("cleanup: argv entry contains control characters")
		}
		out = append(out, s)
	}
	return out, nil
}

func parseVerifySpec(obj map[string]any, markerFallback string) (*rollbackVerify, error) {
	v := &rollbackVerify{}
	if raw, ok := obj["verify"]; ok && raw != nil {
		switch x := raw.(type) {
		case string:
			v.Type = strings.ToLower(strings.TrimSpace(x))
		case map[string]any:
			v.Type = strings.ToLower(strings.TrimSpace(specStringValue(x, "type", "kind", "op")))
			v.Value = specStringValue(x, "value", "marker")
			v.Command = specStringValue(x, "command")
			if rawArgv, ok := x["argv"]; ok {
				argv, err := parseSpecArgv(rawArgv)
				if err != nil {
					return nil, err
				}
				v.Argv = argv
			}
		default:
			return nil, errors.New("cleanup: verify must be a string or object")
		}
	}
	if t := specStringValue(obj, "verify_type"); t != "" {
		v.Type = strings.ToLower(t)
	}
	if v.Value == "" {
		v.Value = specStringValue(obj, "verify_value")
	}
	if v.Value == "" {
		v.Value = specStringValue(obj, "verify_marker", "marker")
	}
	if v.Value == "" {
		v.Value = markerFallback
	}
	if v.Command == "" {
		v.Command = specStringValue(obj, "verify_command")
	}
	if len(v.Argv) == 0 {
		if rawArgv, ok := obj["verify_argv"]; ok {
			argv, err := parseSpecArgv(rawArgv)
			if err != nil {
				return nil, err
			}
			v.Argv = argv
		}
	}
	if len(v.Command) > 8192 || strings.ContainsRune(v.Command, '\x00') || strings.Contains(v.Command, "\r") {
		return nil, errors.New("cleanup: verify command is invalid")
	}
	if len(v.Value) > 1024 || strings.ContainsAny(v.Value, "\x00\r\n") {
		return nil, errors.New("cleanup: verify value is invalid")
	}
	if v.Type == "" {
		switch {
		case v.Value != "":
			v.Type = "marker_absent"
		case len(v.Argv) > 0 || strings.TrimSpace(v.Command) != "":
			v.Type = "exit_zero"
		default:
			return nil, nil
		}
	}
	switch v.Type {
	case "marker_absent", "absent", "deleted", "removed", "marker_present", "present", "output_contains", "output_not_contains", "exit_zero":
	default:
		return nil, fmt.Errorf("cleanup: unknown verify type %q", v.Type)
	}
	if (v.Type == "marker_present" || v.Type == "present" || v.Type == "output_contains" || v.Type == "output_not_contains") && strings.TrimSpace(v.Value) == "" {
		return nil, fmt.Errorf("cleanup: verify type %q requires a value", v.Type)
	}
	return v, nil
}

func (c *CleanupExecutors) validateRollbackExecutor(kind domain.CleanupKind, executor string) error {
	if kind == domain.CleanupKindOther {
		if executor == "" {
			return errors.New("cleanup: other cleanup requires an explicit allowlisted executor")
		}
		allowed := c.AllowedOtherExecutors
		if len(allowed) == 0 {
			allowed = map[string]bool{"session_command": true}
		}
		if !allowed[executor] {
			return fmt.Errorf("cleanup: other cleanup executor %q is not allowlisted", executor)
		}
		return nil
	}
	if executor == "" {
		return nil
	}
	switch executor {
	case "session", "session_command", "command", "winrm", "tool", "dns", "file", "account", "cloud":
		return nil
	}
	return fmt.Errorf("cleanup: unknown rollback executor %q", executor)
}

func (c *CleanupExecutors) executeCommandKind(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	red := c.redactor()
	spec, canonical, err := parseCleanupSpec(action.Kind, action.CommandJSON, red)
	if err != nil {
		return "", "", err
	}
	if action.Kind == domain.CleanupKindDNS {
		if specStringValue(spec.raw, "record", "dns_name", "name", "fqdn") == "" {
			return "", "", errors.New("cleanup: dns rollback spec requires a record/dns_name/name field")
		}
	}
	if err := c.validateRollbackExecutor(action.Kind, spec.Executor); err != nil {
		return "", "", err
	}
	if spec.Executor == "cloud" {
		if c.CloudCleanup == nil {
			return "", "", errors.New("cleanup: cloud cleanup executor is not configured")
		}
		delegated := action
		delegated.CommandJSON = canonical
		return c.CloudCleanup.Execute(ctx, delegated)
	}
	// Apply run/engagement binding to every session-scoped command spec before
	// scope validation or any runner (including injected CommandRunner fakes).
	rollbackSessionID := spec.SessionID
	if rollbackSessionID == "" {
		targetRef := strings.TrimSpace(action.TargetRef)
		for _, prefix := range []string{"session:", "container:", "cid:"} {
			if strings.HasPrefix(targetRef, prefix) {
				rollbackSessionID = strings.TrimSpace(strings.TrimPrefix(targetRef, prefix))
				break
			}
		}
	}
	if rollbackSessionID != "" && c.Store != nil {
		if sess, serr := c.Store.GetSession(ctx, rollbackSessionID); serr == nil && sess != nil {
			if berr := validateCleanupSessionBinding(action, sess); berr != nil {
				return "", "", berr
			}
		} else if serr != nil && !errors.Is(serr, store.ErrNotFound) {
			return "", "", fmt.Errorf("cleanup: load session %s: %w", rollbackSessionID, serr)
		}
	}

	scopeHost := spec.Host
	scopePort := spec.TargetPort
	if scopeHost == "" {
		if spec.Target != "" {
			h, p, isHost, derr := deriveScopeHost(spec.Target)
			if derr != nil {
				return "", "", derr
			}
			if isHost {
				scopeHost = h
				if scopePort <= 0 {
					scopePort = p
				}
			}
		}
	}
	if scopeHost == "" {
		targetRef := strings.TrimSpace(action.TargetRef)
		if targetRef == "" {
			targetRef = spec.Target
		}
		if strings.HasPrefix(targetRef, "session:") || strings.HasPrefix(targetRef, "container:") || strings.HasPrefix(targetRef, "cid:") {
			// Session-scoped command: validate the session belongs to the
			// engagement instead of a host scope rule.
			sid := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(targetRef, "session:"), "container:"), "cid:")
			if spec.SessionID != "" {
				sid = spec.SessionID
			}
			if sid == "" {
				return "", "", errors.New("cleanup: rollback spec requires a scope target")
			}
			sess, serr := c.Store.GetSession(ctx, sid)
			if serr != nil {
				return "", "", fmt.Errorf("cleanup: load session %s for scope validation: %w", sid, serr)
			}
			if berr := validateCleanupSessionBinding(action, sess); berr != nil {
				return "", "", berr
			}
			scopeHost = "session:" + sid
		} else {
			h, p, isHost, derr := deriveScopeHost(targetRef)
			if derr != nil {
				return "", "", derr
			}
			if !isHost {
				return "", "", errors.New("cleanup: rollback spec requires a host/scope_target for scope validation")
			}
			scopeHost = h
			if scopePort <= 0 {
				scopePort = p
			}
		}
	}
	if !strings.HasPrefix(scopeHost, "session:") {
		port := scopePort
		if port <= 0 {
			port = 445
		}
		if err := validateScopeHost(ctx, c.Store, action.EngagementID, scopeHost, port); err != nil {
			return "", "", fmt.Errorf("cleanup: scope validation failed: %w", err)
		}
	}
	if len(spec.Argv) == 0 && strings.TrimSpace(spec.Command) == "" && strings.TrimSpace(spec.Script) == "" {
		return "", "", errors.New("cleanup: rollback spec requires argv, command or script")
	}

	req := CleanupCommandRequest{
		Action: action, Kind: action.Kind, SessionID: spec.SessionID, ContainerID: spec.ContainerID,
		Provider: spec.Provider, Platform: spec.Platform, Target: spec.Target, Host: scopeHost,
		Argv: spec.Argv, Command: spec.Command, Script: spec.Script, Verify: false, Spec: spec.raw,
	}
	execRes, err := c.runCommand(ctx, req)
	if err != nil {
		return "", "", fmt.Errorf("cleanup: rollback command failed: %w", err)
	}
	if execRes.ExitCode != 0 {
		return "", "", fmt.Errorf("cleanup: rollback command exited %d: %s", execRes.ExitCode, redactedResultSnippet(c.redactor(), execRes))
	}
	verifyRes := CleanupCommandResult{ExitCode: 0}
	hasVerifyCommand := false
	if spec.Verify != nil && (len(spec.Verify.Argv) > 0 || strings.TrimSpace(spec.Verify.Command) != "") {
		vreq := req
		vreq.Verify = true
		vreq.Argv = spec.Verify.Argv
		vreq.Command = spec.Verify.Command
		vreq.Script = ""
		verifyRes, err = c.runCommand(ctx, vreq)
		if err != nil {
			return "", "", fmt.Errorf("cleanup: rollback verification command failed: %w", err)
		}
		if verifyRes.ExitCode != 0 {
			return "", "", fmt.Errorf("cleanup: rollback verification exited %d: %s", verifyRes.ExitCode, redactedResultSnippet(c.redactor(), verifyRes))
		}
		hasVerifyCommand = true
	}
	verifyType, verr := evaluateCleanupVerification(spec.Verify, spec.Marker, execRes, verifyRes, hasVerifyCommand)
	if verr != nil {
		return "", "", verr
	}

	output := map[string]any{
		"kind":        string(action.Kind),
		"target_ref":  action.TargetRef,
		"executor":    spec.Executor,
		"verify_type": verifyType,
		"exit_code":   execRes.ExitCode,
		"stdout":      sanitizeCleanupText(red, string(execRes.Stdout), 4096),
		"stderr":      sanitizeCleanupText(red, string(execRes.Stderr), 2048),
		"verified":    true,
		"verified_at": c.now().Format(time.RFC3339Nano),
	}
	if hasVerifyCommand {
		output["verify_stdout"] = sanitizeCleanupText(red, string(verifyRes.Stdout), 4096)
		output["verify_stderr"] = sanitizeCleanupText(red, string(verifyRes.Stderr), 2048)
	}
	artifactID, aerr := c.writeOutputArtifact(ctx, action, output)
	if aerr != nil {
		return "", "", aerr
	}
	att := map[string]any{
		"executor":    rollbackExecutorName(action.Kind, spec.Executor),
		"kind":        string(action.Kind),
		"target_ref":  action.TargetRef,
		"verified":    true,
		"verify_type": verifyType,
		"verified_at": c.now().Format(time.RFC3339Nano),
	}
	if spec.SessionID != "" {
		att["session_id"] = spec.SessionID
	}
	if artifactID != "" {
		att["output_artifact_id"] = artifactID
	}
	if spec.Marker != "" {
		att["marker_sha256"] = sha256Text(spec.Marker)
	}
	b, merr := json.Marshal(att)
	if merr != nil {
		return "", "", fmt.Errorf("cleanup: encode attestation: %w", merr)
	}
	return artifactID, string(b), nil
}

func rollbackExecutorName(kind domain.CleanupKind, executor string) string {
	if executor != "" {
		return executor + "_cleanup"
	}
	switch kind {
	case domain.CleanupKindPersistence:
		return "persistence_rollback"
	case domain.CleanupKindAccount:
		return "account_cleanup"
	case domain.CleanupKindFile:
		return "file_cleanup"
	case domain.CleanupKindDNS:
		return "dns_cleanup"
	case domain.CleanupKindOther:
		return "other_cleanup"
	default:
		return "command_cleanup"
	}
}

func sha256Text(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func redactedResultSnippet(red *vault.Redactor, res CleanupCommandResult) string {
	text := strings.TrimSpace(string(res.Stderr))
	if text == "" {
		text = strings.TrimSpace(string(res.Stdout))
	}
	if text == "" {
		return "no output"
	}
	return sanitizeCleanupText(red, text, 512)
}

func evaluateCleanupVerification(v *rollbackVerify, marker string, execRes, verifyRes CleanupCommandResult, hasVerifyCommand bool) (string, error) {
	if execRes.Present != nil && *execRes.Present {
		return "", errors.New("cleanup: rollback reported target still present")
	}
	if hasVerifyCommand && verifyRes.Present != nil && *verifyRes.Present {
		return "", errors.New("cleanup: verification reported target still present")
	}
	primary := string(execRes.Stdout) + "\n" + string(execRes.Stderr)
	if hasVerifyCommand {
		primary = string(verifyRes.Stdout) + "\n" + string(verifyRes.Stderr)
	}
	verifiedFlag := execRes.Verified || (hasVerifyCommand && verifyRes.Verified)
	verifyType := ""
	value := ""
	if v != nil {
		verifyType = v.Type
		value = v.Value
	}
	if verifyType == "" && marker != "" {
		verifyType = "marker_absent"
		value = marker
	}
	switch verifyType {
	case "":
		if !verifiedFlag {
			return "", errors.New("cleanup: rollback verification required (set verify marker/check or use a verifying command runner)")
		}
		return "runner_verified", nil
	case "exit_zero":
		if hasVerifyCommand && verifyRes.ExitCode != 0 {
			return "", fmt.Errorf("cleanup: verification command exited %d", verifyRes.ExitCode)
		}
		if !hasVerifyCommand && execRes.ExitCode != 0 {
			return "", fmt.Errorf("cleanup: rollback command exited %d", execRes.ExitCode)
		}
		return "exit_zero", nil
	case "marker_absent", "absent", "deleted", "removed":
		if value != "" {
			if strings.Contains(primary, value) {
				return "", errors.New("cleanup: rollback marker is still present")
			}
			return "marker_absent", nil
		}
		if !verifiedFlag && !hasVerifyCommand && (execRes.Present == nil || *execRes.Present) {
			return "", errors.New("cleanup: verification requires a marker or verified absence result")
		}
		return "absence_verified", nil
	case "marker_present", "present":
		if value == "" {
			return "", errors.New("cleanup: marker_present verification requires a value")
		}
		if !strings.Contains(primary, value) {
			return "", errors.New("cleanup: verification marker not found in rollback result")
		}
		return "marker_present", nil
	case "output_contains":
		if value == "" {
			return "", errors.New("cleanup: output_contains verification requires a value")
		}
		if !strings.Contains(primary, value) {
			return "", errors.New("cleanup: rollback output did not contain expected verification value")
		}
		return "output_contains", nil
	case "output_not_contains":
		if value == "" {
			return "", errors.New("cleanup: output_not_contains verification requires a value")
		}
		if strings.Contains(primary, value) {
			return "", errors.New("cleanup: rollback output contained forbidden verification value")
		}
		return "output_not_contains", nil
	default:
		return "", fmt.Errorf("cleanup: unknown verify type %q", verifyType)
	}
}

func (c *CleanupExecutors) runCommand(ctx context.Context, req CleanupCommandRequest) (CleanupCommandResult, error) {
	if c.CommandRunner != nil {
		return c.CommandRunner.RunCommand(ctx, req)
	}
	return runRuntimeCommand(ctx, c.Store, c.Runtimes, req, c.timeout())
}

// RuntimeCommandRunner is the default argv-only rollback runner backed by U1
// sessions and runtime providers. Command/script rollback specs require an
// injected CleanupCommandRunner (Windows/WinRM/tool transport) and fail closed.
type RuntimeCommandRunner struct {
	Store    *store.Store
	Runtimes map[string]runtime.RuntimeProvider
	Timeout  time.Duration
}

func (r *RuntimeCommandRunner) RunCommand(ctx context.Context, req CleanupCommandRequest) (CleanupCommandResult, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return runRuntimeCommand(ctx, r.Store, r.Runtimes, req, timeout)
}

func runRuntimeCommand(ctx context.Context, st *store.Store, runtimes map[string]runtime.RuntimeProvider, req CleanupCommandRequest, timeout time.Duration) (CleanupCommandResult, error) {
	if len(req.Argv) == 0 || strings.TrimSpace(req.Command) != "" || strings.TrimSpace(req.Script) != "" {
		return CleanupCommandResult{}, errors.New("cleanup: command runner is not configured for command/script rollback specs")
	}
	if st == nil {
		return CleanupCommandResult{}, errors.New("cleanup: store is not configured")
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		return CleanupCommandResult{}, errors.New("cleanup: command runner is not configured (rollback spec requires session_id)")
	}
	sess, err := st.GetSession(ctx, sessionID)
	if err != nil {
		return CleanupCommandResult{}, fmt.Errorf("cleanup: load session %s: %w", sessionID, err)
	}
	if berr := validateCleanupSessionBinding(req.Action, sess); berr != nil {
		return CleanupCommandResult{}, berr
	}
	providerName := strings.TrimSpace(req.Provider)
	if providerName == "" {
		providerName = string(sess.Provider)
	}
	rt := runtimes[providerName]
	if rt == nil {
		return CleanupCommandResult{}, fmt.Errorf("cleanup: runtime provider %q is not configured", providerName)
	}
	containerID := strings.TrimSpace(req.ContainerID)
	if containerID == "" {
		containerID = sess.ContainerID
		if containerID == "" {
			containerID = sess.VMID
		}
	}
	if containerID == "" {
		return CleanupCommandResult{}, fmt.Errorf("cleanup: session %s has no runtime workload", sessionID)
	}
	ref := runtime.WorkloadRef{
		ID: containerID, Provider: providerName, EngagementID: sess.EngagementID,
		RunID: sess.RunID, NodeID: sess.NodeID, SessionID: sess.ID,
		Kind: runtime.KindSession, ImageRef: sess.ImageRef,
	}
	res, err := rt.Exec(ctx, ref, req.Argv, runtime.ExecOptions{Timeout: timeout, MaxBytes: 1 << 20})
	if err != nil {
		return CleanupCommandResult{}, err
	}
	return CleanupCommandResult{ExitCode: res.ExitCode, Stdout: res.Stdout, Stderr: res.Stderr}, nil
}

// SweepOrphanPersistence repairs persistence items whose rollback status is
// out of sync with their cleanup action and escalates orphan items with no
// registered cleanup action. It does not execute cleanup actions; use
// engine.Engine.SweepOrphanPersistence for the full terminal-run drain.
type OrphanPersistenceReport struct {
	Repaired  int
	Escalated int
}

func (c *CleanupExecutors) SweepOrphanPersistence(ctx context.Context, engagementID string) (OrphanPersistenceReport, error) {
	report := OrphanPersistenceReport{}
	if c == nil || c.Store == nil {
		return report, errors.New("cleanup: store is not configured")
	}
	engagements, err := c.Store.ListEngagements(ctx)
	if err != nil {
		return report, fmt.Errorf("cleanup: list engagements: %w", err)
	}
	for _, eng := range engagements {
		if engagementID != "" && eng.ID != engagementID {
			continue
		}
		runs, err := c.Store.ListRunsByEngagement(ctx, eng.ID)
		if err != nil {
			return report, fmt.Errorf("cleanup: list runs for engagement %s: %w", eng.ID, err)
		}
		for _, run := range runs {
			items, err := c.Store.ListPersistenceItemsByRun(ctx, run.ID)
			if err != nil {
				return report, fmt.Errorf("cleanup: list persistence items for run %s: %w", run.ID, err)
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
						if uerr := c.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr == nil {
							report.Escalated++
						}
					}
					continue
				}
				action, aerr := c.Store.GetCleanupAction(ctx, item.CleanupActionID)
				if aerr != nil {
					if errors.Is(aerr, store.ErrNotFound) && item.RollbackStatus != domain.RollbackStatusFailed {
						if item.RollbackStatus.CanTransitionTo(domain.RollbackStatusFailed) {
							if uerr := c.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr == nil {
								report.Escalated++
							}
						}
					}
					continue
				}
				switch action.Status {
				case domain.CleanupStatusDone:
					if item.RollbackStatus != domain.RollbackStatusDone && item.RollbackStatus.CanTransitionTo(domain.RollbackStatusDone) {
						if uerr := c.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusDone); uerr == nil {
							report.Repaired++
						}
					}
				case domain.CleanupStatusFailed, domain.CleanupStatusSkipped:
					if item.RollbackStatus != domain.RollbackStatusFailed && item.RollbackStatus.CanTransitionTo(domain.RollbackStatusFailed) {
						if uerr := c.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr == nil {
							report.Repaired++
						}
					}
				}
			}
		}
	}
	return report, nil
}

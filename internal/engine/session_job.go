package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/egresspolicy"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Session operation identifiers. U1 owns exactly these seven base operations;
// U3 extends the enum with service_action|listener|route through the additive
// SessionOpHandlers registry without changing U1 base op semantics.
const (
	SessionOpStart        = "start"
	SessionOpHealth       = "health"
	SessionOpRotate       = "rotate"
	SessionOpStop         = "stop"
	SessionOpExec         = "exec"
	SessionOpFileUpload   = "file_upload"
	SessionOpFileDownload = "file_download"
)

var baseSessionOps = []string{
	SessionOpStart, SessionOpHealth, SessionOpRotate, SessionOpStop,
	SessionOpExec, SessionOpFileUpload, SessionOpFileDownload,
}

const (
	defaultSessionTTL   = 60 * time.Minute
	maxSessionFileBytes = 1 << 20
	maxSessionExecBytes = 4 << 20
	maxEventSnippet     = 500
)

// SessionOpHandler is the additive extension boundary for later V2 phases
// (for example U3 service_action/listener/route). Base U1 ops are implemented
// directly in ExecuteSessionOp.
type SessionOpHandler func(ctx context.Context, e *Engine, op SessionOpPayload) error

// SessionOpPayload is the durable session_op queue payload. Base U1 ops use
// Op, SessionID, ActionID, ApprovalID and ApprovalHash; the remaining fields
// are reserved for the additive U3 extension boundary and are rejected on U1
// base ops. No plaintext secret ever appears in a payload.
type SessionOpPayload struct {
	Op             string `json:"op"`
	SessionID      string `json:"session_id"`
	ActionID       string `json:"action_id,omitempty"`
	ApprovalID     string `json:"approval_id,omitempty"`
	ApprovalHash   string `json:"approval_hash,omitempty"`
	ServiceProfile string `json:"service_profile,omitempty"`
	Action         string `json:"action,omitempty"`
	InputJSON      string `json:"input_json,omitempty"`
	CredentialRef  string `json:"credential_ref,omitempty"`
	// CapsReserved is an internal additive marker set by the API after it has
	// already incremented sessions/vms caps for a create request so the worker
	// start op does not double-count.
	CapsReserved bool `json:"caps_reserved,omitempty"`
	// ActionCapsReserved is an internal additive marker set by governed
	// callers (U3 session_action tool) after the actions cap was checked or
	// reserved at the tool boundary so Manager.Action does not double-charge.
	ActionCapsReserved bool `json:"action_caps_reserved,omitempty"`
}

// BaseSessionOps returns a copy of the U1 base session operation names.
func BaseSessionOps() []string {
	return append([]string(nil), baseSessionOps...)
}

// IsBaseSessionOp reports whether op is one of the seven U1 base operations.
func IsBaseSessionOp(op string) bool {
	for _, candidate := range baseSessionOps {
		if candidate == op {
			return true
		}
	}
	return false
}

// ValidateSessionOp strictly validates the U1 base session operation payload.
// Unknown ops, malformed ids, mismatched approval pairs, op-specific missing
// action ids and reserved extension fields fail closed.
func ValidateSessionOp(op SessionOpPayload) error {
	if op.Op != strings.TrimSpace(op.Op) || !IsBaseSessionOp(op.Op) {
		return fmt.Errorf("engine: unknown session op %q", op.Op)
	}
	if err := validateSessionOpID("session_id", op.SessionID, true); err != nil {
		return err
	}
	if err := validateSessionOpID("action_id", op.ActionID, false); err != nil {
		return err
	}
	if err := validateSessionOpID("approval_id", op.ApprovalID, false); err != nil {
		return err
	}
	if (op.ApprovalID == "") != (op.ApprovalHash == "") {
		return errors.New("engine: approval_id and approval_hash must be provided together")
	}
	if op.ApprovalHash != "" {
		if len(op.ApprovalHash) > 256 || strings.TrimSpace(op.ApprovalHash) != op.ApprovalHash {
			return errors.New("engine: approval_hash is invalid")
		}
	}
	if op.ServiceProfile != "" || op.Action != "" || op.InputJSON != "" || op.CredentialRef != "" {
		return fmt.Errorf("engine: session op %q does not accept extension fields", op.Op)
	}
	switch op.Op {
	case SessionOpExec, SessionOpFileUpload, SessionOpFileDownload:
		if op.ActionID == "" {
			return fmt.Errorf("engine: session op %q requires action_id", op.Op)
		}
	}
	return nil
}

func validateSessionOpID(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("engine: session %s is required", field)
		}
		return nil
	}
	if strings.TrimSpace(value) != value || len(value) > 256 {
		return fmt.Errorf("engine: session %s is invalid", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("engine: session %s contains a control character", field)
		}
	}
	return nil
}

// EnqueueSessionOp validates op and enqueues a session_op job.
func (e *Engine) EnqueueSessionOp(ctx context.Context, op SessionOpPayload) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if err := e.validateSessionOp(op); err != nil {
		return "", err
	}
	payload, err := json.Marshal(op)
	if err != nil {
		return "", fmt.Errorf("engine: encode session_op job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindSessionOp, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue session_op job: %w", err)
	}
	return id, nil
}

func (e *Engine) validateSessionOp(op SessionOpPayload) error {
	if IsBaseSessionOp(op.Op) {
		return ValidateSessionOp(op)
	}
	if IsU3SessionOp(op.Op) {
		return e.validateServiceSessionOp(op)
	}
	if e != nil && e.SessionOpHandlers != nil {
		if _, ok := e.SessionOpHandlers[op.Op]; ok && op.Op != "" && strings.TrimSpace(op.Op) == op.Op {
			if err := validateSessionOpID("session_id", op.SessionID, true); err != nil {
				return err
			}
			if err := validateSessionOpID("action_id", op.ActionID, false); err != nil {
				return err
			}
			if err := validateSessionOpID("approval_id", op.ApprovalID, false); err != nil {
				return err
			}
			if (op.ApprovalID == "") != (op.ApprovalHash == "") {
				return errors.New("engine: approval_id and approval_hash must be provided together")
			}
			return nil
		}
	}
	return fmt.Errorf("engine: unknown session op %q", op.Op)
}

// ExecuteSessionOp dispatches one validated session_op payload.
func (e *Engine) ExecuteSessionOp(ctx context.Context, op SessionOpPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if err := e.validateSessionOp(op); err != nil {
		return err
	}
	if IsU3SessionOp(op.Op) {
		return e.executeServiceSessionOp(ctx, op)
	}
	if e.Services != nil && e.Store != nil {
		if sess, err := e.Store.GetSession(ctx, op.SessionID); err == nil && services.IsManagedSessionMetadata(sess.MetadataJSON) {
			return e.executeServiceSessionOp(ctx, op)
		}
	}
	switch op.Op {
	case SessionOpStart:
		return e.sessionStart(ctx, op)
	case SessionOpHealth:
		return e.sessionHealth(ctx, op)
	case SessionOpRotate:
		return e.sessionRotate(ctx, op)
	case SessionOpStop:
		return e.sessionStop(ctx, op)
	case SessionOpExec:
		return e.sessionExec(ctx, op)
	case SessionOpFileUpload:
		return e.sessionFileUpload(ctx, op)
	case SessionOpFileDownload:
		return e.sessionFileDownload(ctx, op)
	default:
		if handler := e.SessionOpHandlers[op.Op]; handler != nil {
			return handler(ctx, e, op)
		}
		return fmt.Errorf("engine: unknown session op %q", op.Op)
	}
}

// HandleSessionOp is an additive alias for ExecuteSessionOp used by later
// phase dispatchers.
func (e *Engine) HandleSessionOp(ctx context.Context, op SessionOpPayload) error {
	return e.ExecuteSessionOp(ctx, op)
}

func (e *Engine) sessionTTL() time.Duration {
	if e != nil && e.SessionTTL > 0 {
		return e.SessionTTL
	}
	return defaultSessionTTL
}

func (e *Engine) redactor() *vault.Redactor {
	if e != nil {
		if e.Redactor != nil {
			return e.Redactor
		}
		if e.Vault != nil && e.Vault.Redactor != nil {
			return e.Vault.Redactor
		}
	}
	return vault.NewRedactor()
}

func sessionRunPtr(runID string) *string {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	id := runID
	return &id
}

func (e *Engine) runtimeForSession(s domain.Session) (runtime.RuntimeProvider, error) {
	if e == nil || len(e.Runtimes) == 0 {
		return nil, fmt.Errorf("engine: no runtime provider configured for session provider %q", s.Provider)
	}
	key := string(s.Provider)
	if provider, ok := e.Runtimes[key]; ok && provider != nil {
		return provider, nil
	}
	if key == string(domain.SessionProviderDind) {
		if provider, ok := e.Runtimes[domain.SessionProviderSpecContainer]; ok && provider != nil {
			return provider, nil
		}
	}
	return nil, fmt.Errorf("engine: runtime provider %q is not configured", key)
}

func workloadKindForSession(s domain.Session) runtime.WorkloadKind {
	switch s.Kind {
	case domain.SessionKindVM:
		return runtime.KindVM
	case domain.SessionKindCloudRunner:
		return runtime.KindCloud
	default:
		return runtime.KindSession
	}
}

func (e *Engine) workloadRefForSession(s domain.Session, bindings []runtime.SecretBinding) runtime.WorkloadRef {
	id := s.ContainerID
	if id == "" && s.Provider == domain.SessionProviderQemu {
		id = s.VMID
	}
	expires := s.ExpiresAt
	if expires.IsZero() && !s.CreatedAt.IsZero() {
		expires = s.CreatedAt.Add(e.sessionTTL())
	}
	return runtime.WorkloadRef{
		ID:             id,
		Provider:       string(s.Provider),
		EngagementID:   s.EngagementID,
		RunID:          s.RunID,
		NodeID:         s.NodeID,
		SessionID:      s.ID,
		Kind:           workloadKindForSession(s),
		ImageRef:       s.ImageRef,
		Running:        s.Status == domain.SessionStatusRunning,
		ExpiresAt:      expires,
		Cleanup:        runtime.CleanupSpec{TTL: e.sessionTTL(), Remove: true, ActionsJSON: "{}"},
		SecretBindings: append([]runtime.SecretBinding(nil), bindings...),
	}
}

type sessionMetadata struct {
	raw          map[string]json.RawMessage
	networks     []runtime.NetworkAttachment
	envs         map[string]string
	cmd          []string
	capabilities []string
	secretEnv    map[string]string
	secretFiles  map[string]string
}

func parseSessionMetadata(raw string) (sessionMetadata, error) {
	meta := sessionMetadata{envs: map[string]string{}}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "{}"
	}
	if err := json.Unmarshal([]byte(trimmed), &meta.raw); err != nil {
		return meta, fmt.Errorf("engine: session metadata_json must be a JSON object: %w", err)
	}
	if meta.raw == nil {
		return meta, errors.New("engine: session metadata_json must be a JSON object")
	}
	if v, ok := meta.raw["networks"]; ok && len(v) > 0 && string(v) != "null" {
		var items []json.RawMessage
		if err := json.Unmarshal(v, &items); err != nil {
			return meta, errors.New("engine: session metadata networks must be an array")
		}
		for _, item := range items {
			var s string
			if err := json.Unmarshal(item, &s); err == nil {
				s = strings.TrimSpace(s)
				if s == "" {
					return meta, errors.New("engine: session metadata network must not be empty")
				}
				meta.networks = append(meta.networks, runtime.NetworkAttachment{SegmentID: s})
				continue
			}
			var obj struct {
				SegmentID string `json:"segment_id"`
				NetworkID string `json:"network_id"`
				Network   string `json:"network"`
				Name      string `json:"name"`
				ID        string `json:"id"`
				Alias     string `json:"alias"`
				IP        string `json:"ip"`
			}
			if err := json.Unmarshal(item, &obj); err != nil {
				return meta, errors.New("engine: session metadata network entry is invalid")
			}
			seg := strings.TrimSpace(firstNonEmpty(obj.SegmentID, obj.NetworkID, obj.Network, obj.Name, obj.ID))
			if seg == "" {
				return meta, errors.New("engine: session metadata network entry is missing segment id")
			}
			meta.networks = append(meta.networks, runtime.NetworkAttachment{SegmentID: seg, Alias: strings.TrimSpace(obj.Alias), IP: strings.TrimSpace(obj.IP)})
		}
	}
	for _, key := range []string{"env", "envs"} {
		v, ok := meta.raw[key]
		if !ok || len(v) == 0 || string(v) == "null" {
			continue
		}
		var rawEnv map[string]json.RawMessage
		if err := json.Unmarshal(v, &rawEnv); err != nil {
			return meta, fmt.Errorf("engine: session metadata %s must be an object", key)
		}
		for k, rv := range rawEnv {
			var s string
			if err := json.Unmarshal(rv, &s); err != nil {
				return meta, fmt.Errorf("engine: session metadata %s[%q] must be a string", key, k)
			}
			meta.envs[k] = s
		}
	}
	if v, ok := meta.raw["cmd"]; ok && len(v) > 0 && string(v) != "null" {
		var arr []string
		if err := json.Unmarshal(v, &arr); err == nil {
			meta.cmd = arr
		} else {
			var single string
			if err := json.Unmarshal(v, &single); err != nil || strings.TrimSpace(single) == "" {
				return meta, errors.New("engine: session metadata cmd must be a string array")
			}
			meta.cmd = []string{"/bin/sh", "-c", single}
		}
	}
	if v, ok := meta.raw["capabilities"]; ok && len(v) > 0 && string(v) != "null" {
		var arr []string
		if err := json.Unmarshal(v, &arr); err != nil {
			return meta, errors.New("engine: session metadata capabilities must be a string array")
		}
		meta.capabilities = arr
	}
	for _, key := range []string{"secret_env", "secret_files"} {
		v, ok := meta.raw[key]
		if !ok || len(v) == 0 || string(v) == "null" {
			continue
		}
		var m map[string]string
		if err := json.Unmarshal(v, &m); err != nil {
			return meta, fmt.Errorf("engine: session metadata %s must be an object of strings", key)
		}
		if key == "secret_env" {
			meta.secretEnv = m
		} else {
			meta.secretFiles = m
		}
	}
	return meta, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func parseAllowedCapabilities(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, errors.New("engine: policy allowed_capabilities_json must be a JSON array")
	}
	var caps []string
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return nil, fmt.Errorf("engine: policy allowed_capabilities_json: %w", err)
	}
	for _, c := range caps {
		if c != runtime.CapabilityNetRaw && c != runtime.CapabilityNetAdmin {
			return nil, fmt.Errorf("engine: policy allowed capability %q is not allowlisted", c)
		}
	}
	return caps, nil
}

type resolvedSessionSecrets struct {
	bindings  []runtime.SecretBinding
	plaintext map[string][]byte
	redactor  *vault.Redactor
}

func (e *Engine) resolveSessionSecrets(ctx context.Context, s domain.Session, meta sessionMetadata) (resolvedSessionSecrets, error) {
	res := resolvedSessionSecrets{
		plaintext: map[string][]byte{},
		redactor:  e.redactor().Clone(),
	}
	refs, err := s.SecretRefs()
	if err != nil {
		return res, err
	}
	if len(refs) == 0 {
		return res, nil
	}
	if e.Vault == nil || e.Vault.Store == nil || e.Vault.Sealer == nil {
		return res, fmt.Errorf("%w: vault is not configured", runtime.ErrSecretUnavailable)
	}
	for i, ref := range refs {
		binding := runtime.SecretBinding{CredentialID: ref}
		if envName := strings.TrimSpace(meta.secretEnv[ref]); envName != "" {
			binding.EnvVar = envName
		} else if filePath := strings.TrimSpace(meta.secretFiles[ref]); filePath != "" {
			binding.FilePath = filePath
			binding.FileMode = 0o400
		} else {
			binding.EnvVar = fmt.Sprintf("PWNIX_SECRET_%d", i+1)
		}
		plain, err := e.Vault.Resolve(ctx, ref, s.EngagementID)
		if err != nil {
			if errors.Is(err, vault.ErrCredentialUnavailable) {
				return res, fmt.Errorf("%w: credential binding unavailable", runtime.ErrSecretUnavailable)
			}
			return res, fmt.Errorf("%w: credential resolution failed", runtime.ErrSecretUnavailable)
		}
		if len(plain) == 0 {
			return res, fmt.Errorf("%w: credential binding empty", runtime.ErrSecretUnavailable)
		}
		res.plaintext[ref] = append([]byte(nil), plain...)
		res.redactor.AddSecretBytes(plain)
		res.bindings = append(res.bindings, binding)
	}
	return res, nil
}

func (e *Engine) failSession(ctx context.Context, s *domain.Session, opKind string, cause error, redactor *vault.Redactor) error {
	if redactor == nil {
		redactor = e.redactor()
	}
	safe := redactor.RedactString(cause.Error())
	if len([]rune(safe)) > maxEventSnippet {
		safe = truncateRunes(safe, maxEventSnippet)
	}
	if s.Status != domain.SessionStatusFailed && s.Status != domain.SessionStatusCleaned {
		if err := e.Store.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusFailed, "", ""); err != nil && !errors.Is(err, store.ErrConflict) {
			return errors.Join(cause, fmt.Errorf("engine: mark session failed: %w", err))
		}
	}
	_ = e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_failed", domain.EventActorSystem, e.WorkerID, map[string]any{
		"engagement_id": s.EngagementID,
		"session_id":    s.ID,
		"op":            opKind,
		"error":         safe,
	})
	return cause
}

// failSessionOp fails the session and finalizes any pending start action
// referenced by the operation so direct/queued failures never leave an action
// pending forever.
func (e *Engine) failSessionOp(ctx context.Context, s *domain.Session, op SessionOpPayload, cause error, redactor *vault.Redactor) error {
	if strings.TrimSpace(op.ActionID) != "" {
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), redactor)
	}
	return e.failSession(ctx, s, op.Op, cause, redactor)
}

func (e *Engine) sessionStart(ctx context.Context, op SessionOpPayload) error {
	s, err := e.Store.GetSession(ctx, op.SessionID)
	if err != nil {
		return err
	}
	if s.Status != domain.SessionStatusCreating {
		cause := fmt.Errorf("%w: session %s is %s and cannot be started", store.ErrConflict, s.ID, s.Status)
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	eng, err := e.Store.GetEngagement(ctx, s.EngagementID)
	if err != nil {
		return e.failSessionOp(ctx, s, op, err, nil)
	}
	pol, err := e.loadPolicy(ctx, s.EngagementID)
	if err != nil {
		return e.failSessionOp(ctx, s, op, err, nil)
	}
	// Defense in depth for direct queue enqueue: re-evaluate the session
	// create policy in the worker instead of trusting the API-side check.
	decision := policy.EvaluateV2(policy.ActionContext{
		Tool:        "session_create",
		ActionClass: "session_action",
		Risk:        "medium",
		Engagement:  *eng,
		Policy:      pol,
		SegmentID:   s.SegmentID,
		Now:         e.now(),
	})
	if decision.Decision == policy.DecisionDeny {
		cause := fmt.Errorf("engine: session start denied by policy: %s", decision.Reason)
		return e.failSessionOp(ctx, s, op, cause, nil)
	}
	if decision.Decision == policy.DecisionStepUp && strings.TrimSpace(op.ApprovalID) == "" {
		cause := fmt.Errorf("engine: session start requires step-up approval: %s", decision.Reason)
		return e.failSessionOp(ctx, s, op, cause, nil)
	}
	allowedCaps, err := parseAllowedCapabilities(pol.AllowedCapabilitiesJSON)
	if err != nil {
		return e.failSessionOp(ctx, s, op, err, nil)
	}
	meta, err := parseSessionMetadata(s.MetadataJSON)
	if err != nil {
		return e.failSessionOp(ctx, s, op, err, nil)
	}
	resolved, err := e.resolveSessionSecrets(ctx, *s, meta)
	if err != nil {
		return e.failSessionOp(ctx, s, op, err, nil)
	}
	var egressGrant egresspolicy.SessionGrant
	if e.SessionEgress != nil {
		grant, gerr := e.SessionEgress.ApproveSessionEgress(ctx, egresspolicy.SessionRequest{
			EngagementID: s.EngagementID, RunID: s.RunID, SessionID: s.ID,
			Kind: string(s.Kind), SegmentID: s.SegmentID, L3: strings.TrimSpace(s.SegmentID) != "",
		})
		if gerr != nil {
			return e.failSessionOp(ctx, s, op, gerr, resolved.redactor)
		}
		egressGrant = grant
	}
	if !op.CapsReserved {
		if err := e.reserveSessionCap(ctx, *s, domain.CapMetricSessions); err != nil {
			if errors.Is(err, policy.ErrCapExceeded) {
				return e.failSessionOp(ctx, s, op, err, resolved.redactor)
			}
			return e.failSessionOp(ctx, s, op, err, resolved.redactor)
		}
		if s.Kind == domain.SessionKindVM {
			if err := e.reserveSessionCap(ctx, *s, domain.CapMetricVMs); err != nil {
				return e.failSessionOp(ctx, s, op, err, resolved.redactor)
			}
		}
	}

	rt, err := e.runtimeForSession(*s)
	if err != nil {
		return e.failSessionOp(ctx, s, op, err, resolved.redactor)
	}
	ttl := e.sessionTTL()
	networks := meta.networks
	if len(networks) == 0 && strings.TrimSpace(s.SegmentID) != "" {
		networks = []runtime.NetworkAttachment{{SegmentID: s.SegmentID}}
	}
	envs := meta.envs
	dns := []string(nil)
	if egressGrant.RequireAnonymity {
		networks = []runtime.NetworkAttachment{{SegmentID: egressGrant.NetworkName}}
		cloned := make(map[string]string, len(meta.envs)+3)
		for k, v := range meta.envs {
			cloned[k] = v
		}
		delete(cloned, "NO_PROXY")
		delete(cloned, "no_proxy")
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
			cloned[key] = egressGrant.ProxyURL
		}
		envs = cloned
		dns = []string{"127.0.0.1"}
	}
	spec := runtime.WorkloadSpec{
		EngagementID:        s.EngagementID,
		RunID:               s.RunID,
		NodeID:              s.NodeID,
		SessionID:           s.ID,
		Kind:                workloadKindForSession(*s),
		ImageRef:            s.ImageRef,
		Cmd:                 meta.cmd,
		Networks:            networks,
		Envs:                envs,
		DNS:                 dns,
		SecretBindings:      resolved.bindings,
		Limits:              runtime.ResourceLimits{TTL: ttl, Timeout: ttl},
		Cleanup:             runtime.CleanupSpec{TTL: ttl, Remove: true, ActionsJSON: "{}"},
		Environment:         eng.Environment.Effective(),
		AllowedCapabilities: allowedCaps,
		Capabilities:        meta.capabilities,
		Labels:              map[string]string{"session_id": s.ID},
	}
	ref, err := rt.Create(ctx, spec)
	if err != nil {
		return e.failSessionOp(ctx, s, op, err, resolved.redactor)
	}
	if err := rt.Start(ctx, ref); err != nil {
		cleanupCtx, cancel := detachedContext(ctx)
		_ = rt.Stop(cleanupCtx, ref, true)
		_ = rt.Cleanup(cleanupCtx, ref)
		cancel()
		return e.failSessionOp(ctx, s, op, err, resolved.redactor)
	}
	now := e.now()
	s.Status = domain.SessionStatusRunning
	s.ContainerID = ref.ID
	if s.Provider == domain.SessionProviderQemu || s.Provider == domain.SessionProviderCloud {
		s.VMID = ref.ID
	}
	s.ExpiresAt = now.Add(ttl)
	s.UpdatedAt = now
	s.StoppedAt = time.Time{}
	if err := e.Store.UpdateSession(ctx, *s); err != nil {
		cleanupCtx, cancel := detachedContext(ctx)
		_ = rt.Stop(cleanupCtx, ref, true)
		_ = rt.Cleanup(cleanupCtx, ref)
		cancel()
		return e.failSessionOp(ctx, s, op, err, resolved.redactor)
	}
	_, _ = e.ensureSessionCleanupAction(ctx, *s)
	_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionDone, "", "", resolved.redactor)
	if err := e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_created", domain.EventActorSystem, e.WorkerID, map[string]any{
		"engagement_id": s.EngagementID,
		"session_id":    s.ID,
		"provider":      string(s.Provider),
		"kind":          string(s.Kind),
		"container_id":  ref.ID,
		"image_ref":     s.ImageRef,
		"status":        string(domain.SessionStatusRunning),
		"expires_at":    s.ExpiresAt.UTC().Format(time.RFC3339),
	}); err != nil {
		return err
	}
	return nil
}

func (e *Engine) reserveSessionCap(ctx context.Context, s domain.Session, metric string) error {
	tracker := e.effectiveCapTracker()
	if tracker == nil {
		cause := fmt.Errorf("engine: cap tracker is not configured for %s", metric)
		_ = e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "cap_counter_error", domain.EventActorSystem, "", map[string]any{
			"engagement_id": s.EngagementID,
			"run_id":        s.RunID,
			"session_id":    s.ID,
			"metric":        metric,
			"error":         cause.Error(),
		})
		return cause
	}
	err := tracker.IncrementAndCheck(ctx, s.EngagementID, s.RunID, metric, 1)
	if err == nil {
		return nil
	}
	if errors.Is(err, policy.ErrCapExceeded) {
		capErr := &policy.CapExceededError{Metric: metric}
		if !errors.As(err, &capErr) || capErr == nil {
			capErr = &policy.CapExceededError{Metric: metric}
		}
		_ = e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "cap_reached", domain.EventActorSystem, "", map[string]any{
			"engagement_id": s.EngagementID,
			"run_id":        s.RunID,
			"session_id":    s.ID,
			"metric":        capErr.Metric,
			"limit":         capErr.Limit,
			"value":         capErr.Value,
		})
		return err
	}
	safe := sanitizeCleanupText(err.Error())
	_ = e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "cap_counter_error", domain.EventActorSystem, "", map[string]any{
		"engagement_id": s.EngagementID,
		"run_id":        s.RunID,
		"session_id":    s.ID,
		"metric":        metric,
		"error":         safe,
	})
	return fmt.Errorf("engine: cap check failed for %s: %s", metric, safe)
}

func (e *Engine) sessionHealth(ctx context.Context, op SessionOpPayload) error {
	s, err := e.Store.GetSession(ctx, op.SessionID)
	if err != nil {
		return err
	}
	if s.Status != domain.SessionStatusRunning {
		cause := fmt.Errorf("%w: session %s is %s and not running", store.ErrConflict, s.ID, s.Status)
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	if s.ContainerID == "" {
		cause := fmt.Errorf("%w: session %s has no workload id", store.ErrConflict, s.ID)
		_ = e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_health", domain.EventActorSystem, e.WorkerID, map[string]any{
			"engagement_id": s.EngagementID,
			"session_id":    s.ID,
			"status":        string(domain.SessionStatusFailed),
			"running":       false,
			"error":         "missing_workload",
		})
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return e.failSession(ctx, s, op.Op, cause, nil)
	}
	rt, err := e.runtimeForSession(*s)
	if err != nil {
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", err.Error(), nil)
		return e.failSession(ctx, s, op.Op, err, nil)
	}
	ref := e.workloadRefForSession(*s, nil)
	stats, statsErr := rt.Stats(ctx, ref)
	healthy := statsErr == nil && stats.Running
	health := stats.Health
	if statsErr == nil && !stats.Running {
		healthy = false
	} else if statsErr == nil && health != "" && !isHealthyStatus(health) {
		healthy = false
	}
	if !healthy && statsErr != nil {
		if reconciled, rerr := rt.Reconcile(ctx, s.EngagementID); rerr == nil {
			for _, candidate := range reconciled {
				if candidate.ID == ref.ID || (candidate.SessionID != "" && candidate.SessionID == s.ID) {
					stats = runtime.WorkloadStats{ID: candidate.ID, Running: candidate.Running, Status: string(candidate.Kind)}
					health = stats.Status
					healthy = candidate.Running
					statsErr = nil
					break
				}
			}
		}
	}
	if !healthy {
		var cause error
		if statsErr != nil {
			cause = fmt.Errorf("engine: session %s workload missing or unreachable: %w", s.ID, statsErr)
		} else {
			cause = fmt.Errorf("engine: session %s workload is unhealthy", s.ID)
		}
		_ = e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_health", domain.EventActorSystem, e.WorkerID, map[string]any{
			"engagement_id": s.EngagementID,
			"session_id":    s.ID,
			"status":        string(domain.SessionStatusFailed),
			"running":       false,
			"health":        health,
			"error":         "unhealthy_or_missing",
		})
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return e.failSession(ctx, s, op.Op, cause, nil)
	}
	s.UpdatedAt = e.now()
	if err := e.Store.UpdateSession(ctx, *s); err != nil {
		return err
	}
	_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionDone, "", "", nil)
	return e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_health", domain.EventActorSystem, e.WorkerID, map[string]any{
		"engagement_id": s.EngagementID,
		"session_id":    s.ID,
		"status":        string(domain.SessionStatusRunning),
		"running":       true,
		"health":        health,
		"container_id":  s.ContainerID,
	})
}

func isHealthyStatus(health string) bool {
	switch strings.ToLower(strings.TrimSpace(health)) {
	case "healthy", "running", "up", "ok", "ready":
		return true
	default:
		return false
	}
}

func (e *Engine) sessionRotate(ctx context.Context, op SessionOpPayload) error {
	s, err := e.Store.GetSession(ctx, op.SessionID)
	if err != nil {
		return err
	}
	if s.Status != domain.SessionStatusRunning {
		cause := fmt.Errorf("%w: session %s is %s and not running", store.ErrConflict, s.ID, s.Status)
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	meta, err := parseSessionMetadata(s.MetadataJSON)
	if err != nil {
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", err.Error(), nil)
		return err
	}
	resolved, err := e.resolveSessionSecrets(ctx, *s, meta)
	if err != nil {
		// Fail closed leaving the session untouched.
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", "secret unavailable", nil)
		return err
	}
	filesUpdated := 0
	for _, b := range resolved.bindings {
		if b.FilePath == "" {
			continue
		}
		data := resolved.plaintext[b.CredentialID]
		mode := b.FileMode
		if mode == 0 {
			mode = 0o400
		}
		if err := e.uploadSessionFile(ctx, *s, b.FilePath, data, mode, resolved.bindings); err != nil {
			safe := resolved.redactor.RedactString(err.Error())
			_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", safe, resolved.redactor)
			if errors.Is(err, runtime.ErrUnsupported) {
				return fmt.Errorf("%w: %w: re-inject secret file: %s", runtime.ErrSecretUnavailable, runtime.ErrUnsupported, safe)
			}
			return fmt.Errorf("%w: re-inject secret file: %s", runtime.ErrSecretUnavailable, safe)
		}
		filesUpdated++
	}
	_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionDone, "", "", resolved.redactor)
	return e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_rotated", domain.EventActorSystem, e.WorkerID, map[string]any{
		"engagement_id":    s.EngagementID,
		"session_id":       s.ID,
		"secret_ref_count": len(resolved.bindings),
		"files_updated":    filesUpdated,
	})
}

func (e *Engine) sessionStop(ctx context.Context, op SessionOpPayload) error {
	s, err := e.Store.GetSession(ctx, op.SessionID)
	if err != nil {
		return err
	}
	if s.Status == domain.SessionStatusCleaned {
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionDone, "", "", nil)
		return nil
	}
	action, _ := e.ensureSessionCleanupAction(ctx, *s)
	var runtimeErr error
	if s.ContainerID != "" || s.VMID != "" {
		rt, rerr := e.runtimeForSession(*s)
		if rerr != nil {
			runtimeErr = rerr
		} else {
			ref := e.workloadRefForSession(*s, nil)
			stopErr := rt.Stop(ctx, ref, true)
			cleanupErr := rt.Cleanup(ctx, ref)
			runtimeErr = errors.Join(stopErr, cleanupErr)
		}
	}
	if runtimeErr != nil {
		redactor := e.redactor()
		safe := redactor.RedactString(runtimeErr.Error())
		if action != nil {
			if action.Status == domain.CleanupStatusPending {
				_ = e.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusRunning, "", "{}")
			}
			if action.Status == domain.CleanupStatusPending || action.Status == domain.CleanupStatusRunning {
				att, _ := json.Marshal(map[string]any{"session_id": s.ID, "error": safe})
				_ = e.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusFailed, "", string(att))
			}
		}
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", safe, redactor)
		return e.failSession(ctx, s, op.Op, errors.New(safe), redactor)
	}
	if err := e.Store.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusCleaned, "", ""); err != nil {
		if errors.Is(err, store.ErrConflict) {
			if fresh, gerr := e.Store.GetSession(ctx, s.ID); gerr == nil && fresh.Status == domain.SessionStatusCleaned {
				return nil
			}
		}
		return err
	}
	cleanupID := ""
	if action != nil {
		cleanupID = action.ID
		status := action.Status
		if status == domain.CleanupStatusPending {
			if err := e.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusRunning, "", "{}"); err == nil {
				status = domain.CleanupStatusRunning
			}
		}
		if status == domain.CleanupStatusPending || status == domain.CleanupStatusRunning {
			att, _ := json.Marshal(map[string]any{
				"session_id": s.ID, "container_id": s.ContainerID,
				"status": "cleaned", "verified": true,
			})
			_ = e.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusDone, "", string(att))
		}
	}
	_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionDone, "", "", nil)
	return e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_stopped", domain.EventActorSystem, e.WorkerID, map[string]any{
		"engagement_id":     s.EngagementID,
		"session_id":        s.ID,
		"status":            string(domain.SessionStatusCleaned),
		"cleanup_action_id": cleanupID,
	})
}

func (e *Engine) ensureSessionCleanupAction(ctx context.Context, s domain.Session) (*domain.CleanupAction, error) {
	target := "session:" + s.ID
	if pending, err := e.Store.ListPendingCleanupActionsByEngagement(ctx, s.EngagementID); err == nil {
		for _, action := range pending {
			if action.TargetRef == target && action.Kind == domain.CleanupKindSession {
				cp := action
				return &cp, nil
			}
		}
	}
	if s.RunID != "" {
		if actions, err := e.Store.ListCleanupActionsByRun(ctx, s.RunID); err == nil {
			for _, action := range actions {
				if action.TargetRef == target && action.Kind == domain.CleanupKindSession {
					cp := action
					return &cp, nil
				}
			}
		}
	}
	cmdJSON, _ := json.Marshal(map[string]any{
		"session_id":   s.ID,
		"container_id": firstNonEmpty(s.ContainerID, s.VMID),
		"provider":     string(s.Provider),
	})
	now := e.now()
	action := domain.CleanupAction{
		ID:              uuid.NewString(),
		EngagementID:    s.EngagementID,
		RunID:           s.RunID,
		Kind:            domain.CleanupKindSession,
		TargetRef:       target,
		CommandJSON:     string(cmdJSON),
		Status:          domain.CleanupStatusPending,
		AttestationJSON: "{}",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := e.Store.CreateCleanupAction(ctx, action); err != nil {
		return nil, err
	}
	return &action, nil
}

type sessionCommandInput struct {
	Cmd []string `json:"cmd"`
}

func parseSessionCommandInput(inputJSON string) ([]string, error) {
	trimmed := strings.TrimSpace(inputJSON)
	if trimmed == "" {
		return nil, errors.New("session action input_json is empty")
	}
	var in sessionCommandInput
	if err := json.Unmarshal([]byte(trimmed), &in); err != nil {
		return nil, fmt.Errorf("session exec input_json: %w", err)
	}
	if len(in.Cmd) == 0 {
		return nil, errors.New("session exec command requires non-empty cmd")
	}
	if len(in.Cmd) > 256 {
		return nil, errors.New("session exec command has too many arguments")
	}
	for _, arg := range in.Cmd {
		if strings.ContainsRune(arg, '\x00') {
			return nil, errors.New("session exec command contains NUL")
		}
		if len(arg) > 64*1024 {
			return nil, errors.New("session exec command argument is too large")
		}
	}
	if in.Cmd[0] == "" {
		return nil, errors.New("session exec command executable is required")
	}
	return in.Cmd, nil
}

func (e *Engine) sessionExec(ctx context.Context, op SessionOpPayload) error {
	s, err := e.Store.GetSession(ctx, op.SessionID)
	if err != nil {
		return err
	}
	if s.Status != domain.SessionStatusRunning || s.ContainerID == "" {
		cause := fmt.Errorf("%w: session %s is not running", store.ErrConflict, s.ID)
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	action, err := e.loadPendingSessionAction(ctx, s.ID, op.ActionID, op.Op)
	if err != nil {
		return err
	}
	if e.Artifacts == nil || e.Artifacts.Records == nil {
		cause := errors.New("engine: artifact store is not configured for session exec")
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	cmd, err := parseSessionCommandInput(action.InputJSON)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", err.Error(), nil)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", err)
		return err
	}
	meta, err := parseSessionMetadata(s.MetadataJSON)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", err.Error(), nil)
		return err
	}
	resolved, err := e.resolveSessionSecrets(ctx, *s, meta)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", "secret unavailable", nil)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", err)
		return err
	}
	rt, err := e.runtimeForSession(*s)
	if err != nil {
		safe := resolved.redactor.RedactString(err.Error())
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, resolved.redactor)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", err)
		return errors.New(safe)
	}
	ref := e.workloadRefForSession(*s, resolved.bindings)
	result, err := rt.Exec(ctx, ref, cmd, runtime.ExecOptions{MaxBytes: maxSessionExecBytes})
	if err != nil {
		safe := resolved.redactor.RedactString(err.Error())
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, resolved.redactor)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", errors.New(safe))
		if errors.Is(err, runtime.ErrSecretUnavailable) {
			return fmt.Errorf("%w: %s", runtime.ErrSecretUnavailable, safe)
		}
		return errors.New(safe)
	}
	stdout := resolved.redactor.RedactBytes(result.Stdout)
	stderr := resolved.redactor.RedactBytes(result.Stderr)
	combined := append([]byte(nil), stdout...)
	if len(stderr) > 0 {
		if len(combined) > 0 {
			combined = append(combined, '\n')
		}
		combined = append(combined, stderr...)
	}
	prov := "session:" + s.ID + ":exec:" + action.ID
	art, putErr := e.Artifacts.Put(ctx, s.RunID, prov, domain.ArtifactUntrusted, "text/plain", combined)
	if putErr != nil {
		safe := resolved.redactor.RedactString(putErr.Error())
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, resolved.redactor)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", result.ExitCode, "", errors.New(safe))
		return putErr
	}
	status := domain.SessionActionDone
	errMsg := ""
	if result.ExitCode != 0 {
		status = domain.SessionActionFailed
		errMsg = fmt.Sprintf("exit code %d", result.ExitCode)
	}
	if err := e.finishSessionAction(ctx, action, status, art.ID, errMsg, resolved.redactor); err != nil {
		return err
	}
	if err := e.appendSessionActionEvent(ctx, *s, action, status, art.ID, result.ExitCode, string(combined), nil); err != nil {
		return err
	}
	if status == domain.SessionActionFailed {
		return fmt.Errorf("engine: session exec exited with code %d", result.ExitCode)
	}
	return nil
}

type sessionFileUploadInput struct {
	Path           string          `json:"path"`
	ArtifactID     string          `json:"artifact_id"`
	ArtifactSHA256 string          `json:"artifact_sha256,omitempty"`
	Content        *string         `json:"content"`
	Mode           json.RawMessage `json:"mode"`
	Credential     *bool           `json:"credential"`
	Secret         *bool           `json:"secret"`
	Kind           string          `json:"kind"`
}

func validateSessionRelativePath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("session file path is required")
	}
	if strings.TrimSpace(raw) != raw || len(raw) > 512 {
		return "", errors.New("session file path is invalid")
	}
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') || strings.HasPrefix(raw, "/") {
		return "", errors.New("session file path must be a clean relative path")
	}
	clean := path.Clean(raw)
	if clean != raw || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", errors.New("session file path contains traversal or unsafe segments")
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("session file path contains unsafe segments")
		}
	}
	return clean, nil
}

func parseUploadMode(raw json.RawMessage, cred, secret *bool, kind, relPath string) (int64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" && trimmed != "null" {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			switch strings.TrimSpace(s) {
			case "0400", "400", "0o400", "1024":
				return 0o400, nil
			case "0444", "444", "0o444", "292":
				return 0o444, nil
			default:
				return 0, fmt.Errorf("unsupported session file mode %q", s)
			}
		}
		var n int64
		if err := json.Unmarshal(raw, &n); err != nil {
			return 0, errors.New("session file mode is invalid")
		}
		switch n {
		case 0o400, 400, 1024:
			return 0o400, nil
		case 0o444, 444:
			return 0o444, nil
		default:
			return 0, fmt.Errorf("unsupported session file mode %o", n)
		}
	}
	if (cred != nil && *cred) || (secret != nil && *secret) {
		return 0o400, nil
	}
	if (cred != nil && !*cred) || (secret != nil && !*secret) {
		return 0o444, nil
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "credential", "secret":
		return 0o400, nil
	case "data":
		return 0o444, nil
	}
	lower := strings.ToLower(relPath)
	for _, hint := range []string{"data", "public", "readonly"} {
		if strings.Contains(lower, hint) {
			return 0o444, nil
		}
	}
	return 0o400, nil
}

func (e *Engine) sessionFileUpload(ctx context.Context, op SessionOpPayload) error {
	s, err := e.Store.GetSession(ctx, op.SessionID)
	if err != nil {
		return err
	}
	if s.Status != domain.SessionStatusRunning || s.ContainerID == "" {
		cause := fmt.Errorf("%w: session %s is not running", store.ErrConflict, s.ID)
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	action, err := e.loadPendingSessionAction(ctx, s.ID, op.ActionID, op.Op)
	if err != nil {
		return err
	}
	var in sessionFileUploadInput
	if err := json.Unmarshal([]byte(action.InputJSON), &in); err != nil {
		cause := fmt.Errorf("session file_upload input_json: %w", err)
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	rel, err := validateSessionRelativePath(in.Path)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", err.Error(), nil)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", err)
		return err
	}
	hasArtifact := strings.TrimSpace(in.ArtifactID) != ""
	hasContent := in.Content != nil
	if hasArtifact == hasContent {
		cause := errors.New("session file_upload requires exactly one of artifact_id or content")
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	var data []byte
	if hasArtifact {
		if e.Artifacts == nil || e.Artifacts.Records == nil {
			cause := errors.New("engine: artifact store is not configured for session file_upload")
			_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
			return cause
		}
		raw, rec, rerr := e.Artifacts.Read(ctx, strings.TrimSpace(in.ArtifactID), maxSessionFileBytes+1)
		if rerr != nil {
			safe := e.redactor().RedactString(rerr.Error())
			_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, nil)
			return errors.New(safe)
		}
		if rec != nil && rec.Size > maxSessionFileBytes || len(raw) > maxSessionFileBytes {
			cause := fmt.Errorf("session file_upload artifact exceeds %d bytes", maxSessionFileBytes)
			_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
			return cause
		}
		sum := sha256.Sum256(raw)
		actual := hex.EncodeToString(sum[:])
		if rec == nil || strings.TrimSpace(rec.SHA256) == "" || !strings.EqualFold(rec.SHA256, actual) {
			cause := fmt.Errorf("session file_upload artifact %q hash verification failed", strings.TrimSpace(in.ArtifactID))
			_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
			return cause
		}
		if expected := strings.ToLower(strings.TrimSpace(in.ArtifactSHA256)); expected != "" && expected != actual {
			cause := fmt.Errorf("session file_upload artifact %q hash mismatch", strings.TrimSpace(in.ArtifactID))
			_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
			return cause
		}
		data = raw
	} else {
		data = []byte(*in.Content)
		if len(data) > maxSessionFileBytes {
			cause := fmt.Errorf("session file_upload content exceeds %d bytes", maxSessionFileBytes)
			_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
			return cause
		}
	}
	meta, err := parseSessionMetadata(s.MetadataJSON)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", err.Error(), nil)
		return err
	}
	resolved, err := e.resolveSessionSecrets(ctx, *s, meta)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", "secret unavailable", nil)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", err)
		return err
	}
	data = resolved.redactor.RedactBytes(data)
	mode, err := parseUploadMode(in.Mode, in.Credential, in.Secret, in.Kind, rel)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", err.Error(), resolved.redactor)
		return err
	}
	fullPath := "/work/" + rel
	if err := e.uploadSessionFileWithBindings(ctx, *s, fullPath, data, mode, resolved.bindings); err != nil {
		safe := resolved.redactor.RedactString(err.Error())
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, resolved.redactor)
		actionErr := errors.New(safe)
		if errors.Is(err, runtime.ErrUnsupported) {
			actionErr = fmt.Errorf("%w: %s", runtime.ErrUnsupported, safe)
		}
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", actionErr)
		return actionErr
	}
	if err := e.finishSessionAction(ctx, action, domain.SessionActionDone, "", "", resolved.redactor); err != nil {
		return err
	}
	if err := e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionDone, "", 0, "", nil); err != nil {
		return err
	}
	return e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_file_upload", domain.EventActorSystem, e.WorkerID, map[string]any{
		"engagement_id": s.EngagementID,
		"session_id":    s.ID,
		"action_id":     action.ID,
		"path":          rel,
		"mode":          fmt.Sprintf("%04o", mode),
		"size":          len(data),
		"status":        string(domain.SessionActionDone),
	})
}

type sessionFileDownloadInput struct {
	Path string `json:"path"`
}

func (e *Engine) sessionFileDownload(ctx context.Context, op SessionOpPayload) error {
	s, err := e.Store.GetSession(ctx, op.SessionID)
	if err != nil {
		return err
	}
	if s.Status != domain.SessionStatusRunning || s.ContainerID == "" {
		cause := fmt.Errorf("%w: session %s is not running", store.ErrConflict, s.ID)
		_ = e.finishSessionActionFromID(ctx, s.ID, op.ActionID, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	action, err := e.loadPendingSessionAction(ctx, s.ID, op.ActionID, op.Op)
	if err != nil {
		return err
	}
	if e.Artifacts == nil || e.Artifacts.Records == nil {
		cause := errors.New("engine: artifact store is not configured for session file_download")
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	var in sessionFileDownloadInput
	if err := json.Unmarshal([]byte(action.InputJSON), &in); err != nil {
		cause := fmt.Errorf("session file_download input_json: %w", err)
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), nil)
		return cause
	}
	rel, err := validateSessionRelativePath(in.Path)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", err.Error(), nil)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", err)
		return err
	}
	meta, err := parseSessionMetadata(s.MetadataJSON)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", err.Error(), nil)
		return err
	}
	resolved, err := e.resolveSessionSecrets(ctx, *s, meta)
	if err != nil {
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", "secret unavailable", nil)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", err)
		return err
	}
	rt, err := e.runtimeForSession(*s)
	if err != nil {
		safe := resolved.redactor.RedactString(err.Error())
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, resolved.redactor)
		return errors.New(safe)
	}
	ref := e.workloadRefForSession(*s, resolved.bindings)
	result, err := rt.Exec(ctx, ref, []string{"cat", "/work/" + rel}, runtime.ExecOptions{MaxBytes: maxSessionFileBytes})
	if err != nil {
		safe := resolved.redactor.RedactString(err.Error())
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, resolved.redactor)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", 0, "", errors.New(safe))
		return errors.New(safe)
	}
	if result.ExitCode != 0 {
		errText := resolved.redactor.RedactString(strings.TrimSpace(string(result.Stderr)))
		if errText == "" {
			errText = fmt.Sprintf("exit code %d", result.ExitCode)
		}
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", errText, resolved.redactor)
		_ = e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionFailed, "", result.ExitCode, "", errors.New(errText))
		return errors.New("engine: session file_download failed: " + errText)
	}
	if result.Truncated || len(result.Stdout) > maxSessionFileBytes {
		cause := fmt.Errorf("session file_download exceeds %d bytes", maxSessionFileBytes)
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", cause.Error(), resolved.redactor)
		return cause
	}
	redacted := resolved.redactor.RedactBytes(result.Stdout)
	mediaType := "application/octet-stream"
	if utf8.Valid(redacted) {
		mediaType = "text/plain"
	}
	prov := "session:" + s.ID + ":file_download:" + action.ID
	art, err := e.Artifacts.Put(ctx, s.RunID, prov, domain.ArtifactUntrusted, mediaType, redacted)
	if err != nil {
		safe := resolved.redactor.RedactString(err.Error())
		_ = e.finishSessionAction(ctx, action, domain.SessionActionFailed, "", safe, resolved.redactor)
		return err
	}
	if err := e.finishSessionAction(ctx, action, domain.SessionActionDone, art.ID, "", resolved.redactor); err != nil {
		return err
	}
	return e.appendSessionActionEvent(ctx, *s, action, domain.SessionActionDone, art.ID, 0, string(redacted), nil)
}

func (e *Engine) loadPendingSessionAction(ctx context.Context, sessionID, actionID, op string) (*domain.SessionAction, error) {
	if strings.TrimSpace(actionID) == "" {
		return nil, errors.New("engine: session action_id is required")
	}
	actions, err := e.Store.ListSessionActionsBySession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	for i := range actions {
		if actions[i].ID != actionID {
			continue
		}
		act := actions[i]
		if act.Status != domain.SessionActionPending {
			return nil, fmt.Errorf("%w: session action %s is %s", store.ErrConflict, actionID, act.Status)
		}
		if act.Action != "" && act.Action != op {
			return nil, fmt.Errorf("%w: session action %s is %q, not %q", store.ErrConflict, actionID, act.Action, op)
		}
		return &act, nil
	}
	return nil, fmt.Errorf("engine: session action %s: %w", actionID, store.ErrNotFound)
}

func (e *Engine) finishSessionActionFromID(ctx context.Context, sessionID, actionID string, status domain.SessionActionStatus, outputArtifactID, errMsg string, r *vault.Redactor) error {
	if strings.TrimSpace(actionID) == "" {
		return nil
	}
	actions, err := e.Store.ListSessionActionsBySession(ctx, sessionID)
	if err != nil {
		return err
	}
	for i := range actions {
		if actions[i].ID == actionID {
			cp := actions[i]
			return e.finishSessionAction(ctx, &cp, status, outputArtifactID, errMsg, r)
		}
	}
	return fmt.Errorf("engine: session action %s: %w", actionID, store.ErrNotFound)
}

func (e *Engine) finishSessionAction(ctx context.Context, action *domain.SessionAction, status domain.SessionActionStatus, outputArtifactID, errMsg string, r *vault.Redactor) error {
	if action == nil {
		return nil
	}
	if r == nil {
		r = e.redactor()
	}
	errMsg = r.RedactString(errMsg)
	if len(errMsg) > 1000 {
		errMsg = truncateRunes(errMsg, 300)
	}
	if err := e.Store.UpdateSessionAction(ctx, action.ID, status, outputArtifactID, errMsg); err != nil {
		return fmt.Errorf("engine: update session action %s: %w", action.ID, err)
	}
	return nil
}

func (e *Engine) appendSessionActionEvent(ctx context.Context, s domain.Session, action *domain.SessionAction, status domain.SessionActionStatus, outputArtifactID string, exitCode int, output string, actionErr error) error {
	payload := map[string]any{
		"engagement_id":      s.EngagementID,
		"session_id":         s.ID,
		"action_id":          action.ID,
		"action":             action.Action,
		"status":             string(status),
		"output_artifact_id": outputArtifactID,
		"exit_code":          exitCode,
		"snippet":            truncateRunes(output, maxEventSnippet),
	}
	if actionErr != nil {
		payload["error"] = truncateRunes(e.redactor().RedactString(actionErr.Error()), maxEventSnippet)
	}
	return e.appendEvent(ctx, sessionRunPtr(s.RunID), s.NodeID, "session_action", domain.EventActorSystem, e.WorkerID, payload)
}

// sessionFileInjector is the optional post-start archive injection capability
// implemented by runtime providers that can upload one credential/data file
// into a running workload (DindRuntime uses ContainerPutFile -> PUT /archive
// with uid/gid 65532 and mode 0400/0444).
type sessionFileInjector interface {
	PutFile(ctx context.Context, ref runtime.WorkloadRef, destDir, filename string, data []byte, mode int64) error
}

func (e *Engine) uploadSessionFile(ctx context.Context, s domain.Session, fullPath string, data []byte, mode int64, bindings []runtime.SecretBinding) error {
	return e.uploadSessionFileWithBindings(ctx, s, fullPath, data, mode, bindings)
}

func (e *Engine) uploadSessionFileWithBindings(ctx context.Context, s domain.Session, fullPath string, data []byte, mode int64, bindings []runtime.SecretBinding) error {
	if mode != 0o400 && mode != 0o444 {
		return fmt.Errorf("session file mode %o must be 0400 or 0444", mode)
	}
	rt, err := e.runtimeForSession(s)
	if err != nil {
		return err
	}
	ref := e.workloadRefForSession(s, bindings)
	if ref.ID == "" {
		return errors.New("session workload id is required")
	}
	clean := path.Clean(fullPath)
	if !strings.HasPrefix(clean, "/") || strings.ContainsRune(clean, '\x00') {
		return errors.New("session upload path must be absolute")
	}
	destDir := path.Dir(clean)
	filename := path.Base(clean)
	injector, ok := rt.(sessionFileInjector)
	if !ok {
		return fmt.Errorf("session file upload: %w: runtime provider does not support post-start archive upload", runtime.ErrUnsupported)
	}
	if err := injector.PutFile(ctx, ref, destDir, filename, data, mode); err != nil {
		return fmt.Errorf("session file upload: %w", err)
	}
	return nil
}

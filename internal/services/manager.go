package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/approvalhash"
	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/labrunner"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/rtnet"
	"pwnix/internal/runtime"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

// Error types returned by Manager.
type StepUpRequiredError struct {
	Class           string
	ApprovalID      string
	ApprovalHash    string
	RequiredClasses []string
	Reason          string
}

func (e *StepUpRequiredError) Error() string {
	return fmt.Sprintf("step-up approval required for class %s: %s", e.Class, e.Reason)
}

type DeniedError struct {
	Reason string
}

func (e *DeniedError) Error() string { return "service denied: " + e.Reason }

var (
	ErrLabOnlyDenied = errors.New("service is lab-only")
)

type CleanupRegistrar interface {
	RegisterCleanup(ctx context.Context, a domain.CleanupAction) error
}

type ApprovalRequest struct {
	ApprovalKind       domain.ApprovalKind
	EngagementID       string
	RunID              string
	NodeID             string
	SessionID          string
	SessionActionID    string
	Description        string
	Risk               string
	ProposedActionJSON string
	BlastRadiusJSON    string
	CleanupPlanJSON    string
	ApprovalHash       string
}

type Approvals interface {
	RequestApproval(ctx context.Context, req ApprovalRequest) (*domain.Approval, error)
	ConsumeApproval(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error)
}

type SharedApprovalAdapter struct {
	Svc *approval.Service
	Now func() time.Time
}

func NewSharedApprovals(svc *approval.Service, now func() time.Time) *SharedApprovalAdapter {
	return &SharedApprovalAdapter{Svc: svc, Now: now}
}

func (a *SharedApprovalAdapter) service() *approval.Service {
	if a == nil || a.Svc == nil {
		return nil
	}
	cp := *a.Svc
	if cp.Now == nil && a.Now != nil {
		cp.Now = a.Now
	}
	return &cp
}

func (a *SharedApprovalAdapter) RequestApproval(ctx context.Context, req ApprovalRequest) (*domain.Approval, error) {
	svc := a.service()
	if svc == nil || svc.Store == nil {
		return nil, errors.New("services: approval service is not configured")
	}
	kind := req.ApprovalKind
	if kind == "" {
		kind = domain.ApprovalKindServiceAction
	}
	return svc.Request(ctx, approval.RequestInput{
		EngagementID:       req.EngagementID,
		ApprovalKind:       kind,
		RunID:              req.RunID,
		NodeID:             req.NodeID,
		SessionID:          req.SessionID,
		SessionActionID:    req.SessionActionID,
		Description:        req.Description,
		Risk:               req.Risk,
		ProposedActionJSON: req.ProposedActionJSON,
		BlastRadiusJSON:    req.BlastRadiusJSON,
		CleanupPlanJSON:    req.CleanupPlanJSON,
		InvocationHash:     req.ApprovalHash,
	})
}

func (a *SharedApprovalAdapter) ConsumeApproval(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error) {
	svc := a.service()
	if svc == nil || svc.Store == nil {
		return nil, errors.New("services: approval service is not configured")
	}
	return svc.Consume(ctx, id, approvalHash, actorKind, ref)
}

// Manager owns the U3 service lifecycle over U1 sessions/session_actions.
type Manager struct {
	Store           *store.Store
	Runtimes        map[string]runtime.RuntimeProvider
	Vault           *vault.Service
	Redactor        *vault.Redactor
	Cleanup         CleanupRegistrar
	Caps            *policy.CapTracker
	Approvals       Approvals
	Registry        *Registry
	Runner          labrunner.Runner
	Artifacts       *artifacts.Store
	Attack          *attack.Recorder
	Gateway         *gateway.Controller
	Now             func() time.Time
	HealthInterval  time.Duration
	HealthTimeout   time.Duration
	ServiceTTL      time.Duration
	NetworkResolver func(ctx context.Context, engagementID, segmentID string) (string, error)
	L2Provider      L2Provider
	WindowsNetwork  WindowsNetworkProvider
	Windows         *WindowsRunner

	startMu sync.Mutex
}

// L2Provider is any provider able to provision the isolated L2 segment
// network. Both the Task 1 EnsureL2Network seam and the sandbox.Manager
// EnsureL2Segment/EnsureL2Network signatures are accepted.
type L2Provider interface{}

// L2Remover removes the deterministic isolated L2 segment network on teardown.
type L2Remover interface {
	RemoveL2Segment(ctx context.Context, engagementID, segmentID string) error
}

func ensureL2ProviderNetwork(ctx context.Context, p L2Provider, engagementID, segmentID string, env domain.Environment) (string, error) {
	if env.Effective() != domain.EnvironmentLab {
		return "", fmt.Errorf("%w: L2 network requires environment=lab", ErrLabOnlyDenied)
	}
	if p == nil {
		return "", fmt.Errorf("%w: L2 segment provider is not configured", ErrLabOnlyDenied)
	}
	switch provider := p.(type) {
	case interface {
		EnsureL2Network(context.Context, string, string) (string, error)
	}:
		return provider.EnsureL2Network(ctx, engagementID, segmentID)
	case interface {
		EnsureL2Segment(context.Context, string, string, domain.Environment) (string, error)
	}:
		return provider.EnsureL2Segment(ctx, engagementID, segmentID, env.Effective())
	default:
		return "", fmt.Errorf("%w: L2 provider does not implement EnsureL2Network or EnsureL2Segment", ErrLabOnlyDenied)
	}
}

func removeL2ProviderNetwork(ctx context.Context, p L2Provider, engagementID, segmentID string) (bool, error) {
	switch remover := p.(type) {
	case interface {
		RemoveL2Segment(context.Context, string, string) error
	}:
		if err := remover.RemoveL2Segment(ctx, engagementID, segmentID); err != nil {
			return false, err
		}
		return true, nil
	case interface {
		RemoveL2Network(context.Context, string, string) error
	}:
		if err := remover.RemoveL2Network(ctx, engagementID, segmentID); err != nil {
			return false, err
		}
		return true, nil
	default:
		return false, nil
	}
}

func profileUsesL2(p domain.ServiceProfile) bool {
	return p.Name == "responder"
}

type windowsNetworkRemover interface {
	RemoveLabWindowsNetwork(ctx context.Context, engagementID string) error
}

func removeWindowsNetworkProvider(ctx context.Context, p interface{}, engagementID string) (bool, error) {
	if p == nil {
		return false, nil
	}
	remover, ok := p.(windowsNetworkRemover)
	if !ok {
		return false, nil
	}
	if err := remover.RemoveLabWindowsNetwork(ctx, engagementID); err != nil {
		return false, err
	}
	return true, nil
}

func (m *Manager) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) registry() *Registry {
	if m != nil && m.Registry != nil {
		return m.Registry
	}
	return BuiltinRegistry()
}

func (m *Manager) redactor() *vault.Redactor {
	if m != nil {
		if m.Redactor != nil {
			return m.Redactor.Clone()
		}
		if m.Vault != nil && m.Vault.Redactor != nil {
			return m.Vault.Redactor.Clone()
		}
	}
	return vault.NewRedactor()
}

func (m *Manager) nowOr() time.Time { return m.now() }

func builtinProfiles() []domain.ServiceProfile {
	return []domain.ServiceProfile{
		newSliverProfile(), newCalderaProfile(), newMetasploitProfile(),
		newResponderProfile(), newChiselProfile(), newLigoloProfile(), newWindowsProfile(),
	}
}

type CreateInput struct {
	EngagementID      string
	RunID             string
	NodeID            string
	Profile           string
	SegmentID         string
	ApprovalID        string
	ApprovalHash      string
	ExpiresAtOverride *time.Time
}

type ActionRequest struct {
	SessionID          string
	ActionID           string
	Action             string
	InputJSON          string
	ApprovalID         string
	ApprovalHash       string
	CredentialRef      string
	ProfileHint        string
	ActionIDRef        string
	ActionCapsReserved bool
}

type OpRequest struct {
	Op                 string
	SessionID          string
	ActionID           string
	ApprovalID         string
	ApprovalHash       string
	ServiceProfile     string
	Action             string
	InputJSON          string
	CredentialRef      string
	ActionCapsReserved bool
}

type ServiceReport struct {
	Expired []string
	Cleaned []string
	Orphans []string
	Errors  []string
}

func (m *Manager) requireStore() error {
	if m == nil || m.Store == nil {
		return errors.New("services: store is not configured")
	}
	return nil
}

func (m *Manager) appendEvent(ctx context.Context, s *domain.Session, kind string, payload map[string]any) error {
	if m == nil || m.Store == nil {
		return nil
	}
	payloadJSON := "{}"
	if payload != nil {
		red := m.redactor()
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		payloadJSON = red.RedactString(string(b))
	}
	var runPtr *string
	if s != nil && strings.TrimSpace(s.RunID) != "" {
		id := s.RunID
		runPtr = &id
	}
	ev := domain.Event{
		RunID:       runPtr,
		Ts:          m.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     "services",
		PayloadJSON: payloadJSON,
	}
	if s != nil {
		ev.NodeID = s.NodeID
	}
	_, err := m.Store.AppendEvent(ctx, ev)
	return err
}

func (m *Manager) reserveCap(ctx context.Context, s *domain.Session, metric string) error {
	if m == nil || m.Caps == nil {
		cause := fmt.Errorf("services: cap tracker is not configured for %s", metric)
		_ = m.appendEvent(ctx, s, "cap_counter_error", map[string]any{
			"engagement_id": s.EngagementID, "run_id": s.RunID, "node_id": s.NodeID,
			"metric": metric, "error": cause.Error(),
		})
		return cause
	}
	err := m.Caps.IncrementAndCheck(ctx, s.EngagementID, s.RunID, metric, 1)
	if err == nil {
		return nil
	}
	if errors.Is(err, policy.ErrCapExceeded) {
		var ce *policy.CapExceededError
		limit, value := 0, 0
		if errors.As(err, &ce) && ce != nil {
			limit, value = ce.Limit, ce.Value
			if ce.Metric != "" {
				metric = ce.Metric
			}
		}
		_ = m.appendEvent(ctx, s, "cap_reached", map[string]any{
			"engagement_id": s.EngagementID, "run_id": s.RunID, "node_id": s.NodeID,
			"metric": metric, "limit": limit, "value": value,
		})
		return err
	}
	_ = m.appendEvent(ctx, s, "cap_counter_error", map[string]any{
		"engagement_id": s.EngagementID, "run_id": s.RunID, "node_id": s.NodeID,
		"metric": metric, "error": "counter error",
	})
	return fmt.Errorf("services: cap check failed for %s: %w", metric, err)
}

func (m *Manager) releaseCap(ctx context.Context, s *domain.Session, metric string) error {
	if m == nil || m.Caps == nil || m.Caps.Store == nil {
		return errors.New("services: cap tracker is not configured for release")
	}
	if err := m.Caps.Store.ReleaseCapCounter(ctx, s.EngagementID, s.RunID, metric, 1, m.now()); err != nil {
		_ = m.appendEvent(ctx, s, "cap_counter_error", map[string]any{
			"engagement_id": s.EngagementID, "run_id": s.RunID, "node_id": s.NodeID,
			"metric": metric, "error": "release error",
		})
		return fmt.Errorf("services: release cap %s: %w", metric, err)
	}
	return nil
}

func parseAllowedCapabilitiesJSON(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, errors.New("policy allowed_capabilities_json must be a JSON array")
	}
	var caps []string
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return nil, fmt.Errorf("policy allowed_capabilities_json: %w", err)
	}
	for _, c := range caps {
		if c != runtime.CapabilityNetRaw && c != runtime.CapabilityNetAdmin {
			return nil, fmt.Errorf("policy allowed capability %q is not allowlisted", c)
		}
	}
	return caps, nil
}

func validateProfileCapabilities(eng domain.Engagement, pol domain.EngagementPolicy, profile domain.ServiceProfile) error {
	if len(profile.RequiresCapabilities) == 0 {
		return nil
	}
	if err := ValidateCapabilities(profile.RequiresCapabilities); err != nil {
		return &DeniedError{Reason: err.Error()}
	}
	allowed, err := parseAllowedCapabilitiesJSON(pol.AllowedCapabilitiesJSON)
	if err != nil {
		return &DeniedError{Reason: err.Error()}
	}
	if eng.Environment.Effective() != domain.EnvironmentLab {
		return &DeniedError{Reason: "requested capabilities require environment=lab"}
	}
	if err := runtime.ValidateCapabilities(eng.Environment.Effective(), allowed, profile.RequiresCapabilities); err != nil {
		return &DeniedError{Reason: err.Error()}
	}
	return nil
}

// effectiveApprovalClass resolves the step-up/approval class for one action.
// An explicit ServiceActionSpec.ApprovalClass is authoritative (for example
// metasploit exploit_run -> destructive); otherwise the profile class applies.
func effectiveApprovalClass(profile domain.ServiceProfile, spec domain.ServiceActionSpec) string {
	if strings.TrimSpace(spec.ApprovalClass) != "" {
		return strings.TrimSpace(spec.ApprovalClass)
	}
	return profile.StepUpClass
}

func profileAllowsAction(profile domain.ServiceProfile, action string) bool {
	for _, candidate := range profile.AllowedActions {
		if candidate == action {
			return true
		}
	}
	return false
}

func findActionSpec(profile domain.ServiceProfile, action string) (domain.ServiceActionSpec, bool) {
	for _, a := range profile.Actions {
		if a.Name == action {
			return a, true
		}
	}
	return domain.ServiceActionSpec{}, false
}

// explicitProductionRule uses the shared U1 policy.EvaluateV2 campaign-rule
// evaluator (including constraints, scope_constraint, risk_min/risk_max and
// environment) to decide whether an explicit non-deny rule permits the
// profile/action class in production. A forced step-up with no matched rule
// (empty RuleID) never qualifies; unrelated/constrained-to-other-scope rules
// fail closed.
func explicitProductionRule(eng *domain.Engagement, pol domain.EngagementPolicy, profile domain.ServiceProfile, class, risk, segmentID, targetHost string, now time.Time) bool {
	if eng == nil {
		return false
	}
	if class == "" {
		class = profile.StepUpClass
	}
	if risk == "" {
		risk = "high"
	}
	ok, _ := policy.ExplicitPermitRule(*eng, pol, profile.Name, class, risk, targetHost, segmentID, now)
	return ok
}

func serviceActionIsReadOnly(profileName, action string) bool {
	switch profileName {
	case "metasploit":
		return action == "module_search" || action == "module_info"
	case "chisel", "ligolo-ng":
		return action == "status"
	case "windows":
		return action == "status" || action == "health"
	case "sliver", "caldera":
		return action == "health"
	}
	return false
}

// evaluateServicePolicy runs the shared U1 policy gate plus the service
// Phase3Enabled/LabOnly/RequiresLabDefault production-rule and capability
// checks. It fails closed before approvals or side effects.
func (m *Manager) evaluateServicePolicy(eng *domain.Engagement, pol domain.EngagementPolicy, profile domain.ServiceProfile, class, risk, segmentID, targetHost string) (policy.DecisionV2, error) {
	return m.evaluateServicePolicyWithApproval(eng, pol, profile, class, risk, segmentID, targetHost, true)
}

func (m *Manager) evaluateServicePolicyWithApproval(eng *domain.Engagement, pol domain.EngagementPolicy, profile domain.ServiceProfile, class, risk, segmentID, targetHost string, requiresApproval bool) (policy.DecisionV2, error) {
	if eng == nil {
		return policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "engagement is required"}, &DeniedError{Reason: "engagement is required"}
	}
	if !pol.Phase3Enabled {
		return policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "phase3 is not enabled for this engagement"}, &DeniedError{Reason: "phase3 is not enabled for this engagement"}
	}
	env := eng.Environment.Effective()
	if profile.LabOnly && env != domain.EnvironmentLab {
		return policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "lab-only service denied outside lab"}, fmt.Errorf("%w: service %q is lab-only and cannot run in environment %s", ErrLabOnlyDenied, profile.Name, env)
	}
	if profile.RequiresLabDefault && env != domain.EnvironmentLab {
		if !explicitProductionRule(eng, pol, profile, class, risk, segmentID, targetHost, m.now()) {
			reason := fmt.Sprintf("service %q requires an explicit production campaign rule", profile.Name)
			return policy.DecisionV2{Decision: policy.DecisionDeny, Reason: reason}, &DeniedError{Reason: reason}
		}
	}
	if err := validateProfileCapabilities(*eng, pol, profile); err != nil {
		return policy.DecisionV2{Decision: policy.DecisionDeny, Reason: err.Error()}, err
	}
	if risk == "" {
		risk = "high"
	}
	dec := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool:             profile.Name,
		Pack:             "phase3",
		ActionClass:      class,
		ApprovalClass:    class,
		Risk:             risk,
		LabProfile:       profile.LabProfile,
		LabOnly:          profile.LabOnly,
		NetworkMode:      "lab_isolated",
		RequiresApproval: requiresApproval,
		Engagement:       *eng,
		Policy:           pol,
		TargetHost:       targetHost,
		SegmentID:        segmentID,
		Now:              m.now(),
	})
	if dec.Decision == policy.DecisionDeny {
		return dec, &DeniedError{Reason: dec.Reason}
	}
	return dec, nil
}

func canonicalJSONRaw(v any) (json.RawMessage, string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, "", err
	}
	return json.RawMessage(b), string(b), nil
}

func (m *Manager) effectivePolicyFor(profile domain.ServiceProfile, actionKey, risk, approvalClass string) toolcatalog.ResolvedActionPolicy {
	if approvalClass == "" {
		approvalClass = profile.StepUpClass
	}
	return toolcatalog.ResolvedActionPolicy{
		ApprovalClass:    approvalClass,
		ActionKey:        actionKey,
		Risk:             risk,
		Class:            "phase3",
		LabProfile:       profile.LabProfile,
		LabOnly:          profile.LabOnly,
		NetworkMode:      "lab_isolated",
		RequiresApproval: true,
		ImageRef:         profile.ImageRef,
	}
}

func (m *Manager) createApprovalHash(profile domain.ServiceProfile, input CreateInput, ttlMinutes int) (string, string, error) {
	override := ""
	if input.ExpiresAtOverride != nil && !input.ExpiresAtOverride.IsZero() {
		override = input.ExpiresAtOverride.UTC().Format(time.RFC3339Nano)
	}
	args := map[string]any{
		"service_profile":     profile.Name,
		"operation":           "create",
		"engagement_id":       input.EngagementID,
		"run_id":              input.RunID,
		"node_id":             input.NodeID,
		"segment_id":          input.SegmentID,
		"ttl_minutes":         ttlMinutes,
		"expires_at_override": override,
		"capabilities":        append([]string(nil), profile.RequiresCapabilities...),
	}
	raw, canonical, err := canonicalJSONRaw(args)
	if err != nil {
		return "", "", err
	}
	hash, err := approvalhash.Compute(approvalhash.Binding{
		Kind:            string(domain.ApprovalKindServiceAction),
		EngagementID:    input.EngagementID,
		ToolName:        "service:" + profile.Name,
		ValidatedArgs:   raw,
		EffectivePolicy: m.effectivePolicyFor(profile, "create", "high", profile.StepUpClass),
		ImageRef:        profile.ImageRef,
		NetworkMode:     "lab_isolated",
		ServiceRefs:     []string{profile.Name},
		Extra: map[string]string{
			"operation":           "create",
			"profile":             profile.Name,
			"segment_id":          input.SegmentID,
			"ttl_minutes":         fmt.Sprint(ttlMinutes),
			"expires_at_override": override,
			"lab_only":            fmt.Sprint(profile.LabOnly),
			"requires_lab":        fmt.Sprint(profile.RequiresLabDefault),
			"capabilities":        strings.Join(profile.RequiresCapabilities, ","),
		},
	})
	if err != nil {
		return "", "", err
	}
	return hash, canonical, nil
}

func (m *Manager) sessionIDNew() string { return uuid.NewString() }

// Create validates policy/LabOnly/RequiresLabDefault/capabilities/approvals,
// checks sessions/vms caps before side effects, creates the U1 session row and
// its pending cleanup action. When step-up is required and no approval is
// presented it returns *StepUpRequiredError with no row or container created.
func (m *Manager) Create(ctx context.Context, input CreateInput) (*domain.Session, error) {
	if err := m.requireStore(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.EngagementID) == "" || strings.TrimSpace(input.Profile) == "" {
		return nil, errors.New("services: engagement_id and profile are required")
	}
	profile, ok := m.registry().Get(input.Profile)
	if !ok {
		return nil, &DeniedError{Reason: fmt.Sprintf("unknown service profile %q", input.Profile)}
	}
	eng, err := m.Store.GetEngagement(ctx, input.EngagementID)
	if err != nil {
		return nil, err
	}
	polPtr, err := m.Store.GetEngagementPolicy(ctx, input.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("services: engagement policy is required: %w", err)
	}
	pol := *polPtr
	if strings.TrimSpace(input.SegmentID) == "" {
		return nil, &DeniedError{Reason: "segment_id is required"}
	}
	seg, err := m.Store.GetSegment(ctx, input.SegmentID)
	if err != nil || seg.EngagementID != input.EngagementID {
		return nil, &DeniedError{Reason: "segment_id is not in engagement"}
	}
	decision, err := m.evaluateServicePolicy(eng, pol, profile, profile.StepUpClass, "high", input.SegmentID, "")
	if err != nil {
		return nil, err
	}
	sessionID := m.sessionIDNew()
	hash, canonical, err := m.createApprovalHash(profile, input, profile.TTLMinutes)
	if err != nil {
		return nil, err
	}
	stepUpReason := decision.Reason
	if stepUpReason == "" {
		stepUpReason = fmt.Sprintf("step-up class %q requires explicit approval", profile.StepUpClass)
	}
	approvalID := strings.TrimSpace(input.ApprovalID)
	approvalHash := strings.TrimSpace(input.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		return nil, errors.New("services: approval_id and approval_hash must be provided together")
	}
	approvalRequired := decision.Decision == policy.DecisionStepUp || decision.Decision == ""
	if approvalRequired && approvalID == "" {
		if m.Approvals == nil {
			return nil, errors.New("services: approval service is not configured")
		}
		pending, rerr := m.Approvals.RequestApproval(ctx, ApprovalRequest{
			ApprovalKind:       domain.ApprovalKindServiceAction,
			EngagementID:       input.EngagementID,
			RunID:              input.RunID,
			NodeID:             input.NodeID,
			Description:        fmt.Sprintf("create service %s in segment %s", profile.Name, input.SegmentID),
			Risk:               "high",
			ProposedActionJSON: canonical,
			BlastRadiusJSON:    fmt.Sprintf(`{"sessions":1,"vms":%d,"capabilities":%d}`, boolInt(profile.Provider == domain.SessionProviderQemu), len(profile.RequiresCapabilities)),
			CleanupPlanJSON:    `{"cleanup_kind":"session"}`,
			ApprovalHash:       hash,
		})
		if rerr != nil {
			return nil, rerr
		}
		return nil, &StepUpRequiredError{Class: profile.StepUpClass, ApprovalID: pending.ID, ApprovalHash: hash, RequiredClasses: []string{profile.StepUpClass}, Reason: stepUpReason}
	}
	if approvalID != "" && approvalHash != hash {
		return nil, approval.ErrApprovalHashMismatch
	}
	// Caps are checked and incremented before any row/container side effect.
	probe := &domain.Session{EngagementID: input.EngagementID, RunID: input.RunID, NodeID: input.NodeID}
	if err := m.reserveCap(ctx, probe, domain.CapMetricSessions); err != nil {
		return nil, err
	}
	capsReserved := []string{domain.CapMetricSessions}
	releaseAll := func() {
		for _, metric := range capsReserved {
			_ = m.releaseCap(ctx, probe, metric)
		}
	}
	if profile.Provider == domain.SessionProviderQemu {
		if err := m.reserveCap(ctx, probe, domain.CapMetricVMs); err != nil {
			releaseAll()
			return nil, err
		}
		capsReserved = append(capsReserved, domain.CapMetricVMs)
	}
	if approvalID != "" {
		if m.Approvals == nil {
			releaseAll()
			return nil, errors.New("services: approval service is not configured")
		}
		if _, cerr := m.Approvals.ConsumeApproval(ctx, approvalID, approvalHash, "service", "service_create:"+sessionID); cerr != nil {
			releaseAll()
			return nil, cerr
		}
	}
	now := m.now()
	ttl := time.Duration(profile.TTLMinutes) * time.Minute
	if m.ServiceTTL > 0 {
		ttl = m.ServiceTTL
	}
	if ttl <= 0 {
		ttl = 60 * time.Minute
	}
	expires := now.Add(ttl)
	if input.ExpiresAtOverride != nil && !input.ExpiresAtOverride.IsZero() {
		expires = input.ExpiresAtOverride.UTC()
	}
	provider := profile.Provider
	if provider == "" {
		provider = domain.SessionProviderDind
	}
	meta := map[string]any{
		"service_profile":       profile.Name,
		"service_managed":       true,
		"service_approval_id":   approvalID,
		"service_approval_hash": hash,
		"health":                map[string]any{"status": "starting", "checked_at": now.Format(time.RFC3339Nano)},
		"ports":                 []string{},
		"rotation":              map[string]any{"enabled": true},
		"secret_refs":           []string{},
		"capabilities":          append([]string(nil), profile.RequiresCapabilities...),
	}
	metaJSON, _ := json.Marshal(meta)
	session := domain.Session{
		ID:              sessionID,
		EngagementID:    input.EngagementID,
		RunID:           input.RunID,
		NodeID:          input.NodeID,
		Provider:        provider,
		Kind:            domain.SessionKind(profile.Kind),
		Status:          domain.SessionStatusCreating,
		NetworkID:       input.SegmentID,
		SegmentID:       input.SegmentID,
		ImageRef:        profile.ImageRef,
		ExpiresAt:       expires,
		CleanupSpecJSON: `{"remove":true}`,
		MetadataJSON:    string(metaJSON),
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := session.Validate(); err != nil {
		releaseAll()
		return nil, err
	}
	if err := m.Store.CreateSession(ctx, session); err != nil {
		releaseAll()
		return nil, fmt.Errorf("services: create session: %w", err)
	}
	cleanup := domain.CleanupAction{
		ID:              uuid.NewString(),
		EngagementID:    input.EngagementID,
		RunID:           input.RunID,
		Kind:            domain.CleanupKindSession,
		TargetRef:       "session:" + session.ID,
		CommandJSON:     fmt.Sprintf(`{"session_id":%q,"provider":%q,"image_ref":%q,"service_profile":%q}`, session.ID, provider, profile.ImageRef, profile.Name),
		Status:          domain.CleanupStatusPending,
		AttestationJSON: "{}",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := m.registerCleanupAction(ctx, cleanup); err != nil {
		releaseAll()
		return nil, fmt.Errorf("services: register cleanup action: %w", err)
	}
	_ = m.appendEvent(ctx, &session, "session_created", map[string]any{
		"engagement_id": session.EngagementID, "session_id": session.ID, "service_profile": profile.Name,
		"provider": string(provider), "kind": string(session.Kind), "image_ref": profile.ImageRef,
		"segment_id": input.SegmentID, "status": string(session.Status),
		"capabilities": profile.RequiresCapabilities, "approval_id": approvalID,
	})
	return &session, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (m *Manager) registerCleanupAction(ctx context.Context, a domain.CleanupAction) error {
	if m.Cleanup != nil {
		return m.Cleanup.RegisterCleanup(ctx, a)
	}
	if m.Store == nil {
		return errors.New("services: cleanup registrar/store is not configured")
	}
	return m.Store.CreateCleanupAction(ctx, a)
}

func (m *Manager) runtimeFor(provider domain.SessionProvider) (runtime.RuntimeProvider, error) {
	if m == nil || len(m.Runtimes) == 0 {
		return nil, fmt.Errorf("services: no runtime provider configured for %q", provider)
	}
	key := string(provider)
	if key == "" {
		key = string(domain.SessionProviderDind)
	}
	if rt := m.Runtimes[key]; rt != nil {
		return rt, nil
	}
	if key == string(domain.SessionProviderDind) {
		if rt := m.Runtimes[domain.SessionProviderSpecContainer]; rt != nil {
			return rt, nil
		}
	}
	return nil, fmt.Errorf("services: runtime provider %q is not configured", key)
}

func (m *Manager) workloadRef(s domain.Session, bindings []runtime.SecretBinding) runtime.WorkloadRef {
	id := s.ContainerID
	if id == "" && s.Provider == domain.SessionProviderQemu {
		id = s.VMID
	}
	kind := runtime.KindSession
	if s.Kind == domain.SessionKindVM {
		kind = runtime.KindVM
	}
	return runtime.WorkloadRef{
		ID: id, Provider: string(s.Provider), EngagementID: s.EngagementID,
		RunID: s.RunID, NodeID: s.NodeID, SessionID: s.ID, Kind: kind,
		ImageRef: s.ImageRef, Running: s.Status == domain.SessionStatusRunning,
		ExpiresAt: s.ExpiresAt, Cleanup: runtime.CleanupSpec{TTL: time.Until(s.ExpiresAt), Remove: true},
		SecretBindings: append([]runtime.SecretBinding(nil), bindings...),
	}
}

type metaDoc struct {
	raw map[string]any
}

func parseMeta(raw string) (*metaDoc, error) {
	doc := &metaDoc{raw: map[string]any{}}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return doc, nil
	}
	if err := json.Unmarshal([]byte(trimmed), &doc.raw); err != nil {
		return nil, fmt.Errorf("services: session metadata is invalid: %w", err)
	}
	if doc.raw == nil {
		doc.raw = map[string]any{}
	}
	return doc, nil
}

func (d *metaDoc) encode() string {
	b, _ := json.Marshal(d.raw)
	return string(b)
}

func (d *metaDoc) secretRefs() []string {
	raw, ok := d.raw["secret_refs"]
	if !ok {
		return nil
	}
	switch arr := raw.(type) {
	case []string:
		return append([]string(nil), arr...)
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (d *metaDoc) setSecretRefs(refs []string) {
	d.raw["secret_refs"] = refs
}

func (d *metaDoc) secretFiles() map[string]string {
	out := map[string]string{}
	if m, ok := d.raw["secret_files"].(map[string]any); ok {
		for k, v := range m {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
	} else if m, ok := d.raw["secret_files"].(map[string]string); ok {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func (d *metaDoc) setSecretFiles(m map[string]string) {
	d.raw["secret_files"] = m
}

func (d *metaDoc) secretBindings() []runtime.SecretBinding {
	refs := d.secretRefs()
	files := d.secretFiles()
	out := make([]runtime.SecretBinding, 0, len(refs))
	for i, ref := range refs {
		b := runtime.SecretBinding{CredentialID: ref}
		if p := strings.TrimSpace(files[ref]); p != "" {
			b.FilePath = p
			b.FileMode = 0o400
		} else {
			b.FilePath = fmt.Sprintf("/work/.pwnix/secrets/secret-%d", i+1)
			b.FileMode = 0o400
		}
		out = append(out, b)
	}
	return out
}

func (m *Manager) updateMeta(ctx context.Context, s *domain.Session, doc *metaDoc) error {
	s.MetadataJSON = doc.encode()
	s.UpdatedAt = m.now()
	return m.Store.UpdateSession(ctx, *s)
}

func (m *Manager) appendMetaField(ctx context.Context, s *domain.Session, key string, value any) error {
	doc, err := parseMeta(s.MetadataJSON)
	if err != nil {
		return err
	}
	if value == nil {
		delete(doc.raw, key)
	} else {
		doc.raw[key] = value
	}
	return m.updateMeta(ctx, s, doc)
}

func (m *Manager) rotateSessionToken(ctx context.Context, s *domain.Session, profile domain.ServiceProfile, actionRef string) (string, error) {
	if m.Vault == nil {
		return "", errors.New("services: vault is not configured")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("services: generate service token: %w", err)
	}
	token := hex.EncodeToString(buf)
	meta := fmt.Sprintf(`{"service_profile":%q,"purpose":"service_token","action_ref":%q}`, profile.Name, actionRef)
	cred, err := m.Vault.AddCredential(ctx, vault.AddCredentialInput{
		EngagementID: s.EngagementID, Kind: domain.CredentialAPIToken,
		Principal: "service:" + profile.Name, Target: s.ID,
		Secret: []byte(token), MetadataJSON: meta,
	})
	if err != nil {
		return "", fmt.Errorf("services: seal service token: %w", err)
	}
	doc, err := parseMeta(s.MetadataJSON)
	if err != nil {
		return "", err
	}
	oldRefs := map[string]bool{}
	if rot, ok := doc.raw["rotation"].(map[string]any); ok {
		if old, _ := rot["token_ref"].(string); strings.TrimSpace(old) != "" {
			oldRefs[old] = true
		}
	}
	refs := doc.secretRefs()
	kept := make([]string, 0, len(refs)+1)
	for _, r := range refs {
		if oldRefs[r] {
			continue
		}
		kept = append(kept, r)
	}
	kept = append(kept, cred.ID)
	doc.setSecretRefs(kept)
	files := doc.secretFiles()
	for old := range oldRefs {
		delete(files, old)
	}
	files[cred.ID] = fmt.Sprintf("/work/.pwnix/secrets/token-%s", cred.ID[:8])
	doc.setSecretFiles(files)
	doc.raw["rotation"] = map[string]any{"enabled": true, "token_ref": cred.ID, "rotated_at": m.now().Format(time.RFC3339Nano)}
	if err := m.updateMeta(ctx, s, doc); err != nil {
		return "", err
	}
	for old := range oldRefs {
		if old != cred.ID {
			if err := m.Vault.Revoke(ctx, old); err != nil && !errors.Is(err, store.ErrNotFound) {
				return "", fmt.Errorf("services: revoke previous service token: %w", err)
			}
		}
	}
	return cred.ID, nil
}

func (m *Manager) cleanupFailedServiceStart(ctx context.Context, s *domain.Session, l2Provisioned, windowsNetworkProvisioned bool, cause error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	errs := []error{cause}
	if l2Provisioned {
		if _, rerr := removeL2ProviderNetwork(cleanupCtx, m.L2Provider, s.EngagementID, s.SegmentID); rerr != nil {
			errs = append(errs, fmt.Errorf("services: cleanup L2 segment network after failed start: %w", rerr))
		}
	}
	if windowsNetworkProvisioned {
		if _, rerr := removeWindowsNetworkProvider(cleanupCtx, m.WindowsNetwork, s.EngagementID); rerr != nil {
			errs = append(errs, fmt.Errorf("services: cleanup lab-windows network after failed start: %w", rerr))
		}
		if terr := RemoveWindowsVMTopology(cleanupCtx, m.Store, s.EngagementID); terr != nil {
			errs = append(errs, fmt.Errorf("services: cleanup lab-windows topology after failed start: %w", terr))
		}
	}
	if l2Provisioned || windowsNetworkProvisioned {
		cleanupDoc, perr := parseMeta(s.MetadataJSON)
		if perr != nil {
			if row, gerr := m.Store.GetSession(cleanupCtx, s.ID); gerr == nil {
				cleanupDoc, perr = parseMeta(row.MetadataJSON)
				if perr == nil {
					s.MetadataJSON = row.MetadataJSON
					s.UpdatedAt = row.UpdatedAt
				}
			}
		}
		if perr == nil {
			delete(cleanupDoc.raw, "l2_network_id")
			delete(cleanupDoc.raw, "l2_segment_id")
			delete(cleanupDoc.raw, "windows_network")
			if uerr := m.updateMeta(cleanupCtx, s, cleanupDoc); uerr != nil {
				errs = append(errs, fmt.Errorf("services: cleanup start session metadata: %w", uerr))
			}
		} else {
			errs = append(errs, fmt.Errorf("services: cleanup start session metadata: %w", perr))
		}
	}
	return errors.Join(errs...)
}

// Start creates/starts the hardened runtime workload for a service session,
// injects the sealed service token through SecretBindings, waits for health
// and records the running state. It re-verifies policy/approval/caps and uses
// only the registered profile image/config (never client-supplied values).
func (m *Manager) Start(ctx context.Context, sessionID string) error {
	if err := m.requireStore(); err != nil {
		return err
	}
	m.startMu.Lock()
	defer m.startMu.Unlock()
	s, err := m.Store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if s.Status == domain.SessionStatusRunning {
		return nil
	}
	if s.Status == domain.SessionStatusCleaned {
		return fmt.Errorf("%w: session %s is cleaned", store.ErrConflict, s.ID)
	}
	profile, ok := m.registry().Get(domain.ServiceProfileFromSessionMetadata(s.MetadataJSON))
	if !ok {
		return &DeniedError{Reason: "session has no registered service profile"}
	}
	doc, err := parseMeta(s.MetadataJSON)
	if err != nil {
		return err
	}
	if managed, _ := doc.raw["service_managed"].(bool); !managed {
		return &DeniedError{Reason: "service session was not created through services.Manager"}
	}
	approvalID, _ := doc.raw["service_approval_id"].(string)
	storedHash, _ := doc.raw["service_approval_hash"].(string)
	if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(storedHash) == "" {
		return &DeniedError{Reason: "service session has no bound creation approval"}
	}
	appr, aerr := m.Store.GetApproval(ctx, approvalID)
	if aerr != nil || appr == nil {
		return &DeniedError{Reason: "service creation approval is unavailable"}
	}
	if appr.EngagementID != s.EngagementID || appr.Status != domain.ApprovalApproved ||
		appr.ConsumedAt.IsZero() || appr.ConsumedRef != "service_create:"+s.ID ||
		appr.InvocationHash != storedHash {
		return &DeniedError{Reason: "service creation approval is not bound/consumed for this session"}
	}
	provider := profile.Provider
	if provider == "" {
		provider = domain.SessionProviderDind
	}
	if s.Provider != provider {
		return &DeniedError{Reason: fmt.Sprintf("session provider %q does not match profile provider %q", s.Provider, provider)}
	}
	if s.ImageRef != profile.ImageRef {
		return &DeniedError{Reason: "session image_ref does not match the registered service profile image"}
	}
	eng, err := m.Store.GetEngagement(ctx, s.EngagementID)
	if err != nil {
		return err
	}
	polPtr, err := m.Store.GetEngagementPolicy(ctx, s.EngagementID)
	if err != nil {
		return fmt.Errorf("services: engagement policy required: %w", err)
	}
	pol := *polPtr
	if _, err := m.evaluateServicePolicy(eng, pol, profile, profile.StepUpClass, "high", s.SegmentID, ""); err != nil {
		return err
	}
	if m.Caps == nil || m.Caps.Store == nil {
		return errors.New("services: cap tracker is not configured for start")
	}
	if err := m.Caps.Check(ctx, s.EngagementID, s.RunID); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			var ce *policy.CapExceededError
			metric, limit, value := "sessions", 0, 0
			if errors.As(err, &ce) && ce != nil {
				metric, limit, value = ce.Metric, ce.Limit, ce.Value
			}
			_ = m.appendEvent(ctx, s, "cap_reached", map[string]any{
				"engagement_id": s.EngagementID, "run_id": s.RunID, "node_id": s.NodeID,
				"metric": metric, "limit": limit, "value": value,
			})
		}
		return err
	}
	allowedCaps, err := parseAllowedCapabilitiesJSON(pol.AllowedCapabilitiesJSON)
	if err != nil {
		return err
	}
	l2Network := ""
	l2Provisioned := false
	windowsNetworkProvisioned := false
	// Detach cleanup from the start context: a timeout/cancel that aborts Start
	// must not also abort removal of already-created networks or metadata
	// rollback. Every early error after network creation funnels here.
	cleanupStartNetworks := func(cause error) error {
		return m.cleanupFailedServiceStart(ctx, s, l2Provisioned, windowsNetworkProvisioned, cause)
	}
	if profileUsesL2(profile) {
		l2Name, lerr := ensureL2ProviderNetwork(ctx, m.L2Provider, s.EngagementID, s.SegmentID, eng.Environment.Effective())
		if lerr != nil {
			return cleanupStartNetworks(fmt.Errorf("services: ensure L2 segment network: %w", lerr))
		}
		l2Provisioned = true
		l2Network = l2Name
		if strings.TrimSpace(l2Name) == "" {
			return cleanupStartNetworks(fmt.Errorf("%w: L2 segment provider returned an empty network", ErrLabOnlyDenied))
		}
		doc.raw["l2_network_id"] = l2Network
		doc.raw["l2_segment_id"] = s.SegmentID
		if err := m.updateMeta(ctx, s, doc); err != nil {
			return cleanupStartNetworks(err)
		}
	}
	rt, err := m.runtimeFor(provider)
	if err != nil {
		return cleanupStartNetworks(err)
	}
	var bindings []runtime.SecretBinding
	if provider != domain.SessionProviderQemu {
		refs := doc.secretRefs()
		if len(refs) == 0 {
			if _, terr := m.rotateSessionToken(ctx, s, profile, "start"); terr != nil {
				return cleanupStartNetworks(terr)
			}
			doc, err = parseMeta(s.MetadataJSON)
			if err != nil {
				return cleanupStartNetworks(err)
			}
		}
		bindings = doc.secretBindings()
	}
	networkName := strings.TrimSpace(s.NetworkID)
	if profileUsesL2(profile) {
		networkName = l2Network
	}
	if !profileUsesL2(profile) && m.NetworkResolver != nil {
		resolved, rerr := m.NetworkResolver(ctx, s.EngagementID, s.SegmentID)
		if rerr != nil {
			return cleanupStartNetworks(fmt.Errorf("services: resolve segment network: %w", rerr))
		}
		networkName = resolved
	}
	if networkName == "" {
		networkName = s.SegmentID
	}
	now := m.now()
	ttl := time.Duration(profile.TTLMinutes) * time.Minute
	if m.ServiceTTL > 0 {
		ttl = m.ServiceTTL
	}
	if s.ExpiresAt.IsZero() || !s.ExpiresAt.After(now) {
		s.ExpiresAt = now.Add(ttl)
	} else if remaining := time.Until(s.ExpiresAt); remaining > 0 && remaining < ttl {
		ttl = remaining
	}
	spec := runtime.WorkloadSpec{
		EngagementID:        s.EngagementID,
		RunID:               s.RunID,
		NodeID:              s.NodeID,
		SessionID:           s.ID,
		Kind:                runtime.KindSession,
		ImageRef:            profile.ImageRef,
		Cmd:                 append([]string(nil), profile.Cmd...),
		Networks:            []runtime.NetworkAttachment{{SegmentID: networkName}},
		Envs:                cloneStringMap(profile.Env),
		SecretBindings:      bindings,
		Limits:              runtime.ResourceLimits{TTL: ttl, Timeout: 2 * time.Minute},
		Cleanup:             runtime.CleanupSpec{TTL: ttl, Remove: true, ActionsJSON: `{"service":true}`},
		Environment:         eng.Environment.Effective(),
		AllowedCapabilities: allowedCaps,
		Capabilities:        append([]string(nil), profile.RequiresCapabilities...),
		Labels:              map[string]string{"service_profile": profile.Name},
	}
	if provider == domain.SessionProviderQemu {
		spec.Kind = runtime.KindVM
		if profile.Name == "windows" || s.ImageRef == runtime.WindowsBaseImage {
			if m.WindowsNetwork == nil {
				return cleanupStartNetworks(fmt.Errorf("%w: lab-windows network provider is not configured", ErrWindowsNativeUnavailable))
			}
			winNet, werr := m.WindowsNetwork.EnsureLabWindowsNetwork(ctx, s.EngagementID)
			if werr != nil {
				return cleanupStartNetworks(fmt.Errorf("services: ensure lab-windows network: %w", werr))
			}
			windowsNetworkProvisioned = true
			spec.Networks = []runtime.NetworkAttachment{{SegmentID: winNet.Name, IP: winNet.RunnerIP}}
			doc.raw["windows_network"] = map[string]any{
				"name": winNet.Name, "subnet": winNet.Subnet, "runner_ip": winNet.RunnerIP, "winrm_port": 5985,
			}
			if err := m.updateMeta(ctx, s, doc); err != nil {
				return cleanupStartNetworks(err)
			}
			if _, terr := EnsureWindowsVMTopology(ctx, WindowsVMInfo{
				Store: m.Store, EngagementID: s.EngagementID, RunID: s.RunID, NodeID: s.NodeID,
				SessionID: s.ID, NetworkName: winNet.Name, Subnet: winNet.Subnet,
				RunnerIP: winNet.RunnerIP, WinRMPort: 5985,
			}); terr != nil {
				return cleanupStartNetworks(fmt.Errorf("services: register lab-windows topology: %w", terr))
			}
		} else {
			spec.Networks = []runtime.NetworkAttachment{{SegmentID: "rt-labwin-" + s.EngagementID}}
		}
	}
	ref, err := rt.Create(ctx, spec)
	if err != nil {
		_ = m.failSession(ctx, s, err)
		return cleanupStartNetworks(fmt.Errorf("services: create workload: %w", err))
	}
	if err := rt.Start(ctx, ref); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = rt.Stop(cleanupCtx, ref, true)
		_ = rt.Cleanup(cleanupCtx, ref)
		cancel()
		_ = m.failSession(ctx, s, err)
		return cleanupStartNetworks(fmt.Errorf("services: start workload: %w", err))
	}
	if err := m.waitHealthy(ctx, rt, ref, s, profile); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = rt.Stop(cleanupCtx, ref, true)
		_ = rt.Cleanup(cleanupCtx, ref)
		cancel()
		_ = m.failSession(ctx, s, err)
		return cleanupStartNetworks(err)
	}
	now = m.now()
	s.ContainerID = ref.ID
	if provider == domain.SessionProviderQemu {
		s.VMID = ref.ID
	}
	s.NetworkID = networkName
	s.Status = domain.SessionStatusRunning
	if s.ExpiresAt.IsZero() || !s.ExpiresAt.After(now) {
		s.ExpiresAt = now.Add(ttl)
	}
	s.UpdatedAt = now
	doc.raw["health"] = map[string]any{"status": "healthy", "checked_at": now.Format(time.RFC3339Nano)}
	if err := m.updateMeta(ctx, s, doc); err != nil {
		return err
	}
	_ = m.appendEvent(ctx, s, "session_started", map[string]any{
		"engagement_id": s.EngagementID, "session_id": s.ID, "service_profile": profile.Name,
		"provider": string(provider), "container_id": ref.ID, "network": networkName,
		"status": string(s.Status), "capabilities": profile.RequiresCapabilities,
		"expires_at": s.ExpiresAt.UTC().Format(time.RFC3339Nano),
	})
	return nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (m *Manager) waitHealthy(ctx context.Context, rt runtime.RuntimeProvider, ref runtime.WorkloadRef, s *domain.Session, profile domain.ServiceProfile) error {
	timeout := m.HealthTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		stats, err := rt.Stats(ctx, ref)
		if err == nil && stats.Running {
			h := strings.ToLower(strings.TrimSpace(stats.Health))
			if h == "" || h == "healthy" || h == "running" || h == "up" || h == "ok" || h == "ready" || h == "none" {
				return nil
			}
			if h == "unhealthy" || h == "exited" || h == "dead" {
				return fmt.Errorf("services: service %s unhealthy (%s)", profile.Name, h)
			}
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			if err != nil {
				return fmt.Errorf("services: service health check failed: %w", err)
			}
			return fmt.Errorf("services: service %s did not become healthy in time", profile.Name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (m *Manager) failSession(ctx context.Context, s *domain.Session, cause error) error {
	safe := m.redactor().RedactString(cause.Error())
	if len(safe) > 500 {
		safe = safe[:500]
	}
	s.Status = domain.SessionStatusFailed
	s.UpdatedAt = m.now()
	_ = m.Store.UpdateSession(ctx, *s)
	_ = m.appendEvent(ctx, s, "session_failed", map[string]any{
		"engagement_id": s.EngagementID, "session_id": s.ID, "status": string(s.Status), "error": safe,
	})
	return cause
}

// CheckHealth probes runtime stats and persists the health metadata.
func (m *Manager) CheckHealth(ctx context.Context, sessionID string) (domain.ServiceHealth, error) {
	if err := m.requireStore(); err != nil {
		return domain.ServiceHealth{}, err
	}
	s, err := m.Store.GetSession(ctx, sessionID)
	if err != nil {
		return domain.ServiceHealth{}, err
	}
	now := m.now()
	health := domain.ServiceHealth{Status: "unhealthy", CheckedAt: now}
	if s.Status == domain.SessionStatusRunning && (s.ContainerID != "" || s.VMID != "") {
		rt, rerr := m.runtimeFor(s.Provider)
		if rerr != nil {
			health.Detail = rerr.Error()
		} else {
			stats, serr := rt.Stats(ctx, m.workloadRef(*s, nil))
			if serr == nil && stats.Running {
				h := strings.ToLower(strings.TrimSpace(stats.Health))
				if h == "unhealthy" || h == "exited" || h == "dead" {
					health.Status = "unhealthy"
				} else {
					health.Status = "healthy"
				}
			} else if serr != nil {
				health.Detail = m.redactor().RedactString(serr.Error())
			}
		}
	} else if s.Status == domain.SessionStatusCreating {
		health.Status = "starting"
	}
	doc, err := parseMeta(s.MetadataJSON)
	if err == nil {
		doc.raw["health"] = map[string]any{"status": health.Status, "checked_at": health.CheckedAt.Format(time.RFC3339Nano), "detail": health.Detail}
		_ = m.updateMeta(ctx, s, doc)
	}
	_ = m.appendEvent(ctx, s, "session_health", map[string]any{
		"engagement_id": s.EngagementID, "session_id": s.ID, "status": health.Status, "detail": health.Detail,
	})
	return health, nil
}

// Rotate rotates the service admin/listener token through the vault. Policy
// step-up (production/high risk) requires an approval via RotateWithApproval.
func (m *Manager) Rotate(ctx context.Context, sessionID string) error {
	return m.RotateWithApproval(ctx, sessionID, "", "")
}

func (m *Manager) RotateWithApproval(ctx context.Context, sessionID, approvalID, approvalHash string) error {
	return m.rotateWithApproval(ctx, sessionID, approvalID, approvalHash, "")
}

// rotateWithApproval performs rotate policy/approval/consume/rotation. When
// actionID is non-empty (the session actions endpoint), the approval may have
// been pre-consumed by the API with consumed_ref session_action:<actionID>.
func (m *Manager) rotateWithApproval(ctx context.Context, sessionID, approvalID, approvalHash, actionID string) error {
	if err := m.requireStore(); err != nil {
		return err
	}
	s, err := m.Store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if s.Status != domain.SessionStatusRunning {
		return fmt.Errorf("%w: session %s is %s", store.ErrConflict, s.ID, s.Status)
	}
	profile, ok := m.registry().Get(domain.ServiceProfileFromSessionMetadata(s.MetadataJSON))
	if !ok {
		return &DeniedError{Reason: "session has no registered service profile"}
	}
	eng, err := m.Store.GetEngagement(ctx, s.EngagementID)
	if err != nil {
		return err
	}
	pol, err := m.Store.GetEngagementPolicy(ctx, s.EngagementID)
	if err != nil {
		return fmt.Errorf("services: policy required: %w", err)
	}
	if !pol.Phase3Enabled {
		return &DeniedError{Reason: "phase3 is not enabled for this engagement"}
	}
	if profile.LabOnly && eng.Environment.Effective() != domain.EnvironmentLab {
		return fmt.Errorf("%w: service %q is lab-only", ErrLabOnlyDenied, profile.Name)
	}
	if profile.RequiresLabDefault && eng.Environment.Effective() != domain.EnvironmentLab &&
		!explicitProductionRule(eng, *pol, profile, profile.StepUpClass, "medium", s.SegmentID, "", m.now()) {
		return &DeniedError{Reason: fmt.Sprintf("service %q requires an explicit production campaign rule", profile.Name)}
	}
	if err := validateProfileCapabilities(*eng, *pol, profile); err != nil {
		return err
	}
	dec := policy.EvaluateV2(policy.ActionContext{
		Tool: "service_rotate", ActionClass: "session_action", Risk: "medium",
		Engagement: *eng, Policy: *pol, SegmentID: s.SegmentID, Now: m.now(),
	})
	if dec.Decision == policy.DecisionDeny {
		return &DeniedError{Reason: dec.Reason}
	}
	spec, _ := findActionSpec(profile, "rotate")
	if spec.Name == "" {
		spec = domain.ServiceActionSpec{Name: "rotate", Risk: "medium", RequiresApproval: true, ApprovalClass: profile.StepUpClass}
	}
	class := effectiveApprovalClass(profile, spec)
	hash, canonical, herr := m.actionApprovalHash(profile, s, "rotate", "{}", "", spec)
	if herr != nil {
		return herr
	}
	if dec.Decision == policy.DecisionStepUp {
		aid := strings.TrimSpace(approvalID)
		ah := strings.TrimSpace(approvalHash)
		if (aid == "") != (ah == "") {
			return errors.New("services: approval_id and approval_hash must be provided together")
		}
		if aid == "" {
			if m.Approvals == nil {
				return errors.New("services: approval service is not configured")
			}
			pending, rerr := m.Approvals.RequestApproval(ctx, ApprovalRequest{
				ApprovalKind: domain.ApprovalKindServiceAction, EngagementID: s.EngagementID,
				RunID: s.RunID, NodeID: s.NodeID, SessionID: s.ID,
				Description: "rotate service token " + profile.Name, Risk: spec.Risk,
				ProposedActionJSON: canonical, ApprovalHash: hash,
			})
			if rerr != nil {
				return rerr
			}
			return &StepUpRequiredError{Class: class, ApprovalID: pending.ID, ApprovalHash: hash, RequiredClasses: []string{class}, Reason: dec.Reason}
		}
		if ah != hash {
			return approval.ErrApprovalHashMismatch
		}
		consumeRef := "service_rotate:" + s.ID
		preConsumed := false
		if strings.TrimSpace(actionID) != "" {
			consumeRef = "session_action:" + actionID
			if pre, perr := m.approvalPreConsumed(ctx, s.EngagementID, aid, ah, consumeRef); perr == nil && pre {
				if err := m.ensureActionDispatchable(ctx, s.ID, actionID); err != nil {
					return err
				}
				preConsumed = true
			}
		}
		if !preConsumed {
			if m.Approvals == nil {
				return errors.New("services: approval service is not configured")
			}
			if _, cerr := m.Approvals.ConsumeApproval(ctx, aid, ah, "service", consumeRef); cerr != nil {
				return cerr
			}
		}
	}
	tokenRef, err := m.rotateSessionToken(ctx, s, profile, "rotate")
	if err != nil {
		return err
	}
	_ = m.appendEvent(ctx, s, "session_rotated", map[string]any{
		"engagement_id": s.EngagementID, "session_id": s.ID, "service_profile": profile.Name, "token_ref": tokenRef,
	})
	return nil
}

func (m *Manager) actionApprovalHash(profile domain.ServiceProfile, s *domain.Session, action, inputJSON, credentialRef string, spec domain.ServiceActionSpec) (string, string, error) {
	if strings.TrimSpace(inputJSON) == "" {
		inputJSON = "{}"
	}
	var inputObj any
	if err := json.Unmarshal([]byte(inputJSON), &inputObj); err != nil {
		return "", "", fmt.Errorf("services: action input JSON invalid: %w", err)
	}
	args := map[string]any{
		"session_id":      s.ID,
		"service_profile": profile.Name,
		"action":          action,
		"input":           inputObj,
		"segment_id":      s.SegmentID,
	}
	if credentialRef != "" {
		args["credential_ref"] = credentialRef
	}
	raw, canonical, err := canonicalJSONRaw(args)
	if err != nil {
		return "", "", err
	}
	risk := spec.Risk
	if risk == "" {
		risk = "high"
	}
	class := effectiveApprovalClass(profile, spec)
	hash, err := approvalhash.Compute(approvalhash.Binding{
		Kind:            string(domain.ApprovalKindServiceAction),
		EngagementID:    s.EngagementID,
		ToolName:        "service:" + profile.Name,
		ValidatedArgs:   raw,
		EffectivePolicy: m.effectivePolicyFor(profile, action, risk, class),
		ImageRef:        profile.ImageRef,
		NetworkMode:     "lab_isolated",
		CredentialScope: credentialRef,
		ServiceRefs:     []string{s.ID},
		ActionRefs:      []string{action},
		Extra: map[string]string{
			"operation":      action,
			"profile":        profile.Name,
			"session_id":     s.ID,
			"segment_id":     s.SegmentID,
			"credential_ref": credentialRef,
			"approval_class": class,
			"risk":           risk,
		},
	})
	if err != nil {
		return "", "", err
	}
	return hash, canonical, nil
}

func schemaHasCredentialRef(raw json.RawMessage) bool {
	var doc struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	_, ok := doc.Properties["credential_ref"]
	return ok
}

func sanitizeActionArgs(input map[string]any) (map[string]any, error) {
	red := vault.NewRedactor()
	var cleanAny func(v any, key string) any
	cleanAny = func(v any, key string) any {
		switch x := v.(type) {
		case string:
			if key == "content" {
				sum := sha256.Sum256([]byte(x))
				return fmt.Sprintf("[REDACTED sha256=%s bytes=%d]", hex.EncodeToString(sum[:]), len(x))
			}
			if key == "credential_ref" || key == "token_ref" || key == "ticket_ref" {
				return x
			}
			return red.RedactString(x)
		case map[string]any:
			out := make(map[string]any, len(x))
			for k, item := range x {
				out[k] = cleanAny(item, k)
			}
			return out
		case []any:
			out := make([]any, len(x))
			for i, item := range x {
				out[i] = cleanAny(item, key)
			}
			return out
		default:
			return v
		}
	}
	out, ok := cleanAny(input, "").(map[string]any)
	if !ok {
		return nil, errors.New("services: action input must be an object")
	}
	return out, nil
}

func actionTargetHost(args map[string]any) string {
	for _, k := range []string{"target", "dc", "hostname", "domain"} {
		if s, ok := args[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// Action validates the action schema, evaluates U1 policy (campaign deny,
// Phase3Enabled, allowed packs/tools, lab rules) before approval, enforces the
// shared single-use hash-bound step-up approval using the action's effective
// approval class, sanitizes all persisted/approval payloads, injects a
// transient secret binding when the action schema declares credential_ref,
// increments actions cap before side effects and dispatches the handler.
func (m *Manager) Action(ctx context.Context, req ActionRequest) error {
	if err := m.requireStore(); err != nil {
		return err
	}
	s, err := m.Store.GetSession(ctx, req.SessionID)
	if err != nil {
		return err
	}
	profileName := domain.ServiceProfileFromSessionMetadata(s.MetadataJSON)
	if profileName == "" {
		return &DeniedError{Reason: "session is not a service session"}
	}
	if req.ProfileHint != "" && req.ProfileHint != profileName {
		return &DeniedError{Reason: "service profile mismatch"}
	}
	profile, ok := m.registry().Get(profileName)
	if !ok {
		return &DeniedError{Reason: "session service profile is not registered"}
	}
	if s.Status != domain.SessionStatusRunning && req.Action != "stop" {
		return fmt.Errorf("%w: session %s is %s", store.ErrConflict, s.ID, s.Status)
	}
	if !profileAllowsAction(profile, req.Action) {
		return &DeniedError{Reason: fmt.Sprintf("action %q is not allowlisted for profile %q", req.Action, profile.Name)}
	}
	spec, found := findActionSpec(profile, req.Action)
	if !found {
		return &DeniedError{Reason: fmt.Sprintf("action %q has no schema for profile %q", req.Action, profile.Name)}
	}
	inputJSON := strings.TrimSpace(req.InputJSON)
	if inputJSON == "" {
		inputJSON = "{}"
	}
	inputJSON, err = resolveServiceFileUploadInput(ctx, m, s, req.Action, inputJSON)
	if err != nil {
		return err
	}
	args, err := ValidateActionInput(spec.InputSchema, inputJSON)
	if err != nil {
		return &DeniedError{Reason: err.Error()}
	}
	for k := range args {
		lk := strings.ToLower(k)
		if k == "credential_ref" || k == "token_ref" || k == "ticket_ref" {
			continue
		}
		for _, forbidden := range []string{"password", "passwd", "secret", "token", "nthash", "hash", "ticket", "ccache", "private_key", "api_key"} {
			if strings.Contains(lk, forbidden) {
				return &DeniedError{Reason: fmt.Sprintf("argument %q is not allowed", k)}
			}
		}
	}
	if err := phase3.RejectSecretArgs(args); err != nil {
		return &DeniedError{Reason: err.Error()}
	}
	credRef := strings.TrimSpace(req.CredentialRef)
	if v, ok := args["credential_ref"].(string); ok && strings.TrimSpace(v) != "" {
		if credRef != "" && credRef != v {
			return &DeniedError{Reason: "credential_ref mismatch between request and input"}
		}
		credRef = v
	}
	if credRef != "" {
		if !schemaHasCredentialRef(spec.InputSchema) {
			return &DeniedError{Reason: fmt.Sprintf("credential_ref is not declared for action %q", req.Action)}
		}
		if err := phase3.RejectSecretArgs(map[string]any{"credential_ref": credRef}); err != nil {
			return &DeniedError{Reason: err.Error()}
		}
	}
	if err := preValidateServiceAction(m, s, profile, req.Action, args); err != nil {
		return err
	}
	sanitizedArgs, err := sanitizeActionArgs(args)
	if err != nil {
		return err
	}
	sanitizedBytes, err := json.Marshal(sanitizedArgs)
	if err != nil {
		return err
	}
	sanitizedInput := string(sanitizedBytes)
	actionID := strings.TrimSpace(req.ActionID)
	if actionID == "" {
		actionID = uuid.NewString()
	}
	class := effectiveApprovalClass(profile, spec)
	risk := spec.Risk
	if risk == "" {
		risk = "high"
	}
	// Only explicitly classified read-only actions marked RequiresApproval=false
	// without an approval class evaluate as unclassified so the shared U1
	// policy still enforces deny/phase3/packs/lab rules while the low-risk risk
	// tier auto-allows them. Side-effecting start/stop and future actions keep
	// main's step-up approval requirement even when their risk is low.
	policyClass := class
	policyRequiresApproval := true
	if !spec.RequiresApproval && strings.TrimSpace(spec.ApprovalClass) == "" && risk == "low" &&
		serviceActionIsReadOnly(profile.Name, req.Action) {
		policyClass = ""
		policyRequiresApproval = false
	}
	// Evaluate U1 policy before any approval request/consumption or side effect.
	eng, err := m.Store.GetEngagement(ctx, s.EngagementID)
	if err != nil {
		return err
	}
	polPtr, err := m.Store.GetEngagementPolicy(ctx, s.EngagementID)
	if err != nil {
		return fmt.Errorf("services: engagement policy required: %w", err)
	}
	decision, err := m.evaluateServicePolicyWithApproval(eng, *polPtr, profile, policyClass, risk, s.SegmentID, actionTargetHost(args), policyRequiresApproval)
	if err != nil {
		return err
	}
	hash, canonical, err := m.actionApprovalHash(profile, s, req.Action, sanitizedInput, credRef, spec)
	if err != nil {
		return err
	}
	approvalRequired := decision.Decision == policy.DecisionStepUp || decision.Decision == "" || spec.RequiresApproval
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		return errors.New("services: approval_id and approval_hash must be provided together")
	}
	if approvalRequired && approvalID == "" {
		if m.Approvals == nil {
			return errors.New("services: approval service is not configured")
		}
		pending, rerr := m.Approvals.RequestApproval(ctx, ApprovalRequest{
			ApprovalKind: domain.ApprovalKindServiceAction,
			EngagementID: s.EngagementID, RunID: s.RunID, NodeID: s.NodeID,
			SessionID: s.ID, SessionActionID: actionID,
			Description: fmt.Sprintf("service %s action %s", profile.Name, req.Action),
			Risk:        risk, ProposedActionJSON: canonical,
			BlastRadiusJSON: fmt.Sprintf(`{"actions":1,"profile":%q,"approval_class":%q}`, profile.Name, class),
			CleanupPlanJSON: `{"cleanup_kind":"session"}`,
			ApprovalHash:    hash,
		})
		if rerr != nil {
			return rerr
		}
		reason := decision.Reason
		if reason == "" {
			reason = fmt.Sprintf("step-up class %q requires explicit approval", class)
		}
		return &StepUpRequiredError{Class: class, ApprovalID: pending.ID, ApprovalHash: hash, RequiredClasses: []string{class}, Reason: reason}
	}
	if approvalID != "" && approvalHash != hash {
		return approval.ErrApprovalHashMismatch
	}
	// Check/increment actions cap before consuming approval and side effects;
	// release on approval/policy/handler failure. Callers such as the governed
	// U3 session_action tool may have already reserved the action cap at the
	// tool boundary; in that case skip the second reservation but still verify
	// the tracker/policy is available and not already exceeded.
	capReserved := false
	if req.ActionCapsReserved {
		if m.Caps == nil || m.Caps.Store == nil {
			return errors.New("services: cap tracker is not configured for action")
		}
		if err := m.Caps.Check(ctx, s.EngagementID, s.RunID); err != nil {
			return err
		}
	} else {
		if err := m.reserveCap(ctx, s, domain.CapMetricActions); err != nil {
			return err
		}
		capReserved = true
	}
	releaseCap := func() {
		if capReserved {
			capReserved = false
			_ = m.releaseCap(ctx, s, domain.CapMetricActions)
		}
	}
	if approvalID != "" {
		preConsumed := false
		if pre, perr := m.approvalPreConsumed(ctx, s.EngagementID, approvalID, approvalHash, "session_action:"+actionID); perr == nil && pre {
			if err := m.ensureActionDispatchable(ctx, s.ID, actionID); err != nil {
				releaseCap()
				return err
			}
			preConsumed = true
		}
		if !preConsumed {
			if m.Approvals == nil {
				releaseCap()
				return errors.New("services: approval service is not configured")
			}
			if _, cerr := m.Approvals.ConsumeApproval(ctx, approvalID, approvalHash, "service", "session_action:"+actionID); cerr != nil {
				releaseCap()
				return cerr
			}
		}
		// Re-evaluate policy after approval consumption so deny rules or
		// policy changes fail closed before any side effect.
		eng2, eerr := m.Store.GetEngagement(ctx, s.EngagementID)
		if eerr != nil {
			releaseCap()
			return eerr
		}
		pol2, perr := m.Store.GetEngagementPolicy(ctx, s.EngagementID)
		if perr != nil {
			releaseCap()
			return fmt.Errorf("services: engagement policy required: %w", perr)
		}
		if _, derr := m.evaluateServicePolicyWithApproval(eng2, *pol2, profile, policyClass, risk, s.SegmentID, actionTargetHost(args), policyRequiresApproval); derr != nil {
			releaseCap()
			return derr
		}
	}
	rt, rtErr := m.runtimeFor(s.Provider)
	if rtErr != nil {
		releaseCap()
		return rtErr
	}
	redactor := m.redactor()
	bindings := secretBindingsFromMeta(s.MetadataJSON)
	actionSecretFile := ""
	if credRef != "" {
		acPre := &actionContext{m: m, session: s, profile: profile, action: req.Action, redactor: redactor, actionID: actionID}
		if err := acPre.requireCredentialMaterial(ctx, credRef, false); err != nil {
			releaseCap()
			return err
		}
		actionSecretFile = "/work/.pwnix/secrets/action-" + safeToken(actionID)
		bindings = append(bindings, runtime.SecretBinding{
			CredentialID: credRef, FilePath: actionSecretFile, FileMode: 0o400,
		})
	}
	ac := &actionContext{
		m: m, session: s, profile: profile, action: req.Action, args: args,
		credentialRef: credRef, approvalID: approvalID, actionID: actionID,
		segmentID: s.SegmentID, runtime: rt, redactor: redactor,
		actionSecretFile:   actionSecretFile,
		credentialResolved: credRef != "",
	}
	ac.ref = m.workloadRef(*s, bindings)
	var out map[string]any
	switch profile.Name {
	case "sliver":
		out, err = handleSliverAction(ctx, ac)
	case "caldera":
		out, err = handleCalderaAction(ctx, ac)
	case "metasploit":
		out, err = handleMetasploitAction(ctx, ac)
	case "responder":
		out, err = handleResponderAction(ctx, ac)
	case "chisel", "ligolo-ng":
		out, err = handlePivotAction(ctx, ac)
	case "windows":
		out, err = handleWindowsAction(ctx, ac)
	default:
		err = fmt.Errorf("services: profile %q has no action handler", profile.Name)
	}
	if err == nil && ac.recordErr != nil {
		err = ac.recordErr
	}
	if actionSecretFile != "" {
		if cerr := ac.cleanupActionSecret(ctx); cerr != nil {
			if err == nil {
				err = cerr
			} else {
				err = errors.Join(err, cerr)
			}
		}
	}
	status := domain.SessionActionDone
	errMsg := ""
	if err != nil {
		status = domain.SessionActionFailed
		errMsg = redactor.RedactString(err.Error())
		releaseCap()
	}
	outJSON := "{}"
	outputArtifactID := ""
	if out != nil {
		safeOut := map[string]any{}
		for k, v := range out {
			safeOut[k] = redactAny(v, redactor)
		}
		b, _ := json.Marshal(safeOut)
		outJSON = redactor.RedactString(string(b))
		if err == nil && req.Action == "file_download" && m.Artifacts != nil && m.Artifacts.Records != nil {
			if content, ok := safeOut["content"].(string); ok && content != "" {
				art, putErr := m.Artifacts.Put(ctx, s.RunID, "session:"+s.ID+":file_download:"+actionID, domain.ArtifactUntrusted, "text/plain", []byte(content))
				if putErr != nil {
					err = putErr
					status = domain.SessionActionFailed
					errMsg = redactor.RedactString(putErr.Error())
					releaseCap()
				} else if art != nil {
					outputArtifactID = art.ID
				}
			}
		}
	}
	actRow := domain.SessionAction{
		ID: actionID, SessionID: s.ID, RunID: s.RunID, NodeID: s.NodeID,
		ApprovalID: approvalID, Action: req.Action, InputJSON: sanitizedInput,
		OutputArtifactID: outputArtifactID,
		Status:           status, Error: errMsg, CreatedAt: m.now(), StartedAt: m.now(), EndedAt: m.now(),
	}
	if err := ac.createActionRecord(ctx, actRow); err != nil {
		return err
	}
	_ = m.appendEvent(ctx, s, "session_action", map[string]any{
		"engagement_id": s.EngagementID, "session_id": s.ID, "action_id": actionID,
		"service_profile": profile.Name, "action": req.Action, "status": string(status),
		"approval_id": approvalID, "approval_class": class, "output": truncateString(outJSON, 500),
	})
	if err != nil {
		return err
	}
	if ac.stopAfter {
		if serr := m.Stop(ctx, s.ID, "action_stop"); serr != nil {
			return serr
		}
	}
	return nil
}

// Stop tears down the runtime workload, removes pivot routes/listeners, retries
// cleanup once, marks the cleanup action done with attestation and is idempotent.
func (m *Manager) Stop(ctx context.Context, sessionID, reason string) error {
	if err := m.requireStore(); err != nil {
		return err
	}
	s, err := m.Store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if s.Status == domain.SessionStatusCleaned {
		return nil
	}
	profileName := domain.ServiceProfileFromSessionMetadata(s.MetadataJSON)
	if reason == "" {
		reason = "stop"
	}
	var cleanupErrs []error
	// Remove pivot routes before container teardown.
	routesRemoved := 0
	doc, derr := parseMeta(s.MetadataJSON)
	if derr != nil {
		cleanupErrs = append(cleanupErrs, derr)
		doc = &metaDoc{raw: map[string]any{}}
	}
	if routesRaw, ok := doc.raw["routes"]; ok {
		if arr, ok := routesRaw.([]any); ok && len(arr) > 0 {
			if m.Gateway == nil {
				cleanupErrs = append(cleanupErrs, errors.New("services: gateway is not configured for pivot route cleanup"))
			}
			for _, item := range arr {
				if m.Gateway == nil {
					break
				}
				obj, ok := item.(map[string]any)
				if !ok {
					continue
				}
				route, rerr := routeFromArgs(obj)
				if rerr != nil {
					cleanupErrs = append(cleanupErrs, rerr)
					continue
				}
				if rerr := m.removeRouteFromGateway(ctx, s.EngagementID, s.ID, route); rerr != nil {
					cleanupErrs = append(cleanupErrs, rerr)
					continue
				}
				_ = m.appendEvent(ctx, s, "network_flow", map[string]any{
					"engagement_id": s.EngagementID, "segment": route.ToSegmentID,
					"dst_ip": route.CIDR, "dst_port": fmt.Sprint(route.Port), "protocol": route.Protocol,
					"action": "remove", "reason": "pivot_route_removed", "session_id": s.ID,
				})
				routesRemoved++
			}
		}
	}
	// C2 teardown verification: stop listeners/operations/jobs and verify no
	// lingering sessions/agents before the workload is removed.
	teardownFields, teardownErrs := m.teardownServiceBeforeStop(ctx, s, profileName, doc)
	if len(teardownErrs) > 0 {
		cleanupErrs = append(cleanupErrs, teardownErrs...)
	}
	// Stop/cleanup runtime workload with one retry.
	if s.ContainerID != "" || s.VMID != "" {
		rt, rerr := m.runtimeFor(s.Provider)
		if rerr != nil {
			cleanupErrs = append(cleanupErrs, rerr)
		} else {
			ref := m.workloadRef(*s, nil)
			var lastErr error
			for attempt := 0; attempt < 2; attempt++ {
				lastErr = errors.Join(rt.Stop(ctx, ref, true), rt.Cleanup(ctx, ref))
				if lastErr == nil {
					break
				}
			}
			if lastErr != nil {
				cleanupErrs = append(cleanupErrs, lastErr)
			}
		}
	}
	l2Removed := false
	l2Residual := false
	if profileName == "responder" && doc != nil {
		if l2Net, ok := doc.raw["l2_network_id"].(string); ok && strings.TrimSpace(l2Net) != "" {
			removed, rerr := removeL2ProviderNetwork(ctx, m.L2Provider, s.EngagementID, s.SegmentID)
			if rerr != nil {
				l2Residual = true
				cleanupErrs = append(cleanupErrs, fmt.Errorf("services: remove L2 segment network: %w", rerr))
			} else {
				l2Removed = removed
				l2Residual = !removed
			}
		}
	}
	windowsNetworkRemoved := false
	windowsNetworkResidual := false
	if profileName == "windows" || (doc != nil && doc.raw["windows_network"] != nil) {
		removed, rerr := removeWindowsNetworkProvider(ctx, m.WindowsNetwork, s.EngagementID)
		if rerr != nil {
			windowsNetworkResidual = true
			cleanupErrs = append(cleanupErrs, fmt.Errorf("services: remove lab-windows network: %w", rerr))
		} else {
			windowsNetworkRemoved = removed
			windowsNetworkResidual = !removed
		}
		if terr := RemoveWindowsVMTopology(ctx, m.Store, s.EngagementID); terr != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("services: remove lab-windows topology: %w", terr))
		}
	}
	action := m.findCleanupAction(ctx, *s)
	if action == nil && profileName != "" && m.Store != nil {
		now := m.now()
		created := domain.CleanupAction{
			ID: uuid.NewString(), EngagementID: s.EngagementID, RunID: s.RunID,
			Kind: domain.CleanupKindSession, TargetRef: "session:" + s.ID,
			CommandJSON: fmt.Sprintf(`{"session_id":%q,"provider":%q,"image_ref":%q,"service_profile":%q}`, s.ID, s.Provider, s.ImageRef, profileName),
			Status:      domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		if err := m.registerCleanupAction(ctx, created); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("services: register cleanup action: %w", err))
		} else {
			action = &created
		}
	}
	ownedCleanupAttestation := action == nil || action.Status == domain.CleanupStatusPending
	if action != nil && action.Status == domain.CleanupStatusPending {
		_ = m.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusRunning, "", "{}")
		action.Status = domain.CleanupStatusRunning
	}
	attestation := map[string]any{
		"executor": "session_service", "kind": "session",
		"session_id": s.ID, "service_profile": profileName, "provider": string(s.Provider),
		"container_id": s.ContainerID, "status": "cleaned", "verified": true,
		"routes_removed": routesRemoved, "reason": reason,
		"listeners_stopped": true, "residual_network_removed": l2Removed,
		"residual_network_present": l2Residual,
		"windows_network_removed":  windowsNetworkRemoved, "windows_network_present": windowsNetworkResidual,
	}
	for k, v := range teardownFields {
		attestation[k] = v
	}
	if len(cleanupErrs) > 0 {
		safe := m.redactor().RedactString(errors.Join(cleanupErrs...).Error())
		attestation["status"] = "failed"
		attestation["verified"] = false
		attestation["routes_cleaned"] = false
		attestation["error"] = safe
		attJSON, _ := json.Marshal(attestation)
		if action != nil {
			_ = m.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusFailed, "", string(attJSON))
		}
		s.Status = domain.SessionStatusFailed
		s.UpdatedAt = m.now()
		_ = m.Store.UpdateSession(ctx, *s)
		_ = m.appendEvent(ctx, s, "cleanup_failed", map[string]any{
			"engagement_id": s.EngagementID, "session_id": s.ID, "service_profile": profileName, "error": safe, "escalation": true,
		})
		// Never propagate raw cleanup error text (which may include secret
		// material from a runtime/command failure) to callers/logs.
		return errors.New(safe)
	}
	now := m.now()
	attestation["routes_cleaned"] = true
	attestation["verified_at"] = now.Format(time.RFC3339Nano)
	s.Status = domain.SessionStatusCleaned
	s.StoppedAt = now
	s.UpdatedAt = now
	doc.raw["health"] = map[string]any{"status": "unhealthy", "checked_at": now.Format(time.RFC3339Nano), "detail": "stopped"}
	delete(doc.raw, "listener")
	delete(doc.raw, "operation")
	delete(doc.raw, "routes")
	s.MetadataJSON = doc.encode()
	if err := m.Store.UpdateSession(ctx, *s); err != nil {
		return err
	}
	attJSON, _ := json.Marshal(attestation)
	if action != nil {
		if action.Status != domain.CleanupStatusDone {
			_ = m.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusDone, "", string(attJSON))
		}
	}
	_ = m.appendEvent(ctx, s, "session_stopped", map[string]any{
		"engagement_id": s.EngagementID, "session_id": s.ID, "service_profile": profileName,
		"status": string(s.Status), "cleanup_action_id": cleanupID(action),
	})
	if ownedCleanupAttestation {
		_ = m.appendEvent(ctx, s, "cleanup_attestation", attestation)
	}
	return nil
}

func cleanupID(a *domain.CleanupAction) string {
	if a == nil {
		return ""
	}
	return a.ID
}

func (m *Manager) findCleanupAction(ctx context.Context, s domain.Session) *domain.CleanupAction {
	target := "session:" + s.ID
	actions, err := m.Store.ListCleanupActionsByRun(ctx, s.RunID)
	if err != nil {
		return nil
	}
	for i := range actions {
		if actions[i].Kind == domain.CleanupKindSession && actions[i].TargetRef == target {
			cp := actions[i]
			return &cp
		}
	}
	if pending, err := m.Store.ListPendingCleanupActionsByEngagement(ctx, s.EngagementID); err == nil {
		for i := range pending {
			if pending[i].Kind == domain.CleanupKindSession && pending[i].TargetRef == target {
				cp := pending[i]
				return &cp
			}
		}
	}
	return nil
}

func (m *Manager) removeRouteFromGateway(ctx context.Context, engagementID, sessionID string, route pivotRoute) error {
	if m.Gateway == nil {
		return errors.New("services: gateway is not configured for route cleanup")
	}
	toSeg, err := m.Store.GetSegment(ctx, route.ToSegmentID)
	if err != nil {
		return fmt.Errorf("services: route to segment unavailable: %w", err)
	}
	if toSeg.EngagementID != engagementID {
		return fmt.Errorf("services: route to segment is not in engagement")
	}
	owned, err := m.routeOwnedByOtherSession(ctx, engagementID, sessionID, route)
	if err != nil {
		return err
	}
	if owned {
		// Another live service session still owns the same gateway allow rule;
		// leave the shared rule in place and only clean this session's metadata.
		return nil
	}
	existing, gerr := m.Store.GetRTNetSegmentPolicy(ctx, engagementID, route.ToSegmentID)
	if errors.Is(gerr, store.ErrNotFound) {
		// The per-segment DB row is the only authoritative copy of allow
		// rules. Without it we cannot prove the gateway snapshot has no stale
		// rule for this route, so fail closed and surface unverified teardown.
		return fmt.Errorf("services: segment policy for route cleanup is missing; cannot verify gateway allow-rule removal: %w", store.ErrNotFound)
	}
	if gerr != nil {
		return fmt.Errorf("services: load segment policy for route cleanup: %w", gerr)
	}
	var segPol gateway.SegmentPolicy
	if err := json.Unmarshal([]byte(existing.PolicyJSON), &segPol); err != nil {
		return fmt.Errorf("services: existing segment policy is invalid: %w", err)
	}
	protocols := []string{route.Protocol}
	if route.Protocol == "any" {
		protocols = []string{"tcp", "udp"}
	}
	var removeRules []rtnet.AllowRule
	for _, proto := range protocols {
		removeRules = append(removeRules, rtnet.AllowRule{CIDR: route.CIDR, Port: fmt.Sprint(route.Port), Protocol: proto})
	}
	filtered := make([]rtnet.AllowRule, 0, len(segPol.Allow))
	removedRule := false
	for _, rule := range segPol.Allow {
		if hasAllowRule(removeRules, rule) {
			removedRule = true
			continue
		}
		filtered = append(filtered, rule)
	}
	if !removedRule {
		return nil
	}
	segPol.Allow = filtered
	if _, err = m.Gateway.PushSegment(ctx, segPol); err != nil {
		return fmt.Errorf("services: push pivot route removal failed: %w", err)
	}
	return nil
}

func (m *Manager) routeOwnedByOtherSession(ctx context.Context, engagementID, sessionID string, route pivotRoute) (bool, error) {
	sessions, err := m.Store.ListSessionsByEngagement(ctx, engagementID)
	if err != nil {
		return false, fmt.Errorf("services: list sessions for route ownership: %w", err)
	}
	for i := range sessions {
		other := sessions[i]
		if other.ID == sessionID || other.Status == domain.SessionStatusCleaned {
			continue
		}
		doc, perr := parseMeta(other.MetadataJSON)
		if perr != nil {
			return false, fmt.Errorf("services: parse session metadata for route ownership: %w", perr)
		}
		rawRoutes, _ := doc.raw["routes"].([]any)
		for _, item := range rawRoutes {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			otherRoute, rerr := routeFromArgs(obj)
			if rerr != nil {
				return false, fmt.Errorf("services: invalid sibling route metadata: %w", rerr)
			}
			if pivotRoutesShareRule(route, otherRoute) {
				return true, nil
			}
		}
	}
	return false, nil
}

func pivotRoutesShareRule(a, b pivotRoute) bool {
	if a.ToSegmentID != b.ToSegmentID || a.CIDR != b.CIDR || a.Port != b.Port {
		return false
	}
	protos := func(p string) []string {
		if p == "any" {
			return []string{"tcp", "udp"}
		}
		return []string{p}
	}
	for _, pa := range protos(a.Protocol) {
		for _, pb := range protos(b.Protocol) {
			if pa == pb {
				return true
			}
		}
	}
	return false
}

// Reconcile expires TTL sessions, cleans orphans through the lab runner and
// retries cleanup once. Called from rtw reconcile maintenance.
func (m *Manager) Reconcile(ctx context.Context, now time.Time) (ServiceReport, error) {
	report := ServiceReport{}
	if err := m.requireStore(); err != nil {
		return report, err
	}
	if now.IsZero() {
		now = m.now()
	}
	engagements, err := m.Store.ListEngagements(ctx)
	if err != nil {
		return report, err
	}
	var errs []error
	for _, eng := range engagements {
		sessions, lerr := m.Store.ListSessionsByEngagement(ctx, eng.ID)
		if lerr != nil {
			errs = append(errs, lerr)
			continue
		}
		for _, s := range sessions {
			if domain.ServiceProfileFromSessionMetadata(s.MetadataJSON) == "" {
				continue
			}
			if (s.Status == domain.SessionStatusRunning || s.Status == domain.SessionStatusCreating) && !s.ExpiresAt.IsZero() && !s.ExpiresAt.After(now) {
				report.Expired = append(report.Expired, s.ID)
				if serr := m.Stop(ctx, s.ID, "ttl_expired"); serr != nil {
					errs = append(errs, serr)
				} else {
					report.Cleaned = append(report.Cleaned, s.ID)
				}
			}
		}
		if m.Runner != nil {
			orphans, rerr := m.Runner.ListOrphans(ctx, eng.ID)
			if rerr != nil {
				errs = append(errs, rerr)
			} else {
				for _, id := range orphans.Containers {
					report.Orphans = append(report.Orphans, id)
					if rmErr := m.Runner.RemoveContainer(ctx, id, true); rmErr != nil {
						errs = append(errs, rmErr)
					}
				}
			}
		}
	}
	for _, e := range errs {
		report.Errors = append(report.Errors, m.redactor().RedactString(e.Error()))
	}
	return report, errors.Join(errs...)
}

// HandleOp dispatches U3 session operations (base + service_action/listener/route).
func (m *Manager) HandleOp(ctx context.Context, req OpRequest) error {
	if err := m.requireStore(); err != nil {
		return err
	}
	validOps := map[string]bool{
		"start": true, "health": true, "rotate": true, "stop": true,
		"exec": true, "file_upload": true, "file_download": true,
		"service_action": true, "listener": true, "route": true,
	}
	if !validOps[req.Op] {
		return fmt.Errorf("services: unknown session op %q", req.Op)
	}
	switch req.Op {
	case "start":
		return m.Start(ctx, req.SessionID)
	case "health":
		_, err := m.CheckHealth(ctx, req.SessionID)
		return err
	case "rotate":
		return m.rotateWithApproval(ctx, req.SessionID, req.ApprovalID, req.ApprovalHash, req.ActionID)
	case "stop":
		return m.Stop(ctx, req.SessionID, "op_stop")
	}
	s, err := m.Store.GetSession(ctx, req.SessionID)
	if err != nil {
		return err
	}
	profileName := domain.ServiceProfileFromSessionMetadata(s.MetadataJSON)
	if profileName == "" {
		return fmt.Errorf("services: session %s is not a service session", s.ID)
	}
	if req.ServiceProfile != "" && req.ServiceProfile != profileName {
		return &DeniedError{Reason: "service_profile does not match session profile"}
	}
	profile, ok := m.registry().Get(profileName)
	if !ok {
		return &DeniedError{Reason: "session service profile is not registered"}
	}
	action := req.Action
	inputJSON := req.InputJSON
	if req.Op == "listener" {
		action = "listener"
		if inputJSON == "" {
			inputJSON = "{}"
		}
	}
	if req.Op == "route" {
		action = "route"
		if inputJSON == "" {
			inputJSON = "{}"
		}
	}
	if req.Op == "service_action" {
		if action == "" {
			return &DeniedError{Reason: "service_action requires action"}
		}
	}
	if req.Op == "exec" || req.Op == "file_upload" || req.Op == "file_download" {
		action = req.Op
	}
	if action == "" {
		return &DeniedError{Reason: "service action is required"}
	}
	allowed := false
	for _, a := range profile.AllowedActions {
		if a == action {
			allowed = true
			break
		}
	}
	if !allowed {
		return &DeniedError{Reason: fmt.Sprintf("action %q is not allowlisted for profile %q", action, profile.Name)}
	}
	return m.Action(ctx, ActionRequest{
		SessionID: req.SessionID, ActionID: req.ActionID, Action: action,
		InputJSON: inputJSON, ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
		CredentialRef: req.CredentialRef, ActionCapsReserved: req.ActionCapsReserved,
	})
}

type actionContext struct {
	m                  *Manager
	session            *domain.Session
	profile            domain.ServiceProfile
	action             string
	args               map[string]any
	credentialRef      string
	approvalID         string
	actionID           string
	segmentID          string
	runtime            runtime.RuntimeProvider
	ref                runtime.WorkloadRef
	redactor           *vault.Redactor
	execArgv           []string
	rawOutput          string
	redactedOutput     string
	stopAfter          bool
	actionSecretFile   string
	credentialResolved bool
	vaultRecorded      []string
	recordErr          error
}

func (ac *actionContext) exec(ctx context.Context, argv []string) (runtime.ExecResult, error) {
	if ac.runtime == nil {
		return runtime.ExecResult{}, errors.New("services: runtime is not configured")
	}
	res, err := ac.runtime.Exec(ctx, ac.ref, argv, runtime.ExecOptions{MaxBytes: 1 << 20})
	if err != nil {
		safe := ac.redactor.RedactString(err.Error())
		return res, errors.New(safe)
	}
	ac.rawOutput = string(res.Stdout) + "\n" + string(res.Stderr)
	res.Stdout = ac.redactor.RedactBytes(res.Stdout)
	res.Stderr = ac.redactor.RedactBytes(res.Stderr)
	ac.redactedOutput = string(res.Stdout) + "\n" + string(res.Stderr)
	return res, nil
}

func (ac *actionContext) cleanupActionSecret(ctx context.Context) error {
	if ac == nil || ac.actionSecretFile == "" || ac.runtime == nil {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := ac.runtime.Exec(cleanupCtx, ac.ref, []string{"rm", "-f", ac.actionSecretFile}, runtime.ExecOptions{MaxBytes: 1024})
	if err != nil {
		return fmt.Errorf("services: cleanup transient credential file: %w", err)
	}
	return nil
}

func (ac *actionContext) validateListenerSegment() error {
	if explicit, _ := ac.args["segment_id"].(string); explicit != "" {
		if explicit != ac.session.SegmentID {
			return fmt.Errorf("services: listener segment_id %q does not match session segment %q", explicit, ac.session.SegmentID)
		}
	}
	seg, err := ac.m.Store.GetSegment(context.Background(), ac.session.SegmentID)
	if err != nil || seg.EngagementID != ac.session.EngagementID {
		return fmt.Errorf("services: listener segment is not in engagement")
	}
	return nil
}

func (ac *actionContext) setListener(v map[string]any) {
	_ = ac.m.appendMetaField(context.Background(), ac.session, "listener", v)
}

func (ac *actionContext) sessionListener() (map[string]any, bool) {
	doc, err := parseMeta(ac.session.MetadataJSON)
	if err != nil {
		return nil, false
	}
	v, ok := doc.raw["listener"].(map[string]any)
	return v, ok
}

func (ac *actionContext) setServiceField(key string, value any) {
	_ = ac.m.appendMetaField(context.Background(), ac.session, key, value)
}

func (ac *actionContext) routes() []map[string]any {
	doc, err := parseMeta(ac.session.MetadataJSON)
	if err != nil {
		return []map[string]any{}
	}
	arr, _ := doc.raw["routes"].([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (ac *actionContext) appendRoute(r pivotRoute) {
	doc, err := parseMeta(ac.session.MetadataJSON)
	if err != nil {
		return
	}
	arr, _ := doc.raw["routes"].([]any)
	arr = append(arr, map[string]any{
		"from_segment_id": r.FromSegmentID, "to_segment_id": r.ToSegmentID,
		"cidr": r.CIDR, "port": r.Port, "protocol": r.Protocol,
	})
	doc.raw["routes"] = arr
	_ = ac.m.updateMeta(context.Background(), ac.session, doc)
}

func (ac *actionContext) removeRoute(r pivotRoute) {
	doc, err := parseMeta(ac.session.MetadataJSON)
	if err != nil {
		return
	}
	arr, _ := doc.raw["routes"].([]any)
	out := make([]any, 0, len(arr))
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		itemRoute, rerr := routeFromArgs(obj)
		if rerr == nil && itemRoute == r {
			continue
		}
		out = append(out, item)
	}
	doc.raw["routes"] = out
	_ = ac.m.updateMeta(context.Background(), ac.session, doc)
}

func (ac *actionContext) recordTechnique(techniqueID, name, outcome string) {
	if ac.m.Attack == nil {
		return
	}
	if outcome == "" {
		outcome = attack.OutcomeSuccess
	}
	target := ac.session.SegmentID
	if target == "" {
		target = ac.session.ID
	}
	err := ac.m.Attack.RecordServiceStep(context.Background(), attack.ServiceStepInput{
		EngagementID:  ac.session.EngagementID,
		RunID:         ac.session.RunID,
		NodeID:        ac.session.NodeID,
		SessionID:     ac.session.ID,
		InvocationID:  ac.actionID,
		TechniqueID:   techniqueID,
		TechniqueName: name,
		Platform:      "linux",
		Target:        target,
		Outcome:       outcome,
	})
	if err != nil {
		ac.recordErr = errors.Join(ac.recordErr, err)
	}
}

// teardownServiceBeforeStop performs C2-specific teardown verification before
// the runtime workload is force-removed: Sliver listener stop + no lingering
// sessions, Caldera operation stop + no lingering agents, Metasploit job kill
// + no lingering jobs. Failures are returned and escalate through the normal
// cleanup failure attestation/event path.
func (m *Manager) teardownServiceBeforeStop(ctx context.Context, s *domain.Session, profileName string, doc *metaDoc) (map[string]any, []error) {
	fields := map[string]any{"teardown_verified": true}
	var errs []error
	if profileName != "sliver" && profileName != "caldera" && profileName != "metasploit" {
		return fields, nil
	}
	if doc == nil {
		doc = &metaDoc{raw: map[string]any{}}
	}
	if s.ContainerID == "" && s.VMID == "" {
		return fields, nil
	}
	rt, err := m.runtimeFor(s.Provider)
	if err != nil {
		fields["teardown_verified"] = false
		return fields, []error{err}
	}
	ref := m.workloadRef(*s, nil)
	exec := func(argv []string) (runtime.ExecResult, error) {
		return rt.Exec(ctx, ref, argv, runtime.ExecOptions{Timeout: 10 * time.Second, MaxBytes: 1 << 20})
	}
	switch profileName {
	case "sliver":
		if listener, ok := doc.raw["listener"].(map[string]any); ok && listener != nil {
			lid, _ := listener["listener_id"].(string)
			lid = safeToken(strings.TrimSpace(lid))
			if lid != "" {
				res, xerr := exec([]string{"/usr/local/bin/sliver-server", "operator", "--listener-stop", lid})
				if xerr != nil {
					errs = append(errs, fmt.Errorf("services: sliver listener stop: %w", xerr))
				} else if res.ExitCode != 0 {
					errs = append(errs, fmt.Errorf("services: sliver listener stop exited %d", res.ExitCode))
				} else {
					fields["listeners_removed"] = 1
				}
			}
		}
		res, xerr := exec([]string{"/usr/local/bin/sliver-server", "operator", "--list-sessions"})
		if xerr != nil {
			errs = append(errs, fmt.Errorf("services: sliver verify sessions: %w", xerr))
		} else if res.ExitCode != 0 {
			errs = append(errs, fmt.Errorf("services: sliver verify sessions exited %d", res.ExitCode))
		} else if lingeringC2Output(res.Stdout) {
			errs = append(errs, errors.New("services: sliver teardown verification found lingering sessions/agents"))
		} else {
			fields["sessions_cleared"] = true
			fields["agents_checked"] = true
		}
		if len(errs) == 0 {
			delete(doc.raw, "listener")
		}
	case "caldera":
		if op, ok := doc.raw["operation"].(map[string]any); ok && op != nil {
			opID, _ := op["operation_id"].(string)
			opID = safeToken(strings.TrimSpace(opID))
			if opID != "" {
				res, xerr := exec([]string{"/usr/local/bin/caldera-server", "operation", "stop", "--id", opID})
				if xerr != nil {
					errs = append(errs, fmt.Errorf("services: caldera operation stop: %w", xerr))
				} else if res.ExitCode != 0 {
					errs = append(errs, fmt.Errorf("services: caldera operation stop exited %d", res.ExitCode))
				} else {
					fields["operation_stopped"] = 1
				}
			}
		}
		res, xerr := exec([]string{"/usr/local/bin/caldera-server", "list", "agents"})
		if xerr != nil {
			errs = append(errs, fmt.Errorf("services: caldera verify agents: %w", xerr))
		} else if res.ExitCode != 0 {
			errs = append(errs, fmt.Errorf("services: caldera verify agents exited %d", res.ExitCode))
		} else if lingeringC2Output(res.Stdout) {
			errs = append(errs, errors.New("services: caldera teardown verification found lingering agents"))
		} else {
			fields["agents_cleared"] = true
		}
		if len(errs) == 0 {
			delete(doc.raw, "operation")
		}
	case "metasploit":
		killOK := false
		res, xerr := exec([]string{"/usr/local/bin/pwnix-msf", "--kill-jobs"})
		if xerr != nil {
			errs = append(errs, fmt.Errorf("services: metasploit kill jobs: %w", xerr))
		} else if res.ExitCode != 0 {
			errs = append(errs, fmt.Errorf("services: metasploit kill jobs exited %d", res.ExitCode))
		} else {
			fields["jobs_killed"] = true
			killOK = true
		}
		res, xerr = exec([]string{"/usr/local/bin/pwnix-msf", "--list-jobs"})
		if xerr != nil {
			errs = append(errs, fmt.Errorf("services: metasploit verify jobs: %w", xerr))
		} else if res.ExitCode != 0 {
			errs = append(errs, fmt.Errorf("services: metasploit verify jobs exited %d", res.ExitCode))
		} else if lingeringC2Output(res.Stdout) {
			errs = append(errs, errors.New("services: metasploit teardown verification found lingering jobs/sessions"))
		} else if killOK {
			fields["jobs_cleared"] = true
		}
	}
	if len(errs) > 0 {
		fields["teardown_verified"] = false
	}
	return fields, errs
}

var (
	lingeringCountPattern    = regexp.MustCompile(`\b[1-9][0-9]*\s+(?:active\s+|lingering\s+)?(?:sessions?|agents?|jobs?|implants?|listeners?)\b`)
	lingeringKeyCountPattern = regexp.MustCompile(`\b(?:sessions?|agents?|jobs?|implants?|listeners?)\s*(?:[:=]|count)\s*[1-9][0-9]*\b`)
	lingeringTokenPattern    = regexp.MustCompile(`\b(?:session|agent|listener|implant)-[A-Za-z0-9._:-]+`)
	lingeringNoneLinePattern = regexp.MustCompile(`\b(?:no|none|zero|0)\b.*\b(?:active\s+|lingering\s+)?(?:sessions?|agents?|jobs?|implants?|listeners?)\b`)
	lingeringZeroLinePattern = regexp.MustCompile(`\b(?:sessions?|agents?|jobs?|implants?|listeners?)\s*(?:[:=]|count)\s*0\b`)
)

// lingeringC2Output reports whether C2 list/kill output indicates lingering
// sessions, agents, listeners or jobs. Structured JSON output (the msf wrapper)
// is inspected by field name first; plain-text output ignores explicit
// none/zero lines so messages such as "No active sessions or jobs." are not
// false positives while nonzero counts and named session/agent tokens still
// fail closed.
func lingeringC2Output(stdout []byte) bool {
	text := strings.TrimSpace(string(stdout))
	if text == "" {
		return false
	}
	if lingering, ok := lingeringJSONOutput(text); ok {
		return lingering
	}
	for _, raw := range strings.Split(text, "\n") {
		l := strings.ToLower(strings.TrimSpace(raw))
		if l == "" {
			continue
		}
		hasPositive := lingeringCountPattern.MatchString(l) ||
			lingeringKeyCountPattern.MatchString(l) ||
			lingeringTokenPattern.MatchString(l)
		noneLine := lingeringNoneLinePattern.MatchString(l) || lingeringZeroLinePattern.MatchString(l)
		if noneLine && !hasPositive {
			continue
		}
		if hasPositive {
			return true
		}
		if strings.Contains(l, "still active") || strings.Contains(l, "lingering") {
			return true
		}
		if (strings.Contains(l, "active session") || strings.Contains(l, "active job") || strings.Contains(l, "active agent")) &&
			!noneLine {
			return true
		}
	}
	return false
}

func lingeringJSONOutput(text string) (bool, bool) {
	candidates := []string{text}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			candidates = append(candidates, line)
		}
	}
	var parsed any
	decoded := false
	for _, candidate := range candidates {
		dec := json.NewDecoder(strings.NewReader(candidate))
		dec.UseNumber()
		var value any
		if err := dec.Decode(&value); err != nil {
			continue
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			continue
		}
		parsed = value
		decoded = true
		break
	}
	if !decoded {
		return false, false
	}
	return lingeringJSONValue(parsed)
}

func lingeringJSONValue(value any) (bool, bool) {
	switch v := value.(type) {
	case []any:
		return len(v) > 0, true
	case map[string]any:
		known := false
		for _, key := range []string{"jobs", "sessions", "agents", "listeners", "implants", "operations"} {
			raw, ok := v[key]
			if !ok {
				continue
			}
			known = true
			switch entries := raw.(type) {
			case nil:
			case []any:
				if len(entries) > 0 {
					return true, true
				}
			case map[string]any:
				if len(entries) > 0 {
					return true, true
				}
			case json.Number:
				if n, err := entries.Int64(); err != nil || n > 0 {
					return true, true
				}
			default:
				return true, true
			}
		}
		for _, key := range []string{"count", "active", "active_jobs", "active_sessions", "active_agents", "active_listeners"} {
			raw, ok := v[key]
			if !ok {
				continue
			}
			known = true
			switch count := raw.(type) {
			case json.Number:
				if n, err := count.Int64(); err != nil || n > 0 {
					return true, true
				}
			case bool:
				if count {
					return true, true
				}
			default:
				return true, true
			}
		}
		if status, ok := v["status"].(string); ok {
			known = true
			switch strings.ToLower(strings.TrimSpace(status)) {
			case "", "completed", "success", "ok":
			default:
				return true, true
			}
		}
		if known {
			return false, true
		}
	}
	return false, false
}

func (ac *actionContext) requireCredentialMaterial(ctx context.Context, ref string, requirePassword bool) error {
	if ac.m.Vault == nil || ac.m.Vault.Store == nil {
		return errors.New("services: vault is not configured")
	}
	cred, err := ac.m.Vault.Store.GetCredential(ctx, ref)
	if err != nil {
		return fmt.Errorf("services: credential_ref unavailable")
	}
	if cred.EngagementID != ac.session.EngagementID || cred.Status != domain.CredentialStatusActive {
		return fmt.Errorf("services: credential_ref unavailable for engagement")
	}
	switch cred.Kind {
	case domain.CredentialNTLMHash, domain.CredentialKerberosTGT, domain.CredentialKerberosTGS,
		domain.CredentialCCache, domain.CredentialKeytab, domain.CredentialAESKey:
		if requirePassword {
			return fmt.Errorf("services: hash-only credential material cannot be used where a password is required")
		}
	}
	if ac.credentialResolved && ac.credentialRef == ref {
		return nil
	}
	plain, err := ac.m.Vault.Resolve(ctx, ref, ac.session.EngagementID)
	if err != nil || len(plain) == 0 {
		return fmt.Errorf("services: credential_ref resolution failed")
	}
	ac.redactor.AddSecretBytes(plain)
	if err := ac.m.Vault.RecordUse(ctx, domain.SecretUse{
		CredentialID: ref, EngagementID: ac.session.EngagementID, RunID: ac.session.RunID,
		NodeID: ac.session.NodeID, SessionID: ac.session.ID, InvocationID: ac.actionID,
		Purpose: "service_action:" + ac.profile.Name + ":" + ac.action, UsedAt: ac.m.now(),
	}); err != nil {
		return fmt.Errorf("services: record credential use: %w", err)
	}
	ac.credentialResolved = true
	ac.credentialRef = ref
	return nil
}

func vaultCredentialInputFromService(engagementID string, kind domain.CredentialKind, principal, dom, secretValue, metadata, runID string) vault.AddCredentialInput {
	return vault.AddCredentialInput{
		EngagementID: engagementID, Kind: kind, Principal: principal, Domain: dom,
		Secret: []byte(secretValue), MetadataJSON: metadata,
	}
}

func (ac *actionContext) createActionRecord(ctx context.Context, row domain.SessionAction) error {
	// The API/engine may have created a pending action row already; update it
	// instead of failing with a unique conflict.
	actions, err := ac.m.Store.ListSessionActionsBySession(ctx, row.SessionID)
	if err == nil {
		for _, existing := range actions {
			if existing.ID == row.ID {
				// Pending -> done/failed is legal; use Failed/Done terminal status.
				return ac.m.Store.UpdateSessionAction(ctx, row.ID, row.Status, row.OutputArtifactID, row.Error)
			}
		}
	}
	if err := ac.m.Store.CreateSessionAction(ctx, row); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return ac.m.Store.UpdateSessionAction(ctx, row.ID, row.Status, row.OutputArtifactID, row.Error)
		}
		return err
	}
	return nil
}

// IsManagedSessionMetadata reports whether session metadata identifies a
// service session created through services.Manager (service_managed marker and
// registered service_profile present). Engine routing uses this predicate so
// arbitrary client metadata cannot redirect generic U1 session ops.
func IsManagedSessionMetadata(raw string) bool {
	if domain.ServiceProfileFromSessionMetadata(raw) == "" {
		return false
	}
	doc, err := parseMeta(raw)
	if err != nil {
		return false
	}
	managed, _ := doc.raw["service_managed"].(bool)
	return managed
}

func secretBindingsFromMeta(raw string) []runtime.SecretBinding {
	doc, err := parseMeta(raw)
	if err != nil {
		return nil
	}
	return doc.secretBindings()
}

func redactAny(v any, r *vault.Redactor) any {
	switch x := v.(type) {
	case string:
		return r.RedactString(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = redactAny(item, r)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactAny(item, r)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, item := range x {
			out[i] = r.RedactString(item)
		}
		return out
	default:
		return v
	}
}

func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func verifyIntArg(args map[string]any, key string, min, max int) (int, error) {
	raw, ok := args[key]
	if !ok {
		return 0, fmt.Errorf("services: %s is required", key)
	}
	n, err := intFromAny(raw)
	if err != nil {
		return 0, fmt.Errorf("services: %s must be an integer", key)
	}
	if n < int64(min) || n > int64(max) {
		return 0, fmt.Errorf("services: %s must be between %d and %d", key, min, max)
	}
	return int(n), nil
}

func intFromAny(v any) (int64, error) {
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

func stringArgValue(args map[string]any, key string) string {
	s, _ := args[key].(string)
	return s
}

func cmdArg(args map[string]any) ([]string, error) {
	raw, ok := args["cmd"]
	if !ok {
		return nil, errors.New("services: cmd is required")
	}
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 || len(arr) > 8 {
		return nil, errors.New("services: cmd must be a non-empty array (max 8)")
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok || s == "" || len(s) > 256 {
			return nil, errors.New("services: cmd entries must be non-empty strings <= 256 chars")
		}
		out = append(out, s)
	}
	return out, nil
}

func validateServiceRelPath(raw any) (string, error) {
	p, ok := raw.(string)
	if !ok || strings.TrimSpace(p) == "" || p != strings.TrimSpace(p) || len(p) > 256 {
		return "", errors.New("services: path is required and must be clean")
	}
	if strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return "", errors.New("services: path must be a clean relative path without traversal")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("services: path contains unsafe segments")
		}
	}
	return p, nil
}

func validateTargetInScope(ctx context.Context, m *Manager, engagementID, target string, port int) error {
	host := target
	if strings.Contains(target, "://") {
		// Very small URL host extraction without network calls.
		rest := target[strings.Index(target, "://")+3:]
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest = rest[:i]
		}
		host = rest
	}
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i+1:], "]") {
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
			host = host[:i]
		}
	}
	host = strings.Trim(host, "[]")
	rules, err := m.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("services: load scope rules: %w", err)
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return fmt.Errorf("services: invalid scope rules: %w", err)
	}
	res := matcher.CheckHost(host, port)
	if !res.Allowed {
		return fmt.Errorf("services: target %s:%d is not allowed by engagement scope", host, port)
	}
	return nil
}

func preValidateServiceAction(m *Manager, s *domain.Session, profile domain.ServiceProfile, action string, args map[string]any) error {
	switch {
	case profile.Name == "sliver" && action == "listener":
		if seg, _ := args["segment_id"].(string); seg != "" {
			if seg != s.SegmentID {
				return &DeniedError{Reason: fmt.Sprintf("segment_id %q does not match session segment %q", seg, s.SegmentID)}
			}
			row, err := m.Store.GetSegment(context.Background(), seg)
			if err != nil || row.EngagementID != s.EngagementID {
				return &DeniedError{Reason: "segment_id is not in engagement"}
			}
		}
		if op, _ := args["op"].(string); op == "start" {
			if _, ok := args["protocol"].(string); !ok {
				return &DeniedError{Reason: "listener start requires protocol"}
			}
			if _, ok := args["port"]; !ok {
				return &DeniedError{Reason: "listener start requires port"}
			}
		}
	case profile.Name == "sliver" && action == "exec":
		cmd, err := cmdArg(args)
		if err != nil {
			return &DeniedError{Reason: err.Error()}
		}
		if err := validateSliverExecCommand(cmd); err != nil {
			return &DeniedError{Reason: err.Error()}
		}
	case profile.Name == "sliver" && (action == "file_upload" || action == "file_download"):
		if _, err := validateServiceRelPath(args["path"]); err != nil {
			return &DeniedError{Reason: err.Error()}
		}
	case (profile.Name == "chisel" || profile.Name == "ligolo-ng") && action == "route":
		if from, _ := args["from_segment_id"].(string); from != s.SegmentID {
			return &DeniedError{Reason: fmt.Sprintf("from_segment_id %q does not match session segment %q", from, s.SegmentID)}
		}
		if proto, _ := args["protocol"].(string); proto == "" {
			return &DeniedError{Reason: "route protocol is required"}
		}
		if err := preValidatePivotRoute(m, s, args); err != nil {
			return &DeniedError{Reason: err.Error()}
		}
	case profile.Name == "metasploit" && (action == "module_check" || action == "exploit_run"):
		if err := preValidateMetasploitAction(m, s, action, args); err != nil {
			return &DeniedError{Reason: err.Error()}
		}
	}
	return nil
}

func preValidatePivotRoute(m *Manager, s *domain.Session, args map[string]any) error {
	route, err := routeFromArgs(args)
	if err != nil {
		return err
	}
	if route.FromSegmentID != s.SegmentID {
		return fmt.Errorf("services: route from_segment_id %q does not match session segment %q", route.FromSegmentID, s.SegmentID)
	}
	fromSeg, err := m.Store.GetSegment(context.Background(), route.FromSegmentID)
	if err != nil || fromSeg.EngagementID != s.EngagementID {
		return fmt.Errorf("services: route from segment is not in engagement")
	}
	toSeg, err := m.Store.GetSegment(context.Background(), route.ToSegmentID)
	if err != nil || toSeg.EngagementID != s.EngagementID {
		return fmt.Errorf("services: route to segment is not in engagement")
	}
	toPrefix, err := netip.ParsePrefix(toSeg.CIDR)
	if err != nil {
		return fmt.Errorf("services: to segment cidr is invalid")
	}
	routePrefix, err := netip.ParsePrefix(route.CIDR)
	if err != nil {
		return fmt.Errorf("services: route cidr is invalid")
	}
	if routePrefix.Bits() < toPrefix.Bits() || !toPrefix.Contains(routePrefix.Addr()) || !routePrefix.Masked().IsValid() {
		return fmt.Errorf("services: route cidr %s is outside to-segment cidr %s", routePrefix, toPrefix)
	}
	return validatePivotScope(context.Background(), m, s.EngagementID, routePrefix, route.Port)
}

func preValidateMetasploitAction(m *Manager, s *domain.Session, action string, args map[string]any) error {
	module, _ := args["module"].(string)
	if err := validateServiceModule(module); err != nil {
		return err
	}
	target, err := phase3.ValidateTarget(stringArgValue(args, "target"))
	if err != nil {
		return err
	}
	options := map[string]any{}
	if raw, ok := args["options"]; ok && raw != nil {
		typed, ok := raw.(map[string]any)
		if !ok {
			return errors.New("metasploit options must be an object")
		}
		options = typed
	}
	if _, scanner := phase3.LookupMSFModule(module); scanner {
		if _, err := phase3.ValidateMSFOptions(module, options); err != nil {
			return err
		}
	} else {
		if _, _, err := phase3.ValidateMSFExploitOptions(module, options); err != nil {
			return err
		}
	}
	scopeHost, port, err := resolveMetasploitEffectiveTarget(module, target, options)
	if err != nil {
		return err
	}
	if action == "exploit_run" {
		if raw, ok := args["payload"]; ok && raw != nil {
			payload, _ := raw.(string)
			if err := phase3.ValidateMSFExploitPayload(payload); err != nil {
				return err
			}
		}
	}
	return validateTargetInScope(context.Background(), m, s.EngagementID, scopeHost, port)
}

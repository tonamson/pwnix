package research

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// DefaultResearchActionApprovalTTL is the default single-action research
	// approval lifetime (15 minutes).
	DefaultResearchActionApprovalTTL = 15 * time.Minute
	// MaxResearchActionPayloadBytes bounds the canonical approval payload.
	MaxResearchActionPayloadBytes = 256 << 10
	// MaxResearchActionTextBytes bounds descriptive approval text.
	MaxResearchActionTextBytes = 4 << 10
)

// ErrScopeOrPolicyDenied reports a fail-closed policy or engagement scope
// denial before any approval request or side effect.
var ErrScopeOrPolicyDenied = errors.New("research: policy denied")

// ResearchActionRequest is the shared input for research_action approvals
// (fuzz campaigns, OAST listeners, experiments, live verification, and
// policy-gated source builds/static scans). Payload must contain only a
// canonical non-secret JSON binding.
type ResearchActionRequest struct {
	EngagementID    string    `json:"engagement_id"`
	RunID           string    `json:"run_id,omitempty"`
	NodeID          string    `json:"node_id,omitempty"`
	ActionClass     string    `json:"action_class"`
	Risk            string    `json:"risk"`
	Description     string    `json:"description,omitempty"`
	Payload         any       `json:"payload,omitempty"`
	BlastRadiusJSON string    `json:"blast_radius_json,omitempty"`
	CleanupPlanJSON string    `json:"cleanup_plan_json,omitempty"`
	ExpiresAt       time.Time `json:"expires_at,omitempty"`
}

// RequiredApproval identifies one pending research_action approval required
// by a multi-class step-up flow.
type RequiredApproval struct {
	ActionClass  string `json:"action_class"`
	ApprovalID   string `json:"approval_id"`
	ApprovalHash string `json:"approval_hash"`
}

// StepUpRequiredError is returned when the shared policy requires explicit
// operator approval. The caller has done no side effect other than creating
// the pending approval row(s); retrying with ApprovalID and ApprovalHash (or
// RequiredApprovals for multi-class actions) consumes them atomically before
// the action runs.
type StepUpRequiredError struct {
	ApprovalID        string
	ApprovalHash      string
	RequiredClasses   []string
	RequiredApprovals []RequiredApproval
}

func (e *StepUpRequiredError) Error() string {
	if e == nil {
		return ""
	}
	classes := strings.Join(e.RequiredClasses, ",")
	if classes == "" {
		return "research: step-up approval required"
	}
	return "research: step-up approval required for class " + classes
}

// ResearchApprovals wraps the U1 shared approval.Service for research_action
// approvals. It never creates its own approval table or duplicate workflow.
type ResearchApprovals struct {
	Store   *store.Store
	Service *approval.Service
	Now     func() time.Time
}

func (r *ResearchApprovals) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *ResearchApprovals) stores() (*store.Store, *approval.Service, error) {
	if r == nil {
		return nil, nil, errors.New("research: approvals wrapper is not configured")
	}
	st := r.Store
	if st == nil && r.Service != nil {
		st = r.Service.Store
	}
	if st == nil {
		return nil, nil, errors.New("research: approvals store is not configured")
	}
	var svc *approval.Service
	if r.Service != nil {
		copied := *r.Service
		if copied.Store == nil {
			copied.Store = st
		}
		if copied.Now == nil && r.Now != nil {
			copied.Now = r.Now
		}
		svc = &copied
	} else {
		svc = &approval.Service{Store: st, Now: r.Now}
	}
	return st, svc, nil
}

// Evaluate loads the engagement and policy and evaluates a research action
// using the canonical policy.ResearchActionMetaFor mapping. The caller-provided
// risk argument is intentionally ignored: it can never lower the canonical
// risk/step-up class, and unknown action classes fail closed as deny. Missing
// engagement/policy fails closed as deny; store errors are returned.
func (r *ResearchApprovals) Evaluate(ctx context.Context, engagementID, actionClass, risk, targetHost string) (policy.DecisionV2, error) {
	_ = risk
	eng, pol, decision, err := r.loadEvaluationContext(ctx, engagementID, actionClass)
	if err != nil || decision != nil {
		if err != nil {
			return policy.DecisionV2{}, err
		}
		return *decision, nil
	}
	ac := policy.ActionContext{
		Engagement: *eng,
		Policy:     *pol,
		TargetHost: targetHost,
		Now:        r.now(),
	}
	meta, known := policy.ResearchActionMetaFor(actionClass)
	if !known {
		class := strings.ToLower(strings.TrimSpace(actionClass))
		return policy.DecisionV2{
			Decision: policy.DecisionDeny,
			Reason:   fmt.Sprintf("unknown research action %q", strings.TrimSpace(actionClass)),
			Class:    class,
		}, nil
	}
	ac.ActionClass = meta.ActionClass
	ac.Risk = meta.Risk
	return policy.EvaluateResearchAction(ac), nil
}

// evaluateAuxiliaryHighRisk evaluates the two historical auxiliary action
// classes used by U5 differential/OAST rules (destructive and c2_listener).
// They are not part of the research action matrix, so they carry a fixed
// canonical high risk and ignore any caller-supplied risk. Unknown classes
// fail closed as deny.
func (r *ResearchApprovals) evaluateAuxiliaryHighRisk(ctx context.Context, engagementID, actionClass, targetHost string) (policy.DecisionV2, error) {
	class := strings.ToLower(strings.TrimSpace(actionClass))
	if class != "c2_listener" && class != "destructive" {
		return policy.DecisionV2{Decision: policy.DecisionDeny, Reason: fmt.Sprintf("unknown auxiliary research action %q", actionClass), Class: class}, nil
	}
	eng, pol, decision, err := r.loadEvaluationContext(ctx, engagementID, class)
	if err != nil || decision != nil {
		if err != nil {
			return policy.DecisionV2{}, err
		}
		return *decision, nil
	}
	return policy.EvaluateV2(policy.ActionContext{
		ActionClass: class,
		Risk:        "high",
		Engagement:  *eng,
		Policy:      *pol,
		TargetHost:  targetHost,
		Now:         r.now(),
	}), nil
}

func (r *ResearchApprovals) loadEvaluationContext(ctx context.Context, engagementID, actionClass string) (*domain.Engagement, *domain.EngagementPolicy, *policy.DecisionV2, error) {
	st, _, err := r.stores()
	if err != nil {
		return nil, nil, nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID = strings.TrimSpace(engagementID)
	class := strings.ToLower(strings.TrimSpace(actionClass))
	if engagementID == "" {
		deny := policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "engagement id is required", Class: class}
		return nil, nil, &deny, nil
	}
	eng, err := st.GetEngagement(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			deny := policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "engagement not found", Class: class}
			return nil, nil, &deny, nil
		}
		return nil, nil, nil, err
	}
	if eng == nil {
		deny := policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "engagement not found", Class: class}
		return nil, nil, &deny, nil
	}
	pol, err := st.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			deny := policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "engagement policy not found", Class: class}
			return nil, nil, &deny, nil
		}
		return nil, nil, nil, err
	}
	if pol == nil {
		deny := policy.DecisionV2{Decision: policy.DecisionDeny, Reason: "engagement policy not found", Class: class}
		return nil, nil, &deny, nil
	}
	return eng, pol, nil, nil
}

// researchActionBinding is the canonical approval hash binding for
// research_action approvals. Field names/tags are part of the hash contract.
type researchActionBinding struct {
	Kind            string `json:"kind"`
	EngagementID    string `json:"engagement_id"`
	RunID           string `json:"run_id"`
	NodeID          string `json:"node_id"`
	ActionClass     string `json:"action_class"`
	Risk            string `json:"risk"`
	PayloadJSON     string `json:"payload_json"`
	BlastRadiusJSON string `json:"blast_radius_json"`
	CleanupPlanJSON string `json:"cleanup_plan_json"`
}

func sanitizeResearchActionText(raw string, maxRunes int) string {
	s := strings.ToValidUTF8(raw, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || r == 0x7f || r < 0x20 {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(vault.NewRedactor().RedactString(strings.TrimSpace(b.String())))
	if maxRunes <= 0 {
		maxRunes = 512
	}
	runes := []rune(out)
	if len(runes) > maxRunes {
		runes = runes[:maxRunes]
	}
	return string(runes)
}

func normalizeResearchApprovalJSON(raw string, redactor *vault.Redactor) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "{}"
	}
	if len(trimmed) > MaxResearchActionTextBytes {
		return "", errors.New("research: approval JSON field exceeds size limit")
	}
	if !utf8.ValidString(trimmed) {
		return "", errors.New("research: approval JSON field is not valid UTF-8")
	}
	if redactor != nil {
		trimmed = redactor.RedactString(trimmed)
	}
	canonical, err := policy.CanonicalApprovalJSON(json.RawMessage(trimmed))
	if err != nil {
		return "", fmt.Errorf("research: approval JSON field is invalid JSON: %w", err)
	}
	if len(canonical) == 0 || len(canonical) > MaxResearchActionTextBytes {
		return "", errors.New("research: approval JSON field exceeds size limit")
	}
	return string(canonical), nil
}

func validateResearchActionField(name, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("research: approval %s is required", name)
		}
		return nil
	}
	if len(value) > 256 || !utf8.ValidString(value) || hasControlRune(value) {
		return fmt.Errorf("research: invalid approval %s", name)
	}
	return nil
}

func buildResearchActionBinding(req ResearchActionRequest) (researchActionBinding, string, string, error) {
	redactor := vault.NewRedactor()
	engagementID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	actionClass := strings.ToLower(strings.TrimSpace(req.ActionClass))
	risk := strings.ToLower(strings.TrimSpace(req.Risk))
	if err := validateResearchActionField("engagement_id", engagementID, true); err != nil {
		return researchActionBinding{}, "", "", err
	}
	if err := validateResearchActionField("run_id", runID, false); err != nil {
		return researchActionBinding{}, "", "", err
	}
	if err := validateResearchActionField("node_id", nodeID, false); err != nil {
		return researchActionBinding{}, "", "", err
	}
	if actionClass == "" {
		return researchActionBinding{}, "", "", errors.New("research: approval action_class is required")
	}
	if err := validateResearchActionField("action_class", actionClass, true); err != nil {
		return researchActionBinding{}, "", "", err
	}
	if risk != "" {
		if err := validateResearchActionField("risk", risk, false); err != nil {
			return researchActionBinding{}, "", "", err
		}
	}
	var payloadBytes []byte
	var err error
	if req.Payload == nil {
		payloadBytes = []byte("{}")
	} else {
		payloadBytes, err = policy.CanonicalApprovalJSON(req.Payload)
		if err != nil {
			return researchActionBinding{}, "", "", fmt.Errorf("research: canonical approval payload: %w", err)
		}
	}
	if len(payloadBytes) > MaxResearchActionPayloadBytes {
		return researchActionBinding{}, "", "", errors.New("research: approval payload exceeds size limit")
	}
	blast, err := normalizeResearchApprovalJSON(req.BlastRadiusJSON, redactor)
	if err != nil {
		return researchActionBinding{}, "", "", err
	}
	cleanup, err := normalizeResearchApprovalJSON(req.CleanupPlanJSON, redactor)
	if err != nil {
		return researchActionBinding{}, "", "", err
	}
	binding := researchActionBinding{
		Kind:            string(domain.ApprovalKindResearchAction),
		EngagementID:    engagementID,
		RunID:           runID,
		NodeID:          nodeID,
		ActionClass:     actionClass,
		Risk:            risk,
		PayloadJSON:     string(payloadBytes),
		BlastRadiusJSON: blast,
		CleanupPlanJSON: cleanup,
	}
	hash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindResearchAction), binding)
	if err != nil {
		return researchActionBinding{}, "", "", err
	}
	// Stored preview is the same binding with its payload JSON string redacted;
	// raw secrets are never persisted in ProposedActionJSON.
	proposedBinding := binding
	proposedBinding.PayloadJSON = redactor.RedactString(binding.PayloadJSON)
	proposedBytes, err := policy.CanonicalApprovalJSON(proposedBinding)
	if err != nil {
		return researchActionBinding{}, "", "", err
	}
	proposed := redactor.RedactString(string(proposedBytes))
	if len(proposed) > MaxResearchActionPayloadBytes+MaxResearchActionTextBytes {
		return researchActionBinding{}, "", "", errors.New("research: proposed action exceeds size limit")
	}
	return binding, hash, proposed, nil
}

// Request computes the canonical research_action hash/binding and creates a
// pending shared approval via U1 approval.Service.Request. The expiry defaults
// to now+15m and ProposedActionJSON is sanitized with no secrets.
func (r *ResearchApprovals) Request(ctx context.Context, req ResearchActionRequest) (*domain.Approval, error) {
	_, svc, err := r.stores()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	binding, hash, proposed, err := buildResearchActionBinding(req)
	if err != nil {
		return nil, err
	}
	now := r.now()
	expiresAt := req.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = now.Add(DefaultResearchActionApprovalTTL)
	} else {
		expiresAt = expiresAt.UTC()
	}
	description := sanitizeResearchActionText(req.Description, 512)
	if description == "" {
		description = "Research action: " + binding.ActionClass
	}
	return svc.Request(ctx, approval.RequestInput{
		EngagementID:       binding.EngagementID,
		ApprovalKind:       domain.ApprovalKindResearchAction,
		RunID:              binding.RunID,
		NodeID:             binding.NodeID,
		BlastRadiusJSON:    binding.BlastRadiusJSON,
		CleanupPlanJSON:    binding.CleanupPlanJSON,
		Description:        description,
		Risk:               binding.Risk,
		ProposedActionJSON: proposed,
		InvocationHash:     hash,
		RequestedAt:        now,
		ExpiresAt:          expiresAt,
	})
}

// RequireOrConsume enforces the shared step-up workflow for one exact request:
// missing both credentials creates a pending approval and returns
// *StepUpRequiredError; partial credentials fail ErrApprovalInvalid; a hash
// mismatch fails ErrApprovalHashMismatch; otherwise the approval is consumed
// atomically (single-use) and returned.
func (r *ResearchApprovals) RequireOrConsume(ctx context.Context, req ResearchActionRequest, approvalID, approvalHash, actorKind, ref string) (*domain.Approval, error) {
	st, svc, err := r.stores()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	binding, expectedHash, _, err := buildResearchActionBinding(req)
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(approvalID)
	hash := strings.TrimSpace(approvalHash)
	if id == "" && hash == "" {
		pending, reqErr := r.Request(ctx, req)
		if reqErr != nil {
			return nil, reqErr
		}
		return nil, &StepUpRequiredError{
			ApprovalID:      pending.ID,
			ApprovalHash:    pending.InvocationHash,
			RequiredClasses: []string{binding.ActionClass},
		}
	}
	if id == "" || hash == "" {
		return nil, fmt.Errorf("%w: approval_id and approval_hash must be provided together", store.ErrApprovalInvalid)
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(expectedHash)) != 1 {
		return nil, fmt.Errorf("%w: research action approval hash mismatch", store.ErrApprovalHashMismatch)
	}
	current, err := st.GetApproval(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: approval not found", store.ErrApprovalInvalid)
		}
		return nil, err
	}
	if current.ApprovalKind != domain.ApprovalKindResearchAction {
		return nil, fmt.Errorf("%w: approval kind mismatch", store.ErrApprovalInvalid)
	}
	if current.EngagementID != "" && current.EngagementID != binding.EngagementID {
		return nil, fmt.Errorf("%w: approval engagement mismatch", store.ErrApprovalInvalid)
	}
	if current.Status == domain.ApprovalPending && !current.ExpiresAt.IsZero() && !current.ExpiresAt.After(r.now()) {
		return nil, fmt.Errorf("%w: approval %s has expired", store.ErrApprovalExpired, id)
	}
	consumed, err := svc.Consume(ctx, id, hash, strings.TrimSpace(actorKind), ref)
	if err != nil {
		return nil, err
	}
	return consumed, nil
}

// Validate checks an already-created approval against req and the current
// clock without consuming it. It performs the same canonical binding hash,
// kind, engagement, expiry, status, and single-use checks used before
// consumption so multi-approval callers can validate every required approval
// before burning any of them.
func (r *ResearchApprovals) Validate(ctx context.Context, req ResearchActionRequest, approvalID, approvalHash string) error {
	st, _, err := r.stores()
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, expectedHash, _, err := buildResearchActionBinding(req)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(approvalID)
	hash := strings.TrimSpace(approvalHash)
	if id == "" || hash == "" {
		return fmt.Errorf("%w: approval_id and approval_hash must be provided together", store.ErrApprovalInvalid)
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(expectedHash)) != 1 {
		return fmt.Errorf("%w: research action approval hash mismatch", store.ErrApprovalHashMismatch)
	}
	current, err := st.GetApproval(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: approval not found", store.ErrApprovalInvalid)
		}
		return err
	}
	if current.ApprovalKind != domain.ApprovalKindResearchAction {
		return fmt.Errorf("%w: approval kind mismatch", store.ErrApprovalInvalid)
	}
	if current.EngagementID != "" && current.EngagementID != strings.TrimSpace(req.EngagementID) {
		return fmt.Errorf("%w: approval engagement mismatch", store.ErrApprovalInvalid)
	}
	now := r.now()
	switch current.Status {
	case domain.ApprovalPending:
		if !current.ExpiresAt.IsZero() && !current.ExpiresAt.After(now) {
			return fmt.Errorf("%w: approval %s has expired", store.ErrApprovalExpired, id)
		}
		return fmt.Errorf("%w: approval %s is pending", store.ErrApprovalInvalid, id)
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return fmt.Errorf("%w: approval %s has expired", store.ErrApprovalExpired, id)
	default:
		return fmt.Errorf("%w: approval %s is %s", store.ErrApprovalInvalid, id, current.Status)
	}
	if !current.ConsumedAt.IsZero() || strings.TrimSpace(current.ConsumedRef) != "" {
		return fmt.Errorf("%w: approval %s", store.ErrApprovalConsumed, id)
	}
	if !current.ExpiresAt.IsZero() && !current.ExpiresAt.After(now) {
		return fmt.Errorf("%w: approval %s has expired", store.ErrApprovalExpired, id)
	}
	return nil
}

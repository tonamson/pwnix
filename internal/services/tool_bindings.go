package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// ToolCreateBinding is the canonical, side-effect-free approval binding for a
// service session create request. The Hash and CanonicalJSON values are
// produced by the same code path Manager.Create uses to request/consume the
// shared service_action approval, so the engine approval bridge and the
// underlying service consume exactly one approval row.
type ToolCreateBinding struct {
	Profile       domain.ServiceProfile
	Hash          string
	CanonicalJSON json.RawMessage
}

// BindCreateForTool validates a service session create request and computes
// the canonical approval binding without creating a session, reserving caps,
// creating a cleanup action or requesting/consuming an approval.
func (m *Manager) BindCreateForTool(ctx context.Context, input CreateInput) (*ToolCreateBinding, error) {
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
	if strings.TrimSpace(input.SegmentID) == "" {
		return nil, &DeniedError{Reason: "segment_id is required"}
	}
	seg, err := m.Store.GetSegment(ctx, input.SegmentID)
	if err != nil || seg.EngagementID != input.EngagementID {
		return nil, &DeniedError{Reason: "segment_id is not in engagement"}
	}
	if _, err := m.evaluateServicePolicy(eng, *polPtr, profile, profile.StepUpClass, "high", input.SegmentID, ""); err != nil {
		return nil, err
	}
	hash, canonical, err := m.createApprovalHash(profile, input, profile.TTLMinutes)
	if err != nil {
		return nil, err
	}
	return &ToolCreateBinding{Profile: profile, Hash: hash, CanonicalJSON: json.RawMessage(canonical)}, nil
}

// ToolActionBinding is the canonical, side-effect-free approval binding for a
// service session action. SanitizedInputJSON is exactly the sanitized input
// Manager.Action hashes and persists; Hash/CanonicalJSON match
// Manager.actionApprovalHash (and therefore Manager.Action's pre-consumed
// approval check).
type ToolActionBinding struct {
	SessionID          string
	ProfileName        string
	Action             string
	SanitizedInputJSON string
	CredentialRef      string
	Hash               string
	CanonicalJSON      json.RawMessage
	Risk               string
	ApprovalClass      string
	Decision           policy.DecisionV2
	RequiresApproval   bool
}

// BindActionForTool validates a service session action exactly as
// Manager.Action does (schema, secret/credential rules, scope prevalidation,
// service policy and approval hash) without reserving caps, creating a
// session_action row, requesting or consuming an approval or performing any
// side effect.
func (m *Manager) BindActionForTool(ctx context.Context, sessionID, action, inputJSON, credentialRef string) (*ToolActionBinding, error) {
	if err := m.requireStore(); err != nil {
		return nil, err
	}
	s, err := m.Store.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	profileName := domain.ServiceProfileFromSessionMetadata(s.MetadataJSON)
	if profileName == "" || !IsManagedSessionMetadata(s.MetadataJSON) {
		return nil, &DeniedError{Reason: "session is not a service session"}
	}
	profile, ok := m.registry().Get(profileName)
	if !ok {
		return nil, &DeniedError{Reason: "session service profile is not registered"}
	}
	if s.Status != domain.SessionStatusRunning && action != "stop" {
		return nil, fmt.Errorf("%w: session %s is %s", store.ErrConflict, s.ID, s.Status)
	}
	spec, found := findActionSpec(profile, action)
	if !found {
		return nil, &DeniedError{Reason: fmt.Sprintf("action %q is not allowlisted for profile %q", action, profile.Name)}
	}
	inputJSON = strings.TrimSpace(inputJSON)
	if inputJSON == "" {
		inputJSON = "{}"
	}
	if len(inputJSON) > 64*1024 {
		return nil, &InvalidInputError{Reason: "session input exceeds 64KiB"}
	}
	args, err := ValidateActionInput(spec.InputSchema, inputJSON)
	if err != nil {
		return nil, &InvalidInputError{Reason: err.Error()}
	}
	for k := range args {
		lk := strings.ToLower(k)
		if k == "credential_ref" || k == "token_ref" || k == "ticket_ref" {
			continue
		}
		for _, forbidden := range []string{"password", "passwd", "secret", "token", "nthash", "hash", "ticket", "ccache", "private_key", "api_key"} {
			if strings.Contains(lk, forbidden) {
				return nil, &DeniedError{Reason: fmt.Sprintf("argument %q is not allowed", k)}
			}
		}
	}
	if err := phase3.RejectSecretArgs(args); err != nil {
		return nil, &DeniedError{Reason: err.Error()}
	}
	credRef := strings.TrimSpace(credentialRef)
	if v, ok := args["credential_ref"].(string); ok && strings.TrimSpace(v) != "" {
		if credRef != "" && credRef != v {
			return nil, &DeniedError{Reason: "credential_ref mismatch between request and input"}
		}
		credRef = v
	}
	if credRef != "" {
		if !schemaHasCredentialRef(spec.InputSchema) {
			return nil, &DeniedError{Reason: fmt.Sprintf("credential_ref is not declared for action %q", action)}
		}
		if err := phase3.RejectSecretArgs(map[string]any{"credential_ref": credRef}); err != nil {
			return nil, &DeniedError{Reason: err.Error()}
		}
	}
	if err := preValidateServiceAction(m, s, profile, action, args); err != nil {
		return nil, err
	}
	sanitizedArgs, err := sanitizeActionArgs(args)
	if err != nil {
		return nil, &InvalidInputError{Reason: err.Error()}
	}
	sanitizedBytes, err := json.Marshal(sanitizedArgs)
	if err != nil {
		return nil, err
	}
	sanitizedInput := string(sanitizedBytes)

	class := effectiveApprovalClass(profile, spec)
	risk := spec.Risk
	if risk == "" {
		risk = "high"
	}
	policyClass := class
	policyRequiresApproval := true
	if !spec.RequiresApproval && strings.TrimSpace(spec.ApprovalClass) == "" && risk == "low" &&
		serviceActionIsReadOnly(profile.Name, action) {
		policyClass = ""
		policyRequiresApproval = false
	}
	eng, err := m.Store.GetEngagement(ctx, s.EngagementID)
	if err != nil {
		return nil, err
	}
	polPtr, err := m.Store.GetEngagementPolicy(ctx, s.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("services: engagement policy required: %w", err)
	}
	decision, err := m.evaluateServicePolicyWithApproval(eng, *polPtr, profile, policyClass, risk, s.SegmentID, actionTargetHost(args), policyRequiresApproval)
	if err != nil {
		return nil, err
	}
	hash, canonical, err := m.actionApprovalHash(profile, s, action, sanitizedInput, credRef, spec)
	if err != nil {
		return nil, err
	}
	requiresApproval := decision.Decision == policy.DecisionStepUp || decision.Decision == "" || spec.RequiresApproval
	return &ToolActionBinding{
		SessionID:          s.ID,
		ProfileName:        profile.Name,
		Action:             action,
		SanitizedInputJSON: sanitizedInput,
		CredentialRef:      credRef,
		Hash:               hash,
		CanonicalJSON:      json.RawMessage(canonical),
		Risk:               risk,
		ApprovalClass:      class,
		Decision:           decision,
		RequiresApproval:   requiresApproval,
	}, nil
}

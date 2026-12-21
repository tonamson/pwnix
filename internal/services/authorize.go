package services

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// InvalidInputError marks malformed or schema-invalid service session op
// requests that callers map to HTTP 400 without side effects. Policy/lab/scope
// denials remain *DeniedError (403); step-up remains *StepUpRequiredError (409).
type InvalidInputError struct {
	Reason string
}

func (e *InvalidInputError) Error() string {
	if e == nil {
		return "invalid input"
	}
	return e.Reason
}

func invalidServiceInput(format string, args ...any) error {
	return &InvalidInputError{Reason: fmt.Sprintf(format, args...)}
}

// AuthorizeOp validates a U3 service session op and runs the same policy /
// step-up approval gate as Manager.HandleOp without executing side effects.
// When step-up is required and no approval is supplied it creates a pending
// shared approval and returns *StepUpRequiredError. When approval_id/hash are
// supplied it verifies the canonical hash, approval status, engagement,
// expiry and single-use consumption. The API consumes the approval atomically
// before enqueueing; the worker accepts a pre-consumed approval bound to the
// same session_action action id.
func (m *Manager) AuthorizeOp(ctx context.Context, req OpRequest) error {
	if err := m.requireStore(); err != nil {
		return err
	}
	validOps := map[string]bool{
		"start": true, "health": true, "rotate": true, "stop": true,
		"exec": true, "file_upload": true, "file_download": true,
		"service_action": true, "listener": true, "route": true,
	}
	op := req.Op
	if op != strings.TrimSpace(op) || !validOps[op] {
		return invalidServiceInput("unknown session op %q", req.Op)
	}
	s, err := m.Store.GetSession(ctx, req.SessionID)
	if err != nil {
		return err
	}
	profileName := domain.ServiceProfileFromSessionMetadata(s.MetadataJSON)
	if profileName == "" || !IsManagedSessionMetadata(s.MetadataJSON) {
		return &DeniedError{Reason: "session is not a service session"}
	}
	if req.ServiceProfile != "" && req.ServiceProfile != profileName {
		return &DeniedError{Reason: "service_profile does not match session profile"}
	}
	profile, ok := m.registry().Get(profileName)
	if !ok {
		return &DeniedError{Reason: "session service profile is not registered"}
	}
	inputJSON := strings.TrimSpace(req.InputJSON)
	if inputJSON == "" {
		inputJSON = "{}"
	}
	if len(inputJSON) > 64*1024 {
		return invalidServiceInput("session input exceeds 64KiB")
	}
	allowed := func(name string) bool {
		for _, a := range profile.AllowedActions {
			if a == name {
				return true
			}
		}
		return false
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		return invalidServiceInput("approval_id and approval_hash must be provided together")
	}

	switch op {
	case "start", "health", "stop", "rotate":
		if !allowed(op) {
			return invalidServiceInput("action %q is not allowlisted for profile %q", op, profile.Name)
		}
		spec, found := findActionSpec(profile, op)
		if !found {
			return invalidServiceInput("action %q has no schema for profile %q", op, profile.Name)
		}
		args, verr := ValidateActionInput(spec.InputSchema, inputJSON)
		if verr != nil {
			return invalidServiceInput("%s", verr.Error())
		}
		if serr := rejectServiceSecretArgs(args); serr != nil {
			return invalidServiceInput("%s", serr.Error())
		}
		if op == "rotate" {
			if err := m.authorizeRotate(ctx, s, profile, spec, req.ActionID, approvalID, approvalHash); err != nil {
				return err
			}
			return nil
		}
		if op == "start" && s.Status == domain.SessionStatusCleaned {
			return fmt.Errorf("%w: session %s is cleaned", store.ErrConflict, s.ID)
		}
		eng, err := m.Store.GetEngagement(ctx, s.EngagementID)
		if err != nil {
			return err
		}
		polPtr, err := m.Store.GetEngagementPolicy(ctx, s.EngagementID)
		if err != nil {
			return fmt.Errorf("services: engagement policy required: %w", err)
		}
		if _, err := m.evaluateServicePolicyWithApproval(eng, *polPtr, profile, profile.StepUpClass, "low", s.SegmentID, actionTargetHost(args), false); err != nil {
			return err
		}
		return nil
	}

	action := req.Action
	switch op {
	case "listener":
		if action != "" && action != "listener" {
			return invalidServiceInput("listener op does not accept action %q", action)
		}
		action = "listener"
	case "route":
		if action != "" && action != "route" {
			return invalidServiceInput("route op does not accept action %q", action)
		}
		action = "route"
	case "service_action":
		if strings.TrimSpace(action) == "" {
			return invalidServiceInput("service_action requires action")
		}
	case "exec", "file_upload", "file_download":
		if action != "" && action != op {
			return invalidServiceInput("%s op does not accept a different action", op)
		}
		action = op
	}
	if action != strings.TrimSpace(action) || strings.ContainsAny(action, " \t\r\n") {
		return invalidServiceInput("session action is invalid")
	}
	if !allowed(action) {
		return invalidServiceInput("action %q is not allowlisted for profile %q", action, profile.Name)
	}
	spec, found := findActionSpec(profile, action)
	if !found {
		return invalidServiceInput("action %q has no schema for profile %q", action, profile.Name)
	}
	if s.Status != domain.SessionStatusRunning && action != "stop" {
		return fmt.Errorf("%w: session %s is %s", store.ErrConflict, s.ID, s.Status)
	}
	args, verr := ValidateActionInput(spec.InputSchema, inputJSON)
	if verr != nil {
		return invalidServiceInput("%s", verr.Error())
	}
	if serr := rejectServiceSecretArgs(args); serr != nil {
		return invalidServiceInput("%s", serr.Error())
	}
	if err := phase3.RejectSecretArgs(args); err != nil {
		return invalidServiceInput("%s", err.Error())
	}
	credRef := strings.TrimSpace(req.CredentialRef)
	if v, ok := args["credential_ref"].(string); ok && strings.TrimSpace(v) != "" {
		if credRef != "" && credRef != v {
			return invalidServiceInput("credential_ref mismatch between request and input")
		}
		credRef = v
	}
	if credRef != "" {
		if !schemaHasCredentialRef(spec.InputSchema) {
			return invalidServiceInput("credential_ref is not declared for action %q", action)
		}
		if err := phase3.RejectSecretArgs(map[string]any{"credential_ref": credRef}); err != nil {
			return invalidServiceInput("%s", err.Error())
		}
	}
	if err := preValidateServiceAction(m, s, profile, action, args); err != nil {
		return err
	}
	sanitizedArgs, err := sanitizeActionArgs(args)
	if err != nil {
		return invalidServiceInput("%s", err.Error())
	}
	sanitizedBytes, err := json.Marshal(sanitizedArgs)
	if err != nil {
		return err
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
	hash, canonical, err := m.actionApprovalHash(profile, s, action, sanitizedInput, credRef, spec)
	if err != nil {
		return err
	}
	approvalRequired := decision.Decision == policy.DecisionStepUp || decision.Decision == "" || spec.RequiresApproval
	if approvalRequired && approvalID == "" {
		if m.Approvals == nil {
			return errors.New("services: approval service is not configured")
		}
		pending, rerr := m.Approvals.RequestApproval(ctx, ApprovalRequest{
			ApprovalKind:       domain.ApprovalKindServiceAction,
			EngagementID:       s.EngagementID,
			RunID:              s.RunID,
			NodeID:             s.NodeID,
			SessionID:          s.ID,
			SessionActionID:    req.ActionID,
			Description:        fmt.Sprintf("service %s action %s", profile.Name, action),
			Risk:               risk,
			ProposedActionJSON: canonical,
			BlastRadiusJSON:    fmt.Sprintf(`{"actions":1,"profile":%q,"approval_class":%q}`, profile.Name, class),
			CleanupPlanJSON:    `{"cleanup_kind":"session"}`,
			ApprovalHash:       hash,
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
	if approvalID != "" {
		if approvalHash != hash {
			return approval.ErrApprovalHashMismatch
		}
		if err := m.validateApprovalForExecution(ctx, s.EngagementID, approvalID, approvalHash, m.now()); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) authorizeRotate(ctx context.Context, s *domain.Session, profile domain.ServiceProfile, spec domain.ServiceActionSpec, actionID, approvalID, approvalHash string) error {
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
	class := effectiveApprovalClass(profile, spec)
	hash, canonical, herr := m.actionApprovalHash(profile, s, "rotate", "{}", "", spec)
	if herr != nil {
		return herr
	}
	if dec.Decision == policy.DecisionStepUp {
		if approvalID == "" {
			if m.Approvals == nil {
				return errors.New("services: approval service is not configured")
			}
			pending, rerr := m.Approvals.RequestApproval(ctx, ApprovalRequest{
				ApprovalKind:       domain.ApprovalKindServiceAction,
				EngagementID:       s.EngagementID,
				RunID:              s.RunID,
				NodeID:             s.NodeID,
				SessionID:          s.ID,
				SessionActionID:    actionID,
				Description:        "rotate service token " + profile.Name,
				Risk:               spec.Risk,
				ProposedActionJSON: canonical,
				ApprovalHash:       hash,
			})
			if rerr != nil {
				return rerr
			}
			return &StepUpRequiredError{Class: class, ApprovalID: pending.ID, ApprovalHash: hash, RequiredClasses: []string{class}, Reason: dec.Reason}
		}
		if approvalHash != hash {
			return approval.ErrApprovalHashMismatch
		}
		return m.validateApprovalForExecution(ctx, s.EngagementID, approvalID, approvalHash, m.now())
	}
	if approvalID != "" {
		if approvalHash != hash {
			return approval.ErrApprovalHashMismatch
		}
		return m.validateApprovalForExecution(ctx, s.EngagementID, approvalID, approvalHash, m.now())
	}
	return nil
}

func rejectServiceSecretArgs(args map[string]any) error {
	for k := range args {
		lk := strings.ToLower(k)
		if k == "credential_ref" || k == "token_ref" || k == "ticket_ref" {
			continue
		}
		for _, forbidden := range []string{"password", "passwd", "secret", "token", "nthash", "hash", "ticket", "ccache", "private_key", "api_key"} {
			if strings.Contains(lk, forbidden) {
				return fmt.Errorf("argument %q is not allowed", k)
			}
		}
	}
	return nil
}

// validateApprovalForExecution verifies an already-presented shared approval
// without consuming it. Consumption happens atomically at API enqueue or
// worker dispatch.
func (m *Manager) validateApprovalForExecution(ctx context.Context, engagementID, approvalID, approvalHash string, now time.Time) error {
	if m == nil || m.Store == nil {
		return errors.New("services: store is not configured")
	}
	a, err := m.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: approval %s not found", approval.ErrApprovalInvalid, approvalID)
		}
		return err
	}
	if a.EngagementID != engagementID {
		return fmt.Errorf("%w: approval engagement mismatch", approval.ErrApprovalInvalid)
	}
	switch a.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return fmt.Errorf("%w: approval %s is expired", approval.ErrApprovalExpired, approvalID)
	default:
		return fmt.Errorf("%w: approval %s is %s", approval.ErrApprovalInvalid, approvalID, a.Status)
	}
	if !a.ConsumedAt.IsZero() || strings.TrimSpace(a.ConsumedRef) != "" {
		return fmt.Errorf("%w: approval %s", approval.ErrApprovalConsumed, approvalID)
	}
	if !a.ExpiresAt.IsZero() && !a.ExpiresAt.After(now) {
		return fmt.Errorf("%w: approval %s", approval.ErrApprovalExpired, approvalID)
	}
	if a.InvocationHash == "" || subtle.ConstantTimeCompare([]byte(a.InvocationHash), []byte(approvalHash)) != 1 {
		return fmt.Errorf("%w: approval %s", approval.ErrApprovalHashMismatch, approvalID)
	}
	return nil
}

// approvalPreConsumed reports whether the approval was already atomically
// consumed by the API for this exact ref/hash/engagement.
func (m *Manager) approvalPreConsumed(ctx context.Context, engagementID, approvalID, approvalHash, ref string) (bool, error) {
	if m == nil || m.Store == nil {
		return false, errors.New("services: store is not configured")
	}
	a, err := m.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if a.EngagementID != engagementID || a.Status != domain.ApprovalApproved {
		return false, nil
	}
	if a.ConsumedAt.IsZero() || strings.TrimSpace(a.ConsumedRef) != ref {
		return false, nil
	}
	if a.InvocationHash == "" || subtle.ConstantTimeCompare([]byte(a.InvocationHash), []byte(approvalHash)) != 1 {
		return false, nil
	}
	return true, nil
}

// ensureActionDispatchable rejects duplicate dispatch of a pre-consumed
// action whose session_action row already reached a terminal status.
func (m *Manager) ensureActionDispatchable(ctx context.Context, sessionID, actionID string) error {
	actions, err := m.Store.ListSessionActionsBySession(ctx, sessionID)
	if err != nil {
		return err
	}
	for _, act := range actions {
		if act.ID != actionID {
			continue
		}
		if act.Status != domain.SessionActionPending {
			return fmt.Errorf("%w: session action %s is %s", store.ErrConflict, actionID, act.Status)
		}
		return nil
	}
	return nil
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/services"
	"pwnix/internal/store"
)

// U3 session operation extensions. U1 base ops stay in session_job.go; these
// additive ops dispatch through services.Manager.
const (
	SessionOpServiceAction = "service_action"
	SessionOpListener      = "listener"
	SessionOpRoute         = "route"
)

// U3SessionOps returns the additive U3 session operations.
func U3SessionOps() []string {
	return []string{SessionOpServiceAction, SessionOpListener, SessionOpRoute}
}

// IsU3SessionOp reports whether op is one of the additive U3 operations.
func IsU3SessionOp(op string) bool {
	switch op {
	case SessionOpServiceAction, SessionOpListener, SessionOpRoute:
		return true
	}
	return false
}

// ValidateU3SessionOp strictly validates an additive U3 session op payload.
func ValidateU3SessionOp(op SessionOpPayload) error {
	if op.Op != strings.TrimSpace(op.Op) || !IsU3SessionOp(op.Op) {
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
	if op.ApprovalHash != "" && (len(op.ApprovalHash) > 256 || strings.TrimSpace(op.ApprovalHash) != op.ApprovalHash) {
		return errors.New("engine: approval_hash is invalid")
	}
	if op.ServiceProfile != "" {
		if err := validateSessionOpID("service_profile", op.ServiceProfile, false); err != nil {
			return err
		}
	}
	if op.Action != "" {
		if err := validateSessionOpID("action", op.Action, false); err != nil {
			return err
		}
		if strings.ContainsAny(op.Action, " \t\r\n") {
			return errors.New("engine: session action must not contain whitespace")
		}
	}
	if op.ServiceProfile != "" && strings.ContainsAny(op.ServiceProfile, " \t\r\n") {
		return errors.New("engine: service_profile must not contain whitespace")
	}
	if op.Op == SessionOpServiceAction && strings.TrimSpace(op.Action) == "" {
		return errors.New("engine: service_action session op requires action")
	}
	if op.CredentialRef != "" {
		if err := validateSessionOpID("credential_ref", op.CredentialRef, false); err != nil {
			return err
		}
	}
	if strings.TrimSpace(op.InputJSON) != "" {
		if len(op.InputJSON) > 64*1024 {
			return errors.New("engine: session input_json exceeds 64KiB")
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(op.InputJSON), &obj); err != nil || obj == nil {
			return errors.New("engine: session input_json must be a JSON object")
		}
	}
	return nil
}

func (e *Engine) validateServiceSessionOp(op SessionOpPayload) error {
	if e.Services == nil {
		return errors.New("engine: service manager is not configured")
	}
	if err := ValidateU3SessionOp(op); err != nil {
		return err
	}
	return nil
}

// executeServiceSessionOp dispatches U3 ops and service-profile base ops to
// services.Manager using the session's service profile metadata.
func (e *Engine) executeServiceSessionOp(ctx context.Context, op SessionOpPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if e.Services == nil {
		return errors.New("engine: service manager is not configured")
	}
	inputJSON := op.InputJSON
	action := op.Action
	if strings.TrimSpace(op.ActionID) != "" && e.Store != nil {
		if actions, err := e.Store.ListSessionActionsBySession(ctx, op.SessionID); err == nil {
			for _, act := range actions {
				if act.ID == op.ActionID {
					if strings.TrimSpace(inputJSON) == "" {
						inputJSON = act.InputJSON
					}
					if strings.TrimSpace(action) == "" && IsU3SessionOp(op.Op) == false {
						action = act.Action
					}
					break
				}
			}
		}
	}
	req := services.OpRequest{
		Op: op.Op, SessionID: op.SessionID, ActionID: op.ActionID,
		ApprovalID: op.ApprovalID, ApprovalHash: op.ApprovalHash,
		ServiceProfile: op.ServiceProfile, Action: action,
		InputJSON: inputJSON, CredentialRef: op.CredentialRef,
		ActionCapsReserved: op.ActionCapsReserved,
	}
	err := e.Services.HandleOp(ctx, req)
	if strings.TrimSpace(op.ActionID) != "" {
		if err != nil {
			red := e.redactor()
			safe := red.RedactString(err.Error())
			_ = e.finishSessionActionFromID(ctx, op.SessionID, op.ActionID, domain.SessionActionFailed, "", safe, red)
		} else if op.Op == SessionOpStart || op.Op == SessionOpHealth || op.Op == SessionOpRotate || op.Op == SessionOpStop {
			// Control ops do not go through services.Manager.Action, so finalize
			// the pending session_action row here.
			_ = e.finishSessionActionFromID(ctx, op.SessionID, op.ActionID, domain.SessionActionDone, "", "", e.redactor())
		}
	}
	return err
}

// sessionActionInput returns the persisted input_json for a session action.
func (e *Engine) sessionActionInput(ctx context.Context, sessionID, actionID string) (string, error) {
	if strings.TrimSpace(actionID) == "" {
		return "", nil
	}
	actions, err := e.Store.ListSessionActionsBySession(ctx, sessionID)
	if err != nil {
		return "", err
	}
	for _, act := range actions {
		if act.ID == actionID {
			return act.InputJSON, nil
		}
	}
	return "", fmt.Errorf("engine: session action %s: %w", actionID, store.ErrNotFound)
}

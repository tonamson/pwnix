// Package impacttools implements the M9 impact_simulate control-plane
// internal tool: strict schema validation, critical step-up policy metadata,
// engagement sanitization and delegation to internal/impact.
package impacttools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/impact"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

// ToolName is the canonical M9 impact internal tool name.
const ToolName = "impact_simulate"

// SchemaJSON is the strict input schema for impact_simulate.
const SchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"endpoint_ref":{"type":"string","minLength":1,"maxLength":128},"session_id":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["canary_create","canary_modify","config_toggle_restore","detection_time","canary_encrypt_restore","canary_delete_restore","service_stop_restart","deface_marker"]},"destructive":{"type":"boolean","default":false},"target_path":{"type":"string","minLength":1,"maxLength":512},"confirmation_approval_id":{"type":"string","minLength":1,"maxLength":128},"confirmation_hash":{"type":"string","minLength":1,"maxLength":256},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256},"timeout_s":{"type":"integer","minimum":1,"maximum":120,"default":60}},"required":["target_id","endpoint_ref","session_id","action"]}`

// Roles are the allowed agent roles for impact_simulate.
var Roles = []string{"exploit", "verifier"}

// Args are the validated impact_simulate arguments.
type Args struct {
	TargetID               string `json:"target_id"`
	EndpointRef            string `json:"endpoint_ref"`
	SessionID              string `json:"session_id"`
	Action                 string `json:"action"`
	Destructive            bool   `json:"destructive"`
	TargetPath             string `json:"target_path,omitempty"`
	ConfirmationApprovalID string `json:"confirmation_approval_id,omitempty"`
	ConfirmationHash       string `json:"confirmation_hash,omitempty"`
	ApprovalID             string `json:"approval_id,omitempty"`
	ApprovalHash           string `json:"approval_hash,omitempty"`
	TimeoutS               int    `json:"timeout_s"`
}

type rawArgs struct {
	TargetID               string  `json:"target_id"`
	EndpointRef            string  `json:"endpoint_ref"`
	SessionID              string  `json:"session_id"`
	Action                 string  `json:"action"`
	Destructive            *bool   `json:"destructive"`
	TargetPath             *string `json:"target_path"`
	ConfirmationApprovalID *string `json:"confirmation_approval_id"`
	ConfirmationHash       *string `json:"confirmation_hash"`
	ApprovalID             *string `json:"approval_id"`
	ApprovalHash           *string `json:"approval_hash"`
	TimeoutS               *int    `json:"timeout_s"`
}

func validateID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("impact_simulate args: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("impact_simulate args: %s contains an invalid character", field)
		}
	}
	return nil
}

// DecodeArgs strictly decodes and validates impact_simulate arguments.
func DecodeArgs(raw json.RawMessage) (Args, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Args{}, errors.New("impact_simulate args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in rawArgs
	if err := dec.Decode(&in); err != nil {
		return Args{}, fmt.Errorf("impact_simulate args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Args{}, errors.New("impact_simulate args: unexpected trailing content")
	}
	for field, value := range map[string]string{
		"target_id": in.TargetID, "endpoint_ref": in.EndpointRef, "session_id": in.SessionID,
	} {
		if err := validateID(field, value); err != nil {
			return Args{}, err
		}
	}
	if _, ok := impact.LookupAction(in.Action); !ok {
		return Args{}, fmt.Errorf("impact_simulate args: unsupported action %q", in.Action)
	}
	destructive := false
	if in.Destructive != nil {
		destructive = *in.Destructive
	}
	targetPath := ""
	if in.TargetPath != nil {
		targetPath = *in.TargetPath
	}
	opt := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	confID, confHash := opt(in.ConfirmationApprovalID), opt(in.ConfirmationHash)
	approvalID, approvalHash := opt(in.ApprovalID), opt(in.ApprovalHash)
	if (confID == "") != (confHash == "") {
		return Args{}, errors.New("impact_simulate args: confirmation_approval_id and confirmation_hash must be provided together")
	}
	if (approvalID == "") != (approvalHash == "") {
		return Args{}, errors.New("impact_simulate args: approval_id and approval_hash must be provided together")
	}
	if confID != "" {
		if err := validateID("confirmation_approval_id", confID); err != nil {
			return Args{}, err
		}
		if len(confHash) > 256 || confHash != strings.TrimSpace(confHash) {
			return Args{}, errors.New("impact_simulate args: confirmation_hash is invalid")
		}
	}
	if approvalID != "" {
		if err := validateID("approval_id", approvalID); err != nil {
			return Args{}, err
		}
		if len(approvalHash) > 256 || approvalHash != strings.TrimSpace(approvalHash) {
			return Args{}, errors.New("impact_simulate args: approval_hash is invalid")
		}
	}
	timeout := 60
	if in.TimeoutS != nil {
		timeout = *in.TimeoutS
	}
	if timeout < 1 || timeout > 120 {
		return Args{}, errors.New("impact_simulate args: timeout_s must be between 1 and 120")
	}
	return Args{
		TargetID: in.TargetID, EndpointRef: in.EndpointRef, SessionID: in.SessionID,
		Action: in.Action, Destructive: destructive, TargetPath: targetPath,
		ConfirmationApprovalID: confID, ConfirmationHash: confHash,
		ApprovalID: approvalID, ApprovalHash: approvalHash, TimeoutS: timeout,
	}, nil
}

func canonicalArgs(a Args) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": a.TargetID, "endpoint_ref": a.EndpointRef,
		"session_id": a.SessionID, "action": a.Action,
		"destructive": a.Destructive, "timeout_s": a.TimeoutS,
	}
	if a.TargetPath != "" {
		payload["target_path"] = a.TargetPath
	}
	if a.ConfirmationApprovalID != "" {
		payload["confirmation_approval_id"] = a.ConfirmationApprovalID
		payload["confirmation_hash"] = a.ConfirmationHash
	}
	if a.ApprovalID != "" {
		payload["approval_id"] = a.ApprovalID
		payload["approval_hash"] = a.ApprovalHash
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// ValidateArgs strictly validates raw impact_simulate arguments and returns
// canonical sorted-key JSON.
func ValidateArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalArgs(args)
}

// PolicyMeta returns the fixed critical step-up impact metadata.
func PolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             ToolName,
		Pack:             policy.PackImpact,
		Class:            policy.ClassImpact,
		Risk:             "critical",
		NetworkMode:      "local",
		ApprovalClass:    policy.ApprovalClassImpact,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": policy.ApprovalClassImpact},
		RequiresApproval: true,
	}, nil
}

// Sanitize re-validates canonical arguments and checks engagement ownership.
func Sanitize(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeArgs(canonical)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(eng.ID) == "" {
		return nil, errors.New("impact_simulate: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("impact_simulate: engagement %q is not active", eng.ID)
	}
	return canonicalArgs(args)
}

// ToolRequest is one impact_simulate execution.
type ToolRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

// ToolResult is the bounded sanitized output of one impact_simulate run.
type ToolResult struct {
	Output string
}

// Executor delegates impact_simulate to impact.Service.
type Executor struct {
	Service *impact.Service
}

// Execute validates args and delegates to Service.Execute.
func (e *Executor) Execute(ctx context.Context, req ToolRequest) (ToolResult, error) {
	if e == nil || e.Service == nil {
		return ToolResult{}, errors.New("impact_simulate: service is not configured")
	}
	canonical, err := ValidateArgs(req.Args)
	if err != nil {
		return ToolResult{}, err
	}
	args, err := DecodeArgs(canonical)
	if err != nil {
		return ToolResult{}, err
	}
	res, err := e.Service.Execute(ctx, impact.Request{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: args.TargetID, EndpointRef: args.EndpointRef, SessionID: args.SessionID,
		Action: args.Action, Destructive: args.Destructive, TargetPath: args.TargetPath,
		ConfirmationApprovalID: args.ConfirmationApprovalID, ConfirmationHash: args.ConfirmationHash,
		ApprovalID: args.ApprovalID, ApprovalHash: args.ApprovalHash,
		Timeout: time.Duration(args.TimeoutS) * time.Second,
	})
	if err != nil {
		return ToolResult{}, err
	}
	payload, err := json.Marshal(map[string]any{
		"action":            res.Action,
		"status":            res.Status,
		"backup_sha256":     res.BackupSHA256,
		"restored":          res.Restored,
		"verified":          res.Verified,
		"cleanup_action_id": res.CleanupActionID,
		"attack_step_id":    res.AttackStepID,
		"confirmation_ref":  res.ConfirmationRef,
		"attestation":       json.RawMessage(res.AttestationJSON),
	})
	if err != nil {
		return ToolResult{}, fmt.Errorf("impact_simulate: encode result: %w", err)
	}
	return ToolResult{Output: string(payload)}, nil
}

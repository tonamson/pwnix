package stealthtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

// ToolName is the canonical M9 defense-impairment internal tool name.
const ToolName = "defense_impairment"

// SchemaJSON is the strict input schema for defense_impairment.
const SchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"endpoint_ref":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["amsi_patch","etw_patch","process_inject","log_tamper","log_clear"]},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256}},"required":["target_id","endpoint_ref","action"]}`

// Roles are the allowed agent roles for defense_impairment.
var Roles = []string{"exploit"}

// Args are the validated defense_impairment arguments.
type Args struct {
	TargetID     string `json:"target_id"`
	EndpointRef  string `json:"endpoint_ref"`
	Action       string `json:"action"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
}

type rawArgs struct {
	TargetID     string  `json:"target_id"`
	EndpointRef  string  `json:"endpoint_ref"`
	Action       string  `json:"action"`
	ApprovalID   *string `json:"approval_id"`
	ApprovalHash *string `json:"approval_hash"`
}

// DecodeArgs strictly decodes and validates defense_impairment arguments.
func DecodeArgs(raw json.RawMessage) (Args, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Args{}, errors.New("defense_impairment args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in rawArgs
	if err := dec.Decode(&in); err != nil {
		return Args{}, fmt.Errorf("defense_impairment args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Args{}, errors.New("defense_impairment args: unexpected trailing content")
	}
	for field, value := range map[string]string{"target_id": in.TargetID, "endpoint_ref": in.EndpointRef} {
		if err := validateID(field, value); err != nil {
			return Args{}, err
		}
	}
	if _, ok := LookupAction(in.Action); !ok {
		return Args{}, fmt.Errorf("defense_impairment args: unsupported action %q", in.Action)
	}
	approvalID, approvalHash := "", ""
	if in.ApprovalID != nil {
		approvalID = *in.ApprovalID
	}
	if in.ApprovalHash != nil {
		approvalHash = *in.ApprovalHash
	}
	if (approvalID == "") != (approvalHash == "") {
		return Args{}, errors.New("defense_impairment args: approval_id and approval_hash must be provided together")
	}
	if approvalID != "" {
		if err := validateID("approval_id", approvalID); err != nil {
			return Args{}, err
		}
		if len(approvalHash) > 256 || approvalHash != strings.TrimSpace(approvalHash) {
			return Args{}, errors.New("defense_impairment args: approval_hash is invalid")
		}
	}
	return Args{
		TargetID: in.TargetID, EndpointRef: in.EndpointRef, Action: in.Action,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}, nil
}

func canonicalArgs(a Args) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": a.TargetID, "endpoint_ref": a.EndpointRef, "action": a.Action,
	}
	if a.ApprovalID != "" {
		payload["approval_id"] = a.ApprovalID
	}
	if a.ApprovalHash != "" {
		payload["approval_hash"] = a.ApprovalHash
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// ValidateArgs validates raw defense_impairment arguments and returns
// canonical sorted-key JSON.
func ValidateArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalArgs(args)
}

// PolicyMeta returns the fixed critical step-up defense_impairment metadata.
func PolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             ToolName,
		Pack:             policy.PackDefenseImpairment,
		Class:            policy.ClassDefenseImpairment,
		Risk:             "critical",
		NetworkMode:      "local",
		ApprovalClass:    policy.ApprovalClassDefenseImpairment,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": policy.ApprovalClassDefenseImpairment},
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
		return nil, errors.New("defense_impairment: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("defense_impairment: engagement %q is not active", eng.ID)
	}
	return canonicalArgs(args)
}

// ToolRequest is one defense_impairment tool execution.
type ToolRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

// ToolResult is the bounded sanitized output of one execution.
type ToolResult struct {
	Output string
}

// Executor delegates defense_impairment to Service.
type Executor struct {
	Service *Service
}

// Execute validates args and delegates to Service.Execute.
func (e *Executor) Execute(ctx context.Context, req ToolRequest) (ToolResult, error) {
	if e == nil || e.Service == nil {
		return ToolResult{}, errors.New("defense_impairment: service is not configured")
	}
	canonical, err := ValidateArgs(req.Args)
	if err != nil {
		return ToolResult{}, err
	}
	args, err := DecodeArgs(canonical)
	if err != nil {
		return ToolResult{}, err
	}
	res, err := e.Service.Execute(ctx, Request{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: args.TargetID, EndpointRef: args.EndpointRef, Action: args.Action,
		ApprovalID: args.ApprovalID, ApprovalHash: args.ApprovalHash,
	})
	if err != nil {
		return ToolResult{}, err
	}
	payload, err := json.Marshal(map[string]any{
		"action":            res.Action,
		"status":            res.Status,
		"attack_step_id":    res.AttackStepID,
		"cleanup_action_id": res.CleanupActionID,
		"attestation":       json.RawMessage(res.AttestationJSON),
	})
	if err != nil {
		return ToolResult{}, fmt.Errorf("defense_impairment: encode result: %w", err)
	}
	return ToolResult{Output: string(payload)}, nil
}

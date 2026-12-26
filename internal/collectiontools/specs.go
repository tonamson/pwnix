// Package collectiontools implements the M9 control-plane session_collect
// internal tool: strict schema validation, policy metadata, engagement
// sanitization and execution delegation to internal/collection.
package collectiontools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/collection"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

// ToolName is the canonical M9 collection internal tool name.
const ToolName = "session_collect"

// Roles are the allowed agent roles for session_collect.
var Roles = []string{"exploit", "verifier"}

// SchemaJSON is the strict input schema for session_collect.
const SchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"endpoint_ref":{"type":"string","minLength":1,"maxLength":128},"session_id":{"type":"string","minLength":1,"maxLength":128},"remote_path":{"type":"string","minLength":1,"maxLength":1024},"purpose":{"type":"string","enum":["evidence","triage","config"]},"max_bytes":{"type":"integer","minimum":1,"maximum":8388608},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256}},"required":["target_id","endpoint_ref","session_id","remote_path","purpose"]}`

type Args struct {
	TargetID     string `json:"target_id"`
	EndpointRef  string `json:"endpoint_ref"`
	SessionID    string `json:"session_id"`
	RemotePath   string `json:"remote_path"`
	Purpose      string `json:"purpose"`
	MaxBytes     int64  `json:"max_bytes"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
}

type rawArgs struct {
	TargetID     string  `json:"target_id"`
	EndpointRef  string  `json:"endpoint_ref"`
	SessionID    string  `json:"session_id"`
	RemotePath   string  `json:"remote_path"`
	Purpose      string  `json:"purpose"`
	MaxBytes     *int64  `json:"max_bytes"`
	ApprovalID   *string `json:"approval_id"`
	ApprovalHash *string `json:"approval_hash"`
}

func validateRefID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("session_collect args: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("session_collect args: %s contains an invalid character", field)
		}
	}
	return nil
}

func validatePathBasics(value string) error {
	if value == "" || len(value) > 1024 || value != strings.TrimSpace(value) {
		return errors.New("session_collect args: remote_path must be 1..1024 bytes")
	}
	if !strings.HasPrefix(value, "/") && !strings.HasPrefix(value, `C:\`) && !strings.HasPrefix(value, `c:\`) {
		return errors.New("session_collect args: remote_path must be absolute")
	}
	if strings.Contains(value, "..") || strings.ContainsAny(value, "*?[]{}") {
		return errors.New("session_collect args: remote_path must not contain traversal or glob metacharacters")
	}
	if strings.HasSuffix(value, "/") || strings.HasSuffix(value, `\`) {
		return errors.New("session_collect args: remote_path must not end with a separator")
	}
	for _, r := range value {
		if r == 0 || r < 0x20 || r == 0x7f {
			return errors.New("session_collect args: remote_path contains control characters")
		}
	}
	return nil
}

func canonicalArgs(a Args) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id":    a.TargetID,
		"endpoint_ref": a.EndpointRef,
		"session_id":   a.SessionID,
		"remote_path":  a.RemotePath,
		"purpose":      a.Purpose,
		"max_bytes":    a.MaxBytes,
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

// DecodeArgs strictly decodes and validates session_collect arguments.
func DecodeArgs(raw json.RawMessage) (Args, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Args{}, errors.New("session_collect args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in rawArgs
	if err := dec.Decode(&in); err != nil {
		return Args{}, fmt.Errorf("session_collect args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Args{}, errors.New("session_collect args: unexpected trailing content")
	}
	if err := validateRefID("target_id", in.TargetID); err != nil {
		return Args{}, err
	}
	if err := validateRefID("endpoint_ref", in.EndpointRef); err != nil {
		return Args{}, err
	}
	if err := validateRefID("session_id", in.SessionID); err != nil {
		return Args{}, err
	}
	if err := validatePathBasics(in.RemotePath); err != nil {
		return Args{}, err
	}
	switch in.Purpose {
	case "evidence", "triage", "config":
	default:
		return Args{}, fmt.Errorf("session_collect args: purpose must be evidence|triage|config, got %q", in.Purpose)
	}
	maxBytes := collection.DefaultMaxBytes
	if in.MaxBytes != nil {
		maxBytes = *in.MaxBytes
	}
	if maxBytes < 1 || maxBytes > collection.MaxMaxBytes {
		return Args{}, fmt.Errorf("session_collect args: max_bytes must be between 1 and %d", collection.MaxMaxBytes)
	}
	approvalID, approvalHash := "", ""
	if in.ApprovalID != nil {
		approvalID = *in.ApprovalID
	}
	if in.ApprovalHash != nil {
		approvalHash = *in.ApprovalHash
	}
	if (approvalID == "") != (approvalHash == "") {
		return Args{}, errors.New("session_collect args: approval_id and approval_hash must be provided together")
	}
	if approvalID != "" {
		if err := validateRefID("approval_id", approvalID); err != nil {
			return Args{}, err
		}
		if len(approvalHash) > 256 || approvalHash != strings.TrimSpace(approvalHash) {
			return Args{}, errors.New("session_collect args: approval_hash is invalid")
		}
	}
	return Args{
		TargetID: in.TargetID, EndpointRef: in.EndpointRef, SessionID: in.SessionID,
		RemotePath: in.RemotePath, Purpose: in.Purpose, MaxBytes: maxBytes,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}, nil
}

// ValidateArgs strictly validates raw session_collect arguments and returns
// canonical sorted-key JSON.
func ValidateArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalArgs(args)
}

// PolicyMeta returns the fixed M9 policy metadata for session_collect (no
// LabOnly/LabProfile metadata).
func PolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             ToolName,
		Pack:             policy.PackCollection,
		Class:            policy.ClassCollection,
		Risk:             "high",
		NetworkMode:      "local",
		ApprovalClass:    policy.ApprovalClassCollection,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": policy.ApprovalClassCollection},
		RequiresApproval: true,
	}, nil
}

// Sanitize re-validates the canonical arguments and checks engagement
// ownership/scope prerequisites before approval/execution.
func Sanitize(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeArgs(canonical)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(eng.ID) == "" {
		return nil, errors.New("session_collect: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("session_collect: engagement %q is not active", eng.ID)
	}
	return canonicalArgs(args)
}

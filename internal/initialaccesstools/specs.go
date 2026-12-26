// Package initialaccesstools implements the M9 initial-access control-plane
// internal tools (phishing_simulate, remote_access_check,
// supply_chain_simulate): strict schemas, policy metadata, engagement
// sanitization and delegation to internal/initialaccess.
package initialaccesstools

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
	"pwnix/internal/initialaccess"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

const (
	PhishingToolName    = "phishing_simulate"
	RemoteToolName      = "remote_access_check"
	SupplyChainToolName = "supply_chain_simulate"
)

const PhishingSchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"smtp_service_ref":{"type":"string","minLength":1,"maxLength":128},"landing_service_ref":{"type":"string","minLength":1,"maxLength":128},"capture_service_ref":{"type":"string","minLength":1,"maxLength":128},"campaign":{"type":"string","enum":["attachment_marker","link_marker","credential_capture"]},"recipient_ref":{"type":"string","minLength":1,"maxLength":128},"demo_user_ref":{"type":"string","minLength":1,"maxLength":128},"max_attempts":{"type":"integer","minimum":1,"maximum":3,"default":1},"timeout_s":{"type":"integer","minimum":1,"maximum":60,"default":30},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256}},"required":["target_id","smtp_service_ref","landing_service_ref","campaign","recipient_ref"]}`

const RemoteSchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"endpoint_ref":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["ssh","smb","winrm","rdp"]},"username_list_id":{"type":"string","enum":["users-small"]},"password_list_id":{"type":"string","enum":["passwords-small"]},"max_attempts":{"type":"integer","minimum":1,"maximum":20,"default":5},"rate_per_second":{"type":"integer","minimum":1,"maximum":1,"default":1},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256}},"required":["target_id","endpoint_ref","action","username_list_id","password_list_id"]}`

const SupplyChainSchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"registry_service_ref":{"type":"string","minLength":1,"maxLength":128},"package_ref":{"type":"string","minLength":1,"maxLength":128},"version_ref":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["resolve","download","verify"]},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256}},"required":["target_id","registry_service_ref","package_ref","version_ref","action"]}`

var Roles = []string{"exploit"}

func decodeStrict(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("args: unexpected trailing content")
	}
	return nil
}

func validID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("%s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("%s contains an invalid character", field)
		}
	}
	return nil
}

func normalizePair(id, hash *string) (string, string, error) {
	var a, b string
	if id != nil {
		a = *id
	}
	if hash != nil {
		b = *hash
	}
	if (a == "") != (b == "") {
		return "", "", errors.New("approval_id and approval_hash must be provided together")
	}
	if a != "" {
		if err := validID("approval_id", a); err != nil {
			return "", "", err
		}
		if len(b) > 256 || b != strings.TrimSpace(b) {
			return "", "", errors.New("approval_hash is invalid")
		}
	}
	return a, b, nil
}

// PhishingArgs are validated phishing_simulate arguments.
type PhishingArgs struct {
	TargetID          string `json:"target_id"`
	SMTPServiceRef    string `json:"smtp_service_ref"`
	LandingServiceRef string `json:"landing_service_ref"`
	CaptureServiceRef string `json:"capture_service_ref,omitempty"`
	Campaign          string `json:"campaign"`
	RecipientRef      string `json:"recipient_ref"`
	DemoUserRef       string `json:"demo_user_ref,omitempty"`
	MaxAttempts       int    `json:"max_attempts"`
	TimeoutS          int    `json:"timeout_s"`
	ApprovalID        string `json:"approval_id,omitempty"`
	ApprovalHash      string `json:"approval_hash,omitempty"`
}

type rawPhishingArgs struct {
	TargetID          string  `json:"target_id"`
	SMTPServiceRef    string  `json:"smtp_service_ref"`
	LandingServiceRef string  `json:"landing_service_ref"`
	CaptureServiceRef *string `json:"capture_service_ref"`
	Campaign          string  `json:"campaign"`
	RecipientRef      string  `json:"recipient_ref"`
	DemoUserRef       *string `json:"demo_user_ref"`
	MaxAttempts       *int    `json:"max_attempts"`
	TimeoutS          *int    `json:"timeout_s"`
	ApprovalID        *string `json:"approval_id"`
	ApprovalHash      *string `json:"approval_hash"`
}

func DecodePhishingArgs(raw json.RawMessage) (PhishingArgs, error) {
	var in rawPhishingArgs
	if err := decodeStrict(raw, &in); err != nil {
		return PhishingArgs{}, fmt.Errorf("phishing_simulate args: %w", err)
	}
	for field, value := range map[string]string{
		"target_id": in.TargetID, "smtp_service_ref": in.SMTPServiceRef,
		"landing_service_ref": in.LandingServiceRef, "recipient_ref": in.RecipientRef,
	} {
		if err := validID(field, value); err != nil {
			return PhishingArgs{}, fmt.Errorf("phishing_simulate args: %w", err)
		}
	}
	switch in.Campaign {
	case "attachment_marker", "link_marker", "credential_capture":
	default:
		return PhishingArgs{}, fmt.Errorf("phishing_simulate args: unsupported campaign %q", in.Campaign)
	}
	capture, demo := "", ""
	if in.CaptureServiceRef != nil {
		capture = *in.CaptureServiceRef
	}
	if in.DemoUserRef != nil {
		demo = *in.DemoUserRef
	}
	if capture != "" {
		if err := validID("capture_service_ref", capture); err != nil {
			return PhishingArgs{}, fmt.Errorf("phishing_simulate args: %w", err)
		}
	}
	if demo != "" {
		if err := validID("demo_user_ref", demo); err != nil {
			return PhishingArgs{}, fmt.Errorf("phishing_simulate args: %w", err)
		}
	}
	if in.Campaign == "credential_capture" && (capture == "" || demo == "") {
		return PhishingArgs{}, errors.New("phishing_simulate args: credential_capture requires capture_service_ref and demo_user_ref")
	}
	maxAttempts := 1
	if in.MaxAttempts != nil {
		maxAttempts = *in.MaxAttempts
	}
	if maxAttempts < 1 || maxAttempts > 3 {
		return PhishingArgs{}, errors.New("phishing_simulate args: max_attempts must be between 1 and 3")
	}
	timeout := 30
	if in.TimeoutS != nil {
		timeout = *in.TimeoutS
	}
	if timeout < 1 || timeout > 60 {
		return PhishingArgs{}, errors.New("phishing_simulate args: timeout_s must be between 1 and 60")
	}
	approvalID, approvalHash, err := normalizePair(in.ApprovalID, in.ApprovalHash)
	if err != nil {
		return PhishingArgs{}, fmt.Errorf("phishing_simulate args: %w", err)
	}
	return PhishingArgs{
		TargetID: in.TargetID, SMTPServiceRef: in.SMTPServiceRef, LandingServiceRef: in.LandingServiceRef,
		CaptureServiceRef: capture, Campaign: in.Campaign, RecipientRef: in.RecipientRef,
		DemoUserRef: demo, MaxAttempts: maxAttempts, TimeoutS: timeout,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}, nil
}

func canonicalPhishingArgs(a PhishingArgs) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": a.TargetID, "smtp_service_ref": a.SMTPServiceRef,
		"landing_service_ref": a.LandingServiceRef, "campaign": a.Campaign,
		"recipient_ref": a.RecipientRef, "max_attempts": a.MaxAttempts, "timeout_s": a.TimeoutS,
	}
	if a.CaptureServiceRef != "" {
		payload["capture_service_ref"] = a.CaptureServiceRef
	}
	if a.DemoUserRef != "" {
		payload["demo_user_ref"] = a.DemoUserRef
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

// ValidatePhishingArgs validates raw phishing_simulate args.
func ValidatePhishingArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodePhishingArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalPhishingArgs(args)
}

// RemoteArgs are validated remote_access_check arguments.
type RemoteArgs struct {
	TargetID       string `json:"target_id"`
	EndpointRef    string `json:"endpoint_ref"`
	Action         string `json:"action"`
	UsernameListID string `json:"username_list_id"`
	PasswordListID string `json:"password_list_id"`
	MaxAttempts    int    `json:"max_attempts"`
	RatePerSecond  int    `json:"rate_per_second"`
	ApprovalID     string `json:"approval_id,omitempty"`
	ApprovalHash   string `json:"approval_hash,omitempty"`
}

type rawRemoteArgs struct {
	TargetID       string  `json:"target_id"`
	EndpointRef    string  `json:"endpoint_ref"`
	Action         string  `json:"action"`
	UsernameListID string  `json:"username_list_id"`
	PasswordListID string  `json:"password_list_id"`
	MaxAttempts    *int    `json:"max_attempts"`
	RatePerSecond  *int    `json:"rate_per_second"`
	ApprovalID     *string `json:"approval_id"`
	ApprovalHash   *string `json:"approval_hash"`
}

func DecodeRemoteArgs(raw json.RawMessage) (RemoteArgs, error) {
	var in rawRemoteArgs
	if err := decodeStrict(raw, &in); err != nil {
		return RemoteArgs{}, fmt.Errorf("remote_access_check args: %w", err)
	}
	for field, value := range map[string]string{
		"target_id": in.TargetID, "endpoint_ref": in.EndpointRef,
	} {
		if err := validID(field, value); err != nil {
			return RemoteArgs{}, fmt.Errorf("remote_access_check args: %w", err)
		}
	}
	switch in.Action {
	case "ssh", "smb", "winrm", "rdp":
	default:
		return RemoteArgs{}, fmt.Errorf("remote_access_check args: unsupported action %q", in.Action)
	}
	if in.UsernameListID != "users-small" || in.PasswordListID != "passwords-small" {
		return RemoteArgs{}, errors.New("remote_access_check args: only users-small/passwords-small are allowed")
	}
	maxAttempts := 5
	if in.MaxAttempts != nil {
		maxAttempts = *in.MaxAttempts
	}
	if maxAttempts < 1 || maxAttempts > 20 {
		return RemoteArgs{}, errors.New("remote_access_check args: max_attempts must be between 1 and 20")
	}
	rate := 1
	if in.RatePerSecond != nil {
		rate = *in.RatePerSecond
	}
	if rate != 1 {
		return RemoteArgs{}, errors.New("remote_access_check args: rate_per_second must be 1")
	}
	approvalID, approvalHash, err := normalizePair(in.ApprovalID, in.ApprovalHash)
	if err != nil {
		return RemoteArgs{}, fmt.Errorf("remote_access_check args: %w", err)
	}
	return RemoteArgs{
		TargetID: in.TargetID, EndpointRef: in.EndpointRef, Action: in.Action,
		UsernameListID: in.UsernameListID, PasswordListID: in.PasswordListID,
		MaxAttempts: maxAttempts, RatePerSecond: rate,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}, nil
}

func canonicalRemoteArgs(a RemoteArgs) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": a.TargetID, "endpoint_ref": a.EndpointRef, "action": a.Action,
		"username_list_id": a.UsernameListID, "password_list_id": a.PasswordListID,
		"max_attempts": a.MaxAttempts, "rate_per_second": a.RatePerSecond,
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

// ValidateRemoteArgs validates raw remote_access_check args.
func ValidateRemoteArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeRemoteArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalRemoteArgs(args)
}

// SupplyChainArgs are validated supply_chain_simulate arguments.
type SupplyChainArgs struct {
	TargetID           string `json:"target_id"`
	RegistryServiceRef string `json:"registry_service_ref"`
	PackageRef         string `json:"package_ref"`
	VersionRef         string `json:"version_ref"`
	Action             string `json:"action"`
	ApprovalID         string `json:"approval_id,omitempty"`
	ApprovalHash       string `json:"approval_hash,omitempty"`
}

type rawSupplyChainArgs struct {
	TargetID           string  `json:"target_id"`
	RegistryServiceRef string  `json:"registry_service_ref"`
	PackageRef         string  `json:"package_ref"`
	VersionRef         string  `json:"version_ref"`
	Action             string  `json:"action"`
	ApprovalID         *string `json:"approval_id"`
	ApprovalHash       *string `json:"approval_hash"`
}

func DecodeSupplyChainArgs(raw json.RawMessage) (SupplyChainArgs, error) {
	var in rawSupplyChainArgs
	if err := decodeStrict(raw, &in); err != nil {
		return SupplyChainArgs{}, fmt.Errorf("supply_chain_simulate args: %w", err)
	}
	for field, value := range map[string]string{
		"target_id": in.TargetID, "registry_service_ref": in.RegistryServiceRef,
		"package_ref": in.PackageRef, "version_ref": in.VersionRef,
	} {
		if err := validID(field, value); err != nil {
			return SupplyChainArgs{}, fmt.Errorf("supply_chain_simulate args: %w", err)
		}
	}
	switch in.Action {
	case "resolve", "download", "verify":
	default:
		return SupplyChainArgs{}, fmt.Errorf("supply_chain_simulate args: unsupported action %q", in.Action)
	}
	approvalID, approvalHash, err := normalizePair(in.ApprovalID, in.ApprovalHash)
	if err != nil {
		return SupplyChainArgs{}, fmt.Errorf("supply_chain_simulate args: %w", err)
	}
	return SupplyChainArgs{
		TargetID: in.TargetID, RegistryServiceRef: in.RegistryServiceRef,
		PackageRef: in.PackageRef, VersionRef: in.VersionRef, Action: in.Action,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}, nil
}

func canonicalSupplyChainArgs(a SupplyChainArgs) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": a.TargetID, "registry_service_ref": a.RegistryServiceRef,
		"package_ref": a.PackageRef, "version_ref": a.VersionRef, "action": a.Action,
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

// ValidateSupplyChainArgs validates raw supply_chain_simulate args.
func ValidateSupplyChainArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeSupplyChainArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalSupplyChainArgs(args)
}

func initialAccessMeta(name string) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             name,
		Pack:             policy.PackInitialAccess,
		Class:            policy.ClassInitialAccess,
		Risk:             "high",
		NetworkMode:      "local",
		ApprovalClass:    policy.ApprovalClassInitialAccess,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": policy.ApprovalClassInitialAccess},
		RequiresApproval: true,
	}, nil
}

func PhishingPolicyMeta(json.RawMessage) (policy.ToolMeta, error) {
	return initialAccessMeta(PhishingToolName)
}
func RemotePolicyMeta(json.RawMessage) (policy.ToolMeta, error) {
	return initialAccessMeta(RemoteToolName)
}
func SupplyChainPolicyMeta(json.RawMessage) (policy.ToolMeta, error) {
	return initialAccessMeta(SupplyChainToolName)
}

func sanitizeEngagement(tool string, eng domain.Engagement) error {
	if strings.TrimSpace(eng.ID) == "" {
		return fmt.Errorf("%s: engagement is required", tool)
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return fmt.Errorf("%s: engagement %q is not active", tool, eng.ID)
	}
	return nil
}

func SanitizePhishingArgs(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodePhishingArgs(canonical)
	if err != nil {
		return nil, err
	}
	if err := sanitizeEngagement(PhishingToolName, eng); err != nil {
		return nil, err
	}
	return canonicalPhishingArgs(args)
}

func SanitizeRemoteArgs(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeRemoteArgs(canonical)
	if err != nil {
		return nil, err
	}
	if err := sanitizeEngagement(RemoteToolName, eng); err != nil {
		return nil, err
	}
	return canonicalRemoteArgs(args)
}

func SanitizeSupplyChainArgs(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeSupplyChainArgs(canonical)
	if err != nil {
		return nil, err
	}
	if err := sanitizeEngagement(SupplyChainToolName, eng); err != nil {
		return nil, err
	}
	return canonicalSupplyChainArgs(args)
}

// ToolRequest is one initial-access tool execution.
type ToolRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

// ToolResult is the bounded sanitized output.
type ToolResult struct {
	Output string
}

// Executor delegates the three initial-access tools to initialaccess.Service.
type Executor struct {
	Service *initialaccess.Service
}

func (e *Executor) ExecutePhishing(ctx context.Context, req ToolRequest) (ToolResult, error) {
	if e == nil || e.Service == nil {
		return ToolResult{}, errors.New("phishing_simulate: service is not configured")
	}
	canonical, err := ValidatePhishingArgs(req.Args)
	if err != nil {
		return ToolResult{}, err
	}
	a, err := DecodePhishingArgs(canonical)
	if err != nil {
		return ToolResult{}, err
	}
	res, err := e.Service.ExecutePhishing(ctx, initialaccess.PhishingRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: a.TargetID, SMTPServiceRef: a.SMTPServiceRef, LandingServiceRef: a.LandingServiceRef,
		CaptureServiceRef: a.CaptureServiceRef, Campaign: a.Campaign, RecipientRef: a.RecipientRef,
		DemoUserRef: a.DemoUserRef, MaxAttempts: a.MaxAttempts,
		Timeout:    time.Duration(a.TimeoutS) * time.Second,
		ApprovalID: a.ApprovalID, ApprovalHash: a.ApprovalHash,
	})
	if err != nil {
		return ToolResult{}, err
	}
	out, err := json.Marshal(map[string]any{
		"status": res.Status, "marker_name": res.MarkerName,
		"message_count": res.MessageCount, "capture_attempts": res.CaptureAttempts,
		"demo_user_matches": res.DemoUserMatches, "approval_id": res.ApprovalID,
	})
	if err != nil {
		return ToolResult{}, err
	}
	return ToolResult{Output: string(out)}, nil
}

func (e *Executor) ExecuteRemote(ctx context.Context, req ToolRequest) (ToolResult, error) {
	if e == nil || e.Service == nil {
		return ToolResult{}, errors.New("remote_access_check: service is not configured")
	}
	canonical, err := ValidateRemoteArgs(req.Args)
	if err != nil {
		return ToolResult{}, err
	}
	a, err := DecodeRemoteArgs(canonical)
	if err != nil {
		return ToolResult{}, err
	}
	res, err := e.Service.ExecuteRemoteAccessCheck(ctx, initialaccess.RemoteRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: a.TargetID, EndpointRef: a.EndpointRef, Action: a.Action,
		UsernameListID: a.UsernameListID, PasswordListID: a.PasswordListID,
		MaxAttempts: a.MaxAttempts, RatePerSecond: a.RatePerSecond,
		ApprovalID: a.ApprovalID, ApprovalHash: a.ApprovalHash,
	})
	if err != nil {
		return ToolResult{}, err
	}
	out, err := json.Marshal(map[string]any{
		"action": res.Action, "endpoint_ref": res.EndpointRef, "attempts": res.Attempts,
		"success": res.Success, "username": res.Username, "approval_id": res.ApprovalID,
	})
	if err != nil {
		return ToolResult{}, err
	}
	return ToolResult{Output: string(out)}, nil
}

func (e *Executor) ExecuteSupplyChain(ctx context.Context, req ToolRequest) (ToolResult, error) {
	if e == nil || e.Service == nil {
		return ToolResult{}, errors.New("supply_chain_simulate: service is not configured")
	}
	canonical, err := ValidateSupplyChainArgs(req.Args)
	if err != nil {
		return ToolResult{}, err
	}
	a, err := DecodeSupplyChainArgs(canonical)
	if err != nil {
		return ToolResult{}, err
	}
	res, err := e.Service.ExecuteSupplyChain(ctx, initialaccess.SupplyChainRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: a.TargetID, RegistryServiceRef: a.RegistryServiceRef,
		PackageRef: a.PackageRef, VersionRef: a.VersionRef, Action: a.Action,
		ApprovalID: a.ApprovalID, ApprovalHash: a.ApprovalHash,
	})
	if err != nil {
		return ToolResult{}, err
	}
	out, err := json.Marshal(map[string]any{
		"status": res.Status, "sha256": res.SHA256,
		"cleanup_verified": res.CleanupVerified, "approval_id": res.ApprovalID,
	})
	if err != nil {
		return ToolResult{}, err
	}
	return ToolResult{Output: string(out)}, nil
}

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
	"pwnix/internal/stealth"
)

// StealthActionToolName is the M12 fixed-allowlist defense-evasion tool name.
// It is additive to the M9 defense_impairment tool.
const StealthActionToolName = "stealth_action"

// StealthActionSchemaJSON is the strict M12 stealth_action input schema.
const StealthActionSchemaJSON = `{"type":"object","additionalProperties":false,"required":["target_id","session_id","platform","action"],"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"session_id":{"type":"string","minLength":1,"maxLength":128},"platform":{"type":"string","enum":["windows","linux","darwin"]},"action":{"type":"string","enum":["amsi_patch","etw_patch","process_inject","log_tamper","log_clear","hook_evasion","in_memory_exec","obfuscate_loader"]},"restore":{"type":"boolean"}}}`

// StealthActionRoles are the allowed M12 roles for stealth_action.
var StealthActionRoles = []string{"analyst", "verifier", "apt_operator", "exploit_researcher"}

type StealthActionArgs struct {
	TargetID  string `json:"target_id"`
	SessionID string `json:"session_id"`
	Platform  string `json:"platform"`
	Action    string `json:"action"`
	Restore   bool   `json:"restore,omitempty"`
}

// DecodeStealthActionArgs strictly decodes bounded M12 stealth_action args.
// Arbitrary command/argv fields fail closed.
func DecodeStealthActionArgs(raw json.RawMessage) (StealthActionArgs, error) {
	var args StealthActionArgs
	if len(raw) == 0 || len(raw) > 8<<10 {
		return args, errors.New("stealth_action args: required and bounded")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&args); err != nil {
		return args, fmt.Errorf("stealth_action args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return args, errors.New("stealth_action args: unexpected trailing content")
	}
	args.TargetID = strings.TrimSpace(args.TargetID)
	args.SessionID = strings.TrimSpace(args.SessionID)
	args.Platform = strings.ToLower(strings.TrimSpace(args.Platform))
	args.Action = strings.ToLower(strings.TrimSpace(args.Action))
	if err := validateID("target_id", args.TargetID); err != nil {
		return args, err
	}
	if err := validateID("session_id", args.SessionID); err != nil {
		return args, err
	}
	action, err := stealth.ActionFromString(args.Action)
	if err != nil {
		return args, err
	}
	if args.Platform != "windows" && args.Platform != "linux" && args.Platform != "darwin" {
		return args, fmt.Errorf("stealth_action args: unsupported platform %q", args.Platform)
	}
	platforms, _ := stealth.SupportedPlatforms(action)
	supported := false
	for _, p := range platforms {
		if p == args.Platform {
			supported = true
		}
	}
	if !supported {
		return args, fmt.Errorf("stealth_action args: action %s is not supported on %s", args.Action, args.Platform)
	}
	return args, nil
}

func canonicalStealthActionArgs(args StealthActionArgs) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": args.TargetID, "session_id": args.SessionID,
		"platform": args.Platform, "action": args.Action,
	}
	if args.Restore {
		payload["restore"] = true
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// ValidateStealthActionArgs validates and canonicalizes M12 tool arguments.
func ValidateStealthActionArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeStealthActionArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalStealthActionArgs(args)
}

// StealthActionPolicyMeta returns the fixed M12 policy metadata.
func StealthActionPolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name: StealthActionToolName, Pack: "autonomous_apt", Class: "stealth_evasion",
		Risk: "high", NetworkMode: "local", ApprovalClass: "stealth_evasion",
		ActionKey: "_default", ActionClasses: map[string]string{"_default": "stealth_evasion"},
		RequiresApproval: true,
	}, nil
}

// SanitizeStealthActionArgs validates canonical args and engagement state.
func SanitizeStealthActionArgs(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeStealthActionArgs(canonical)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(eng.ID) == "" {
		return nil, errors.New("stealth_action: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("stealth_action: engagement %q is not active", eng.ID)
	}
	return canonicalStealthActionArgs(args)
}

// StealthActionApprovalBuilder returns the canonical approval payload bound to
// the session_action approval hash.
func StealthActionApprovalBuilder(_ context.Context, canonical json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeStealthActionArgs(canonical)
	if err != nil {
		return nil, err
	}
	return canonicalStealthActionArgs(args)
}

// M12ProfileResolver resolves the server-side campaign profile for an
// engagement. Profiles are never accepted from tool JSON args.
type M12ProfileResolver interface {
	ResolveProfile(ctx context.Context, engagementID string) (stealth.Profile, error)
}

// M12Services wires the M12 stealth action service and profile resolver.
type M12Services struct {
	Stealth  *stealth.Service
	Profiles M12ProfileResolver
}

// Package approvalhash adapts M6/M7 invocation approval bindings onto the
// shared V2 policy.CanonicalApprovalHash implementation. Every hash is the
// canonical approval hash ("rt-approval-v1\x00" + kind + "\x00" + canonical
// JSON) so approvals created by existing executors and consumed by the shared
// approval.Service use one domain-separated binding.
package approvalhash

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/toolcatalog"
)

// DomainSeparator is the shared policy canonical approval hash domain
// separator (kept exported for compatibility with earlier callers/tests).
const DomainSeparator = policy.ApprovalHashDomainSeparator

// Binding is the complete set of fields bound into an M6/M7 approval hash.
// Kind defaults to tool_invocation when empty.
type Binding struct {
	Kind            string
	EngagementID    string
	ToolName        string
	ValidatedArgs   json.RawMessage
	EffectivePolicy toolcatalog.EffectivePolicy
	ImageRef        string
	ImageDigest     string
	NetworkMode     string
	L3PolicyJSON    json.RawMessage
	CredentialScope string
	AccountScope    string
	ActionRefs      []string
	ServiceRefs     []string
	Extra           map[string]string
}

// CanonicalFields converts b into the policy.ApprovalHashFields payload hashed
// by Compute. Raw JSON inputs are canonicalized so whitespace/key order do not
// affect the digest, and nil/empty collections encode deterministically.
func CanonicalFields(b Binding) (policy.ApprovalHashFields, error) {
	kind := b.Kind
	if kind == "" {
		kind = string(domain.ApprovalKindToolInvocation)
	}
	validatedArgs, err := canonicalRawJSON(b.ValidatedArgs)
	if err != nil {
		return policy.ApprovalHashFields{}, fmt.Errorf("approvalhash: validated args: %w", err)
	}
	validatedArgsJSON, err := canonicalJSON(validatedArgs)
	if err != nil {
		return policy.ApprovalHashFields{}, fmt.Errorf("approvalhash: validated args canonical encode: %w", err)
	}
	l3Policy, err := canonicalRawJSON(b.L3PolicyJSON)
	if err != nil {
		return policy.ApprovalHashFields{}, fmt.Errorf("approvalhash: l3 policy: %w", err)
	}
	l3PolicyJSON, err := canonicalJSON(l3Policy)
	if err != nil {
		return policy.ApprovalHashFields{}, fmt.Errorf("approvalhash: l3 policy canonical encode: %w", err)
	}
	effectivePolicy := map[string]any{
		"approval_class":    b.EffectivePolicy.ApprovalClass,
		"action_key":        b.EffectivePolicy.ActionKey,
		"risk":              b.EffectivePolicy.Risk,
		"class":             b.EffectivePolicy.Class,
		"lab_profile":       b.EffectivePolicy.LabProfile,
		"lab_only":          b.EffectivePolicy.LabOnly,
		"network_mode":      b.EffectivePolicy.NetworkMode,
		"requires_approval": b.EffectivePolicy.RequiresApproval,
	}
	effectivePolicyJSON, err := canonicalJSON(effectivePolicy)
	if err != nil {
		return policy.ApprovalHashFields{}, fmt.Errorf("approvalhash: effective policy canonical encode: %w", err)
	}
	serviceActionRefsJSON, err := canonicalJSON(map[string]any{
		"action_refs":  canonicalStrings(b.ActionRefs),
		"service_refs": canonicalStrings(b.ServiceRefs),
	})
	if err != nil {
		return policy.ApprovalHashFields{}, fmt.Errorf("approvalhash: refs canonical encode: %w", err)
	}
	credentialScopeJSON, err := canonicalJSON(b.CredentialScope)
	if err != nil {
		return policy.ApprovalHashFields{}, fmt.Errorf("approvalhash: credential scope canonical encode: %w", err)
	}
	return policy.ApprovalHashFields{
		Kind:                  kind,
		EngagementID:          b.EngagementID,
		ActionClass:           b.EffectivePolicy.ApprovalClass,
		Risk:                  b.EffectivePolicy.Risk,
		EffectivePolicyJSON:   string(effectivePolicyJSON),
		ValidatedArgsJSON:     string(validatedArgsJSON),
		ImageDigest:           b.ImageDigest,
		NetworkMode:           b.NetworkMode,
		L3PolicyJSON:          string(l3PolicyJSON),
		CredentialScopeJSON:   string(credentialScopeJSON),
		ServiceActionRefsJSON: string(serviceActionRefsJSON),
		Extra: map[string]any{
			"tool_name":     b.ToolName,
			"image_ref":     b.ImageRef,
			"account_scope": b.AccountScope,
			"extra":         canonicalStringMap(b.Extra),
		},
	}, nil
}

// Compute returns the shared canonical approval hash for b:
// policy.CanonicalApprovalHash(kind, CanonicalFields(b)).
func Compute(b Binding) (string, error) {
	fields, err := CanonicalFields(b)
	if err != nil {
		return "", err
	}
	hash, err := policy.CanonicalApprovalHash(fields.Kind, fields)
	if err != nil {
		return "", fmt.Errorf("approvalhash: %w", err)
	}
	return hash, nil
}

func canonicalRawJSON(raw json.RawMessage) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return nil, err
	}
	if value == nil {
		return map[string]any{}, nil
	}
	return value, nil
}

func canonicalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func canonicalStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func canonicalStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

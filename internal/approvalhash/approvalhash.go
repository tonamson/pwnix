// Package approvalhash computes the canonical, domain-separated approval hash
// binding an invocation's engagement, tool, validated args, effective policy,
// image identity, network/L3 policy, and credential/account/action/service
// scopes.
package approvalhash

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"rtresearch/internal/toolcatalog"
)

// DomainSeparator prefixes the canonical JSON bytes before hashing.
const DomainSeparator = "rtresearch.approval.v1\x00"

// Binding is the complete set of fields bound into an approval hash.
type Binding struct {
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

// Compute returns hex SHA-256 over DomainSeparator + canonical JSON of b:
// sorted object keys, no HTML escaping, no insignificant whitespace, and
// deterministic canonicalization of nil/empty fields.
func Compute(b Binding) (string, error) {
	validatedArgs, err := canonicalRawJSON(b.ValidatedArgs)
	if err != nil {
		return "", fmt.Errorf("approvalhash: validated args: %w", err)
	}
	l3Policy, err := canonicalRawJSON(b.L3PolicyJSON)
	if err != nil {
		return "", fmt.Errorf("approvalhash: l3 policy: %w", err)
	}
	payload := map[string]any{
		"engagement_id":  b.EngagementID,
		"tool_name":      b.ToolName,
		"validated_args": validatedArgs,
		"effective_policy": map[string]any{
			"approval_class":    b.EffectivePolicy.ApprovalClass,
			"action_key":        b.EffectivePolicy.ActionKey,
			"risk":              b.EffectivePolicy.Risk,
			"class":             b.EffectivePolicy.Class,
			"lab_profile":       b.EffectivePolicy.LabProfile,
			"lab_only":          b.EffectivePolicy.LabOnly,
			"network_mode":      b.EffectivePolicy.NetworkMode,
			"requires_approval": b.EffectivePolicy.RequiresApproval,
		},
		"image_ref":        b.ImageRef,
		"image_digest":     b.ImageDigest,
		"network_mode":     b.NetworkMode,
		"l3_policy":        l3Policy,
		"credential_scope": b.CredentialScope,
		"account_scope":    b.AccountScope,
		"action_refs":      canonicalStrings(b.ActionRefs),
		"service_refs":     canonicalStrings(b.ServiceRefs),
		"extra":            canonicalStringMap(b.Extra),
	}
	canonical, err := canonicalJSON(payload)
	if err != nil {
		return "", fmt.Errorf("approvalhash: canonical encode: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(DomainSeparator))
	_, _ = h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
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

package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"rtresearch/internal/policy"
)

// InvocationHashDomainSeparator prefixes every U2 invocation approval hash
// preimage: "rt-approval-v2\x00" + kind + "\x00" + canonical JSON(payload).
const InvocationHashDomainSeparator = "rt-approval-v2\x00"

// InvocationPayload is the canonical U2 invocation approval binding shared by
// sandboxed tools and control-plane internal tools. Raw JSON inputs are
// canonicalized by ComputeInvocationHash so formatting/key order never affect
// the digest. Secrets are never placed in this payload: credential references
// carry only IDs plus non-secret metadata (kind/status/updated_at).
type InvocationPayload struct {
	EngagementID         string         `json:"engagement_id"`
	ToolName             string         `json:"tool_name"`
	ResolvedActionPolicy any            `json:"resolved_action_policy"`
	ValidatedArgs        any            `json:"validated_args"`
	ImageRef             string         `json:"image_ref"`
	ImageDigest          string         `json:"image_digest"`
	NetworkMode          string         `json:"network_mode"`
	L3Policy             any            `json:"l3_policy"`
	CredentialScope      any            `json:"credential_scope"`
	AccountScope         string         `json:"account_scope"`
	ServiceActionRefs    any            `json:"service_action_refs"`
	Extra                map[string]any `json:"extra"`
}

// DecodeInvocationJSON decodes raw JSON into a deterministic canonical value
// suitable for InvocationPayload fields. Empty raw JSON becomes an empty
// object. Numbers are preserved as json.Number so canonical encoding does not
// lose integer precision.
func DecodeInvocationJSON(raw json.RawMessage) (any, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return nil, err
	}
	if value == nil {
		return map[string]any{}, nil
	}
	return value, nil
}

// ComputeInvocationHash returns the lowercase hex SHA-256 of
// InvocationHashDomainSeparator + kind + "\x00" + canonical JSON(payload).
// Canonicalization is delegated to the shared U1 policy canonical JSON
// implementation (deterministic sorted keys, no HTML escaping) so there is no
// second canonicalization implementation. Invalid kinds and nil/unmarshalable
// payloads fail closed.
func ComputeInvocationHash(kind string, payload any) (string, error) {
	if strings.TrimSpace(kind) == "" {
		return "", errors.New("approval invocation hash: kind is required")
	}
	if kind != strings.TrimSpace(kind) {
		return "", errors.New("approval invocation hash: kind must not have surrounding whitespace")
	}
	if strings.ContainsRune(kind, '\x00') {
		return "", errors.New("approval invocation hash: kind must not contain NUL")
	}
	if payload == nil {
		return "", errors.New("approval invocation hash: payload is required")
	}
	v := reflect.ValueOf(payload)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return "", errors.New("approval invocation hash: payload is nil")
		}
	}
	canonical, err := policy.CanonicalApprovalJSON(payload)
	if err != nil {
		return "", fmt.Errorf("approval invocation hash: canonical JSON: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(InvocationHashDomainSeparator))
	_, _ = h.Write([]byte(kind))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

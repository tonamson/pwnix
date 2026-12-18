package policy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/policy"
)

func baseApprovalHashFields(extraReverse bool) policy.ApprovalHashFields {
	extra := map[string]any{}
	if extraReverse {
		extra["nested"] = map[string]any{"y": true, "x": "v"}
		extra["a"] = "b"
		extra["z"] = 1
	} else {
		extra["z"] = 1
		extra["a"] = "b"
		extra["nested"] = map[string]any{"x": "v", "y": true}
	}
	return policy.ApprovalHashFields{
		Kind:                  "tool_invocation",
		EngagementID:          "eng-1",
		ActionClass:           "recon",
		Risk:                  "high",
		EffectivePolicyJSON:   `{"risk":"high","requires_approval":true}`,
		ValidatedArgsJSON:     `{"action":"scan","targets":["10.0.0.5"]}`,
		ImageDigest:           "sha256:abc",
		NetworkMode:           "gateway",
		L3PolicyJSON:          `{"version":1,"engagements":{"eng-1":{"cidr":"172.30.1.0/24"}}}`,
		CredentialScopeJSON:   `{"credential_ref":"cred-1"}`,
		ServiceActionRefsJSON: `["svc-1"]`,
		Extra:                 extra,
	}
}

func TestCanonicalApprovalHashDeterministicAndDomainSeparated(t *testing.T) {
	fields := baseApprovalHashFields(false)
	base, err := policy.CanonicalApprovalHash("tool_invocation", fields)
	require.NoError(t, err)
	require.Len(t, base, 64)
	_, err = hex.DecodeString(base)
	require.NoError(t, err)

	// Same fields / map insertion order independent.
	reorderedMaps := baseApprovalHashFields(true)
	again, err := policy.CanonicalApprovalHash("tool_invocation", reorderedMaps)
	require.NoError(t, err)
	require.Equal(t, base, again)

	// Generic map payloads with different insertion orders canonicalize.
	mapA := map[string]any{
		"b": map[string]any{"y": 2, "x": 1},
		"a": []any{"x", "y"},
	}
	mapB := map[string]any{
		"a": []any{"x", "y"},
		"b": map[string]any{"x": 1, "y": 2},
	}
	hMapA, err := policy.CanonicalApprovalHash("session_action", mapA)
	require.NoError(t, err)
	hMapB, err := policy.CanonicalApprovalHash("session_action", mapB)
	require.NoError(t, err)
	require.Equal(t, hMapA, hMapB)

	// Exact formula check: "rt-approval-v1\x00" + kind + "\x00" + canonical JSON.
	sum := sha256.Sum256([]byte("rt-approval-v1\x00tool_invocation\x00" + `{"a":1,"b":2}`))
	expected, err := policy.CanonicalApprovalHash("tool_invocation", map[string]any{"b": 2, "a": 1})
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(sum[:]), expected)

	// Raw JSON payloads are canonicalized by key order/whitespace as well.
	rawA, err := policy.CanonicalApprovalHash("session_action", json.RawMessage(`{ "b": {"y":2, "x":1}, "a": ["x","y"] }`))
	require.NoError(t, err)
	rawB, err := policy.CanonicalApprovalHash("session_action", json.RawMessage(`{"a":["x","y"],"b":{"x":1,"y":2}}`))
	require.NoError(t, err)
	require.Equal(t, hMapA, rawA)
	require.Equal(t, hMapA, rawB)

	// Kind/domain separation: same payload, different kind -> different hash.
	otherKind, err := policy.CanonicalApprovalHash("session_action", fields)
	require.NoError(t, err)
	require.NotEqual(t, base, otherKind)
	// Payload Kind field changes the hash too (field binding).
	fieldKindChanged := baseApprovalHashFields(false)
	fieldKindChanged.Kind = "session_action"
	hFieldKind, err := policy.CanonicalApprovalHash("tool_invocation", fieldKindChanged)
	require.NoError(t, err)
	require.NotEqual(t, base, hFieldKind)
	// No ambiguous concatenation across kind/payload boundaries.
	hAB1, err := policy.CanonicalApprovalHash("ab", map[string]any{"c": "d"})
	require.NoError(t, err)
	hAB2, err := policy.CanonicalApprovalHash("a", map[string]any{"bc": "d"})
	require.NoError(t, err)
	require.NotEqual(t, hAB1, hAB2)

	// Tampered args/policy/fields all change the hash.
	mutators := map[string]func(*policy.ApprovalHashFields){
		"kind":                     func(f *policy.ApprovalHashFields) { f.Kind = "session_action" },
		"engagement_id":            func(f *policy.ApprovalHashFields) { f.EngagementID = "eng-2" },
		"action_class":             func(f *policy.ApprovalHashFields) { f.ActionClass = "credential_dump" },
		"risk":                     func(f *policy.ApprovalHashFields) { f.Risk = "critical" },
		"effective_policy_json":    func(f *policy.ApprovalHashFields) { f.EffectivePolicyJSON = `{"risk":"low"}` },
		"validated_args_json":      func(f *policy.ApprovalHashFields) { f.ValidatedArgsJSON = `{"action":"scan","targets":["10.0.0.6"]}` },
		"image_digest":             func(f *policy.ApprovalHashFields) { f.ImageDigest = "sha256:def" },
		"network_mode":             func(f *policy.ApprovalHashFields) { f.NetworkMode = "proxy" },
		"l3_policy_json":           func(f *policy.ApprovalHashFields) { f.L3PolicyJSON = `{"version":2}` },
		"credential_scope_json":    func(f *policy.ApprovalHashFields) { f.CredentialScopeJSON = `{"credential_ref":"cred-2"}` },
		"service_action_refs_json": func(f *policy.ApprovalHashFields) { f.ServiceActionRefsJSON = `["svc-2"]` },
		"extra_value":              func(f *policy.ApprovalHashFields) { f.Extra["a"] = "c" },
		"extra_key":                func(f *policy.ApprovalHashFields) { f.Extra["other"] = "b" },
		"extra_nested":             func(f *policy.ApprovalHashFields) { f.Extra["nested"] = map[string]any{"x": "changed", "y": true} },
	}
	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			f := baseApprovalHashFields(false)
			mutate(&f)
			h, err := policy.CanonicalApprovalHash("tool_invocation", f)
			require.NoError(t, err)
			require.NotEqual(t, base, h)
		})
	}

	// Invalid/missing kinds and payloads are rejected.
	for _, kind := range []string{"", "   ", " tool_invocation", "tool_invocation ", "tool\x00invocation"} {
		_, err := policy.CanonicalApprovalHash(kind, fields)
		require.Error(t, err, "%q", kind)
	}
	_, err = policy.CanonicalApprovalHash("tool_invocation", nil)
	require.Error(t, err)
	var nilMap map[string]any
	_, err = policy.CanonicalApprovalHash("tool_invocation", nilMap)
	require.Error(t, err)
	var nilFields *policy.ApprovalHashFields
	_, err = policy.CanonicalApprovalHash("tool_invocation", nilFields)
	require.Error(t, err)
	_, err = policy.CanonicalApprovalHash("tool_invocation", func() {})
	require.Error(t, err)
	_, err = policy.CanonicalApprovalHash("tool_invocation", json.RawMessage(`{`))
	require.Error(t, err)
	_, err = policy.CanonicalApprovalHash("tool_invocation", json.RawMessage(`{"a":1} trailing`))
	require.Error(t, err)
	badExtra := baseApprovalHashFields(false)
	badExtra.Extra["bad"] = make(chan int)
	_, err = policy.CanonicalApprovalHash("tool_invocation", badExtra)
	require.Error(t, err)
}

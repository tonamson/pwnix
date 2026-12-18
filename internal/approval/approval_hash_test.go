package approval_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/approval"
	"rtresearch/internal/policy"
)

func TestComputeInvocationHashDeterministicDomainSeparatedAndCanonical(t *testing.T) {
	payload := map[string]any{
		"b": map[string]any{"y": 2, "x": 1},
		"a": []any{"<tag>", "x"},
	}
	h1, err := approval.ComputeInvocationHash("tool_invocation", payload)
	require.NoError(t, err)
	require.Len(t, h1, 64)
	_, err = hex.DecodeString(h1)
	require.NoError(t, err)

	// Map key insertion order and JSON whitespace do not affect the hash.
	reordered := map[string]any{
		"a": []any{"<tag>", "x"},
		"b": map[string]any{"x": 1, "y": 2},
	}
	h2, err := approval.ComputeInvocationHash("tool_invocation", reordered)
	require.NoError(t, err)
	require.Equal(t, h1, h2)

	rawA, err := approval.ComputeInvocationHash("tool_invocation", json.RawMessage(`{"b":{"y":2,"x":1},"a":["<tag>","x"]}`))
	require.NoError(t, err)
	require.Equal(t, h1, rawA)

	// Exact v2 preimage: "rt-approval-v2\x00" + kind + "\x00" + canonical JSON
	// with no HTML escaping.
	sum := sha256.Sum256([]byte("rt-approval-v2\x00tool_invocation\x00" + `{"a":["<tag>","x"],"b":{"x":1,"y":2}}`))
	require.Equal(t, hex.EncodeToString(sum[:]), h1)

	// Kind and domain separation: same payload, different kind or U1 v1
	// canonical hash must differ.
	otherKind, err := approval.ComputeInvocationHash("session_action", payload)
	require.NoError(t, err)
	require.NotEqual(t, h1, otherKind)
	v1, err := policy.CanonicalApprovalHash("tool_invocation", payload)
	require.NoError(t, err)
	require.NotEqual(t, h1, v1)

	// Field changes invalidate the hash.
	changed := map[string]any{
		"a": []any{"<tag>", "y"},
		"b": map[string]any{"x": 1, "y": 2},
	}
	h3, err := approval.ComputeInvocationHash("tool_invocation", changed)
	require.NoError(t, err)
	require.NotEqual(t, h1, h3)

	// Invalid kinds/payloads fail closed.
	for _, kind := range []string{"", "   ", " tool_invocation", "tool_invocation ", "tool\x00bad"} {
		_, err := approval.ComputeInvocationHash(kind, payload)
		require.Error(t, err, "%q", kind)
	}
	_, err = approval.ComputeInvocationHash("tool_invocation", nil)
	require.Error(t, err)
	var nilMap map[string]any
	_, err = approval.ComputeInvocationHash("tool_invocation", nilMap)
	require.Error(t, err)
	_, err = approval.ComputeInvocationHash("tool_invocation", func() {})
	require.Error(t, err)
	_, err = approval.ComputeInvocationHash("tool_invocation", json.RawMessage(`{`))
	require.Error(t, err)
}

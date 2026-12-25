package assignedtarget_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
)

func testHex(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed
	}
	return hex64(raw)
}

func hex64(raw []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(raw)*2)
	for _, b := range raw {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}
	return string(out)
}

func TestM9AssignedTargetContract(t *testing.T) {
	// Empty policy returns no targets.
	targets, err := assignedtarget.ParseTargetsPolicy("")
	require.NoError(t, err)
	require.Empty(t, targets)

	// Invalid/unknown-field JSON fails closed.
	for _, raw := range []string{
		`{not json`,
		`{"targets":[]}`,
		`[]`,
		`[{"id":"t1","kind":"sandbox","authorization_ref":"a","endpoints":[],"extra":1}]`,
	} {
		_, err := assignedtarget.ParseTargetsPolicy(raw)
		require.Error(t, err, raw)
	}

	// Duplicate target IDs rejected.
	ep := `{"ref":"ep-1","host":"172.31.240.10","port":443,"protocol":"https","fingerprint_kind":"tls_cert_sha256","expected_fingerprint":"` + testHex(0x12) + `"}`
	dup := `[{"id":"t1","kind":"sandbox","authorization_ref":"a","endpoints":[` + ep + `]},{"id":"t1","kind":"honeypot","authorization_ref":"b","endpoints":[` + ep + `]}]`
	_, err = assignedtarget.ParseTargetsPolicy(dup)
	require.Error(t, err)

	// Valid policy parses.
	valid := `[{"id":"t1","kind":"sandbox","authorization_ref":"a","endpoints":[` + ep + `]}]`
	targets, err = assignedtarget.ParseTargetsPolicy(valid)
	require.NoError(t, err)
	require.Len(t, targets, 1)
	require.Equal(t, "t1", targets[0].ID)

	// Sentinel identity: assignedtarget mismatch is the shared domain sentinel.
	require.ErrorIs(t, assignedtarget.ErrTargetIdentityMismatch, domain.ErrTargetIdentityMismatch)
}

package anon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExemptionRegistryAndCap(t *testing.T) {
	r := NewExemptionRegistry()
	require.NoError(t, r.Add("flag-1", "flag{secret-raw-value}"))
	require.NoError(t, r.Add("flag-2", "PEMRAWKEYMATERIAL"))
	require.Error(t, r.Add("", "x"))
	require.Error(t, r.Add("bad id", "x"))
	require.Error(t, r.Add("flag-3", ""))

	base := func(s string) string {
		s = strings.ReplaceAll(s, "tor-bridge-secret", "[REDACTED]")
		s = strings.ReplaceAll(s, "flag{secret-raw-value}", "[SHOULD-NOT-REDACT]")
		return s
	}
	in := "bridge=tor-bridge-secret key=flag{secret-raw-value} pem=PEMRAWKEYMATERIAL"
	out := r.RedactExcept(in, base)
	require.Contains(t, out, "flag{secret-raw-value}")
	require.Contains(t, out, "PEMRAWKEYMATERIAL")
	require.NotContains(t, out, "tor-bridge-secret")
	require.Contains(t, out, "[REDACTED]")

	require.Equal(t, in, r.RedactExcept(in, nil))

	// JSON output remains valid JSON and keeps flag after cap.
	payload, _ := json.Marshal(map[string]any{"key": "flag{secret-raw-value}", "pad": strings.Repeat("a", 500)})
	capped := RedactAndCapExempt(string(payload), 128, r, base)
	require.True(t, json.Valid([]byte(capped)))
	require.Contains(t, capped, "flag{secret-raw-value}")
	require.LessOrEqual(t, len(capped), 128)

	// Plain output cap.
	plain := RedactAndCapExempt("flag{secret-raw-value} "+strings.Repeat("z", 100), 40, r, base)
	require.Contains(t, plain, "flag{secret-raw-value}")
	require.LessOrEqual(t, len(plain), 40)

	// Nil exempt + base applies.
	require.Equal(t, "[REDACTED]", RedactAndCapExempt("tor-bridge-secret", 0, nil, base))
	require.Equal(t, "unchanged", RedactAndCapExempt("unchanged", 0, nil, nil))
}

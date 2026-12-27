package partnerwiring_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM11GuidesContract(t *testing.T) {
	for _, rel := range []string{"docs/guides/anonymized-egress.md", "docs/guides/partner-sandbox-operations.md"} {
		data, err := os.ReadFile(strings.TrimPrefix(rel, "../../"))
		if err != nil {
			// package runs from repo root? handle module path
			data, err = os.ReadFile("../../" + rel)
		}
		require.NoError(t, err, rel)
		text := string(data)
		require.NotEmpty(t, strings.TrimSpace(text))
		require.Contains(t, strings.ToLower(text), "partner")
	}
	egress, err := os.ReadFile("../../docs/guides/anonymized-egress.md")
	require.NoError(t, err)
	for _, marker := range []string{"Tor-only", "tor_profile_required", "tor_unavailable", "/settings/anonymity", "127.0.0.1", "anonymity"} {
		require.Contains(t, string(egress), marker)
	}
	ops, err := os.ReadFile("../../docs/guides/partner-sandbox-operations.md")
	require.NoError(t, err)
	for _, marker := range []string{"partner_operation_start", "protocol_banner_sha256", "retention_days", "anonymity"} {
		require.Contains(t, string(ops), marker)
	}
}

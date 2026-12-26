package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/anon"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func TestFinalizeToolResultFlagExemption(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts")}
	reg := anon.NewExemptionRegistry()
	require.NoError(t, reg.Add("flag-1", "flag{KEEP-ME}"))
	eng := &Engine{
		Store: st, Artifacts: arts, FlagExemption: reg,
		BaseRedactor: func(s string) string {
			s = strings.ReplaceAll(s, "tor-bridge-secret", "[REDACTED-TOR]")
			return s
		},
	}
	outcome := agents.ToolCallOutcome{
		Output: `{"flag":"flag{KEEP-ME}","bridge":"tor-bridge-secret"}`,
	}
	require.NoError(t, eng.finalizeToolResultProtocol(ctx, "", "partner_evidence_manifest", &outcome))
	require.Contains(t, outcome.Output, "flag{KEEP-ME}")
	require.NotContains(t, outcome.Output, "tor-bridge-secret")
	require.Contains(t, outcome.Output, "[REDACTED-TOR]")
	_ = domain.ArtifactTrusted
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func seedCLIEnv(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", dir)
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-cli", Name: "M10 CLI", Client: "Assigned", ContractRef: "C-CLI", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAssignedPlatformTarget(ctx, domain.AssignedPlatformTarget{
		ID: "tgt-id", EngagementID: "eng-cli", Platform: "identity", TargetMode: domain.TargetModeAssignedSandbox,
		ProviderKind: "entra", TenantID: "tenant-1", Endpoint: "https://login.assigned.example",
		AllowedHosts: []string{"login.assigned.example"}, CredentialRef: "cred-1",
		Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned",
	}))
	fixture, err := filepath.Abs(filepath.Join("..", "..", "internal", "platformeval", "testdata", "identity_expected.json"))
	require.NoError(t, err)
	return dir, fixture
}

func TestPlatformEvalCLI(t *testing.T) {
	dir, fixture := seedCLIEnv(t)
	outPath := filepath.Join(dir, "result.json")
	var stdout bytes.Buffer
	err := run([]string{
		"--engagement", "eng-cli", "--platform", "identity", "--mode", "fixture",
		"--fixture", fixture, "--output", outPath,
	}, &stdout)
	require.NoError(t, err)
	require.Empty(t, stdout.String())
	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	var res map[string]any
	require.NoError(t, json.Unmarshal(raw, &res))
	require.Equal(t, "pass", res["status"])
	require.Equal(t, outPath, res["report_path"])
	require.NotContains(t, string(raw), "cred-secret")

	// stdout mode + validation failures.
	stdout.Reset()
	err = run([]string{"--engagement", "eng-cli", "--platform", "identity", "--mode", "fixture", "--fixture", fixture}, &stdout)
	require.NoError(t, err)
	require.Contains(t, stdout.String(), `"status": "pass"`)
	require.Error(t, run([]string{"--platform", "identity", "--mode", "fixture"}, &stdout))
	require.Error(t, run([]string{"--engagement", "eng-cli", "--platform", "ics", "--mode", "fixture"}, &stdout))
	require.Error(t, run([]string{"--engagement", "eng-cli", "--platform", "identity", "--mode", "bogus"}, &stdout))
}

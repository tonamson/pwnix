package toolexec

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

type fakeIdentityTargets struct {
	target *domain.AssignedPlatformTarget
	err    error
}

func (f fakeIdentityTargets) RequireActive(context.Context, string, string) (*domain.AssignedPlatformTarget, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.target, nil
}

func identityManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	m, ok := toolcatalog.Get("identity_action")
	require.True(t, ok)
	return m
}

func validIdentityArgs(t *testing.T) []byte {
	t.Helper()
	return []byte(`{"action":"token_devicecode","target_mode":"assigned_sandbox","credential_ref":"cred-id"}`)
}

func TestIdentityInputPreparerValidation(t *testing.T) {
	ctx := context.Background()
	m := identityManifest(t)
	mode := domain.TargetModeAssignedSandbox
	target := &domain.AssignedPlatformTarget{
		ID: "id-tgt", EngagementID: "eng-1", Platform: "identity", TargetMode: mode,
		ProviderKind: "entra", TenantID: "tenant-1", Endpoint: "https://login.assigned.example",
		AllowedHosts: []string{"login.assigned.example"}, CredentialRef: "cred-id",
		Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned",
	}
	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	req := PrepareRequest{ToolName: "identity_action", Args: validIdentityArgs(t), Manifest: m, Engagement: eng}
	req.EngagementID = "eng-1"

	// Missing resolver / vault fail closed.
	_, err := PrepareToolInput(ctx, req)
	require.Error(t, err)

	req.Deps = InputPrepDeps{PlatformTargets: fakeIdentityTargets{target: target}}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err, "vault ownership check is required")

	// Resolver error propagates before approval.
	req.Deps.PlatformTargets = fakeIdentityTargets{err: errors.New("no active target")}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)

	// Tenant mismatch fails closed.
	req.Deps.PlatformTargets = fakeIdentityTargets{target: target}
	badTenant := []byte(`{"action":"token_devicecode","target_mode":"assigned_sandbox","credential_ref":"cred-id","tenant_id":"other"}`)
	req.Args = badTenant
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)
	require.Contains(t, err.Error(), "tenant_id")

	// Credential not matching target fails closed.
	badCred := []byte(`{"action":"token_devicecode","target_mode":"assigned_sandbox","credential_ref":"cred-other"}`)
	req.Args = badCred
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)
	require.Contains(t, err.Error(), "credential_ref")

	// Lab/production target mode rejected by preparer arg validation.
	req.Args = []byte(`{"action":"token_devicecode","target_mode":"lab","credential_ref":"cred-id"}`)
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)
}

func TestIdentityBuilderAndParser(t *testing.T) {
	m := identityManifest(t)
	argv, err := m.BuildArgs(validIdentityArgs(t))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/rt-identity", "--action", "token_devicecode", "--target-mode", "assigned_sandbox",
		"--credential-file", "/work/.rt/cred.json",
	}, argv)

	_, err = m.BuildArgs([]byte(`{"action":"bogus","target_mode":"assigned_sandbox","credential_ref":"cred-id"}`))
	require.Error(t, err)
	_, err = m.BuildArgs([]byte(`{"action":"token_devicecode","target_mode":"lab","credential_ref":"cred-id"}`))
	require.Error(t, err)

	out, ok := parseIdentityStdout([]byte(`{"action":"token_devicecode","status":"ok","credential_written":true,"token":"secret-token"}`), 1024)
	require.True(t, ok)
	require.Contains(t, out, `"action":"token_devicecode"`)
	require.NotContains(t, out, "secret-token", "unknown token field must be dropped")
	_, ok = parseIdentityStdout([]byte(`not-json`), 1024)
	require.False(t, ok)
	_, ok = parseIdentityStdout([]byte(`{"status":"ok"}`), 1024)
	require.False(t, ok)
}

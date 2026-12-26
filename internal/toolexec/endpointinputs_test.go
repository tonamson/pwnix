package toolexec

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

type fakeEndpointTargets struct {
	target *domain.AssignedPlatformTarget
	err    error
}

func (f fakeEndpointTargets) RequireActive(context.Context, string, string) (*domain.AssignedPlatformTarget, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.target, nil
}

func TestEndpointManifestArgsAndPreparer(t *testing.T) {
	m, ok := toolcatalog.Get("linux_enum")
	require.True(t, ok)
	argv, err := m.BuildArgs([]byte(`{"action":"system_info","credential_ref":"cred-ep"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/opt/rt-endpoint/run_endpoint.sh", "--action", "system_info", "--identity", "/work/creds/id_ed25519", "--known-hosts", "/work/input/known_hosts"}, argv)
	_, err = m.BuildArgs([]byte(`{"action":"evil","credential_ref":"cred-ep"}`))
	require.Error(t, err)
	_, err = m.BuildArgs([]byte(`{"action":"system_info","credential_ref":"cred-ep","target_host":"evil"}`))
	require.Error(t, err)

	pm, ok := toolcatalog.Get("pspy_capture")
	require.True(t, ok)
	argv, err = pm.BuildArgs([]byte(`{"credential_ref":"cred-ep","duration_s":10}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/opt/rt-endpoint/run_endpoint.sh", "--action", "pspy", "--identity", "/work/creds/id_ed25519", "--known-hosts", "/work/input/known_hosts", "--duration", "10"}, argv)
	_, err = pm.BuildArgs([]byte(`{"credential_ref":"cred-ep","duration_s":60}`))
	require.Error(t, err)

	lm, ok := toolcatalog.Get("lsof_enum")
	require.True(t, ok)
	argv, err = lm.BuildArgs([]byte(`{"credential_ref":"cred-ep"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/opt/rt-endpoint/run_endpoint.sh", "--action", "lsof", "--identity", "/work/creds/id_ed25519", "--known-hosts", "/work/input/known_hosts"}, argv)

	mm, ok := toolcatalog.Get("macos_static")
	require.True(t, ok)
	argv, err = mm.BuildArgs([]byte(`{"input_artifact_id":"art-1","action":"macho_info"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/opt/rt-mobile/bin/macos_static", "--action", "macho_info", "--input", "/work/input/artifact.bin"}, argv)
	require.Equal(t, "pwnix-android-tools:local", mm.Image)
	require.Equal(t, "offline", mm.NetworkMode)

	// Parser redacts bounded text.
	out, ok := parseEndpointStdout([]byte("user=root password=hunter2 token=abc"), 1024)
	require.True(t, ok)
	require.NotContains(t, out, "hunter2")
	_, ok = parseEndpointStdout([]byte(strings.Repeat("a", 2048)), 1024)
	require.False(t, ok)

	// Preparer fails closed without resolver/vault and rejects invalid target/credential.
	ctx := context.Background()
	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	target := &domain.AssignedPlatformTarget{
		ID: "ep-tgt", EngagementID: "eng-1", Platform: "endpoint", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "10.0.0.9:22", AllowedHosts: []string{"10.0.0.9"},
		HostKeyFingerprint: "SHA256:" + strings.Repeat("A", 43) + "=", CredentialRef: "cred-ep",
		Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned",
	}
	req := PrepareRequest{
		ToolName: "linux_enum", EngagementID: "eng-1", Engagement: eng, Manifest: m,
		Args: []byte(`{"action":"system_info","credential_ref":"cred-ep"}`),
	}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)
	req.Deps = InputPrepDeps{PlatformTargets: fakeEndpointTargets{err: errors.New("none")}}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)
	req.Deps.PlatformTargets = fakeEndpointTargets{target: target}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err, "vault required")
	req.Args = []byte(`{"action":"system_info","credential_ref":"other"}`)
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)
}

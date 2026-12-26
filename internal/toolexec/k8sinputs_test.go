package toolexec

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

type fakeK8sTargets struct {
	target *domain.AssignedPlatformTarget
	err    error
}

func (f fakeK8sTargets) RequireActive(context.Context, string, string) (*domain.AssignedPlatformTarget, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.target, nil
}

func TestK8sKubeconfigStageValidation(t *testing.T) {
	m, ok := toolcatalog.Get("kubectl_action")
	require.True(t, ok)
	argv, err := m.BuildArgs([]byte(`{"action":"get_pods","target_mode":"assigned_sandbox","credential_ref":"cred-k8s","namespace":"rt-assigned"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt-k8s/kubectl-wrapper", "--kubeconfig", "/work/creds/kubeconfig",
		"-n", "rt-assigned", "get", "pods", "-o", "json",
	}, argv)
	_, err = m.BuildArgs([]byte(`{"action":"port_forward","target_mode":"assigned_sandbox","credential_ref":"cred-k8s","namespace":"rt-assigned"}`))
	require.Error(t, err)
	_, err = m.BuildArgs([]byte(`{"action":"get_pods","target_mode":"lab","credential_ref":"cred-k8s","namespace":"rt-assigned"}`))
	require.Error(t, err)
	_, err = m.BuildArgs([]byte(`{"action":"exec_pod","target_mode":"assigned_sandbox","credential_ref":"cred-k8s","namespace":"rt-assigned","name":"p1","command":"sh -c evil"}`))
	require.Error(t, err)
	_, err = m.BuildArgs([]byte(`{"action":"apply_scenario","target_mode":"assigned_sandbox","credential_ref":"cred-k8s","namespace":"rt-assigned","scenario":"../x"}`))
	require.Error(t, err)

	// Parser drops secret/base64 fields.
	out, ok := parseKubectlStdout([]byte(`{"action":"get_secrets","status":"ok","count":1,"data":{"token":"U0VOVElORUw="},"credential_written":true}`), 1024)
	require.True(t, ok)
	require.Contains(t, out, `"action":"get_secrets"`)
	require.NotContains(t, out, "U0VOVElORUw=")
	_, ok = parseKubectlStdout([]byte(`{bad`), 1024)
	require.False(t, ok)

	// Preparer fail-closed paths.
	ctx := context.Background()
	mode := domain.TargetModeAssignedSandbox
	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	target := &domain.AssignedPlatformTarget{
		ID: "k8s-tgt", EngagementID: "eng-1", Platform: "kubernetes", TargetMode: mode,
		Endpoint: "https://k8s.assigned.example:6443", AllowedHosts: []string{"k8s.assigned.example"},
		ClusterFingerprint: "sha256:pinned", NamespaceAllowlist: []string{"rt-assigned"},
		CredentialRef: "cred-k8s", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned",
	}
	req := PrepareRequest{
		ToolName: "kubectl_action", EngagementID: "eng-1", Engagement: eng, Manifest: m,
		Args: []byte(`{"action":"get_pods","target_mode":"assigned_sandbox","credential_ref":"cred-k8s","namespace":"rt-assigned"}`),
	}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err, "missing resolver/vault fails closed")

	req.Deps = InputPrepDeps{PlatformTargets: fakeK8sTargets{err: errors.New("no active")}}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)

	req.Deps.PlatformTargets = fakeK8sTargets{target: target}
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err, "missing vault fails closed")

	req.Args = []byte(`{"action":"get_pods","target_mode":"assigned_sandbox","credential_ref":"cred-k8s","namespace":"default"}`)
	_, err = PrepareToolInput(ctx, req)
	require.Error(t, err)
	require.Contains(t, err.Error(), "namespace")
}

package toolcatalog

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestK8sScanManifestsAndBuilders(t *testing.T) {
	for _, name := range []string{"trivy_k8s_scan", "kube_bench_scan"} {
		m, ok := Get(name)
		require.True(t, ok, name)
		require.NoError(t, Validate(m), name)
		require.Equal(t, "kubernetes", m.Pack, name)
		require.Equal(t, "kubernetes_access", m.ApprovalClass, name)
		require.Equal(t, "proxy", m.NetworkMode, name)
		require.True(t, m.RequiresApproval, name)
		require.True(t, m.UsesCredentials, name)
		require.NotEmpty(t, m.AttackTechniqueIDs, name)
	}
	trivy, _ := Get("trivy_k8s_scan")
	argv, err := trivy.BuildArgs([]byte(`{"target_mode":"assigned_sandbox","credential_ref":"cred-k8s"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/trivy", "k8s", "--kubeconfig", "/work/creds/kubeconfig", "--report", "summary", "cluster"}, argv)
	_, err = trivy.BuildArgs([]byte(`{"target_mode":"lab","credential_ref":"cred-k8s"}`))
	require.Error(t, err)

	kb, _ := Get("kube_bench_scan")
	argv, err = kb.BuildArgs([]byte(`{"target_mode":"assigned_sandbox","credential_ref":"cred-k8s"}`))
	require.NoError(t, err)
	require.Contains(t, argv, "--job-manifest")
	require.Contains(t, argv, "/opt/rt-k8s/kube-bench-job.yaml")
	require.NotContains(t, argv, "port-forward")
}

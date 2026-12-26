package policy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func TestM10PolicyExtension(t *testing.T) {
	require.Equal(t, "identity", policy.PackIdentity)
	require.Equal(t, "kubernetes", policy.PackKubernetes)
	require.Equal(t, "endpoint", policy.PackEndpoint)
	require.Equal(t, "coverage", policy.PackCoverage)
	require.True(t, policy.ValidM10Pack(policy.PackIdentity))
	require.True(t, policy.ValidM10Pack(policy.PackKubernetes))
	for _, c := range []string{policy.ApprovalClassMobileStatic, policy.ApprovalClassMobileDynamic, policy.ApprovalClassIdentityCloud, policy.ApprovalClassKubernetesAccess, policy.ApprovalClassEndpointAccess} {
		require.True(t, policy.ValidApprovalClass(c), c)
	}
	require.False(t, policy.IsDangerousApprovalClass(policy.ApprovalClassMobileStatic))
	for _, c := range []string{policy.ApprovalClassMobileDynamic, policy.ApprovalClassIdentityCloud, policy.ApprovalClassKubernetesAccess, policy.ApprovalClassEndpointAccess} {
		require.True(t, policy.IsDangerousApprovalClass(c), c)
		require.Contains(t, domain.DefaultStepUpClasses(), c)
	}
}

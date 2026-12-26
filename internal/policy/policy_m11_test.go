package policy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
)

func TestM11PolicyExtension(t *testing.T) {
	require.Equal(t, "partner-ops", policy.PackPartnerOps)
	require.True(t, policy.ValidPack(policy.PackPartnerOps))
	for _, c := range []string{policy.ApprovalClassPartnerOperation, policy.ApprovalClassPartnerAction, policy.ApprovalClassAnonymity} {
		require.True(t, policy.ValidApprovalClass(c), c)
	}
	require.False(t, policy.IsDangerousApprovalClass(policy.ApprovalClassPartnerOperation))
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassPartnerAction))
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassAnonymity))
}

package initialaccess_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/initialaccess"
)

func TestSupplyChainSimulate(t *testing.T) {
	env := newIAEnv(t)
	req := initialaccess.SupplyChainRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
		TargetID: "tgt-1", RegistryServiceRef: "svc-reg",
		PackageRef: "pkg-1", VersionRef: "1.2.3", Action: "resolve",
	}
	_, err := env.svc.ExecuteSupplyChain(env.ctx, req)
	var step *initialaccess.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Empty(t, env.packages.calls)

	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	res, err := env.svc.ExecuteSupplyChain(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, "resolved", res.Status)
	require.False(t, res.CleanupVerified)
	require.Equal(t, []string{"resolve"}, env.packages.calls)

	// Download verifies cleanup; verify action also cleans up.
	dl := req
	dl.Action = "download"
	dl.ApprovalID, dl.ApprovalHash = "", ""
	_, err = env.svc.ExecuteSupplyChain(env.ctx, dl)
	require.ErrorAs(t, err, &step)
	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	dl.ApprovalID = step.ApprovalID
	dl.ApprovalHash = step.ApprovalHash
	resDl, err := env.svc.ExecuteSupplyChain(env.ctx, dl)
	require.NoError(t, err)
	require.Equal(t, "downloaded", resDl.Status)
	require.True(t, resDl.CleanupVerified)
	require.Equal(t, 1, env.packages.cleaned)

	// Unknown package/version and missing registry service deny before approval.
	badPkg := initialaccess.SupplyChainRequest{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-1",
		RegistryServiceRef: "svc-reg", PackageRef: "pkg-unknown", VersionRef: "1.2.3", Action: "resolve",
	}
	_, err = env.svc.ExecuteSupplyChain(env.ctx, badPkg)
	require.ErrorIs(t, err, initialaccess.ErrPackageInvalid)
	badVer := badPkg
	badVer.PackageRef = "pkg-1"
	badVer.VersionRef = "9.9.9"
	_, err = env.svc.ExecuteSupplyChain(env.ctx, badVer)
	require.ErrorIs(t, err, initialaccess.ErrPackageInvalid)
	missingReg := badPkg
	missingReg.PackageRef = "pkg-1"
	missingReg.RegistryServiceRef = "svc-missing"
	_, err = env.svc.ExecuteSupplyChain(env.ctx, missingReg)
	require.ErrorIs(t, err, initialaccess.ErrPackageRegistryUnavailable)

}

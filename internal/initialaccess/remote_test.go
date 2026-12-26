package initialaccess_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/initialaccess"
)

func TestRemoteAccessCheck(t *testing.T) {
	env := newIAEnv(t)
	env.remote.successAt = 2
	req := initialaccess.RemoteRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
		TargetID: "tgt-1", EndpointRef: "ep-ssh", Action: "ssh",
		UsernameListID: "users-small", PasswordListID: "passwords-small",
		MaxAttempts: 3, RatePerSecond: 1,
	}
	_, err := env.svc.ExecuteRemoteAccessCheck(env.ctx, req)
	var step *initialaccess.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, 0, env.remote.calls)

	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	res, err := env.svc.ExecuteRemoteAccessCheck(env.ctx, req)
	require.NoError(t, err)
	require.True(t, res.Success)
	require.Equal(t, 2, res.Attempts)
	require.Equal(t, "alice", res.Username)
	require.NotEmpty(t, res.ApprovalID)

	// Password was passed transiently in-process only; never in events.
	events, err := env.st.ListEvents(env.ctx, &env.runID, 0, 100)
	require.NoError(t, err)
	matched := false
	for _, ev := range events {
		if ev.Kind == "initial_access_remote_check" {
			matched = true
			require.NotContains(t, ev.PayloadJSON, "pw1")
			require.NotContains(t, ev.PayloadJSON, "pw2")
			require.Contains(t, ev.PayloadJSON, `"success":true`)
			require.Contains(t, ev.PayloadJSON, `"username":"alice"`)
		}
	}
	require.True(t, matched)

	// Approval is hash-bound to attempts: changing max_attempts requires a new approval.
	tampered := req
	tampered.MaxAttempts = 4
	_, err = env.svc.ExecuteRemoteAccessCheck(env.ctx, tampered)
	require.Error(t, err)

	// Stops at max attempts when nothing succeeds.
	env.remote.successAt = 0
	req2 := initialaccess.RemoteRequest{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-1",
		EndpointRef: "ep-ssh", Action: "ssh",
		UsernameListID: "users-small", PasswordListID: "passwords-small",
		MaxAttempts: 2, RatePerSecond: 1,
	}
	_, err = env.svc.ExecuteRemoteAccessCheck(env.ctx, req2)
	require.ErrorAs(t, err, &step)
	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req2.ApprovalID = step.ApprovalID
	req2.ApprovalHash = step.ApprovalHash
	res2, err := env.svc.ExecuteRemoteAccessCheck(env.ctx, req2)
	require.NoError(t, err)
	require.False(t, res2.Success)
	require.Equal(t, 2, res2.Attempts)

	// RDP client unavailable is a documented skip, no attempts.
	rdp := initialaccess.RemoteRequest{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-1",
		EndpointRef: "ep-ssh", Action: "rdp",
		UsernameListID: "users-small", PasswordListID: "passwords-small",
	}
	_, err = env.svc.ExecuteRemoteAccessCheck(env.ctx, rdp)
	require.ErrorIs(t, err, initialaccess.ErrRDPClientUnavailable)

	// Endpoint protocol mismatch denies.
	mismatch := initialaccess.RemoteRequest{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-1",
		EndpointRef: "ep-ssh", Action: "smb",
		UsernameListID: "users-small", PasswordListID: "passwords-small",
	}
	_, err = env.svc.ExecuteRemoteAccessCheck(env.ctx, mismatch)
	require.ErrorIs(t, err, initialaccess.ErrServiceInvalid)

	// Unknown target denies.
	unknown := initialaccess.RemoteRequest{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-unknown",
		EndpointRef: "ep-ssh", Action: "ssh",
		UsernameListID: "users-small", PasswordListID: "passwords-small",
	}
	_, err = env.svc.ExecuteRemoteAccessCheck(env.ctx, unknown)
	require.Error(t, err)
}

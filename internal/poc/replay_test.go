package poc

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// classifyRetestOutcome is the fail-closed core: only a genuine content mismatch
// on a reachable target is "fail"; anything ambiguous (exec/safety error, or a
// blocked/unreachable live HTTP response) is "unreachable"; a still-vulnerable
// match is "pass".
func TestClassifyRetestOutcomeFailClosed(t *testing.T) {
	cases := []struct {
		name   string
		mode   domain.POCRunMode
		result domain.POCRunResult
		status int
		want   domain.RetestOutcome
	}{
		{"still vulnerable -> pass", domain.POCRunModeInScopeTarget, domain.POCRunResultPass, 200, domain.RetestOutcomePass},
		{"genuine live mismatch -> fail", domain.POCRunModeInScopeTarget, domain.POCRunResultFail, 200, domain.RetestOutcomeFail},
		{"404 reachable mismatch -> fail", domain.POCRunModeInScopeTarget, domain.POCRunResultFail, 404, domain.RetestOutcomeFail},
		{"WAF 403 block -> unreachable", domain.POCRunModeInScopeTarget, domain.POCRunResultFail, 403, domain.RetestOutcomeUnreachable},
		{"auth wall 401 -> unreachable", domain.POCRunModeInScopeTarget, domain.POCRunResultFail, 401, domain.RetestOutcomeUnreachable},
		{"rate limit 429 -> unreachable", domain.POCRunModeInScopeTarget, domain.POCRunResultFail, 429, domain.RetestOutcomeUnreachable},
		{"gateway 502 -> unreachable", domain.POCRunModeInScopeTarget, domain.POCRunResultFail, 502, domain.RetestOutcomeUnreachable},
		{"no response 0 -> unreachable", domain.POCRunModeInScopeTarget, domain.POCRunResultFail, 0, domain.RetestOutcomeUnreachable},
		{"exec/safety error -> unreachable", domain.POCRunModeInScopeTarget, domain.POCRunResultError, 200, domain.RetestOutcomeUnreachable},
		// Offline lab replica has no HTTP status; status 0 is normal, a mismatch is a genuine fail.
		{"lab mismatch status0 -> fail", domain.POCRunModeLabReplica, domain.POCRunResultFail, 0, domain.RetestOutcomeFail},
		{"lab error -> unreachable", domain.POCRunModeLabReplica, domain.POCRunResultError, 0, domain.RetestOutcomeUnreachable},
	}
	for _, c := range cases {
		require.Equal(t, c.want, classifyRetestOutcome(c.mode, c.result, c.status), c.name)
	}
}

// replayRetest runs a retest-flagged (or not) lab_replica replay with the given
// executor result/err and returns the finding's recorded retest outcomes.
func (sf *serviceFixture) replayRetest(t *testing.T, retest bool, res SandboxResult, execErr error, rrid string) []domain.FindingRetestOutcome {
	t.Helper()
	_, row, _ := sf.approveAndPackage(t)
	sf.exec.result = res
	sf.exec.err = execErr
	appr, err := sf.svc.RequestReplayApproval(sf.ctx, ReplayApprovalRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3"})
	require.NoError(t, err)
	_, err = sf.appr.Decide(sf.ctx, appr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	_, _ = sf.svc.Replay(sf.ctx, ReplayRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: appr.ID, ApprovalHash: appr.InvocationHash, ReplayRequestID: rrid, Retest: retest})
	outcomes, err := sf.st.ListFindingRetestOutcomesByFinding(sf.ctx, sf.fnd.ID)
	require.NoError(t, err)
	return outcomes
}

func okResult(stdout string) SandboxResult {
	return SandboxResult{ExitCode: 0, Stdout: []byte(stdout), ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true}
}

func TestRetestReplayWritesOneOutcomeRowPerResult(t *testing.T) {
	// Still vulnerable -> pass row.
	pass := newServiceFixture(t, "print('PWNED')", "python3").replayRetest(t, true, okResult("PWNED"), nil, "rr-pass")
	require.Len(t, pass, 1)
	require.Equal(t, domain.RetestOutcomePass, pass[0].Outcome)

	// Genuine content mismatch (marker gone, reachable) -> fail row.
	fail := newServiceFixture(t, "print('PWNED')", "python3").replayRetest(t, true, okResult("not vulnerable anymore"), nil, "rr-fail")
	require.Len(t, fail, 1)
	require.Equal(t, domain.RetestOutcomeFail, fail[0].Outcome)

	// Transport/exec error -> unreachable row (fail-closed, never fail).
	unreach := newServiceFixture(t, "print('PWNED')", "python3").replayRetest(t, true, SandboxResult{}, errors.New("dial tcp: connection refused"), "rr-unreach")
	require.Len(t, unreach, 1)
	require.Equal(t, domain.RetestOutcomeUnreachable, unreach[0].Outcome)
}

func TestNonRetestReplayWritesNoOutcomeRow(t *testing.T) {
	// A normal initial verification that FAILS must not self-downgrade: no row.
	outcomes := newServiceFixture(t, "print('PWNED')", "python3").replayRetest(t, false, okResult("not vulnerable anymore"), nil, "rr-nonretest")
	require.Empty(t, outcomes)
}

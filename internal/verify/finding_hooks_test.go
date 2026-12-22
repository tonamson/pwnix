package verify_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/verify"
)

func TestNotifyFindingJobVerifyHooksInvokeBestEffortAndNilNoOp(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "hooks")
	clock := time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}

	// Nil callback is a no-op on create and verify paths.
	nilFinding, err := svc.CreateFinding(ctx, domain.Finding{
		EngagementID: engID, RunID: "run-1", NodeID: "node-1",
		Title: "Nil hook finding", Severity: domain.SeverityLow,
		Status: domain.FindingStatusCandidate,
	})
	require.NoError(t, err)
	nilPOC, err := svc.SubmitPOC(ctx, domain.POC{
		FindingID: nilFinding.ID, Title: "Nil hook poc", Language: domain.POCLanguageBash,
		ScriptArtifactID: "script-nil", Entrypoint: "poc.sh", ExpectedCheckJSON: `{"kind":"status","value":"0"}`,
	})
	require.NoError(t, err)
	runPass(t, svc, nilPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-1")
	nilVerified, err := st.GetFinding(ctx, nilFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, nilVerified.Status)

	type hookCall struct {
		eventKind       string
		findingID       string
		engagementID    string
		severity        domain.Severity
		status          domain.FindingStatus
		persistedStatus domain.FindingStatus
		lookupErr       error
	}
	var mu sync.Mutex
	var calls []hookCall
	svc.OnFindingEvent = func(ctx context.Context, finding domain.Finding, eventKind string) {
		stored, lookupErr := st.GetFinding(ctx, finding.ID)
		call := hookCall{
			eventKind: eventKind, findingID: finding.ID,
			engagementID: finding.EngagementID, severity: finding.Severity,
			status: finding.Status, lookupErr: lookupErr,
		}
		if lookupErr == nil && stored != nil {
			call.persistedStatus = stored.Status
		}
		mu.Lock()
		calls = append(calls, call)
		mu.Unlock()
	}
	snapshotCalls := func() []hookCall {
		mu.Lock()
		defer mu.Unlock()
		out := make([]hookCall, len(calls))
		copy(out, calls)
		return out
	}

	finding, err := svc.CreateFinding(ctx, domain.Finding{
		EngagementID: engID, RunID: "run-1", NodeID: "node-1",
		Title: "Hook finding", Severity: domain.SeverityHigh,
		Status: domain.FindingStatusCandidate,
	})
	require.NoError(t, err)
	callsAfterCreate := snapshotCalls()
	require.Len(t, callsAfterCreate, 1)
	require.Equal(t, domain.NotificationEventNewFinding, callsAfterCreate[0].eventKind)
	require.Equal(t, finding.ID, callsAfterCreate[0].findingID)
	require.Equal(t, engID, callsAfterCreate[0].engagementID)
	require.Equal(t, domain.SeverityHigh, callsAfterCreate[0].severity)
	require.Equal(t, domain.FindingStatusCandidate, callsAfterCreate[0].status)
	require.Equal(t, domain.FindingStatusCandidate, callsAfterCreate[0].persistedStatus)
	require.NoError(t, callsAfterCreate[0].lookupErr)

	poc, err := svc.SubmitPOC(ctx, domain.POC{
		FindingID: finding.ID, Title: "Hook poc", Language: domain.POCLanguageBash,
		ScriptArtifactID: "script-hook", Entrypoint: "poc.sh", ExpectedCheckJSON: `{"kind":"status","value":"0"}`,
	})
	require.NoError(t, err)
	// Non-verifying pass (in_scope_target) never fires finding_verified.
	runPass(t, svc, poc, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-1")
	require.Len(t, snapshotCalls(), 1)

	runPass(t, svc, poc, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-1")
	callsAfterVerify := snapshotCalls()
	require.Len(t, callsAfterVerify, 2)
	verifyCall := callsAfterVerify[1]
	require.Equal(t, domain.NotificationEventFindingVerified, verifyCall.eventKind)
	require.Equal(t, finding.ID, verifyCall.findingID)
	require.Equal(t, engID, verifyCall.engagementID)
	require.Equal(t, domain.SeverityHigh, verifyCall.severity)
	require.Equal(t, domain.FindingStatusVerified, verifyCall.status)
	require.Equal(t, domain.FindingStatusVerified, verifyCall.persistedStatus)
	require.NoError(t, verifyCall.lookupErr)

	// A second passing replay does not duplicate finding_verified.
	runPass(t, svc, poc, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-1")
	require.Len(t, snapshotCalls(), 2)

	// A panicking hook is isolated: create and verify still succeed.
	svc.OnFindingEvent = func(ctx context.Context, finding domain.Finding, eventKind string) {
		panic("hook exploded")
	}
	panicFinding, err := svc.CreateFinding(ctx, domain.Finding{
		EngagementID: engID, RunID: "run-1", NodeID: "node-1",
		Title: "Panic hook finding", Severity: domain.SeverityMedium,
		Status: domain.FindingStatusCandidate,
	})
	require.NoError(t, err)
	require.NotEmpty(t, panicFinding.ID)
	panicPOC, err := svc.SubmitPOC(ctx, domain.POC{
		FindingID: panicFinding.ID, Title: "Panic hook poc", Language: domain.POCLanguageBash,
		ScriptArtifactID: "script-panic", Entrypoint: "poc.sh", ExpectedCheckJSON: `{"kind":"status","value":"0"}`,
	})
	require.NoError(t, err)
	panicRun := runPass(t, svc, panicPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-1")
	require.NotEmpty(t, panicRun.ID)
	got, err := st.GetFinding(ctx, panicFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got.Status)
	require.NoError(t, st.VerifyEventChain(ctx))
}

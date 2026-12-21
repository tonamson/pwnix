package poc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/verify"
)

type fakeExecutor struct {
	mu     sync.Mutex
	calls  []SandboxRequest
	result SandboxResult
	err    error
	onCall func(req SandboxRequest) (SandboxResult, error)
}

func (f *fakeExecutor) RunPOC(ctx context.Context, req SandboxRequest) (SandboxResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	if f.onCall != nil {
		return f.onCall(req)
	}
	return f.result, f.err
}

func (f *fakeExecutor) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type serviceFixture struct {
	*pocFixture
	now   time.Time
	ver   *verify.Service
	appr  *approval.Service
	svc   *Service
	exec  *fakeExecutor
	scope *StoreScopeValidator
}

func newServiceFixture(t *testing.T, script, interpreter string) *serviceFixture {
	t.Helper()
	f := newPOCFixture(t, script)
	now := f.now
	ver := &verify.Service{Store: f.st, Now: func() time.Time { return now }, MinLabReplays: 1}
	appr := &approval.Service{Store: f.st, Now: func() time.Time { return now }}
	// Allow an example target in scope for in_scope_target tests.
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{ID: "rule-1", EngagementID: f.engID, Type: domain.ScopeDomain, Value: "example.test", CreatedAt: now}))
	scopeVal := &StoreScopeValidator{Store: f.st, Now: func() time.Time { return now }}
	exec := &fakeExecutor{result: SandboxResult{ExitCode: 0, Stdout: []byte("PWNED"), ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true}}
	svc, err := NewService(ServiceDeps{Store: f.st, Artifacts: f.arts, Verify: ver, Redactor: f.red, Approvals: appr, Executor: exec, Scope: scopeVal, Now: func() time.Time { return now }, DefaultTimeout: 120 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local"})
	require.NoError(t, err)
	return &serviceFixture{pocFixture: f, now: now, ver: ver, appr: appr, svc: svc, exec: exec, scope: scopeVal}
}

func (sf *serviceFixture) approveAndPackage(t *testing.T) (*Package, domain.POCPackage, PreviewView) {
	t.Helper()
	// Record a passing lab replay so the finding/POC are genuinely verified.
	_, err := sf.ver.RecordPOCRun(sf.ctx, domain.POCRun{POCID: sf.poc.ID, FindingID: sf.fnd.ID, RunID: sf.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: sf.now, EndedAt: sf.now})
	require.NoError(t, err)
	// Also keep finding verified if it started candidate (fixture starts verified).
	pkg, row, view, err := sf.svc.BuildStorePackage(sf.ctx, BuildInput{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, RedactPII: true})
	require.NoError(t, err)
	return pkg, row, view
}

func TestNewServiceValidationAndDefaults(t *testing.T) {
	f := newPOCFixture(t, "print('PWNED')")
	ver := &verify.Service{Store: f.st}
	appr := &approval.Service{Store: f.st}
	_, err := NewService(ServiceDeps{})
	require.ErrorIs(t, err, ErrStoreRequired)
	_, err = NewService(ServiceDeps{Store: f.st})
	require.ErrorIs(t, err, ErrArtifactsRequired)
	_, err = NewService(ServiceDeps{Store: f.st, Artifacts: f.arts})
	require.ErrorIs(t, err, ErrVerifyRequired)
	_, err = NewService(ServiceDeps{Store: f.st, Artifacts: f.arts, Verify: ver})
	require.ErrorIs(t, err, ErrRedactorRequired)
	_, err = NewService(ServiceDeps{Store: f.st, Artifacts: f.arts, Verify: ver, Redactor: f.red})
	require.ErrorIs(t, err, ErrApprovalsRequired)
	svc, err := NewService(ServiceDeps{Store: f.st, Artifacts: f.arts, Verify: ver, Redactor: f.red, Approvals: appr})
	require.NoError(t, err)
	require.Equal(t, 120*time.Second, svc.DefaultTimeout)
	require.Equal(t, "pwnix-sandbox-web:local", svc.SandboxImageRef)
	require.Nil(t, svc.Executor)
	require.Nil(t, svc.Scope)
	// PreviewPackage absent row -> ErrPackageNotFound.
	_, err = svc.PreviewPackage(f.ctx, f.poc.ID)
	require.ErrorIs(t, err, ErrPackageNotFound)
}

func TestApprovalFlowSingleUseAndHashBinding(t *testing.T) {
	sf := newServiceFixture(t, "print('PWNED')", "python3")
	_, row, view := sf.approveAndPackage(t)
	require.NotEmpty(t, view.PackageID)
	require.Equal(t, row.ID, view.PackageID)
	prev, err := sf.svc.PreviewPackage(sf.ctx, sf.poc.ID)
	require.NoError(t, err)
	require.Equal(t, row.ID, prev.PackageID)
	foundEntry := false
	for _, pf := range prev.Files {
		require.LessOrEqual(t, len(pf.Excerpt), 4096)
		if pf.Path == "poc.py" {
			foundEntry = true
			require.Equal(t, "entrypoint", pf.Role)
			require.Contains(t, pf.Excerpt, "PWNED")
		}
	}
	require.True(t, foundEntry)

	apprReq := ReplayApprovalRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", Args: []string{"--check"}}
	appr, err := sf.svc.RequestReplayApproval(sf.ctx, apprReq)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindPocReplay, appr.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, appr.Status)
	require.NotEmpty(t, appr.InvocationHash)
	// Canonical hash equals policy.CanonicalApprovalHash over proposed payload.
	var payload ReplayApprovalPayload
	require.NoError(t, json.Unmarshal([]byte(appr.ProposedActionJSON), &payload))
	wantHash, err := policy.CanonicalApprovalHash("poc_replay", payload)
	require.NoError(t, err)
	require.Equal(t, wantHash, appr.InvocationHash)
	require.Equal(t, "high", appr.Risk)
	require.NotContains(t, appr.Description, "Sup3rSecret!")
	// Secrets in args rejected.
	for _, bad := range [][]string{{"Sup3rSecret!"}, {"a\nb"}, {strings.Repeat("x", 600)}, []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"}} {
		req := apprReq
		req.Args = bad
		_, err := sf.svc.RequestReplayApproval(sf.ctx, req)
		require.ErrorIs(t, err, ErrArgsContainSecret)
	}
	// Pending approval cannot prepare.
	replayReq := ReplayRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", Args: []string{"--check"}, ApprovalID: appr.ID, ApprovalHash: appr.InvocationHash, ReplayRequestID: "r-1"}
	_, err = sf.svc.PrepareReplay(sf.ctx, replayReq)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	// Missing approval / wrong hash.
	noAppr := replayReq
	noAppr.ApprovalID, noAppr.ApprovalHash = "", ""
	_, err = sf.svc.PrepareReplay(sf.ctx, noAppr)
	require.ErrorIs(t, err, ErrApprovalRequired)
	wrongHash := replayReq
	wrongHash.ApprovalHash = strings.Repeat("0", 64)
	_, err = sf.svc.PrepareReplay(sf.ctx, wrongHash)
	require.ErrorIs(t, err, ErrApprovalHashMismatch)
	// Tampered args mismatch.
	tampered := replayReq
	tampered.Args = []string{"--other"}
	_, err = sf.svc.PrepareReplay(sf.ctx, tampered)
	require.ErrorIs(t, err, ErrApprovalHashMismatch)
	// Approve then prepare succeeds.
	decided, err := sf.appr.Decide(sf.ctx, appr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, decided.Status)
	plan, err := sf.svc.PrepareReplay(sf.ctx, replayReq)
	require.NoError(t, err)
	require.Equal(t, row.ID, plan.Package.ID)
	// Consume twice: one success then ErrApprovalConsumed.
	consumed, err := sf.svc.ConsumeReplayApproval(sf.ctx, plan, "r-1")
	require.NoError(t, err)
	require.Equal(t, "poc_replay:r-1", consumed.ConsumedRef)
	_, err = sf.svc.ConsumeReplayApproval(sf.ctx, plan, "r-1")
	require.ErrorIs(t, err, ErrApprovalConsumed)
	// Replay with pre-consumed matching request id succeeds; different id rejected.
	run, err := sf.svc.Replay(sf.ctx, replayReq)
	require.NoError(t, err)
	require.NotEmpty(t, run.ID)
	require.Equal(t, int(1), sf.exec.callCount())
	// Second replay with same replay_request_id fails closed without new executor call.
	_, err = sf.svc.Replay(sf.ctx, replayReq)
	require.ErrorIs(t, err, ErrApprovalConsumed)
	require.Equal(t, 1, sf.exec.callCount())
	// Different replay_request_id on consumed approval rejected.
	other := replayReq
	other.ReplayRequestID = "r-2"
	_, err = sf.svc.Replay(sf.ctx, other)
	require.ErrorIs(t, err, ErrApprovalConsumed)
	require.Equal(t, 1, sf.exec.callCount())
}

func TestReplayExecutesRedactsRecordsEvidenceAndEvents(t *testing.T) {
	sf := newServiceFixture(t, "print('PWNED')", "python3")
	_, row, _ := sf.approveAndPackage(t)
	sf.exec.result = SandboxResult{ExitCode: 0, Stdout: []byte("PWNED Sup3rSecret!"), Stderr: []byte("Cookie: session=abc123"), ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true}
	appr, err := sf.svc.RequestReplayApproval(sf.ctx, ReplayApprovalRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3"})
	require.NoError(t, err)
	_, err = sf.appr.Decide(sf.ctx, appr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	run, err := sf.svc.Replay(sf.ctx, ReplayRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: appr.ID, ApprovalHash: appr.InvocationHash, ReplayRequestID: "rr-redact"})
	require.NoError(t, err)
	require.Equal(t, domain.POCRunResultPass, run.Result)
	require.NotEmpty(t, run.EvidenceID)
	require.Equal(t, int(1), sf.exec.callCount())
	// Executor received exact argv/direct argv/no shell.
	call := sf.exec.calls[0]
	require.Equal(t, "offline", call.NetworkMode)
	require.Equal(t, "python3", call.Interpreter)
	require.Equal(t, "poc.py", call.Entrypoint)
	require.Equal(t, "lab_replica", call.Env["PWNIX_POC_MODE"])
	// Evidence row and transcript artifact exist, no secret.
	evs, err := sf.st.ListEvidenceByFinding(sf.ctx, sf.fnd.ID)
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	var ev domain.Evidence
	for _, e := range evs {
		if e.Kind == domain.EvidenceKindPOCRun {
			ev = e
		}
	}
	require.NotEmpty(t, ev.ID)
	require.Equal(t, domain.EvidenceTrustDerived, ev.EffectiveTrust())
	arts, err := sf.st.ListArtifactsByRun(sf.ctx, sf.runID)
	require.NoError(t, err)
	foundTranscript := false
	for _, a := range arts {
		if a.ID == ev.ArtifactID {
			foundTranscript = true
			data, _, err := sf.arts.Read(sf.ctx, a.ID, 1<<20)
			require.NoError(t, err)
			require.NotContains(t, string(data), "Sup3rSecret!")
			require.NotContains(t, string(data), "abc123")
			require.Contains(t, string(data), "[REDACTED]")
		}
	}
	require.True(t, foundTranscript)
	// Events contain poc_replayed with IDs only, no stdout/secret.
	evsAll, err := sf.st.ListEvents(sf.ctx, nil, 0, 1000)
	require.NoError(t, err)
	foundEvent := false
	for _, e := range evsAll {
		require.NotContains(t, e.PayloadJSON, "Sup3rSecret!")
		require.NotContains(t, e.PayloadJSON, "abc123")
		if e.Kind == "poc_replayed" {
			var p map[string]any
			require.NoError(t, json.Unmarshal([]byte(e.PayloadJSON), &p))
			if p["poc_run_id"] == run.ID {
				foundEvent = true
			}
		}
	}
	require.True(t, foundEvent)
	// Package row marked verified.
	pkgRow, err := sf.st.GetPOCPackage(sf.ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCPackageStatusVerified, pkgRow.Status)

	// Cleanup false -> result error, package invalid.
	sf2 := newServiceFixture(t, "print('PWNED')", "python3")
	_, row2, _ := sf2.approveAndPackage(t)
	sf2.exec.result = SandboxResult{ExitCode: 0, Stdout: []byte("PWNED"), ContainerCleaned: false, CleanStateVerified: true}
	appr2, err := sf2.svc.RequestReplayApproval(sf2.ctx, ReplayApprovalRequest{EngagementID: sf2.engID, RunID: sf2.runID, FindingID: sf2.fnd.ID, POCID: sf2.poc.ID, PackageID: row2.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3"})
	require.NoError(t, err)
	_, err = sf2.appr.Decide(sf2.ctx, appr2.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	run2, err := sf2.svc.Replay(sf2.ctx, ReplayRequest{EngagementID: sf2.engID, RunID: sf2.runID, FindingID: sf2.fnd.ID, POCID: sf2.poc.ID, PackageID: row2.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: appr2.ID, ApprovalHash: appr2.InvocationHash, ReplayRequestID: "rr-cleanup"})
	require.NoError(t, err)
	require.Equal(t, domain.POCRunResultError, run2.Result)
	pkgRow2, err := sf2.st.GetPOCPackage(sf2.ctx, row2.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCPackageStatusInvalid, pkgRow2.Status)

	// Executor error -> error returned, failed run recorded, event failed.
	sf3 := newServiceFixture(t, "print('PWNED')", "python3")
	_, row3, _ := sf3.approveAndPackage(t)
	sf3.exec.err = errors.New("boom")
	appr3, err := sf3.svc.RequestReplayApproval(sf3.ctx, ReplayApprovalRequest{EngagementID: sf3.engID, RunID: sf3.runID, FindingID: sf3.fnd.ID, POCID: sf3.poc.ID, PackageID: row3.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3"})
	require.NoError(t, err)
	_, err = sf3.appr.Decide(sf3.ctx, appr3.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	_, err = sf3.svc.Replay(sf3.ctx, ReplayRequest{EngagementID: sf3.engID, RunID: sf3.runID, FindingID: sf3.fnd.ID, POCID: sf3.poc.ID, PackageID: row3.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: appr3.ID, ApprovalHash: appr3.InvocationHash, ReplayRequestID: "rr-err"})
	require.Error(t, err)
	runs, err := sf3.st.ListPOCRunByPOC(sf3.ctx, sf3.poc.ID)
	require.NoError(t, err)
	require.NotEmpty(t, runs)
	foundErrorRun := false
	for _, r := range runs {
		if r.Result == domain.POCRunResultError {
			foundErrorRun = true
		}
	}
	require.True(t, foundErrorRun)
}

func TestReplayExecutorUnavailableAndScope(t *testing.T) {
	sf := newServiceFixture(t, "print('PWNED')", "python3")
	_, row, _ := sf.approveAndPackage(t)
	appr, err := sf.svc.RequestReplayApproval(sf.ctx, ReplayApprovalRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3"})
	require.NoError(t, err)
	_, err = sf.appr.Decide(sf.ctx, appr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	sf.svc.Executor = nil
	_, err = sf.svc.Replay(sf.ctx, ReplayRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: appr.ID, ApprovalHash: appr.InvocationHash, ReplayRequestID: "rr-noexec"})
	require.ErrorIs(t, err, ErrExecutorUnavailable)
	require.Equal(t, 0, sf.exec.callCount())
	// Scope validator directly.
	require.NoError(t, sf.scope.Validate(sf.ctx, sf.engID, "https://example.test/path"))
	require.ErrorIs(t, sf.scope.Validate(sf.ctx, sf.engID, "https://evil.example/path"), ErrScopeDenied)
	require.ErrorIs(t, sf.scope.Validate(sf.ctx, sf.engID, "ftp://example.test/x"), ErrScopeDenied)
	// in_scope_target disallowed for python package before any executor.
	req := ReplayApprovalRequest{EngagementID: sf.engID, RunID: sf.runID, FindingID: sf.fnd.ID, POCID: sf.poc.ID, PackageID: row.ID, Mode: domain.POCRunModeInScopeTarget, Interpreter: "curl", TargetRef: "https://example.test/x"}
	_, err = sf.svc.RequestReplayApproval(sf.ctx, req)
	require.ErrorIs(t, err, ErrInvalidInterpreter)
	_ = scope.Target{}
}

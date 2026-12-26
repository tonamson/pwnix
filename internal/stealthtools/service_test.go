package stealthtools_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/policy"
	"pwnix/internal/stealthtools"
	"pwnix/internal/store"
)

const winrmTestPort = 5985

var (
	winrmTestServerOnce sync.Once
	winrmTestServerErr  error
)

// ensureWinRMTestServer binds the assigned-target WinRM banner endpoint once
// per test process so every environment/test shares the same listener.
func ensureWinRMTestServer() error {
	winrmTestServerOnce.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:5985")
		if err != nil {
			winrmTestServerErr = err
			return
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "Microsoft-HTTPAPI/2.0")
			_, _ = w.Write([]byte("winrm-banner"))
		})}
		go func() { _ = srv.Serve(ln) }()
	})
	return winrmTestServerErr
}

func writeAtomicFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fixtures := map[string]string{
		"T1562.001.yaml": `technique_id: T1562.001
display_name: Disable or Modify Tools
description: stealthtools fixture
supported_platforms:
  - windows
atomic_tests:
  - name: AMSI/ETW patch fixture
    auto_generated_guid: 11111111-1111-4111-8111-111111111111
    supported_platforms:
      - windows
    executor:
      name: powershell
      command: "Write-Output patched"
      cleanup_command: "Write-Output restored"
`,
		"T1055.yaml": `technique_id: T1055
display_name: Process Injection
description: stealthtools fixture
supported_platforms:
  - windows
atomic_tests:
  - name: Process injection fixture
    auto_generated_guid: 22222222-2222-4222-8222-222222222222
    supported_platforms:
      - windows
    executor:
      name: powershell
      command: "Write-Output injected"
      cleanup_command: "Write-Output restored"
`,
		"T1562.002.yaml": `technique_id: T1562.002
display_name: Disable Windows Event Logging
description: stealthtools fixture
supported_platforms:
  - windows
atomic_tests:
  - name: Event log tamper fixture
    auto_generated_guid: 33333333-3333-4333-8333-333333333333
    supported_platforms:
      - windows
    executor:
      name: powershell
      command: "Write-Output tampered"
      cleanup_command: "Write-Output restored"
`,
		"T1070.001.yaml": `technique_id: T1070.001
display_name: Clear Windows Event Logs
description: stealthtools fixture
supported_platforms:
  - windows
atomic_tests:
  - name: Event log clear fixture
    auto_generated_guid: 44444444-4444-4444-8444-444444444444
    supported_platforms:
      - windows
    executor:
      name: powershell
      command: "Write-Output cleared"
      cleanup_command: "Write-Output restored"
`,
	}
	for name, body := range fixtures {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}
	return dir
}

type fakeWinRM struct {
	mu               sync.Mutex
	calls            []stealthtools.CommandRequest
	exitByPurpose    map[string]int
	failFirstCleanup bool
	cleanupCalls     int
	output           string
}

func (f *fakeWinRM) ExecFixed(_ context.Context, req stealthtools.CommandRequest) (stealthtools.CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, stealthtools.CommandRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: req.TargetID, EndpointRef: req.EndpointRef, Action: req.Action,
		TechniqueID: req.TechniqueID, Purpose: req.Purpose,
		Argv: append([]string(nil), req.Argv...), Command: req.Command,
	})
	if req.Purpose == "cleanup" {
		f.cleanupCalls++
		if f.failFirstCleanup && f.cleanupCalls == 1 {
			return stealthtools.CommandResult{ExitCode: 1, Output: f.output}, nil
		}
	}
	if f.exitByPurpose != nil {
		if code, ok := f.exitByPurpose[req.Purpose]; ok {
			return stealthtools.CommandResult{ExitCode: code, Output: f.output}, nil
		}
	}
	return stealthtools.CommandResult{ExitCode: 0, Output: f.output}, nil
}

func (f *fakeWinRM) snapshot() []stealthtools.CommandRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]stealthtools.CommandRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

type stealthEnv struct {
	t         *testing.T
	ctx       context.Context
	st        *store.Store
	approvals *approval.Service
	caps      *policy.CapTracker
	targets   *assignedtarget.Resolver
	recorder  *attack.Recorder
	svc       *stealthtools.Service
	winrm     *fakeWinRM
	engID     string
	runID     string
	now       time.Time
}

type envOpts struct {
	fingerprintMismatch bool
	protocol            string
	capsJSON            string
	noCatalog           bool
}

func newStealthEnv(t *testing.T, opts envOpts) *stealthEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "stealth.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	require.NoError(t, ensureWinRMTestServer(), "port 5985 must be free in test container")

	protocol := opts.protocol
	if protocol == "" {
		protocol = "winrm"
	}
	probeEP := domain.AssignedTargetEndpoint{
		Ref: "ep-winrm", Host: "127.0.0.1", Port: winrmTestPort, Protocol: protocol,
		FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
	}
	observed, err := (&assignedtarget.Resolver{}).ObserveFingerprint(ctx, probeEP)
	require.NoError(t, err)
	if !opts.fingerprintMismatch {
		probeEP.ExpectedFingerprint = observed.SHA256
	}

	engID, runID := "eng-stealth", "run-stealth"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 stealth", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "stealth", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: engID, Type: domain.ScopeIP, Value: "127.0.0.1",
		Ports: "5985", CreatedAt: now,
	}))
	raw, err := json.Marshal([]domain.AssignedTarget{{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints: []domain.AssignedTargetEndpoint{probeEP},
	}})
	require.NoError(t, err)
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), CapsJSON: opts.capsJSON, UpdatedAt: now,
	}))

	approvals := &approval.Service{Store: st, Now: func() time.Time { return now }}
	caps := &policy.CapTracker{Store: st, Now: func() time.Time { return now }}
	recorder := attack.NewRecorder(st, func() time.Time { return now })
	targets := &assignedtarget.Resolver{Store: st, Now: func() time.Time { return now }}
	var cat *emulation.Catalog
	if !opts.noCatalog {
		cat, err = emulation.LoadCatalog(writeAtomicFixtures(t))
		require.NoError(t, err)
	}
	fake := &fakeWinRM{}
	svc := &stealthtools.Service{
		Store: st, Approvals: approvals, Catalog: cat,
		Targets: targets, WinRM: fake, Attack: recorder, Caps: caps,
		Now: func() time.Time { return now },
	}
	return &stealthEnv{
		t: t, ctx: ctx, st: st, approvals: approvals, caps: caps, targets: targets,
		recorder: recorder, svc: svc, winrm: fake, engID: engID, runID: runID, now: now,
	}
}

func TestDefenseImpairmentAllowlist(t *testing.T) {
	actions := stealthtools.Actions()
	require.Len(t, actions, 5)
	names := map[string]stealthtools.Action{}
	for _, a := range actions {
		require.NotEmpty(t, a.Name)
		require.NotEmpty(t, a.TechniqueIDs)
		require.NotEmpty(t, a.AtomicTechniqueID)
		require.NotEmpty(t, a.CleanupKind)
		require.True(t, a.RequiresWindowsEndpoint)
		for _, id := range a.TechniqueIDs {
			require.True(t, domain.ValidAttackTechniqueID(id), "invalid technique %s", id)
		}
		require.False(t, names[a.Name].Name != "", "duplicate action %s", a.Name)
		names[a.Name] = a
		got, ok := stealthtools.LookupAction(a.Name)
		require.True(t, ok)
		require.Equal(t, a, got)
	}
	for _, required := range []string{"amsi_patch", "etw_patch", "process_inject", "log_tamper", "log_clear"} {
		a, ok := names[required]
		require.True(t, ok, "missing action %s", required)
		require.NotEmpty(t, a.AtomicTechniqueID)
		require.True(t, domain.CleanupKind(a.CleanupKind).Valid())
	}
	require.Equal(t, []string{"T1562.001"}, names["amsi_patch"].TechniqueIDs)
	require.Equal(t, []string{"T1562.001"}, names["etw_patch"].TechniqueIDs)
	require.Equal(t, []string{"T1055"}, names["process_inject"].TechniqueIDs)
	require.Equal(t, []string{"T1562.002"}, names["log_tamper"].TechniqueIDs)
	require.Equal(t, []string{"T1070.001"}, names["log_clear"].TechniqueIDs)
	_, ok := stealthtools.LookupAction("process_kill")
	require.False(t, ok)
	_, ok = stealthtools.LookupAction("edr_tamper_sim")
	require.False(t, ok)

	// Every action maps to a curated Windows atomic with a cleanup command in
	// the pinned catalog fixture.
	cat, err := emulation.LoadCatalog(writeAtomicFixtures(t))
	require.NoError(t, err)
	for _, a := range actions {
		tech, ok := cat.Lookup(a.AtomicTechniqueID)
		require.True(t, ok, "technique %s missing from catalog", a.AtomicTechniqueID)
		matched := false
		for _, at := range tech.AtomicTests {
			if strings.TrimSpace(at.Executor.Command) != "" && strings.TrimSpace(at.Executor.CleanupCommand) != "" {
				matched = true
			}
		}
		require.True(t, matched, "no curated atomic with cleanup for %s", a.Name)
	}
}

func TestDefenseImpairmentTargetDeny(t *testing.T) {
	env := newStealthEnv(t, envOpts{})
	req := stealthtools.Request{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
		TargetID: "tgt-1", EndpointRef: "ep-winrm", Action: "amsi_patch",
	}

	// Unknown target denies before any side effect.
	badTarget := req
	badTarget.TargetID = "tgt-other"
	_, err := env.svc.Execute(env.ctx, badTarget)
	require.ErrorIs(t, err, stealthtools.ErrTargetNotFound)

	// Unknown endpoint denies.
	badEndpoint := req
	badEndpoint.EndpointRef = "ep-missing"
	_, err = env.svc.Execute(env.ctx, badEndpoint)
	require.ErrorIs(t, err, stealthtools.ErrTargetNotFound)

	// Unsupported action denies after resolve/pin, before approval/execution.
	badAction := req
	badAction.Action = "process_kill"
	_, err = env.svc.Execute(env.ctx, badAction)
	require.ErrorIs(t, err, stealthtools.ErrActionNotAllowed)
	require.Empty(t, env.winrm.snapshot())

	// Missing approval returns step-up error and creates a pending approval;
	// no atomic executed and no cleanup registered.
	_, err = env.svc.Execute(env.ctx, req)
	var step *stealthtools.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEmpty(t, step.ApprovalID)
	require.NotEmpty(t, step.ApprovalHash)
	require.Empty(t, env.winrm.snapshot())
	cleanups, err := env.st.ListCleanupActionsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Empty(t, cleanups)

	// No catalog configured fails closed.
	noCat := newStealthEnv(t, envOpts{noCatalog: true})
	_, err = noCat.svc.Execute(noCat.ctx, stealthtools.Request{
		EngagementID: noCat.engID, RunID: noCat.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "amsi_patch",
	})
	require.ErrorIs(t, err, stealthtools.ErrAtomicUnavailable)
	require.Empty(t, noCat.winrm.snapshot())

	// Fingerprint mismatch denies before approval/execution.
	mismatch := newStealthEnv(t, envOpts{fingerprintMismatch: true})
	_, err = mismatch.svc.Execute(mismatch.ctx, stealthtools.Request{
		EngagementID: mismatch.engID, RunID: mismatch.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "amsi_patch",
	})
	require.ErrorIs(t, err, stealthtools.ErrTargetIdentityMismatch)
	require.Empty(t, mismatch.winrm.snapshot())

	// Missing Windows endpoint fails closed.
	nonWinRM := newStealthEnv(t, envOpts{protocol: "http"})
	_, err = nonWinRM.svc.Execute(nonWinRM.ctx, stealthtools.Request{
		EngagementID: nonWinRM.engID, RunID: nonWinRM.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "amsi_patch",
	})
	require.ErrorIs(t, err, stealthtools.ErrTargetServiceUnavailable)
	require.Empty(t, nonWinRM.winrm.snapshot())
}

func approveStealth(t *testing.T, env *stealthEnv, req *stealthtools.Request) {
	t.Helper()
	_, err := env.svc.Execute(env.ctx, *req)
	var step *stealthtools.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
}

func TestDefenseImpairmentApprovalCleanup(t *testing.T) {
	env := newStealthEnv(t, envOpts{})
	req := stealthtools.Request{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
		TargetID: "tgt-1", EndpointRef: "ep-winrm", Action: "amsi_patch",
	}
	approveStealth(t, env, &req)

	// Tampered approval hash is rejected before any side effect.
	tampered := req
	tampered.ApprovalHash = strings.Repeat("f", 64)
	_, err := env.svc.Execute(env.ctx, tampered)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	require.Empty(t, env.winrm.snapshot())

	// Approved request runs atomic, cleanup and verification exactly once.
	res, err := env.svc.Execute(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, "amsi_patch", res.Action)
	require.Equal(t, "success", res.Status)
	require.NotEmpty(t, res.AttackStepID)
	require.NotEmpty(t, res.CleanupActionID)

	calls := env.winrm.snapshot()
	require.Len(t, calls, 3)
	require.Equal(t, "atomic", calls[0].Purpose)
	require.Equal(t, "cleanup", calls[1].Purpose)
	require.Equal(t, "verify", calls[2].Purpose)
	for _, c := range calls {
		require.Equal(t, "tgt-1", c.TargetID)
		require.Equal(t, "ep-winrm", c.EndpointRef)
		require.NotEmpty(t, c.Argv)
		require.NotEmpty(t, c.Command)
	}
	require.Equal(t, []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Write-Output patched"}, calls[0].Argv)

	// Cleanup row was registered and finalized with attestation.
	cleanup, err := env.st.GetCleanupAction(env.ctx, res.CleanupActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusDone, cleanup.Status)
	require.Equal(t, domain.CleanupKindOther, cleanup.Kind)
	require.Equal(t, "tgt-1/ep-winrm", cleanup.TargetRef)
	var attest map[string]any
	require.NoError(t, json.Unmarshal([]byte(cleanup.AttestationJSON), &attest))
	require.Equal(t, "amsi_patch", attest["action"])
	require.Equal(t, true, attest["restored"])
	require.Equal(t, true, attest["verified"])
	require.NotNil(t, attest["atomic_test"])
	require.NotEmpty(t, res.AttestationJSON)

	// ATT&CK step recorded.
	steps, err := env.st.ListAttackStepsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "T1562.001", steps[0].TechniqueID)
	require.Equal(t, attack.OutcomeSuccess, steps[0].Outcome)

	// Event emitted.
	events, err := env.st.ListEvents(env.ctx, &env.runID, 0, 100)
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		if ev.Kind == "defense_impairment_completed" {
			found = true
			require.Contains(t, ev.PayloadJSON, "amsi_patch")
		}
	}
	require.True(t, found)

	// Replay of the consumed approval is rejected and runs no new command.
	beforeReplay := len(env.winrm.snapshot())
	_, err = env.svc.Execute(env.ctx, req)
	require.Error(t, err)
	require.Equal(t, beforeReplay, len(env.winrm.snapshot()))

	// Cleanup failure retries once, records cleanup_failed + escalation and
	// never claims restored.
	failEnv := newStealthEnv(t, envOpts{})
	failEnv.winrm.exitByPurpose = map[string]int{"cleanup": 1}
	failReq := stealthtools.Request{
		EngagementID: failEnv.engID, RunID: failEnv.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "log_tamper",
	}
	approveStealth(t, failEnv, &failReq)
	failRes, err := failEnv.svc.Execute(failEnv.ctx, failReq)
	require.ErrorIs(t, err, stealthtools.ErrCleanupFailed)
	require.Equal(t, "cleanup_failed", failRes.Status)
	require.Equal(t, 2, failEnv.winrm.cleanupCalls, "cleanup must be retried once")
	var failAttest map[string]any
	require.NoError(t, json.Unmarshal([]byte(failRes.AttestationJSON), &failAttest))
	require.Equal(t, false, failAttest["restored"])
	require.Equal(t, false, failAttest["verified"])
	failCleanup, err := failEnv.st.GetCleanupAction(failEnv.ctx, failRes.CleanupActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusFailed, failCleanup.Status)
	failEvents, err := failEnv.st.ListEvents(failEnv.ctx, &failEnv.runID, 0, 100)
	require.NoError(t, err)
	hasEscalation := false
	for _, ev := range failEvents {
		if ev.Kind == "cleanup_failed" {
			hasEscalation = true
			require.Contains(t, ev.PayloadJSON, "escalation")
		}
	}
	require.True(t, hasEscalation)

	// Retry-once success path marks cleanup done.
	retryEnv := newStealthEnv(t, envOpts{})
	retryEnv.winrm.failFirstCleanup = true
	retryReq := stealthtools.Request{
		EngagementID: retryEnv.engID, RunID: retryEnv.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "log_clear",
	}
	approveStealth(t, retryEnv, &retryReq)
	retryRes, err := retryEnv.svc.Execute(retryEnv.ctx, retryReq)
	require.NoError(t, err)
	require.Equal(t, "success", retryRes.Status)
	require.Equal(t, 2, retryEnv.winrm.cleanupCalls)

	// Secrets in command output are never persisted in events/attestation.
	const sentinel = "stealth-sentinel-secret-77f1"
	secretEnv := newStealthEnv(t, envOpts{})
	secretEnv.winrm.output = sentinel
	secretReq := stealthtools.Request{
		EngagementID: secretEnv.engID, RunID: secretEnv.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "process_inject",
	}
	approveStealth(t, secretEnv, &secretReq)
	secretRes, err := secretEnv.svc.Execute(secretEnv.ctx, secretReq)
	require.NoError(t, err)
	require.NotContains(t, secretRes.AttestationJSON, sentinel)
	secretEvents, err := secretEnv.st.ListEvents(secretEnv.ctx, &secretEnv.runID, 0, 100)
	require.NoError(t, err)
	for _, ev := range secretEvents {
		require.NotContains(t, ev.PayloadJSON, sentinel)
	}

	// Cap exhaustion stops before cleanup/execution.
	capEnv := newStealthEnv(t, envOpts{capsJSON: `{"max_actions":1}`})
	capReq1 := stealthtools.Request{
		EngagementID: capEnv.engID, RunID: capEnv.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "amsi_patch",
	}
	approveStealth(t, capEnv, &capReq1)
	_, err = capEnv.svc.Execute(capEnv.ctx, capReq1)
	require.NoError(t, err)
	capCalls := len(capEnv.winrm.snapshot())
	capReq2 := stealthtools.Request{
		EngagementID: capEnv.engID, RunID: capEnv.runID, TargetID: "tgt-1",
		EndpointRef: "ep-winrm", Action: "log_tamper",
	}
	approveStealth(t, capEnv, &capReq2)
	_, err = capEnv.svc.Execute(capEnv.ctx, capReq2)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	require.Equal(t, capCalls, len(capEnv.winrm.snapshot()))
}

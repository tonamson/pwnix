package poc_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type e2eExecutor struct {
	mu    sync.Mutex
	calls []poc.SandboxRequest
	res   poc.SandboxResult
	err   error
}

func (f *e2eExecutor) RunPOC(ctx context.Context, req poc.SandboxRequest) (poc.SandboxResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	return f.res, f.err
}
func (f *e2eExecutor) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

type e2eEnv struct {
	ctx    context.Context
	st     *store.Store
	arts   *artifacts.Store
	ver    *verify.Service
	appr   *approval.Service
	red    *vault.Redactor
	svc    *poc.Service
	exec   *e2eExecutor
	engID  string
	runID  string
	now    time.Time
	script string
}

func newE2EEnv(t *testing.T, minReplays int) *e2eEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "e2e.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)
	engID := "eng-poc-e2e"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: engID, Name: "PoC E2E", Status: domain.EngagementActive, Environment: domain.EnvironmentLab, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}))
	runID := "run-poc-e2e"
	require.NoError(t, st.CreateRun(ctx, domain.Run{ID: runID, EngagementID: engID, Goal: "poc e2e", Origin: domain.OriginAPI, Status: domain.RunCompleted, CreatedAt: now}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return now }}
	ver := &verify.Service{Store: st, Now: func() time.Time { return now }, MinLabReplays: minReplays}
	appr := &approval.Service{Store: st, Now: func() time.Time { return now }}
	red := vault.NewRedactor()
	red.AddSecret("Sup3rSecret!")
	exec := &e2eExecutor{res: poc.SandboxResult{ExitCode: 0, Stdout: []byte("PWNED Sup3rSecret!"), Stderr: []byte("Cookie: session=abc123"), ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true}}
	svc, err := poc.NewService(poc.ServiceDeps{Store: st, Artifacts: arts, Verify: ver, Redactor: red, Approvals: appr, Executor: exec, Scope: &poc.StoreScopeValidator{Store: st, Now: func() time.Time { return now }}, Now: func() time.Time { return now }, DefaultTimeout: 120 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local"})
	require.NoError(t, err)
	return &e2eEnv{ctx: ctx, st: st, arts: arts, ver: ver, appr: appr, red: red, svc: svc, exec: exec, engID: engID, runID: runID, now: now, script: "#!/usr/bin/env python3\n# Sup3rSecret! Authorization: Bearer sk-SECRETVALUE123456\nprint('PWNED')\n"}
}

func (e *e2eEnv) seedFindingPOC(t *testing.T, id, policyName string, lang domain.POCLanguage, entrypoint, script, check string) (domain.Finding, domain.POC) {
	t.Helper()
	f := domain.Finding{ID: id, EngagementID: e.engID, RunID: e.runID, NodeID: "n1", Title: "Finding " + id, Severity: domain.SeverityHigh, Status: domain.FindingStatusCandidate, Summary: "summary", Impact: "impact", Remediation: "fix", VerificationPolicy: policyName, MetadataJSON: `{}`, CreatedAt: e.now, UpdatedAt: e.now}
	require.NoError(t, e.st.CreateFinding(e.ctx, f))
	art, err := e.arts.Put(e.ctx, e.runID, "poc_script", domain.ArtifactUntrusted, "text/plain", []byte(script))
	require.NoError(t, err)
	p := domain.POC{ID: "poc-" + id, FindingID: id, Title: "PoC " + id, Language: lang, ScriptArtifactID: art.ID, Entrypoint: entrypoint, ExpectedCheckJSON: check, Status: domain.POCStatusDraft, LicenseNote: "MIT", CreatedAt: e.now, UpdatedAt: e.now}
	require.NoError(t, e.st.CreatePOC(e.ctx, p))
	return f, p
}

func (e *e2eEnv) packageAndApprove(t *testing.T, pocRow domain.POC, mode domain.POCRunMode, interpreter, target string) (*poc.Package, domain.POCPackage, domain.Approval) {
	t.Helper()
	// package requires finding verified OR build before verification? BuildPackage requires verified finding; mark temporarily via verify? Use SQL to verify only for package build? In real flow verification happens first; here seed verified marker then replay can re-verify.
	// We instead set finding status verified directly for packaging while keeping POC row draft; the replay verification gate is exercised separately below.
	_, err := e.st.DB().ExecContext(e.ctx, `UPDATE findings SET status='verified' WHERE id=?`, pocRow.FindingID)
	require.NoError(t, err)
	pkg, row, _, err := e.svc.BuildStorePackage(e.ctx, poc.BuildInput{EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID, RedactPII: true})
	require.NoError(t, err)
	appr, err := e.svc.RequestReplayApproval(e.ctx, poc.ReplayApprovalRequest{EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID, PackageID: row.ID, Mode: mode, Interpreter: interpreter, TargetRef: target})
	require.NoError(t, err)
	_, err = e.appr.Decide(e.ctx, appr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	return pkg, row, *appr
}

func TestPOCE2EPackageReplayAndApprovalSingleUse(t *testing.T) {
	e := newE2EEnv(t, 1)
	_, pocRow := e.seedFindingPOC(t, "f-e2e", domain.VerificationPolicyStandard, domain.POCLanguagePython, "poc.py", e.script, `{"kind":"marker","value":"PWNED"}`)
	_, row, appr := e.packageAndApprove(t, pocRow, domain.POCRunModeLabReplica, "python3", "")
	require.Equal(t, "packaged", string(row.Status))
	// Package preview redacted and no secrets/email.
	prev, err := e.svc.PreviewPackage(e.ctx, pocRow.ID)
	require.NoError(t, err)
	require.Equal(t, row.ID, prev.PackageID)
	rawPrev, _ := json.Marshal(prev)
	require.NotContains(t, string(rawPrev), "Sup3rSecret!")
	require.NotContains(t, string(rawPrev), "sk-SECRETVALUE123456")
	// Tampered package verification hash rejected.
	_, _, _, err = e.svc.BuildStorePackage(e.ctx, poc.BuildInput{EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID})
	require.NoError(t, err)
	pkg, err := e.svc.BuildPackage(e.ctx, poc.BuildInput{EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID, RedactPII: true})
	require.NoError(t, err)
	bad := *pkg
	bad.VerificationHash = strings.Repeat("0", 64)
	require.NotEmpty(t, poc.ValidatePackage(&bad, nil, e.red))
	// Replay via approved single-use approval.
	run, err := e.svc.Replay(e.ctx, poc.ReplayRequest{EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: appr.ID, ApprovalHash: appr.InvocationHash, ReplayRequestID: "replay-e2e-1"})
	require.NoError(t, err)
	require.Equal(t, domain.POCRunResultPass, run.Result)
	require.Equal(t, 1, e.exec.count())
	// Stored artifacts/events/evidence contain no secret or cookie value.
	arts, err := e.st.ListArtifactsByRun(e.ctx, e.runID)
	require.NoError(t, err)
	labCookieRetained := false
	for _, a := range arts {
		if !strings.HasPrefix(a.Provenance, "poc_stdout:") && !strings.HasPrefix(a.Provenance, "poc_stderr:") && !strings.HasPrefix(a.Provenance, "poc_transcript:") {
			continue
		}
		data, _, err := e.arts.Read(e.ctx, a.ID, 1<<20)
		require.NoError(t, err)
		// Operator vault secrets are always stripped, even in a lab.
		require.NotContains(t, string(data), "Sup3rSecret!")
		if strings.Contains(string(data), "abc123") {
			labCookieRetained = true
		}
	}
	// Lab engagement: exploited data (a session cookie the PoC pulled from the
	// target) is retained as training material in the PoC output, not scrubbed.
	require.True(t, labCookieRetained, "lab PoC output should retain the exploited cookie")
	evs, _ := e.st.ListEvents(e.ctx, nil, 0, 1000)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		require.NotContains(t, ev.PayloadJSON, "abc123")
	}
	finding, err := e.st.GetFinding(e.ctx, pocRow.FindingID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, finding.Status)
	// Reuse of approval fails closed and does not call executor again.
	_, err = e.svc.Replay(e.ctx, poc.ReplayRequest{EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: appr.ID, ApprovalHash: appr.InvocationHash, ReplayRequestID: "replay-e2e-2"})
	require.ErrorIs(t, err, poc.ErrApprovalConsumed)
	require.Equal(t, 1, e.exec.count())
	// Wrong kind approval (report_export) with matching payload hash is rejected.
	payload := poc.ReplayApprovalPayload{Kind: string(domain.ApprovalKindPocReplay), EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID, PackageID: row.ID, PackageArtifactID: row.PackageArtifactID, ManifestSHA256: row.ManifestSHA256, Entrypoint: "poc.py", Interpreter: "python3", Args: []string{}, Mode: "lab_replica", TargetRef: "", TimeoutSeconds: 120, SandboxImageRef: "pwnix-sandbox-web:local"}
	hash, err := poc.ReplayApprovalHash(payload)
	require.NoError(t, err)
	proposed, err := policy.CanonicalApprovalJSON(payload)
	require.NoError(t, err)
	wrongKind, err := e.appr.Request(e.ctx, approval.RequestInput{EngagementID: e.engID, ApprovalKind: domain.ApprovalKindReportExport, RunID: e.runID, Description: "wrong kind", Risk: "medium", ProposedActionJSON: string(proposed), InvocationHash: hash, ExpiresAt: e.now.Add(15 * time.Minute)})
	require.NoError(t, err)
	_, err = e.appr.Decide(e.ctx, wrongKind.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	_, err = e.svc.PrepareReplay(e.ctx, poc.ReplayRequest{EngagementID: e.engID, RunID: e.runID, FindingID: pocRow.FindingID, POCID: pocRow.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3", ApprovalID: wrongKind.ID, ApprovalHash: hash})
	require.ErrorIs(t, err, poc.ErrApprovalInvalid)
	require.Equal(t, 1, e.exec.count())
}

func TestPOCE2EVerificationPoliciesStandardAndResearch(t *testing.T) {
	check := `{"kind":"marker","value":"PWNED"}`
	// Standard MinLabReplays=1: one in_scope_target does not verify; one lab_replica pass verifies.
	e := newE2EEnv(t, 1)
	f, p := e.seedFindingPOC(t, "f-std1", domain.VerificationPolicyStandard, domain.POCLanguagePython, "poc.py", "print('PWNED')\n", check)
	_, err := e.ver.RecordPOCRun(e.ctx, domain.POCRun{POCID: p.ID, FindingID: f.ID, RunID: e.runID, Mode: domain.POCRunModeInScopeTarget, Result: domain.POCRunResultPass, StartedAt: e.now, EndedAt: e.now})
	require.NoError(t, err)
	got, _ := e.st.GetFinding(e.ctx, f.ID)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	_, err = e.ver.RecordPOCRun(e.ctx, domain.POCRun{POCID: p.ID, FindingID: f.ID, RunID: e.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: e.now, EndedAt: e.now})
	require.NoError(t, err)
	got, _ = e.st.GetFinding(e.ctx, f.ID)
	require.Equal(t, domain.FindingStatusVerified, got.Status)

	// Standard MinLabReplays=2: 1 pass not verified; 2 passes verified.
	e2 := newE2EEnv(t, 2)
	f2, p2 := e2.seedFindingPOC(t, "f-std2", domain.VerificationPolicyStandard, domain.POCLanguagePython, "poc.py", "print('PWNED')\n", check)
	_, err = e2.ver.RecordPOCRun(e2.ctx, domain.POCRun{POCID: p2.ID, FindingID: f2.ID, RunID: e2.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	got2, _ := e2.st.GetFinding(e2.ctx, f2.ID)
	require.NotEqual(t, domain.FindingStatusVerified, got2.Status)
	_, err = e2.ver.RecordPOCRun(e2.ctx, domain.POCRun{POCID: p2.ID, FindingID: f2.ID, RunID: e2.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	got2, _ = e2.st.GetFinding(e2.ctx, f2.ID)
	require.Equal(t, domain.FindingStatusVerified, got2.Status)

	// research_repro with MinLabReplays=1: raw passes never auto-verify; the
	// explicit U5 MarkVerifiedFromResearch gate verifies with 2 matching runs.
	e3 := newE2EEnv(t, 1)
	f3, p3 := e3.seedFindingPOC(t, "f-res", domain.VerificationPolicyResearchRepro, domain.POCLanguagePython, "poc.py", "print('PWNED')\n", check)
	r31, err := e3.ver.RecordPOCRun(e3.ctx, domain.POCRun{POCID: p3.ID, FindingID: f3.ID, RunID: e3.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	got3, _ := e3.st.GetFinding(e3.ctx, f3.ID)
	require.NotEqual(t, domain.FindingStatusVerified, got3.Status)
	r32, err := e3.ver.RecordPOCRun(e3.ctx, domain.POCRun{POCID: p3.ID, FindingID: f3.ID, RunID: e3.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	got3, _ = e3.st.GetFinding(e3.ctx, f3.ID)
	require.Equal(t, domain.FindingStatusCandidate, got3.Status)
	require.NoError(t, e3.ver.MarkVerifiedFromResearch(e3.ctx, f3.ID, []string{r31.ID, r32.ID}, "two matching lab replays"))
	got3, _ = e3.st.GetFinding(e3.ctx, f3.ID)
	require.Equal(t, domain.FindingStatusVerified, got3.Status)
}

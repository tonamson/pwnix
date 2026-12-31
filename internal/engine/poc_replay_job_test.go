package engine

import (
	"context"
	"errors"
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
	"pwnix/internal/report"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type engineFakePOCExecutor struct {
	mu    sync.Mutex
	calls []poc.SandboxRequest
	res   poc.SandboxResult
	err   error
}

func (f *engineFakePOCExecutor) RunPOC(ctx context.Context, req poc.SandboxRequest) (poc.SandboxResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	return f.res, f.err
}
func (f *engineFakePOCExecutor) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestSupervisorRequestReportProfileLanguageSummary(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run := domain.Run{ID: "run-sup-report", EngagementID: testEngagementID, Goal: "report", Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: *h.now}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	tools := &supervisorTools{engine: h.eng, threadID: "thread-r", engagementID: testEngagementID}
	// nil Reports fails clear.
	_, err := tools.RequestReport(h.ctx, run.ID, "bug_bounty", "en")
	require.Error(t, err)
	require.Contains(t, err.Error(), "report service is not configured")
	// Wire report service with deterministic fake narrator.
	narratorCalls := 0
	svc, _ := newTestReportService(t, h, func(ctx context.Context, req report.NarrativeRequest) (report.NarrativeResult, error) {
		narratorCalls++
		return report.NarrativeResult{Narrative: "Persistence and evasion activity was not performed.", Summary: "summary"}, nil
	})
	h.eng.Reports = svc
	summary, err := tools.RequestReport(h.ctx, run.ID, "apt_attack", "vi")
	require.NoError(t, err)
	require.Equal(t, "rendered", summary.Status)
	require.NotEmpty(t, summary.ReportRunID)
	require.Equal(t, run.ID, summary.RunID)
	require.Equal(t, "apt_attack", summary.Profile)
	require.Equal(t, "vi", summary.Language)
	require.Contains(t, summary.Link, "/reports?engagement_id="+testEngagementID)
	require.Contains(t, summary.Link, "report_run_id="+summary.ReportRunID)
	require.Equal(t, 1, narratorCalls)
	// Defaults to bug_bounty and the default report language (Vietnamese, the
	// operator-facing language — domain.DefaultReportLanguage).
	def, err := tools.RequestReport(h.ctx, run.ID, "", "")
	require.NoError(t, err)
	require.Equal(t, "bug_bounty", def.Profile)
	require.Equal(t, string(domain.DefaultReportLanguage), def.Language)
	// Invalid profile/language rejected.
	_, err = tools.RequestReport(h.ctx, run.ID, "pdf", "en")
	require.Error(t, err)
	_, err = tools.RequestReport(h.ctx, run.ID, "bug_bounty", "fr")
	require.Error(t, err)
	// Event report_requested no content.
	evs, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	found := false
	for _, ev := range evs {
		if ev.Kind == "report_requested" {
			require.NotContains(t, ev.PayloadJSON, "Persistence")
			if strings.Contains(ev.PayloadJSON, summary.ReportRunID) {
				found = true
			}
		}
	}
	require.True(t, found)
}

func TestPOCReplayJobApprovedSingleUse(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	art := &artifacts.Store{Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return *h.now }}
	ver := &verify.Service{Store: h.st, Now: func() time.Time { return *h.now }, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	red := vault.NewRedactor()
	exec := &engineFakePOCExecutor{res: poc.SandboxResult{ExitCode: 0, Stdout: []byte("PWNED"), ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true}}
	pocSvc, err := poc.NewService(poc.ServiceDeps{Store: h.st, Artifacts: art, Verify: ver, Redactor: red, Approvals: appr, Executor: exec, Scope: &poc.StoreScopeValidator{Store: h.st, Now: func() time.Time { return *h.now }}, Now: func() time.Time { return *h.now }, DefaultTimeout: 120 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local"})
	require.NoError(t, err)
	h.eng.POCs = pocSvc
	h.eng.Verify = ver
	h.eng.Approvals = appr
	h.eng.Redactor = red
	// Seed a verified finding + PoC + package.
	run := domain.Run{ID: "run-poc-job", EngagementID: testEngagementID, Goal: "poc", Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: *h.now}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	scriptArt, err := art.Put(h.ctx, run.ID, "poc_script", domain.ArtifactUntrusted, "text/x-python", []byte("print('PWNED')\n"))
	require.NoError(t, err)
	fnd := domain.Finding{ID: "f-job", EngagementID: testEngagementID, RunID: run.ID, NodeID: "n1", Title: "Verified", Severity: domain.SeverityHigh, Status: domain.FindingStatusVerified, Summary: "s", Impact: "i", Remediation: "r", MetadataJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now}
	require.NoError(t, h.st.CreateFinding(h.ctx, fnd))
	pocRow := domain.POC{ID: "poc-job", FindingID: fnd.ID, Title: "PoC", Language: domain.POCLanguagePython, ScriptArtifactID: scriptArt.ID, Entrypoint: "poc.py", ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`, Status: domain.POCStatusVerified, CreatedAt: *h.now, UpdatedAt: *h.now}
	require.NoError(t, h.st.CreatePOC(h.ctx, pocRow))
	_, row, _, err := pocSvc.BuildStorePackage(h.ctx, poc.BuildInput{EngagementID: testEngagementID, RunID: run.ID, FindingID: fnd.ID, POCID: pocRow.ID, RedactPII: true})
	require.NoError(t, err)
	apprRow, err := pocSvc.RequestReplayApproval(h.ctx, poc.ReplayApprovalRequest{EngagementID: testEngagementID, RunID: run.ID, FindingID: fnd.ID, POCID: pocRow.ID, PackageID: row.ID, Mode: domain.POCRunModeLabReplica, Interpreter: "python3"})
	require.NoError(t, err)
	_, err = appr.Decide(h.ctx, apprRow.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	payload := POCReplayPayload{EngagementID: testEngagementID, RunID: run.ID, FindingID: fnd.ID, POCID: pocRow.ID, PackageID: row.ID, Mode: string(domain.POCRunModeLabReplica), Interpreter: "python3", ApprovalID: apprRow.ID, ApprovalHash: apprRow.InvocationHash, ReplayRequestID: "replay-job-1"}
	jobID, err := h.eng.EnqueuePOCReplay(h.ctx, payload)
	require.NoError(t, err)
	job, err := h.q.Claim(h.ctx, "test-worker", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, jobID, job.ID)
	require.Equal(t, JobKindPOCReplay, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.Equal(t, 1, exec.count())
	// Replay called through job marked finding verified and created evidence/event.
	runs, err := h.st.ListPOCRunByPOC(h.ctx, pocRow.ID)
	require.NoError(t, err)
	require.NotEmpty(t, runs)
	foundPass := false
	for _, r := range runs {
		if r.Result == domain.POCRunResultPass {
			foundPass = true
		}
	}
	require.True(t, foundPass)
	// Duplicate job with same replay_request_id fails closed with no extra executor call.
	require.ErrorIs(t, h.eng.ExecutePOCReplay(h.ctx, payload), poc.ErrApprovalConsumed)
	require.Equal(t, 1, exec.count())
	// Invalid approval hash rejected without executor call.
	bad := payload
	bad.ReplayRequestID = "replay-job-bad"
	bad.ApprovalHash = strings.Repeat("0", 64)
	require.Error(t, h.eng.ExecutePOCReplay(h.ctx, bad))
	require.Equal(t, 1, exec.count())
	// Missing POC service fails closed.
	h.eng.POCs = nil
	require.Error(t, h.eng.ExecutePOCReplay(h.ctx, payload))
	_ = errors.New
}

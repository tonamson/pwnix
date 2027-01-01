package engine

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// retestEnv wires a harness with a real PoC service and seeds an engagement,
// run and finding. seedHTTPPOC / seedPythonPOC add a PoC; lab toggles the
// environment + auto-approve policy.
type retestEnv struct {
	h    *harness
	art  *artifacts.Store
	run  domain.Run
	find domain.Finding
}

func newRetestEnv(t *testing.T, lab bool) *retestEnv {
	t.Helper()
	h := newHarness(t)
	h.seedEngagement()

	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	if lab {
		eng.Environment = domain.EnvironmentLab
	} else {
		eng.Environment = domain.EnvironmentProduction
	}
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:         testEngagementID,
		AutoApproveHTTPFetch: lab,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-retest-ip", EngagementID: testEngagementID, Type: domain.ScopeIP,
		Value: "172.31.240.10", CreatedAt: *h.now,
	}))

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

	// The goal names a non-loopback in-scope target so trustedLabReplayTarget
	// resolves without scope rules.
	run := domain.Run{ID: "run-retest", EngagementID: testEngagementID, Goal: "Pentest http://172.31.240.10:3000/", Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: *h.now}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	fnd := domain.Finding{ID: "f-retest", EngagementID: testEngagementID, RunID: run.ID, NodeID: "n1", Title: "SQLi", Severity: domain.SeverityHigh, Status: domain.FindingStatusVerified, Summary: "s", Impact: "i", Remediation: "r", MetadataJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now}
	require.NoError(t, h.st.CreateFinding(h.ctx, fnd))

	return &retestEnv{h: h, art: art, run: run, find: fnd}
}

func (env *retestEnv) seedHTTPPOC(t *testing.T, id string, created time.Time) {
	t.Helper()
	scriptArt, err := env.art.Put(env.h.ctx, env.run.ID, "poc_http", domain.ArtifactUntrusted, "text/plain", []byte("GET / HTTP/1.1\nHost: {{PWNIX_POC_TARGET}}\n\n"))
	require.NoError(t, err)
	require.NoError(t, env.h.st.CreatePOC(env.h.ctx, domain.POC{
		ID: id, FindingID: env.find.ID, Title: "PoC", Language: domain.POCLanguageHTTP,
		ScriptArtifactID: scriptArt.ID, Entrypoint: "poc.http",
		ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`, Status: domain.POCStatusVerified,
		CreatedAt: created, UpdatedAt: created,
	}))
}

func (env *retestEnv) seedPythonPOC(t *testing.T, id string) {
	t.Helper()
	scriptArt, err := env.art.Put(env.h.ctx, env.run.ID, "poc_py", domain.ArtifactUntrusted, "text/x-python", []byte("print('PWNED')\n"))
	require.NoError(t, err)
	require.NoError(t, env.h.st.CreatePOC(env.h.ctx, domain.POC{
		ID: id, FindingID: env.find.ID, Title: "PoC", Language: domain.POCLanguagePython,
		ScriptArtifactID: scriptArt.ID, Entrypoint: "poc.py",
		ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`, Status: domain.POCStatusVerified,
		CreatedAt: *env.h.now, UpdatedAt: *env.h.now,
	}))
}

func (env *retestEnv) queuedReplay(t *testing.T) bool {
	t.Helper()
	job, err := env.h.q.Claim(env.h.ctx, "retest-test-worker", time.Minute)
	require.NoError(t, err)
	if job == nil {
		return false
	}
	require.Equal(t, JobKindPOCReplay, job.Kind)
	return true
}

func TestRetestFindingLabAutoApprovesAndEnqueues(t *testing.T) {
	env := newRetestEnv(t, true)
	env.seedHTTPPOC(t, "poc-http-1", *env.h.now)

	res, err := env.h.eng.RetestFinding(env.h.ctx, env.find.ID)
	require.NoError(t, err)
	require.False(t, res.Pending)
	require.NotEmpty(t, res.ReplayRequestID)
	require.NotEmpty(t, res.ApprovalID)

	appr, err := env.h.st.GetApproval(env.h.ctx, res.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, appr.Status)

	require.True(t, env.queuedReplay(t), "a poc_replay job should be queued")
}

func TestRetestFindingRealTargetLeavesPending(t *testing.T) {
	env := newRetestEnv(t, false)
	env.seedHTTPPOC(t, "poc-http-1", *env.h.now)

	res, err := env.h.eng.RetestFinding(env.h.ctx, env.find.ID)
	require.NoError(t, err)
	require.True(t, res.Pending)
	require.NotEmpty(t, res.ApprovalID)
	require.Empty(t, res.ReplayRequestID)

	require.False(t, env.queuedReplay(t), "no poc_replay job should be queued for a real target")
}

func TestRetestFindingPicksNewestHTTPPOC(t *testing.T) {
	env := newRetestEnv(t, true)
	env.seedHTTPPOC(t, "poc-http-old", env.h.now.Add(-time.Hour))
	env.seedHTTPPOC(t, "poc-http-new", *env.h.now)

	res, err := env.h.eng.RetestFinding(env.h.ctx, env.find.ID)
	require.NoError(t, err)
	require.False(t, res.Pending)
	require.NotEmpty(t, res.ReplayRequestID)
}

func TestRetestFindingNoPOCReturnsErr(t *testing.T) {
	env := newRetestEnv(t, true)
	_, err := env.h.eng.RetestFinding(env.h.ctx, env.find.ID)
	require.ErrorIs(t, err, ErrRetestNoPOC)
}

// claimReplay claims the next poc_replay job and decodes its payload.
func (env *retestEnv) claimReplay(t *testing.T) (POCReplayPayload, bool) {
	t.Helper()
	job, err := env.h.q.Claim(env.h.ctx, "retest-test-worker", time.Minute)
	require.NoError(t, err)
	if job == nil {
		return POCReplayPayload{}, false
	}
	require.Equal(t, JobKindPOCReplay, job.Kind)
	p, err := decodePOCReplayJobPayload(job.Payload)
	require.NoError(t, err)
	return p, true
}

func TestRetestFindingScriptPOCLabReplica(t *testing.T) {
	env := newRetestEnv(t, true)
	env.seedPythonPOC(t, "poc-py-1")

	res, err := env.h.eng.RetestFinding(env.h.ctx, env.find.ID)
	require.NoError(t, err)
	require.False(t, res.Pending)
	require.NotEmpty(t, res.ReplayRequestID)
	require.NotEmpty(t, res.ApprovalID)

	p, ok := env.claimReplay(t)
	require.True(t, ok, "a poc_replay job should be queued")
	require.Equal(t, string(domain.POCRunModeLabReplica), p.Mode)
	require.True(t, p.Retest, "retest flag must be set so the outcome is logged")
	require.Empty(t, p.TargetRef, "lab_replica must not carry a target ref")
}

func TestRetestFindingScriptPOCRealTargetLeavesPending(t *testing.T) {
	env := newRetestEnv(t, false)
	env.seedPythonPOC(t, "poc-py-1")

	res, err := env.h.eng.RetestFinding(env.h.ctx, env.find.ID)
	require.NoError(t, err)
	require.True(t, res.Pending)
	require.NotEmpty(t, res.ApprovalID)
	require.Empty(t, res.ReplayRequestID)

	require.False(t, env.queuedReplay(t), "no poc_replay job should be queued for a real target")
}

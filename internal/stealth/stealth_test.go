package stealth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/stealth"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeStealthExec struct {
	mu            sync.Mutex
	reqs          []stealth.CommandRequest
	applyResult   stealth.CommandResult
	restoreResult stealth.CommandResult
	applyErr      error
	restoreErr    error
}

func (f *fakeStealthExec) ExecuteStealth(ctx context.Context, req stealth.CommandRequest) (stealth.CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if req.Phase == "restore" {
		return f.restoreResult, f.restoreErr
	}
	return f.applyResult, f.applyErr
}

type stealthEnv struct {
	t      *testing.T
	ctx    context.Context
	now    time.Time
	st     *store.Store
	arts   *artifacts.Store
	exec   *fakeStealthExec
	svc    *stealth.Service
	secret string
}

func newStealthEnv(t *testing.T) *stealthEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "stealth.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-stealth", Name: "Stealth", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-stealth", EngagementID: "eng-stealth", Goal: "stealth", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	exec := &fakeStealthExec{}
	svc, err := stealth.NewService(exec, st, func() time.Time { return now })
	require.NoError(t, err)
	secret := "PWNIX-STEALTH-SECRET-SENTINEL"
	red := vault.NewRedactor()
	red.AddSecret(secret)
	svc.Redactor = red
	svc.Artifacts = arts
	exec.applyResult = stealth.CommandResult{ExitCode: 0, Output: "applied output token=" + secret, AttestationJSON: `{"note":"` + secret + `"}`}
	exec.restoreResult = stealth.CommandResult{ExitCode: 0, Output: "restore ok " + secret}
	return &stealthEnv{t: t, ctx: ctx, now: now, st: st, arts: arts, exec: exec, svc: svc, secret: secret}
}

func validProfile() stealth.Profile {
	return stealth.Profile{
		EngagementID: "eng-stealth", ActionClasses: []string{domain.APTActionClassStealthEvasion},
		AllowedActions: []stealth.Action{stealth.ActionAMSIPatch, stealth.ActionProcessInject, stealth.ActionInMemoryExec, stealth.ActionLogTamper},
		AutoApproval:   false,
	}
}

func validRequest(action stealth.Action) stealth.Request {
	return stealth.Request{
		EngagementID: "eng-stealth", RunID: "run-stealth", TargetID: "target-1",
		SessionID: "sess-1", Platform: "windows", Action: action,
	}
}

func TestStealthActionCatalogMapping(t *testing.T) {
	require.NoError(t, stealth.ValidateActionCatalog())
	cat := stealth.ActionCatalog()
	require.Len(t, cat, 8)
	seen := map[stealth.Action]bool{}
	for _, spec := range cat {
		require.False(t, seen[spec.Action], spec.Action)
		seen[spec.Action] = true
		require.NotEmpty(t, spec.TechniqueID)
		tech, ok := playbooks.LookupTechnique(spec.TechniqueID)
		require.True(t, ok, "action %s technique %s must exist in playbook catalog", spec.Action, spec.TechniqueID)
		require.Equal(t, spec.Tactic, tech.Tactic)
		require.NotEmpty(t, spec.Platforms)
		require.NotEmpty(t, spec.Description)
		got, ok := stealth.LookupAction(spec.Action)
		require.True(t, ok)
		require.Equal(t, spec, got)
		platforms, ok := stealth.SupportedPlatforms(spec.Action)
		require.True(t, ok)
		require.Equal(t, spec.Platforms, platforms)
	}
	for _, action := range []string{"amsi_patch", "etw_patch", "process_inject", "log_tamper", "log_clear", "hook_evasion", "in_memory_exec", "obfuscate_loader"} {
		require.True(t, seen[stealth.Action(action)], action)
		a, err := stealth.ActionFromString(action)
		require.NoError(t, err)
		require.Equal(t, stealth.Action(action), a)
	}
	for _, bad := range []string{"process_kill", "host_command", "", "rm -rf"} {
		_, err := stealth.ActionFromString(bad)
		require.ErrorIs(t, err, stealth.ErrUnsupportedAction)
	}
	_, ok := stealth.LookupAction("process_kill")
	require.False(t, ok)
}

func TestStealthRestorePlanAndValidation(t *testing.T) {
	plan, err := stealth.RestorePlanFor(stealth.ActionAMSIPatch, "windows")
	require.NoError(t, err)
	require.True(t, plan.Required)
	require.Len(t, plan.Steps, 1)
	require.Equal(t, "restore_amsi_patch", plan.Steps[0].RestoreMode)
	require.Equal(t, "T1562.001", plan.Steps[0].TechniqueID)
	require.NoError(t, plan.Validate())
	_, err = stealth.RestorePlanFor(stealth.ActionAMSIPatch, "linux")
	require.ErrorIs(t, err, stealth.ErrUnsupportedPlatform)
	_, err = stealth.RestorePlanFor(stealth.ActionProcessInject, "windows")
	require.ErrorIs(t, err, stealth.ErrRestoreNotAvailable)
	_, err = stealth.RestorePlanFor(stealth.Action("process_kill"), "windows")
	require.ErrorIs(t, err, stealth.ErrUnsupportedAction)
	bad := plan
	bad.Steps[0].RestoreMode = "rm -rf /"
	require.Error(t, bad.Validate())
	bad = plan
	bad.Steps[0].TechniqueID = "T9999"
	require.Error(t, bad.Validate())
}

func TestStealthServiceProfileApprovalRedactionAudit(t *testing.T) {
	env := newStealthEnv(t)
	// Invalid profiles/actions/requests fail closed.
	badProfile := validProfile()
	badProfile.ActionClasses = []string{"other"}
	require.Error(t, badProfile.Validate())
	badProfile = validProfile()
	badProfile.AllowedActions = nil
	require.Error(t, badProfile.Validate())
	badProfile = validProfile()
	badProfile.AllowedActions = []stealth.Action{stealth.ActionAMSIPatch, stealth.ActionAMSIPatch}
	require.Error(t, badProfile.Validate())
	badProfile = validProfile()
	badProfile.AllowedActions = []stealth.Action{"process_kill"}
	require.ErrorIs(t, badProfile.Validate(), stealth.ErrUnsupportedAction)
	_, err := env.svc.Run(env.ctx, validRequest("process_kill"), validProfile(), nil)
	require.ErrorIs(t, err, stealth.ErrUnsupportedAction)
	_, err = env.svc.Run(env.ctx, stealth.Request{EngagementID: "eng-stealth", RunID: "run-stealth", TargetID: "target-1", SessionID: "sess-1", Platform: "linux", Action: stealth.ActionAMSIPatch}, validProfile(), nil)
	require.ErrorIs(t, err, stealth.ErrUnsupportedPlatform)
	denyProfile := validProfile()
	denyProfile.AllowedActions = []stealth.Action{stealth.ActionProcessInject}
	_, err = env.svc.Run(env.ctx, validRequest(stealth.ActionLogClear), denyProfile, nil)
	require.ErrorIs(t, err, stealth.ErrActionDenied)
	wrongEng := validProfile()
	wrongEng.EngagementID = "eng-other"
	_, err = env.svc.Run(env.ctx, validRequest(stealth.ActionAMSIPatch), wrongEng, nil)
	require.ErrorIs(t, err, stealth.ErrActionDenied)
	require.Empty(t, env.exec.reqs)

	// Step-up approval required and error fails closed before executor.
	_, err = env.svc.Run(env.ctx, validRequest(stealth.ActionProcessInject), validProfile(), nil)
	require.ErrorIs(t, err, stealth.ErrApprovalRequired)
	_, err = env.svc.Run(env.ctx, validRequest(stealth.ActionProcessInject), validProfile(), func(context.Context, stealth.ApprovalRequest) error {
		return errors.New("operator denied")
	})
	require.ErrorIs(t, err, stealth.ErrApprovalRequired)
	require.Empty(t, env.exec.reqs)

	// Step-up approved action succeeds, redacts secrets and records audit.
	res, err := env.svc.Run(env.ctx, validRequest(stealth.ActionProcessInject), validProfile(), func(_ context.Context, ar stealth.ApprovalRequest) error {
		require.Equal(t, stealth.ActionProcessInject, ar.Action)
		require.Equal(t, "T1055", ar.TechniqueID)
		require.Equal(t, "windows", ar.Platform)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, "applied", res.Metrics.Status)
	require.Equal(t, "step_up", res.Metrics.ApprovalMode)
	require.Equal(t, 0, res.Metrics.ExitCode)
	require.False(t, res.Metrics.RestoreAttempted)
	require.NoError(t, res.Metrics.Validate())
	require.Len(t, env.exec.reqs, 1)
	require.Equal(t, "apply", env.exec.reqs[0].Phase)
	require.Equal(t, stealth.ActionProcessInject, env.exec.reqs[0].Action)
	require.Empty(t, env.exec.reqs[0].RestoreMode)
	require.NotContains(t, res.Output, env.secret)
	require.NotContains(t, res.AttestationJSON, env.secret)
	require.NotEmpty(t, res.RecordID)
	require.NotEmpty(t, res.AttestationArtifactID)
	artData, _, err := env.arts.Read(env.ctx, res.AttestationArtifactID, 1<<20)
	require.NoError(t, err)
	require.NotContains(t, string(artData), env.secret)
	require.Contains(t, string(artData), "process_inject")

	// Durable stealth record row exists with metadata.
	var status, approvalID, artifactID string
	err = env.st.DB().QueryRowContext(env.ctx, `SELECT status, approval_id, artifact_id FROM apt_stealth_actions WHERE id=?`, res.RecordID).Scan(&status, &approvalID, &artifactID)
	require.NoError(t, err)
	require.Equal(t, "applied", status)
	require.Equal(t, "step_up", approvalID)
	require.Equal(t, res.AttestationArtifactID, artifactID)

	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-stealth", Kind: "m12_stealth_action", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, env.secret)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, "process_inject", payload["action"])
	require.Equal(t, "applied", payload["status"])
	require.Equal(t, "step_up", payload["approval_mode"])
	require.Equal(t, res.RecordID, payload["record_id"])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Auto-approval profile skips approval callback.
	env.exec.mu.Lock()
	env.exec.reqs = nil
	env.exec.mu.Unlock()
	autoProfile := validProfile()
	autoProfile.AutoApproval = true
	called := 0
	resAuto, err := env.svc.Run(env.ctx, validRequest(stealth.ActionInMemoryExec), autoProfile, func(context.Context, stealth.ApprovalRequest) error {
		called++
		return errors.New("should not be called")
	})
	require.NoError(t, err)
	require.Equal(t, 0, called)
	require.Equal(t, "auto", resAuto.Metrics.ApprovalMode)
	require.Equal(t, "applied", resAuto.Metrics.Status)
	require.Equal(t, "auto", resAuto.ApprovalID)
}

func TestStealthRestoreRequiredOptionalAndFailure(t *testing.T) {
	env := newStealthEnv(t)
	profile := validProfile()
	profile.AllowedActions = []stealth.Action{stealth.ActionAMSIPatch, stealth.ActionProcessInject}
	profile.RequireRestore = true
	req := validRequest(stealth.ActionAMSIPatch)
	req.ApprovalID = "apr-1"
	profile.AutoApproval = true
	res, err := env.svc.Run(env.ctx, req, profile, nil)
	require.NoError(t, err)
	require.Equal(t, "reverted", res.Metrics.Status)
	require.True(t, res.Metrics.RestoreAttempted)
	require.Equal(t, 0, res.Metrics.RestoreExitCode)
	require.Len(t, env.exec.reqs, 2)
	require.Equal(t, "apply", env.exec.reqs[0].Phase)
	require.Equal(t, "restore", env.exec.reqs[1].Phase)
	require.Equal(t, "restore_amsi_patch", env.exec.reqs[1].RestoreMode)
	require.Equal(t, "T1562.001", env.exec.reqs[1].TechniqueID)
	require.True(t, env.exec.reqs[0].Elevation)

	// Optional restore via request.Restore true even when profile doesn't require.
	env.exec.mu.Lock()
	env.exec.reqs = nil
	env.exec.mu.Unlock()
	optionalProfile := validProfile()
	optionalProfile.AllowedActions = []stealth.Action{stealth.ActionLogTamper}
	optionalProfile.AutoApproval = true
	optReq := validRequest(stealth.ActionLogTamper)
	optReq.Restore = true
	resOpt, err := env.svc.Run(env.ctx, optReq, optionalProfile, nil)
	require.NoError(t, err)
	require.Equal(t, "reverted", resOpt.Metrics.Status)
	require.Len(t, env.exec.reqs, 2)

	// No restore requested for a restorable action still works (applied).
	env.exec.mu.Lock()
	env.exec.reqs = nil
	env.exec.mu.Unlock()
	noRestoreProfile := validProfile()
	noRestoreProfile.AutoApproval = true
	resNoRestore, err := env.svc.Run(env.ctx, validRequest(stealth.ActionLogTamper), noRestoreProfile, nil)
	require.NoError(t, err)
	require.Equal(t, "applied", resNoRestore.Metrics.Status)
	require.False(t, resNoRestore.Metrics.RestoreAttempted)
	require.Len(t, env.exec.reqs, 1)

	// Restore failure returns ErrRestoreFailed and records failed event/row.
	env.exec.mu.Lock()
	env.exec.reqs = nil
	env.exec.restoreResult = stealth.CommandResult{ExitCode: 7, Output: "restore failed"}
	env.exec.mu.Unlock()
	_, err = env.svc.Run(env.ctx, req, profile, nil)
	require.ErrorIs(t, err, stealth.ErrRestoreFailed)
	require.Len(t, env.exec.reqs, 2)
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-stealth", Kind: "m12_stealth_action", Limit: 100})
	require.NoError(t, err)
	foundFailed := false
	for _, ev := range events {
		if strings.Contains(ev.PayloadJSON, `"status":"failed"`) {
			foundFailed = true
			require.NotContains(t, ev.PayloadJSON, env.secret)
		}
	}
	require.True(t, foundFailed)
	env.exec.mu.Lock()
	env.exec.restoreResult = stealth.CommandResult{ExitCode: 0, Output: "restore ok"}
	env.exec.mu.Unlock()

	// Apply failure returns ErrActionFailed, no restore call and failed row.
	env.exec.mu.Lock()
	env.exec.reqs = nil
	env.exec.applyResult = stealth.CommandResult{ExitCode: 2, Output: "apply failed " + env.secret}
	env.exec.mu.Unlock()
	_, err = env.svc.Run(env.ctx, validRequest(stealth.ActionProcessInject), validProfileWithAuto(), nil)
	require.ErrorIs(t, err, stealth.ErrActionFailed)
	require.Len(t, env.exec.reqs, 1)
	require.Equal(t, "apply", env.exec.reqs[0].Phase)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Restore plan unavailable for non-restorable action when explicitly requested.
	env.exec.mu.Lock()
	env.exec.applyResult = stealth.CommandResult{ExitCode: 0, Output: "applied"}
	env.exec.mu.Unlock()
	_, err = env.svc.Run(env.ctx, stealth.Request{
		EngagementID: "eng-stealth", RunID: "run-stealth", TargetID: "target-1",
		SessionID: "sess-1", Platform: "windows", Action: stealth.ActionProcessInject, Restore: true,
	}, validProfileWithAuto(), nil)
	require.ErrorIs(t, err, stealth.ErrRestoreNotAvailable)
}

func validProfileWithAuto() stealth.Profile {
	p := validProfile()
	p.AutoApproval = true
	p.AllowedActions = []stealth.Action{stealth.ActionProcessInject, stealth.ActionInMemoryExec, stealth.ActionAMSIPatch, stealth.ActionLogTamper}
	return p
}

func TestStealthNoHostExecutionSource(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		src := string(raw)
		for _, forbidden := range []string{"os/exec", "exec.Command", "syscall.Exec", "os.WriteFile", "net.Dial", "net/http"} {
			require.NotContains(t, src, forbidden, "%s contains forbidden host interaction %s", file, forbidden)
		}
	}
	_, err = stealth.NewService(nil, nil, nil)
	require.Error(t, err)
	var _ = bytes.Equal
}

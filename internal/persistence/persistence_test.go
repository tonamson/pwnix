package persistence

import (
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

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeExecutor struct {
	mu          sync.Mutex
	platform    string
	cmds        []Command
	files       map[string]string
	present     bool
	installExit int
	verifyExit  int
	removeExit  int
	failNext    error
}

func newFakeExecutor(platform string) *fakeExecutor {
	return &fakeExecutor{platform: platform, files: map[string]string{}}
}

func (f *fakeExecutor) Execute(ctx context.Context, cmd Command) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := validateStepForPlatform(f.platform, cmd.Step); err != nil {
		return Result{ExitCode: 1}, err
	}
	f.cmds = append(f.cmds, cmd)
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return Result{ExitCode: 1}, err
	}
	for _, op := range cmd.Step.Files {
		if op.Remove {
			delete(f.files, op.Path)
		} else {
			f.files[op.Path] = op.Content
		}
	}
	switch cmd.Step.Phase {
	case PhaseInstall:
		f.present = true
		if f.installExit != 0 {
			return Result{ExitCode: f.installExit, Stderr: "install failed"}, nil
		}
	case PhaseVerify:
		if f.verifyExit != 0 {
			return Result{ExitCode: f.verifyExit, Stderr: "verify failed"}, nil
		}
		if !f.present {
			return Result{ExitCode: 1, Stdout: "missing"}, nil
		}
	case PhaseRemove:
		if f.removeExit != 0 {
			return Result{ExitCode: f.removeExit, Stderr: "remove failed"}, nil
		}
		f.present = false
	}
	return Result{ExitCode: 0}, nil
}

func (f *fakeExecutor) snapshot() []Command {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Command(nil), f.cmds...)
}

func (f *fakeExecutor) argvByPhase(phase string) [][]string {
	var out [][]string
	for _, c := range f.snapshot() {
		if c.Step.Phase == phase && len(c.Step.Argv) > 0 {
			out = append(out, append([]string(nil), c.Step.Argv...))
		}
	}
	return out
}

func baseSpec(method Method, platform string) Spec {
	return Spec{
		ID: "pers-1", EngagementID: "eng-1", RunID: "run-1", ImplantID: "imp-1",
		TargetID: "target-1", Platform: platform, Method: method, Name: "pwnix-agent",
		IntervalSeconds: 60, TTLSeconds: 3600, SelfHeal: true,
		ConfigRef: "/var/lib/pwnix-agent/agent.sealed",
	}
}

func validSpecFor(method Method) Spec {
	info, _ := MethodInfoFor(method)
	spec := baseSpec(method, info.Platform)
	if info.Platform == "windows" {
		spec.ConfigRef = `C:\ProgramData\PwnixAgent\agent.sealed`
	}
	return spec
}

func validTarget(platform string) Target {
	return Target{
		ID: "target-1", Platform: platform, SessionID: "sess-1",
		Address: "10.10.0.5", ScopeTarget: "10.10.0.5", Port: 445,
	}
}

func newPersistenceStore(t *testing.T) (*store.Store, context.Context, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "persistence.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "Lab", Client: "Acme", ContractRef: "C-1", AuthorizedBy: "tester",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-1", EngagementID: "eng-1", Goal: "test", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-cidr", EngagementID: "eng-1", Type: domain.ScopeCIDR,
		Value: "10.10.0.0/24", CreatedAt: now,
	}))
	return st, ctx, now
}

func TestSpecStrictDecodeValidationAndNoSecrets(t *testing.T) {
	for _, method := range MethodsForPlatform("linux") {
		spec := validSpecFor(method)
		require.NoError(t, spec.Validate(), method)
	}
	for _, method := range append(MethodsForPlatform("windows"), MethodsForPlatform("darwin")...) {
		spec := validSpecFor(method)
		require.NoError(t, spec.Validate(), method)
	}
	spec := validSpecFor(MethodSystemdUser)
	raw, _ := json.Marshal(spec)
	decoded, err := DecodeSpec(raw)
	require.NoError(t, err)
	require.Equal(t, spec, decoded)

	// Strict decode rejects unknown fields including secret-looking fields.
	for _, raw := range []string{
		`{"id":"x","token":"SECRET-SENTINEL"}`,
		`{"id":"x","password":"SECRET-SENTINEL"}`,
		`{"id":"x","secret":"SECRET-SENTINEL"}`,
		string(raw) + `{"extra":true}`,
	} {
		_, err := DecodeSpec([]byte(raw))
		require.Error(t, err, raw)
	}
	_, err = DecodeSpec(nil)
	require.Error(t, err)
	_, err = DecodeSpec([]byte(strings.Repeat("a", maxSpecJSONBytes+1)))
	require.Error(t, err)

	bad := spec
	bad.Method = MethodSystemdUser
	bad.Platform = "windows"
	require.Error(t, bad.Validate())
	bad = spec
	bad.Name = "Bad Name!"
	require.Error(t, bad.Validate())
	bad = spec
	bad.IntervalSeconds = 1
	require.Error(t, bad.Validate())
	bad = spec
	bad.TTLSeconds = 10
	require.Error(t, bad.Validate())
	bad = spec
	bad.ConfigRef = "/tmp/agent.sealed"
	require.Error(t, bad.Validate())
	bad = spec
	bad.ConfigRef = "/var/lib/pwnix-agent/../etc/agent.sealed"
	require.Error(t, bad.Validate())
	bad = spec
	bad.ConfigRef = "/var/lib/pwnix-agent/token=abc.sealed"
	require.Error(t, bad.Validate())
	bad = spec
	bad.ConfigRef = "/var/lib/pwnix-agent/agent.txt"
	require.Error(t, bad.Validate())
	bad = spec
	bad.ConfigSHA256 = "short"
	require.Error(t, bad.Validate())
	bad = spec
	bad.ID = "bad id"
	require.Error(t, bad.Validate())
	winspec := validSpecFor(MethodWindowsRegistryRun)
	bad = winspec
	bad.ConfigRef = `C:\Windows\System32\agent.sealed`
	require.Error(t, bad.Validate())
}

func TestPlansForAllMethodsAndFixedAllowlist(t *testing.T) {
	all := append(append(MethodsForPlatform("linux"), MethodsForPlatform("windows")...), MethodsForPlatform("darwin")...)
	require.Len(t, all, 12)
	for _, method := range all {
		spec := validSpecFor(method)
		plan, err := BuildPlan(spec)
		require.NoError(t, err, method)
		require.NoError(t, ValidatePlan(plan), method)
		plan2, err := BuildPlan(spec)
		require.NoError(t, err)
		require.Equal(t, plan, plan2, "plan must be deterministic")
		phases := map[string]bool{}
		for _, step := range plan.Steps {
			phases[step.Phase] = true
		}
		require.True(t, phases[PhaseInstall], method)
		require.True(t, phases[PhaseVerify], method)
		require.True(t, phases[PhaseRemove], method)
		require.NotEmpty(t, plan.RollbackArgv(), method)
		raw, _ := json.Marshal(plan)
		require.NotContains(t, string(raw), "password=", method)
		require.NotContains(t, string(raw), "token=", method)
		require.NotContains(t, string(raw), "secret=", method)
	}

	// Representative exact definitions and command shapes.
	linuxSystem := validSpecFor(MethodSystemdUser)
	plan, _ := BuildPlan(linuxSystem)
	require.Equal(t, "/etc/systemd/user/pwnix-agent.service", plan.Steps[0].Files[0].Path)
	require.Contains(t, plan.Steps[0].Files[0].Content, "ExecStart=/usr/local/bin/pwnix-implant -config /var/lib/pwnix-agent/agent.sealed")
	require.Equal(t, []string{"systemctl", "--user", "enable", "--now", "pwnix-agent.service"}, plan.Steps[2].Argv)
	require.Equal(t, []string{"systemctl", "--user", "is-enabled", "pwnix-agent.service"}, plan.Steps[3].Argv)
	require.Equal(t, []string{"systemctl", "--user", "disable", "--now", "pwnix-agent.service"}, plan.Steps[4].Argv)

	system := validSpecFor(MethodSystemdSystem)
	plan, _ = BuildPlan(system)
	require.Equal(t, []string{"systemctl", "daemon-reload"}, plan.Steps[1].Argv)
	require.NotContains(t, plan.Steps[1].Argv, "--user")

	cronUser := validSpecFor(MethodCronUser)
	plan, _ = BuildPlan(cronUser)
	require.Equal(t, "/tmp/pwnix-cron-pwnix-agent.cron", plan.Steps[0].Files[0].Path)
	require.Contains(t, plan.Steps[0].Files[0].Content, "@reboot /usr/local/bin/pwnix-implant -config")
	require.Equal(t, []string{"crontab", "/tmp/pwnix-cron-pwnix-agent.cron"}, plan.Steps[1].Argv)
	require.Equal(t, []string{"crontab", "-r"}, plan.Steps[3].Argv)

	cronSys := validSpecFor(MethodCronSystem)
	plan, _ = BuildPlan(cronSys)
	require.Equal(t, "/etc/cron.d/pwnix-pwnix-agent", plan.Steps[0].Files[0].Path)
	require.Contains(t, plan.Steps[0].Files[0].Content, "@reboot root /usr/local/bin/pwnix-implant")

	initPlan, _ := BuildPlan(validSpecFor(MethodInitScript))
	require.Equal(t, "/etc/init.d/pwnix-pwnix-agent", initPlan.Steps[0].Files[0].Path)
	require.Equal(t, []string{"update-rc.d", "pwnix-pwnix-agent", "defaults"}, initPlan.Steps[1].Argv)
	require.Equal(t, []string{"/etc/init.d/pwnix-pwnix-agent", "start"}, initPlan.Steps[2].Argv)

	winsched, _ := BuildPlan(validSpecFor(MethodWindowsScheduled))
	require.Equal(t, `C:\ProgramData\PwnixAgent\pwnix-agent.xml`, winsched.Steps[0].Files[0].Path)
	require.Contains(t, winsched.Steps[0].Files[0].Content, `C:\ProgramData\PwnixAgent\pwnix-implant.exe`)
	require.Equal(t, []string{"schtasks.exe", "/Create", "/TN", "pwnix-agent", "/XML", `C:\ProgramData\PwnixAgent\pwnix-agent.xml`, "/F"}, winsched.Steps[1].Argv)

	winsvc, _ := BuildPlan(validSpecFor(MethodWindowsService))
	require.Equal(t, "sc.exe", winsvc.Steps[0].Argv[0])
	require.Contains(t, winsvc.Steps[0].Argv, "binPath=")

	wmi, _ := BuildPlan(validSpecFor(MethodWindowsWMI))
	require.Equal(t, `C:\ProgramData\PwnixAgent\pwnix-agent-wmi.ps1`, wmi.Steps[0].Files[0].Path)
	require.Equal(t, "powershell.exe", wmi.Steps[1].Argv[0])
	require.Equal(t, "-Mode", wmi.Steps[1].Argv[7])
	require.Equal(t, "install", wmi.Steps[1].Argv[8])
	require.Equal(t, `C:\ProgramData\PwnixAgent\agent.sealed`, validSpecFor(MethodWindowsWMI).ConfigRef)

	regRun, _ := BuildPlan(validSpecFor(MethodWindowsRegistryRun))
	require.Equal(t, []string{"reg.exe", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "pwnix-agent", "/t", "REG_SZ", "/d", `C:\ProgramData\PwnixAgent\pwnix-implant.exe -config C:\ProgramData\PwnixAgent\agent.sealed`, "/f"}, regRun.Steps[0].Argv)

	regSvc, _ := BuildPlan(validSpecFor(MethodWindowsRegistrySvc))
	require.Equal(t, []string{"reg.exe", "add", `HKLM\SYSTEM\CurrentControlSet\Services\pwnix-agent`, "/v", "ImagePath", "/t", "REG_EXPAND_SZ", "/d", `C:\ProgramData\PwnixAgent\pwnix-implant.exe -config C:\ProgramData\PwnixAgent\agent.sealed`, "/f"}, regSvc.Steps[0].Argv)

	agentPlan, _ := BuildPlan(validSpecFor(MethodLaunchdAgent))
	require.Equal(t, "/Library/LaunchAgents/pwnix-agent.plist", agentPlan.Steps[0].Files[0].Path)
	require.Contains(t, agentPlan.Steps[0].Files[0].Content, "/usr/local/bin/pwnix-implant")
	require.Equal(t, []string{"launchctl", "load", "-w", "/Library/LaunchAgents/pwnix-agent.plist"}, agentPlan.Steps[1].Argv)
	daemonPlan, _ := BuildPlan(validSpecFor(MethodLaunchdDaemon))
	require.Equal(t, "/Library/LaunchDaemons/pwnix-agent.plist", daemonPlan.Steps[0].Files[0].Path)

	// Fixed allowlist rejects arbitrary host/shell commands and secret writes.
	for _, tc := range []struct {
		platform string
		argv     []string
	}{
		{"linux", []string{"sh", "-c", "id"}},
		{"linux", []string{"/bin/bash", "-c", "rm -rf /"}},
		{"linux", []string{"systemctl", "disable", "x; rm -rf /"}},
		{"linux", []string{"curl", "http://evil"}},
		{"windows", []string{"cmd.exe", "/c", "whoami"}},
		{"windows", []string{"powershell.exe", "-Command", "Get-Process"}},
		{"windows", []string{"schtasks.exe", "/Create", "/TN", "x", "/XML", `C:\temp\x.xml`}},
		{"darwin", []string{"bash", "-c", "id"}},
		{"darwin", []string{"launchctl", "load", "/tmp/evil.plist"}},
	} {
		require.ErrorIs(t, validateArgv(tc.platform, tc.argv), ErrHostCommand, "%v", tc.argv)
	}
	badStep := Step{Phase: PhaseInstall, Files: []FileOp{{Path: "/etc/systemd/system/x.service", Content: "ExecStart=/bin/x token=SECRET", Mode: 0644}}}
	require.Error(t, validateStep(badStep))
	require.Error(t, validateStep(Step{Phase: "bogus", Argv: []string{"systemctl", "daemon-reload"}}))
	require.Error(t, validateStep(Step{Phase: PhaseInstall}))
}

func TestInstallVerifyRemoveIdempotentAndEvents(t *testing.T) {
	st, ctx, now := newPersistenceStore(t)
	exec := newFakeExecutor("linux")
	svc, err := NewService(exec, st, nil, func() time.Time { return now })
	require.NoError(t, err)
	spec := validSpecFor(MethodSystemdUser)
	target := validTarget("linux")
	rec, err := svc.Install(ctx, spec, target)
	require.NoError(t, err)
	require.Equal(t, "verified", rec.Status)
	require.False(t, rec.InstalledAt.IsZero())
	require.Equal(t, planRef(spec), rec.ArtifactID)
	require.NotEmpty(t, exec.argvByPhase(PhaseInstall))
	require.NotEmpty(t, exec.argvByPhase(PhaseVerify))

	// Idempotent reinstall reuses active record/commands.
	rec2, err := svc.Install(ctx, spec, target)
	require.NoError(t, err)
	require.Equal(t, rec.ID, rec2.ID)
	rows, err := st.ListAPTPersistenceRecordsByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	ok, err := svc.Verify(ctx, spec, target)
	require.NoError(t, err)
	require.True(t, ok)

	// Events are metadata-only and hash chain verifies.
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "m12_persistence_installed", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, spec.ConfigRef)
		require.NotContains(t, ev.PayloadJSON, "token")
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	// Tamper/removal detected by verify.
	exec.mu.Lock()
	exec.present = false
	exec.mu.Unlock()
	ok, err = svc.Verify(ctx, spec, target)
	require.NoError(t, err)
	require.False(t, ok)
	exec.mu.Lock()
	exec.present = true
	exec.mu.Unlock()

	// Remove clears commands/files, updates durable status and appends event.
	require.NoError(t, svc.Remove(ctx, spec, target, rec.ID))
	rows, err = st.ListAPTPersistenceRecordsByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "removed", rows[0].Status)
	require.False(t, rows[0].RemovedAt.IsZero())
	ok, err = svc.Verify(ctx, spec, target)
	require.NoError(t, err)
	require.False(t, ok)
	evs, err = st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "m12_persistence_removed", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, evs)

	// Install failure records failed and does not verify.
	execFail := newFakeExecutor("linux")
	execFail.installExit = 1
	svcFail, _ := NewService(execFail, st, nil, func() time.Time { return now })
	_, err = svcFail.Install(ctx, spec, target)
	require.ErrorIs(t, err, ErrVerifyFailed)
	rows, _ = st.ListAPTPersistenceRecordsByEngagement(ctx, "eng-1")
	require.NotEmpty(t, rows)
}

func TestAttackRecorderCleanupRegistrationAndSecretRedaction(t *testing.T) {
	st, ctx, now := newPersistenceStore(t)
	clock := func() time.Time { return now }
	red := vault.NewRedactor()
	red.AddSecret("SECRET-SENTINEL-123")
	recorder := attack.NewRecorder(st, clock)
	recorder.Redactor = red
	recorder.Caps = &policy.CapTracker{Store: st, Now: clock}
	exec := newFakeExecutor("linux")
	svc, err := NewService(exec, st, recorder, clock)
	require.NoError(t, err)
	spec := validSpecFor(MethodSystemdSystem)
	target := validTarget("linux")
	rec, err := svc.Install(ctx, spec, target)
	require.NoError(t, err)
	require.Equal(t, "verified", rec.Status)

	actions, err := st.ListCleanupActionsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, actions, 1)
	action := actions[0]
	require.Equal(t, domain.CleanupKindPersistence, action.Kind)
	require.Equal(t, "10.10.0.5", action.TargetRef)
	require.Contains(t, action.CommandJSON, "systemctl")
	require.NotContains(t, action.CommandJSON, "SECRET-SENTINEL-123")
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, action.ID, items[0].CleanupActionID)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Secret-like content in description/payload is redacted by recorder.
	require.NotContains(t, action.CommandJSON, "token")
}

func TestSelfHealReinstallsAfterRebootAndTTLCleansUp(t *testing.T) {
	st, ctx, now := newPersistenceStore(t)
	exec := newFakeExecutor("linux")
	clockNow := now
	svc, err := NewService(exec, st, nil, func() time.Time { return clockNow })
	require.NoError(t, err)
	spec := validSpecFor(MethodSystemdSystem)
	spec.SelfHeal = true
	spec.TTLSeconds = 3600
	target := validTarget("linux")
	rec, err := svc.Install(ctx, spec, target)
	require.NoError(t, err)
	manager := NewSelfHealManager(svc)
	require.NoError(t, manager.Register(rec.ID, spec, target))

	// Healthy check does nothing.
	results, err := manager.Check(ctx)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, "ok", results[0].Action)

	// Simulated reboot/tamper removes persistence; self-heal reinstalls it.
	exec.mu.Lock()
	exec.present = false
	exec.mu.Unlock()
	installBefore := len(exec.argvByPhase(PhaseInstall))
	results, err = manager.Check(ctx)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, "reinstalled", results[0].Action)
	require.True(t, results[0].Reinstalled)
	require.Greater(t, len(exec.argvByPhase(PhaseInstall)), installBefore)
	ok, err := svc.Verify(ctx, spec, target)
	require.NoError(t, err)
	require.True(t, ok)
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "m12_persistence_selfhealed", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, evs)

	// SelfHeal disabled: missing persistence is reported, not reinstalled.
	noHeal := spec
	noHeal.SelfHeal = false
	recNH, err := svc.Install(ctx, noHeal, target)
	require.NoError(t, err)
	mgr2 := NewSelfHealManager(svc)
	require.NoError(t, mgr2.Register(recNH.ID, noHeal, target))
	exec.mu.Lock()
	exec.present = false
	exec.mu.Unlock()
	results, err = mgr2.Check(ctx)
	require.NoError(t, err)
	require.Equal(t, "missing_no_self_heal", results[0].Action)

	// TTL expiry triggers cleanup/remove and marks record removed.
	rec3, err := svc.Install(ctx, spec, target)
	require.NoError(t, err)
	mgr3 := NewSelfHealManager(svc)
	require.NoError(t, mgr3.Register(rec3.ID, spec, target))
	clockNow = clockNow.Add(time.Duration(spec.TTLSeconds+1) * time.Second)
	results, err = mgr3.Check(ctx)
	require.NoError(t, err)
	require.Equal(t, "expired_removed", results[0].Action)
	require.True(t, results[0].Cleaned)
	row, err := st.GetAPTPersistenceRecord(ctx, rec3.ID)
	require.NoError(t, err)
	require.Equal(t, "removed", row.Status)
	ok, err = svc.Verify(ctx, spec, target)
	require.NoError(t, err)
	require.False(t, ok)

	// Unknown/failed paths fail closed.
	err = manager.Register("", spec, target)
	require.Error(t, err)
	err = manager.Register(rec.ID, spec, validTarget("windows"))
	require.Error(t, err)
	_, err = manager.Check(context.Background())
	require.NoError(t, err)
	require.NoError(t, manager.Register("missing", spec, target))
	_, err = manager.Check(ctx)
	require.Error(t, err)
}

func TestPersistenceSourceHasNoHostExecution(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		src := string(raw)
		for _, forbidden := range []string{"os/exec", "exec.Command", "syscall.Exec", "os.WriteFile", "os.Remove", "net.Dial"} {
			require.NotContains(t, src, forbidden, "%s contains forbidden host interaction %s", file, forbidden)
		}
	}
	_, err = NewService(nil, nil, nil, nil)
	require.Error(t, err)
	var _ = errors.New
}

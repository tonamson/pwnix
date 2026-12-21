package services

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/winrm"
)

type fakeWindowsNetwork struct {
	net         sandbox.LabWindowsNetwork
	calls       int
	removeCalls int
	err         error
	removeErr   error
}

func (f *fakeWindowsNetwork) EnsureLabWindowsNetwork(_ context.Context, engagementID string) (sandbox.LabWindowsNetwork, error) {
	f.calls++
	if f.err != nil {
		return sandbox.LabWindowsNetwork{}, f.err
	}
	return f.net, nil
}

func (f *fakeWindowsNetwork) RemoveLabWindowsNetwork(_ context.Context, engagementID string) error {
	f.removeCalls++
	return f.removeErr
}

type fakeWinRMTransport struct {
	reqs []winrm.HelperRequest
	out  winrm.HelperOutput
	err  error
}

func (f *fakeWinRMTransport) Run(_ context.Context, req winrm.HelperRequest) (winrm.HelperOutput, error) {
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return winrm.HelperOutput{}, f.err
	}
	return f.out, nil
}

type resetRecordingRuntime struct {
	*fakeRuntime
	resets []string
}

func (r *resetRecordingRuntime) Reset(_ context.Context, ref runtime.WorkloadRef, snapshot string) error {
	r.resets = append(r.resets, ref.ID+":"+snapshot)
	return nil
}

func TestWindowsVMTopologyAndQEMUVMStart(t *testing.T) {
	f := newSvcFixture(t)
	polLab, _ := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	polLab.LabProfiles = []string{"lab-isolated", "lab-windows"}
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *polLab))
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-labwin", EngagementID: "eng-lab", Type: domain.ScopeIP,
		Value: "172.32.0.10", Ports: "5985", CreatedAt: f.now,
	}))
	topo, err := EnsureWindowsVMTopology(f.ctx, WindowsVMInfo{
		Store: f.st, EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win",
		SessionID: "sess-win", NetworkName: "rt-labwin-eng-lab",
		Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	}, f.st)
	require.NoError(t, err)
	require.Equal(t, "lab-windows-eng-lab", topo.Segment.Name)
	require.Equal(t, domain.SegmentProfileL3, topo.Segment.Profile)
	require.Contains(t, topo.Segment.AttributesJSON, `"lab_profile":"lab-windows"`)
	require.Equal(t, "172.32.0.0/24", topo.Segment.CIDR)
	require.Equal(t, domain.AssetHost, topo.Asset.Kind)
	require.Contains(t, topo.Asset.AttributesJSON, `"kind":"vm"`)
	require.Equal(t, "qemu", topo.Asset.Source)
	require.Equal(t, "172.32.0.10", topo.Asset.IP)
	require.Equal(t, topo.Segment.ID, topo.Asset.SegmentID)
	require.Contains(t, topo.Asset.AttributesJSON, `"profile":"qemu-windows"`)
	require.Contains(t, topo.Asset.AttributesJSON, `"winrm_port":5985`)
	// Idempotent; topology requires an existing operator-defined exact
	// RunnerIP:5985 scope rule and does not auto-add one.
	topo2, err := f.manager.EnsureWindowsVMTopology(f.ctx, WindowsVMInfo{
		EngagementID: "eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	})
	require.NoError(t, err)
	require.Equal(t, topo.Asset.ID, topo2.Asset.ID)
	rules, err := f.st.ListScopeRules(f.ctx, "eng-lab")
	require.NoError(t, err)
	require.NotEmpty(t, rules)
	foundRule := false
	for _, r := range rules {
		if r.Type == domain.ScopeIP && r.Value == "172.32.0.10" && strings.Contains(r.Ports, "5985") {
			foundRule = true
		}
	}
	require.True(t, foundRule)

	// Non-lab engagement / invalid IP/subnet/port fail closed.
	_, err = EnsureWindowsVMTopology(f.ctx, WindowsVMInfo{
		Store: f.st, EngagementID: "eng-prod", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	})
	require.Error(t, err)
	for _, info := range []WindowsVMInfo{
		{Store: f.st, EngagementID: "eng-lab", Subnet: "bad", RunnerIP: "172.32.0.10"},
		{Store: f.st, EngagementID: "eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "10.0.0.5"},
		{Store: f.st, EngagementID: "eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10", WinRMPort: 5986},
	} {
		_, err := EnsureWindowsVMTopology(f.ctx, info)
		require.Error(t, err, "%+v", info)
	}

	// Register windows profile and start a QEMU VM session on the isolated
	// lab-windows network; vms/sessions caps increment and workload spec is VM.
	profile, ok := f.manager.Registry.Get("windows")
	require.True(t, ok)
	require.Equal(t, domain.SessionProviderQemu, profile.Provider)
	require.Equal(t, runtime.WindowsBaseImage, profile.ImageRef)
	require.Equal(t, "lab-windows", profile.LabProfile)

	winNet := &fakeWindowsNetwork{net: sandbox.LabWindowsNetwork{
		Name: "rt-labwin-eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	}}
	f.manager.WindowsNetwork = winNet
	rr := &resetRecordingRuntime{fakeRuntime: f.rt}
	f.manager.Runtimes = map[string]runtime.RuntimeProvider{"dind": rr, "qemu": rr}

	// Missing WindowsNetwork provider fails closed before runtime create.
	noNet := newSvcFixture(t)
	noNetPol, _ := noNet.st.GetEngagementPolicy(noNet.ctx, "eng-lab")
	noNetPol.LabProfiles = []string{"lab-isolated", "lab-windows"}
	require.NoError(t, noNet.st.UpsertEngagementPolicy(noNet.ctx, *noNetPol))
	require.NoError(t, noNet.st.AddScopeRule(noNet.ctx, domain.ScopeRule{
		ID: "scope-labwin", EngagementID: "eng-lab", Type: domain.ScopeIP,
		Value: "172.32.0.10", Ports: "5985", CreatedAt: noNet.now,
	}))
	noNet.manager.Runtimes = map[string]runtime.RuntimeProvider{"dind": noNet.rt, "qemu": noNet.rt}
	noTopo, err := noNet.manager.EnsureWindowsVMTopology(noNet.ctx, WindowsVMInfo{
		EngagementID: "eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	})
	require.NoError(t, err)
	sessNoNet := noNet.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-win", NodeID: "n", Profile: "windows", SegmentID: noTopo.Segment.ID})
	err = noNet.manager.Start(noNet.ctx, sessNoNet.ID)
	require.ErrorIs(t, err, ErrWindowsNativeUnavailable)
	require.Empty(t, noNet.rt.created)

	// Production windows VM requires explicit campaign rule (RequiresLabDefault).
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-prod", RunID: "run-p", Profile: "windows", SegmentID: "seg-eng-prod"})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "explicit production campaign rule")

	beforeVMs, _ := f.st.GetCapCounter(f.ctx, "eng-lab", "run-win", domain.CapMetricVMs)
	beforeSessions, _ := f.st.GetCapCounter(f.ctx, "eng-lab", "run-win", domain.CapMetricSessions)
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win", Profile: "windows", SegmentID: topo.Segment.ID})
	require.Equal(t, domain.SessionKindService, sess.Kind)
	require.Equal(t, domain.SessionProviderQemu, sess.Provider)
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	require.Equal(t, 1, winNet.calls)
	var spec runtime.WorkloadSpec
	for _, s := range f.rt.created {
		if s.SessionID == sess.ID {
			spec = s
		}
	}
	require.Equal(t, runtime.KindVM, spec.Kind)
	require.Equal(t, runtime.WindowsBaseImage, spec.ImageRef)
	require.Equal(t, []runtime.NetworkAttachment{{SegmentID: "rt-labwin-eng-lab", IP: "172.32.0.10"}}, spec.Networks)
	require.Equal(t, domain.EnvironmentLab, spec.Environment)
	require.Empty(t, spec.Capabilities)
	afterVMs, _ := f.st.GetCapCounter(f.ctx, "eng-lab", "run-win", domain.CapMetricVMs)
	afterSessions, _ := f.st.GetCapCounter(f.ctx, "eng-lab", "run-win", domain.CapMetricSessions)
	require.Equal(t, beforeVMs+1, afterVMs)
	require.Equal(t, beforeSessions+1, afterSessions)
	row, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Contains(t, row.MetadataJSON, `"runner_ip":"172.32.0.10"`)
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test"))
}

func TestWindowsRunnerApprovalSecretsCapsAndFailClosed(t *testing.T) {
	f := newSvcFixture(t)
	polLab, _ := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	polLab.LabProfiles = []string{"lab-isolated", "lab-windows"}
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *polLab))
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-labwin", EngagementID: "eng-lab", Type: domain.ScopeIP,
		Value: "172.32.0.10", Ports: "5985", CreatedAt: f.now,
	}))
	topo, err := EnsureWindowsVMTopology(f.ctx, WindowsVMInfo{
		Store: f.st, EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win",
		SessionID: "sess-win", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	})
	require.NoError(t, err)
	transport := &fakeWinRMTransport{out: winrm.HelperOutput{
		ExitCode: 0, CleanupVerified: true,
		Stdout: []byte("User Name : alice\nDomain : CORP\nNTLM : 0123456789abcdef0123456789abcdef\nPassword : Sup3rS3cret!\n"),
	}}
	client := &winrm.Client{
		Store: f.st, Transport: transport, Vault: f.vaultSvc, Redactor: f.manager.Redactor,
		Now: func() time.Time { return f.now },
	}
	cred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialPassword, Principal: "labuser",
		Domain: "CORP", Secret: []byte("GuestPass123!"), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	runner := &WindowsRunner{
		Store: f.st, Manager: f.manager, WinRM: client, Vault: f.vaultSvc,
		Redactor: f.manager.Redactor, Caps: f.manager.Caps, Approvals: f.adapter,
		Tools: map[string]WindowsToolSpec{"mimikatz": {BinaryName: "Mimikatz.exe", SHA256: strings.Repeat("c", 64)}},
		Now:   func() time.Time { return f.now },
	}
	rr := &resetRecordingRuntime{fakeRuntime: f.rt}
	f.manager.Runtimes = map[string]runtime.RuntimeProvider{"dind": rr, "qemu": rr}
	// Create a QEMU session row so snapshot reset can address it.
	winSess := domain.Session{
		ID: "sess-win", EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win",
		Provider: domain.SessionProviderQemu, Kind: domain.SessionKindVM, Status: domain.SessionStatusRunning,
		ImageRef: runtime.WindowsBaseImage, VMID: "vm-1", ContainerID: "vm-1",
		CleanupSpecJSON: `{"remove":true}`, MetadataJSON: `{"service_profile":"windows"}`,
		CreatedAt: f.now, UpdatedAt: f.now,
	}
	require.NoError(t, f.st.CreateSession(f.ctx, winSess))

	input := WindowsToolInput{
		EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win", SessionID: "sess-win",
		Target: winrm.Target{
			EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win", SessionID: "sess-win",
			SegmentID: topo.Segment.ID, NetworkName: "rt-labwin-eng-lab", Host: "172.32.0.10", Port: 5985,
		},
		Action: "lsadump_dcsync", CredentialRef: cred.ID, ResetVM: true, Snapshot: "clean",
	}
	// Unknown action rejected before approval.
	bad := input
	bad.Action = "lsadump::sam"
	_, err = runner.RunMimikatz(f.ctx, bad)
	require.Error(t, err)

	// Missing pinned checksum fails closed.
	noPin := *runner
	noPin.Tools = map[string]WindowsToolSpec{"mimikatz": {BinaryName: "Mimikatz.exe"}}
	_, err = noPin.RunMimikatz(f.ctx, input)
	require.ErrorIs(t, err, ErrWindowsNativeUnavailable)
	require.Contains(t, err.Error(), "checksum unavailable")

	// Request -> approve -> consume -> run; replay rejected.
	_, err = runner.RunMimikatz(f.ctx, input)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "credential_dump", step.Class)
	require.NotEmpty(t, step.ApprovalID)
	require.Empty(t, transport.reqs, "no transport call before approval")
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	// Tampered hash rejected without consuming.
	tampered := input
	tampered.ApprovalID = step.ApprovalID
	tampered.ApprovalHash = strings.Repeat("0", 64)
	_, err = runner.RunMimikatz(f.ctx, tampered)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	input.ApprovalID = step.ApprovalID
	input.ApprovalHash = step.ApprovalHash
	res, err := runner.RunMimikatz(f.ctx, input)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.True(t, res.CleanupDone)
	require.True(t, res.VMReset)
	require.NotEmpty(t, res.VaultRefs)
	require.NotContains(t, res.Output, "Sup3rS3cret!")
	require.NotContains(t, res.Output, "0123456789abcdef0123456789abcdef")
	require.Contains(t, res.Output, "[REDACTED]")
	require.Len(t, rr.resets, 1)
	require.Equal(t, "vm-1:clean", rr.resets[0])
	require.Len(t, transport.reqs, 1)
	require.Equal(t, "Mimikatz.exe", transport.reqs[0].BinaryName)
	require.Equal(t, []string{"Mimikatz.exe", "lsadump::dcsync"}, transport.reqs[0].Command)
	require.NotContains(t, strings.Join(transport.reqs[0].Command, " "), "GuestPass123!")
	// Extracted secrets sealed in vault and redacted from events.
	creds, err := f.st.ListCredentialsByEngagement(f.ctx, "eng-lab")
	require.NoError(t, err)
	foundNTLM, foundPassword := false, false
	for _, c := range creds {
		if c.Kind == domain.CredentialNTLMHash && c.MetadataJSON != "" && strings.Contains(c.MetadataJSON, `"source":"mimikatz"`) {
			foundNTLM = true
		}
		if c.Kind == domain.CredentialPassword && strings.Contains(c.MetadataJSON, `"source":"mimikatz"`) {
			foundPassword = true
		}
	}
	require.True(t, foundNTLM)
	require.True(t, foundPassword)
	evs, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "windows_tool_run"})
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "Sup3rS3cret!")
		require.NotContains(t, ev.PayloadJSON, "GuestPass123!")
	}
	// Replay rejected.
	_, err = runner.RunMimikatz(f.ctx, input)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// Hash-only credential fails closed.
	hashCred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialNTLMHash, Principal: "u",
		Secret: []byte("0123456789abcdef0123456789abcdef"), MetadataJSON: `{}`,
	})
	require.NoError(t, err)
	hashInput := input
	hashInput.Action = "sekurlsa_logonpasswords"
	hashInput.CredentialRef = hashCred.ID
	hashInput.ApprovalID, hashInput.ApprovalHash = "", ""
	_, err = runner.RunMimikatz(f.ctx, hashInput)
	require.ErrorAs(t, err, &step)
	_, _ = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	hashInput.ApprovalID, hashInput.ApprovalHash = step.ApprovalID, step.ApprovalHash
	_, err = runner.RunMimikatz(f.ctx, hashInput)
	require.ErrorIs(t, err, winrm.ErrHashOnlyCredential)

	// Missing WinRM client/transport fail closed with no host fallback.
	noWinRM := *runner
	noWinRM.WinRM = nil
	_, err = noWinRM.RunRubeus(f.ctx, input)
	require.ErrorIs(t, err, ErrWindowsNativeUnavailable)

	// Actions cap exceeded emits cap_reached and denies before transport.
	usage, err := f.st.GetCapCounter(f.ctx, "eng-lab", "run-win", domain.CapMetricActions)
	require.NoError(t, err)
	pol, _ := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	pol.CapsJSON = `{"max_actions":` + strings.TrimSpace(itoa(usage)) + `}`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	capInput := input
	capInput.Action = "dpapi"
	capInput.ApprovalID, capInput.ApprovalHash = "", ""
	_, err = runner.RunMimikatz(f.ctx, capInput)
	require.ErrorAs(t, err, &step)
	_, _ = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	capInput.ApprovalID, capInput.ApprovalHash = step.ApprovalID, step.ApprovalHash
	_, err = runner.RunMimikatz(f.ctx, capInput)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	capEvents, _ := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cap_reached"})
	require.NotEmpty(t, capEvents)
	require.Contains(t, capEvents[len(capEvents)-1].PayloadJSON, `"metric":"actions"`)

	// Rubeus and SharpHound action allowlists/classes.
	runner.Tools["rubeus"] = WindowsToolSpec{BinaryName: "Rubeus.exe", SHA256: strings.Repeat("d", 64)}
	_, err = runner.RunRubeus(f.ctx, WindowsToolInput{EngagementID: "eng-lab", CredentialRef: cred.ID, Action: "asktgs"})
	require.Error(t, err)
	harbor := ExtractWindowsSecrets("rubeus", "kerberoast", "User Name : svc\nDomain : CORP\nHash : 0123456789abcdef0123456789abcdef\n$krb5tgs$23$abc", "", nil)
	require.NotEmpty(t, harbor)
	_ = phase3.RubeusActions()
}

func TestWindowsLiveGated(t *testing.T) {
	if os.Getenv("PWNIX_LAB_WINDOWS_LIVE") != "1" {
		t.Skip("reason: PWNIX_LAB_WINDOWS_LIVE not set; live QEMU Windows VM + WinRM Rubeus/Mimikatz/SharpHound run skipped (local fakes only; no host fallback)")
	}
	t.Skip("reason: live QEMU Windows VM assets (windows.qcow2 + pwnix-qemu-runner:local + pwnix-lab-wine:local) are operator-supplied and not present in this test run")
}

func TestFixedWindowsCommandMimikatzCuratedSyntaxAndOverrides(t *testing.T) {
	cmd := fixedWindowsCommand("mimikatz", "Mimikatz.exe", WindowsToolInput{
		Action: "lsadump_dcsync", Domain: "corp.example", DC: "dc.corp.example", Username: "svc",
	})
	require.Equal(t, []string{
		"Mimikatz.exe", "lsadump::dcsync", "/domain:corp.example", "/dc:dc.corp.example", "/user:svc",
	}, cmd)
	cmd = fixedWindowsCommand("mimikatz", "Mimikatz.exe", WindowsToolInput{Action: "kerberos_tickets", User: "alice"})
	require.Equal(t, []string{"Mimikatz.exe", "kerberos::list", "/export", "/user:alice"}, cmd)
}

package services

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
	"pwnix/internal/winrm"
)

type windowsSecurityFixture struct {
	svc       *svcFixture
	runner    *WindowsRunner
	transport *fakeWinRMTransport
	topo      *WindowsVMTopology
	cred      *domain.Credential
	winNet    *fakeWindowsNetwork
}

func newWindowsSecurityFixture(t *testing.T) *windowsSecurityFixture {
	t.Helper()
	f := newSvcFixture(t)
	pol, _ := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	pol.LabProfiles = []string{"lab-isolated", "lab-windows"}
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-labwin", EngagementID: "eng-lab", Type: domain.ScopeIP,
		Value: "172.32.0.10", Ports: "5985", CreatedAt: f.now,
	}))
	topo, err := EnsureWindowsVMTopology(f.ctx, WindowsVMInfo{
		Store: f.st, EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win",
		SessionID: "sess-win", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	})
	require.NoError(t, err)
	transport := &fakeWinRMTransport{out: winrm.HelperOutput{ExitCode: 0, CleanupVerified: true, Stdout: []byte("ok")}}
	client := &winrm.Client{Store: f.st, Transport: transport, Vault: f.vaultSvc, Redactor: f.manager.Redactor, Now: func() time.Time { return f.now }}
	cred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialPassword, Principal: "labuser",
		Domain: "CORP", Secret: []byte("GuestPass123!"), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	rr := &resetRecordingRuntime{fakeRuntime: f.rt}
	f.manager.Runtimes = map[string]runtime.RuntimeProvider{"dind": rr, "qemu": rr}
	runner := &WindowsRunner{
		Store: f.st, Manager: f.manager, WinRM: client, Vault: f.vaultSvc,
		Redactor: f.manager.Redactor, Caps: f.manager.Caps, Approvals: f.adapter,
		Now: func() time.Time { return f.now },
	}
	return &windowsSecurityFixture{svc: f, runner: runner, transport: transport, topo: topo, cred: cred}
}

func validWindowsToolInput(f *windowsSecurityFixture) WindowsToolInput {
	return WindowsToolInput{
		EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win", SessionID: "sess-win",
		Target: winrm.Target{
			EngagementID: "eng-lab", RunID: "run-win", NodeID: "node-win", SessionID: "sess-win",
			SegmentID: f.topo.Segment.ID, NetworkName: "rt-labwin-eng-lab", Host: "172.32.0.10", Port: 5985,
		},
		Action: "kerberoast", Domain: "corp.example", DC: "10.20.0.10", Service: "cifs/dc01.corp.example",
		Username: "labuser", CredentialRef: f.cred.ID,
	}
}

func TestWindowsRunnerCrossEngagementInjectionAndApprovalBinding(t *testing.T) {
	ctx := context.Background()
	f := newWindowsSecurityFixture(t)
	base := validWindowsToolInput(f)
	_, err := f.runner.Run(ctx, "rubeus", base)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step, "valid base input should request step-up approval")
	require.Empty(t, f.transport.reqs)

	// Approval payload/display contains all command inputs and stays secret-free.
	approvals, err := f.svc.st.ListApprovals(ctx, "", "eng-lab")
	require.NoError(t, err)
	require.NotEmpty(t, approvals)
	last := approvals[len(approvals)-1]
	for _, want := range []string{"corp.example", "10.20.0.10", "cifs/dc01.corp.example", "labuser", "rubeus", "kerberoast"} {
		require.Contains(t, last.Description, want)
	}
	for _, want := range []string{`"domain":"corp.example"`, `"dc":"10.20.0.10"`, `"service":"cifs/dc01.corp.example"`, `"engagement_id":"eng-lab"`, `"reset_vm":false`} {
		require.Contains(t, last.ProposedActionJSON, want)
	}
	require.NotContains(t, last.ProposedActionJSON, "GuestPass123!")

	// Cross-engagement and target identity mismatches fail before approval/transport.
	mutants := map[string]func(*WindowsToolInput){
		"target engagement mismatch": func(in *WindowsToolInput) { in.Target.EngagementID = "eng-other" },
		"target run mismatch":        func(in *WindowsToolInput) { in.Target.RunID = "other-run" },
		"target node mismatch":       func(in *WindowsToolInput) { in.Target.NodeID = "other-node" },
		"target session mismatch":    func(in *WindowsToolInput) { in.Target.SessionID = "other-session" },
		"domain injection":           func(in *WindowsToolInput) { in.Domain = "corp.example;id" },
		"dc injection":               func(in *WindowsToolInput) { in.DC = "10.20.0.10;id" },
		"service injection":          func(in *WindowsToolInput) { in.Service = "cifs/dc;id" },
		"username injection":         func(in *WindowsToolInput) { in.Username = "bad user" },
		"user injection":             func(in *WindowsToolInput) { in.User = "bad|user" },
		"ticket ref traversal":       func(in *WindowsToolInput) { in.TicketRef = "../ticket" },
		"snapshot traversal":         func(in *WindowsToolInput) { in.ResetVM = true; in.Snapshot = "../clean" },
	}
	for name, mutate := range mutants {
		t.Run(name, func(t *testing.T) {
			in := base
			in.ApprovalID, in.ApprovalHash = "", ""
			mutate(&in)
			before := len(f.transport.reqs)
			_, err := f.runner.Run(ctx, "rubeus", in)
			require.Error(t, err)
			require.Len(t, f.transport.reqs, before, "rejected input must not reach transport")
		})
	}
	// SharpHound action/collection allowlist validation.
	sharp := base
	sharp.Action = "steal"
	_, err = f.runner.Run(ctx, "sharphound", sharp)
	require.Error(t, err)
	sharp = base
	sharp.Action = "collect"
	sharp.Collection = "Everything"
	_, err = f.runner.Run(ctx, "sharphound", sharp)
	require.Error(t, err)

	// Approval hash binds target engagement, image digest, spec checksum,
	// scope rules and reset snapshot.
	resolved := winrm.ResolvedTarget{Target: base.Target, AssetID: "asset-winvm", SegmentCIDR: "172.32.0.0/24"}
	spec := DefaultWindowsToolSpecs()["rubeus"]
	scopeRules, err := f.svc.st.ListScopeRules(ctx, "eng-lab")
	require.NoError(t, err)
	scopeHash := canonicalScopeRulesHash(scopeRules)
	h0, _, err := windowsApprovalHash(f.runner, "rubeus", "kerberos_abuse", base, resolved, spec, scopeHash)
	require.NoError(t, err)
	cases := []struct {
		name string
		in   WindowsToolInput
		spec WindowsToolSpec
		hash string
	}{
		{"target engagement", func() WindowsToolInput { in := base; in.Target.EngagementID = "eng-other"; return in }(), spec, scopeHash},
		{"image digest", func() WindowsToolInput { in := base; in.ImageDigest = "sha256:abc"; return in }(), spec, scopeHash},
		{"reset snapshot", func() WindowsToolInput { in := base; in.ResetVM = true; in.Snapshot = "clean"; return in }(), spec, scopeHash},
		{"tool binary checksum", base, WindowsToolSpec{BinaryName: "Rubeus.exe", SHA256: strings.Repeat("f", 64)}, scopeHash},
		{"scope rules", base, spec, canonicalScopeRulesHash(append(scopeRules, domain.ScopeRule{ID: "extra", EngagementID: "eng-lab", Type: domain.ScopeDomain, Value: "extra.example", CreatedAt: f.svc.now}))},
	}
	for _, tc := range cases {
		t.Run("hash/"+tc.name, func(t *testing.T) {
			h, _, herr := windowsApprovalHash(f.runner, "rubeus", "kerberos_abuse", tc.in, resolved, tc.spec, tc.hash)
			require.NoError(t, herr)
			require.NotEqual(t, h0, h)
		})
	}

	// ResetWindowsVM requires matching engagement and windows VM session.
	other := domain.Session{
		ID: "sess-other", EngagementID: "eng-prod", RunID: "run-other", NodeID: "node-other",
		Provider: domain.SessionProviderQemu, Kind: domain.SessionKindVM, Status: domain.SessionStatusRunning,
		ImageRef: runtime.WindowsBaseImage, VMID: "vm-other", ContainerID: "vm-other",
		CleanupSpecJSON: `{"remove":true}`, MetadataJSON: `{"service_profile":"windows"}`,
		CreatedAt: f.svc.now, UpdatedAt: f.svc.now,
	}
	require.NoError(t, f.svc.st.CreateSession(ctx, other))
	err = f.runner.ResetWindowsVMForEngagement(ctx, "eng-lab", "sess-other", "clean")
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not belong to engagement")
	err = f.runner.ResetWindowsVM(ctx, "sess-other", "clean")
	require.Error(t, err)
	require.Contains(t, err.Error(), "engagement_id is required")
}

func TestWindowsRunnerCapBeforeApprovalConsumptionAndDefaultTools(t *testing.T) {
	ctx := context.Background()
	f := newWindowsSecurityFixture(t)
	base := validWindowsToolInput(f)
	_, err := f.runner.Run(ctx, "rubeus", base)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, err = f.svc.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	// Exhaust the actions cap after approval decision: rejected before approval
	// consumption and before transport, leaving the approval unconsumed.
	_, err = f.svc.st.IncrementCapCounter(ctx, "eng-lab", "run-win", domain.CapMetricActions, 1, 0, f.svc.now)
	require.NoError(t, err)
	pol, _ := f.svc.st.GetEngagementPolicy(ctx, "eng-lab")
	pol.CapsJSON = `{"max_actions":1}`
	require.NoError(t, f.svc.st.UpsertEngagementPolicy(ctx, *pol))
	capped := base
	capped.ApprovalID, capped.ApprovalHash = step.ApprovalID, step.ApprovalHash
	_, err = f.runner.Run(ctx, "rubeus", capped)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	require.Empty(t, f.transport.reqs)
	appr, err := f.svc.st.GetApproval(ctx, step.ApprovalID)
	require.NoError(t, err)
	require.True(t, appr.ConsumedAt.IsZero(), "cap failure must not consume approval")

	// Direct default tool specs are populated and RunApproved uses them.
	specs := DefaultWindowsToolSpecs()
	for tool, spec := range specs {
		require.Len(t, spec.SHA256, 64, tool)
		require.NotEmpty(t, spec.BinaryName, tool)
	}
	f2 := newWindowsSecurityFixture(t)
	f2.runner.Tools = nil
	f2.runner.Caps = &policy.CapTracker{Store: f2.svc.st, Now: func() time.Time { return f2.svc.now }}
	f2.transport.out = winrm.HelperOutput{ExitCode: 0, CleanupVerified: true, Stdout: []byte("kerberoast complete")}
	in := validWindowsToolInput(f2)
	res, err := f2.runner.RunApproved(ctx, "rubeus", in)
	require.NoError(t, err)
	require.True(t, res.CleanupDone)
	require.Len(t, f2.transport.reqs, 1)
	require.Equal(t, "Rubeus.exe", f2.transport.reqs[0].BinaryName)
	require.Equal(t, specs["rubeus"].SHA256, f2.transport.reqs[0].BinarySHA256)
}

func TestEnsureWindowsVMTopologyRequiresOperatorScopeAndStopCleans(t *testing.T) {
	ctx := context.Background()
	// No operator scope rule -> fail closed before topology registration.
	f := newSvcFixture(t)
	pol, _ := f.st.GetEngagementPolicy(ctx, "eng-lab")
	pol.LabProfiles = []string{"lab-isolated", "lab-windows"}
	require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
	_, err := EnsureWindowsVMTopology(ctx, WindowsVMInfo{
		Store: f.st, EngagementID: "eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "explicit scope rule")

	// With operator rule, start succeeds and Stop removes network + topology.
	require.NoError(t, f.st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-op", EngagementID: "eng-lab", Type: domain.ScopeIP,
		Value: "172.32.0.10", Ports: "5985", CreatedAt: f.now,
	}))
	winNet := &fakeWindowsNetwork{net: sandbox.LabWindowsNetwork{Name: "rt-labwin-eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10"}}
	f.manager.WindowsNetwork = winNet
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-win-stop", NodeID: "n", Profile: "windows", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(ctx, sess.ID))
	_, err = f.st.GetSegment(ctx, windowsTopologyID("seg-labwin-", "eng-lab"))
	require.NoError(t, err)
	require.NoError(t, f.manager.Stop(ctx, sess.ID, "test"))
	require.Equal(t, 1, winNet.removeCalls)
	_, err = f.st.GetSegment(ctx, windowsTopologyID("seg-labwin-", "eng-lab"))
	require.ErrorIs(t, err, store.ErrNotFound)
	att, err := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cleanup_attestation"})
	require.NoError(t, err)
	require.NotEmpty(t, att)
	require.Contains(t, att[len(att)-1].PayloadJSON, `"windows_network_removed":true`)
}

func TestWindowsRunnerManifestWinRMCredentialSeparation(t *testing.T) {
	ctx := context.Background()
	f := newWindowsSecurityFixture(t)
	m, ok := toolcatalog.Get("rubeus_action")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	rawArgs, err := json.Marshal(map[string]any{
		"action": "kerberoast", "domain": "corp.example", "dc": "10.20.0.10",
		"winrm_credential_ref": f.cred.ID,
	})
	require.NoError(t, err)
	argv, err := m.BuildArgs(rawArgs)
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/rt-rubeus", "--action", "kerberoast",
		"--domain", "corp.example", "--dc", "10.20.0.10",
	}, argv)
	for _, arg := range argv {
		require.NotContains(t, arg, f.cred.ID)
		require.NotContains(t, arg, "GuestPass123!")
		require.NotContains(t, arg, "{PWNIX_CRED")
	}

	input := validWindowsToolInput(f)
	input.Action = "kerberoast"
	input.CredentialRef = ""
	input.WinRMCredentialRef = f.cred.ID
	input.Service = ""
	input.Username = ""
	res, err := f.runner.RunApproved(ctx, "rubeus", input)
	require.NoError(t, err)
	require.True(t, res.CleanupDone)
	require.Len(t, f.transport.reqs, 1)
	req := f.transport.reqs[0]
	require.Equal(t, f.cred.ID, req.CredentialRef, "WinRM transport must use winrm_credential_ref")
	require.Equal(t, "labuser", req.Username)
	require.Equal(t, "CORP", req.Domain)
	require.Equal(t, []string{"Rubeus.exe", "kerberoast", "/domain:corp.example", "/dc:10.20.0.10"}, req.Command)
	joined := strings.Join(req.Command, " ") + " " + req.Script
	require.NotContains(t, joined, "GuestPass123!")
	require.NotContains(t, joined, "credential_ref")
	require.NotContains(t, joined, "{PWNIX_CRED")
	require.NotContains(t, res.Output, "GuestPass123!")

	// Approval hash binds the distinct WinRM transport credential.
	resolved := winrm.ResolvedTarget{Target: input.Target, AssetID: "asset-winvm", SegmentCIDR: "172.32.0.0/24"}
	scopeRules, err := f.svc.st.ListScopeRules(ctx, "eng-lab")
	require.NoError(t, err)
	scopeHash := canonicalScopeRulesHash(scopeRules)
	spec := DefaultWindowsToolSpecs()["rubeus"]
	h0, canonical0, err := windowsApprovalHash(f.runner, "rubeus", "kerberos_abuse", input, resolved, spec, scopeHash)
	require.NoError(t, err)
	require.Contains(t, canonical0, `"winrm_credential_ref":"`+f.cred.ID+`"`)
	require.NotContains(t, canonical0, "GuestPass123!")
	other := input
	other.WinRMCredentialRef = "cred-other"
	h1, _, err := windowsApprovalHash(f.runner, "rubeus", "kerberos_abuse", other, resolved, spec, scopeHash)
	require.NoError(t, err)
	require.NotEqual(t, h0, h1)

	// Invalid WinRM credential ref fails before transport.
	bad := input
	bad.WinRMCredentialRef = "bad ref"
	_, err = f.runner.RunApproved(ctx, "rubeus", bad)
	require.Error(t, err)
	require.Len(t, f.transport.reqs, 1)

	// Mimikatz optional credential_ref fallback still supplies WinRM transport.
	mim, ok := toolcatalog.Get("mimikatz_action")
	require.True(t, ok)
	rawMim, err := json.Marshal(map[string]any{
		"action": "sekurlsa_logonpasswords", "winrm_credential_ref": f.cred.ID,
	})
	require.NoError(t, err)
	mimArgv, err := mim.BuildArgs(rawMim)
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/rt-mimikatz", "--action", "sekurlsa_logonpasswords"}, mimArgv)
	mimInput := input
	mimInput.Action = "sekurlsa_logonpasswords"
	mimInput.Domain = ""
	mimInput.DC = ""
	mimInput.Username = ""
	mimInput.Service = ""
	_, err = f.runner.RunApproved(ctx, "mimikatz", mimInput)
	require.NoError(t, err)
	require.Len(t, f.transport.reqs, 2)
	require.Equal(t, f.cred.ID, f.transport.reqs[1].CredentialRef)
	require.Equal(t, []string{"Mimikatz.exe", "sekurlsa::logonpasswords"}, f.transport.reqs[1].Command)
}

package winrm

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type winrmTestFixture struct {
	ctx       context.Context
	st        *store.Store
	vaultSvc  *vault.Service
	client    *Client
	transport *fakeTransport
	now       time.Time
}

type fakeTransport struct {
	reqs []HelperRequest
	out  HelperOutput
	errs error
}

func (f *fakeTransport) Run(_ context.Context, req HelperRequest) (HelperOutput, error) {
	f.reqs = append(f.reqs, req)
	if f.errs != nil {
		return HelperOutput{}, f.errs
	}
	return f.out, nil
}

func newWinRMTestFixture(t *testing.T) *winrmTestFixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "winrm.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	sealer, err := secrets.New(key)
	require.NoError(t, err)
	now := time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	v := &vault.Service{Store: st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: clock}
	tr := &fakeTransport{out: HelperOutput{ExitCode: 0, CleanupVerified: true}}
	client := &Client{Store: st, Transport: tr, Vault: v, Redactor: vault.NewRedactor(), Now: clock}
	f := &winrmTestFixture{ctx: ctx, st: st, vaultSvc: v, client: client, transport: tr, now: now}
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-win", Name: "win", Status: domain.EngagementActive,
		Environment: domain.EnvironmentLab, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: "eng-win", ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-windows"}, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-windows"}, UpdatedAt: now,
	}))
	seg := domain.Segment{
		ID: "seg-labwin-eng-win", EngagementID: "eng-win", Name: "lab-windows-eng-win",
		Zone: domain.ZoneLab, CIDR: "172.32.0.0/24", Profile: domain.SegmentProfileL3,
		AttributesJSON: `{"lab_profile":"lab-windows","provider":"qemu"}`, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateSegment(ctx, seg))
	asset := domain.Asset{
		ID: "asset-winvm", EngagementID: "eng-win", Kind: domain.AssetHost,
		Name: "lab-windows-eng-win", IP: "172.32.0.10", Source: "qemu", SegmentID: seg.ID,
		Status: domain.AssetStatusObserved, PortsServicesJSON: `[]`, TechJSON: `[]`,
		AttributesJSON: `{"provider":"qemu","profile":"qemu-windows","address":"172.32.0.10","winrm_port":5985}`,
		FirstSeen:      now, LastSeen: now, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateAsset(ctx, asset))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-win", EngagementID: "eng-win", Type: domain.ScopeIP,
		Value: "172.32.0.10", Ports: "5985", CreatedAt: now,
	}))
	return f
}

func (f *winrmTestFixture) addPasswordCred(t *testing.T, id, secret string) {
	t.Helper()
	_, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		ID: id, EngagementID: "eng-win", Kind: domain.CredentialPassword,
		Principal: "labuser", Domain: "LAB", Secret: []byte(secret), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
}

func testTarget() Target {
	return Target{
		EngagementID: "eng-win", RunID: "run-win", NodeID: "node-win", SessionID: "sess-win",
		SegmentID: "seg-labwin-eng-win", NetworkName: "rt-labwin-eng-win",
		Host: "172.32.0.10", Port: 5985,
	}
}

func TestWindowsTargetValidationFailClosed(t *testing.T) {
	f := newWinRMTestFixture(t)
	resolved, err := f.client.ValidateTarget(f.ctx, testTarget())
	require.NoError(t, err)
	require.Equal(t, "asset-winvm", resolved.AssetID)
	require.Equal(t, "172.32.0.0/24", resolved.SegmentCIDR)

	cases := []struct {
		name string
		mod  func(*Target)
	}{
		{"wrong port", func(tg *Target) { tg.Port = 5986 }},
		{"wrong network", func(tg *Target) { tg.NetworkName = "rt-labwin-other" }},
		{"unregistered host", func(tg *Target) { tg.Host = "172.32.0.99" }},
		{"wrong segment", func(tg *Target) { tg.SegmentID = "seg-other" }},
		{"hostname instead of IP", func(tg *Target) { tg.Host = "win.lab.example" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := testTarget()
			tc.mod(&tg)
			_, err := f.client.ValidateTarget(f.ctx, tg)
			require.Error(t, err)
		})
	}

	// Non-lab engagement denied.
	prod := domain.Engagement{ID: "eng-prod", Name: "p", Status: domain.EngagementActive, Environment: domain.EnvironmentProduction,
		ValidFrom: f.now.Add(-time.Hour), ValidTo: f.now.Add(time.Hour), CreatedAt: f.now, UpdatedAt: f.now}
	require.NoError(t, f.st.CreateEngagement(f.ctx, prod))
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, domain.EngagementPolicy{
		EngagementID: "eng-prod", ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-windows"}, UpdatedAt: f.now,
	}))
	tg := testTarget()
	tg.EngagementID = "eng-prod"
	tg.NetworkName = "rt-labwin-eng-prod"
	_, err = f.client.ValidateTarget(f.ctx, tg)
	require.ErrorIs(t, err, ErrTargetDenied)
	require.Contains(t, strings.ToLower(err.Error()), "lab")

	// Missing lab-windows policy profile denied.
	pol, _ := f.st.GetEngagementPolicy(f.ctx, "eng-win")
	pol.LabProfiles = []string{"lab-isolated"}
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	_, err = f.client.ValidateTarget(f.ctx, testTarget())
	require.ErrorIs(t, err, ErrTargetDenied)
	pol.LabProfiles = []string{"lab-windows"}
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))

	// Scope exclusion wins / missing scope denies.
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-exclude", EngagementID: "eng-win", Type: domain.ScopeExclude,
		Value: "172.32.0.10", CreatedAt: f.now,
	}))
	_, err = f.client.ValidateTarget(f.ctx, testTarget())
	require.ErrorIs(t, err, ErrScopeDenied)

	// Policy phase3 disabled denies.
	f2 := newWinRMTestFixture(t)
	pol2, _ := f2.st.GetEngagementPolicy(f2.ctx, "eng-win")
	pol2.Phase3Enabled = false
	require.NoError(t, f2.st.UpsertEngagementPolicy(f2.ctx, *pol2))
	_, err = f2.client.ValidateTarget(f2.ctx, testTarget())
	require.ErrorIs(t, err, ErrTargetDenied)

	// Global lab settings gate denies when lab-windows is not enabled.
	f3 := newWinRMTestFixture(t)
	require.NoError(t, f3.st.UpsertLabSettings(f3.ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-isolated"}, UpdatedAt: f3.now,
	}))
	_, err = f3.client.ValidateTarget(f3.ctx, testTarget())
	require.ErrorIs(t, err, ErrTargetDenied)
	require.Contains(t, strings.ToLower(err.Error()), "global lab settings")

	// Hostless target resolves the unique registered qemu-windows VM asset.
	f4 := newWinRMTestFixture(t)
	hostless := testTarget()
	hostless.Host = ""
	hostless.SegmentID = ""
	resolved, err = f4.client.ValidateTarget(f4.ctx, hostless)
	require.NoError(t, err)
	require.Equal(t, "172.32.0.10", resolved.Host)
	require.Equal(t, "seg-labwin-eng-win", resolved.SegmentID)
}

func TestWindowsWinRMTransportRunRedactionAndCleanup(t *testing.T) {
	f := newWinRMTestFixture(t)
	f.addPasswordCred(t, "cred-win", "Sup3rS3cret!")
	f.transport.out = HelperOutput{
		ExitCode: 0,
		Stdout:   []byte("info user=labuser password=Sup3rS3cret! hash=0123456789abcdef0123456789abcdef"),
		Stderr:   []byte("stderr Sup3rS3cret!"),
		Files: map[string][]byte{
			"sharphound.zip": []byte("zip Sup3rS3cret! data"),
		},
		CleanupVerified: true,
	}
	res, err := f.client.Run(f.ctx, RunRequest{
		Target: testTarget(), Action: "rubeus_asktgt", CredentialRef: "cred-win",
		BinaryName: "Rubeus.exe", BinarySHA256: strings.Repeat("a", 64),
		Command:        []string{"Rubeus.exe", "asktgt"},
		InputFiles:     map[string][]byte{"notes/input.txt": []byte("hello")},
		DownloadPaths:  []string{"sharphound.zip"},
		MaxOutputBytes: 4096,
	})
	require.NoError(t, err)
	require.True(t, res.CleanupVerified)
	require.NotContains(t, string(res.Stdout), "Sup3rS3cret!")
	require.NotContains(t, string(res.Stderr), "Sup3rS3cret!")
	require.NotContains(t, string(res.Files["sharphound.zip"]), "Sup3rS3cret!")
	require.Contains(t, string(res.Stdout), "[REDACTED]")
	require.Equal(t, `C:\ProgramData\rt\`+strings.Repeat("a", 64), res.RemoteDir)
	require.Len(t, f.transport.reqs, 1)
	helperReq := f.transport.reqs[0]
	require.Equal(t, "cred-win", helperReq.CredentialRef)
	require.Equal(t, "rt-labwin-eng-win", helperReq.NetworkName)
	require.Equal(t, "172.32.0.10", helperReq.Host)
	require.Equal(t, 5985, helperReq.Port)
	require.NotContains(t, strings.Join(helperReq.Command, " "), "Sup3rS3cret!")
	require.NotContains(t, helperReq.Script, "Sup3rS3cret!")
	// Secret use recorded without plaintext.
	uses, err := f.st.ListSecretUses(f.ctx, "cred-win")
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, "winrm:rubeus_asktgt", uses[0].Purpose)
	require.NotContains(t, uses[0].Purpose, "Sup3rS3cret!")

	// Undeclared download, traversal and oversize fail closed.
	f.transport.out.Files = map[string][]byte{"evil.txt": []byte("x")}
	_, err = f.client.Run(f.ctx, RunRequest{Target: testTarget(), Action: "a", CredentialRef: "cred-win"})
	require.ErrorIs(t, err, ErrPathInvalid)
	for _, bad := range []RunRequest{
		{Target: testTarget(), Action: "a", CredentialRef: "cred-win", InputFiles: map[string][]byte{"../escape": []byte("x")}},
		{Target: testTarget(), Action: "a", CredentialRef: "cred-win", DownloadPaths: []string{"../x"}},
		{Target: testTarget(), Action: "a", CredentialRef: "cred-win", BinaryName: "Rubeus.exe", BinarySHA256: "short"},
	} {
		_, err := f.client.Run(f.ctx, bad)
		require.Error(t, err)
	}

	// Hash-only credential fails closed.
	hashCred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		ID: "cred-hash", EngagementID: "eng-win", Kind: domain.CredentialNTLMHash,
		Principal: "labuser", Secret: []byte("0123456789abcdef0123456789abcdef"), MetadataJSON: `{}`,
	})
	require.NoError(t, err)
	_, err = f.client.Run(f.ctx, RunRequest{Target: testTarget(), Action: "a", CredentialRef: hashCred.ID})
	require.ErrorIs(t, err, ErrHashOnlyCredential)

	// Cleanup verification failure fails closed.
	f.transport.out = HelperOutput{ExitCode: 0, CleanupVerified: false}
	f.transport.out.Files = nil
	_, err = f.client.Run(f.ctx, RunRequest{Target: testTarget(), Action: "a", CredentialRef: "cred-win"})
	require.ErrorIs(t, err, ErrCleanupFailed)

	// Transport errors are redacted and never echo secret.
	f.transport.out = HelperOutput{CleanupVerified: true}
	f.transport.errs = errors.New("transport failed with Sup3rS3cret!")
	_, err = f.client.Run(f.ctx, RunRequest{Target: testTarget(), Action: "a", CredentialRef: "cred-win"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "Sup3rS3cret!")

	// Missing transport fails closed (no host fallback).
	f.client.Transport = nil
	_, err = f.client.Run(f.ctx, RunRequest{Target: testTarget(), Action: "a", CredentialRef: "cred-win"})
	require.ErrorIs(t, err, ErrUnavailable)
}

type fakeRuntimeProvider struct {
	created    []runtime.WorkloadSpec
	started    []runtime.WorkloadRef
	execs      [][]string
	stopped    []runtime.WorkloadRef
	cleaned    []runtime.WorkloadRef
	execOut    []byte
	execErr    error
	createErr  error
	stopErr    error
	cleanupErr error
}

func (f *fakeRuntimeProvider) Create(_ context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	f.created = append(f.created, spec)
	if f.createErr != nil {
		return runtime.WorkloadRef{}, f.createErr
	}
	return runtime.WorkloadRef{ID: "helper-1", Provider: runtime.ProviderDind, EngagementID: spec.EngagementID, Kind: spec.Kind, SecretBindings: spec.SecretBindings}, nil
}
func (f *fakeRuntimeProvider) Start(_ context.Context, ref runtime.WorkloadRef) error {
	f.started = append(f.started, ref)
	return nil
}
func (f *fakeRuntimeProvider) Exec(_ context.Context, _ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
	f.execs = append(f.execs, append([]string(nil), cmd...))
	if f.execErr != nil {
		return runtime.ExecResult{}, f.execErr
	}
	return runtime.ExecResult{Stdout: f.execOut}, nil
}
func (f *fakeRuntimeProvider) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, nil
}
func (f *fakeRuntimeProvider) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return nil
}
func (f *fakeRuntimeProvider) Reset(context.Context, runtime.WorkloadRef, string) error { return nil }
func (f *fakeRuntimeProvider) Stop(_ context.Context, ref runtime.WorkloadRef, _ bool) error {
	f.stopped = append(f.stopped, ref)
	return f.stopErr
}
func (f *fakeRuntimeProvider) Cleanup(_ context.Context, ref runtime.WorkloadRef) error {
	f.cleaned = append(f.cleaned, ref)
	return f.cleanupErr
}
func (f *fakeRuntimeProvider) Stats(context.Context, runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	return runtime.WorkloadStats{Running: true}, nil
}
func (f *fakeRuntimeProvider) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	return nil, nil
}

func TestWindowsWinRMTransportHelperRuntimeBindingAndCleanup(t *testing.T) {
	f := newWinRMTestFixture(t)
	f.addPasswordCred(t, "cred-win", "Sup3rS3cret!")
	wire, err := json.Marshal(map[string]any{
		"exit_code": 0, "stdout": "ok Sup3rS3cret!", "stderr": "",
		"files": map[string]string{}, "cleanup_verified": true,
	})
	require.NoError(t, err)
	rt := &fakeRuntimeProvider{execOut: wire}
	tr := NewRuntimeTransport(rt)
	require.Equal(t, "pwnix-lab-wine:local", tr.imageRef())
	_, err = tr.Run(f.ctx, HelperRequest{
		EngagementID: "eng-win", RunID: "run-win", NodeID: "node", SessionID: "sess",
		CredentialRef: "cred-win", NetworkName: "rt-labwin-eng-win", Host: "172.32.0.10", Port: 5985,
		Action: "asktgt", BinaryName: "Rubeus.exe", BinarySHA256: strings.Repeat("b", 64),
		Command: []string{"Rubeus.exe", "asktgt"}, Timeout: time.Minute, MaxOutputBytes: 4096,
	})
	require.NoError(t, err)
	require.Len(t, rt.created, 1)
	spec := rt.created[0]
	require.Equal(t, runtime.KindTool, spec.Kind)
	require.Equal(t, "pwnix-lab-wine:local", spec.ImageRef)
	require.Equal(t, domain.EnvironmentLab, spec.Environment)
	require.Equal(t, []runtime.NetworkAttachment{{SegmentID: "rt-labwin-eng-win"}}, spec.Networks)
	require.Empty(t, spec.Capabilities)
	require.Len(t, spec.SecretBindings, 1)
	require.Equal(t, "cred-win", spec.SecretBindings[0].CredentialID)
	require.Equal(t, "/work/.winrm/secret", spec.SecretBindings[0].FilePath)
	require.Equal(t, int64(0o400), spec.SecretBindings[0].FileMode)
	// Helper argv/env never contain the secret password.
	for _, arg := range spec.Cmd {
		require.NotContains(t, arg, "Sup3rS3cret!")
	}
	for _, env := range spec.Envs {
		require.NotContains(t, env, "Sup3rS3cret!")
	}
	for _, arg := range rt.execs[0] {
		require.NotContains(t, arg, "Sup3rS3cret!")
	}
	// Helper container is always stopped and cleaned up.
	require.Len(t, rt.stopped, 1)
	require.Len(t, rt.cleaned, 1)

	// Exec failure still cleans up and fails closed.
	rt2 := &fakeRuntimeProvider{execErr: errors.New("exec failed")}
	_, err = NewRuntimeTransport(rt2).Run(f.ctx, HelperRequest{
		EngagementID: "eng-win", CredentialRef: "cred-win", NetworkName: "rt-labwin-eng-win", Host: "172.32.0.10", Port: 5985,
	})
	require.ErrorIs(t, err, ErrUnavailable)
	require.Len(t, rt2.stopped, 1)
	require.Len(t, rt2.cleaned, 1)

	// Non-isolated network fails closed before any runtime call.
	rt3 := &fakeRuntimeProvider{}
	_, err = NewRuntimeTransport(rt3).Run(f.ctx, HelperRequest{
		EngagementID: "eng-win", CredentialRef: "cred-win", NetworkName: "bridge", Host: "172.32.0.10", Port: 5985,
	})
	require.ErrorIs(t, err, ErrTargetDenied)
	require.Empty(t, rt3.created)

	// Missing runtime fails closed (no host fallback).
	_, err = (&RuntimeTransport{}).Run(f.ctx, HelperRequest{EngagementID: "eng-win", CredentialRef: "cred-win", NetworkName: "rt-labwin-eng-win"})
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestWindowsWinRMTransportPropagatesCleanupErrors(t *testing.T) {
	f := newWinRMTestFixture(t)
	f.addPasswordCred(t, "cred-win", "Sup3rS3cret!")
	wire, err := json.Marshal(map[string]any{
		"exit_code": 0, "stdout": "ok", "stderr": "",
		"files": map[string]string{}, "cleanup_verified": true,
	})
	require.NoError(t, err)
	req := HelperRequest{
		EngagementID: "eng-win", RunID: "run-win", NodeID: "node", SessionID: "sess",
		CredentialRef: "cred-win", NetworkName: "rt-labwin-eng-win", Host: "172.32.0.10", Port: 5985,
		Action: "asktgt", BinaryName: "Rubeus.exe", BinarySHA256: strings.Repeat("b", 64),
		Command: []string{"Rubeus.exe", "asktgt"}, Timeout: time.Minute, MaxOutputBytes: 4096,
	}
	for _, tc := range []struct {
		name string
		rt   *fakeRuntimeProvider
	}{
		{"stop error", &fakeRuntimeProvider{execOut: wire, stopErr: errors.New("stop boom")}},
		{"cleanup error", &fakeRuntimeProvider{execOut: wire, cleanupErr: errors.New("cleanup boom")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRuntimeTransport(tc.rt).Run(f.ctx, req)
			require.ErrorIs(t, err, ErrUnavailable)
			require.Contains(t, err.Error(), "cleanup winrm helper")
			require.Len(t, tc.rt.stopped, 1)
			require.Len(t, tc.rt.cleaned, 1)
		})
	}
}

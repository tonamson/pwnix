package toolexec

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

func readWindowsFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "apt", name))
	require.NoError(t, err)
	return data
}

func TestWindowsManifestsBuildersAndPolicy(t *testing.T) {
	for _, name := range []string{"rubeus_action", "mimikatz_action", "sharphound_collect"} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, name)
		require.NoError(t, toolcatalog.Validate(m), name)
		require.Equal(t, "windows_native", m.Class, name)
		require.Equal(t, "pwnix-lab-wine:local", m.Image, name)
		require.Equal(t, "lab_windows", m.NetworkMode, name)
		require.Equal(t, "lab-windows", m.LabProfile, name)
		require.True(t, m.LabOnly, name)
		require.True(t, m.RequiresApproval, name)
		require.Contains(t, m.RequiresCapabilities, "winrm")
		require.Contains(t, m.RequiresCapabilities, "qemu_windows")
	}

	rubeus, _ := toolcatalog.Get("rubeus_action")
	policy, err := toolcatalog.ActionPolicyForManifest(rubeus, map[string]any{"action": "asktgt"})
	require.NoError(t, err)
	require.Equal(t, "kerberos_abuse", policy.ApprovalClass)
	require.Equal(t, "lab-windows", policy.LabProfile)
	require.True(t, policy.LabOnly)
	require.Equal(t, "lab_windows", policy.NetworkMode)
	policy, err = toolcatalog.ActionPolicyForManifest(rubeus, map[string]any{"action": "dump"})
	require.NoError(t, err)
	require.Equal(t, "credential_dump", policy.ApprovalClass)

	argv, err := rubeus.BuildArgs(json.RawMessage(`{"action":"asktgt","domain":"corp.example","dc":"10.20.0.10","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/rt-rubeus", "--action", "asktgt", "--domain", "corp.example", "--dc", "10.20.0.10",
		"--credential-ref", "cred-1", "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}",
	}, argv)
	// Non-credential Rubeus action emits no placeholders.
	argv, err = rubeus.BuildArgs(json.RawMessage(`{"action":"kerberoast","domain":"corp.example","dc":"10.20.0.10"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/rt-rubeus", "--action", "kerberoast", "--domain", "corp.example", "--dc", "10.20.0.10"}, argv)
	for _, args := range []string{
		`{"action":"asktgs","domain":"corp.example","dc":"10.20.0.10"}`,
		`{"action":"asktgt","domain":"corp.example","dc":"10.20.0.10"}`,
		`{"action":"asreproast","domain":"corp.example","dc":"10.20.0.10","credential_ref":"cred-1"}`,
		`{"action":"asktgt","domain":"corp.example","dc":"10.20.0.10","credential_ref":"cred-1","password":"hunter2"}`,
		`{"action":"asktgt","domain":"corp.example","dc":"10.20.0.10","credential_ref":"cred-1","flags":"--x"}`,
	} {
		_, err := rubeus.BuildArgs(json.RawMessage(args))
		require.Error(t, err, args)
	}

	mimikatz, _ := toolcatalog.Get("mimikatz_action")
	policy, err = toolcatalog.ActionPolicyForManifest(mimikatz, map[string]any{"action": "lsadump_dcsync"})
	require.NoError(t, err)
	require.Equal(t, "credential_dump", policy.ApprovalClass)
	require.True(t, policy.RequiresApproval)
	argv, err = mimikatz.BuildArgs(json.RawMessage(`{"action":"sekurlsa_logonpasswords","timeout_s":30}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/rt-mimikatz", "--action", "sekurlsa_logonpasswords"}, argv)
	argv, err = mimikatz.BuildArgs(json.RawMessage(`{"action":"lsadump_dcsync","domain":"corp.example","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	require.Contains(t, strings.Join(argv, " "), "--credential-ref cred-1")
	require.Contains(t, argv, "{{PWNIX_CRED_PASSWORD}}")
	for _, args := range []string{
		`{"action":"privilege_debug"}`,
		`{"action":"lsadump::sam"}`,
		`{"action":"sekurlsa_logonpasswords","flags":"--x"}`,
		`{"action":"sekurlsa_logonpasswords","password":"hunter2"}`,
	} {
		_, err := mimikatz.BuildArgs(json.RawMessage(args))
		require.Error(t, err, args)
	}

	sharp, _ := toolcatalog.Get("sharphound_collect")
	policy, err = toolcatalog.ActionPolicyForManifest(sharp, map[string]any{"credential_ref": "cred-1", "domain": "corp.example"})
	require.NoError(t, err)
	require.Equal(t, "ad_graph", policy.ApprovalClass)
	argv, err = sharp.BuildArgs(json.RawMessage(`{"domain":"corp.example","dc":"10.20.0.10","credential_ref":"cred-1","collection":"All","zip":true,"timeout_s":60}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/rt-sharphound", "--domain", "corp.example", "--dc", "10.20.0.10",
		"--credential-ref", "cred-1", "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}",
		"--collection", "All", "--zip",
	}, argv)
	for _, args := range []string{
		`{"domain":"corp.example"}`,
		`{"domain":"bad domain","credential_ref":"cred-1"}`,
		`{"domain":"corp.example","credential_ref":"cred-1","collection":"Everything"}`,
		`{"domain":"corp.example","credential_ref":"cred-1","password":"x"}`,
		`{"domain":"corp.example","credential_ref":"../cred"}`,
		`{"domain":"corp.example","credential_ref":"cred-1","extra":true}`,
	} {
		_, err := sharp.BuildArgs(json.RawMessage(args))
		require.Error(t, err, args)
	}
}

func TestWindowsParsersFixturesRedactionAndSharpHoundFiles(t *testing.T) {
	for _, tc := range []struct {
		parser  string
		fixture string
		secrets []string
	}{
		{"rubeus-json", "rubeus_kerberoast.txt", []string{"$krb5tgs$", "secretmaterial", "0123456789abcdef0123456789abcdef"}},
		{"rubeus-json", "rubeus_asktgt.txt", []string{"Sup3rS3cret!", "doIGAAoCAQoCAQ", "bG9uZ3RpY2tldGJsb2I"}},
		{"mimikatz-json", "mimikatz_sekurlsa.txt", []string{"Sup3rS3cret!", "0123456789abcdef0123456789abcdef"}},
		{"mimikatz-json", "mimikatz_dcsync.txt", []string{"0123456789abcdef0123456789abcdef"}},
	} {
		raw, ok := ParseToolOutput(tc.parser, readWindowsFixture(t, tc.fixture), 64*1024)
		require.True(t, ok, tc.fixture)
		require.True(t, json.Valid([]byte(raw)), tc.fixture)
		var out Phase3NormalizedOutput
		require.NoError(t, json.Unmarshal([]byte(raw), &out), tc.fixture)
		require.True(t, out.Redacted, tc.fixture)
		for _, secret := range tc.secrets {
			require.NotContains(t, raw, secret, "%s leaked %s", tc.fixture, secret)
		}
	}

	raw, ok := ParseToolOutput("sharphound-json", readWindowsFixture(t, "sharphound_summary.txt"), 64*1024)
	require.True(t, ok)
	var sharp Phase3NormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(raw), &sharp))
	require.Equal(t, "sharphound-json", sharp.Tool)
	require.Equal(t, "sharphound", strings.Split(sharp.Tool, "-")[0])
	require.EqualValues(t, 42, sharp.Summary["users"])
	require.EqualValues(t, 9, sharp.Summary["computers"])
	require.Equal(t, []string{"collect"}, sharp.Actions)
	require.NotNil(t, lookupFileParserNamed("sharphound_collect"))

	// Zip file parser: only bounded JSON entries; no traversal/symlink.
	zipBytes := func(entries map[string][]byte, symlink bool) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, data := range entries {
			h := &zip.FileHeader{Name: name, Method: zip.Store}
			if symlink {
				h.SetMode(os.ModeSymlink | 0o777)
			}
			w, err := zw.CreateHeader(h)
			require.NoError(t, err)
			_, _ = w.Write(data)
		}
		require.NoError(t, zw.Close())
		return buf.Bytes()
	}
	usersJSON := []byte(`{"data":[{"ObjectIdentifier":"u1"},{"ObjectIdentifier":"u2"}]}`)
	computersJSON := []byte(`{"data":[{"ObjectIdentifier":"c1"}]}`)
	archive := zipBytes(map[string][]byte{"users.json": usersJSON, "computers.json": computersJSON}, false)
	parsed, err := ParseToolOutputFiles("sharphound_collect", []CollectedFile{{Path: "/work/out/sharphound.zip", Data: archive}})
	require.NoError(t, err)
	out, ok := parsed.(Phase3NormalizedOutput)
	require.True(t, ok)
	require.EqualValues(t, 2, out.Summary["users"])
	require.EqualValues(t, 1, out.Summary["computers"])

	_, err = ParseToolOutputFiles("sharphound_collect", []CollectedFile{{Path: "/work/out/sharphound.zip", Data: zipBytes(map[string][]byte{"../users.json": usersJSON}, false)}})
	require.Error(t, err)
	_, err = ParseToolOutputFiles("sharphound_collect", []CollectedFile{{Path: "/work/out/sharphound.zip", Data: zipBytes(map[string][]byte{"users.json": usersJSON}, true)}})
	require.Error(t, err)
	// Oversize output rejected by the evaluator output cap path (parser itself
	// rejects too many entries/invalid zip).
	_, err = ParseToolOutputFiles("sharphound_collect", []CollectedFile{{Path: "/work/out/sharphound.zip", Data: []byte("not-a-zip")}})
	require.Error(t, err)
}

func TestRubeusManifestAllowlistAndParser(t *testing.T) {
	m, ok := toolcatalog.Get("rubeus_action")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	raw, ok := ParseToolOutput("rubeus-json", readWindowsFixture(t, "rubeus_kerberoast.txt"), 64*1024)
	require.True(t, ok)
	require.NotContains(t, raw, "$krb5tgs$")
	require.NotContains(t, raw, "secretmaterial")
	_, err := m.BuildArgs(json.RawMessage(`{"action":"unknown","domain":"corp.example","dc":"10.20.0.10"}`))
	require.Error(t, err)
}

func TestMimikatzManifestAllowlistAndParser(t *testing.T) {
	m, ok := toolcatalog.Get("mimikatz_action")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	raw, ok := ParseToolOutput("mimikatz-json", readWindowsFixture(t, "mimikatz_sekurlsa.txt"), 64*1024)
	require.True(t, ok)
	require.NotContains(t, raw, "Sup3rS3cret!")
	require.NotContains(t, raw, "0123456789abcdef0123456789abcdef")
	_, err := m.BuildArgs(json.RawMessage(`{"action":"lsadump::sam"}`))
	require.Error(t, err)
}

func TestSharpHoundCollectManifestAndParser(t *testing.T) {
	m, ok := toolcatalog.Get("sharphound_collect")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	raw, ok := ParseToolOutput("sharphound-json", readWindowsFixture(t, "sharphound_summary.txt"), 64*1024)
	require.True(t, ok)
	require.Contains(t, raw, `"sharphound-json"`)
	argv, err := m.BuildArgs(json.RawMessage(`{"domain":"corp.example","credential_ref":"cred-1","collection":"Default"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/rt-sharphound", "--domain", "corp.example", "--credential-ref", "cred-1", "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}", "--collection", "Default"}, argv)
}

type fakeWindowsNativeRunner struct {
	calls []struct {
		tool  string
		input WindowsNativeInput
	}
	result *WindowsNativeResult
	err    error
}

func (f *fakeWindowsNativeRunner) RunApproved(_ context.Context, tool string, input WindowsNativeInput) (*WindowsNativeResult, error) {
	f.calls = append(f.calls, struct {
		tool  string
		input WindowsNativeInput
	}{tool: tool, input: input})
	if f.err != nil {
		return nil, f.err
	}
	if f.result != nil {
		return f.result, nil
	}
	return &WindowsNativeResult{Tool: tool, Action: input.Action, ExitCode: 0, Output: "", CleanupDone: true}, nil
}

func TestWindowsNativeManifestRoutesThroughWindowsRunnerNotWine(t *testing.T) {
	ph := newPhase3Harness(t)
	ph.scopeRules = append(ph.scopeRules,
		domain.ScopeRule{ID: "scope-win-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "corp.example", Ports: "88", CreatedAt: ph.clock.Now()},
		domain.ScopeRule{ID: "scope-win-dc", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "10.20.0.10", Ports: "88", CreatedAt: ph.clock.Now()},
	)
	windowsRunner := &fakeWindowsNativeRunner{result: &WindowsNativeResult{
		Tool: "rubeus", Action: "kerberoast", ExitCode: 0,
		Output: string(readWindowsFixture(t, "rubeus_kerberoast.txt")), CleanupDone: true,
	}}
	ph.ex.WindowsRunner = windowsRunner
	args := map[string]any{"action": "kerberoast", "domain": "corp.example", "dc": "10.20.0.10"}
	are := ph.requireApproval(ph.request("", "rubeus_action", args))
	ph.approve(are.ApprovalID)
	res, err := ph.ex.Execute(ph.ctx, ph.request(are.ApprovalID, "rubeus_action", args))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Len(t, windowsRunner.calls, 1, "manifest must route to WindowsRunner")
	call := windowsRunner.calls[0]
	require.Equal(t, "rubeus", call.tool)
	require.Equal(t, "kerberoast", call.input.Action)
	require.Equal(t, "corp.example", call.input.Domain)
	require.Equal(t, "10.20.0.10", call.input.DC)
	require.Equal(t, testEngagementID, call.input.Target.EngagementID)
	require.Equal(t, "rt-labwin-"+testEngagementID, call.input.Target.NetworkName)
	_, _, _, runs := ph.runner.snapshot()
	require.Zero(t, runs, "Wine/lab container path must not run")

	// Missing WindowsRunner fails closed before approval request.
	ph2 := newPhase3Harness(t)
	ph2.scopeRules = ph.scopeRules
	_, err = ph2.ex.Execute(ph2.ctx, ph2.request("", "rubeus_action", args))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	approvals, _ := ph2.records.ListApprovalsByRun(ph2.ctx, testRunID)
	require.Empty(t, approvals)
}

func TestWindowsNativeManifestWinRMCredentialRouting(t *testing.T) {
	ph := newPhase3Harness(t)
	ph.scopeRules = append(ph.scopeRules,
		domain.ScopeRule{ID: "scope-win-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "corp.example", Ports: "88", CreatedAt: ph.clock.Now()},
		domain.ScopeRule{ID: "scope-win-dc", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "10.20.0.10", Ports: "88", CreatedAt: ph.clock.Now()},
	)
	runner := &fakeWindowsNativeRunner{result: &WindowsNativeResult{
		Tool: "rubeus", Action: "kerberoast", ExitCode: 0,
		Output: string(readWindowsFixture(t, "rubeus_kerberoast.txt")), CleanupDone: true,
	}}
	ph.ex.WindowsRunner = runner
	args := map[string]any{
		"action": "kerberoast", "domain": "corp.example", "dc": "10.20.0.10",
		"winrm_credential_ref": "cred-win",
	}
	are := ph.requireApproval(ph.request("", "rubeus_action", args))
	require.Contains(t, are.Approval.ProposedActionJSON, `"winrm_credential_ref":"cred-win"`)
	require.NotContains(t, are.Approval.ProposedActionJSON, "{PWNIX_CRED")
	ph.approve(are.ApprovalID)
	res, err := ph.ex.Execute(ph.ctx, ph.request(are.ApprovalID, "rubeus_action", args))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Len(t, runner.calls, 1)
	call := runner.calls[0]
	require.Equal(t, "rubeus", call.tool)
	require.Equal(t, "kerberoast", call.input.Action)
	require.Equal(t, "cred-win", call.input.WinRMCredentialRef)
	require.Empty(t, call.input.CredentialRef, "WinRM transport credential must not become target credential_ref")
	for _, arg := range []string{res.Invocation.ArgsJSON, res.Invocation.NormalizedArgvJSON} {
		require.NotContains(t, arg, "{PWNIX_CRED")
		require.NotContains(t, arg, "--credential-ref")
	}
	_, _, _, runs := ph.runner.snapshot()
	require.Zero(t, runs, "Wine/lab container path must not run")
}

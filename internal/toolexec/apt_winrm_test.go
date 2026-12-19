package toolexec

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
)

func TestClassifyCommandDestructiveAndPersistence(t *testing.T) {
	cases := map[string]string{
		"Remove-Item -Recurse C:\\Temp":       "destructive",
		"  ReMoVe-ItEm   -Recurse  C:\\Temp ": "destructive",
		"schtasks /create /tn x /tr y":        "persistence",
		"\tScHtAsKs\t/CREATE\t/tn\tx\t/tr\ty": "persistence",
		"New-LocalUser -Name x":               "persistence",
		"whoami":                              "remote_exec",
		"Get-ChildItem C:\\Users":             "remote_exec",
		"":                                    "remote_exec",
	}
	for input, want := range cases {
		require.Equal(t, want, ClassifyCommand(input), input)
		require.Equal(t, want, toolcatalog.ClassifyCommand(input), input)
	}
}

func TestEvilWinRMRemainsSkippedAndParserIsSanitized(t *testing.T) {
	_, ok := toolcatalog.Get("evil_winrm_exec")
	require.False(t, ok, "evil_winrm_exec must stay fail-closed while pinned evil-winrm 4.1 has no -x/--exec")
	reason, documented := toolcatalog.APTSkippedManifests["evil_winrm_exec"]
	require.True(t, documented)
	require.Contains(t, reason, "-x")
	require.Contains(t, reason, "winrm_powershell")

	out, ok := ParseToolOutput("evil-winrm-text", readTestFixture(t, "evil_winrm.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "EvilFixtureSecret")
	require.NotContains(t, out, "Evil-WinRM shell v4.1")
	require.NotContains(t, out, "Loading PS1 scripts")
	require.Contains(t, out, "corp\\\\administrator")
	var parsed impacketTextParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "evil-winrm-text", parsed.Parser)
	require.NotEmpty(t, parsed.Lines)

	ansi := []byte("\x1b[31m*Evil-WinRM* PS C:\\> whoami\x1b[0m\ncorp\\administrator\n\x00\x07password=SecretValue\n")
	out, ok = ParseToolOutput("evil-winrm-text", ansi, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NotContains(t, out, "\x1b")
	require.NotContains(t, out, "SecretValue")
	require.Contains(t, out, "corp\\\\administrator")
}

func TestWinRMPsParserFixtureANSIAndBounds(t *testing.T) {
	out, ok := ParseToolOutput("winrm-ps", readTestFixture(t, "apt/winrm_ps.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "\x1b")
	require.NotContains(t, out, "Objs")
	require.NotContains(t, out, "WinRMSecret")
	require.NotContains(t, out, "StderrSecret")
	require.Contains(t, out, "corp\\\\administrator")
	var parsed winrmPSParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "winrm-ps", parsed.Parser)
	require.NotNil(t, parsed.StatusCode)
	require.Equal(t, 0, *parsed.StatusCode)
	require.Nil(t, parsed.Error)
	require.Contains(t, parsed.Stdout, "whoami")
	require.Contains(t, parsed.Stdout, "corp\\administrator")

	for _, bad := range [][]byte{
		nil,
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`<html>not json</html>`),
		[]byte(`{"status_code":"0","stdout":"x","stderr":"","error":null}`),
		[]byte(`{"status_code":0,"stdout":"x","stderr":"","error":null} trailing`),
		[]byte(`{"status_code":0,"stdout":"x","stderr":"","error":null,"extra":1}`),
	} {
		out, ok := ParseToolOutput("winrm-ps", bad, parsedOutputDefaultMaxBytes)
		require.False(t, ok, string(bad))
		require.Empty(t, out)
	}

	errorPayload := []byte(`{"status_code":null,"stdout":"","stderr":"boom","error":"helper failed password=ErrorSecret"}`)
	out, ok = ParseToolOutput("winrm-ps", errorPayload, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NotContains(t, out, "ErrorSecret")
	require.Contains(t, out, "helper failed")
	var errParsed winrmPSParsed
	require.NoError(t, json.Unmarshal([]byte(out), &errParsed))
	require.Nil(t, errParsed.StatusCode)
	require.NotNil(t, errParsed.Error)

	oversize := []byte(`{"status_code":0,"stdout":"` + strings.Repeat("A", 100000) + `","stderr":"","error":null}`)
	out, ok = ParseToolOutput("winrm-ps", oversize, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.LessOrEqual(t, len(out), parsedOutputDefaultMaxBytes)
	var large winrmPSParsed
	require.NoError(t, json.Unmarshal([]byte(out), &large))
	require.True(t, large.Truncated)
}

func TestKerbruteParserCapsAt2000InputLines(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 2100; i++ {
		b.WriteString("2026/12/18 > [+] VALID USERNAME: user")
		b.WriteString(strconv.Itoa(i))
		b.WriteString("@CORP.EXAMPLE\n")
	}
	out, ok := ParseToolOutput("kerbrute-text", []byte(b.String()), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed kerbruteParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.ValidUsers, 1000)
	require.LessOrEqual(t, len(out), parsedOutputDefaultMaxBytes)
}

func TestKerbruteParserSprayNeverEchoesPasswords(t *testing.T) {
	out, ok := ParseToolOutput("kerbrute-text", readTestFixture(t, "apt/kerbrute_spray.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NotContains(t, out, "Summer2026!")
	require.NotContains(t, out, "SprayFixtureSecret")
	var parsed kerbruteParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, []string{"jdoe"}, parsed.ValidLogins)
	require.Equal(t, 1, parsed.InvalidLogins)
	require.Equal(t, 100, parsed.Tested)
	require.Equal(t, 1, parsed.Valid)
	require.NotEmpty(t, parsed.Errors)
	for _, line := range parsed.Errors {
		require.NotContains(t, line, "SprayFixtureSecret")
	}

	malformed := []byte("password=MalformedSecret\n\x1b[31m<html>garbage</html>\n")
	out, ok = ParseToolOutput("kerbrute-text", malformed, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NotContains(t, out, "MalformedSecret")
	require.NotContains(t, out, "\x1b")
}

func TestWinRMExecRequiresCredsAndScriptSize(t *testing.T) {
	m, ok := toolcatalog.Get("winrm_powershell")
	require.True(t, ok)
	require.NotContains(t, string(m.InputSchema), `"action"`)

	script := "whoami"
	encoded := base64.StdEncoding.EncodeToString([]byte(script))
	wantArgv := []string{
		"/opt/rt/bin/rt-winrm-ps.py",
		"--host", "10.20.30.40",
		"--user", "{{RT_CRED_USER}}",
		"--password", "{{RT_CRED_PASSWORD}}",
		"--port", "5985",
		"--script-b64", encoded,
	}
	argv, err := m.BuildArgs(json.RawMessage(`{"target":"10.20.30.40","credential_ref":"cred-1","script":"whoami"}`))
	require.NoError(t, err)
	require.Equal(t, wantArgv, argv)
	require.NoError(t, toolcatalog.ValidateCredentialPlaceholders(argv))

	multiline := "Get-Process\r\nWrite-Output 'ok'\n"
	rawArgs, err := json.Marshal(map[string]any{
		"target": "10.20.30.40", "credential_ref": "cred-1", "script": multiline,
	})
	require.NoError(t, err)
	multilineArgv, err := m.BuildArgs(rawArgs)
	require.NoError(t, err)
	decoded, err := base64.StdEncoding.DecodeString(multilineArgv[len(multilineArgv)-1])
	require.NoError(t, err)
	require.Equal(t, multiline, string(decoded))

	_, err = m.BuildArgs(json.RawMessage(`{"target":"10.20.30.40","credential_ref":"cred-1","script":"whoami","timeout_s":120}`))
	require.NoError(t, err)

	for _, bad := range []string{
		`{"target":"10.20.30.40","script":"whoami"}`,
		`{"target":"10.20.30.40","credential_ref":"cred-1","script":""}`,
		`{"target":"10.20.30.40","credential_ref":"cred-1","script":"a\u0000b"}`,
		`{"target":"10.20.30.40","credential_ref":"cred-1","script":"   "}`,
		`{"target":"bad target","credential_ref":"cred-1","script":"whoami"}`,
		`{"target":"10.20.30.40","credential_ref":"../bad","script":"whoami"}`,
		`{"target":"10.20.30.40","credential_ref":"cred-1","script":"whoami","action":"x"}`,
		`{"target":"10.20.30.40","credential_ref":"cred-1","script":"` + strings.Repeat("a", 4097) + `"}`,
		`{"target":"10.20.30.40","credential_ref":"cred-1","script":"whoami","timeout_s":4}`,
		`{"target":"10.20.30.40","credential_ref":"cred-1","script":"whoami","timeout_s":121}`,
		`{"target":"2001:db8::1","credential_ref":"cred-1","script":"whoami"}`,
	} {
		_, err := m.BuildArgs(json.RawMessage(bad))
		require.Error(t, err, bad)
	}

	policy, err := toolcatalog.ActionPolicyForManifest(m, map[string]any{
		"target": "10.20.30.40", "credential_ref": "cred-1", "script": "whoami",
	})
	require.NoError(t, err)
	require.Equal(t, "_default", policy.ActionKey)
	require.Equal(t, "remote_exec", policy.ActionClass)
	require.Equal(t, "remote_exec", policy.ApprovalClass)
	require.True(t, policy.RequiresApproval)

	destructive, err := toolcatalog.ActionPolicyForManifest(m, map[string]any{
		"target": "10.20.30.40", "credential_ref": "cred-1", "script": "Remove-Item -Recurse C:\\Temp",
	})
	require.NoError(t, err)
	require.Equal(t, "destructive", destructive.ActionClass)
	require.Equal(t, "destructive", destructive.ApprovalClass)
	require.True(t, destructive.RequiresApproval)

	persistence, err := toolcatalog.ActionPolicyForManifest(m, map[string]any{
		"target": "10.20.30.40", "credential_ref": "cred-1", "script": "schtasks /create /tn x /tr y",
	})
	require.NoError(t, err)
	require.Equal(t, "persistence", persistence.ActionClass)

	err = checkCredentialRequirements(CredentialMaterial{
		User:   "alice",
		NTHash: "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
	}, argv)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Equal(t, "password_required_for_hash_only", credentialUnavailableReason(err))
}

func TestWinRMGatewayRequiresExplicit5985Port(t *testing.T) {
	m, ok := toolcatalog.Get("winrm_powershell")
	require.True(t, ok)
	withGatewayManifest(t, m)

	setup := func(t *testing.T, ports string) (*harness, *fakeNetGuard) {
		h, guard, _, _ := setupGatewayHarness(t)
		require.NoError(t, h.records.DeleteScopeRule(h.ctx, "rule-ip-1"))
		rule := domain.ScopeRule{
			ID: "rule-winrm", EngagementID: testEngagementID,
			Type: domain.ScopeIP, Value: "10.20.30.40", Ports: ports,
			CreatedAt: h.clock.Now(),
		}
		require.NoError(t, h.records.AddScopeRule(h.ctx, rule))
		h.scopeRules = []domain.ScopeRule{rule}
		h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
		}}
		return h, guard
	}
	args := `{"target":"10.20.30.40","credential_ref":"cred-1","script":"whoami"}`
	requestFor := func(h *harness, approvalID string) ExecuteRequest {
		req := gatewayRequest(h, approvalID, args)
		req.ToolName = m.Name
		return req
	}

	t.Run("explicit 5985 allowed", func(t *testing.T) {
		h, guard := setup(t, "5985")
		are := h.requireApproval(requestFor(h, ""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandboxResultForWinRM())
		_, err := h.ex.Execute(h.ctx, requestFor(h, are.ApprovalID))
		require.NoError(t, err)
		snaps := guard.getSnapshots()
		require.Len(t, snaps, 1)
		allow := snaps[0].Engagements[testEngagementID].Allow
		require.Len(t, allow, 1)
		require.Equal(t, "10.20.30.40", allow[0].IP)
		require.Equal(t, "5985", allow[0].Port)
		require.Equal(t, "tcp", allow[0].Protocol)
	})

	t.Run("scope without explicit port denied", func(t *testing.T) {
		h, guard := setup(t, "")
		_, err := h.ex.Execute(h.ctx, requestFor(h, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("wrong-only 445 denied", func(t *testing.T) {
		h, guard := setup(t, "445")
		_, err := h.ex.Execute(h.ctx, requestFor(h, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("extra scope port is not effective", func(t *testing.T) {
		h, guard := setup(t, "445,5985")
		are := h.requireApproval(requestFor(h, ""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandboxResultForWinRM())
		_, err := h.ex.Execute(h.ctx, requestFor(h, are.ApprovalID))
		require.NoError(t, err)
		allow := guard.getSnapshots()[0].Engagements[testEngagementID].Allow
		require.Len(t, allow, 1)
		require.Equal(t, "5985", allow[0].Port)
		require.Equal(t, "tcp", allow[0].Protocol)
	})

	t.Run("wrong manifest protocol denied", func(t *testing.T) {
		wrong := m
		wrong.GatewayProtocols = []string{"udp"}
		withGatewayManifest(t, wrong)
		h, guard := setup(t, "5985")
		_, err := h.ex.Execute(h.ctx, requestFor(h, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})
}

func sandboxResultForWinRM() sandbox.ToolRunResult {
	return sandbox.ToolRunResult{
		ContainerID: "cid-winrm",
		ExitCode:    0,
		Stdout:      []byte(`{"status_code":0,"stdout":"ok","stderr":"","error":null}`),
	}
}

func TestGatewayArgPortsFixedManifests(t *testing.T) {
	for name, want := range map[string][]int{
		"kerbrute_enum":    {88},
		"winrm_powershell": {5985},
	} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, name)
		ports, err := gatewayArgPorts(m, map[string]any{})
		require.NoError(t, err, name)
		require.Equal(t, want, ports, name)
	}
}

func TestKerbruteGatewayRequires88TCPAndUDP(t *testing.T) {
	m, ok := toolcatalog.Get("kerbrute_enum")
	require.True(t, ok)
	withGatewayManifest(t, m)

	setup := func(t *testing.T, ports string) (*harness, *fakeNetGuard) {
		h, guard, _, resolver := setupGatewayHarness(t)
		require.NoError(t, h.records.DeleteScopeRule(h.ctx, "rule-ip-1"))
		rules := []domain.ScopeRule{
			{
				ID: "rule-kerb-domain", EngagementID: testEngagementID,
				Type: domain.ScopeDomain, Value: "corp.example", Ports: ports,
				CreatedAt: h.clock.Now(),
			},
			{
				ID: "rule-kerb-dc", EngagementID: testEngagementID,
				Type: domain.ScopeIP, Value: "10.20.30.40", Ports: ports,
				CreatedAt: h.clock.Now(),
			},
		}
		for _, rule := range rules {
			require.NoError(t, h.records.AddScopeRule(h.ctx, rule))
		}
		h.scopeRules = rules
		resolver.ips["corp.example"] = []net.IPAddr{{IP: net.ParseIP("10.20.30.40")}}
		h.ex.DataStager = &fakeDataStager{data: map[string][]byte{
			"users-small":     []byte("jdoe\n"),
			"passwords-small": []byte("Summer2026!\n"),
		}}
		return h, guard
	}
	requestFor := func(h *harness, args, approvalID string) ExecuteRequest {
		req := gatewayRequest(h, approvalID, args)
		req.ToolName = m.Name
		return req
	}
	userenumArgs := `{"action":"userenum","domain":"corp.example","dc":"10.20.30.40"}`
	sprayArgs := `{"action":"passwordspray","domain":"corp.example","dc":"10.20.30.40","users_wordlist_id":"users-small","passwords_wordlist_id":"passwords-small"}`
	run := func(t *testing.T, h *harness, args, approvalID string) error {
		req := requestFor(h, args, approvalID)
		if approvalID == "" {
			are := h.requireApproval(req)
			h.approve(are.ApprovalID)
			req = requestFor(h, args, are.ApprovalID)
		}
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-kerb", ExitCode: 0,
			Stdout: []byte("Version: 1.0.3 fixture - ropnop\nDone! Tested 0 usernames (0 valid)\n"),
		})
		_, err := h.ex.Execute(h.ctx, req)
		return err
	}

	t.Run("default userenum stages both lists and allows 88 tcp+udp", func(t *testing.T) {
		h, guard := setup(t, "88")
		require.NoError(t, run(t, h, userenumArgs, ""))
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Contains(t, specs[0].ReadOnlyFiles, "/work/data/users-small")
		require.Contains(t, specs[0].ReadOnlyFiles, "/work/data/passwords-small")
		require.Contains(t, specs[0].Cmd, "--users")
		require.NotContains(t, specs[0].Cmd, "--passwords")
		allow := guard.getSnapshots()[0].Engagements[testEngagementID].Allow
		protocols := map[string]bool{}
		for _, rule := range allow {
			require.Equal(t, "88", rule.Port)
			protocols[rule.Protocol] = true
		}
		require.Equal(t, map[string]bool{"tcp": true, "udp": true}, protocols)
	})

	t.Run("users wordlist field staged and executed", func(t *testing.T) {
		h, guard := setup(t, "88")
		args := `{"action":"userenum","domain":"corp.example","dc":"10.20.30.40","users_wordlist_id":"users-small"}`
		require.NoError(t, run(t, h, args, ""))
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Contains(t, specs[0].ReadOnlyFiles, "/work/data/users-small")
		require.Contains(t, specs[0].ReadOnlyFiles, "/work/data/passwords-small")
		require.NotEmpty(t, guard.getSnapshots())
	})

	t.Run("passwordspray stages and uses both lists", func(t *testing.T) {
		h, guard := setup(t, "88")
		require.NoError(t, run(t, h, sprayArgs, ""))
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Contains(t, specs[0].ReadOnlyFiles, "/work/data/users-small")
		require.Contains(t, specs[0].ReadOnlyFiles, "/work/data/passwords-small")
		require.Contains(t, specs[0].Cmd, "--passwords")
		allow := guard.getSnapshots()[0].Engagements[testEngagementID].Allow
		require.NotEmpty(t, allow)
		for _, rule := range allow {
			require.Equal(t, "88", rule.Port)
		}
	})

	t.Run("wrong-only 445 denied", func(t *testing.T) {
		h, guard := setup(t, "445")
		_, err := h.ex.Execute(h.ctx, requestFor(h, userenumArgs, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("extra scope port is not effective", func(t *testing.T) {
		h, guard := setup(t, "88,445")
		require.NoError(t, run(t, h, userenumArgs, ""))
		for _, rule := range guard.getSnapshots()[0].Engagements[testEngagementID].Allow {
			require.Equal(t, "88", rule.Port)
		}
	})

	t.Run("scope without explicit port denied", func(t *testing.T) {
		h, guard := setup(t, "")
		_, err := h.ex.Execute(h.ctx, requestFor(h, userenumArgs, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("wrong manifest protocol denied", func(t *testing.T) {
		wrong := m
		wrong.GatewayProtocols = []string{"tcp"}
		withGatewayManifest(t, wrong)
		h, guard := setup(t, "88")
		_, err := h.ex.Execute(h.ctx, requestFor(h, userenumArgs, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})
}

package toolexec

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
)

func netexecArgs(t *testing.T, raw string) []string {
	t.Helper()
	m, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	argv, err := m.BuildArgs([]byte(raw))
	require.NoError(t, err)
	return argv
}

func TestNetExecActionAllowlistAndArgv(t *testing.T) {
	m, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	require.Equal(t, "/opt/venv/bin/nxc", m.Binary)
	require.Equal(t, "netexec-json", m.OutputParser)
	require.Equal(t, "gateway", m.NetworkMode)
	require.True(t, m.UsesCredentials)

	// Anonymous SMB share enumeration: no credential flags and no fake --json.
	argv := netexecArgs(t, `{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares"}`)
	require.Equal(t, []string{
		"/opt/venv/bin/nxc", "smb", "10.0.0.5",
		"--timeout", "120", "--threads", "4", "--no-progress", "--shares",
	}, argv)
	require.NotContains(t, strings.Join(argv, " "), "--json")

	// Password auth uses placeholders only; username/domain overrides are
	// literals and never replace the secret placeholder.
	argv = netexecArgs(t, `{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"cred-1","username":"alice","domain":"corp.local"}`)
	require.Equal(t, []string{
		"/opt/venv/bin/nxc", "smb", "10.0.0.5",
		"--timeout", "120", "--threads", "4", "--no-progress",
		"-u", "alice", "-d", "corp.local", "-p", "{{RT_CRED_PASSWORD}}", "--users",
	}, argv)
	require.NotContains(t, strings.Join(argv, " "), "Sup3rSecret")

	// nthash selects -H and never emits -p.
	argv = netexecArgs(t, `{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"cred-1","auth_kind":"nthash"}`)
	require.Contains(t, argv, "-H")
	require.Contains(t, argv, "{{RT_CRED_NTHASH}}")
	require.NotContains(t, argv, "-p")
	require.NotContains(t, strings.Join(argv, " "), "31d6cfe0d16ae931b73c59d7e0c089c0")

	// Action flags for every supported protocol/action.
	for _, tc := range []struct {
		raw   string
		flags []string
	}{
		{`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_pass_pol","credential_ref":"c"}`, []string{"--pass-pol"}},
		{`{"protocol":"ldap","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"c"}`, []string{"--users"}},
		{`{"protocol":"ldap","targets":["10.0.0.5"],"action":"enum_groups","credential_ref":"c"}`, []string{"--groups"}},
		{`{"protocol":"ldap","targets":["10.0.0.5"],"action":"enum_computers","credential_ref":"c"}`, []string{"--computers"}},
		{`{"protocol":"ldap","targets":["10.0.0.5"],"action":"enum_pass_pol","credential_ref":"c"}`, []string{"--pass-pol"}},
		{`{"protocol":"winrm","targets":["10.0.0.6"],"action":"auth_check","credential_ref":"c"}`, nil},
		{`{"protocol":"mssql","targets":["10.0.0.7"],"action":"auth_check","credential_ref":"c"}`, nil},
		{`{"protocol":"ssh","targets":["10.0.0.8"],"action":"auth_check","credential_ref":"c"}`, nil},
	} {
		argv := netexecArgs(t, tc.raw)
		for _, flag := range tc.flags {
			require.Contains(t, argv, flag, tc.raw)
		}
	}
	argv = netexecArgs(t, `{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"c","command":"whoami"}`)
	require.Equal(t, "whoami", argv[len(argv)-1])
	require.Equal(t, "-x", argv[len(argv)-2])

	// SSH has no -d option and no hash authentication.
	argv = netexecArgs(t, `{"protocol":"ssh","targets":["10.0.0.8"],"action":"auth_check","credential_ref":"c"}`)
	require.NotContains(t, argv, "-d")
	require.NotContains(t, argv, "-H")

	// Bounds and defaults.
	argv = netexecArgs(t, `{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","timeout_s":30,"threads":2}`)
	require.Contains(t, argv, "30")
	require.Contains(t, argv, "2")

	// Invalid shapes/actions/targets/commands fail closed.
	for _, raw := range []string{
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_instances"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_sessions","credential_ref":"c"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_groups"}`,
		`{"protocol":"ldap","targets":["10.0.0.5"],"action":"enum_sessions","credential_ref":"c"}`,
		`{"protocol":"smb","targets":["10.0.0.5","10.0.0.6"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","credential_ref":"c","password":"literal"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","credential_ref":"c","command":"whoami"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"auth_check"}`,
		`{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"c"}`,
		`{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"c","command":"whoami\nnet user"}`,
		`{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"c","command":"-whoami"}`,
		`{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"c","command":"\u0000whoami"}`,
		`{"protocol":"smb","targets":["-10.0.0.5"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["10.0.0.5;rm -rf /"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":[],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","timeout_s":4}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","threads":9}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","username":"alice"}`,
		`{"protocol":"ssh","targets":["10.0.0.8"],"action":"auth_check","credential_ref":"c","auth_kind":"nthash"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","unknown":true}`,
	} {
		_, err := m.BuildArgs([]byte(raw))
		require.Error(t, err, raw)
	}
}

func TestNetExecActionProtocolActionMatrix(t *testing.T) {
	m, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	allowed := map[string]map[string]bool{
		"smb":   {"enum_shares": true, "enum_users": true, "enum_pass_pol": true, "auth_check": true},
		"ldap":  {"enum_users": true, "enum_groups": true, "enum_computers": true, "enum_pass_pol": true, "auth_check": true},
		"winrm": {"auth_check": true, "winrm_exec": true},
		"mssql": {"auth_check": true},
		"ssh":   {"auth_check": true},
	}
	actions := []string{"enum_shares", "enum_users", "enum_groups", "enum_pass_pol", "enum_computers", "auth_check", "winrm_exec"}
	for protocol, supported := range allowed {
		for _, action := range actions {
			args := map[string]any{
				"protocol": protocol, "targets": []any{"10.0.0.5"}, "action": action,
				"credential_ref": "cred-1",
			}
			if action == "winrm_exec" {
				args["command"] = "whoami"
			}
			_, err := toolcatalog.BuildArgs(m, args)
			if supported[action] {
				require.NoError(t, err, "%s/%s", protocol, action)
			} else {
				require.Error(t, err, "%s/%s", protocol, action)
			}
		}
	}
}

func TestNetExecDestructiveCommandPolicyAndStoredArgv(t *testing.T) {
	m, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	for action, want := range map[string]string{
		"enum_shares": "recon",
		"auth_check":  "auth_check",
		"winrm_exec":  "remote_exec",
	} {
		args := map[string]any{
			"protocol": "winrm", "targets": []any{"10.0.0.6"}, "action": action,
			"credential_ref": "cred-1",
		}
		if action == "winrm_exec" {
			args["command"] = "whoami"
		}
		if action == "enum_shares" {
			args["protocol"] = "smb"
		}
		ep, err := toolcatalog.ActionPolicyForManifest(m, args)
		require.NoError(t, err, action)
		require.Equal(t, want, ep.ApprovalClass, action)
	}
	ep, err := toolcatalog.ActionPolicyForManifest(m, map[string]any{
		"protocol": "winrm", "targets": []any{"10.0.0.6"}, "action": "winrm_exec",
		"credential_ref": "cred-1", "command": "rm -rf /",
	})
	require.NoError(t, err)
	require.Equal(t, "destructive", ep.ApprovalClass)

	argv := netexecArgs(t, `{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"cred-1"}`)
	stored := sanitizeStoredArgv(argv)
	joined := strings.Join(stored, " ")
	require.NotContains(t, joined, "{{RT_CRED_")
	require.NotContains(t, joined, "Sup3rSecret")
	require.Contains(t, joined, credentialRefToken)
}

func TestNetExecHashOnlyCredentialFailClosed(t *testing.T) {
	argv := netexecArgs(t, `{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"cred-1","auth_kind":"nthash"}`)
	err := checkCredentialRequirements(
		CredentialMaterial{User: "alice", Domain: "CORP", Password: "Sup3rSecret!"}, argv)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Equal(t, "nthash_required_for_password_only", credentialUnavailableReason(err))
	require.NoError(t, checkCredentialRequirements(
		CredentialMaterial{User: "alice", Domain: "CORP", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}, argv))

	passwordArgv := netexecArgs(t, `{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"cred-1"}`)
	err = checkCredentialRequirements(
		CredentialMaterial{User: "alice", Domain: "CORP", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}, passwordArgv)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Equal(t, "password_required_for_hash_only", credentialUnavailableReason(err))
}

type netexecTestResolver struct {
	ips map[string][]net.IPAddr
	err error
}

func (r netexecTestResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.ips[host], nil
}

func TestNetExecGatewayExplicitPortsAndDomainScope(t *testing.T) {
	m, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	info := sandbox.L3NetworkInfo{
		EngagementID: "eng-1", Name: "rt-l3-seg-1", SegmentName: "internal",
		SegmentID: "seg-1", SegmentCIDR: "10.10.0.0/24",
	}
	for protocol, want := range map[string]int{"smb": 445, "ldap": 389, "winrm": 5985, "mssql": 1433, "ssh": 22} {
		ports, found, err := toolcatalog.GatewayPortsForArgs(m, map[string]any{"protocol": protocol})
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, []int{want}, ports)
		got, err := gatewayArgPorts(m, map[string]any{"protocol": protocol})
		require.NoError(t, err)
		require.Equal(t, []int{want}, got)
	}
	_, _, err := toolcatalog.GatewayPortsForArgs(m, map[string]any{})
	require.Error(t, err)
	_, _, err = toolcatalog.GatewayPortsForArgs(m, map[string]any{"protocol": "rdp"})
	require.Error(t, err)

	args := map[string]any{"protocol": "smb", "targets": []any{"10.20.30.40"}}
	req := ExecuteRequest{
		Engagement: domain.Engagement{ID: "eng-1"},
		ScopeRules: []domain.ScopeRule{{ID: "scope-1", Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "445"}},
	}
	ex := &Executor{}
	plan, err := ex.compileGatewayPlan(context.Background(), req, m, args, info)
	require.NoError(t, err)
	require.Equal(t, []rtnet.AllowRule{
		{IP: "10.20.30.40", Port: "445", Protocol: "tcp"},
	}, plan.Policy.Allow)

	// Explicit ports are required: a scope rule that only authorizes 8080
	// cannot authorize the SMB 445 invocation.
	req.ScopeRules = []domain.ScopeRule{{ID: "scope-1", Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8080"}}
	_, err = ex.compileGatewayPlan(context.Background(), req, m, args, info)
	require.ErrorContains(t, err, "outside scope")

	// A broader scope rule still yields only the protocol's fixed port.
	req.ScopeRules = []domain.ScopeRule{{ID: "scope-1", Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "445,8080"}}
	plan, err = ex.compileGatewayPlan(context.Background(), req, m, args, info)
	require.NoError(t, err)
	require.Len(t, plan.Policy.Allow, 1)
	for _, rule := range plan.Policy.Allow {
		require.Equal(t, "445", rule.Port)
	}

	// Domain targets resolve through topology/DNS and remain bound to the
	// same explicit port; a domain with no matching scope rule fails closed.
	req.ScopeRules = []domain.ScopeRule{{ID: "scope-domain", Type: domain.ScopeDomain, Value: "dc01.corp.local", Ports: "445"}}
	ex.Resolver = netexecTestResolver{ips: map[string][]net.IPAddr{
		"dc01.corp.local": {{IP: net.ParseIP("10.20.30.40")}},
	}}
	args = map[string]any{"protocol": "smb", "targets": []any{"dc01.corp.local"}}
	plan, err = ex.compileGatewayPlan(context.Background(), req, m, args, info)
	require.NoError(t, err)
	require.Equal(t, []string{"10.20.30.40"}, plan.ResolvedIPs)
	require.Len(t, plan.Policy.Allow, 1)
	for _, rule := range plan.Policy.Allow {
		require.Equal(t, "445", rule.Port)
	}
	req.ScopeRules = []domain.ScopeRule{{ID: "scope-domain", Type: domain.ScopeDomain, Value: "other.corp.local", Ports: "445"}}
	_, err = ex.compileGatewayPlan(context.Background(), req, m, args, info)
	require.ErrorContains(t, err, "no matching include scope")

	// Multiple targets are compiled by the shared Task 9 path; the executor
	// controller still limits live gateway executions to one target.
	req.ScopeRules = []domain.ScopeRule{
		{ID: "scope-a", Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "445"},
		{ID: "scope-b", Type: domain.ScopeIP, Value: "10.20.30.41", Ports: "445"},
	}
	args = map[string]any{"protocol": "smb", "targets": []any{"10.20.30.40", "10.20.30.41"}}
	plan, err = ex.compileGatewayPlan(context.Background(), req, m, args, info)
	require.NoError(t, err)
	require.Len(t, plan.Policy.Allow, 2)
	require.ErrorContains(t, gatewayArgsTargetHost(m, args, "10.20.30.40"), "multi_target_gateway_unsupported")
}

func TestNetExecLegacyGatewayAuthDomainNotNetworkTarget(t *testing.T) {
	m, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	withGatewayManifest(t, m)
	h, _, _, _ := setupGatewayHarness(t)
	h.ex.L3 = nil // exercise the legacy compileGatewayPlan path
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-1": {User: "alice", Domain: "CORP", Password: "Sup3rSecret!"},
	}}
	h.scopeRules = []domain.ScopeRule{{
		ID: "rule-netexec-445", EngagementID: testEngagementID,
		Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "445",
		CreatedAt: h.clock.Now(),
	}}

	req := ExecuteRequest{
		Engagement: h.engagement, Policy: h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID, NodeID: testNodeID, ToolName: "netexec_action",
		Args: []byte(`{"protocol":"smb","targets":["10.20.30.40"],"action":"enum_shares","credential_ref":"cred-1","domain":"CORP"}`),
	}
	_, err := h.ex.Execute(h.ctx, req)
	var approval *ApprovalRequiredError
	require.ErrorAs(t, err, &approval,
		"auth domain CORP must not be treated as an out-of-scope network target")

	// The manifest-scoped target list rejects the auth domain for policy
	// compilation and keeps gatewayArgsTargetHost single-target.
	keys := gatewayTargetArgKeysForManifest(m)
	hosts, err := gatewayHostArgValues(map[string]any{
		"targets": []any{"10.20.30.40"}, "domain": "CORP",
	}, keys)
	require.NoError(t, err)
	require.Equal(t, []string{"10.20.30.40"}, hosts)
	require.ErrorContains(t,
		gatewayArgsTargetHost(m, map[string]any{"targets": []any{"10.20.30.40", "10.20.30.41"}}, "10.20.30.40"),
		"multi_target_gateway_unsupported")

	// The legacy compile path likewise extracts only the declared target.
	targets, err := extractGatewayTargets(map[string]any{
		"targets": []any{"10.20.30.40"}, "domain": "CORP",
	}, keys)
	require.NoError(t, err)
	require.Equal(t, []string{"10.20.30.40"}, targets)
}

func TestNetExecTextParserDuplicateRegistration(t *testing.T) {
	err := RegisterParser("netexec-text", parseNetExecTextOutput)
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate")
}

func TestNetExecNormalizedStdoutArtifactDropsCredentials(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.records.CreateRun(h.ctx, domain.Run{
		ID: testRunID, EngagementID: testEngagementID, Goal: "netexec",
		Origin: "test", Status: domain.RunRunning, CreatedAt: h.clock.Now(),
	}))
	inv := domain.ToolInvocation{ID: "inv-netexec", RunID: testRunID, NodeID: testNodeID}
	stdout := []byte(
		"SMB  10.0.0.5  445  DC01  [*] Windows Server 2022 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)\n" +
			"SMB  10.0.0.5  445  DC01  [+] CORP\\alice:NetExecFixtureSecret! (Pwn3d!)\n",
	)
	arts, err := h.ex.attachRunArtifacts(h.ctx, &inv, "netexec_action",
		sandbox.ToolRunResult{ExitCode: 0, Stdout: stdout}, nil)
	require.NoError(t, err)
	art := findArtifact(arts, "tool:netexec_action")
	require.NotNil(t, art)
	require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	data, _, err := h.art.Read(h.ctx, art.ID, 0)
	require.NoError(t, err)
	require.True(t, json.Valid(data))
	require.NotContains(t, string(data), "NetExecFixtureSecret")
	require.Contains(t, string(data), `"results"`)
	require.Contains(t, string(data), `"pwned":true`)
}

func TestNetExecSingleLabelGatewayTarget(t *testing.T) {
	for _, raw := range []string{"DC01", "CORP", "dc01.corp.local"} {
		target, err := parseGatewayTarget(raw)
		require.NoError(t, err, raw)
		require.Equal(t, strings.ToLower(raw), target.host)
	}
	for _, raw := range []string{"-DC01", "DC01;rm", strings.Repeat("A", 64)} {
		_, err := parseGatewayTarget(raw)
		require.Error(t, err, raw)
	}
}

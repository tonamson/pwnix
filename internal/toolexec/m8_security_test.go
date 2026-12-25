package toolexec

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

// m8SecurityHarness builds the shared toolexec harness with the M8 recon pack
// policy, passive source tokens, explicit port-53 rules and exclusion used by
// the M8 security tests.
func m8SecurityHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	now := h.clock.Now()
	h.policy = domain.EngagementPolicy{
		EngagementID:          testEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"subfinder", "gau", "dnsx"},
		AllowedPacksTools:     []string{"web-mvp", "recon-ext"},
		L3GatewayEnabled:      true,
		UpdatedAt:             now,
	}
	require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, h.policy))
	h.scopeRules = []domain.ScopeRule{
		{ID: "m8-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com", CreatedAt: now},
		{ID: "m8-domain-53", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com", Ports: "53", CreatedAt: now},
		{ID: "m8-ns-53", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "198.51.100.53", Ports: "53", CreatedAt: now},
		{ID: "m8-exclude", EngagementID: testEngagementID, Type: domain.ScopeExclude, Value: "bad.example.com", CreatedAt: now},
	}
	for _, rule := range h.scopeRules {
		require.NoError(t, h.records.AddScopeRule(h.ctx, rule))
	}
	return h
}

func m8SecurityRequest(h *harness, tool, args, approvalID string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     tool,
		Args:         json.RawMessage(args),
		ApprovalID:   approvalID,
	}
}

func TestM8SecurityScopeDeniesBeforeApprovalOrContainer(t *testing.T) {
	cases := []struct {
		name     string
		tool     string
		args     string
		notScope bool
	}{
		{"subfinder out of scope", "subfinder", `{"domain":"other.org"}`, false},
		{"subfinder excluded", "subfinder", `{"domain":"bad.example.com"}`, false},
		{"gau out of scope", "gau", `{"domain":"other.org"}`, false},
		{"httpx out of scope", "httpx", `{"targets":["https://other.org/"]}`, false},
		{"httpx excluded", "httpx", `{"targets":["https://bad.example.com/"]}`, false},
		{"katana out of scope", "katana", `{"urls":["https://other.org/"]}`, false},
		{"ffuf out of scope", "ffuf", `{"url_template":"https://other.org/FUZZ","wordlist_id":"dir-small"}`, false},
		{"ffuf template without FUZZ", "ffuf", `{"url_template":"https://app.example.com/admin","wordlist_id":"dir-small"}`, true},
		{"nuclei out of scope", "nuclei", `{"targets":["https://other.org/"],"template_group_ids":["takeover"]}`, false},
		{"sqlmap out of scope", "sqlmap", `{"url":"https://other.org/item?id=1"}`, false},
		{"sqlmap loopback denied", "sqlmap", `{"url":"http://127.0.0.1/item?id=1"}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := m8SecurityHarness(t)
			_, err := h.ex.Execute(h.ctx, m8SecurityRequest(h, tc.tool, tc.args, ""))
			require.Error(t, err)
			if tc.notScope {
				require.NotErrorIs(t, err, ErrScopeDenied, tc.tool)
				require.Contains(t, err.Error(), "invalid args", tc.tool)
			} else {
				require.ErrorIs(t, err, ErrScopeDenied, tc.tool)
			}
			require.Empty(t, h.sb.getRunSpecs(), "scope denial must happen before any container")
			require.Empty(t, h.sb.getImageRefs(), "scope denial must happen before image resolution")
			require.Empty(t, h.sb.getNetworkCalls(), "scope denial must not provision an engagement network")
			require.Empty(t, h.sb.getResearchNetworkCalls(), "scope denial must not provision a research network")
			approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
			require.NoError(t, aerr)
			require.Empty(t, approvals, "scope denial must not create an approval")
		})
	}
}

func TestM8SecurityGatewayResolvedIPsAndOutOfScopeDenied(t *testing.T) {
	t.Run("out of scope dnsx domain denied before approval", func(t *testing.T) {
		h, admin, _ := setupReconGatewayHarness(t)
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com","evil.org"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Equal(t, int64(1), admin.get().Version, "policy must not be pushed on denial")
	})
	t.Run("gateway missing explicit port 53 denied", func(t *testing.T) {
		h, _, _ := setupReconGatewayHarness(t)
		require.NoError(t, h.records.DeleteScopeRule(h.ctx, "rule-domain-53"))
		h.scopeRules = []domain.ScopeRule{{
			ID: "rule-domain-80", EngagementID: testEngagementID,
			Type: domain.ScopeDomain, Value: "example.com", Ports: "80", CreatedAt: h.clock.Now(),
		}}
		require.NoError(t, h.records.AddScopeRule(h.ctx, h.scopeRules[0]))
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
	})
	for _, target := range []struct {
		name string
		ip   string
	}{
		{"metadata IP", "169.254.169.254"},
		{"loopback IP", "127.0.0.1"},
		{"link-local IP", "169.254.10.10"},
		{"unspecified IP", "0.0.0.0"},
	} {
		t.Run("resolved "+target.name+" denied", func(t *testing.T) {
			h, _, resolver := setupReconGatewayHarness(t)
			resolver.set("a.example.com", target.ip)
			req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com"]}`)
			_, err := h.ex.Execute(h.ctx, req)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrDenied)
			require.Empty(t, h.sb.getRunSpecs(), "dangerous resolved address must deny before container")
		})
	}
	t.Run("unresolvable gateway domain denied", func(t *testing.T) {
		h, _, resolver := setupReconGatewayHarness(t)
		resolver.ips = map[string][]net.IPAddr{}
		resolver.errs = map[string]error{}
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
	})
}

func TestM8SecurityNetworkModes(t *testing.T) {
	t.Run("research tool uses research network and allowlisted guard scope", func(t *testing.T) {
		h := m8SecurityHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-subfinder", ExitCode: 0,
			Stdout: []byte(`{"host":"api.example.com","source":"crtsh"}` + "\n"),
		})
		res, err := h.ex.Execute(h.ctx, m8SecurityRequest(h, "subfinder", `{"domain":"example.com"}`, ""))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Contains(t, res.Output, `"parser":"subfinder-jsonl"`)

		calls := h.sb.getResearchNetworkCalls()
		require.Len(t, calls, 1, "research tool must provision the research network")
		require.Empty(t, h.sb.getNetworkCalls(), "research tool must not use the engagement target proxy")

		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.False(t, specs[0].Offline)
		require.False(t, specs[0].Gateway)
		require.Equal(t, "pwnix-eng-1", specs[0].NetworkName)
		require.Contains(t, specs[0].ProxyURL, "rtguard")

		snaps := h.guard.getSnapshots()
		require.NotEmpty(t, snaps)
		guard, ok := snaps[len(snaps)-1].Research[testEngagementID]
		require.True(t, ok, "research guard snapshot must be pushed for the engagement")
		allowedHost := func(host string) bool {
			for _, rule := range guard.ScopeRules {
				if strings.EqualFold(strings.TrimSpace(rule.Value), host) {
					return true
				}
			}
			return false
		}
		require.True(t, allowedHost("crt.sh"), "default research allowlist must include passive recon hosts")
		require.False(t, allowedHost("evil.example.com"), "arbitrary research host must not be in the guard scope")
		require.NotContains(t, strings.Join(intel.DefaultResearchAllowlist(), ","), "evil.example.com")
		require.Contains(t, strings.Join(intel.DefaultResearchAllowlist(), ","), "crt.sh")
	})

	t.Run("proxy tool requires approval then uses engagement proxy without leaking secret", func(t *testing.T) {
		h := m8SecurityHarness(t)
		req := m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, "")
		are := h.requireApproval(req)
		require.Equal(t, "medium", are.Approval.Risk)
		require.Empty(t, h.sb.getRunSpecs(), "no container before approval")
		require.Empty(t, h.sb.getNetworkCalls(), "no network provisioning before approval")
		require.NotContains(t, are.Approval.ProposedActionJSON, "proxy-secret")
		var proposed map[string]any
		require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
		require.Equal(t, "httpx", proposed["tool"])
		require.Equal(t, "proxy", proposed["network_mode"])
		require.Equal(t, "medium", proposed["risk"])
		require.Equal(t, "pwnix-tools-web:local", proposed["image"])
		argv, ok := proposed["normalized_argv"].([]any)
		require.True(t, ok)
		joined := fmt.Sprint(argv)
		for _, want := range []string{"/usr/local/bin/httpx", "-l", "/work/input/targets.txt", "-json"} {
			require.Contains(t, joined, want)
		}

		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-httpx", ExitCode: 0,
			Stdout: []byte(`{"url":"https://app.example.com/","status_code":200,"title":"Example","tech":["nginx"]}` + "\n"),
		})
		res, err := h.ex.Execute(h.ctx, m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, are.ApprovalID))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)

		netCalls := h.sb.getNetworkCalls()
		require.Len(t, netCalls, 1, "proxy tool must use the engagement network")
		require.Empty(t, h.sb.getResearchNetworkCalls())
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, "rt-eng-eng-1", specs[0].NetworkName)
		require.Equal(t, "http://eng-1:proxy-secret-eng-1@rtguard:8080", specs[0].ProxyURL)
		require.False(t, specs[0].Offline)
		require.False(t, specs[0].Gateway)
		require.Equal(t, map[string][]byte{
			"/work/input/targets.txt": []byte("https://app.example.com/\n"),
		}, specs[0].ReadOnlyFiles)
		require.Nil(t, specs[0].Files, "staged targets must never be writable")
		require.NotContains(t, res.Invocation.NormalizedArgvJSON, "proxy-secret")
		require.NotContains(t, res.Invocation.ArgsJSON, "proxy-secret")
	})

	t.Run("offline pcap tool has no proxy and uses the offline network", func(t *testing.T) {
		h := m8SecurityHarness(t)
		art, err := h.art.Put(h.ctx, testRunID, "recon-test:pcap", domain.ArtifactUntrusted, "application/vnd.tcpdump.pcap", readTestFixture(t, "recon/sample.pcap"))
		require.NoError(t, err)
		args := fmt.Sprintf(`{"input_artifact_id":%q}`, art.ID)
		req := m8SecurityRequest(h, "pcap_analyze", args, "")
		are := h.requireApproval(req)
		require.Empty(t, h.sb.getRunSpecs())

		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-pcap", ExitCode: 0, Stdout: readTestFixture(t, "recon/tshark.json"),
		})
		res, err := h.ex.Execute(h.ctx, m8SecurityRequest(h, "pcap_analyze", args, are.ApprovalID))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Contains(t, res.Output, `"packet_count":4`)

		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.True(t, specs[0].Offline, "pcap_analyze must run offline")
		require.Empty(t, specs[0].ProxyURL, "offline tool must have no proxy URL")
		require.Equal(t, "rt-offline-eng-1", specs[0].NetworkName)
		require.Equal(t, readTestFixture(t, "recon/sample.pcap"), specs[0].ReadOnlyFiles["/work/input/capture.pcap"])
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.sb.getResearchNetworkCalls())
		require.Equal(t, []string{testEngagementID}, h.sb.getOfflineNetworkCalls())
		require.Empty(t, h.guard.getSnapshots(), "offline tool must not push a proxy guard policy")
	})
}

func TestM8SecuritySQLMapPlaceholderRedactionAndForbiddenFlags(t *testing.T) {
	forbidden := []string{
		"--os-", "--file-read", "--file-write", "--file-dest", "--dump", "--sql-query",
		"--sql-shell", "--sql-file", "--tamper", "--eval", "--priv-esc", "--forms",
		"--crawl", "--passwords", "--users", "--dbs", "--tables", "--columns",
		"--schema", "--shell", "--udf-inject", "--reg-add", "--level=3",
		"--risk=2",
	}
	manifest, ok := toolcatalog.Get("sqlmap")
	require.True(t, ok)
	variants := []map[string]any{
		{"url": "https://app.example.com/item?id=1"},
		{"url": "https://app.example.com/item?id=1", "level": 1},
		{"url": "https://app.example.com/item?id=1", "level": 2},
		{"url": "https://app.example.com/item?id=1", "risk": 1},
		{"url": "https://app.example.com/item?id=1", "technique": "BEUST"},
		{"url": "https://app.example.com/item?id=1", "timeout_s": 10},
		{"url": "https://app.example.com/item?id=1", "timeout_s": 120},
		{"url": "https://app.example.com/login", "method": "POST", "data": "user=a&pass=b"},
		{"url": "https://app.example.com/login", "method": "POST", "data": "user=a&pass=b", "level": 2, "timeout_s": 60},
	}
	for i, args := range variants {
		raw, err := json.Marshal(args)
		require.NoError(t, err)
		argv, err := manifest.BuildArgs(raw)
		require.NoError(t, err, "variant %d", i)
		joined := strings.ToLower(strings.Join(argv, " "))
		for _, flag := range forbidden {
			require.NotContains(t, joined, flag, "variant %d emitted forbidden sqlmap flag %s: %v", i, flag, argv)
		}
		require.Contains(t, argv, "--proxy={{PWNIX_PROXY_URL}}", "variant %d must keep the runtime proxy placeholder", i)
		require.NotContains(t, joined, "proxy-secret")
	}

	h := m8SecurityHarness(t)
	args := `{"url":"https://app.example.com/item?id=1"}`
	are := h.requireApproval(m8SecurityRequest(h, "sqlmap", args, ""))
	require.NotContains(t, are.Approval.ProposedActionJSON, "proxy-secret")
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	argvAny, ok := proposed["normalized_argv"].([]any)
	require.True(t, ok)
	joined := strings.ToLower(fmt.Sprint(argvAny))
	require.Contains(t, joined, "--proxy=<redacted>", "stored/proposed argv must redact the proxy placeholder")
	for _, flag := range forbidden {
		require.NotContains(t, joined, flag)
	}

	inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
	require.NoError(t, err)
	require.Contains(t, strings.ToLower(inv.NormalizedArgvJSON), "--proxy=<redacted>")
	require.NotContains(t, inv.NormalizedArgvJSON, "proxy-secret")

	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-sqlmap", ExitCode: 0, Stderr: readTestFixture(t, "recon/sqlmap.txt"),
	})
	res, err := h.ex.Execute(h.ctx, m8SecurityRequest(h, "sqlmap", args, are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	// Runtime argv receives the real proxy URL; it is never persisted.
	runtimeJoined := strings.Join(specs[0].Cmd, " ")
	require.Contains(t, runtimeJoined, "--proxy=http://eng-1:proxy-secret-eng-1@rtguard:8080")
	stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
	require.NoError(t, err)
	require.NotContains(t, stored.NormalizedArgvJSON, "proxy-secret")
	require.NotContains(t, stored.ArgsJSON, "proxy-secret")

	events, err := h.records.ListEvents(h.ctx, nil, 0, 500)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "proxy-secret", "event %s leaked the proxy secret", ev.Kind)
	}
}

func TestM8SecurityApprovalInvalidationAndDeny(t *testing.T) {
	t.Run("changed args invalidate approval", func(t *testing.T) {
		h := m8SecurityHarness(t)
		req := m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, "")
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		changed := m8SecurityRequest(h, "httpx", `{"targets":["https://www.example.com/"]}`, are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, changed)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("changed scope rules invalidate approval", func(t *testing.T) {
		h := m8SecurityHarness(t)
		req := m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, "")
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		changed := m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, are.ApprovalID)
		changed.ScopeRules = append(changed.ScopeRules, domain.ScopeRule{
			ID: "extra", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.org", CreatedAt: h.clock.Now(),
		})
		_, err := h.ex.Execute(h.ctx, changed)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("changed image digest invalidates approval", func(t *testing.T) {
		h := m8SecurityHarness(t)
		req := m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, "")
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		h.sb.imageID = "sha256:" + strings.Repeat("b", 64)
		_, err := h.ex.Execute(h.ctx, m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("denied approval rejected with structured reason and no container", func(t *testing.T) {
		h := m8SecurityHarness(t)
		are := h.requireApproval(m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, ""))
		require.NoError(t, h.records.DecideApproval(h.ctx, are.ApprovalID, domain.ApprovalDenied, "operator denied recon probe", h.clock.Now()))
		_, err := h.ex.Execute(h.ctx, m8SecurityRequest(h, "httpx", `{"targets":["https://app.example.com/"]}`, are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "denied")
		require.Empty(t, h.sb.getRunSpecs())
	})
}

func TestM8SecurityParserFuzzSeedsAllNewParsersNoPanic(t *testing.T) {
	seeds := [][]byte{
		[]byte(""),
		[]byte("null"),
		[]byte("[]"),
		[]byte("{}"),
		[]byte("{broken"),
		[]byte("\n\n\n"),
		[]byte(`{"host":{"nested":1}}` + "\n"),
		[]byte(`{"status_code":123,"tech":"not-array"}` + "\n"),
		[]byte(`[{"_source":{"layers":{"frame":{"x":1}}}}]`),
		[]byte("; transfer failed\n"),
		[]byte("Parameter: id (GET)\nType: boolean\nTitle: blind\n"),
		[]byte(strings.Repeat("x", 8192)),
		{0xff, 0x00, 0x7b, 0x7d},
	}
	parsers := []string{
		reconParserSubfinder, reconParserDNSX, reconParserHTTPX, reconParserKatana, reconParserGAU,
		reconParserFFUF, reconParserNuclei, reconParserSQLMap, reconParserDigAXFR, reconParserTshark,
	}
	for _, name := range parsers {
		for i, seed := range seeds {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("parser %s panicked on seed %d: %v", name, i, r)
					}
				}()
				out, ok := ParseToolOutput(name, seed, parsedOutputDefaultMaxBytes)
				if ok {
					require.True(t, json.Valid([]byte(out)), "parser %s seed %d produced invalid JSON: %s", name, i, out)
				}
			}()
		}
	}
	// ffuf file parser fails closed on malformed/absent collected files.
	_, err := ParseToolOutputFiles("ffuf", []CollectedFile{{Path: "/work/out/ffuf.json", Data: []byte("{broken")}})
	require.Error(t, err)
	_, err = ParseToolOutputFiles("ffuf", []CollectedFile{{Path: "/work/out/other.json", Data: readTestFixture(t, "recon/ffuf.json")}})
	require.Error(t, err)
}

func TestM8SecurityNoCVEBinScanAndStrictSchemas(t *testing.T) {
	if _, ok := toolcatalog.Get("cve_bin_scan"); ok {
		t.Fatal("cve_bin_scan must not have a manifest")
	}
	for _, name := range []string{
		"subfinder", "dnsx", "httpx", "katana", "gau",
		"ffuf", "nuclei", "sqlmap", "dns_axfr", "pcap_analyze",
	} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, "missing M8 manifest %s", name)
		var schema map[string]any
		require.NoError(t, json.Unmarshal(m.InputSchema, &schema), name)
		require.Equal(t, "object", schema["type"], name)
		require.Equal(t, false, schema["additionalProperties"], "%s must be strict (additionalProperties=false)", name)
		// Unknown field rejection must fail closed.
		_, err := m.ValidateArgs(json.RawMessage(`{"unexpected_field":true}`))
		require.Error(t, err, "%s must reject unknown fields", name)
	}
}

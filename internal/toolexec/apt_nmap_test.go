package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
)

func TestParseNmapXMLFixture(t *testing.T) {
	out, ok := ParseToolOutput("nmap-xml", readTestFixture(t, "nmap.xml"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "NmapFixtureSecret")
	require.Contains(t, out, "[REDACTED]")

	var top map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &top))
	require.Equal(t, "nmap-xml", top["parser"])
	hosts, ok := top["hosts"].([]any)
	require.True(t, ok)
	require.Len(t, hosts, 1)
	host, ok := hosts[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "10.0.0.5", host["address"])
	require.Equal(t, "up", host["status"])
	require.Equal(t, []any{"dc01.corp.example"}, host["hostnames"])
	osMatches, ok := host["os_matches"].([]any)
	require.True(t, ok, "os_matches must be a normalized array")
	require.Len(t, osMatches, 1)
	ports, ok := host["ports"].([]any)
	require.True(t, ok)
	require.Len(t, ports, 2)
	port := ports[0].(map[string]any)
	for _, key := range []string{"port", "protocol", "state", "service", "product", "version", "extrainfo", "method", "scripts"} {
		require.Contains(t, port, key, "normalized port field %s", key)
	}
	scripts := port["scripts"].([]any)
	require.Len(t, scripts, 1)
	require.Equal(t, "http-title", scripts[0].(map[string]any)["id"])

	// Malformed XML returns ok=false rather than a partial normalized object.
	for _, bad := range [][]byte{
		[]byte(`<nmaprun><host><address addr="10.0.0.5"/></host>`),
		[]byte(`<nmaprun><host><port protocol="tcp" portid="notaport"/></host></nmaprun>`),
		[]byte(`<nmaprun><host><port protocol="tcp" portid="0"/></host></nmaprun>`),
		[]byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun/>`),
		[]byte{0xff, 0xfe, 0x00},
	} {
		got, ok := ParseToolOutput("nmap-xml", bad, parsedOutputDefaultMaxBytes)
		require.False(t, ok, "%q", string(bad))
		require.Empty(t, got)
	}
}

func TestParseNmapXMLEdgeSanitized(t *testing.T) {
	out, ok := ParseToolOutput("nmap-xml", readTestFixture(t, "apt/nmap_edge.xml"), 4<<20)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "NmapEdgeSecret")
	require.NotContains(t, out, "edge-secret")
	require.Contains(t, out, "[REDACTED]")

	var parsed nmapParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.Hosts, 1)
	host := parsed.Hosts[0]
	require.Equal(t, "up", host.Status)
	require.Equal(t, "Samba AD DC", host.OSMatches[0].Name)
	require.Len(t, host.Ports, maxNmapPorts)
	require.NotEmpty(t, host.Ports[0].Scripts)
	require.LessOrEqual(t, utf8.RuneCountInString(host.Ports[0].Scripts[0].Output), maxNmapScriptOutput)
	require.NotContains(t, host.Ports[0].Scripts[0].Output, "tail")
	require.NotContains(t, host.Hostnames[1], "\x7f")
	for _, field := range append([]string{host.Address, host.Status}, host.Hostnames...) {
		require.False(t, strings.ContainsFunc(field, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}), "control character in %q", field)
	}

	// More than maxNmapHosts is bounded.
	var many strings.Builder
	many.WriteString(`<nmaprun>`)
	for i := 0; i < maxNmapHosts+5; i++ {
		many.WriteString(`<host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host>`)
	}
	many.WriteString(`</nmaprun>`)
	out, ok = ParseToolOutput("nmap-xml", []byte(many.String()), 2<<20)
	require.True(t, ok)
	parsed = nmapParsed{}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.Hosts, maxNmapHosts)
}

func TestNmapCleanStripsANSIAndControlChars(t *testing.T) {
	require.Equal(t, "red green", nmapClean("\x1b[31mred\x1b[0m\x7f\tgreen", 64))
	require.Equal(t, "abcdef", nmapClean("abc\x7fdef", 64))
}

func TestNmapScanEndToEndUntrustedArtifact(t *testing.T) {
	nmap, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	withGatewayManifest(t, nmap)
	h, _, _, _ := setupGatewayHarness(t)
	args := `{"targets":["10.20.30.40"],"ports":"8080"}`
	requestFor := func(approvalID string) ExecuteRequest {
		req := gatewayRequest(h, approvalID, args)
		req.ToolName = nmap.Name
		return req
	}
	are := h.requireApproval(requestFor(""))
	h.approve(are.ApprovalID)
	fixture := readTestFixture(t, "nmap.xml")
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-nmap", ExitCode: 0, Stdout: fixture})
	res, err := h.ex.Execute(h.ctx, requestFor(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Contains(t, res.Output, `"product":"Samba"`)
	require.NotContains(t, res.Output, "NmapFixtureSecret")
	require.Contains(t, res.Output, "[REDACTED]")

	raw := findArtifact(res.Artifacts, "tool:"+nmap.Name)
	require.NotNil(t, raw, "raw XML must be retained as an untrusted artifact")
	require.Equal(t, domain.ArtifactUntrusted, raw.Trust)
	data, _, err := h.art.Read(h.ctx, raw.ID, 0)
	require.NoError(t, err)
	require.Contains(t, string(data), "<nmaprun")
	require.NotContains(t, string(data), "NmapFixtureSecret")
	require.Contains(t, string(data), "[REDACTED]")
}

func TestNmapGatewayPortsAndDomainFailClosed(t *testing.T) {
	nmap, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	withGatewayManifest(t, nmap)
	requestFor := func(h *harness, args string) ExecuteRequest {
		req := gatewayRequest(h, "", args)
		req.ToolName = nmap.Name
		return req
	}

	for _, target := range []string{"10.20.30.99", "10.99.0.0/24"} {
		t.Run("out-of-scope "+target+" denied before approval", func(t *testing.T) {
			h, guard, _, _ := setupGatewayHarness(t)
			_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["`+target+`"],"ports":"8080"}`))
			require.Error(t, err)
			require.ErrorIs(t, err, ErrScopeDenied)
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, guard.getSnapshots())
			invs, ierr := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
			require.NoError(t, ierr)
			require.Empty(t, invs)
			approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
			require.NoError(t, aerr)
			require.Empty(t, approvals)
		})
	}

	t.Run("ports outside explicit scope denied before approval", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["10.20.30.40"],"ports":"8080,9090"}`))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("missing gateway ports rejected by builder", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["10.20.30.40"]}`))
		require.Error(t, err)
		require.ErrorIs(t, err, toolcatalog.ErrGatewayPortsRequired)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
		require.Empty(t, h.sb.getEnsureNetCalls())
	})

	t.Run("top_ports rejected by builder", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["10.20.30.40"],"ports":"8080","top_ports":100}`))
		require.Error(t, err)
		require.ErrorIs(t, err, toolcatalog.ErrGatewayPortsRequired)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
		require.Empty(t, h.sb.getEnsureNetCalls())
	})

	t.Run("unresolved domain target fails closed", func(t *testing.T) {
		h, guard, _, resolver := setupGatewayHarness(t)
		h.scopeRules = append(h.scopeRules, domain.ScopeRule{
			ID: "rule-domain", EngagementID: testEngagementID,
			Type: domain.ScopeDomain, Value: "dc01.corp.example", Ports: "8080",
		})
		resolver.errs["dc01.corp.example"] = errors.New("synthetic resolver failure")
		_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["dc01.corp.example"],"ports":"8080"}`))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})
}

type capCall struct {
	metric string
	delta  int
}

type fakeCapChecker struct {
	mu         sync.Mutex
	calls      []capCall
	failMetric string
	failErr    error
}

func (f *fakeCapChecker) Check(context.Context, string, string) error { return nil }

func (f *fakeCapChecker) IncrementAndCheck(_ context.Context, _, _, metric string, delta int) error {
	f.mu.Lock()
	f.calls = append(f.calls, capCall{metric: metric, delta: delta})
	fail := f.failMetric == metric
	err := f.failErr
	f.mu.Unlock()
	if fail {
		return err
	}
	return nil
}

func (f *fakeCapChecker) getCalls() []capCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capCall(nil), f.calls...)
}

func TestNmapCapPrecheck(t *testing.T) {
	nmap, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	withGatewayManifest(t, nmap)
	requestFor := func(h *harness, args string) ExecuteRequest {
		req := gatewayRequest(h, "", args)
		req.ToolName = nmap.Name
		return req
	}

	t.Run("cap exceeded emits cap_reached without approval or sandbox", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		h.ex.Caps = &fakeCapChecker{
			failMetric: domain.CapMetricActions,
			failErr:    &policy.CapExceededError{Metric: domain.CapMetricActions, Limit: 1, Value: 2},
		}
		_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["10.20.30.40"],"ports":"8080"}`))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCapReached)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getEnsureNetCalls())
		require.Empty(t, guard.getSnapshots())
		var are *ApprovalRequiredError
		require.False(t, errors.As(err, &are))
		approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
		require.NoError(t, aerr)
		require.Empty(t, approvals)
		runID := testRunID
		events, eerr := h.records.ListEvents(h.ctx, &runID, 0, 100)
		require.NoError(t, eerr)
		found := false
		for _, event := range events {
			if event.Kind == "cap_reached" {
				found = true
				require.Contains(t, event.PayloadJSON, "actions")
			}
		}
		require.True(t, found, "expected cap_reached event")
	})

	t.Run("deltas are actions plus one hosts plus unique targets accounts zero", func(t *testing.T) {
		h, _, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{}
		h.ex.Caps = caps
		h.requireApproval(requestFor(h, `{"targets":["10.20.30.40"],"ports":"8080"}`))
		require.Equal(t, []capCall{
			{metric: domain.CapMetricActions, delta: 1},
			{metric: domain.CapMetricHosts, delta: 1},
			{metric: domain.CapMetricAccounts, delta: 0},
		}, caps.getCalls())
		require.Empty(t, h.sb.getRunSpecs(), "approval-pending call must not start a container")
	})
}

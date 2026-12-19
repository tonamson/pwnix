package toolexec

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
	"rtresearch/internal/vault"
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

func TestParseNmapXMLQuotedSecretValidJSON(t *testing.T) {
	doc := `<nmaprun><host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="443"><state state="open"/><script id="http-title" output="password=&quot;QuotedSecret&quot;"/></port></ports></host></nmaprun>`
	out, ok := ParseToolOutput("nmap-xml", []byte(doc), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)), "quoted credential redaction must keep JSON valid: %s", out)
	require.NotContains(t, out, "QuotedSecret")
	require.Contains(t, out, "[REDACTED]")
	var parsed nmapParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "http-title", parsed.Hosts[0].Ports[0].Scripts[0].ID)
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
	require.LessOrEqual(t, len(host.Ports[0].Scripts[0].Output), maxNmapScriptOutputBytes)
	require.True(t, utf8.ValidString(host.Ports[0].Scripts[0].Output))
	require.NotContains(t, host.Ports[0].Scripts[0].Output, "tail")
	require.NotContains(t, host.Ports[0].Scripts[0].Output, "NmapEdgeSecret")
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

func TestParseNmapXMLScriptByteBound(t *testing.T) {
	// 3000 runes but 6000 bytes: the old rune bound would keep 6000 bytes.
	payload := strings.Repeat("é", 3000)
	xml := `<nmaprun><host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="443"><state state="open"/><script id="ssl-cert" output="` + payload + `"/></port></ports></host></nmaprun>`
	out, ok := ParseToolOutput("nmap-xml", []byte(xml), 4<<20)
	require.True(t, ok)
	var parsed nmapParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	scriptOut := parsed.Hosts[0].Ports[0].Scripts[0].Output
	require.LessOrEqual(t, len(scriptOut), maxNmapScriptOutputBytes)
	require.True(t, utf8.ValidString(scriptOut))
	require.True(t, strings.HasSuffix(scriptOut, "…"))
}

func TestNmapCleanStripsANSIAndControlChars(t *testing.T) {
	require.Equal(t, "redgreen", nmapClean("\x1b[31mred\x1b[0m\x7f\tgreen", 64))
	require.Equal(t, "abcdef", nmapClean("abc\x7fdef", 64))
	require.Equal(t, "ab", nmapClean("a\ufffeb\uffff", 64))
	// Controls are removed before redaction so a split key cannot evade the
	// generic secret pattern.
	for _, raw := range []string{"pass\tword=NmapSplitSecret", "pass\x7fword=NmapSplitSecret"} {
		cleaned := nmapClean(raw, 128)
		require.NotContains(t, cleaned, "NmapSplitSecret")
		require.Contains(t, cleaned, "[REDACTED]")
	}
}

func TestNmapScanEndToEndUntrustedArtifact(t *testing.T) {
	nmap, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	withGatewayManifest(t, nmap)
	h, _, _, resolver := setupGatewayHarness(t)
	h.scopeRules = append(h.scopeRules, domain.ScopeRule{
		ID: "rule-domain-nmap", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "dc01.corp.example", Ports: "8080",
	})
	resolver.set("dc01.corp.example", "10.20.30.40")
	args := `{"targets":["dc01.corp.example"],"ports":"8080"}`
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

func TestNmapSanitizeRawXMLObfuscatedSecret(t *testing.T) {
	cases := []string{
		`<nmaprun><script output="pass&#x9;word=NmapSplitSecret&#x7f; tail"/></nmaprun>`,
		`<nmaprun><script output="password=&quot;NmapQuotedSecret&quot;"/></nmaprun>`,
		`<nmaprun><script output="password=&apos;NmapAposSecret&apos;"/></nmaprun>`,
		`<nmaprun><script output="password=Nmap&amp;Secret"/></nmaprun>`,
		`<nmaprun><script output="password=&lt;NmapLtSecret&gt;"/></nmaprun>`,
		`<nmaprun><script output="password=&#112;NmapNumericSecret"/></nmaprun>`,
		`<nmaprun><script output="password=&#xe4;NmapUtf8Secret"/></nmaprun>`,
	}
	for _, in := range cases {
		out := nmapSanitizeRawXML([]byte(in), nil)
		require.False(t, strings.ContainsFunc(string(out), func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}), "control character in %s", out)
		require.NotContains(t, string(out), "NmapSplitSecret")
		require.NotContains(t, string(out), "NmapQuotedSecret")
		require.NotContains(t, string(out), "NmapAposSecret")
		require.NotContains(t, string(out), "Nmap&Secret")
		require.NotContains(t, string(out), "NmapLtSecret")
		require.NotContains(t, string(out), "NmapNumericSecret")
		require.NotContains(t, string(out), "NmapUtf8Secret")
		require.Contains(t, string(out), "[REDACTED]")
		var parsed any
		require.NoError(t, xml.Unmarshal(out, &parsed), "sanitized raw output must remain XML: %s", out)
	}

	// Exact vault secrets encoded by XML entities are redacted at token level.
	redactor := vault.NewRedactor()
	redactor.AddSecret(`NmapExact"Secret`)
	in := []byte(`<nmaprun><script output="value=NmapExact&quot;Secret"/></nmaprun>`)
	out := string(nmapSanitizeRawXML(in, redactor))
	require.NotContains(t, out, "NmapExact")
	require.Contains(t, out, "[REDACTED]")
	var parsed any
	require.NoError(t, xml.Unmarshal([]byte(out), &parsed))
}

func TestNmapScanRawArtifactSanitizedEdge(t *testing.T) {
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
	fixture := readTestFixture(t, "apt/nmap_edge.xml")
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-nmap-edge", ExitCode: 0, Stdout: fixture})
	res, err := h.ex.Execute(h.ctx, requestFor(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Contains(t, res.Output, "nmap-xml")
	require.NotContains(t, res.Output, "NmapEdgeSecret")
	require.NotContains(t, res.Output, "NmapQuotedSecret")

	raw := findArtifact(res.Artifacts, "tool:"+nmap.Name)
	require.NotNil(t, raw, "raw XML must be retained as an untrusted artifact")
	require.Equal(t, domain.ArtifactUntrusted, raw.Trust)
	data, _, err := h.art.Read(h.ctx, raw.ID, 0)
	require.NoError(t, err)
	stored := string(data)
	require.Contains(t, stored, "<nmaprun")
	require.Contains(t, stored, "[REDACTED]")
	require.NotContains(t, stored, "NmapEdgeSecret")
	require.NotContains(t, stored, "NmapQuotedSecret")
	require.NotContains(t, stored, "pass&#x9;word")
	require.NotContains(t, stored, "&#x9;")
	require.False(t, strings.ContainsFunc(stored, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}), "stored raw artifact must not contain control characters")
	var parsedXML any
	require.NoError(t, xml.Unmarshal(data, &parsedXML), "stored raw artifact must remain valid XML")
}

func TestNmapScanFallbackOutputSanitized(t *testing.T) {
	nmap, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	withGatewayManifest(t, nmap)
	for _, exitCode := range []int{0, 1} {
		exitCode := exitCode
		t.Run("exit_"+strconv.Itoa(exitCode), func(t *testing.T) {
			h, _, _, _ := setupGatewayHarness(t)
			args := `{"targets":["10.20.30.40"],"ports":"8080"}`
			requestFor := func(approvalID string) ExecuteRequest {
				req := gatewayRequest(h, approvalID, args)
				req.ToolName = nmap.Name
				return req
			}
			are := h.requireApproval(requestFor(""))
			h.approve(are.ApprovalID)
			// Truncated XML forces parser failure; ExitCode 1 forces the
			// nonzero-exit fallback. Both must use sanitized stdout.
			stdout := []byte(`<nmaprun><host><script output="pass&#x9;word=FallbackSecret password=&quot;FallbackQuotedSecret&amp;quot;"`)
			stderr := []byte(`password=&quot;FallbackStderrSecret&quot;`)
			h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-nmap-fallback", ExitCode: exitCode, Stdout: stdout, Stderr: stderr})
			res, err := h.ex.Execute(h.ctx, requestFor(are.ApprovalID))
			require.NoError(t, err)
			for _, secret := range []string{"FallbackSecret", "FallbackQuotedSecret", "FallbackStderrSecret"} {
				require.NotContains(t, res.Output, secret)
			}
			raw := findArtifact(res.Artifacts, "tool:"+nmap.Name)
			require.NotNil(t, raw)
			require.Equal(t, domain.ArtifactUntrusted, raw.Trust)
			data, _, err := h.art.Read(h.ctx, raw.ID, 0)
			require.NoError(t, err)
			stored := string(data)
			for _, secret := range []string{"FallbackSecret", "FallbackQuotedSecret"} {
				require.NotContains(t, stored, secret)
			}
			require.NotContains(t, stored, "&#x9;")
			require.NotContains(t, stored, "&quot;Fallback")
		})
	}
}

func TestNmapSanitizeRawText(t *testing.T) {
	for _, in := range []string{
		`password=&amp;quot;FallbackDoubleSecret&amp;quot;`,
		`pass&#x9;word=FallbackSplitSecret&`,
		`password=&quot;FallbackQuotedSecret&quot; tail &quo`,
		`password=&quot;TruncSecret&quot`,
	} {
		out := string(nmapSanitizeRawText([]byte(in), nil))
		require.NotContains(t, out, "FallbackDoubleSecret")
		require.NotContains(t, out, "FallbackSplitSecret")
		require.NotContains(t, out, "FallbackQuotedSecret")
		require.NotContains(t, out, "TruncSecret")
		require.NotContains(t, out, "&amp;quot")
		require.NotContains(t, out, "&#x9;")
		require.False(t, strings.HasSuffix(strings.TrimSpace(out), "&"))
		require.False(t, strings.ContainsFunc(out, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}))
	}

	// Six nested entity layers decode within the bounded eight-pass loop.
	deep := `password="DeepNestedSecret"`
	for i := 0; i < 6; i++ {
		deep = strings.ReplaceAll(deep, "&", "&amp;")
		deep = strings.ReplaceAll(deep, `"`, "&quot;")
	}
	out := string(nmapSanitizeRawText([]byte(deep), nil))
	require.NotContains(t, out, "DeepNestedSecret")
	require.Contains(t, out, "[REDACTED]")
}

func TestNmapScanNestedEntityAndCDATASanitized(t *testing.T) {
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
	stdout := []byte(`<nmaprun><!-- password=&quot;E2ECommentSecret&quot; --><?evil password=&quot;E2EPISecret&quot;?>` +
		`<host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="443"><state state="open"/>` +
		`<script id="http-title" output="password=&amp;quot;E2EDoubleSecret&amp;quot;"/></port></ports>` +
		`<script><![CDATA[pass&#x9;word=E2ECdataSecret]]></script></host></nmaprun>`)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-nmap-nested", ExitCode: 0, Stdout: stdout})
	res, err := h.ex.Execute(h.ctx, requestFor(are.ApprovalID))
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(res.Output)), "parser output must stay valid JSON: %s", res.Output)
	for _, secret := range []string{"E2ECommentSecret", "E2EPISecret", "E2EDoubleSecret", "E2ECdataSecret"} {
		require.NotContains(t, res.Output, secret)
	}
	raw := findArtifact(res.Artifacts, "tool:"+nmap.Name)
	require.NotNil(t, raw)
	require.Equal(t, domain.ArtifactUntrusted, raw.Trust)
	data, _, err := h.art.Read(h.ctx, raw.ID, 0)
	require.NoError(t, err)
	stored := string(data)
	for _, secret := range []string{"E2ECommentSecret", "E2EPISecret", "E2EDoubleSecret", "E2ECdataSecret"} {
		require.NotContains(t, stored, secret)
	}
	require.NotContains(t, stored, "&amp;quot")
	require.NotContains(t, stored, "&#x9;")
	var parsedXML any
	require.NoError(t, xml.Unmarshal(data, &parsedXML), "stored artifact must remain valid XML: %s", stored)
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
	checkCalls int
	increments []capCall
	checkErr   error
	failMetric string
	failErr    error
}

func (f *fakeCapChecker) Check(context.Context, string, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkCalls++
	return f.checkErr
}

func (f *fakeCapChecker) IncrementAndCheck(_ context.Context, _, _, metric string, delta int) error {
	f.mu.Lock()
	f.increments = append(f.increments, capCall{metric: metric, delta: delta})
	fail := f.failMetric == metric
	err := f.failErr
	f.mu.Unlock()
	if fail {
		return err
	}
	return nil
}

func (f *fakeCapChecker) getIncrements() []capCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capCall(nil), f.increments...)
}

func (f *fakeCapChecker) getCheckCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checkCalls
}

func TestNmapCapPrecheck(t *testing.T) {
	nmap, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	withGatewayManifest(t, nmap)
	requestFor := func(h *harness, approvalID, args string) ExecuteRequest {
		req := gatewayRequest(h, approvalID, args)
		req.ToolName = nmap.Name
		return req
	}
	eventKinds := func(t *testing.T, h *harness) map[string]int {
		t.Helper()
		runID := testRunID
		events, err := h.records.ListEvents(h.ctx, &runID, 0, 100)
		require.NoError(t, err)
		kinds := map[string]int{}
		for _, event := range events {
			kinds[event.Kind]++
		}
		return kinds
	}

	t.Run("read-only precheck cap exceeded never increments", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{
			checkErr: &policy.CapExceededError{Metric: domain.CapMetricActions, Limit: 1, Value: 2},
		}
		h.ex.Caps = caps
		_, err := h.ex.Execute(h.ctx, requestFor(h, "", `{"targets":["10.20.30.40"],"ports":"8080"}`))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCapReached)
		require.Empty(t, caps.getIncrements(), "pre-approval hook must be read-only")
		require.Equal(t, 1, caps.getCheckCalls())
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getEnsureNetCalls())
		require.Empty(t, guard.getSnapshots())
		var are *ApprovalRequiredError
		require.False(t, errors.As(err, &are))
		approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
		require.NoError(t, aerr)
		require.Empty(t, approvals)
		require.Equal(t, 1, eventKinds(t, h)["cap_reached"])
	})

	t.Run("read-only precheck counter error fails closed without increment or approval", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{checkErr: errors.New("synthetic precheck counter failure")}
		h.ex.Caps = caps
		_, err := h.ex.Execute(h.ctx, requestFor(h, "", `{"targets":["10.20.30.40"],"ports":"8080"}`))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, caps.getIncrements())
		require.Equal(t, 1, caps.getCheckCalls())
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getEnsureNetCalls())
		require.Empty(t, guard.getSnapshots())
		approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
		require.NoError(t, aerr)
		require.Empty(t, approvals)
		require.Equal(t, 1, eventKinds(t, h)["cap_counter_error"])
	})

	t.Run("approved retry increments exactly once", func(t *testing.T) {
		h, _, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{}
		h.ex.Caps = caps
		args := `{"targets":["10.20.30.40","10.20.30.40"],"ports":"8080"}`
		are := h.requireApproval(requestFor(h, "", args))
		require.Empty(t, caps.getIncrements(), "approval request must not consume budget")
		require.Equal(t, 1, caps.getCheckCalls())
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-nmap-cap", ExitCode: 0, Stdout: []byte("<nmaprun/>")})
		res, err := h.ex.Execute(h.ctx, requestFor(h, are.ApprovalID, args))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Equal(t, []capCall{
			{metric: domain.CapMetricActions, delta: 1},
			{metric: domain.CapMetricHosts, delta: 1},
			{metric: domain.CapMetricAccounts, delta: 0},
		}, caps.getIncrements())
		require.Equal(t, 2, caps.getCheckCalls(), "read-only check runs on both approval request and retry")
	})

	for _, metric := range []string{domain.CapMetricHosts, domain.CapMetricAccounts} {
		metric := metric
		t.Run("post-validation "+metric+" cap denial stops before sandbox", func(t *testing.T) {
			h, guard, _, _ := setupGatewayHarness(t)
			caps := &fakeCapChecker{
				failMetric: metric,
				failErr:    &policy.CapExceededError{Metric: metric, Limit: 1, Value: 2},
			}
			h.ex.Caps = caps
			args := `{"targets":["10.20.30.40"],"ports":"8080"}`
			are := h.requireApproval(requestFor(h, "", args))
			h.approve(are.ApprovalID)
			_, err := h.ex.Execute(h.ctx, requestFor(h, are.ApprovalID, args))
			require.Error(t, err)
			require.ErrorIs(t, err, ErrCapReached)
			require.NotEmpty(t, caps.getIncrements())
			require.Equal(t, metric, caps.getIncrements()[len(caps.getIncrements())-1].metric)
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, guard.getSnapshots())
			require.Equal(t, 1, eventKinds(t, h)["cap_reached"])
		})
	}

	t.Run("counter error fails closed and does not start sandbox", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{failMetric: domain.CapMetricActions, failErr: errors.New("synthetic counter failure")}
		h.ex.Caps = caps
		args := `{"targets":["10.20.30.40"],"ports":"8080"}`
		are := h.requireApproval(requestFor(h, "", args))
		h.approve(are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, requestFor(h, are.ApprovalID, args))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
		require.Equal(t, 1, eventKinds(t, h)["cap_counter_error"])
	})

	t.Run("engine-reserved actions skip executor action increment", func(t *testing.T) {
		h, _, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{}
		h.ex.Caps = caps
		req := requestFor(h, "", `{"targets":["10.20.30.40"],"ports":"8080"}`)
		req.CapsActionsReserved = true
		inv := domain.ToolInvocation{ID: "inv-reserved", RunID: testRunID, NodeID: testNodeID, ToolName: nmap.Name}
		require.NoError(t, h.ex.incrementCaps(h.ctx, req, nmap, map[string]any{"targets": []any{"10.20.30.40"}}, &inv))
		require.Equal(t, []capCall{
			{metric: domain.CapMetricHosts, delta: 1},
			{metric: domain.CapMetricAccounts, delta: 0},
		}, caps.getIncrements())
	})

	t.Run("out-of-scope denial does not increment", func(t *testing.T) {
		h, _, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{}
		h.ex.Caps = caps
		_, err := h.ex.Execute(h.ctx, requestFor(h, "", `{"targets":["10.20.30.99"],"ports":"8080"}`))
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, caps.getIncrements())
	})

	t.Run("credential denial does not increment", func(t *testing.T) {
		impacket, ok := toolcatalog.Get("impacket_action")
		require.True(t, ok)
		withGatewayManifest(t, impacket)
		h, _, _, _ := setupGatewayHarness(t)
		caps := &fakeCapChecker{}
		h.ex.Caps = caps
		req := gatewayRequest(h, "", `{"action":"secretsdump","target":"10.20.30.40","credential_ref":"cred-1"}`)
		req.ToolName = impacket.Name
		_, err := h.ex.Execute(h.ctx, req)
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Empty(t, caps.getIncrements())
	})
}

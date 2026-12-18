package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
)

func readWeb2Fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "web2", name))
	require.NoError(t, err)
	return data
}

func parseWeb2FileJSON(t *testing.T, tool string, files []CollectedFile) map[string]any {
	t.Helper()
	res, err := ParseToolOutputFiles(tool, files)
	require.NoError(t, err)
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(encoded, &out), string(encoded))
	return out
}

func TestWeb2ParsersAndCollectResolversRegistered(t *testing.T) {
	for _, name := range []string{"naabu-jsonl", "nikto-json", "gitleaks-json", "trufflehog-jsonl"} {
		require.NotNil(t, lookupParserNamed(name), name)
	}
	for _, tool := range []string{"nikto_scan", "gitleaks_scan"} {
		require.NotNil(t, lookupFileParserNamed(tool), tool)
		fn, ok := lookupCollectFiles(tool)
		require.True(t, ok, tool)
		m, ok := toolcatalog.Get(tool)
		require.True(t, ok)
		paths, err := fn(m, map[string]any{})
		require.NoError(t, err)
		require.Len(t, paths, 1)
	}
	for _, name := range []string{"dalfox_scan", "gobuster_scan", "whatweb_scan", "amass_enum", "proxify_capture"} {
		_, ok := lookupFileParser(name)
		require.False(t, ok, "skipped tool %s must not have a file parser", name)
		_, ok = lookupCollectFiles(name)
		require.False(t, ok, "skipped tool %s must not have a collect resolver", name)
	}
	for _, m := range []string{"naabu_scan", "nikto_scan", "gitleaks_scan", "trufflehog_scan"} {
		manifest, ok := toolcatalog.Get(m)
		require.True(t, ok)
		require.NotNil(t, lookupParserNamed(manifest.OutputParser), "%s parser", m)
	}
}

func TestNaabuParserBoundedDedupeAndFallback(t *testing.T) {
	out, ok := ParseToolOutput("naabu-jsonl", readWeb2Fixture(t, "naabu.jsonl"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed struct {
		Parser  string `json:"parser"`
		Results []struct {
			IP       string `json:"ip"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			TLS      bool   `json:"tls"`
		} `json:"results"`
		Total     int  `json:"total"`
		Truncated bool `json:"truncated"`
		Malformed bool `json:"malformed"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "naabu-jsonl", parsed.Parser)
	require.Len(t, parsed.Results, 2)
	require.Equal(t, 2, parsed.Total)
	require.False(t, parsed.Truncated)
	require.True(t, parsed.Malformed, "one malformed line should be flagged")
	require.Equal(t, "10.0.0.1", parsed.Results[0].IP)
	require.Equal(t, 80, parsed.Results[0].Port)
	require.Equal(t, "10.0.0.2", parsed.Results[1].IP)
	require.Equal(t, "tcp", parsed.Results[1].Protocol)
	require.True(t, parsed.Results[1].TLS)

	// Malformed-only output falls back to a bounded sanitized snippet.
	raw, ok := ParseToolOutput("naabu-jsonl", readWeb2Fixture(t, "naabu_malformed.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(raw)))
	require.NotContains(t, raw, "sk-abcdef1234567890")
	require.Contains(t, raw, "[REDACTED]")

	// Oversize input falls back and never exceeds maxBytes.
	oversize := bytes.Repeat([]byte("not-json\n"), 600000)
	raw, ok = ParseToolOutput("naabu-jsonl", oversize, 1024)
	require.True(t, ok)
	require.LessOrEqual(t, len(raw), 1024)
	require.True(t, json.Valid([]byte(raw)))

	// Bound result count and mark truncated.
	var many bytes.Buffer
	for i := 0; i < 520; i++ {
		fmt.Fprintf(&many, `{"ip":"10.0.%d.%d","port":80,"protocol":"tcp"}`+"\n", i/250, i%250+1)
	}
	raw, ok = ParseToolOutput("naabu-jsonl", many.Bytes(), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	var bounded struct {
		Results   []json.RawMessage `json:"results"`
		Truncated bool              `json:"truncated"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &bounded))
	require.Len(t, bounded.Results, maxNaabuResults)
	require.True(t, bounded.Truncated)
}

func TestNiktoFileParserAndFallback(t *testing.T) {
	out := parseWeb2FileJSON(t, "nikto_scan", []CollectedFile{{Path: "/work/out/nikto.json", Data: readWeb2Fixture(t, "nikto.json")}})
	require.Equal(t, "nikto-json", out["parser"])
	require.Equal(t, float64(2), out["total_findings"])
	hosts, ok := out["hosts"].([]any)
	require.True(t, ok)
	require.Len(t, hosts, 2)
	host := hosts[0].(map[string]any)
	require.Equal(t, "app.example.test", host["host"])
	require.Equal(t, "Apache/2.4.49", host["server_banner"])
	require.NotEmpty(t, host["ssl_info"])
	vulns := host["vulnerabilities"].([]any)
	require.Len(t, vulns, 2)
	first := vulns[0].(map[string]any)
	require.Equal(t, "999986", first["id"])
	require.Equal(t, "GET", first["method"])
	require.NotContains(t, first["msg"], "sk-abcdef1234567890")
	require.NotContains(t, first["msg"], "\x07")
	require.Contains(t, first["msg"], "[REDACTED]")
	second := vulns[1].(map[string]any)
	require.Equal(t, "123", second["id"])
	require.Contains(t, second["references"], "CVE-2021-41773")
	require.NotContains(t, second["msg"], "\x00")

	malformed := parseWeb2FileJSON(t, "nikto_scan", []CollectedFile{{Path: "/work/out/nikto.json", Data: readWeb2Fixture(t, "nikto_malformed.txt")}})
	require.Equal(t, true, malformed["malformed"])
	require.Equal(t, true, malformed["truncated"])
	require.NotContains(t, fmt.Sprint(malformed["snippet"]), "sk-abcdef1234567890")
	require.Contains(t, fmt.Sprint(malformed["snippet"]), "[REDACTED]")

	_, err := ParseToolOutputFiles("nikto_scan", []CollectedFile{{Path: "/work/out/wrong.json", Data: []byte("[]")}})
	require.Error(t, err)

	// Bound hosts/vulnerabilities and mark truncated.
	var many bytes.Buffer
	many.WriteString("[")
	for i := 0; i < 60; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `{"host":"h%d","port":80,"vulnerabilities":[`, i)
		for j := 0; j < 5; j++ {
			if j > 0 {
				many.WriteString(",")
			}
			fmt.Fprintf(&many, `{"id":"v%d","method":"GET","url":"/","msg":"m%d"}`, j, j)
		}
		many.WriteString("]}")
	}
	many.WriteString("]")
	encoded, ok := lookupParserNamed("nikto-json")(many.Bytes(), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	var bounded struct {
		Hosts         []json.RawMessage `json:"hosts"`
		TotalFindings int               `json:"total_findings"`
		Truncated     bool              `json:"truncated"`
	}
	require.NoError(t, json.Unmarshal([]byte(encoded), &bounded))
	require.Len(t, bounded.Hosts, maxNiktoHosts)
	require.LessOrEqual(t, bounded.TotalFindings, maxNiktoVulnerabilities+len(bounded.Hosts))
	require.True(t, bounded.Truncated)
}

func TestGitleaksFileParserRedactsAndBounds(t *testing.T) {
	out := parseWeb2FileJSON(t, "gitleaks_scan", []CollectedFile{{Path: "/work/out/gitleaks.json", Data: readWeb2Fixture(t, "gitleaks.json")}})
	require.Equal(t, "gitleaks-json", out["parser"])
	findings := out["findings"].([]any)
	require.Len(t, findings, 2)
	first := findings[0].(map[string]any)
	require.Equal(t, "generic-api-key", first["rule_id"])
	require.Equal(t, "/work/input/src/config.env", first["file"])
	require.Equal(t, float64(2), first["start_line"])
	require.Equal(t, "[REDACTED]", first["secret"])
	require.NotContains(t, fmt.Sprint(first["match"]), "raw-super-secret-value-123")
	require.Contains(t, fmt.Sprint(first["match"]), "[REDACTED]")
	second := findings[1].(map[string]any)
	require.Equal(t, "stripe-access-token", second["rule_id"])
	require.Equal(t, "[REDACTED]", second["match"])
	require.Equal(t, "[REDACTED]", second["secret"])
	require.NotContains(t, fmt.Sprint(out), "raw-super-secret-value-123")

	malformed := parseWeb2FileJSON(t, "gitleaks_scan", []CollectedFile{{Path: "/work/out/gitleaks.json", Data: readWeb2Fixture(t, "gitleaks_malformed.txt")}})
	require.Equal(t, true, malformed["malformed"])
	require.NotContains(t, fmt.Sprint(malformed), "sk-abcdef1234567890")
	require.Contains(t, fmt.Sprint(malformed["snippet"]), "[REDACTED]")

	// Collect resolver points at the exact allowlisted path.
	fn, ok := lookupCollectFiles("gitleaks_scan")
	require.True(t, ok)
	m, _ := toolcatalog.Get("gitleaks_scan")
	paths, err := fn(m, map[string]any{"input_artifact_id": "abc"})
	require.NoError(t, err)
	require.Equal(t, []string{"/work/out/gitleaks.json"}, paths)

	// Oversize collected file is rejected before parsing.
	_, err = ParseToolOutputFiles("gitleaks_scan", []CollectedFile{{Path: "/work/out/gitleaks.json", Data: make([]byte, maxCollectedFileBytes+1)}})
	require.Error(t, err)
}

func TestTrufflehogParserRedactsAndIgnoresLogs(t *testing.T) {
	out, ok := ParseToolOutput("trufflehog-jsonl", readWeb2Fixture(t, "trufflehog.jsonl"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed struct {
		Parser   string `json:"parser"`
		Findings []struct {
			DetectorName string `json:"detector_name"`
			DetectorType int    `json:"detector_type"`
			DecoderName  string `json:"decoder_name"`
			Verified     bool   `json:"verified"`
			File         string `json:"file"`
			Line         int    `json:"line"`
			Redacted     string `json:"redacted"`
		} `json:"findings"`
		Total     int  `json:"total"`
		Truncated bool `json:"truncated"`
		Malformed bool `json:"malformed"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "trufflehog-jsonl", parsed.Parser)
	require.Len(t, parsed.Findings, 2)
	require.Equal(t, 2, parsed.Total)
	require.False(t, parsed.Malformed)
	require.Equal(t, "AWS", parsed.Findings[0].DetectorName)
	require.Equal(t, 2, parsed.Findings[0].DetectorType)
	require.Equal(t, "/work/input/src/config.env", parsed.Findings[0].File)
	require.Equal(t, 2, parsed.Findings[0].Line)
	require.Equal(t, "[REDACTED]", parsed.Findings[0].Redacted)
	require.Equal(t, "Github", parsed.Findings[1].DetectorName)
	require.Equal(t, "BASE64", parsed.Findings[1].DecoderName)
	require.Equal(t, "/work/input/src/app.py", parsed.Findings[1].File)
	require.Equal(t, 10, parsed.Findings[1].Line)
	for _, secret := range []string{
		"AKIAZ7Q2XW4N6M8P3R5T",
		"J8kP2mQ9wX4nR7tV1yB6cF3hL5sD0gZaE2uK9iO4",
		"ghp_leaktoken1234567890",
	} {
		require.NotContains(t, out, secret)
	}

	raw, ok := ParseToolOutput("trufflehog-jsonl", readWeb2Fixture(t, "trufflehog_malformed.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(raw)))
	require.NotContains(t, raw, "sk-abcdef1234567890")
	require.Contains(t, raw, "[REDACTED]")

	// Log-only output is valid with zero findings.
	logs := []byte(`{"level":"info-0","ts":"2026-12-18T10:00:00Z","logger":"trufflehog","msg":"no leaks found"}` + "\n")
	raw, ok = ParseToolOutput("trufflehog-jsonl", logs, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	var logsParsed struct {
		Findings  []json.RawMessage `json:"findings"`
		Malformed bool              `json:"malformed"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &logsParsed))
	require.Empty(t, logsParsed.Findings)
	require.False(t, logsParsed.Malformed)

	// Oversized output respects maxBytes and stays valid JSON.
	var many bytes.Buffer
	for i := 0; i < 240; i++ {
		fmt.Fprintf(&many, `{"DetectorName":"AWS","DetectorType":2,"SourceMetadata":{"Data":{"Filesystem":{"file":"/work/input/%d","line":1}}}}`+"\n", i)
	}
	raw, ok = ParseToolOutput("trufflehog-jsonl", many.Bytes(), 4096)
	require.True(t, ok)
	require.LessOrEqual(t, len(raw), 4096)
	require.True(t, json.Valid([]byte(raw)))
}

func TestWeb2ParsersFuzzNoPanic(t *testing.T) {
	inputs := [][]byte{
		nil,
		[]byte("null"),
		[]byte("[]"),
		[]byte("{}"),
		[]byte("not json"),
		[]byte(`{"ip":"10.0.0.1","port":99999}`),
		[]byte(`[{"host":"h","vulnerabilities":[]}] trailing`),
		[]byte("\x00\x01\xff\n\r"),
		bytes.Repeat([]byte("x"), 5000),
	}
	for _, parser := range []string{"naabu-jsonl", "nikto-json", "gitleaks-json", "trufflehog-jsonl"} {
		fn := lookupParserNamed(parser)
		require.NotNil(t, fn, parser)
		for i, input := range inputs {
			require.NotPanics(t, func() {
				out, ok := fn(input, 1024)
				if ok && out != "" {
					require.True(t, json.Valid([]byte(out)), "%s input %d: %s", parser, i, out)
					require.LessOrEqual(t, len(out), 1024, "%s input %d", parser, i)
				}
			}, "%s input %d", parser, i)
		}
	}
	for _, tool := range []string{"nikto_scan", "gitleaks_scan"} {
		for i, input := range inputs {
			require.NotPanics(t, func() {
				fn := lookupFileParserNamed(tool)
				require.NotNil(t, fn)
				res, err := fn([]CollectedFile{{Path: "/work/out/nikto.json", Data: input}, {Path: "/work/out/gitleaks.json", Data: input}})
				if err == nil && res != nil {
					_, _ = json.Marshal(res)
				}
			}, "%s input %d", tool, i)
		}
	}
}

func TestWeb2OfflineScannersStageArchiveAndUseNoProxy(t *testing.T) {
	for _, tc := range []struct {
		tool       string
		fixture    string
		collect    string
		collected  string
		wantOutput []string
	}{
		{tool: "gitleaks_scan", fixture: "gitleaks.json", collect: "/work/out/gitleaks.json", collected: string(readWeb2Fixture(t, "gitleaks.json")), wantOutput: []string{`"parser":"gitleaks-json"`, `"rule_id":"generic-api-key"`}},
		{tool: "trufflehog_scan", fixture: "trufflehog.jsonl", wantOutput: []string{`"parser":"trufflehog-jsonl"`, `"detector_name":"AWS"`}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			h := newHarness(t)
			zipBytes := buildSourceZip(t, map[string]string{
				"src/config.env": "AWS_SECRET_ACCESS_KEY=raw-super-secret-value-123\n",
				"src/app.py":     "print('hello')\n",
			})
			art, err := h.art.Put(h.ctx, testRunID, "agent:archive", domain.ArtifactGenerated, "application/zip", zipBytes)
			require.NoError(t, err)
			args := fmt.Sprintf(`{"input_artifact_id":%q}`, art.ID)
			req := ExecuteRequest{
				Engagement: h.engagement, Policy: h.policy,
				ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
				RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
				RateSettings: h.rateSettings,
				RunID:        testRunID, NodeID: testNodeID,
				ToolName: tc.tool, Args: json.RawMessage(args),
			}
			are := h.requireApproval(req)
			h.approve(are.ApprovalID)

			result := sandbox.ToolRunResult{ContainerID: "cid-" + tc.tool, ExitCode: 0}
			if tc.collect != "" {
				result.CollectedFiles = []sandbox.CollectedFile{{Path: tc.collect, Data: []byte(tc.collected)}}
			} else {
				result.Stdout = readWeb2Fixture(t, tc.fixture)
			}
			h.sb.setRunResult(result)

			req.ApprovalID = are.ApprovalID
			res, err := h.ex.Execute(h.ctx, req)
			require.NoError(t, err)
			require.Equal(t, domain.InvocationDone, res.Invocation.Status)
			specs := h.sb.getRunSpecs()
			require.Len(t, specs, 1)
			spec := specs[0]
			require.True(t, spec.Offline, "offline scanner must set Offline:true")
			require.Empty(t, spec.ProxyURL, "offline scanner must not have proxy URL")
			require.Empty(t, spec.Env)
			require.Equal(t, map[string][]byte{
				"/work/input/src/config.env": []byte("AWS_SECRET_ACCESS_KEY=raw-super-secret-value-123\n"),
				"/work/input/src/app.py":     []byte("print('hello')\n"),
			}, spec.ReadOnlyFiles)
			require.Nil(t, spec.Files)
			require.Empty(t, h.sb.getNetworkCalls(), "offline scanner must not use proxy network")
			require.Len(t, h.sb.offlineNetworkCalls, 1)
			require.Empty(t, h.guard.getSnapshots(), "offline scanner must not push proxy snapshot")
			if tc.collect != "" {
				require.Equal(t, []string{tc.collect}, spec.CollectFiles)
			}
			for _, want := range tc.wantOutput {
				require.Contains(t, res.Output, want)
			}
			require.NotContains(t, res.Output, "raw-super-secret-value-123")
			require.NotContains(t, res.Output, "AKIAZ7Q2XW4N6M8P3R5T")
			require.NotContains(t, res.Output, "ghp_leaktoken1234567890")
			if tc.tool == "trufflehog_scan" {
				// The untrusted stdout artifact must also be parser-normalized:
				// trufflehog Raw/RawV2/SecretParts carry the full secret and
				// generic pattern redaction cannot mask every shape.
				require.NotEmpty(t, res.Invocation.StdoutArtifactID)
				artifactData, _, err := h.art.Read(h.ctx, res.Invocation.StdoutArtifactID, 0)
				require.NoError(t, err)
				for _, raw := range []string{
					"AKIAZ7Q2XW4N6M8P3R5T",
					"J8kP2mQ9wX4nR7tV1yB6cF3hL5sD0gZaE2uK9iO4",
					"ghp_leaktoken1234567890",
					`"Raw"`, `"RawV2"`, `"SecretParts"`,
				} {
					require.NotContains(t, string(artifactData), raw)
				}
				require.Contains(t, string(artifactData), `"parser":"trufflehog-jsonl"`)
			}
		})
	}
}

func TestNiktoExecutorCollectsRedactedJsonAndProxyPlaceholder(t *testing.T) {
	h := newHarness(t)
	args := `{"url":"https://example.com/"}`
	req := packRequest(h, "nikto_scan", args, "")
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-nikto",
		ExitCode:    0,
		CollectedFiles: []sandbox.CollectedFile{{
			Path: "/work/out/nikto.json",
			Data: readWeb2Fixture(t, "nikto.json"),
		}},
	})
	req.ApprovalID = are.ApprovalID
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, []string{"/work/out/nikto.json"}, spec.CollectFiles)
	proxyURL := "http://" + testEngagementID + ":proxy-secret-" + testEngagementID + "@rtguard:8080"
	require.Equal(t, proxyURL, spec.Cmd[len(spec.Cmd)-1])
	require.Equal(t, "-useproxy", spec.Cmd[len(spec.Cmd)-2])
	require.Contains(t, spec.Cmd, "-nocheck")
	require.Contains(t, res.Output, `"parser":"nikto-json"`)
	require.NotContains(t, res.Output, "sk-abcdef1234567890")
	inv := res.Invocation
	require.NotContains(t, inv.NormalizedArgvJSON, "{{RT_PROXY_URL}}")
	require.NotContains(t, inv.NormalizedArgvJSON, "proxy-secret-"+testEngagementID)
	require.Contains(t, inv.NormalizedArgvJSON, "<redacted>")
	approval, err := h.records.GetApproval(h.ctx, are.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, approval.ProposedActionJSON, "proxy-secret-"+testEngagementID)
	require.NotContains(t, approval.ProposedActionJSON, "{{RT_PROXY_URL}}")
}

func TestNaabuGatewayScanFixedConnectFlagsAndGatewayPlan(t *testing.T) {
	h, guard, _, _ := setupGatewayHarness(t)
	req := ExecuteRequest{
		Engagement: h.engagement, Policy: h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID, NodeID: testNodeID,
		ToolName: "naabu_scan",
		Args:     json.RawMessage(`{"targets":["10.20.30.40"],"ports":"8080"}`),
	}
	are := h.requireApproval(req)
	require.Contains(t, are.Approval.ProposedActionJSON, `"network_mode":"gateway"`)
	require.Contains(t, are.Approval.ProposedActionJSON, `"approval_class":"scan"`)
	require.NotContains(t, are.Approval.ProposedActionJSON, "-threads")
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-naabu", ExitCode: 0,
		Stdout: []byte(`{"ip":"10.20.30.40","timestamp":"2026-12-18T10:00:00Z","port":8080,"protocol":"tcp","tls":false}` + "\n"),
	})
	req.ApprovalID = are.ApprovalID
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.True(t, spec.Gateway)
	require.False(t, spec.Offline)
	require.Empty(t, spec.ProxyURL)
	require.Equal(t, []string{
		"/usr/local/bin/naabu",
		"-scan-type", "c",
		"-silent",
		"-json",
		"-disable-update-check",
		"-timeout", "1000",
		"-rate", "10",
		"-c", "1",
		"-p", "8080",
		"-host", "10.20.30.40",
	}, spec.Cmd)
	require.NotEmpty(t, guard.getSnapshots())
	require.Contains(t, res.Output, `"parser":"naabu-jsonl"`)
	require.Contains(t, res.Output, `"port":8080`)
}

func TestWeb2PlaceholderStoredArgvNeverContainsRuntimeProxySecret(t *testing.T) {
	argv := []string{"/usr/local/bin/nikto", "-useproxy", "{{RT_PROXY_URL}}"}
	stored := sanitizeStoredArgv(argv)
	require.Equal(t, []string{"/usr/local/bin/nikto", "-useproxy", "<redacted>"}, stored)
	require.False(t, strings.Contains(strings.Join(stored, " "), "{{RT_PROXY_URL}}"))
}

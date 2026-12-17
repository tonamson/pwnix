package toolexec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/sandbox"
)

func sandboxResult(exitCode int, stdout, stderr string) sandbox.ToolRunResult {
	return sandbox.ToolRunResult{ExitCode: exitCode, Stdout: []byte(stdout), Stderr: []byte(stderr)}
}

func readTestFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return data
}

func TestParseToolOutputOSVFixture(t *testing.T) {
	out, ok := ParseToolOutput("osv-json", readTestFixture(t, "osv.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed parsedOSVOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "osv-json", parsed.Parser)
	require.Equal(t, 1, parsed.TotalPackages)
	require.Equal(t, 1, parsed.TotalVulnerabilities)
	require.False(t, parsed.Truncated)
	require.Len(t, parsed.Results, 1)
	require.Equal(t, "/work/package-lock.json", parsed.Results[0].Path)
	require.Equal(t, "lockfile", parsed.Results[0].Type)
	require.Len(t, parsed.Results[0].Packages, 1)
	pkg := parsed.Results[0].Packages[0]
	require.Equal(t, "lodash", pkg.Name)
	require.Equal(t, "4.17.20", pkg.Version)
	require.Equal(t, "npm", pkg.Ecosystem)
	require.Len(t, pkg.Vulnerabilities, 1)
	vuln := pkg.Vulnerabilities[0]
	require.Equal(t, "GHSA-35jh-r3h4-6jhm", vuln.ID)
	require.Equal(t, []string{"CVE-2021-23337"}, vuln.Aliases)
	require.Equal(t, "lodash command injection", vuln.Summary)
	require.Len(t, vuln.Severity, 1)
	require.Equal(t, "CVSS_V3", vuln.Severity[0].Type)
}

func TestParseToolOutputTrivyFixture(t *testing.T) {
	out, ok := ParseToolOutput("trivy-json", readTestFixture(t, "trivy.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed parsedTrivyOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "trivy-json", parsed.Parser)
	require.Equal(t, 2, parsed.SchemaVersion)
	require.Equal(t, "0.77.0", parsed.TrivyVersion)
	require.Equal(t, "/work", parsed.ArtifactName)
	require.Equal(t, 1, parsed.TotalVulnerabilities)
	require.Len(t, parsed.Results, 1)
	res := parsed.Results[0]
	require.Equal(t, "requirements.txt", res.Target)
	require.Equal(t, "lang-pkgs", res.Class)
	require.Equal(t, "pip", res.Type)
	require.Len(t, res.Vulnerabilities, 1)
	vuln := res.Vulnerabilities[0]
	require.Equal(t, "CVE-2023-32681", vuln.VulnerabilityID)
	require.Equal(t, "requests", vuln.PkgName)
	require.Equal(t, "2.25.0", vuln.InstalledVersion)
	require.Equal(t, "2.31.0", vuln.FixedVersion)
	require.Equal(t, "MEDIUM", vuln.Severity)
	require.InDelta(t, 6.1, vuln.CVSSScore, 0.001)
	require.Contains(t, vuln.CVSSVector, "CVSS:3.1")
	require.Equal(t, []string{"CWE-200"}, vuln.CweIDs)
	require.NotContains(t, out, "description omitted")
}

func TestParseToolOutputVulnxQueryFixture(t *testing.T) {
	out, ok := ParseToolOutput("vulnx-json", readTestFixture(t, "vulnx_query.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed parsedVulnxOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "vulnx-json", parsed.Parser)
	require.Equal(t, "search", parsed.Kind)
	require.Equal(t, 1851, parsed.Total)
	require.Nil(t, parsed.Scan)
	require.Len(t, parsed.CVEs, 2)
	first := parsed.CVEs[0]
	require.Equal(t, "CVE-2021-44228", first.CVEID)
	require.Equal(t, "critical", first.Severity)
	require.InDelta(t, 10.0, first.CVSSScore, 0.001)
	require.InDelta(t, 0.99999, first.EPSSScore, 0.00001)
	require.True(t, first.IsKEV)
	require.True(t, first.IsPOC)
	require.Equal(t, 2, first.POCCount)
	require.Equal(t, []string{"https://example.org/poc-1", "https://example.org/poc-2"}, first.POCURLs)
	require.Equal(t, []string{"https://logging.apache.org/log4j/2.x/security.html"}, first.CitationURLs)
	require.Equal(t, "CVE-2023-4966", parsed.CVEs[1].CVEID)
	require.Equal(t, "citrix", parsed.CVEs[1].Vendor)
	require.Equal(t, "netscaler_adc", parsed.CVEs[1].Product)
}

func TestParseToolOutputVulnxScanFixture(t *testing.T) {
	out, ok := ParseToolOutput("vulnx-json", readTestFixture(t, "vulnx_scan.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed parsedVulnxOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "vulnx-json", parsed.Parser)
	require.Equal(t, "scan", parsed.Kind)
	require.Equal(t, 1, parsed.Total)
	require.Empty(t, parsed.CVEs)
	require.NotNil(t, parsed.Scan)
	require.Equal(t, 1, parsed.Scan.Summary.Packages)
	require.Equal(t, 1, parsed.Scan.Summary.Affected)
	require.Equal(t, 1, parsed.Scan.Summary.BySeverity["high"])
	require.Len(t, parsed.Scan.Items, 1)
	item := parsed.Scan.Items[0]
	require.Equal(t, "npm/lodash", item.Package)
	require.Equal(t, "4.17.20", item.Version)
	require.Equal(t, "affected", item.Status)
	require.Equal(t, "high", item.WorstSeverity)
	require.Len(t, item.AdvisoryRows, 1)
	require.Equal(t, "CVE-2026-4800", item.AdvisoryRows[0].CVE)
	require.True(t, item.AdvisoryRows[0].PublicExploit)
	require.Equal(t, []string{"4.18.0"}, item.AdvisoryRows[0].FixedIn)
}

func TestParseToolOutputVulnxSingleCVE(t *testing.T) {
	raw := []byte(`{"cve_id":"CVE-2021-44228","cvss_score":10,"is_kev":true,"severity":"critical","description":"log4j rce"}`)
	out, ok := ParseToolOutput("vulnx-json", raw, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	var parsed parsedVulnxOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "cve", parsed.Kind)
	require.Equal(t, 1, parsed.Total)
	require.Len(t, parsed.CVEs, 1)
	require.Equal(t, "CVE-2021-44228", parsed.CVEs[0].CVEID)
	require.True(t, parsed.CVEs[0].IsKEV)
}

func TestParseToolOutputRedactsSecretsAndCaps(t *testing.T) {
	t.Run("redacts secret-like values in parsed strings", func(t *testing.T) {
		raw := []byte(`{"results":[{"cve_id":"CVE-2024-0001","description":"leak password=hunter2 and token=sk-live-abcdef123456","severity":"high"}]}`)
		out, ok := ParseToolOutput("vulnx-json", raw, parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		require.NotContains(t, out, "hunter2")
		require.NotContains(t, out, "sk-live-abcdef123456")
		require.Contains(t, out, "password=[REDACTED]")
		require.True(t, json.Valid([]byte(out)))
	})

	t.Run("bounds output size with valid JSON wrapper", func(t *testing.T) {
		raw := readTestFixture(t, "trivy.json")
		out, ok := ParseToolOutput("trivy-json", raw, 200)
		require.True(t, ok)
		require.LessOrEqual(t, len(out), 200)
		require.True(t, json.Valid([]byte(out)))
		var wrapper struct {
			Parser    string `json:"parser"`
			Truncated bool   `json:"truncated"`
			Partial   string `json:"partial"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &wrapper))
		require.Equal(t, "trivy-json", wrapper.Parser)
		require.True(t, wrapper.Truncated)
	})

	t.Run("caps number of parsed items and flags truncation", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`{"results":[`)
		for i := 0; i < maxParsedOSVPackages+5; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"source":{"path":"/work/p","type":"lockfile"},"packages":[{"package":{"name":"pkg","version":"1.0"},"vulnerabilities":[]}]}`)
		}
		b.WriteString(`]}`)
		out, ok := ParseToolOutput("osv-json", []byte(b.String()), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed parsedOSVOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.True(t, parsed.Truncated)
		require.Len(t, parsed.Results, maxParsedOSVPackages)
		require.Equal(t, maxParsedOSVPackages, parsed.TotalPackages)
	})
}

func TestParseToolOutputRejectsInvalidAndForeignOutput(t *testing.T) {
	cases := []struct {
		parser string
		raw    string
	}{
		{"osv-json", ``},
		{"osv-json", `not json`},
		{"osv-json", `{"unexpected":true}`},
		{"osv-json", `{"results": [}`},
		{"osv-json", `{"results":null}`},
		{"osv-json", `{"results":{}}`},
		{"trivy-json", `{}`},
		{"trivy-json", `{"Results":"nope"}`},
		{"trivy-json", `{"Results":null}`},
		{"trivy-json", `{"Results":{}}`},
		{"vulnx-json", `{"foo":"bar"}`},
		{"vulnx-json", `{"results":"bad"}`},
		{"vulnx-json", `{"results":null}`},
		{"vulnx-json", `{"items":null}`},
		{"fetch-json", `{}`},
		{"", `{}`},
	}
	for _, tc := range cases {
		out, ok := ParseToolOutput(tc.parser, []byte(tc.raw), parsedOutputDefaultMaxBytes)
		require.False(t, ok, "parser=%q raw=%q", tc.parser, tc.raw)
		require.Empty(t, out)
	}
}

func TestBoundedPartialJSONAlwaysValidForTinyCaps(t *testing.T) {
	encoded := strings.Repeat(`{"k":"v"}`, 40)
	for _, maxBytes := range []int{2, 8, 16, 17, 24, 32, 48, 64, 96, 128} {
		out := boundedPartialJSON("trivy-json", encoded, maxBytes)
		require.True(t, json.Valid([]byte(out)), "maxBytes=%d out=%q", maxBytes, out)
		require.True(t, strings.HasPrefix(strings.TrimSpace(out), "{"), "maxBytes=%d out=%q", maxBytes, out)
		if maxBytes >= 2 {
			require.LessOrEqual(t, len(out), maxBytes, "maxBytes=%d out=%q", maxBytes, out)
		}
	}
	var tiny map[string]any
	out := boundedPartialJSON("trivy-json", encoded, 16)
	require.Equal(t, "{}", out)
	require.NoError(t, json.Unmarshal([]byte(out), &tiny))
	require.Empty(t, tiny)
	var obj map[string]any
	out = boundedPartialJSON("trivy-json", encoded, 24)
	require.NoError(t, json.Unmarshal([]byte(out), &obj))
	require.Equal(t, true, obj["truncated"])
}

func TestOutputParserForTool(t *testing.T) {
	require.Equal(t, "osv-json", outputParserForTool("osv_scanner"))
	require.Equal(t, "trivy-json", outputParserForTool("trivy_scan"))
	require.Equal(t, "vulnx-json", outputParserForTool("vulnx_query"))
	require.Equal(t, "vulnx-json", outputParserForTool("vulnx_scan"))
	require.Empty(t, outputParserForTool("http_fetch"))
	require.Empty(t, outputParserForTool("poc_runner"))
}

func TestFormatOutputUsesCLIIntelParser(t *testing.T) {
	fixture := readTestFixture(t, "vulnx_query.json")
	out, extra, err := (&Executor{}).formatOutput(t.Context(), "run-1", "vulnx_query", nil, sandboxResult(0, string(fixture), ""), nil)
	require.NoError(t, err)
	require.Empty(t, extra)
	require.True(t, json.Valid([]byte(out)))
	require.Contains(t, out, `"parser":"vulnx-json"`)
	require.Contains(t, out, `"CVE-2021-44228"`)

	// Non-zero exit or malformed stdout falls back to a sanitized snippet.
	out, _, err = (&Executor{}).formatOutput(t.Context(), "run-1", "vulnx_query", nil, sandboxResult(1, "boom", "stderr text"), nil)
	require.NoError(t, err)
	require.Contains(t, out, "exit_code: 1")
	require.Contains(t, out, "boom")
	require.Contains(t, out, "stderr text")

	out, _, err = (&Executor{}).formatOutput(t.Context(), "run-1", "trivy_scan", nil, sandboxResult(0, "not-json", ""), nil)
	require.NoError(t, err)
	require.Contains(t, out, "exit_code: 0")
	require.Contains(t, out, "not-json")
}

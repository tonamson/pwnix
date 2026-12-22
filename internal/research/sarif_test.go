package research

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestParseSARIFStrictBoundsSanitizationAndFingerprintDedupe(t *testing.T) {
	secret := "password=SarifSecret123"
	token := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	longMsg := strings.Repeat("A", MaxSARIFMessageBytes+512)
	input := `{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": [{
			"tool": {"driver": {
				"name": "fixture-analyzer",
				"rules": [
					{
						"id": "py/command",
						"name": "CommandInjection",
						"shortDescription": {"text": "Command injection in <b>handler</b>"},
						"defaultConfiguration": {"level": "error"},
						"properties": {"cwe": "CWE-78"},
						"unknownRuleField": true
					},
					{
						"id": "js/sql-injection",
						"name": "SqlInjection",
						"shortDescription": {"text": "<img src=x onerror=alert(1)>SQL injection"},
						"properties": {"severity": "high", "confidence": "high"},
						"defaultConfiguration": {"level": "warning"}
					}
				]
			}},
			"invocations": [{"executionSuccessful": true}],
			"automationDetails": {"id": "fixture/run"},
			"results": [
				{
					"ruleId": "py/command",
					"ruleIndex": 0,
					"level": "warning",
					"message": {"text": "` + longMsg + `"},
					"locations": [{"physicalLocation": {
						"artifactLocation": {"uri": "py/handlers.py"},
						"region": {"startLine": 3, "startColumn": 1}
					}}],
					"properties": {"confidence": "HIGH", "note": "` + secret + `"},
					"partialFingerprints": {"b": "second", "a": "first"},
					"hostedViewerUri": "https://example.invalid/view"
				},
				{
					"ruleId": "js/sql-injection",
					"level": "error",
					"message": {"text": "<script>alert(1)</script> SQL query ` + secret + ` token=` + token + `"},
					"locations": [{
						"physicalLocation": {
							"artifactLocation": {"uri": "./go/main.go"},
							"region": {"startLine": 5, "startColumn": 2}
						}
					}],
					"partialFingerprints": {"primaryLocationLineHash": "abc123"}
				},
				{
					"ruleId": "js/sql-injection",
					"level": "error",
					"message": {"text": "duplicate with same fingerprint"},
					"locations": [{
						"physicalLocation": {
							"artifactLocation": {"uri": "go/main.go"},
							"region": {"startLine": 5, "startColumn": 2}
						}
					}],
					"partialFingerprints": {"primaryLocationLineHash": "abc123"}
				},
				{
					"ruleId": "js/sql-injection",
					"level": "error",
					"message": {"text": "earlier path"},
					"locations": [{
						"physicalLocation": {
							"artifactLocation": {"uri": "a/first.go"},
							"region": {"startLine": 1, "startColumn": 1}
						}
					}],
					"partialFingerprints": {"primaryLocationLineHash": "zzz"}
				}
			]
		}]
	}`

	report, err := ParseSARIF([]byte(input), MaxSARIFBytes)
	require.NoError(t, err)
	require.Equal(t, "2.1.0", report.Version)
	require.Len(t, report.Runs, 1)
	run := report.Runs[0]
	require.Equal(t, "fixture-analyzer", run.Tool.Driver.Name)

	// Rules: sorted by ID, sanitized descriptions, normalized severity.
	require.Len(t, run.Tool.Driver.Rules, 2)
	require.Equal(t, "js/sql-injection", run.Tool.Driver.Rules[0].ID)
	require.Equal(t, "high", run.Tool.Driver.Rules[0].Severity)
	require.Equal(t, "high", run.Tool.Driver.Rules[0].Properties["severity"])
	require.NotContains(t, run.Tool.Driver.Rules[0].ShortDescription.Text, "<")
	require.NotContains(t, run.Tool.Driver.Rules[0].ShortDescription.Text, ">")
	require.NotContains(t, run.Tool.Driver.Rules[0].ShortDescription.Text, "img")
	require.Equal(t, "py/command", run.Tool.Driver.Rules[1].ID)
	require.Equal(t, "high", run.Tool.Driver.Rules[1].Severity)
	require.Equal(t, "CWE-78", run.Tool.Driver.Rules[1].Properties["cwe"])
	require.NotContains(t, run.Tool.Driver.Rules[1].ShortDescription.Text, "<b>")

	// Results: deduped by partial fingerprint and sorted deterministically.
	require.Len(t, run.Results, 3)
	// a/first.go sorts before go/main.go before py/handlers.py.
	require.Equal(t, "a/first.go", run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, "go/main.go", run.Results[1].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, "py/handlers.py", run.Results[2].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, 5, run.Results[1].Locations[0].PhysicalLocation.Region.StartLine)
	require.Equal(t, 2, run.Results[1].Locations[0].PhysicalLocation.Region.StartColumn)
	require.Equal(t, "high", run.Results[1].Confidence)
	require.Equal(t, "high", run.Results[1].Properties["confidence"])

	// Malicious HTML is stripped/neutralized, secrets redacted, messages
	// bounded to 4 KiB without invalid UTF-8.
	sqlMsg := run.Results[1].Message.Text
	require.NotContains(t, sqlMsg, "<")
	require.NotContains(t, sqlMsg, ">")
	require.NotContains(t, sqlMsg, "script")
	require.NotContains(t, sqlMsg, "SarifSecret123")
	require.NotContains(t, sqlMsg, token)
	require.Contains(t, sqlMsg, "[REDACTED]")
	longOut := run.Results[2].Message.Text
	require.LessOrEqual(t, len(longOut), MaxSARIFMessageBytes)
	require.True(t, utf8.ValidString(longOut))
	require.Equal(t, "high", run.Results[2].Confidence)
	require.NotContains(t, run.Results[2].Properties["note"], "SarifSecret123")
	require.Contains(t, run.Results[2].Properties["note"], "[REDACTED]")

	// Malformed / unsafe input fails closed.
	badDocs := map[string]string{
		"empty":                 "",
		"not json":              `{not json`,
		"trailing garbage":      `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]} trailing`,
		"wrong version":         `{"version":"2.0.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]}`,
		"missing version":       `{"runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]}`,
		"no runs":               `{"version":"2.1.0","runs":[]}`,
		"wrong field type":      `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":"x"}}}]}]}]}`,
		"negative line":         `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":-1}}}]}]}]}`,
		"negative column":       `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1,"startColumn":-2}}}]}]}]}`,
		"zero line":             `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":0,"startColumn":1}}}]}]}]}`,
		"missing location":      `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"}}]}]}`,
		"empty path":            `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":""},"region":{"startLine":1,"startColumn":1}}}]}]}]}`,
		"absolute path":         `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/etc/passwd"},"region":{"startLine":1,"startColumn":1}}}]}]}]}`,
		"traversal path":        `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"../outside.go"},"region":{"startLine":1,"startColumn":1}}}]}]}]}`,
		"backslash path":        `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a\\b.go"},"region":{"startLine":1,"startColumn":1}}}]}]}]}`,
		"uri scheme path":       `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///etc/passwd"},"region":{"startLine":1,"startColumn":1}}}]}]}]}`,
		"missing rule id":       `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1,"startColumn":1}}}]}]}]}`,
		"properties not object": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"properties":[],"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1,"startColumn":1}}}]}]}]}`,
	}
	for name, doc := range badDocs {
		_, err := ParseSARIF([]byte(doc), MaxSARIFBytes)
		require.Error(t, err, name)
	}
	_, err = ParseSARIF([]byte(input), 64)
	require.Error(t, err, "maxBytes must cap input")
	// The hard cap is 16 MiB regardless of the caller's larger maxBytes.
	require.Equal(t, int64(16<<20), MaxSARIFBytes)
	_, err = ParseSARIF(make([]byte, MaxSARIFBytes+1), 1<<40)
	require.Error(t, err, "oversized payload must be rejected")
}

func TestValidateSARIFReportBounds(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"r","properties":{"severity":"high"}}]}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go/main.go"},"region":{"startLine":2,"startColumn":6}}}]}]}]}`
	report, err := ParseSARIF([]byte(doc), MaxSARIFBytes)
	require.NoError(t, err)
	files := map[string]SARIFFileInfo{
		"go/main.go": SARIFInfoFromContent("go/main.go", "line1\nhello\n"),
	}
	require.NoError(t, ValidateSARIFReport(report, files))

	// Unknown/out-of-tree path is rejected.
	other := map[string]SARIFFileInfo{
		"go/other.go": SARIFInfoFromContent("go/other.go", "x\n"),
	}
	err = ValidateSARIFReport(report, other)
	require.ErrorIs(t, err, ErrSARIFRejected)

	// Line beyond the indexed file is rejected.
	outOfRange := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"r"}]}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go/main.go"},"region":{"startLine":3,"startColumn":1}}}]}]}]}`
	parsed, err := ParseSARIF([]byte(outOfRange), MaxSARIFBytes)
	require.NoError(t, err)
	require.ErrorIs(t, ValidateSARIFReport(parsed, files), ErrSARIFRejected)

	// Column beyond the indexed line is rejected.
	badCol := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"r"}]}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go/main.go"},"region":{"startLine":2,"startColumn":99}}}]}]}]}`
	parsed, err = ParseSARIF([]byte(badCol), MaxSARIFBytes)
	require.NoError(t, err)
	require.ErrorIs(t, ValidateSARIFReport(parsed, files), ErrSARIFRejected)
}

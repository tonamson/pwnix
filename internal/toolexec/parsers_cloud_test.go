package toolexec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func readCloudFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "cloud", name))
	require.NoError(t, err)
	return data
}

func parseCloudFixture(t *testing.T, parserName, fixture string, maxBytes int) (string, CloudNormalizedOutput) {
	t.Helper()
	out, ok := ParseToolOutput(parserName, readCloudFixture(t, fixture), maxBytes)
	require.True(t, ok, parserName+"/"+fixture)
	require.True(t, json.Valid([]byte(out)), "output must be valid JSON")
	var parsed CloudNormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	return out, parsed
}

func TestCloudParsersRegistered(t *testing.T) {
	for _, name := range []string{"prowler-json", "scoutsuite-json", "pacu-json", "stratus-json", "cloud-enum-json"} {
		require.NotNil(t, lookupParserNamed(name), name)
	}
	for _, tool := range []string{"prowler_scan", "scoutsuite_scan", "pacu_action", "stratus_run", "cloud_enum_scan"} {
		require.NotNil(t, lookupFileParserNamed(tool), tool)
	}
}

func lookupParserNamed(name string) ParserFunc {
	fn, _ := lookupParser(name)
	return fn
}

func lookupFileParserNamed(tool string) FileParserFunc {
	fn, _ := lookupFileParser(tool)
	return fn
}

func TestCloudParseProwlerOCSFAndJSON(t *testing.T) {
	raw, parsed := parseCloudFixture(t, "prowler-json", "prowler_ocsf.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "prowler-json", parsed.Tool)
	require.Equal(t, "aws", parsed.Provider)
	require.Equal(t, "123456789012", parsed.AccountRef)
	require.Len(t, parsed.Findings, 2)
	require.Equal(t, "high", parsed.Findings[0].Severity)
	require.Equal(t, "FAIL", parsed.Findings[0].Status)
	require.Equal(t, "s3", parsed.Findings[0].Service)
	require.Equal(t, "arn:aws:s3:::acme-logs", parsed.Findings[0].Resource)
	require.Equal(t, "medium", parsed.Findings[1].Severity)
	require.Equal(t, "iam", parsed.Findings[1].Service)
	require.Len(t, parsed.Resources, 2)
	require.Equal(t, 1, parsed.Steps)
	require.False(t, parsed.Truncated)
	require.Empty(t, parsed.CleanupStatus)
	require.NotContains(t, raw, "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, raw, "supersecretvalue")
	require.Contains(t, raw, "[REDACTED]")

	raw, parsed = parseCloudFixture(t, "prowler-json", "prowler.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "aws", parsed.Provider)
	require.Equal(t, "acct-a1", parsed.AccountRef)
	require.Len(t, parsed.Findings, 2)
	require.Len(t, parsed.Resources, 2)
	require.Equal(t, "CloudTrail not encrypted", parsed.Findings[0].Title)
	require.Equal(t, "high", parsed.Findings[0].Severity)
	require.Equal(t, 1, parsed.Steps)
	require.NotContains(t, raw, "supersecret")
}

func TestCloudParseScoutSuite(t *testing.T) {
	raw, parsed := parseCloudFixture(t, "scoutsuite-json", "scoutsuite.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "scoutsuite-json", parsed.Tool)
	require.Equal(t, "aws", parsed.Provider)
	require.Equal(t, "acct-a1", parsed.AccountRef)
	require.Len(t, parsed.Findings, 2)
	var iamFinding, s3Finding *CloudFinding
	for i := range parsed.Findings {
		switch parsed.Findings[i].ID {
		case "iam-root-mfa":
			iamFinding = &parsed.Findings[i]
		case "s3-bucket-public":
			s3Finding = &parsed.Findings[i]
		}
	}
	require.NotNil(t, iamFinding)
	require.NotNil(t, s3Finding)
	require.Equal(t, "iam", iamFinding.Service)
	require.Equal(t, "high", iamFinding.Severity)
	require.Equal(t, "flagged", iamFinding.Status)
	require.Equal(t, "arn:aws:iam::123456789012:root", iamFinding.Resource)
	require.Equal(t, "s3", s3Finding.Service)
	require.Equal(t, "high", s3Finding.Severity)
	require.Len(t, parsed.Resources, 2)
	require.Equal(t, 1, parsed.Steps)
	require.Empty(t, parsed.CleanupStatus)
	require.False(t, parsed.Truncated)
	require.NotContains(t, raw, "scoutsecret")
	require.NotContains(t, raw, "token=scoutsecret")
	require.Contains(t, raw, "[REDACTED]")
}

func TestCloudParsePacu(t *testing.T) {
	raw, parsed := parseCloudFixture(t, "pacu-json", "pacu.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "pacu-json", parsed.Tool)
	require.Equal(t, "aws", parsed.Provider)
	require.Equal(t, "acct-a1", parsed.AccountRef)
	require.Empty(t, parsed.Findings)
	require.Len(t, parsed.Resources, 2)
	require.Equal(t, "bucket", parsed.Resources[0].Type)
	require.Equal(t, "acme-logs", parsed.Resources[0].Name)
	require.Equal(t, "https://acme-logs.s3.amazonaws.com", parsed.Resources[0].URL)
	require.Equal(t, "open", parsed.Resources[0].Status)
	require.Equal(t, "acme-backups", parsed.Resources[1].Name)
	require.Equal(t, 1, parsed.Steps)
	require.Empty(t, parsed.CleanupStatus)
	require.False(t, parsed.Truncated)
	require.NotContains(t, raw, "supersecret")
}

func TestCloudParseStratusDetonateAndCleanup(t *testing.T) {
	raw, parsed := parseCloudFixture(t, "stratus-json", "stratus_detonate_cleanup.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "stratus-json", parsed.Tool)
	require.Equal(t, "aws", parsed.Provider)
	require.Equal(t, "acct-a1", parsed.AccountRef)
	require.Equal(t, "success", parsed.CleanupStatus)
	require.Equal(t, 2, parsed.Steps)
	require.Len(t, parsed.Resources, 1)
	require.Equal(t, "tg-1", parsed.Resources[0].ID)
	require.Empty(t, parsed.Findings)
	require.False(t, parsed.Truncated)
	require.NotContains(t, raw, "AKIA")

	_, single := parseCloudFixture(t, "stratus-json", "stratus_single.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "success", single.CleanupStatus)
	require.Equal(t, 2, single.Steps)
	require.Len(t, single.Resources, 1)
	require.Equal(t, "user/admin", single.Resources[0].ID)
}

func TestCloudParseCloudEnumJSONL(t *testing.T) {
	raw, parsed := parseCloudFixture(t, "cloud-enum-json", "cloud_enum.jsonl", parsedOutputDefaultMaxBytes)
	require.Equal(t, "cloud-enum-json", parsed.Tool)
	require.Equal(t, "multi", parsed.Provider)
	require.Empty(t, parsed.AccountRef)
	require.Equal(t, 3, parsed.Steps)
	require.Len(t, parsed.Resources, 3)
	require.Equal(t, "acme-logs", parsed.Resources[0].Name)
	require.Equal(t, "bucket", parsed.Resources[0].Type)
	require.Equal(t, "https://acme-logs.s3.amazonaws.com", parsed.Resources[0].URL)
	require.Equal(t, "aws", parsed.Resources[0].Provider)
	require.Equal(t, "container", parsed.Resources[1].Type)
	require.Equal(t, "gcp", parsed.Resources[2].Provider)
	require.Empty(t, parsed.Findings)
	require.False(t, parsed.Truncated)
	require.NotContains(t, raw, "secret")
}

func TestCloudParserRejectsMalformedTrailingNoisyWithSanitizedFallback(t *testing.T) {
	cases := []struct {
		name        string
		parser      string
		fixture     string
		secrets     []string
		maxBytes    int
		wantSnippet string
	}{
		{
			name: "malformed noisy secret", parser: "prowler-json", fixture: "malformed.txt",
			secrets:  []string{"supersecrettoken123", "topsecretvalue", "AKIAIOSFODNN7EXAMPLE"},
			maxBytes: parsedOutputDefaultMaxBytes, wantSnippet: "[REDACTED]",
		},
		{
			name: "trailing content", parser: "prowler-json", fixture: "trailing.json",
			maxBytes: parsedOutputDefaultMaxBytes, wantSnippet: "trailing-extra",
		},
		{
			name: "jsonl garbage", parser: "cloud-enum-json", fixture: "jsonl_garbage.jsonl",
			maxBytes: parsedOutputDefaultMaxBytes, wantSnippet: "not-json-line",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, ok := ParseToolOutput(tc.parser, readCloudFixture(t, tc.fixture), tc.maxBytes)
			require.True(t, ok)
			require.LessOrEqual(t, len(out), tc.maxBytes)
			require.True(t, json.Valid([]byte(out)))
			var parsed CloudNormalizedOutput
			require.NoError(t, json.Unmarshal([]byte(out), &parsed))
			require.True(t, parsed.Malformed)
			require.True(t, parsed.Truncated)
			require.Empty(t, parsed.Findings)
			require.Empty(t, parsed.Resources)
			require.NotEmpty(t, parsed.Snippet)
			if tc.name == "trailing content" || tc.name == "jsonl garbage" {
				// Non-secret trailing text is retained only as a bounded snippet.
				require.Contains(t, parsed.Snippet, tc.wantSnippet)
			} else {
				require.NotEmpty(t, parsed.Snippet)
			}
			if tc.name == "malformed noisy secret" {
				require.Contains(t, out, "[REDACTED]")
			}
			// fallback JSON must not contain raw control characters outside
			// JSON whitespace escaping.
			for _, r := range out {
				require.True(t, r == '\n' || r == '\t' || r == '\r' || r >= 0x20, "unexpected control char %q", r)
			}
			for _, secret := range tc.secrets {
				require.NotContains(t, out, secret)
			}
		})
	}
}

func TestCloudParserStripsControlCharsAndRedactsSecrets(t *testing.T) {
	raw, parsed := parseCloudFixture(t, "prowler-json", "control_chars.json", parsedOutputDefaultMaxBytes)
	require.Len(t, parsed.Findings, 1)
	require.NotContains(t, parsed.Findings[0].Title, "\x00")
	require.NotContains(t, parsed.Findings[0].Title, "\x07")
	require.Contains(t, parsed.Findings[0].Title, "bad")
	require.True(t, json.Valid([]byte(raw)))

	raw, parsed = parseCloudFixture(t, "prowler-json", "secret_like.json", parsedOutputDefaultMaxBytes)
	require.Len(t, parsed.Findings, 1)
	for _, secret := range []string{
		"AKIAIOSFODNN7EXAMPLE", "topsecretvalue", "supersecretvalue",
		"eyJhbGciOiJIUzI1NiJ9", "signaturevalue",
	} {
		require.NotContains(t, raw, secret, secret)
	}
	require.Contains(t, raw, "[REDACTED]")
	require.NotContains(t, parsed.Findings[0].Description, "topsecretvalue")
}

func TestCloudParserBoundsOversizedAndMaxBytes(t *testing.T) {
	raw, parsed := parseCloudFixture(t, "prowler-json", "oversized_array.json", parsedOutputDefaultMaxBytes)
	require.Len(t, parsed.Findings, maxCloudFindings)
	require.True(t, parsed.Truncated)
	require.Equal(t, 1, parsed.Steps)
	require.True(t, json.Valid([]byte(raw)))

	// Input over the parser byte cap falls back to a bounded sanitized snippet.
	large := strings.Repeat("x", cloudParserMaxInputBytes+128) + " AKIAIOSFODNN7EXAMPLE"
	out, ok := ParseToolOutput("prowler-json", []byte(large), 1024)
	require.True(t, ok)
	require.LessOrEqual(t, len(out), 1024)
	require.True(t, json.Valid([]byte(out)))
	var fallback CloudNormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(out), &fallback))
	require.True(t, fallback.Malformed)
	require.True(t, fallback.Truncated)
	require.NotContains(t, out, "AKIAIOSFODNN7EXAMPLE")
	require.LessOrEqual(t, len([]rune(fallback.Snippet)), maxCloudSnippetRunes)

	// Tight output cap still produces valid bounded JSON with no secret.
	out, ok = ParseToolOutput("prowler-json", readCloudFixture(t, "secret_like.json"), 256)
	require.True(t, ok)
	require.LessOrEqual(t, len(out), 256)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, out, "topsecretvalue")

	// Empty and unknown parser inputs fail closed.
	out, ok = ParseToolOutput("prowler-json", []byte("   \n"), 1024)
	require.False(t, ok)
	require.Empty(t, out)
	out, ok = ParseToolOutput("cloud-unknown", []byte(`{}`), 1024)
	require.False(t, ok)
	require.Empty(t, out)
}

func TestCloudParseOutputFiles(t *testing.T) {
	res, err := ParseToolOutputFiles("scoutsuite_scan", []CollectedFile{
		{Path: "/work/out/report.json", Data: readCloudFixture(t, "scoutsuite.json")},
		{Path: "/work/out/notes.txt", Data: []byte("ignored")},
	})
	require.NoError(t, err)
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "scoutsecret")
	require.Contains(t, string(encoded), "[REDACTED]")
	var parsed CloudNormalizedOutput
	require.NoError(t, json.Unmarshal(encoded, &parsed))
	require.Equal(t, "scoutsuite-json", parsed.Tool)
	require.Equal(t, "aws", parsed.Provider)
	require.Equal(t, "acct-a1", parsed.AccountRef)
	require.Len(t, parsed.Findings, 2)
	require.Len(t, parsed.Resources, 2)

	// Malformed collected files fall back to a sanitized snippet, no raw secret.
	res, err = ParseToolOutputFiles("prowler_scan", []CollectedFile{
		{Path: "/work/out/report.json", Data: readCloudFixture(t, "malformed.txt")},
	})
	require.NoError(t, err)
	encoded, err = json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "supersecrettoken123")
	require.NotContains(t, string(encoded), "AKIAIOSFODNN7EXAMPLE")
	require.NoError(t, json.Unmarshal(encoded, &parsed))
	require.True(t, parsed.Malformed)
	require.True(t, parsed.Truncated)
	require.NotEmpty(t, parsed.Snippet)

	// Only /work/out JSON/JSONL files are considered; absence fails closed.
	_, err = ParseToolOutputFiles("cloud_enum_scan", []CollectedFile{
		{Path: "/work/input/other.json", Data: []byte(`{}`)},
		{Path: "/work/out/notes.txt", Data: []byte("not json")},
	})
	require.Error(t, err)
	_, err = ParseToolOutputFiles("unknown_tool", []CollectedFile{{Path: "/work/out/report.json", Data: []byte(`{}`)}})
	require.Error(t, err)
}

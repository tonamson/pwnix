package toolexec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func readPhase3Fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "phase3", name))
	require.NoError(t, err)
	return data
}

func parsePhase3Fixture(t *testing.T, parserName, fixture string, maxBytes int) (string, Phase3NormalizedOutput) {
	t.Helper()
	out, ok := ParseToolOutput(parserName, readPhase3Fixture(t, fixture), maxBytes)
	require.True(t, ok, parserName+"/"+fixture)
	require.True(t, json.Valid([]byte(out)), "output must be valid JSON: %s", out)
	var parsed Phase3NormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	return out, parsed
}

func TestPhase3ParsersRegistered(t *testing.T) {
	for _, name := range []string{"metasploit-json", "hashcat-json", "atomic-json", "rubeus-json", "mimikatz-json"} {
		require.NotNil(t, lookupParserNamed(name), name)
	}
	for _, tool := range []string{"metasploit_run", "hashcat_crack", "atomic_run", "rubeus_action", "mimikatz_action"} {
		require.NotNil(t, lookupFileParserNamed(tool), tool)
	}
	var _ = parsePhase3Fixture
}

func TestPhase3ParseMetasploit(t *testing.T) {
	raw, parsed := parsePhase3Fixture(t, "metasploit-json", "metasploit.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "metasploit-json", parsed.Tool)
	require.Equal(t, []string{"module_run"}, parsed.Actions)
	require.Equal(t, "auxiliary/scanner/http/http_version", parsed.Summary["module_id"])
	require.Equal(t, "10.0.0.5", parsed.Summary["target"])
	require.Equal(t, "completed", parsed.Summary["status"])
	require.EqualValues(t, 0, parsed.Summary["exit_code"])
	require.True(t, parsed.Redacted)
	require.NotEmpty(t, parsed.Evidence)
	require.NotContains(t, raw, "hunter2secret")
	require.NotContains(t, raw, "sk-evilsecret123456")
	require.Contains(t, raw, "[REDACTED]")
	require.False(t, parsed.Malformed)
	require.False(t, parsed.Truncated)

	// Malformed output falls back to a bounded sanitized snippet.
	raw, parsed = parsePhase3Fixture(t, "metasploit-json", "metasploit_malformed.txt", 1024)
	require.True(t, parsed.Malformed)
	require.True(t, parsed.Truncated)
	require.True(t, parsed.Redacted)
	require.NotContains(t, raw, "supersecret123")
	require.NotContains(t, raw, "8846f7eaee8fb117ad06bdd830b7586c")
	require.Contains(t, raw, "[REDACTED]")
	require.LessOrEqual(t, len(raw), 1024)

	// Trailing garbage is rejected strictly.
	_, parsed = parsePhase3Fixture(t, "atomic-json", "trailing.json", parsedOutputDefaultMaxBytes)
	require.True(t, parsed.Malformed)
}

func TestPhase3ParseHashcat(t *testing.T) {
	raw, parsed := parsePhase3Fixture(t, "hashcat-json", "hashcat.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "hashcat-json", parsed.Tool)
	require.Equal(t, []string{"crack"}, parsed.Actions)
	require.Equal(t, "ntlm", parsed.Summary["mode"])
	require.EqualValues(t, 2, parsed.Summary["recovered"])
	require.EqualValues(t, 5, parsed.Summary["total"])
	require.EqualValues(t, 2, parsed.Summary["cracked_count"])
	require.True(t, parsed.Redacted)
	require.Len(t, parsed.Evidence, 1)
	for _, secret := range []string{
		"hunter2", "letmein",
		"0123456789abcdef0123456789abcdef",
		"fedcba9876543210fedcba9876543210",
		"password=leak",
	} {
		require.NotContains(t, raw, secret)
	}
}

func TestPhase3ParseAtomic(t *testing.T) {
	raw, parsed := parsePhase3Fixture(t, "atomic-json", "atomic.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "atomic-json", parsed.Tool)
	require.Equal(t, []string{"execute"}, parsed.Actions)
	require.Equal(t, "T1082", parsed.Summary["technique_id"])
	require.Equal(t, "linux", parsed.Summary["target_profile"])
	require.Equal(t, "486e88ea-4f56-470f-9b57-3f4d73f39133", parsed.Summary["test_guid"])
	require.True(t, parsed.Redacted)
	require.Contains(t, raw, "hostname: lab-container")
	require.NotContains(t, raw, "notleaked")
}

func TestPhase3ParseRubeusRedactsTicketsAndHashes(t *testing.T) {
	raw, parsed := parsePhase3Fixture(t, "rubeus-json", "rubeus.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "rubeus-json", parsed.Tool)
	require.Equal(t, []string{"asktgt"}, parsed.Actions)
	require.Equal(t, "asktgt", parsed.Summary["action"])
	require.Equal(t, "corp.example", parsed.Summary["domain"])
	require.Equal(t, "dc01.corp.example", parsed.Summary["dc"])
	require.True(t, parsed.Redacted)
	require.GreaterOrEqual(t, parsed.Summary["redacted_items"].(float64), float64(2))
	for _, secret := range []string{
		"Sup3rS3cret!", "$krb5asrep$", "0123456789abcdef0123456789abcdef",
		"doIGAAoCAQoCAQ...bG9uZ3RpY2tldGJsb2I...==",
	} {
		require.NotContains(t, raw, secret)
	}
}

func TestPhase3ParseMimikatzRedactsCredentials(t *testing.T) {
	raw, parsed := parsePhase3Fixture(t, "mimikatz-json", "mimikatz.json", parsedOutputDefaultMaxBytes)
	require.Equal(t, "mimikatz-json", parsed.Tool)
	require.Equal(t, []string{"sekurlsa_logonpasswords"}, parsed.Actions)
	require.Equal(t, "sekurlsa_logonpasswords", parsed.Summary["action"])
	require.True(t, parsed.Redacted)
	require.NotEmpty(t, parsed.Evidence)
	for _, secret := range []string{
		"Sup3rS3cret!", "8846f7eaee8fb117ad06bdd830b7586c", "doIGAAoCAQoCAQbG9uZ3RpY2tldGJsb2I=",
	} {
		require.NotContains(t, raw, secret)
	}
	require.Contains(t, raw, "[REDACTED]")

	raw, parsed = parsePhase3Fixture(t, "mimikatz-json", "mimikatz_malformed.txt", 1024)
	require.True(t, parsed.Malformed)
	require.True(t, parsed.Redacted)
	require.NotContains(t, raw, "Sup3rS3cret!")
	require.NotContains(t, raw, "8846f7eaee8fb117ad06bdd830b7586c")
}

func TestPhase3ParserBoundsAndFallbacks(t *testing.T) {
	// Excessive evidence/action entries are bounded.
	raw, parsed := parsePhase3Fixture(t, "metasploit-json", "oversized.json", parsedOutputDefaultMaxBytes)
	require.Len(t, parsed.Actions, maxPhase3Actions)
	require.Len(t, parsed.Evidence, maxPhase3Evidence)
	require.False(t, parsed.Malformed)
	require.True(t, parsed.Truncated)

	// Very small output cap still returns valid bounded JSON.
	raw, parsed = parsePhase3Fixture(t, "metasploit-json", "oversized.json", 512)
	require.True(t, json.Valid([]byte(raw)))
	require.LessOrEqual(t, len(raw), 512)
	require.True(t, parsed.Truncated)

	// Oversized input (>4MiB) falls back to malformed bounded snippet.
	huge := []byte(`{"tool":"metasploit-json","module_id":"x","output":"` + strings.Repeat("A", phase3ParserMaxInputBytes+16) + `"}`)
	raw, ok := ParseToolOutput("metasploit-json", huge, 1024)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(raw)))
	require.LessOrEqual(t, len(raw), 1024)
	var out Phase3NormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	require.True(t, out.Malformed)
	require.True(t, out.Truncated)

	// Empty input returns false (no fallback artifact).
	_, ok = ParseToolOutput("metasploit-json", []byte("  \n"), 1024)
	require.False(t, ok)
}

func TestPhase3ParseOutputFiles(t *testing.T) {
	files := []CollectedFile{
		{Path: "/work/out/metasploit.json", Data: readPhase3Fixture(t, "metasploit.json")},
	}
	value, err := ParseToolOutputFiles("metasploit_run", files)
	require.NoError(t, err)
	out, ok := value.(Phase3NormalizedOutput)
	require.True(t, ok)
	require.Equal(t, "metasploit-json", out.Tool)
	require.NotContains(t, out.Evidence[1], "hunter2secret")

	// Unsafe/traversal path fails closed before the parser runs.
	_, err = ParseToolOutputFiles("metasploit_run", []CollectedFile{
		{Path: "../work/out/metasploit.json", Data: readPhase3Fixture(t, "metasploit.json")},
	})
	require.Error(t, err)

	// Unknown tool fails closed.
	_, err = ParseToolOutputFiles("unknown_tool", files)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no file parser")

	// Malformed files are rejected by the file parser.
	_, err = ParseToolOutputFiles("metasploit_run", []CollectedFile{
		{Path: "/work/out/output.txt", Data: []byte("not-json")},
	})
	require.Error(t, err)

	// Non-/work/out paths are ignored and fail closed when nothing remains.
	_, err = ParseToolOutputFiles("metasploit_run", []CollectedFile{
		{Path: "/etc/passwd", Data: []byte(`{"tool":"metasploit-json"}`)},
	})
	require.Error(t, err)

	// Each phase3 tool has a file parser.
	for tool, fixture := range map[string]string{
		"hashcat_crack":   "hashcat.json",
		"atomic_run":      "atomic.json",
		"rubeus_action":   "rubeus.json",
		"mimikatz_action": "mimikatz.json",
	} {
		val, err := ParseToolOutputFiles(tool, []CollectedFile{{
			Path: "/work/out/result.json", Data: rawFixtureBytesForTool(t, fixture),
		}})
		require.NoError(t, err, tool)
		require.IsType(t, Phase3NormalizedOutput{}, val)
	}
}

func rawFixtureBytesForTool(t *testing.T, name string) []byte {
	t.Helper()
	return readPhase3Fixture(t, name)
}

package toolexec

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/intel"
)

type fixedRedactor struct {
	replacements [][2]string
}

func (r fixedRedactor) RedactString(s string) string {
	for _, pair := range r.replacements {
		s = strings.ReplaceAll(s, pair[0], pair[1])
	}
	return s
}

func (r fixedRedactor) RedactBytes(b []byte) []byte {
	return []byte(r.RedactString(string(b)))
}

var _ intel.Redactor = fixedRedactor{}

var registryTestSeq atomic.Int64

func TestRegistryParserDispatchDuplicateAndRedaction(t *testing.T) {
	name := fmt.Sprintf("m6-test-parser-%d", registryTestSeq.Add(1))
	require.Error(t, RegisterParser("", func([]byte, int) (string, bool) { return "", true }))
	require.Error(t, RegisterParser("   ", func([]byte, int) (string, bool) { return "", true }))
	require.Error(t, RegisterParser(name, nil))

	fn := func(input []byte, maxBytes int) (string, bool) {
		return fmt.Sprintf(`{"parser":"%s","input":%q,"max":%d}`, name, strings.TrimSpace(string(input)), maxBytes), true
	}
	require.NoError(t, RegisterParser(name, fn))
	require.Error(t, RegisterParser(name, fn))

	out, ok := ParseToolOutput(name, []byte("  hello  \n"), 512)
	require.True(t, ok)
	require.Contains(t, out, `"parser":"`+name+`"`)
	require.Contains(t, out, `"input":"hello"`)
	require.Contains(t, out, `"max":512`)

	// Unknown/empty inputs stay fail-closed.
	out, ok = ParseToolOutput(name, []byte("   "), 512)
	require.False(t, ok)
	require.Empty(t, out)

	// Existing built-ins still work as fallback.
	_, ok = ParseToolOutput("osv-json", readTestFixture(t, "osv.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)

	// Registered parsers can be bounded by maxBytes.
	bigName := fmt.Sprintf("m6-test-parser-big-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterParser(bigName, func(input []byte, maxBytes int) (string, bool) {
		return `{"value":"` + strings.Repeat("x", 500) + `"}`, true
	}))
	out, ok = ParseToolOutput(bigName, []byte("x"), 64)
	require.True(t, ok)
	require.LessOrEqual(t, len(out), 64)
	require.True(t, json.Valid([]byte(out)))

	// Built-in secret redaction and executor redactor apply to parser output.
	secretName := fmt.Sprintf("m6-test-parser-secret-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterParser(secretName, func(input []byte, maxBytes int) (string, bool) {
		return `{"description":"token=supersecret custom=topsecret"}`, true
	}))
	redactor := fixedRedactor{replacements: [][2]string{{"topsecret", "[MASKED]"}}}
	out, ok = ParseToolOutputWithRedactor(secretName, []byte("token=supersecret"), 512, redactor)
	require.True(t, ok)
	require.NotContains(t, out, "topsecret")
	require.NotContains(t, out, "supersecret")
	require.Contains(t, out, "[MASKED]")

	// Non-nil registered parser returning false stays false.
	rejectName := fmt.Sprintf("m6-test-parser-reject-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterParser(rejectName, func([]byte, int) (string, bool) { return "", false }))
	out, ok = ParseToolOutput(rejectName, []byte("x"), 64)
	require.False(t, ok)
	require.Empty(t, out)
}

func TestRegistryFileParsersFailClosedAndRedaction(t *testing.T) {
	tool := fmt.Sprintf("m6-test-file-tool-%d", registryTestSeq.Add(1))
	require.Error(t, RegisterFileParser("", func([]CollectedFile) (any, error) { return nil, nil }))
	require.Error(t, RegisterFileParser("   ", func([]CollectedFile) (any, error) { return nil, nil }))
	require.Error(t, RegisterFileParser(tool, nil))

	_, err := ParseToolOutputFiles(tool, []CollectedFile{{Path: "/work/out/a.json", Data: []byte(`{}`)}})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "no file parser")

	fn := func(files []CollectedFile) (any, error) {
		out := make([]map[string]any, 0, len(files))
		for _, f := range files {
			out = append(out, map[string]any{"path": f.Path, "content": string(f.Data)})
		}
		return map[string]any{"files": out}, nil
	}
	require.NoError(t, RegisterFileParser(tool, fn))
	require.Error(t, RegisterFileParser(tool, fn))

	res, err := ParseToolOutputFiles(tool, []CollectedFile{{Path: "/work/out/a.json", Data: []byte(`{"ok":true}`)}})
	require.NoError(t, err)
	b, err := json.Marshal(res)
	require.NoError(t, err)
	require.Contains(t, string(b), `"/work/out/a.json"`)

	_, err = ParseToolOutputFiles(tool, []CollectedFile{{Path: "/work/out/big.bin", Data: make([]byte, 4<<20+1)}})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "oversize")

	tooMany := make([]CollectedFile, 9)
	for i := range tooMany {
		tooMany[i] = CollectedFile{Path: fmt.Sprintf("/work/out/%d.json", i), Data: []byte(`{}`)}
	}
	_, err = ParseToolOutputFiles(tool, tooMany)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "oversize")

	_, err = ParseToolOutputFiles(tool, []CollectedFile{{Path: "", Data: []byte(`{}`)}})
	require.Error(t, err)

	redactor := fixedRedactor{replacements: [][2]string{{"topsecret", "[MASKED]"}}}
	res, err = ParseToolOutputFilesWithRedactor(tool, []CollectedFile{{
		Path: "/work/out/secret.txt",
		Data: []byte("custom=topsecret password=hunter2"),
	}}, redactor)
	require.NoError(t, err)
	b, err = json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(b), "topsecret")
	require.NotContains(t, string(b), "hunter2")
	require.Contains(t, string(b), "[MASKED]")
	require.True(t, json.Valid(b))
}

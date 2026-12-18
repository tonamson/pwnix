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

type redactionNested struct {
	Token string `json:"token"`
}

type redactionRecord struct {
	User     string            `json:"user"`
	Password string            `json:"password"`
	Items    []string          `json:"items"`
	Attrs    map[string]string `json:"attrs"`
	Raw      json.RawMessage   `json:"raw"`
	Payload  []byte            `json:"payload"`
	Blob     []byte            `json:"blob"`
	Meta     *redactionNested  `json:"meta"`
	Count    int               `json:"count"`
	Flags    [2]string         `json:"flags"`
	hidden   string
}

func (r *redactionRecord) Hidden() string { return r.hidden }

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

func TestRegistryFileParserTypedResultRedaction(t *testing.T) {
	tool := fmt.Sprintf("m6-test-typed-file-tool-%d", registryTestSeq.Add(1))
	orig := &redactionRecord{
		User:     "alice",
		Password: "topsecret",
		Items:    []string{"topsecret", "ghp_abcdefghijklmnop1234", "keep"},
		Attrs:    map[string]string{"key-topsecret": "topsecret", "safe": "ok"},
		Raw:      json.RawMessage(`{"\u0074opsecret":"\u0074opsecret","token":"ghp_abcdefghijklmnop1234","safe":"raw-keep"}`),
		Payload:  []byte(`{"note":"\u0074opsecret","plain":"payload-keep"}`),
		Blob:     []byte("blob topsecret and ghp_abcdefghijklmnop1234 end"),
		Meta:     &redactionNested{Token: "nestedsecret ghp_abcdefghijklmnop1234"},
		Count:    42,
		Flags:    [2]string{"topsecret", "flag-keep"},
		hidden:   "hidden-ignore",
	}
	require.NoError(t, RegisterFileParser(tool, func(files []CollectedFile) (any, error) {
		return orig, nil
	}))
	redactor := fixedRedactor{replacements: [][2]string{
		{"topsecret", "[MASKED]"},
		{"nestedsecret", "[MASKED]"},
	}}
	res, err := ParseToolOutputFilesWithRedactor(tool, []CollectedFile{{Path: "/work/out/a.json", Data: []byte(`{}`)}}, redactor)
	require.NoError(t, err)
	got, ok := res.(*redactionRecord)
	require.True(t, ok, "typed pointer result must be preserved, got %T", res)
	require.NotSame(t, orig, got, "caller-owned value must not be returned/mutated in place")
	require.Equal(t, "alice", got.User)
	require.Equal(t, 42, got.Count)
	require.Equal(t, "[MASKED]", got.Password)
	require.Equal(t, "[MASKED]", got.Items[0])
	require.Contains(t, got.Items[1], "[REDACTED]")
	require.Equal(t, "keep", got.Items[2])
	require.Equal(t, "ok", got.Attrs["safe"])
	require.Len(t, got.Attrs, 2)
	for k, v := range got.Attrs {
		require.NotContains(t, k, "topsecret")
		require.NotContains(t, v, "topsecret")
	}
	require.True(t, json.Valid(got.Raw))
	rawText := string(got.Raw)
	require.NotContains(t, rawText, "topsecret")
	require.NotContains(t, rawText, "ghp_abcdefghijklmnop1234")
	require.Contains(t, rawText, "raw-keep")
	require.Contains(t, rawText, "[MASKED]")
	require.Contains(t, rawText, "[REDACTED]")
	require.True(t, json.Valid(got.Payload))
	payloadText := string(got.Payload)
	require.NotContains(t, payloadText, "topsecret")
	require.Contains(t, payloadText, "payload-keep")
	require.NotContains(t, string(got.Blob), "topsecret")
	require.NotContains(t, string(got.Blob), "ghp_abcdefghijklmnop1234")
	require.Contains(t, string(got.Blob), "[MASKED]")
	require.NotNil(t, got.Meta)
	require.NotContains(t, got.Meta.Token, "nestedsecret")
	require.NotContains(t, got.Meta.Token, "ghp_abcdefghijklmnop1234")
	require.Contains(t, got.Meta.Token, "[MASKED]")
	require.Equal(t, "[MASKED]", got.Flags[0])
	require.Equal(t, "flag-keep", got.Flags[1])

	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	encodedText := string(encoded)
	for _, leaked := range []string{"topsecret", "nestedsecret", "ghp_abcdefghijklmnop1234"} {
		require.NotContains(t, encodedText, leaked)
	}
	require.Contains(t, encodedText, "alice")
	require.Contains(t, encodedText, `"count":42`)
	require.Contains(t, encodedText, "raw-keep")
	require.Contains(t, encodedText, "[MASKED]")
	require.Contains(t, encodedText, "[REDACTED]")

	// The original parser value must remain untouched.
	require.Equal(t, "topsecret", orig.Password)
	require.Equal(t, "topsecret", orig.Items[0])
	require.Equal(t, "topsecret", orig.Attrs["key-topsecret"])
	require.Equal(t, "nestedsecret ghp_abcdefghijklmnop1234", orig.Meta.Token)
	require.Contains(t, string(orig.Raw), `\u0074opsecret`)
	require.Contains(t, string(orig.Payload), `\u0074opsecret`)
	require.Contains(t, string(orig.Blob), "topsecret")
}

func TestRegistryFileParserMapSliceAndNilRedactorRedaction(t *testing.T) {
	// Nil redactor still applies built-in secret redaction to typed values.
	tokenTool := fmt.Sprintf("m6-test-token-file-tool-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterFileParser(tokenTool, func(files []CollectedFile) (any, error) {
		return map[string]string{
			"safe":  "keep",
			"token": "ghp_abcdefghijklmnop1234",
		}, nil
	}))
	res, err := ParseToolOutputFiles(tokenTool, []CollectedFile{{Path: "/work/out/a.txt", Data: []byte("x")}})
	require.NoError(t, err)
	gotMap, ok := res.(map[string]string)
	require.True(t, ok, "typed map must be preserved, got %T", res)
	require.Equal(t, "keep", gotMap["safe"])
	require.NotContains(t, gotMap["token"], "ghp_abcdefghijklmnop1234")
	require.Contains(t, gotMap["token"], "[REDACTED]")

	// Nested map keys and values plus []string are recursively redacted.
	redactor := fixedRedactor{replacements: [][2]string{{"topsecret", "[MASKED]"}}}
	listTool := fmt.Sprintf("m6-test-list-file-tool-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterFileParser(listTool, func(files []CollectedFile) (any, error) {
		return map[string]any{
			"map":   map[string]string{"key-topsecret": "topsecret", "safe": "ok"},
			"list":  []string{"topsecret", "keep"},
			"array": [2]string{"topsecret", "keep"},
		}, nil
	}))
	res, err = ParseToolOutputFilesWithRedactor(listTool, []CollectedFile{{Path: "/work/out/a.txt", Data: []byte("x")}}, redactor)
	require.NoError(t, err)
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	text := string(encoded)
	require.NotContains(t, text, "topsecret")
	require.Contains(t, text, "[MASKED]")
	require.Contains(t, text, "ok")
	require.Contains(t, text, "keep")
	require.True(t, json.Valid(encoded))

	// Invalid json.RawMessage fails closed into valid JSON rather than
	// passing unredacted arbitrary bytes through.
	rawTool := fmt.Sprintf("m6-test-invalid-raw-tool-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterFileParser(rawTool, func(files []CollectedFile) (any, error) {
		return map[string]json.RawMessage{
			"bad": json.RawMessage("not json topsecret"),
			"ok":  json.RawMessage(`{"value":"topsecret","safe":"keep"}`),
		}, nil
	}))
	res, err = ParseToolOutputFilesWithRedactor(rawTool, []CollectedFile{{Path: "/work/out/a.txt", Data: []byte("x")}}, redactor)
	require.NoError(t, err)
	rawMap, ok := res.(map[string]json.RawMessage)
	require.True(t, ok)
	require.True(t, json.Valid(rawMap["bad"]))
	require.NotContains(t, string(rawMap["bad"]), "topsecret")
	var badString string
	require.NoError(t, json.Unmarshal(rawMap["bad"], &badString))
	require.Contains(t, badString, "[MASKED]")
	require.True(t, json.Valid(rawMap["ok"]))
	require.NotContains(t, string(rawMap["ok"]), "topsecret")
	require.Contains(t, string(rawMap["ok"]), "keep")

	// Cyclic structures must not panic or hang and must not leak secrets.
	cycleTool := fmt.Sprintf("m6-test-cycle-file-tool-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterFileParser(cycleTool, func(files []CollectedFile) (any, error) {
		cycle := map[string]any{"secret": "topsecret"}
		cycle["self"] = cycle
		return cycle, nil
	}))
	res, err = ParseToolOutputFilesWithRedactor(cycleTool, []CollectedFile{{Path: "/work/out/a.txt", Data: []byte("x")}}, redactor)
	require.NoError(t, err)
	encoded, err = json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "topsecret")
	require.Contains(t, string(encoded), "[MASKED]")
}

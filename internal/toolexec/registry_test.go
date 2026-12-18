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

type embeddedSecretInner struct {
	Secret string `json:"secret"`
	Safe   string `json:"safe"`
}

type embeddedSecretValue struct {
	Public string `json:"public"`
	embeddedSecretInner
	named  embeddedSecretInner
	hidden string
}

type embeddedSecretPointer struct {
	Public string `json:"public"`
	*embeddedSecretInner
	named *embeddedSecretInner
}

type embeddedLeakResult struct {
	Token      string                           `json:"token"`
	Value      embeddedSecretValue              `json:"value"`
	Pointer    embeddedSecretPointer            `json:"pointer"`
	NilPointer embeddedSecretPointer            `json:"nil_pointer"`
	Slice      []embeddedSecretValue            `json:"slice"`
	Map        map[string]embeddedSecretPointer `json:"map"`
}

type byteArrayRecord struct {
	ByteArr    [16]byte  `json:"byte_arr"`
	Uint8Arr   [16]uint8 `json:"uint8_arr"`
	SafeBytes  [5]byte   `json:"safe_bytes"`
	SafeUint8  [5]uint8  `json:"safe_uint8"`
	FailClosed [16]byte  `json:"fail_closed"`
}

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

func TestRedactResultValueProtectsMapKeysWithJSONKeySemantics(t *testing.T) {
	redactor := newRunRedactor("user", "cred")
	res := redactResultValue(map[string]any{
		"users": []any{
			map[string]any{"users": "user", "label": "user account", "ref": "<credential_ref>"},
		},
		"nested": map[string]map[string]string{
			"users": {"users": "user", "user": "cred value"},
		},
		"raw": json.RawMessage(`{"users":{"user":"user","label":"user account"},"count":2}`),
	}, redactor)

	got, ok := res.(map[string]any)
	require.True(t, ok, "result map must be preserved, got %T", res)
	require.Contains(t, got, "users")
	require.Contains(t, got, "nested")
	require.Contains(t, got, "raw")
	require.NotContains(t, got, "<redacted>s")
	require.NotContains(t, got, "<hidden>s")

	users, ok := got["users"].([]any)
	require.True(t, ok)
	require.Len(t, users, 1)
	entry, ok := users[0].(map[string]any)
	require.True(t, ok)
	require.Contains(t, entry, "users")
	require.Equal(t, "<redacted>", entry["users"])
	require.Equal(t, "<redacted> account", entry["label"])
	require.Equal(t, "<credential_ref>", entry["ref"])

	nested, ok := got["nested"].(map[string]map[string]string)
	require.True(t, ok)
	require.Contains(t, nested, "users")
	require.Equal(t, map[string]string{"users": "<redacted>", "user": "<redacted> value"}, nested["users"])

	rawGot, ok := got["raw"].(json.RawMessage)
	require.True(t, ok)
	require.True(t, json.Valid(rawGot))
	require.NotContains(t, string(rawGot), "<redacted>s")
	require.NotContains(t, string(rawGot), "<hidden>s")
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(rawGot, &decoded))
	require.Contains(t, decoded, "users")
	rawUsers, ok := decoded["users"].(map[string]any)
	require.True(t, ok)
	require.Contains(t, rawUsers, "user")
	require.Equal(t, "<redacted>", rawUsers["user"])
	require.Equal(t, "<redacted> account", rawUsers["label"])
	require.Equal(t, float64(2), decoded["count"])
}

func TestRegistryFileParserProtectsStructuredMapKeys(t *testing.T) {
	tool := fmt.Sprintf("m6-test-mapkey-file-tool-%d", registryTestSeq.Add(1))
	require.NoError(t, RegisterFileParser(tool, func(files []CollectedFile) (any, error) {
		return map[string]any{
			"users": []any{
				map[string]any{"users": "user", "label": "user account", "ref": "<credential_ref>"},
			},
			"nested": map[string]map[string]string{
				"users": {"users": "user"},
			},
			"raw":    json.RawMessage(`{"users":{"users":"user","label":"user account"},"count":2}`),
			"source": string(files[0].Data),
			"plain":  "user",
		}, nil
	}))
	redactor := newRunRedactor("user")
	res, err := ParseToolOutputFilesWithRedactor(tool, []CollectedFile{{
		Path: "/work/out/users.json",
		Data: []byte(`{"users":"user","label":"user account"}`),
	}}, redactor)
	require.NoError(t, err)

	got, ok := res.(map[string]any)
	require.True(t, ok, "result map must be preserved, got %T", res)
	require.Contains(t, got, "users")
	require.Contains(t, got, "nested")
	require.Contains(t, got, "raw")
	require.NotContains(t, got, "<redacted>s")
	require.NotContains(t, got, "<hidden>s")
	require.Equal(t, "<redacted>", got["plain"])

	users, ok := got["users"].([]any)
	require.True(t, ok)
	require.Len(t, users, 1)
	entry, ok := users[0].(map[string]any)
	require.True(t, ok)
	require.Contains(t, entry, "users")
	require.Equal(t, "<redacted>", entry["users"])
	require.Equal(t, "<redacted> account", entry["label"])
	require.Equal(t, "<credential_ref>", entry["ref"])

	nested, ok := got["nested"].(map[string]map[string]string)
	require.True(t, ok)
	require.Contains(t, nested, "users")
	require.Equal(t, map[string]string{"users": "<redacted>"}, nested["users"])

	rawGot, ok := got["raw"].(json.RawMessage)
	require.True(t, ok)
	require.True(t, json.Valid(rawGot))
	require.NotContains(t, string(rawGot), "<redacted>s")
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(rawGot, &decoded))
	require.Contains(t, decoded, "users")
	rawUsers, ok := decoded["users"].(map[string]any)
	require.True(t, ok)
	require.Contains(t, rawUsers, "users")
	require.Equal(t, "<redacted>", rawUsers["users"])
	require.Equal(t, "<redacted> account", rawUsers["label"])

	sourceText, ok := got["source"].(string)
	require.True(t, ok)
	var source map[string]string
	require.NoError(t, json.Unmarshal([]byte(sourceText), &source))
	require.Equal(t, map[string]string{"users": "<redacted>", "label": "<redacted> account"}, source)

	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "<redacted>s")
	require.NotContains(t, string(encoded), "<hidden>s")
	require.Contains(t, string(encoded), `"users"`)
	require.NotContains(t, string(encoded), "user account")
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

func TestRegistryRedactsEmbeddedUnexportedStructs(t *testing.T) {
	tool := fmt.Sprintf("m6-test-embedded-struct-tool-%d", registryTestSeq.Add(1))
	orig := &embeddedLeakResult{
		Token: "topsecret",
		Value: embeddedSecretValue{
			Public: "value-public-keep",
			embeddedSecretInner: embeddedSecretInner{
				Secret: "embedded-value-secret",
				Safe:   "embedded-value-safe",
			},
			named:  embeddedSecretInner{Secret: "named-unexported-secret", Safe: "named-unexported-safe"},
			hidden: "named-hidden-field",
		},
		Pointer: embeddedSecretPointer{
			Public:              "pointer-public-keep",
			embeddedSecretInner: &embeddedSecretInner{Secret: "embedded-pointer-secret", Safe: "embedded-pointer-safe"},
			named:               &embeddedSecretInner{Secret: "named-pointer-secret", Safe: "named-pointer-safe"},
		},
		NilPointer: embeddedSecretPointer{
			Public:              "nil-pointer-public-keep",
			embeddedSecretInner: nil,
			named:               nil,
		},
		Slice: []embeddedSecretValue{{
			Public: "slice-public-keep",
			embeddedSecretInner: embeddedSecretInner{
				Secret: "slice-embedded-secret",
				Safe:   "slice-embedded-safe",
			},
			named: embeddedSecretInner{Secret: "slice-named-secret", Safe: "slice-named-safe"},
		}},
		Map: map[string]embeddedSecretPointer{
			"entry": {
				Public:              "map-public-keep",
				embeddedSecretInner: &embeddedSecretInner{Secret: "map-embedded-secret", Safe: "map-embedded-safe"},
				named:               &embeddedSecretInner{Secret: "map-named-secret", Safe: "map-named-safe"},
			},
		},
	}
	require.NoError(t, RegisterFileParser(tool, func(files []CollectedFile) (any, error) {
		return orig, nil
	}))
	redactor := fixedRedactor{replacements: [][2]string{{"topsecret", "[MASKED]"}}}
	res, err := ParseToolOutputFilesWithRedactor(tool, []CollectedFile{{Path: "/work/out/a.txt", Data: []byte("x")}}, redactor)
	require.NoError(t, err)
	got, ok := res.(*embeddedLeakResult)
	require.True(t, ok, "typed result must be preserved, got %T", res)
	require.NotSame(t, orig, got)

	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	require.True(t, json.Valid(encoded))
	text := string(encoded)
	for _, leaked := range []string{
		"topsecret",
		"embedded-value-secret", "embedded-value-safe",
		"named-unexported-secret", "named-unexported-safe",
		"embedded-pointer-secret", "embedded-pointer-safe",
		"named-pointer-secret", "named-pointer-safe",
		"slice-embedded-secret", "slice-embedded-safe",
		"slice-named-secret", "slice-named-safe",
		"map-embedded-secret", "map-embedded-safe",
		"map-named-secret", "map-named-safe",
	} {
		require.NotContains(t, text, leaked)
	}
	for _, kept := range []string{
		"value-public-keep",
		"pointer-public-keep",
		"nil-pointer-public-keep",
		"slice-public-keep",
		"map-public-keep",
		"[MASKED]",
	} {
		require.Contains(t, text, kept)
	}
	require.True(t, got.NilPointer.embeddedSecretInner == nil)
	require.Equal(t, "value-public-keep", got.Value.Public)

	// Originals remain untouched.
	require.Equal(t, "embedded-value-secret", orig.Value.embeddedSecretInner.Secret)
	require.Equal(t, "embedded-pointer-secret", orig.Pointer.embeddedSecretInner.Secret)
	require.Equal(t, "topsecret", orig.Token)
}

func TestRegistryRedactsByteArrays(t *testing.T) {
	tool := fmt.Sprintf("m6-test-byte-array-tool-%d", registryTestSeq.Add(1))
	orig := &byteArrayRecord{}
	copy(orig.ByteArr[:], "value=topsecret!")
	copy(orig.Uint8Arr[:], "u=topsecret-0000")
	copy(orig.SafeBytes[:], "keep!")
	copy(orig.SafeUint8[:], "safe!")
	copy(orig.FailClosed[:], "boom-12345678901")
	require.NoError(t, RegisterFileParser(tool, func(files []CollectedFile) (any, error) {
		return orig, nil
	}))
	redactor := fixedRedactor{replacements: [][2]string{
		{"topsecret", "XXXXXXXXX"},
		{"boom", "[MASKED]"},
	}}
	res, err := ParseToolOutputFilesWithRedactor(tool, []CollectedFile{{Path: "/work/out/a.bin", Data: []byte("x")}}, redactor)
	require.NoError(t, err)
	got, ok := res.(*byteArrayRecord)
	require.True(t, ok, "typed result must be preserved, got %T", res)
	require.NotSame(t, orig, got)
	require.Equal(t, "value=XXXXXXXXX!", string(got.ByteArr[:]))
	require.NotContains(t, string(got.ByteArr[:]), "topsecret")
	require.Equal(t, "u=XXXXXXXXX-0000", string(got.Uint8Arr[:]))
	require.NotContains(t, string(got.Uint8Arr[:]), "topsecret")
	require.Equal(t, "keep!", string(got.SafeBytes[:]))
	require.Equal(t, "safe!", string(got.SafeUint8[:]))
	require.Equal(t, [16]byte{}, got.FailClosed, "length-changing array redaction must fail closed")

	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "topsecret")
	require.NotContains(t, string(encoded), "boom")
	require.Contains(t, string(encoded), `"fail_closed":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]`)

	// Originals remain untouched.
	require.Equal(t, "value=topsecret!", string(orig.ByteArr[:]))
	require.Equal(t, "u=topsecret-0000", string(orig.Uint8Arr[:]))
	require.Equal(t, "boom-12345678901", string(orig.FailClosed[:]))
}

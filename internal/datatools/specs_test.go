package datatools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/intel"
)

func TestPayloadLookupSchemaStrict(t *testing.T) {
	raw := PayloadLookupSchema()
	compiler := jsonschema.NewCompiler()
	require.NoError(t, compiler.AddResource("payload_lookup.schema.json", strings.NewReader(string(raw))))
	schema, err := compiler.Compile("payload_lookup.schema.json")
	require.NoError(t, err)

	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Equal(t, "object", doc["type"])
	require.Equal(t, false, doc["additionalProperties"])
	require.Contains(t, doc, "required")
	props := doc["properties"].(map[string]any)
	require.Len(t, props, 3)
	categoryProp := props["category"].(map[string]any)
	require.ElementsMatch(t, []any{
		"xss", "sqli", "ssrf", "command-injection",
		"file-inclusion", "directory-traversal", "ssti", "graphql-api",
	}, categoryProp["enum"].([]any))
	queryProp := props["query"].(map[string]any)
	require.Equal(t, float64(1), queryProp["minLength"])
	require.Equal(t, float64(256), queryProp["maxLength"])
	limitProp := props["limit"].(map[string]any)
	require.Equal(t, float64(1), limitProp["minimum"])
	require.Equal(t, float64(10), limitProp["maximum"])
	require.Equal(t, float64(5), limitProp["default"])

	valid := []string{
		`{"query":"xss"}`,
		`{"query":"polyglot xss","category":"xss","limit":10}`,
		`{"query":"` + strings.Repeat("a", 256) + `"}`,
	}
	for _, args := range valid {
		require.NoError(t, schema.Validate(marshalAny(t, args)), args)
	}
	invalid := []string{
		`{}`,
		`{"query":""}`,
		`{"query":"` + strings.Repeat("a", 257) + `"}`,
		`{"query":"xss","extra":1}`,
		`{"query":"xss","category":"other"}`,
		`{"query":"xss","category":""}`,
		`{"query":"xss","limit":0}`,
		`{"query":"xss","limit":11}`,
		`{"query":"xss","limit":"5"}`,
		`{"query":5}`,
	}
	for _, args := range invalid {
		require.Error(t, schema.Validate(marshalAny(t, args)), args)
	}
}

func marshalAny(t *testing.T, raw string) any {
	t.Helper()
	var v any
	require.NoError(t, json.Unmarshal([]byte(raw), &v))
	return v
}

func TestPayloadLookupArgsValidationAndDefaults(t *testing.T) {
	args, canonical, err := ValidatePayloadLookupArgs(json.RawMessage(`{"query":"  Polyglot XSS  "}`))
	require.NoError(t, err)
	require.Equal(t, PayloadLookupArgs{Query: "Polyglot XSS", Limit: DefaultLimit}, args)
	require.JSONEq(t, `{"query":"Polyglot XSS","limit":5}`, string(canonical))
	require.Equal(t, `{"query":"Polyglot XSS","limit":5}`, string(canonical))

	args, canonical, err = ValidatePayloadLookupArgs(json.RawMessage(`{"query":"injection","category":"sqli","limit":3}`))
	require.NoError(t, err)
	require.Equal(t, PayloadLookupArgs{Query: "injection", Category: "sqli", Limit: 3}, args)
	require.Equal(t, `{"query":"injection","category":"sqli","limit":3}`, string(canonical))

	for _, limit := range []int{1, 10} {
		_, canonical, err := ValidatePayloadLookupArgs(json.RawMessage(`{"query":"xss","limit":` + itoa(limit) + `}`))
		require.NoError(t, err)
		require.Contains(t, string(canonical), `"limit":`+itoa(limit))
	}
	args, canonical, err = ValidatePayloadLookupArgs(json.RawMessage(`{"query":"` + strings.Repeat("a", 256) + `"}`))
	require.NoError(t, err)
	require.Equal(t, 256, len(args.Query))
	require.Contains(t, string(canonical), `"limit":5`)

	invalid := map[string]string{
		"empty raw":           ``,
		"empty object":        `{}`,
		"query null":          `{"query":null}`,
		"query empty":         `{"query":""}`,
		"query whitespace":    `{"query":"   "}`,
		"query too long":      `{"query":"` + strings.Repeat("a", 257) + `"}`,
		"query wrong type":    `{"query":5}`,
		"query control":       `{"query":"xss\u0000"}`,
		"query newline":       `{"query":"xss\nnext"}`,
		"category invalid":    `{"query":"xss","category":"other"}`,
		"category empty":      `{"query":"xss","category":""}`,
		"category uppercase":  `{"query":"xss","category":"XSS"}`,
		"category wrong type": `{"query":"xss","category":1}`,
		"limit zero":          `{"query":"xss","limit":0}`,
		"limit negative":      `{"query":"xss","limit":-1}`,
		"limit too high":      `{"query":"xss","limit":11}`,
		"limit float":         `{"query":"xss","limit":1.5}`,
		"limit string":        `{"query":"xss","limit":"5"}`,
		"unknown field":       `{"query":"xss","extra":true}`,
		"trailing value":      `{"query":"xss"} {"query":"sqli"}`,
	}
	for name, raw := range invalid {
		_, _, err := ValidatePayloadLookupArgs(json.RawMessage(raw))
		require.Error(t, err, name)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

type testRedactor struct {
	replacer *strings.Replacer
}

func (r testRedactor) RedactString(s string) string {
	if r.replacer == nil {
		return s
	}
	return r.replacer.Replace(s)
}

func (r testRedactor) RedactBytes(b []byte) []byte {
	return []byte(r.RedactString(string(b)))
}

var _ intel.Redactor = testRedactor{}

func TestPayloadLookupSanitizeRedaction(t *testing.T) {
	canonical, err := SanitizeArgs(json.RawMessage(`{"query":"Authorization: Bearer sk-abcdef1234567890 password=hunter2","category":"xss","limit":4}`), nil)
	require.NoError(t, err)
	text := string(canonical)
	require.NotContains(t, text, "sk-abcdef1234567890")
	require.NotContains(t, text, "hunter2")
	require.Contains(t, text, "[REDACTED]")
	require.Contains(t, text, `"category":"xss"`)
	require.Contains(t, text, `"limit":4`)
	_, _, err = ValidatePayloadLookupArgs(canonical)
	require.NoError(t, err)

	custom, err := SanitizeArgs(json.RawMessage(`{"query":"mytoken needle value","limit":5}`), testRedactor{replacer: strings.NewReplacer("needle", "[X]")})
	require.NoError(t, err)
	require.NotContains(t, string(custom), "needle")
	require.Contains(t, string(custom), "[X]")
	_, _, err = ValidatePayloadLookupArgs(custom)
	require.NoError(t, err)

	// Redaction expansion is bounded to 256 runes and still validates.
	long, err := SanitizeArgs(json.RawMessage(`{"query":"`+strings.Repeat("a", 250)+`","limit":5}`), testRedactor{replacer: strings.NewReplacer("a", "bbbb")})
	require.NoError(t, err)
	parsed, _, err := ValidatePayloadLookupArgs(long)
	require.NoError(t, err)
	require.LessOrEqual(t, len([]rune(parsed.Query)), MaxQueryRunes)

	_, err = SanitizeArgs(json.RawMessage(`{"query":"x","limit":99}`), nil)
	require.Error(t, err)
	_, err = SanitizeArgs(json.RawMessage(`{"query":""}`), nil)
	require.Error(t, err)

	emptyRedacted, err := SanitizeArgs(json.RawMessage(`{"query":"x","limit":5}`), testRedactor{replacer: strings.NewReplacer("x", "")})
	require.Error(t, err)
	require.Nil(t, emptyRedacted)
}

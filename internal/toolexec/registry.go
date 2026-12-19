package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"

	"rtresearch/internal/intel"
	"rtresearch/internal/sandbox"
)

const (
	maxCollectedFiles     = 8
	maxCollectedFileBytes = 4 << 20
	maxCollectedTotal     = 12 << 20
)

// ParserFunc parses a CLI tool's stdout into a bounded structured string. It
// returns false when output is empty/malformed so callers can fall back to a
// sanitized snippet.
type ParserFunc func(input []byte, maxBytes int) (string, bool)

// CollectedFile is one bounded file collected from a tool's /work/out tree.
// It aliases the sandbox result type so the parser contract and sandbox runner
// share one representation.
type CollectedFile = sandbox.CollectedFile

// FileParserFunc parses collected output files into a bounded structured value.
type FileParserFunc func(files []CollectedFile) (any, error)

var (
	parserMu     sync.RWMutex
	parsers      = map[string]ParserFunc{}
	fileParserMu sync.RWMutex
	fileParsers  = map[string]FileParserFunc{}
)

// RegisterParser registers a stdout parser by parser name. Duplicate, empty,
// or nil registrations are rejected. Pack parsers register in init().
func RegisterParser(name string, fn ParserFunc) error {
	if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
		return fmt.Errorf("toolexec: parser name is required")
	}
	if fn == nil {
		return fmt.Errorf("toolexec: parser %q is nil", name)
	}
	parserMu.Lock()
	defer parserMu.Unlock()
	if _, exists := parsers[name]; exists {
		return fmt.Errorf("toolexec: duplicate parser %q", name)
	}
	parsers[name] = fn
	return nil
}

func lookupParser(name string) (ParserFunc, bool) {
	parserMu.RLock()
	defer parserMu.RUnlock()
	fn, ok := parsers[name]
	return fn, ok
}

// ParseToolOutput parses a CLI intel tool's stdout using a registered parser
// first, then the existing built-in parsers, returning a redacted and
// size-bounded structured document. It returns false on empty/malformed input
// or unknown parsers.
func ParseToolOutput(parserName string, stdout []byte, maxBytes int) (string, bool) {
	return parseToolOutput(parserName, stdout, maxBytes, nil)
}

// ParseToolOutputWithRedactor is ParseToolOutput with an additional executor
// redactor applied to both input and parsed output (built-in secret redaction
// is always applied).
func ParseToolOutputWithRedactor(parserName string, stdout []byte, maxBytes int, redactor intel.Redactor) (string, bool) {
	return parseToolOutput(parserName, stdout, maxBytes, redactor)
}

// parserOwnsSecretRedaction lists parsers that extract/count secrets and emit
// sanitized JSON themselves. Their raw input must reach the parser; the final
// output is still passed through the redactor.
func parserOwnsSecretRedaction(parserName string) bool {
	switch parserName {
	case "impacket-secrets", "impacket-spns", "impacket-secretsdump",
		"impacket-GetNPUsers", "impacket-GetUserSPNs":
		return true
	}
	return false
}

func parseToolOutput(parserName string, stdout []byte, maxBytes int, redactor intel.Redactor) (string, bool) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	input := stdout
	if redactor != nil && !parserOwnsSecretRedaction(parserName) {
		if parserName != "netexec-json" && parserName != "netexec-text" {
			// NetExec's text lines place the attempted DOMAIN\user:secret in the
			// same token the parser must recognize; pre-redacting the input would
			// erase the principal and lose auth facts. The netexec parsers never
			// copy the secret field and the parsed output is post-redacted below.
			input = []byte(intel.RedactSecrets(string(input), nil))
			input = redactor.RedactBytes(input)
		}
	}
	var (
		out string
		ok  bool
	)
	if fn, found := lookupParser(parserName); found {
		out, ok = fn(input, maxBytes)
	} else {
		out, ok = parseBuiltinToolOutput(parserName, input)
	}
	if !ok || out == "" {
		return "", false
	}
	out = redactParsedOutput(out, redactor)
	if len(out) > maxBytes {
		if json.Valid([]byte(out)) {
			out = boundedPartialJSON(parserName, out, maxBytes)
		} else {
			out = truncateUTF8Bytes(out, maxBytes)
		}
	}
	return out, true
}

// redactParsedOutput applies generic and exact redaction to parser output.
// JSON output is walked value-by-value so replacing an escaped string cannot
// corrupt JSON syntax (for example password=&quot;secret&quot;).
func redactParsedOutput(out string, redactor intel.Redactor) string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return redactParsedString(out, redactor)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return redactParsedString(out, redactor)
	}
	encoded, err := json.Marshal(redactParsedValue(value, redactor))
	if err != nil {
		return redactParsedString(out, redactor)
	}
	// Keep fixed redaction markers readable while leaving all other text
	// HTML-escaped (so injected <script> stays escaped in JSON strings).
	encoded = bytes.ReplaceAll(encoded, []byte(`\u003credacted\u003e`), []byte("<redacted>"))
	encoded = bytes.ReplaceAll(encoded, []byte(`\u003ccredential_ref\u003e`), []byte("<credential_ref>"))
	return string(encoded)
}

func redactParsedString(s string, redactor intel.Redactor) string {
	s = intel.RedactSecrets(s, nil)
	if redactor != nil {
		s = redactor.RedactString(s)
	}
	return s
}

func redactParsedValue(value any, redactor intel.Redactor) any {
	switch typed := value.(type) {
	case string:
		return redactParsedString(typed, redactor)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactParsedValue(item, redactor)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = redactParsedValue(item, redactor)
		}
		return out
	default:
		return value
	}
}

// RegisterFileParser registers a collected-file parser by tool name.
// Duplicate, empty, or nil registrations are rejected.
func RegisterFileParser(tool string, fn FileParserFunc) error {
	if strings.TrimSpace(tool) == "" || tool != strings.TrimSpace(tool) {
		return fmt.Errorf("toolexec: file parser tool name is required")
	}
	if fn == nil {
		return fmt.Errorf("toolexec: file parser for %q is nil", tool)
	}
	fileParserMu.Lock()
	defer fileParserMu.Unlock()
	if _, exists := fileParsers[tool]; exists {
		return fmt.Errorf("toolexec: duplicate file parser %q", tool)
	}
	fileParsers[tool] = fn
	return nil
}

func lookupFileParser(tool string) (FileParserFunc, bool) {
	fileParserMu.RLock()
	defer fileParserMu.RUnlock()
	fn, ok := fileParsers[tool]
	return fn, ok
}

// ParseToolOutputFiles parses collected files using the registry-only file
// parser for tool. Unknown tools, malformed paths, and oversize inputs fail
// closed before the parser runs. Built-in secret redaction is applied to file
// bytes before parsing.
func ParseToolOutputFiles(tool string, files []CollectedFile) (any, error) {
	fn, ok := lookupFileParser(tool)
	if !ok {
		return nil, fmt.Errorf("toolexec: no file parser registered for tool %q", tool)
	}
	if err := validateCollectedFiles(files); err != nil {
		return nil, err
	}
	prepared := redactCollectedFiles(files, nil)
	res, err := fn(prepared)
	if err != nil {
		return nil, err
	}
	return redactResultValue(res, nil), nil
}

// ParseToolOutputFilesWithRedactor is ParseToolOutputFiles with an additional
// executor redactor applied to collected file bytes and parser result strings.
func ParseToolOutputFilesWithRedactor(tool string, files []CollectedFile, redactor intel.Redactor) (any, error) {
	fn, ok := lookupFileParser(tool)
	if !ok {
		return nil, fmt.Errorf("toolexec: no file parser registered for tool %q", tool)
	}
	if err := validateCollectedFiles(files); err != nil {
		return nil, err
	}
	prepared := redactCollectedFiles(files, redactor)
	res, err := fn(prepared)
	if err != nil {
		return nil, err
	}
	return redactResultValue(res, redactor), nil
}

func validateCollectedFiles(files []CollectedFile) error {
	if len(files) > maxCollectedFiles {
		return fmt.Errorf("toolexec: collected files oversize: %d files exceeds limit %d", len(files), maxCollectedFiles)
	}
	total := 0
	for _, f := range files {
		if strings.TrimSpace(f.Path) == "" || strings.ContainsRune(f.Path, '\x00') ||
			strings.Contains(f.Path, "..") || strings.Contains(f.Path, "\\") {
			return fmt.Errorf("toolexec: invalid collected file path %q", f.Path)
		}
		if len(f.Data) > maxCollectedFileBytes {
			return fmt.Errorf("toolexec: %w: collected file %q oversize: %d bytes exceeds limit %d", ErrOutputTooLarge, f.Path, len(f.Data), maxCollectedFileBytes)
		}
		total += len(f.Data)
		if total > maxCollectedTotal {
			return fmt.Errorf("toolexec: %w: collected files oversize: total %d bytes exceeds limit %d", ErrOutputTooLarge, total, maxCollectedTotal)
		}
	}
	return nil
}

func redactCollectedFiles(files []CollectedFile, redactor intel.Redactor) []CollectedFile {
	out := make([]CollectedFile, len(files))
	for i, f := range files {
		data := []byte(intel.RedactSecrets(string(f.Data), nil))
		if redactor != nil {
			data = redactor.RedactBytes(data)
		}
		out[i] = CollectedFile{Path: f.Path, Data: data}
	}
	return out
}

const maxRedactionDepth = 64

var (
	rawMessageType = reflect.TypeOf(json.RawMessage(nil))
	jsonNumberType = reflect.TypeOf(json.Number(""))
)

type redactionVisit struct {
	typ reflect.Type
	ptr uintptr
}

func redactStringValue(s string, redactor intel.Redactor) string {
	out := intel.RedactSecrets(s, nil)
	if redactor != nil {
		out = redactor.RedactString(out)
	}
	return out
}

// keyRedactor is optionally implemented by redactors that can redact a
// standalone map key with the same protection that RedactString gives JSON
// object keys. This prevents structural keys such as "users" from being
// corrupted when a redacted secret is a substring such as "user".
type keyRedactor interface {
	RedactKey(string) string
}

func redactMapKeyString(s string, redactor intel.Redactor) string {
	if kr, ok := redactor.(keyRedactor); ok {
		return kr.RedactKey(s)
	}
	return redactStringValue(s, redactor)
}

func redactBytesValue(b []byte, redactor intel.Redactor) []byte {
	out := []byte(intel.RedactSecrets(string(b), nil))
	if redactor != nil {
		out = redactor.RedactBytes(out)
	}
	return out
}

// redactResultValue recursively redacts parser results while preserving their
// Go shape where possible. It handles typed structs, pointers, maps (including
// string keys), slices, arrays, interfaces, json.RawMessage, plain byte slices
// and named string types. Containers are copied rather than mutated in place.
// Cycles, excessive nesting, and reflection/marshaling failures fail closed.
func redactResultValue(v any, redactor intel.Redactor) (out any) {
	if v == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	rv := redactReflectValue(reflect.ValueOf(v), redactor, 0, map[redactionVisit]bool{})
	if !rv.IsValid() {
		return nil
	}
	return rv.Interface()
}

func redactReflectValue(v reflect.Value, redactor intel.Redactor, depth int, active map[redactionVisit]bool) reflect.Value {
	if !v.IsValid() {
		return v
	}
	t := v.Type()
	if t == rawMessageType {
		return redactRawMessageValue(v, redactor)
	}
	if t == jsonNumberType {
		return v
	}
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		elem := redactReflectValue(v.Elem(), redactor, depth, active)
		out := reflect.New(t).Elem()
		if elem.IsValid() && elem.Type().AssignableTo(t) {
			out.Set(elem)
		} else {
			out.Set(v)
		}
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		if depth >= maxRedactionDepth {
			return reflect.Zero(t)
		}
		key := redactionVisit{typ: t, ptr: v.Pointer()}
		if active[key] {
			return reflect.Zero(t)
		}
		active[key] = true
		defer delete(active, key)
		elem := redactReflectValue(v.Elem(), redactor, depth+1, active)
		out := reflect.New(t.Elem())
		if elem.IsValid() && elem.Type().AssignableTo(t.Elem()) {
			out.Elem().Set(elem)
		}
		return out
	case reflect.Struct:
		if depth >= maxRedactionDepth {
			return reflect.Zero(t)
		}
		// Build from zero so unexported fields are not copied. Named
		// unexported fields are ignored by encoding/json, while anonymous
		// unexported struct (or pointer-to-struct) fields can promote their
		// exported fields into JSON; reflection cannot safely rewrite those
		// unexported fields, so zeroing them fails closed without leaking.
		out := reflect.New(t).Elem()
		for i := 0; i < v.NumField(); i++ {
			if t.Field(i).PkgPath != "" {
				continue
			}
			fv := v.Field(i)
			if !fv.CanInterface() {
				continue
			}
			redacted := redactReflectValue(fv, redactor, depth+1, active)
			dest := out.Field(i)
			if redacted.IsValid() && dest.CanSet() && redacted.Type().AssignableTo(dest.Type()) {
				dest.Set(redacted)
			}
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		if depth >= maxRedactionDepth {
			return reflect.Zero(t)
		}
		key := redactionVisit{typ: t, ptr: v.Pointer()}
		if active[key] {
			return reflect.Zero(t)
		}
		active[key] = true
		defer delete(active, key)
		out := reflect.MakeMapWithSize(t, v.Len())
		iter := v.MapRange()
		for iter.Next() {
			k := iter.Key()
			val := iter.Value()
			rk := redactMapKey(k, redactor, depth+1, active)
			rv := redactReflectValue(val, redactor, depth+1, active)
			if !rv.IsValid() || !rv.Type().AssignableTo(t.Elem()) {
				rv = reflect.Zero(t.Elem())
			}
			if !rk.IsValid() || !rk.Type().AssignableTo(t.Key()) {
				rk = k
			}
			out.SetMapIndex(rk, rv)
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		if t.Elem().Kind() == reflect.Uint8 {
			raw := make([]byte, v.Len())
			for i := 0; i < v.Len(); i++ {
				raw[i] = byte(v.Index(i).Uint())
			}
			redacted := redactByteSlice(raw, redactor)
			out := reflect.MakeSlice(t, len(redacted), len(redacted))
			for i, b := range redacted {
				out.Index(i).SetUint(uint64(b))
			}
			return out
		}
		if depth >= maxRedactionDepth {
			return reflect.Zero(t)
		}
		if ptr := v.Pointer(); ptr != 0 {
			key := redactionVisit{typ: t, ptr: ptr}
			if active[key] {
				return reflect.Zero(t)
			}
			active[key] = true
			defer delete(active, key)
		}
		out := reflect.MakeSlice(t, v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			redacted := redactReflectValue(v.Index(i), redactor, depth+1, active)
			if redacted.IsValid() && redacted.Type().AssignableTo(t.Elem()) {
				out.Index(i).Set(redacted)
			}
		}
		return out
	case reflect.Array:
		if depth >= maxRedactionDepth {
			return reflect.Zero(t)
		}
		if t.Elem().Kind() == reflect.Uint8 {
			raw := make([]byte, v.Len())
			for i := 0; i < v.Len(); i++ {
				raw[i] = byte(v.Index(i).Uint())
			}
			redacted := redactByteSlice(raw, redactor)
			// Fixed-size byte arrays cannot represent a changed redacted
			// length; fail closed rather than retaining original bytes.
			if len(redacted) != v.Len() {
				return reflect.Zero(t)
			}
			out := reflect.New(t).Elem()
			for i, b := range redacted {
				out.Index(i).SetUint(uint64(b))
			}
			return out
		}
		out := reflect.New(t).Elem()
		for i := 0; i < v.Len(); i++ {
			redacted := redactReflectValue(v.Index(i), redactor, depth+1, active)
			dest := out.Index(i)
			if redacted.IsValid() && dest.CanSet() && redacted.Type().AssignableTo(dest.Type()) {
				dest.Set(redacted)
			}
		}
		return out
	case reflect.String:
		s := redactStringValue(v.String(), redactor)
		if s == v.String() {
			return v
		}
		out := reflect.New(t).Elem()
		out.SetString(s)
		return out
	default:
		return v
	}
}

func redactMapKey(k reflect.Value, redactor intel.Redactor, depth int, active map[redactionVisit]bool) reflect.Value {
	if !k.IsValid() {
		return k
	}
	if k.Type() == jsonNumberType {
		return k
	}
	switch k.Kind() {
	case reflect.String:
		s := redactMapKeyString(k.String(), redactor)
		if s == k.String() {
			return k
		}
		out := reflect.New(k.Type()).Elem()
		out.SetString(s)
		return out
	case reflect.Interface:
		if k.IsNil() || depth > maxRedactionDepth {
			return k
		}
		elem := k.Elem()
		if elem.Kind() == reflect.String {
			redacted := redactMapKey(elem, redactor, depth, active)
			out := reflect.New(k.Type()).Elem()
			if redacted.IsValid() && redacted.Type().AssignableTo(k.Type()) {
				out.Set(redacted)
				return out
			}
		}
	}
	return k
}

func redactRawMessageValue(v reflect.Value, redactor intel.Redactor) reflect.Value {
	if v.IsNil() {
		return v
	}
	raw := make([]byte, v.Len())
	for i := 0; i < v.Len(); i++ {
		raw[i] = byte(v.Index(i).Uint())
	}
	redacted := redactRawJSONBytes(raw, redactor)
	return reflect.ValueOf(json.RawMessage(redacted))
}

func redactByteSlice(raw []byte, redactor intel.Redactor) []byte {
	if len(raw) == 0 {
		return []byte{}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"') {
		if parsed, ok := parseSingleJSONValue(trimmed); ok {
			red := redactReflectValue(reflect.ValueOf(parsed), redactor, 0, map[redactionVisit]bool{})
			if !red.IsValid() {
				return []byte("null")
			}
			encoded, err := json.Marshal(red.Interface())
			if err != nil {
				return []byte("null")
			}
			return encoded
		}
	}
	return redactBytesValue(raw, redactor)
}

// redactRawJSONBytes redacts a json.RawMessage payload. Valid JSON is decoded
// (preserving numbers), recursively redacted, and re-encoded. Invalid JSON
// fails closed by JSON-encoding the redacted raw text as a JSON string so the
// field remains valid JSON without passing through arbitrary bytes.
func redactRawJSONBytes(raw []byte, redactor intel.Redactor) []byte {
	parsed, ok := parseSingleJSONValue(raw)
	if !ok {
		sanitized := redactStringValue(string(raw), redactor)
		encoded, err := json.Marshal(sanitized)
		if err != nil {
			return []byte("null")
		}
		return encoded
	}
	if parsed == nil {
		return []byte("null")
	}
	red := redactReflectValue(reflect.ValueOf(parsed), redactor, 0, map[redactionVisit]bool{})
	if !red.IsValid() {
		return []byte("null")
	}
	encoded, err := json.Marshal(red.Interface())
	if err != nil {
		return []byte("null")
	}
	return encoded
}

func parseSingleJSONValue(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return value, true
}

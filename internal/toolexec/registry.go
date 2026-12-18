package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"rtresearch/internal/intel"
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
type CollectedFile struct {
	Path string
	Data []byte
}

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

func parseToolOutput(parserName string, stdout []byte, maxBytes int, redactor intel.Redactor) (string, bool) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	input := stdout
	if redactor != nil {
		input = []byte(intel.RedactSecrets(string(input), nil))
		input = redactor.RedactBytes(input)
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
	out = intel.RedactSecrets(out, nil)
	if redactor != nil {
		out = redactor.RedactString(out)
	}
	if len(out) > maxBytes {
		if json.Valid([]byte(out)) {
			out = boundedPartialJSON(parserName, out, maxBytes)
		} else {
			out = truncateUTF8Bytes(out, maxBytes)
		}
	}
	return out, true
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
			return fmt.Errorf("toolexec: collected file %q oversize: %d bytes exceeds limit %d", f.Path, len(f.Data), maxCollectedFileBytes)
		}
		total += len(f.Data)
		if total > maxCollectedTotal {
			return fmt.Errorf("toolexec: collected files oversize: total %d bytes exceeds limit %d", total, maxCollectedTotal)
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

func redactResultValue(v any, redactor intel.Redactor) any {
	switch x := v.(type) {
	case string:
		out := intel.RedactSecrets(x, nil)
		if redactor != nil {
			out = redactor.RedactString(out)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = redactResultValue(val, redactor)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = redactResultValue(val, redactor)
		}
		return out
	default:
		return v
	}
}

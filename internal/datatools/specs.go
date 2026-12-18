package datatools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/intel"
	"rtresearch/internal/toolcatalog"
)

const (
	// ToolName is the registered internal tool name.
	ToolName = "payload_lookup"
	// PayloadIndexDatasetID is the curated dataset read lazily by the service.
	PayloadIndexDatasetID = "payloads-index"
	// DefaultLimit is the default maximum number of lookup results.
	DefaultLimit = 5
	// MinLimit and MaxLimit bound the lookup result limit.
	MinLimit = 1
	MaxLimit = 10
	// MaxQueryRunes bounds the payload_lookup query length.
	MaxQueryRunes = 256
	// MaxSnippetBytes bounds each returned snippet (well under the 4 KiB cap).
	MaxSnippetBytes = 2048
	maxTitleRunes   = 256
)

// PayloadLookupArgs is the validated input to payload_lookup.
type PayloadLookupArgs struct {
	Query    string `json:"query"`
	Category string `json:"category,omitempty"`
	Limit    int    `json:"limit"`
}

var payloadLookupSchema = json.RawMessage(`{
  "type":"object",
  "additionalProperties":false,
  "properties":{
    "query":{"type":"string","minLength":1,"maxLength":256,"description":"Case-insensitive search over curated payload titles, headings and snippets."},
    "category":{"type":"string","enum":["xss","sqli","ssrf","command-injection","file-inclusion","directory-traversal","ssti","graphql-api"],"description":"Optional payload category filter."},
    "limit":{"type":"integer","minimum":1,"maximum":10,"default":5,"description":"Maximum number of results to return."}
  },
  "required":["query"]
}`)

// PayloadLookupSchema returns a copy of the strict payload_lookup schema.
func PayloadLookupSchema() json.RawMessage {
	return append(json.RawMessage(nil), payloadLookupSchema...)
}

// PayloadLookupRoles returns the agent roles allowed to call payload_lookup.
func PayloadLookupRoles() []string {
	return []string{"recon", "analyst", "exploit", "verifier"}
}

func truncateUTF8Runes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func truncateUTF8Bytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

func validateQuery(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("query must be valid UTF-8")
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) {
			return "", errors.New("query must not contain control characters")
		}
	}
	if utf8.RuneCountInString(raw) > MaxQueryRunes {
		return "", fmt.Errorf("query exceeds %d characters", MaxQueryRunes)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("query must be non-empty")
	}
	return trimmed, nil
}

func normalizePayloadLookupArgs(args PayloadLookupArgs) (PayloadLookupArgs, error) {
	query, err := validateQuery(args.Query)
	if err != nil {
		return PayloadLookupArgs{}, err
	}
	out := PayloadLookupArgs{Query: query}
	if args.Category != "" {
		if args.Category != strings.TrimSpace(args.Category) || !toolcatalog.ValidDataCategory(args.Category) {
			return PayloadLookupArgs{}, fmt.Errorf("unknown payload category %q", args.Category)
		}
		out.Category = args.Category
	}
	limit := args.Limit
	if limit == 0 {
		limit = DefaultLimit
	}
	if limit < MinLimit || limit > MaxLimit {
		return PayloadLookupArgs{}, fmt.Errorf("limit must be between %d and %d", MinLimit, MaxLimit)
	}
	out.Limit = limit
	return out, nil
}

func marshalCanonicalJSON(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// ValidatePayloadLookupArgs strictly validates raw payload_lookup arguments
// and returns the parsed args plus canonical JSON (defaults applied).
func ValidatePayloadLookupArgs(raw json.RawMessage) (PayloadLookupArgs, json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return PayloadLookupArgs{}, nil, errors.New("payload_lookup args are required")
	}
	type rawArgs struct {
		Query    *string `json:"query"`
		Category *string `json:"category"`
		Limit    *int    `json:"limit"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var in rawArgs
	if err := dec.Decode(&in); err != nil {
		return PayloadLookupArgs{}, nil, fmt.Errorf("invalid payload_lookup args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected trailing JSON value")
		}
		return PayloadLookupArgs{}, nil, fmt.Errorf("invalid payload_lookup args: %w", err)
	}
	if in.Query == nil {
		return PayloadLookupArgs{}, nil, errors.New("query is required")
	}
	args := PayloadLookupArgs{Query: *in.Query}
	if in.Category != nil {
		if *in.Category == "" {
			return PayloadLookupArgs{}, nil, errors.New("category must be a valid payload category")
		}
		args.Category = *in.Category
	}
	if in.Limit != nil {
		if *in.Limit < MinLimit || *in.Limit > MaxLimit {
			return PayloadLookupArgs{}, nil, fmt.Errorf("limit must be between %d and %d", MinLimit, MaxLimit)
		}
		args.Limit = *in.Limit
	}
	normalized, err := normalizePayloadLookupArgs(args)
	if err != nil {
		return PayloadLookupArgs{}, nil, err
	}
	canonical, err := marshalCanonicalJSON(normalized)
	if err != nil {
		return PayloadLookupArgs{}, nil, err
	}
	return normalized, canonical, nil
}

// ParseCanonicalPayloadLookupArgs decodes canonical validated args (used by
// the engine registry Execute path).
func ParseCanonicalPayloadLookupArgs(raw json.RawMessage) (PayloadLookupArgs, error) {
	args, _, err := ValidatePayloadLookupArgs(raw)
	return args, err
}

// SanitizeArgs redacts secrets from the canonical query argument and returns
// canonical JSON that still satisfies the strict schema.
func SanitizeArgs(canonical json.RawMessage, redactor intel.Redactor) (json.RawMessage, error) {
	args, _, err := ValidatePayloadLookupArgs(canonical)
	if err != nil {
		return nil, err
	}
	query := intel.RedactSecrets(args.Query, nil)
	if redactor != nil {
		query = redactor.RedactString(query)
	}
	query = truncateUTF8Runes(strings.TrimSpace(query), MaxQueryRunes)
	args.Query = query
	normalized, err := normalizePayloadLookupArgs(args)
	if err != nil {
		return nil, err
	}
	return marshalCanonicalJSON(normalized)
}

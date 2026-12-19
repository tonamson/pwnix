// Package kbtools defines the built-in local Knowledge Base internal tools:
// their LLM tool specs, strict JSON input schemas, risk/role metadata,
// argument validation/sanitization and production execution.
//
// KB tools run inside the control plane (rtw), never touch the network or the
// sandbox, and never execute PoC code. The engine validates args, checks the
// role allowlist and evaluates policy before dispatching here.
package kbtools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"rtresearch/internal/agents"
	"rtresearch/internal/intel"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
)

const (
	// MaxOutputBytes is the default cap for KB tool output (64 KiB).
	MaxOutputBytes = 64 * 1024
	// DefaultTimeoutMaxS is the nominal per-call timeout advertised in metadata.
	DefaultTimeoutMaxS = 30
	// ClassKB mirrors policy.ClassKB.
	ClassKB = string(policy.ClassKB)
	// PackKB is the tool pack name for local KB tools.
	PackKB = policy.PackCVEKnowledgeBase
	// NetworkModeLocal marks tools that do not touch the network/sandbox.
	NetworkModeLocal = "local"
)

// Built-in KB tool names.
const (
	ToolKBSearch     = "kb_search"
	ToolKBGet        = "kb_get"
	ToolKBPOCGet     = "kb_poc_get"
	ToolKBTechLookup = "kb_tech_lookup"
	ToolKBRecent     = "kb_recent"
	ToolKBRelated    = "kb_related"
)

// Spec is the static metadata and strict schema for one KB tool.
type Spec struct {
	Name         string
	Description  string
	Pack         string
	Class        string
	Risk         string
	NetworkMode  string
	AllowedRoles []string
	InputSchema  json.RawMessage
}

// PolicyMeta converts the spec into policy.ToolMeta. RequiresApproval stays
// false so risk_based policy auto-allows low-risk class kb tools while strict
// mode still requires approval.
func (s Spec) PolicyMeta() policy.ToolMeta {
	return policy.ToolMeta{
		Name:             s.Name,
		Risk:             s.Risk,
		Pack:             s.Pack,
		RequiresApproval: false,
		Class:            policy.ToolClass(s.Class),
		NetworkMode:      s.NetworkMode,
	}
}

// AllowsRole reports whether role is in the tool's role allowlist.
func (s Spec) AllowsRole(role string) bool {
	for _, r := range s.AllowedRoles {
		if r == role {
			return true
		}
	}
	return false
}

var (
	specsOnce sync.Once
	specs     []Spec
	specsErr  error
)

var techSchema = `{"type":"object","additionalProperties":false,"properties":{"name":{"type":"string","minLength":1,"maxLength":256},"vendor":{"type":"string","maxLength":256},"version":{"type":"string","maxLength":128}},"required":["name"]}`

var dateLikePattern = `^[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})?)?$`

func loadSpecs() ([]Spec, error) {
	specsOnce.Do(func() {
		roles := append([]string(nil), agents.KBToolRoles()...)
		raw := []struct {
			name, description string
			schema            string
		}{
			{
				name:        ToolKBSearch,
				description: "Search the local CVE Knowledge Base (FTS5 BM25 + KEV/EPSS/recency boost) with structured filters, deterministic sort and pagination, or the published U7 knowledge lake with kind=knowledge. Returns compact untrusted entries with citations/provenance, score and freshness note. Local only: no network/sandbox. KB-first before online fallback.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "query": {"type": "string", "minLength": 1, "maxLength": 500},
    "kind": {"type": "string", "enum": ["cve", "knowledge"], "default": "cve"},
    "filters": {
      "type": "object",
      "additionalProperties": false,
      "minProperties": 1,
      "properties": {
        "cve_id": {"type": "string", "minLength": 1, "maxLength": 32},
        "product": {"type": "string", "minLength": 1, "maxLength": 256},
        "vendor": {"type": "string", "minLength": 1, "maxLength": 256},
        "cpe": {"type": "string", "minLength": 1, "maxLength": 512},
        "cvss_min": {"type": "number", "minimum": 0, "maximum": 10},
        "epss_min": {"type": "number", "minimum": 0, "maximum": 1},
        "kev": {"type": "boolean"},
        "has_poc": {"type": "boolean"},
        "has_writeup": {"type": "boolean"},
        "vuln_class": {"type": "string", "minLength": 1, "maxLength": 128},
        "since_days": {"type": "integer", "minimum": 1, "maximum": 3650},
        "until": {"type": "string", "minLength": 10, "maxLength": 64, "pattern": "` + dateLikePattern + `"}
      }
    },
    "sort": {"type": "string", "enum": ["relevance", "recent", "cvss"]},
    "limit": {"type": "integer", "minimum": 1, "maximum": 20},
    "offset": {"type": "integer", "minimum": 0, "maximum": 10000}
  },
  "anyOf": [
    {"required": ["query"]},
    {"required": ["filters"]}
  ]
}`,
			},
			{
				name:        ToolKBGet,
				description: "Get the full local KB entry for one CVE ID: summary/description, CVSS/KEV/EPSS, affected products/versions/CPE, prerequisites, exploitation summary, writeup summaries, PoC metadata (no code), tags, confidence, citations/provenance, status and freshness note. Local only: no network/sandbox.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cve_id": {"type": "string", "minLength": 1, "maxLength": 32, "pattern": "(?i)^CVE-[0-9]{4}-[0-9]{4,}$"}
  },
  "required": ["cve_id"]
}`,
			},
			{
				name:        ToolKBPOCGet,
				description: "Load one PoC's text-only code from the local KB on demand, sanitized and size-capped, marked untrusted. Returns metadata (language, license, repo/file URLs, SHA256, artifact ID) and sanitized code text. Never executes code; running a PoC requires poc_runner with approval/hash. Local only: no network/sandbox.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "poc_id": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9._:-]+$"}
  },
  "required": ["poc_id"]
}`,
			},
			{
				name:        ToolKBTechLookup,
				description: "Match observed technologies (name, optional vendor/version) against local KB products/version ranges/wildcards/CPE entries. Returns candidate CVEs with confidence (high|medium|low), match reason, matched product, freshness note and online-fallback recommendation. Candidates are not verified findings. Local only: no network/sandbox.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "technologies": {
      "type": "array",
      "minItems": 1,
      "maxItems": 20,
      "items": ` + techSchema + `
    }
  },
  "required": ["technologies"]
}`,
			},
			{
				name:        ToolKBRecent,
				description: "List recently updated local KB entries (default status ready, ordered updated_at desc) with optional filters since_days, severity, product, vendor, has_poc, has_writeup and limit. Compact untrusted output with citations and freshness note. Local only: no network/sandbox.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "since_days": {"type": "integer", "minimum": 1, "maximum": 3650},
    "severity": {"type": "string", "minLength": 1, "maxLength": 16, "pattern": "(?i)^(low|medium|moderate|high|critical)$"},
    "product": {"type": "string", "minLength": 1, "maxLength": 256},
    "vendor": {"type": "string", "minLength": 1, "maxLength": 256},
    "has_poc": {"type": "boolean"},
    "has_writeup": {"type": "boolean"},
    "limit": {"type": "integer", "minimum": 1, "maximum": 20}
  }
}`,
			},
			{
				name:        ToolKBRelated,
				description: "Find local KB entries related to a CVE by shared affected vendor/product, vuln_class or tags (excludes the entry itself; deterministic; default limit 5, max 20). Returns compact untrusted entries with relation reasons and citations. Local only: no network/sandbox.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cve_id": {"type": "string", "minLength": 1, "maxLength": 32, "pattern": "(?i)^CVE-[0-9]{4}-[0-9]{4,}$"},
    "limit": {"type": "integer", "minimum": 1, "maximum": 20}
  },
  "required": ["cve_id"]
}`,
			},
		}
		out := make([]Spec, 0, len(raw))
		for _, r := range raw {
			spec := Spec{
				Name:         r.name,
				Description:  r.description,
				Pack:         PackKB,
				Class:        ClassKB,
				Risk:         "low",
				NetworkMode:  NetworkModeLocal,
				AllowedRoles: append([]string(nil), roles...),
				InputSchema:  json.RawMessage(r.schema),
			}
			if _, err := compileSpecSchema(spec); err != nil {
				specsErr = fmt.Errorf("kbtools: schema for %s: %w", spec.Name, err)
				return
			}
			out = append(out, spec)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		specs = out
	})
	if specsErr != nil {
		return nil, specsErr
	}
	out := make([]Spec, len(specs))
	for i, s := range specs {
		out[i] = cloneSpec(s)
	}
	return out, nil
}

func cloneSpec(s Spec) Spec {
	s.AllowedRoles = append([]string(nil), s.AllowedRoles...)
	if s.InputSchema != nil {
		s.InputSchema = append(json.RawMessage(nil), s.InputSchema...)
	}
	return s
}

// List returns copies of all KB tool specs sorted by name.
func List() []Spec {
	out, err := loadSpecs()
	if err != nil {
		return nil
	}
	return out
}

// Get returns a copy of the named KB tool spec.
func Get(name string) (Spec, bool) {
	all, err := loadSpecs()
	if err != nil {
		return Spec{}, false
	}
	for _, s := range all {
		if s.Name == name {
			return cloneSpec(s), true
		}
	}
	return Spec{}, false
}

// IsTool reports whether name is one of the built-in local KB tools.
func IsTool(name string) bool {
	_, ok := Get(name)
	return ok
}

// IsKBTool is an alias for IsTool.
func IsKBTool(name string) bool { return IsTool(name) }

// ToolSpecsForRole returns LLM tool specs for every KB tool allowed for role,
// sorted by tool name.
func ToolSpecsForRole(role string) []providers.ToolSpec {
	all, err := loadSpecs()
	if err != nil {
		return nil
	}
	out := make([]providers.ToolSpec, 0, len(all))
	for _, s := range all {
		if !s.AllowsRole(role) {
			continue
		}
		var schema json.RawMessage
		if len(s.InputSchema) > 0 {
			schema = append(json.RawMessage(nil), s.InputSchema...)
		}
		out = append(out, providers.ToolSpec{
			Name:        s.Name,
			Description: s.Description,
			InputSchema: schema,
		})
	}
	return out
}

var (
	schemaMu    sync.Mutex
	schemaCache = map[string]*jsonschema.Schema{}
)

func compileSpecSchema(spec Spec) (*jsonschema.Schema, error) {
	trimmed := bytes.TrimSpace(spec.InputSchema)
	if len(trimmed) == 0 {
		return nil, errors.New("input_schema is required")
	}
	value, err := decodeJSONValue(trimmed)
	if err != nil {
		return nil, fmt.Errorf("input_schema: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("input_schema top-level type must be object")
	}
	if typ, _ := obj["type"].(string); typ != "object" {
		return nil, fmt.Errorf("input_schema top-level type must be object; got %q", typ)
	}
	if ap, ok := obj["additionalProperties"].(bool); !ok || ap {
		return nil, errors.New("input_schema top-level additionalProperties must be false")
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat = true
	if err := compiler.AddResource(spec.Name+".schema.json", bytes.NewReader(spec.InputSchema)); err != nil {
		return nil, fmt.Errorf("input_schema does not compile: %w", err)
	}
	schema, err := compiler.Compile(spec.Name + ".schema.json")
	if err != nil {
		return nil, fmt.Errorf("input_schema does not compile: %w", err)
	}
	return schema, nil
}

func compiledSchema(name string) (*jsonschema.Schema, error) {
	spec, ok := Get(name)
	if !ok {
		return nil, fmt.Errorf("unknown kb tool %q", name)
	}
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if schema, ok := schemaCache[name]; ok {
		return schema, nil
	}
	schema, err := compileSpecSchema(spec)
	if err != nil {
		return nil, err
	}
	schemaCache[name] = schema
	return schema, nil
}

func decodeJSONValue(raw []byte) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON value")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return nil, fmt.Errorf("must be a single JSON value: %w", err)
	}
	return value, nil
}

// ValidateArgs strictly validates raw args against the tool's JSON schema and
// returns canonical compact JSON. Unknown fields, missing required fields,
// wrong types, trailing content and non-object args are rejected.
func ValidateArgs(name string, raw json.RawMessage) (json.RawMessage, error) {
	schema, err := compiledSchema(name)
	if err != nil {
		return nil, err
	}
	value, err := decodeJSONValue(raw)
	if err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, errors.New("args must be a JSON object")
	}
	if err := schema.Validate(value); err != nil {
		return nil, fmt.Errorf("args schema validation failed: %w", err)
	}
	if name == ToolKBSearch {
		if err := validateKBSearchKind(value); err != nil {
			return nil, err
		}
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode args: %w", err)
	}
	return json.RawMessage(canonical), nil
}

// validateKBSearchKind enforces kind=knowledge argument constraints before the
// KB service guard: query is required and CVE-only filters/sort/offset are
// rejected.
func validateKBSearchKind(value any) error {
	obj, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	kind, _ := obj["kind"].(string)
	if strings.ToLower(strings.TrimSpace(kind)) != "knowledge" {
		return nil
	}
	query, _ := obj["query"].(string)
	if strings.TrimSpace(query) == "" {
		return errors.New("query is required with kind=knowledge")
	}
	if _, ok := obj["filters"]; ok {
		return errors.New("filters are not supported with kind=knowledge")
	}
	if sortValue, ok := obj["sort"].(string); ok && strings.TrimSpace(sortValue) != "" {
		return errors.New("sort is not supported with kind=knowledge")
	}
	if offsetValue, ok := obj["offset"]; ok {
		if n, ok := offsetValue.(json.Number); ok {
			if i, err := n.Int64(); err == nil && i != 0 {
				return errors.New("offset is not supported with kind=knowledge")
			}
		}
	}
	return nil
}

func decodeStrict(raw json.RawMessage, out any) error {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return fmt.Errorf("args: %w", err)
	}
	return nil
}

// RedactText applies built-in secret redaction to text.
func RedactText(text string) string {
	return intel.RedactSecrets(text, nil)
}

func redactString(text string, redactor intel.Redactor, extraSecrets []string) string {
	out := intel.RedactSecrets(text, extraSecrets)
	if redactor != nil {
		out = redactor.RedactString(out)
	}
	return out
}

func sanitizeControlChars(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeArgsForExecution returns canonical sanitized args for a KB tool.
// KB tools have no network/scope surface; all string values are control-
// character sanitized and secret redacted. Deterministic and idempotent.
func SanitizeArgsForExecution(toolName string, canonicalArgs json.RawMessage, redactor intel.Redactor) (json.RawMessage, error) {
	if !IsTool(toolName) {
		return nil, fmt.Errorf("unknown kb tool %q", toolName)
	}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(canonicalArgs)))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("args must be a single JSON value")
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("args must be a JSON object")
	}
	out := sanitizeValue(obj, redactor).(map[string]any)
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode args: %w", err)
	}
	return json.RawMessage(b), nil
}

func sanitizeValue(v any, redactor intel.Redactor) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = sanitizeValue(val, redactor)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = sanitizeValue(val, redactor)
		}
		return out
	case string:
		return redactString(sanitizeControlChars(x), redactor, nil)
	default:
		return v
	}
}

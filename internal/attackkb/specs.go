// Package attackkb defines the read-only knowledge attack corpus tools
// (knowledge_attack_search / knowledge_attack_get): their LLM tool specs,
// strict JSON schemas, role visibility, argument validation/sanitization and
// production execution over the local CVE distill corpus.
//
// The tools run inside the control plane, never touch the network or sandbox,
// never execute probes or PoC code and never mutate the corpus. Output is
// compact, redacted, size-capped and marked untrusted.
package attackkb

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	// MaxOutputBytes is the cap for attack corpus tool output (64 KiB).
	MaxOutputBytes = 64 * 1024
	// MaxItems bounds knowledge_attack_search results.
	MaxItems = 20
	// DefaultLimit is the search default when limit is omitted.
	DefaultLimit = 10
	// MaxOffset bounds search pagination.
	MaxOffset = 10000
	// SchemaVersion identifies the compact output contract.
	SchemaVersion = "knowledge_attack_v1"
	// ClassKB mirrors policy.ClassKB.
	ClassKB = string(policy.ClassKB)
	// PackKB is the attack corpus tool pack.
	PackKB = policy.PackCVEKnowledgeBase
	// NetworkModeLocal marks tools that do not touch the network/sandbox.
	NetworkModeLocal = "local"
)

// Built-in attack corpus tool names.
const (
	ToolKnowledgeAttackSearch = "knowledge_attack_search"
	ToolKnowledgeAttackGet    = "knowledge_attack_get"
)

// AttackToolRoles returns the roles allowed to read the attack corpus. It is
// exactly the role set documented by the D1 spec: supervisor/planner plus every
// worker role that can act on a hypothesis. Reporter/curator are excluded.
func AttackToolRoles() []string {
	return []string{
		agents.RoleSupervisor,
		agents.RolePlanner,
		agents.RoleRecon,
		agents.RoleAnalyst,
		agents.RoleExploit,
		agents.RoleVerifier,
	}
}

// Spec is the static metadata and strict schema for one attack corpus tool.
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

// PolicyMeta converts the spec into policy.ToolMeta. Approval is never
// required: the tool is read-only local knowledge retrieval.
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

const searchSchema = `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "query": {"type": "string", "minLength": 1, "maxLength": 512},
    "target_context": {"type": "string", "minLength": 1, "maxLength": 2000},
    "stack": {"type": "array", "minItems": 1, "maxItems": 10, "items": {"type": "string", "minLength": 1, "maxLength": 128}},
    "vuln_class": {"type": "string", "minLength": 1, "maxLength": 128},
    "cwe": {"type": "string", "pattern": "^CWE-[0-9]{1,5}$"},
    "cve_id": {"type": "string", "pattern": "(?i)^CVE-[0-9]{4}-[0-9]{4,}$"},
    "tool": {"type": "string", "minLength": 1, "maxLength": 64},
    "tactic": {"type": "string", "minLength": 1, "maxLength": 64},
    "limit": {"type": "integer", "minimum": 1, "maximum": 20}
  },
  "anyOf": [
    {"required": ["query"]},
    {"required": ["target_context"]},
    {"required": ["stack"]},
    {"required": ["vuln_class"]},
    {"required": ["cwe"]},
    {"required": ["cve_id"]},
    {"required": ["tool"]},
    {"required": ["tactic"]}
  ]
}`

const getSchema = `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^(idea|kdoc)_[A-Za-z0-9-]{8,64}$"},
    "include_doc": {"type": "boolean"}
  },
  "required": ["id"]
}`

func loadSpecs() ([]Spec, error) {
	specsOnce.Do(func() {
		roles := AttackToolRoles()
		raw := []struct {
			name, description string
			schema            string
		}{
			{
				name:        ToolKnowledgeAttackSearch,
				description: "Search the local CVE attack corpus (derived/verified distill documents and transferable attack ideas) by free text plus exact CVE/CWE/tool/tactic/vuln-class filters. Returns compact, ranked, untrusted hypotheses with applicability, confidence, citations and provenance. Reference data only: no sandbox, network, execution or mutation; verify before acting.",
				schema:      searchSchema,
			},
			{
				name:        ToolKnowledgeAttackGet,
				description: "Get one attack idea (idea_*) or full CVE distill document (kdoc_*) from the local corpus, with optional owning document for an idea. Recomputes content hashes and fails closed on integrity mismatch; unknown or non-ready entries return not_found. Read-only, local only, no sandbox/network/execution.",
				schema:      getSchema,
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
				specsErr = fmt.Errorf("attackkb: schema for %s: %w", spec.Name, err)
				return
			}
			out = append(out, spec)
		}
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

// List returns copies of all attack corpus tool specs sorted by name.
func List() []Spec {
	out, err := loadSpecs()
	if err != nil {
		return nil
	}
	return out
}

// Get returns a copy of the named attack corpus tool spec.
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

// IsTool reports whether name is one of the attack corpus tools.
func IsTool(name string) bool {
	_, ok := Get(name)
	return ok
}

// ToolSpecsForRole returns LLM tool specs for every attack corpus tool allowed
// for role, sorted by tool name.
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
		return nil, fmt.Errorf("unknown attack corpus tool %q", name)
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
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode args: %w", err)
	}
	return json.RawMessage(canonical), nil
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

func redactString(text string, redactor intel.Redactor) string {
	out := intel.RedactSecrets(text, nil)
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

// SanitizeArgsForExecution returns canonical sanitized args for an attack
// corpus tool. There is no network/scope surface; all string values are
// control-character sanitized and secret redacted. Deterministic and idempotent.
func SanitizeArgsForExecution(toolName string, canonicalArgs json.RawMessage, redactor intel.Redactor) (json.RawMessage, error) {
	if !IsTool(toolName) {
		return nil, fmt.Errorf("unknown attack corpus tool %q", toolName)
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
		return redactString(sanitizeControlChars(x), redactor)
	default:
		return v
	}
}

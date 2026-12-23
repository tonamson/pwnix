// Package researchtools implements the local read-only source_* internal
// tools. They run inside the control plane, never touch the network/sandbox,
// enforce engagement scope and role allowlists, redact secrets and return
// bounded JSON envelopes marked trust:"untrusted".
package researchtools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/research"
	"pwnix/internal/vault"
)

const (
	// MaxOutputBytes is the default cap for research tool output (64 KiB).
	MaxOutputBytes = 64 * 1024
	// PackResearch is the tool pack name for local research tools.
	PackResearch = "research"
	// ClassInternal matches policy.ClassInternal.
	ClassInternal = string(policy.ClassInternal)
	// NetworkModeLocal marks tools that never touch network/sandbox.
	NetworkModeLocal = "local"
	// ActionClassSourceQuery is the local source query action class.
	ActionClassSourceQuery = "source_query"
	// ApprovalClassRecon is the low-risk local approval class.
	ApprovalClassRecon = "recon"
)

// Built-in source tool names.
const (
	ToolSourceSearch       = "source_search"
	ToolSourceRead         = "source_read"
	ToolSourceSymbol       = "source_symbol"
	ToolSourceCallgraph    = "source_callgraph"
	ToolSourceRoutes       = "source_routes"
	ToolSourceSBOM         = "source_sbom"
	ToolSourceSecretScan   = "source_secret_scan"
	ToolSourceDiff         = "source_diff"
	ToolSourcePatchVariant = "source_patch_variant"
)

var patchToolCVEIDRE = regexp.MustCompile(`(?i)^CVE-[0-9]{4}-[0-9]{4,}$`)

// Research worker roles allowed to call the read-only source tools.
const (
	RoleCodeAnalyst    = "code_analyst"
	RoleVulnResearcher = "vuln_researcher"
	RoleExploitDev     = "exploit_dev"
	RoleSupervisor     = "supervisor"
	RolePlanner        = "planner"
	RoleReporter       = "reporter"
	RoleCurator        = "curator"
	RolePOCVerifier    = "poc_verifier"
)

// Err* sentinels for fail-closed tool dispatch and argument errors.
var (
	// ErrScopeDenied aliases research.ErrScopeDenied so errors.Is works from
	// either package.
	ErrScopeDenied = research.ErrScopeDenied
	ErrRoleDenied  = errors.New("researchtools: role denied")
	ErrUnknownTool = errors.New("researchtools: unknown tool")
)

// Spec is the static metadata and strict JSON schema for one source tool.
type Spec struct {
	Name             string
	Description      string
	Pack             string
	Class            string
	Risk             string
	NetworkMode      string
	ActionClass      string
	ApprovalClass    string
	LabProfile       string
	AllowedRoles     []string
	InputSchema      json.RawMessage
	RequiresApproval bool
}

// PolicyMeta converts the spec into policy.ToolMeta for later Task 11 engine
// registration.
func (s Spec) PolicyMeta() policy.ToolMeta {
	return policy.ToolMeta{
		Name:             s.Name,
		Risk:             s.Risk,
		Pack:             s.Pack,
		RequiresApproval: s.RequiresApproval,
		Class:            policy.ToolClass(s.Class),
		NetworkMode:      s.NetworkMode,
		ApprovalClass:    s.ApprovalClass,
		ActionKey:        s.ActionClass,
		LabProfile:       s.LabProfile,
	}
}

// AllowsRole reports whether role is in the spec's allowlist.
func (s Spec) AllowsRole(role string) bool {
	for _, r := range s.AllowedRoles {
		if r == role {
			return true
		}
	}
	return false
}

// SourceToolRoles returns a copy of the source tool role allowlist.
func SourceToolRoles() []string {
	return []string{RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev}
}

var (
	specsOnce sync.Once
	specs     []Spec
	specsErr  error
)

const assetIDSchema = `{"type":"string","minLength":1,"maxLength":128}`

func loadSpecs() ([]Spec, error) {
	specsOnce.Do(func() {
		roles := SourceToolRoles()
		raw := []struct {
			name, description string
			schema            string
		}{
			{
				name:        ToolSourceSearch,
				description: "Full-text search sanitized indexed source files for one engagement-scoped source asset. Returns bounded plain-text snippets (<=240 chars) and heuristic relevance. Local read-only; never fetches network or runs code.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["asset_id", "query"],
  "properties": {
    "asset_id": ` + assetIDSchema + `,
    "query": {"type": "string", "minLength": 1, "maxLength": 256},
    "limit": {"type": "integer", "minimum": 1, "maximum": 20}
  }
}`,
			},
			{
				name:        ToolSourceRead,
				description: "Read one indexed source file by relative path from its sanitized artifact (bounded plain text, secrets already redacted, traversal rejected). Local read-only; never runs code.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["asset_id", "path"],
  "properties": {
    "asset_id": ` + assetIDSchema + `,
    "path": {"type": "string", "minLength": 1, "maxLength": 512}
  }
}`,
			},
			{
				name:        ToolSourceSymbol,
				description: "Find symbol definitions (functions, classes, methods, globals, imports) by name in an indexed source asset. Returns file:line/column, kind, language and bounded signature text. Local read-only.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["asset_id", "name"],
  "properties": {
    "asset_id": ` + assetIDSchema + `,
    "name": {"type": "string", "minLength": 1, "maxLength": 256}
  }
}`,
			},
			{
				name:        ToolSourceCallgraph,
				description: "Inspect the heuristic outgoing call graph around a symbol (depth 1..2, at most 100 nodes). Edges are lexical heuristic, not proof of reachability. Local read-only.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["asset_id", "symbol"],
  "properties": {
    "asset_id": ` + assetIDSchema + `,
    "symbol": {"type": "string", "minLength": 1, "maxLength": 256},
    "depth": {"type": "integer", "minimum": 1, "maximum": 2}
  }
}`,
			},
			{
				name:        ToolSourceRoutes,
				description: "List heuristic HTTP route declarations extracted from an indexed source asset (method, path, handler, line, auth_required heuristic). Local read-only.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["asset_id"],
  "properties": {
    "asset_id": ` + assetIDSchema + `
  }
}`,
			},
			{
				name:        ToolSourceSBOM,
				description: "List normalized dependencies (ecosystem, name, version, explicit license, direct flag) parsed from manifests and lockfiles in an indexed source asset. Advisory refs are empty. Local read-only.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["asset_id"],
  "properties": {
    "asset_id": ` + assetIDSchema + `
  }
}`,
			},
			{
				name:        ToolSourceSecretScan,
				description: "Return masked secret findings for an indexed source asset (type, path, line, snippet hash, masked preview <=6 visible chars). Never returns raw secrets. Local read-only.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["asset_id"],
  "properties": {
    "asset_id": ` + assetIDSchema + `
  }
}`,
			},
			{
				name:        ToolSourceDiff,
				description: "Return a deterministic, bounded, secret-redacted unified diff for one relative path between two engagement-scoped indexed source assets. Missing file on one side is treated as added/deleted. Local read-only; never fetches network or runs code.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "required": ["from_source_id", "to_source_id", "path"],
  "properties": {
    "from_source_id": ` + assetIDSchema + `,
    "to_source_id": ` + assetIDSchema + `,
    "path": {"type": "string", "minLength": 1, "maxLength": 512}
  }
}`,
			},
			{
				name:        ToolSourcePatchVariant,
				description: "Search engagement-scoped indexed sources for unpatched variants of one imported KB patch (exactly one of patch_id or cve_id; up to 20 explicit source_asset_ids). Returns grounded file:line candidate hits only. Local read-only; never fetches network or auto-verifies.",
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "anyOf": [
    {"required": ["patch_id"]},
    {"required": ["cve_id"]}
  ],
  "properties": {
    "patch_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "cve_id": {"type": "string", "minLength": 1, "maxLength": 32},
    "source_asset_ids": {
      "type": "array",
      "maxItems": 20,
      "uniqueItems": true,
      "items": {"type": "string", "minLength": 1, "maxLength": 128}
    }
  }
}`,
			},
		}
		out := make([]Spec, 0, len(raw))
		for _, r := range raw {
			spec := Spec{
				Name:             r.name,
				Description:      r.description,
				Pack:             PackResearch,
				Class:            ClassInternal,
				Risk:             "low",
				NetworkMode:      NetworkModeLocal,
				ActionClass:      ActionClassSourceQuery,
				ApprovalClass:    ApprovalClassRecon,
				LabProfile:       "",
				AllowedRoles:     append([]string(nil), roles...),
				InputSchema:      json.RawMessage(r.schema),
				RequiresApproval: false,
			}
			if _, err := compileSpecSchema(spec); err != nil {
				specsErr = fmt.Errorf("researchtools: schema for %s: %w", spec.Name, err)
				return
			}
			out = append(out, spec)
		}
		for _, spec := range builtinRoleSpecs() {
			if _, err := compileSpecSchema(spec); err != nil {
				specsErr = fmt.Errorf("researchtools: schema for %s: %w", spec.Name, err)
				return
			}
			out = append(out, spec)
		}
		for _, spec := range additionalSpecs() {
			if _, err := compileSpecSchema(spec); err != nil {
				specsErr = fmt.Errorf("researchtools: schema for %s: %w", spec.Name, err)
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

// AllSpecs returns copies of all source tool specs sorted by name.
func AllSpecs() []Spec {
	out, err := loadSpecs()
	if err != nil {
		return nil
	}
	return out
}

// Get returns a copy of the named source tool spec.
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

// IsTool reports whether name is a built-in source tool.
func IsTool(name string) bool {
	_, ok := Get(name)
	return ok
}

// ToolSpecsForRole returns LLM provider tool specs allowed for role, sorted by
// tool name.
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
		return nil, fmt.Errorf("%w: %q", ErrUnknownTool, name)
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

func hasControlOrInvalidUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateArgStrings(name string, obj map[string]any) error {
	requiredNonEmpty := map[string][]string{
		ToolSourceSearch:       {"asset_id", "query"},
		ToolSourceRead:         {"asset_id", "path"},
		ToolSourceSymbol:       {"asset_id", "name"},
		ToolSourceCallgraph:    {"asset_id", "symbol"},
		ToolSourceRoutes:       {"asset_id"},
		ToolSourceSBOM:         {"asset_id"},
		ToolSourceSecretScan:   {"asset_id"},
		ToolSourceDiff:         {"from_source_id", "to_source_id", "path"},
		ToolSourcePatchVariant: {},
		ToolExperimentRecord:   {"status"},
		ToolExperimentStatus:   {},
		ToolHarnessWrite:       {"name"},
		ToolVerificationRead:   {},
		ToolReportRead:         {},
		ToolCaseRead:           {},
	}[name]
	for _, field := range requiredNonEmpty {
		raw, ok := obj[field]
		if !ok {
			continue
		}
		s, ok := raw.(string)
		if !ok {
			continue
		}
		if hasControlOrInvalidUTF8(s) {
			return fmt.Errorf("args: %s must not contain control characters", field)
		}
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("args: %s must not be empty", field)
		}
	}
	if name == ToolSourceRead || name == ToolSourceDiff {
		if raw, ok := obj["path"].(string); ok {
			if err := domain.ValidateSourcePath(raw); err != nil {
				return fmt.Errorf("args: invalid path: %w", err)
			}
		}
	}
	if name == ToolSourcePatchVariant {
		patchRaw, hasPatch := obj["patch_id"]
		cveRaw, hasCVE := obj["cve_id"]
		patchID := ""
		cveID := ""
		if hasPatch {
			s, ok := patchRaw.(string)
			if !ok {
				return errors.New("args: patch_id must be a string")
			}
			if hasControlOrInvalidUTF8(s) {
				return errors.New("args: patch_id must not contain control characters")
			}
			patchID = strings.TrimSpace(s)
		}
		if hasCVE {
			s, ok := cveRaw.(string)
			if !ok {
				return errors.New("args: cve_id must be a string")
			}
			if hasControlOrInvalidUTF8(s) {
				return errors.New("args: cve_id must not contain control characters")
			}
			cveID = strings.TrimSpace(s)
		}
		if (patchID == "") == (cveID == "") {
			return errors.New("args: exactly one of patch_id or cve_id is required")
		}
		if cveID != "" && !patchToolCVEIDRE.MatchString(cveID) {
			return errors.New("args: cve_id must be a canonical CVE identifier")
		}
		if idsRaw, ok := obj["source_asset_ids"]; ok {
			ids, ok := idsRaw.([]any)
			if !ok {
				return errors.New("args: source_asset_ids must be an array of strings")
			}
			if len(ids) > 20 {
				return errors.New("args: source_asset_ids exceeds 20 items")
			}
			for _, item := range ids {
				id, ok := item.(string)
				if !ok {
					return errors.New("args: source_asset_ids must be strings")
				}
				if hasControlOrInvalidUTF8(id) || strings.TrimSpace(id) == "" {
					return errors.New("args: source_asset_ids entries must be non-empty without control characters")
				}
			}
		}
	}
	if name == ToolSourceSearch {
		if raw, ok := obj["query"].(string); ok {
			if utf8.RuneCountInString(raw) > 256 {
				return errors.New("args: query exceeds 256 characters")
			}
		}
	}
	if err := validateRoleToolArgs(name, obj); err != nil {
		return err
	}
	if err := validateAdditionalArgs(name, obj); err != nil {
		return err
	}
	return nil
}

func validateOptionalRoleString(obj map[string]any, field string, required, allowNewlines bool) error {
	raw, ok := obj[field]
	if !ok {
		if required {
			return fmt.Errorf("args: %s is required", field)
		}
		return nil
	}
	s, ok := raw.(string)
	if !ok {
		return fmt.Errorf("args: %s must be a string", field)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("args: %s must be valid UTF-8", field)
	}
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("args: %s must not be empty", field)
	}
	for _, r := range s {
		if r == 0 || r == 0x7f {
			return fmt.Errorf("args: %s contains a control character", field)
		}
		if unicode.IsControl(r) {
			if allowNewlines && (r == '\n' || r == '\r' || r == '\t') {
				continue
			}
			return fmt.Errorf("args: %s contains a control character", field)
		}
	}
	return nil
}

func validateRoleToolArgs(name string, obj map[string]any) error {
	switch name {
	case ToolExperimentRecord:
		if err := validateOptionalRoleString(obj, "engagement_id", false, false); err != nil {
			return err
		}
		if err := validateOptionalRoleString(obj, "experiment_id", false, false); err != nil {
			return err
		}
		if err := validateOptionalRoleString(obj, "hypothesis_id", false, false); err != nil {
			return err
		}
		if err := validateOptionalRoleString(obj, "status", true, false); err != nil {
			return err
		}
		if err := validateOptionalRoleString(obj, "summary", false, true); err != nil {
			return err
		}
		if idsRaw, ok := obj["evidence_ids"]; ok {
			ids, ok := idsRaw.([]any)
			if !ok {
				return errors.New("args: evidence_ids must be an array of strings")
			}
			if len(ids) > 50 {
				return errors.New("args: evidence_ids exceeds 50 items")
			}
			for _, item := range ids {
				id, ok := item.(string)
				if !ok || strings.TrimSpace(id) == "" || hasControlOrInvalidUTF8(id) || len(id) > 128 {
					return errors.New("args: evidence_ids entries must be non-empty bounded strings without control characters")
				}
			}
		}
	case ToolExperimentStatus, ToolVerificationRead, ToolReportRead, ToolCaseRead:
		if err := validateOptionalRoleString(obj, "engagement_id", false, false); err != nil {
			return err
		}
		for _, field := range []string{"experiment_id", "finding_id", "report_run_id", "case_id"} {
			if _, exists := obj[field]; exists {
				if err := validateOptionalRoleString(obj, field, false, false); err != nil {
					return err
				}
			}
		}
	case ToolHarnessWrite:
		if err := validateOptionalRoleString(obj, "engagement_id", false, false); err != nil {
			return err
		}
		if err := validateOptionalRoleString(obj, "name", true, false); err != nil {
			return err
		}
		name, _ := obj["name"].(string)
		if strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") {
			return errors.New("args: name must be a safe relative path")
		}
		if err := domain.ValidateSourcePath(name); err != nil {
			return fmt.Errorf("args: invalid name: %w", err)
		}
		if err := validateOptionalRoleString(obj, "content", true, true); err != nil {
			return err
		}
		content, _ := obj["content"].(string)
		if len(content) > MaxHarnessWriteBytes {
			return fmt.Errorf("args: content exceeds %d bytes", MaxHarnessWriteBytes)
		}
		if _, ok := obj["engine"]; ok {
			if err := validateOptionalRoleString(obj, "engine", false, false); err != nil {
				return err
			}
		}
		if _, ok := obj["language"]; ok {
			if err := validateOptionalRoleString(obj, "language", false, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateArgs strictly validates raw args against the tool's JSON schema and
// returns compact canonical JSON. Unknown fields, missing required fields,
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
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("args must be a JSON object")
	}
	if err := schema.Validate(value); err != nil {
		return nil, fmt.Errorf("args schema validation failed: %w", err)
	}
	if err := validateArgStrings(name, obj); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode args: %w", err)
	}
	return json.RawMessage(canonical), nil
}

func sanitizeArgString(s string, redactor *vault.Redactor, maxRunes int) string {
	return sanitizeArgStringMode(s, redactor, maxRunes, false)
}

func sanitizeMultilineArgString(s string, redactor *vault.Redactor, maxRunes int) string {
	return sanitizeArgStringMode(s, redactor, maxRunes, true)
}

func sanitizeArgStringMode(s string, redactor *vault.Redactor, maxRunes int, allowNewlines bool) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if allowNewlines && (r == '\n' || r == '\r' || r == '\t') {
			b.WriteRune(r)
			continue
		}
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	out = redactPreservingMarkers(out, redactor)
	if maxRunes > 0 {
		out = truncateArgRunes(out, maxRunes)
	}
	return out
}

func sanitizeArgValue(key string, val any, redactor *vault.Redactor) (any, error) {
	switch x := val.(type) {
	case string:
		if key == "content" {
			return sanitizeMultilineArgString(x, redactor, argFieldMaxRunes(key)), nil
		}
		return sanitizeArgString(x, redactor, argFieldMaxRunes(key)), nil
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			clean, err := sanitizeArgValue(key, item, redactor)
			if err != nil {
				return nil, err
			}
			out[i] = clean
		}
		return out, nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(x))
		for _, k := range keys {
			if strings.TrimSpace(k) == "" || len(k) > 256 || hasControlOrInvalidUTF8(k) {
				return nil, errors.New("args: object key is invalid")
			}
			if redactedKey := redactPreservingMarkers(k, redactor); redactedKey != k {
				return nil, errors.New("args: object key contains a secret-shaped value")
			}
			clean, err := sanitizeArgValue(k, x[k], redactor)
			if err != nil {
				return nil, err
			}
			out[k] = clean
		}
		return out, nil
	default:
		return val, nil
	}
}

func truncateArgRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func argFieldMaxRunes(key string) int {
	switch key {
	case "asset_id", "from_source_id", "to_source_id", "patch_id", "cve_id",
		"engagement_id", "experiment_id", "hypothesis_id", "finding_id", "report_run_id", "case_id", "evidence_ids",
		"source_asset_id", "harness_artifact_id", "campaign_id", "crash_id", "session_id", "poc_artifact_id":
		return 128
	case "ruleset":
		return MaxRulesetLength
	case "target_ref":
		return MaxTargetRefLength
	case "budget_json":
		return MaxBudgetJSONBytes
	case "query":
		return 256
	case "path", "name", "symbol":
		return 512
	case "summary":
		return 4096
	case "content":
		return MaxHarnessWriteBytes
	default:
		return 1024
	}
}

// SanitizeArgsForExecution returns canonical sanitized args for a source tool.
// String values are control-character sanitized, secret-redacted and bounded.
func SanitizeArgsForExecution(name string, canonical json.RawMessage, redactor *vault.Redactor) (json.RawMessage, error) {
	if !IsTool(name) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownTool, name)
	}
	value, err := decodeJSONValue(canonical)
	if err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("args must be a JSON object")
	}
	out := make(map[string]any, len(obj))
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		clean, err := sanitizeArgValue(key, obj[key], redactor)
		if err != nil {
			return nil, err
		}
		out[key] = clean
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode args: %w", err)
	}
	return json.RawMessage(encoded), nil
}

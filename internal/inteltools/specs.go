// Package inteltools defines the built-in CVE/web-research internal tools:
// their LLM tool specs, strict JSON input schemas, risk/role metadata,
// argument validation, proposal sanitization and production execution.
//
// Internal tools run inside the control plane (rtw) and never touch the
// sandbox. The engine validates args, checks the role allowlist and evaluates
// policy before dispatching here.
package inteltools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
)

const (
	// MaxOutputBytes is the default cap for internal tool output (64 KiB).
	MaxOutputBytes = 64 * 1024
	// DefaultTimeoutMaxS is the nominal per-call timeout advertised in tool metadata.
	DefaultTimeoutMaxS = 30
)

// Built-in internal tool names.
const (
	ToolTechToCVE      = "tech_to_cve"
	ToolCVESearch      = "cve_search"
	ToolCVEFresh       = "cve_fresh"
	ToolCVEEnrich      = "cve_enrich"
	ToolAdvisorySearch = "advisory_search"
	ToolWebSearch      = "web_search"
	ToolWebFetch       = "web_fetch"
)

// Tool classes matching policy.ToolClass values.
const (
	ClassIntel       = string(policy.ClassIntel)
	ClassWebResearch = string(policy.ClassWebResearch)
)

// Spec is the static metadata and strict schema for one internal tool.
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
// false: approval requirements for risk medium and strict mode are derived by
// policy.Evaluate so risk_based auto_web_research can allow web research without
// an approval while strict mode still requires one.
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

var (
	cveRoles    = []string{"recon", "analyst", "exploit", "verifier", "vuln_researcher"}
	webSearch   = []string{"analyst", "exploit", "recon", "vuln_researcher"}
	webFetch    = []string{"analyst", "recon", "exploit", "verifier", "vuln_researcher"}
	techSchema  = `{"type":"object","additionalProperties":false,"properties":{"name":{"type":"string","minLength":1,"maxLength":256},"vendor":{"type":"string","maxLength":256},"version":{"type":"string","maxLength":128}},"required":["name"]}`
	severityPat = `{"type":"string","minLength":1,"maxLength":16,"pattern":"(?i)^(low|medium|moderate|high|critical)$"}`
)

func loadSpecs() ([]Spec, error) {
	specsOnce.Do(func() {
		raw := []struct {
			name, description, class, risk string
			roles                          []string
			schema                         string
		}{
			{
				name:        ToolTechToCVE,
				description: "Map observed technologies/versions (with optional recency window) to CVE candidates using cached intel sources, including CVSS, EPSS, KEV, confidence and citations. Results are candidates, not verified findings.",
				class:       ClassIntel,
				risk:        "low",
				roles:       cveRoles,
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "technologies": {
      "type": "array",
      "minItems": 1,
      "maxItems": 20,
      "items": ` + techSchema + `
    },
    "include_recent_days": {"type": "integer", "minimum": 0, "maximum": 30},
    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
  },
  "required": ["technologies"]
}`,
			},
			{
				name:        ToolCVESearch,
				description: "Search CVE records by keyword, product, vendor, or CPE with optional minimum severity and result limit from cached intel sources. Returns normalized CVEs with citations and stale flags.",
				class:       ClassIntel,
				risk:        "low",
				roles:       cveRoles,
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "query": {"type": "string", "minLength": 1, "maxLength": 1000},
    "product": {"type": "string", "minLength": 1, "maxLength": 256},
    "vendor": {"type": "string", "minLength": 1, "maxLength": 256},
    "cpe": {"type": "string", "minLength": 1, "maxLength": 512},
    "severity_min": ` + severityPat + `,
    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
  },
  "anyOf": [
    {"required": ["query"]},
    {"required": ["product"]},
    {"required": ["vendor"]},
    {"required": ["cpe"]}
  ]
}`,
			},
			{
				name:        ToolCVEFresh,
				description: "List CVEs published or updated in a recent window (1-30 days, default 7) plus CISA KEV additions, with optional product/keyword/observed-tech matching, severity filter and match reasons.",
				class:       ClassIntel,
				risk:        "low",
				roles:       cveRoles,
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "since_days": {"type": "integer", "minimum": 1, "maximum": 30},
    "products": {
      "type": "array",
      "maxItems": 100,
      "items": {"type": "string", "minLength": 1, "maxLength": 256}
    },
    "keywords": {
      "type": "array",
      "maxItems": 100,
      "items": {"type": "string", "minLength": 1, "maxLength": 512}
    },
    "severity_min": ` + severityPat + `,
    "kev_only": {"type": "boolean"},
    "match_observed_tech": {"type": "boolean"},
    "observed_tech": {
      "type": "array",
      "maxItems": 100,
      "items": ` + techSchema + `
    },
    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
  }
}`,
			},
			{
				name:        ToolCVEEnrich,
				description: "Batch-enrich up to 100 CVE IDs with description, CVSS, CPE/products, EPSS, KEV, and public exploit/PoC references from cached intel sources.",
				class:       ClassIntel,
				risk:        "low",
				roles:       cveRoles,
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cve_ids": {
      "type": "array",
      "minItems": 1,
      "maxItems": 100,
      "items": {"type": "string", "minLength": 1, "maxLength": 32, "pattern": "(?i)^CVE-[0-9]{4}-[0-9]{4,}$"}
    }
  },
  "required": ["cve_ids"]
}`,
			},
			{
				name:        ToolAdvisorySearch,
				description: "Search OSV.dev and GitHub Advisory for ecosystem package vulnerabilities (ecosystem+package, optional version) or by keyword/CVE query. Returns normalized advisories with citations.",
				class:       ClassIntel,
				risk:        "low",
				roles:       cveRoles,
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "ecosystem": {"type": "string", "minLength": 1, "maxLength": 128},
    "package": {"type": "string", "minLength": 1, "maxLength": 256},
    "version": {"type": "string", "minLength": 1, "maxLength": 128},
    "query": {"type": "string", "minLength": 1, "maxLength": 1000},
    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
  },
  "anyOf": [
    {"required": ["ecosystem"]},
    {"required": ["package"]},
    {"required": ["query"]}
  ],
  "if": {"required": ["version"]},
  "then": {"required": ["ecosystem", "package"]}
}`,
			},
			{
				name:        ToolWebSearch,
				description: "Search the web for CVE advisories or writeups through the configured search provider. The query is sanitized to strip engagement hostnames/IPs/emails/tokens before egress; results are untrusted and include citations. Medium risk: approval required unless engagement auto_web_research is enabled.",
				class:       ClassWebResearch,
				risk:        "medium",
				roles:       webSearch,
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "query": {"type": "string", "minLength": 1, "maxLength": 1000},
    "recency_days": {"type": "integer", "minimum": 0, "maximum": 3650},
    "max_results": {"type": "integer", "minimum": 1, "maximum": 10}
  },
  "required": ["query"]
}`,
			},
			{
				name:        ToolWebFetch,
				description: "Fetch an allowlisted research URL (CVE/vendor advisory sources) through the SSRF-guarded control-plane client, extract sanitized text, store raw content as an untrusted artifact and return a citation with fetched_at and sha256. Medium risk: approval required unless engagement auto_web_research is enabled.",
				class:       ClassWebResearch,
				risk:        "medium",
				roles:       webFetch,
				schema: `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "url": {"type": "string", "minLength": 1, "maxLength": 2048, "pattern": "(?i)^https://"}
  },
  "required": ["url"]
}`,
			},
		}
		out := make([]Spec, 0, len(raw))
		for _, r := range raw {
			spec := Spec{
				Name:         r.name,
				Description:  r.description,
				Pack:         policy.PackCVEResearch,
				Class:        r.class,
				Risk:         r.risk,
				NetworkMode:  "research",
				AllowedRoles: append([]string(nil), r.roles...),
				InputSchema:  json.RawMessage(r.schema),
			}
			if _, err := compileSpecSchema(spec); err != nil {
				specsErr = fmt.Errorf("inteltools: schema for %s: %w", spec.Name, err)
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

// List returns copies of all internal tool specs sorted by name.
func List() []Spec {
	out, err := loadSpecs()
	if err != nil {
		return nil
	}
	return out
}

// Get returns a copy of the named internal tool spec.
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

// IsInternalTool reports whether name is one of the built-in internal tools.
func IsInternalTool(name string) bool {
	_, ok := Get(name)
	return ok
}

// ToolSpecsForRole returns LLM tool specs for every internal tool allowed for
// role, sorted by tool name.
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

// Compiled schema cache keyed by tool name.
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
		return nil, fmt.Errorf("unknown internal tool %q", name)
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

// decodeStrict decodes canonical validated args into out, rejecting unknown
// fields and trailing content defensively.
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

// RedactAndCap redacts secrets in output text/JSON and caps it at maxBytes
// bytes on a UTF-8 rune boundary. JSON values are redacted structurally and
// oversized JSON is replaced with a valid JSON truncated wrapper so callers
// never receive a split rune or broken JSON.
func RedactAndCap(output string, maxBytes int) string {
	return capOutput(redactOutputText(output), maxBytes)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func capOutput(out string, maxBytes int) string {
	if maxBytes <= 0 || len(out) <= maxBytes {
		return out
	}
	if json.Valid([]byte(out)) {
		const emptyWrapper = `{"truncated":true,"partial":""}`
		if len(emptyWrapper) <= maxBytes {
			best := emptyWrapper
			lo, hi := 0, maxBytes
			for lo <= hi {
				mid := (lo + hi) / 2
				partial := truncateUTF8Bytes(out, mid)
				b, err := json.Marshal(map[string]any{"truncated": true, "partial": partial})
				if err == nil && len(b) <= maxBytes {
					best = string(b)
					lo = mid + 1
				} else {
					hi = mid - 1
				}
			}
			return best
		}
		return truncateUTF8Bytes(out, maxBytes)
	}
	const marker = "...[truncated]"
	if maxBytes <= len(marker) {
		return truncateUTF8Bytes(out, maxBytes)
	}
	return truncateUTF8Bytes(out, maxBytes-len(marker)) + marker
}

func redactOutputText(output string) string {
	dec := json.NewDecoder(bytes.NewReader([]byte(output)))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err == nil {
		var redact func(any) any
		redact = func(v any) any {
			switch x := v.(type) {
			case map[string]any:
				out := make(map[string]any, len(x))
				for k, val := range x {
					out[k] = redact(val)
				}
				return out
			case []any:
				out := make([]any, len(x))
				for i, val := range x {
					out[i] = redact(val)
				}
				return out
			case string:
				return RedactText(x)
			default:
				return v
			}
		}
		if b, err := json.Marshal(redact(generic)); err == nil {
			return string(b)
		}
	}
	return RedactText(output)
}

// SanitizeArgsForExecution returns canonical sanitized args for an internal
// tool after schema validation. This is the single sanitization step whose
// output is used for invocation hashing, approval proposals, persisted
// invocation ArgsJSON, awaiting-approval node state and the executor call.
//
// web_search query strings go through intel.SanitizeQuery (stripping engagement
// hostnames/IPs/emails/credentials while preserving product/version/CVE
// tokens); web_fetch URLs must be https without userinfo and have sensitive
// query params / target identifiers / secret patterns redacted while remaining
// valid URLs for the allowlist/SSRF checks; all other string values are secret
// redacted. The function is deterministic and idempotent.
func SanitizeArgsForExecution(toolName string, canonicalArgs json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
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
	out, err := sanitizeArgsObject(toolName, obj, eng, scopeRules, redactor)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode args: %w", err)
	}
	return json.RawMessage(b), nil
}

// SanitizeArgsForProposal returns a sanitized JSON object preview of tool args
// for storage in an approval. It is idempotent with SanitizeArgsForExecution
// and falls back to {} when args cannot be sanitized.
func SanitizeArgsForProposal(toolName string, canonicalArgs json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) json.RawMessage {
	sanitized, err := SanitizeArgsForExecution(toolName, canonicalArgs, eng, scopeRules, redactor)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return sanitized
}

func sanitizeArgsObject(toolName string, obj map[string]any, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (map[string]any, error) {
	out := make(map[string]any, len(obj))
	for k, val := range obj {
		switch {
		case toolName == ToolWebSearch && k == "query":
			q, ok := val.(string)
			if !ok {
				return nil, errors.New("query must be a string")
			}
			sanitized, _, err := intel.SanitizeQuery(q, eng, scopeRules, nil)
			if err != nil {
				if errors.Is(err, intel.ErrEmptyQuery) {
					return nil, errors.New("web_search query is empty after sanitization")
				}
				return nil, fmt.Errorf("sanitize web_search query: %w", err)
			}
			sanitized = redactString(sanitized, redactor, nil)
			if strings.TrimSpace(sanitized) == "" {
				return nil, errors.New("web_search query is empty after sanitization")
			}
			out[k] = sanitized
		case toolName == ToolWebFetch && k == "url":
			rawURL, ok := val.(string)
			if !ok {
				return nil, errors.New("url must be a string")
			}
			sanitized, err := sanitizeFetchURL(rawURL, eng, scopeRules, redactor)
			if err != nil {
				return nil, err
			}
			out[k] = sanitized
		default:
			out[k] = sanitizeValue(val, redactor)
		}
	}
	return out, nil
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
		return redactString(x, redactor, nil)
	default:
		return v
	}
}

func sensitiveURLKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	for _, needle := range []string{"token", "key", "secret", "password", "passwd", "pwd", "auth", "session", "sig", "cookie", "credential"} {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	return false
}

func normalizeScopeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, "//")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	bracketed := strings.Trim(s, "[]")
	if ip := net.ParseIP(bracketed); ip != nil {
		return strings.ToLower(ip.String())
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(s, "[]"), "."))
}

func hostInEngagementScope(host string, scopeRules []domain.ScopeRule) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	for _, r := range scopeRules {
		if r.Type == domain.ScopePort || r.Type == domain.ScopeExclude {
			continue
		}
		raw := strings.TrimSpace(r.Value)
		if raw == "" {
			continue
		}
		switch r.Type {
		case domain.ScopeDomain, domain.ScopeWildcard:
			v := normalizeScopeHost(raw)
			if v != "" && (h == v || strings.HasSuffix(h, "."+v)) {
				return true
			}
		case domain.ScopeURL:
			if u, err := url.Parse(raw); err == nil {
				if v := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")); v != "" && v == h {
					return true
				}
			}
		case domain.ScopeIP:
			scopeIP := net.ParseIP(strings.Trim(raw, "[]"))
			if ip != nil && scopeIP != nil && ip.Equal(scopeIP) {
				return true
			}
		case domain.ScopeCIDR:
			if ip != nil {
				if _, cidr, err := net.ParseCIDR(strings.Trim(raw, "[]")); err == nil && cidr.Contains(ip) {
					return true
				}
			}
		}
	}
	return false
}

func sanitizeFetchURL(raw string, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return "", errors.New("invalid web_fetch url")
	}
	if strings.ToLower(u.Scheme) != "https" {
		return "", errors.New("web_fetch url must use https")
	}
	if u.User != nil {
		return "", errors.New("web_fetch url must not include userinfo")
	}
	if hostInEngagementScope(u.Hostname(), scopeRules) {
		return "", errors.New("web_fetch url host must not be in engagement scope")
	}
	u.Scheme = "https"
	u.Fragment = ""
	if u.RawQuery != "" {
		q := u.Query()
		for key, vals := range q {
			for i, val := range vals {
				qv := val
				if sensitiveURLKey(key) {
					qv = "[REDACTED]"
				} else if strings.TrimSpace(qv) != "" {
					sanitized, _, serr := intel.SanitizeQuery(qv, eng, scopeRules, nil)
					if serr == nil && strings.TrimSpace(sanitized) != "" {
						qv = sanitized
					} else if errors.Is(serr, intel.ErrEmptyQuery) {
						qv = "[REDACTED]"
					}
				}
				vals[i] = redactString(qv, redactor, nil)
			}
			q[key] = vals
		}
		u.RawQuery = q.Encode()
	}
	redPath := redactString(u.Path, redactor, nil)
	if redPath != u.Path {
		u.Path = redPath
		u.RawPath = ""
	}
	redHost := redactString(u.Host, redactor, nil)
	if redHost != u.Host {
		u.Host = redHost
	}
	return u.String(), nil
}

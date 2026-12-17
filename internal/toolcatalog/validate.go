package toolcatalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

const (
	toolHTTPFetch   = "http_fetch"
	toolPocRunner   = "poc_runner"
	toolOSVScanner  = "osv_scanner"
	toolTrivyScan   = "trivy_scan"
	toolVulnxQuery  = "vulnx_query"
	toolVulnxScan   = "vulnx_scan"
	pocBinaryPath   = "/work/poc"
	workMountTarget = "/work"
)

var checksumPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var (
	validClasses = map[string]bool{
		"internal":     true,
		"passive":      true,
		"active":       true,
		"web_research": true,
		"intel":        true,
		"kb":           true,
	}
	validRisks = map[string]bool{
		"low":    true,
		"medium": true,
		"high":   true,
	}
	validNetworkModes = map[string]bool{
		"none":     true,
		"proxy":    true,
		"gateway":  true,
		"research": true,
		"local":    true,
		"offline":  true,
	}
	validRoles = map[string]bool{
		"supervisor": true,
		"planner":    true,
		"recon":      true,
		"analyst":    true,
		"exploit":    true,
		"verifier":   true,
		"reporter":   true,
		"curator":    true,
	}
)

// Validate checks a manifest's required fields, enumerated values, limits,
// role allowlist, argv contract, and strict input schema. Name uniqueness
// across the catalog is enforced by Load via validateManifests.
func Validate(m Manifest) error {
	required := []struct {
		field string
		value string
	}{
		{"name", m.Name},
		{"description", m.Description},
		{"pack", m.Pack},
		{"class", m.Class},
		{"image", m.Image},
		{"binary", m.Binary},
		{"output_parser", m.OutputParser},
		{"version", m.Version},
	}
	for _, r := range required {
		if strings.TrimSpace(r.value) == "" {
			return fmt.Errorf("%s is required", r.field)
		}
	}
	if m.Checksum != "" && !checksumPattern.MatchString(m.Checksum) {
		return fmt.Errorf("checksum must be sha256: followed by 64 lowercase hex characters; got %q", m.Checksum)
	}
	if !validClasses[m.Class] {
		return fmt.Errorf("class must be one of internal, passive, active, web_research, intel, kb; got %q", m.Class)
	}
	if !validRisks[m.Risk] {
		return fmt.Errorf("risk must be one of low, medium, high; got %q", m.Risk)
	}
	if !validNetworkModes[m.NetworkMode] {
		return fmt.Errorf("network_mode must be one of none, proxy, gateway, research, local, offline; got %q", m.NetworkMode)
	}
	if m.TimeoutMaxS <= 0 {
		return fmt.Errorf("timeout_max_s must be positive; got %d", m.TimeoutMaxS)
	}
	if m.MaxOutputBytes <= 0 {
		return fmt.Errorf("max_output_bytes must be positive; got %d", m.MaxOutputBytes)
	}
	if len(m.AllowedRoles) == 0 {
		return fmt.Errorf("allowed_roles must not be empty")
	}
	seenRoles := make(map[string]bool, len(m.AllowedRoles))
	for _, role := range m.AllowedRoles {
		if !validRoles[role] {
			return fmt.Errorf("allowed_roles contains unknown role %q", role)
		}
		if seenRoles[role] {
			return fmt.Errorf("allowed_roles contains duplicate role %q", role)
		}
		seenRoles[role] = true
	}
	if err := validateArgvContract(m); err != nil {
		return err
	}
	if _, err := compileInputSchema(m.InputSchema); err != nil {
		return err
	}
	return nil
}

func validateArgvContract(m Manifest) error {
	if m.Name == toolPocRunner {
		if m.Binary != pocBinaryPath {
			return fmt.Errorf("poc_runner binary must be %q; got %q", pocBinaryPath, m.Binary)
		}
		if len(m.ArgvPrefix) != 0 {
			return fmt.Errorf("poc_runner must use an empty argv_prefix because argv is built from the interpreter")
		}
		return nil
	}
	if len(m.ArgvPrefix) == 0 {
		return fmt.Errorf("argv_prefix is required")
	}
	for i, arg := range m.ArgvPrefix {
		if strings.TrimSpace(arg) == "" {
			return fmt.Errorf("argv_prefix[%d] must not be empty", i)
		}
	}
	if m.ArgvPrefix[0] != m.Binary {
		return fmt.Errorf("argv_prefix[0] must match binary %q; got %q", m.Binary, m.ArgvPrefix[0])
	}
	return nil
}

// compileInputSchema enforces the catalog-wide schema contract: a JSON object
// schema with additionalProperties set to false, compiled by the strict
// jsonschema validator with format assertions enabled.
func compileInputSchema(raw json.RawMessage) (*jsonschema.Schema, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("input_schema is required")
	}
	value, err := decodeJSONValue(raw)
	if err != nil {
		return nil, fmt.Errorf("input_schema: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("input_schema top-level type must be object")
	}
	typ, _ := obj["type"].(string)
	if typ != "object" {
		return nil, fmt.Errorf("input_schema top-level type must be object; got %q", typ)
	}
	additionalProps, ok := obj["additionalProperties"].(bool)
	if !ok || additionalProps {
		return nil, fmt.Errorf("input_schema top-level additionalProperties must be false")
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat = true
	if err := compiler.AddResource("input.schema.json", bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("input_schema does not compile: %w", err)
	}
	schema, err := compiler.Compile("input.schema.json")
	if err != nil {
		return nil, fmt.Errorf("input_schema does not compile: %w", err)
	}
	return schema, nil
}

func decodeJSONValue(raw []byte) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty JSON value")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected trailing content")
		}
		return nil, fmt.Errorf("must be a single JSON value: %w", err)
	}
	return value, nil
}

package toolcatalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"rtresearch/internal/policy"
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

	minSandboxMemoryBytes int64 = 64 * 1024 * 1024
	maxSandboxMemoryBytes int64 = 4 * 1024 * 1024 * 1024
	minSandboxNanoCPUs          = 0.05
	maxSandboxNanoCPUs          = 2.0
	minSandboxPidsLimit         = 32
	maxSandboxPidsLimit         = 2048
	minLabTTLSeconds            = 60
	maxLabTTLSeconds            = 86400
	minLabMaxInstances          = 1
	maxLabMaxInstances          = 16
	maxAttackTechniqueIDs       = 8
)

var checksumPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var attackTechniqueIDPattern = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

var (
	validClasses = map[string]bool{
		"internal":     true,
		"passive":      true,
		"active":       true,
		"web_research": true,
		"intel":        true,
		"kb":           true,
		"apt":          true,
	}
	validRisks = map[string]bool{
		"low":      true,
		"medium":   true,
		"high":     true,
		"critical": true,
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
	validLabProfiles = map[string]bool{
		"lab-cloud":    true,
		"lab-isolated": true,
		"lab-windows":  true,
	}
	validGatewayProtocols = map[string]bool{
		"tcp": true,
		"udp": true,
	}
)

type inputSchemaInfo struct {
	properties    map[string]any
	requiredSet   map[string]bool
	hasAction     bool
	actionEnum    []string
	actionEnumSet map[string]bool
}

func isNewPack(pack string) bool {
	switch pack {
	case policy.PackAPTInternal, policy.PackWebPhase2, policy.PackCuratedData:
		return true
	}
	return false
}

func inspectInputSchema(raw json.RawMessage) (inputSchemaInfo, error) {
	value, err := decodeJSONValue(raw)
	if err != nil {
		return inputSchemaInfo{}, err
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return inputSchemaInfo{}, fmt.Errorf("top-level value must be an object")
	}
	info := inputSchemaInfo{requiredSet: map[string]bool{}, actionEnumSet: map[string]bool{}}
	if props, ok := obj["properties"].(map[string]any); ok {
		info.properties = props
	}
	if reqRaw, exists := obj["required"]; exists {
		arr, ok := reqRaw.([]any)
		if !ok {
			return inputSchemaInfo{}, fmt.Errorf("required must be an array of strings")
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return inputSchemaInfo{}, fmt.Errorf("required must contain non-empty strings")
			}
			info.requiredSet[s] = true
		}
	}
	if actionRaw, exists := info.properties["action"]; exists {
		info.hasAction = true
		if actionObj, ok := actionRaw.(map[string]any); ok {
			if enumRaw, exists := actionObj["enum"]; exists {
				arr, ok := enumRaw.([]any)
				if !ok {
					return inputSchemaInfo{}, fmt.Errorf("action enum must be an array of strings")
				}
				for _, item := range arr {
					s, ok := item.(string)
					if !ok || strings.TrimSpace(s) == "" {
						return inputSchemaInfo{}, fmt.Errorf("action enum must contain non-empty strings")
					}
					info.actionEnum = append(info.actionEnum, s)
					info.actionEnumSet[s] = true
				}
			}
		}
	}
	return info, nil
}

func (s inputSchemaInfo) property(name string) (map[string]any, bool) {
	if s.properties == nil {
		return nil, false
	}
	prop, ok := s.properties[name].(map[string]any)
	return prop, ok
}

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
		return fmt.Errorf("class must be one of internal, passive, active, web_research, intel, kb, apt; got %q", m.Class)
	}
	if !validRisks[m.Risk] {
		return fmt.Errorf("risk must be one of low, medium, high, critical; got %q", m.Risk)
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
	info, err := inspectInputSchema(m.InputSchema)
	if err != nil {
		return fmt.Errorf("input_schema: %w", err)
	}
	if err := validateManifestPolicy(m, info); err != nil {
		return err
	}
	return nil
}

func validateManifestPolicy(m Manifest, info inputSchemaInfo) error {
	newPack := isNewPack(m.Pack)
	if newPack {
		if strings.TrimSpace(m.License) == "" {
			return fmt.Errorf("license is required for pack %q", m.Pack)
		}
		if strings.TrimSpace(m.LicenseNote) == "" {
			return fmt.Errorf("license_note is required for pack %q", m.Pack)
		}
	}
	if m.ApprovalClass != "" && !policy.ValidApprovalClass(m.ApprovalClass) {
		return fmt.Errorf("approval_class must be a valid approval class; got %q", m.ApprovalClass)
	}
	if newPack && strings.TrimSpace(m.ApprovalClass) == "" {
		return fmt.Errorf("approval_class is required for pack %q", m.Pack)
	}
	if m.Risk == "critical" {
		if !m.RequiresApproval {
			return fmt.Errorf("critical risk requires requires_approval:true")
		}
		if strings.TrimSpace(m.ApprovalClass) == "" {
			return fmt.Errorf("critical risk requires a non-empty approval_class")
		}
	}
	if m.LabProfile != "" && !validLabProfiles[m.LabProfile] {
		return fmt.Errorf("lab_profile must be empty or one of lab-cloud, lab-isolated, lab-windows; got %q", m.LabProfile)
	}
	if m.LabLimits != nil {
		if m.LabLimits.TTLSeconds < minLabTTLSeconds || m.LabLimits.TTLSeconds > maxLabTTLSeconds {
			return fmt.Errorf("lab_limits.ttl_seconds must be between %d and %d; got %d", minLabTTLSeconds, maxLabTTLSeconds, m.LabLimits.TTLSeconds)
		}
		if m.LabLimits.MaxInstancesPerEngagement < minLabMaxInstances || m.LabLimits.MaxInstancesPerEngagement > maxLabMaxInstances {
			return fmt.Errorf("lab_limits.max_instances_per_engagement must be between %d and %d; got %d", minLabMaxInstances, maxLabMaxInstances, m.LabLimits.MaxInstancesPerEngagement)
		}
	}
	if m.SandboxLimits != nil {
		if err := validateSandboxLimits(m.SandboxLimits); err != nil {
			return err
		}
	}
	if err := validateGatewayProtocols(m); err != nil {
		return err
	}
	if err := validateAttackTechniqueIDs(m); err != nil {
		return err
	}
	if m.UsesCredentials {
		prop, ok := info.property("credential_ref")
		if !ok {
			return fmt.Errorf("uses_credentials requires schema property credential_ref")
		}
		if typ, _ := prop["type"].(string); typ != "string" {
			return fmt.Errorf("uses_credentials requires credential_ref schema property of type string; got %q", typ)
		}
		if !info.requiredSet["credential_ref"] {
			return fmt.Errorf("uses_credentials requires credential_ref to be listed in input_schema required")
		}
	}
	if m.DataInputs != nil {
		if err := validateDataInputs(m.DataInputs, info); err != nil {
			return err
		}
	}
	if err := validateActionClasses(m, info); err != nil {
		return err
	}
	return nil
}

func validateSandboxLimits(limits *SandboxLimits) error {
	if limits.MemoryBytes < minSandboxMemoryBytes || limits.MemoryBytes > maxSandboxMemoryBytes {
		return fmt.Errorf("sandbox_limits.memory_bytes must be between %d and %d; got %d", minSandboxMemoryBytes, maxSandboxMemoryBytes, limits.MemoryBytes)
	}
	if math.IsNaN(limits.NanoCPUs) || math.IsInf(limits.NanoCPUs, 0) ||
		limits.NanoCPUs < minSandboxNanoCPUs || limits.NanoCPUs > maxSandboxNanoCPUs {
		return fmt.Errorf("sandbox_limits.nano_cpus must be between %.2f and %.1f; got %v", minSandboxNanoCPUs, maxSandboxNanoCPUs, limits.NanoCPUs)
	}
	if limits.PidsLimit < minSandboxPidsLimit || limits.PidsLimit > maxSandboxPidsLimit {
		return fmt.Errorf("sandbox_limits.pids_limit must be between %d and %d; got %d", minSandboxPidsLimit, maxSandboxPidsLimit, limits.PidsLimit)
	}
	return nil
}

func validateGatewayProtocols(m Manifest) error {
	if m.NetworkMode == "gateway" {
		if len(m.GatewayProtocols) == 0 {
			return fmt.Errorf("gateway_protocols must be non-empty when network_mode is gateway")
		}
	} else if len(m.GatewayProtocols) > 0 {
		return fmt.Errorf("gateway_protocols is only allowed when network_mode is gateway")
	}
	seen := map[string]bool{}
	for _, proto := range m.GatewayProtocols {
		if !validGatewayProtocols[proto] {
			return fmt.Errorf("gateway_protocols must contain only tcp or udp; got %q", proto)
		}
		if seen[proto] {
			return fmt.Errorf("gateway_protocols contains duplicate protocol %q", proto)
		}
		seen[proto] = true
	}
	return nil
}

func validateAttackTechniqueIDs(m Manifest) error {
	if (m.Pack == policy.PackAPTInternal || m.Pack == policy.PackWebPhase2) && len(m.AttackTechniqueIDs) == 0 {
		return fmt.Errorf("attack_technique_ids is required for pack %q", m.Pack)
	}
	if len(m.AttackTechniqueIDs) > maxAttackTechniqueIDs {
		return fmt.Errorf("attack_technique_ids must contain at most %d entries; got %d", maxAttackTechniqueIDs, len(m.AttackTechniqueIDs))
	}
	seen := map[string]bool{}
	for _, id := range m.AttackTechniqueIDs {
		if !attackTechniqueIDPattern.MatchString(id) {
			return fmt.Errorf("attack_technique_ids entry must match T#### or T####.###; got %q", id)
		}
		if seen[id] {
			return fmt.Errorf("attack_technique_ids contains duplicate entry %q", id)
		}
		seen[id] = true
	}
	return nil
}

func validateDataInputs(inputs []string, info inputSchemaInfo) error {
	if len(inputs) == 0 {
		return fmt.Errorf("data_inputs must not be empty when provided")
	}
	seen := map[string]bool{}
	for _, field := range inputs {
		if field == "" || field != strings.TrimSpace(field) {
			return fmt.Errorf("data_inputs contains an empty or malformed field name")
		}
		if seen[field] {
			return fmt.Errorf("data_inputs contains duplicate field %q", field)
		}
		seen[field] = true
		prop, ok := info.property(field)
		if !ok {
			return fmt.Errorf("data_inputs field %q does not exist in input schema properties", field)
		}
		if typ, _ := prop["type"].(string); typ != "string" {
			return fmt.Errorf("data_inputs field %q must be a string enum in input schema", field)
		}
		enumRaw, ok := prop["enum"]
		if !ok {
			return fmt.Errorf("data_inputs field %q must declare an enum of curated data IDs", field)
		}
		enumArr, ok := enumRaw.([]any)
		if !ok || len(enumArr) == 0 {
			return fmt.Errorf("data_inputs field %q must declare a non-empty enum of curated data IDs", field)
		}
		seenEnum := map[string]bool{}
		for _, item := range enumArr {
			id, ok := item.(string)
			if !ok {
				return fmt.Errorf("data_inputs field %q enum must contain string data IDs", field)
			}
			if _, exists := GetDataSet(id); !exists {
				return fmt.Errorf("data_inputs field %q enum contains unknown curated data ID %q", field, id)
			}
			if seenEnum[id] {
				return fmt.Errorf("data_inputs field %q enum contains duplicate curated data ID %q", field, id)
			}
			seenEnum[id] = true
		}
	}
	return nil
}

func validateActionClasses(m Manifest, info inputSchemaInfo) error {
	if m.ActionClasses == nil {
		return nil
	}
	for key, class := range m.ActionClasses {
		if key == "" || key != strings.TrimSpace(key) {
			return fmt.Errorf("action_classes contains an empty or malformed action key")
		}
		if !info.hasAction {
			if key != "_default" {
				return fmt.Errorf("action_classes key %q is not allowed for an action-less schema; only _default is allowed", key)
			}
		} else if key != "_default" && !info.actionEnumSet[key] {
			return fmt.Errorf("action_classes key %q is not in schema action enum", key)
		}
		if !policy.ValidApprovalClass(class) {
			return fmt.Errorf("action_classes[%q] must be a valid approval class; got %q", key, class)
		}
	}
	if info.hasAction && len(info.actionEnum) > 0 {
		for _, action := range info.actionEnum {
			if _, ok := m.ActionClasses[action]; ok {
				continue
			}
			if _, ok := m.ActionClasses["_default"]; ok {
				continue
			}
			if m.ApprovalClass != "" && policy.ValidApprovalClass(m.ApprovalClass) {
				continue
			}
			return fmt.Errorf("action_classes does not resolve schema action %q via its own key, _default, or manifest approval_class", action)
		}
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

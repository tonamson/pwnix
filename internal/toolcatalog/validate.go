package toolcatalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"pwnix/internal/policy"
)

const (
	toolHTTPFetch    = "http_fetch"
	toolHTTPRequest  = "http_request"
	toolGraphQLProbe = "graphql_probe"
	toolJWTTamper    = "jwt_tamper"
	toolRaceSend     = "race_send"
	toolPocRunner    = "poc_runner"
	toolOSVScanner   = "osv_scanner"
	toolTrivyScan    = "trivy_scan"
	toolVulnxQuery   = "vulnx_query"
	toolVulnxScan    = "vulnx_scan"
	gatedBashTool    = "gated_bash"
	// GatedBashToolName is the exported canonical name for the disabled-by-default
	// argv-gated tool (for API/assistant default-deny annotations).
	GatedBashToolName = gatedBashTool
	gatedBashBinary   = "/usr/local/bin/pwnix-argv-runner"
	gatedBashImage    = "pwnix-sandbox-web:local"
	gatedBashMaxCmd   = 2048
	gatedBashMaxTMO   = 120
	pocBinaryPath     = "/work/poc"
	workMountTarget   = "/work"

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
		"internal":       true,
		"passive":        true,
		"active":         true,
		"web_research":   true,
		"intel":          true,
		"kb":             true,
		"apt":            true,
		"cloud":          true,
		"cloud_osint":    true,
		"phase3":         true,
		"windows_native": true,
		"intrusive":      true,
		// V5 crypto impact proof classes (additive): read-only discovery and
		// explicit-approval transfer manifests.
		"crypto_discovery": true,
		"crypto_transfer":  true,
		// M9 attack coverage classes (additive).
		"collection":         true,
		"exfiltration":       true,
		"defense_impairment": true,
		"impact":             true,
		"initial_access":     true,
		// M10 platform expansion classes (additive).
		"mobile":     true,
		"identity":   true,
		"kubernetes": true,
		"endpoint":   true,
		// M12 autonomous APT classes (additive).
		"persistence":         true,
		"stealth_evasion":     true,
		"real_exfiltration":   true,
		"implant_c2":          true,
		"autonomous_campaign": true,
		"exploit_research":    true,
	}
	validRisks = map[string]bool{
		"low":      true,
		"medium":   true,
		"high":     true,
		"critical": true,
	}
	validNetworkModes = map[string]bool{
		"none":         true,
		"proxy":        true,
		"gateway":      true,
		"research":     true,
		"local":        true,
		"offline":      true,
		"cloud":        true,
		"cloud_lab":    true,
		"lab_isolated": true,
		"lab_windows":  true,
		"l2_isolated":  true,
	}
	validRoles = map[string]bool{
		"supervisor":            true,
		"planner":               true,
		"recon":                 true,
		"analyst":               true,
		"exploit":               true,
		"verifier":              true,
		"lab_replay":            true,
		"rea_analyst":           true,
		"reporter":              true,
		"curator":               true,
		"code_analyst":          true,
		"vuln_researcher":       true,
		"exploit_dev":           true,
		"poc_verifier":          true,
		"apt_operator":          true,
		"exploit_researcher":    true,
		"autonomous_supervisor": true,
	}
	// Specialist roles are capability-gated and fail closed at runtime; a
	// manifest that allows a specialist role must allow only that specialist
	// role so it can never be mixed into live worker tool manifests.
	specialistRoles = map[string]bool{
		"lab_replay":  true,
		"rea_analyst": true,
	}
	validLabProfiles = map[string]bool{
		"lab-cloud":    true,
		"lab-isolated": true,
		"lab-windows":  true,
		"lab-game-iap": true,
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

// m8ReconManifestNames lists the M8 canonical manifests that live in the
// shared web-mvp pack (legacy http_fetch/poc_runner in the same pack remain
// exempt from the strict M8 metadata requirements).
var m8ReconManifestNames = map[string]bool{
	"subfinder":    true,
	"dnsx":         true,
	"httpx":        true,
	"katana":       true,
	"gau":          true,
	"ffuf":         true,
	"nuclei":       true,
	"sqlmap":       true,
	"dns_axfr":     true,
	"pcap_analyze": true,
}

// isM8ReconManifest reports whether m is an M8 recon manifest (pack recon-ext
// or one of the canonical M8 manifest names added to web-mvp).
func isM8ReconManifest(m Manifest) bool {
	if m.Pack == policy.PackReconExt {
		return true
	}
	return m.Pack == policy.PackWebMVP && m8ReconManifestNames[m.Name]
}

func isNewPack(pack string) bool {
	switch pack {
	case policy.PackAPTInternal, policy.PackWebPhase2, policy.PackCuratedData,
		policy.PackCloud, policy.PackPhase3, policy.PackMobile, policy.PackDesktop,
		policy.PackV4Platform, policy.PackGameIAP, policy.PackCrypto,
		policy.PackCollection, policy.PackExfiltration, policy.PackDefenseImpairment,
		policy.PackAttackValidation, policy.PackImpact, policy.PackInitialAccess,
		policy.PackAPTCampaign, policy.PackIdentity, policy.PackKubernetes,
		policy.PackEndpoint, policy.PackCoverage, policy.PackAutonomousAPT:
		return true
	}
	return false
}

var allowedResearchHosts = map[string]bool{
	"s3.amazonaws.com":         true,
	"*.s3.amazonaws.com":       true,
	"blob.core.windows.net":    true,
	"*.blob.core.windows.net":  true,
	"storage.googleapis.com":   true,
	"*.storage.googleapis.com": true,
	"digitaloceanspaces.com":   true,
	"*.digitaloceanspaces.com": true,
	"cloudflarestorage.com":    true,
	"*.cloudflarestorage.com":  true,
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
		return fmt.Errorf("class must be one of internal, passive, active, web_research, intel, kb, apt, cloud, cloud_osint, phase3, windows_native, intrusive, crypto_discovery, crypto_transfer, collection, exfiltration, defense_impairment, impact, initial_access; got %q", m.Class)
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
		if specialistRoles[role] && len(m.AllowedRoles) != 1 {
			return fmt.Errorf("allowed_roles specialist role %q must be the only allowed role", role)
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
	if isM8ReconManifest(m) {
		if strings.TrimSpace(m.License) == "" {
			return fmt.Errorf("license is required for M8 recon manifests")
		}
		if strings.TrimSpace(m.LicenseNote) == "" {
			return fmt.Errorf("license_note is required for M8 recon manifests")
		}
		if strings.TrimSpace(m.ApprovalClass) == "" {
			return fmt.Errorf("approval_class is required for M8 recon manifests")
		}
		if len(m.ActionClasses) == 0 {
			return fmt.Errorf("action_classes is required for M8 recon manifests")
		}
		if !info.hasAction {
			if _, ok := m.ActionClasses["_default"]; !ok {
				return fmt.Errorf("action_classes must define _default for an action-less M8 recon schema")
			}
		}
		if m.SandboxLimits == nil {
			return fmt.Errorf("sandbox_limits is required for M8 recon manifests")
		}
		if m.NetworkMode == "gateway" && len(m.GatewayProtocols) == 0 {
			return fmt.Errorf("gateway_protocols is required for M8 recon gateway manifests")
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
		return fmt.Errorf("lab_profile must be empty or one of lab-cloud, lab-isolated, lab-windows, lab-game-iap; got %q", m.LabProfile)
	}
	if m.LabOnly && m.LabProfile == "" {
		return fmt.Errorf("lab_only requires a non-empty lab_profile")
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
	if err := validateGatewayPortMetadata(m, info); err != nil {
		return err
	}
	if err := validateGatewayTargetArgs(m, info); err != nil {
		return err
	}
	if err := validateAttackTechniqueIDs(m); err != nil {
		return err
	}
	if m.CredentialsOptional && !m.UsesCredentials {
		return fmt.Errorf("credentials_optional requires uses_credentials")
	}
	if m.UsesCredentials {
		prop, ok := info.property("credential_ref")
		if !ok {
			return fmt.Errorf("uses_credentials requires schema property credential_ref")
		}
		if typ, _ := prop["type"].(string); typ != "string" {
			return fmt.Errorf("uses_credentials requires credential_ref schema property of type string; got %q", typ)
		}
		if !m.CredentialsOptional && !schemaRequiresProperty(m.InputSchema, "credential_ref") && !manifestAllowsOptionalCredential(m) {
			return fmt.Errorf("uses_credentials requires credential_ref to be required by input_schema")
		}
		if m.CredentialsOptional && schemaRequiresProperty(m.InputSchema, "credential_ref") {
			return fmt.Errorf("credentials_optional requires credential_ref to be optional in input_schema")
		}
		if m.Pack == policy.PackCloud || m.Class == "cloud" || m.Class == "cloud_osint" {
			acct, ok := info.property("cloud_account_id")
			if !ok {
				return fmt.Errorf("cloud credential manifests require schema property cloud_account_id")
			}
			if typ, _ := acct["type"].(string); typ != "string" {
				return fmt.Errorf("cloud credential manifests require cloud_account_id schema property of type string; got %q", typ)
			}
			if !info.requiredSet["cloud_account_id"] {
				return fmt.Errorf("cloud credential manifests require cloud_account_id to be listed in input_schema required")
			}
		}
	}
	if m.DataInputs != nil {
		if err := validateDataInputs(m.DataInputs, info); err != nil {
			return err
		}
	}
	if err := validateRawInputPath(m.RawInputPath, info); err != nil {
		return err
	}
	if err := validateActionClasses(m, info); err != nil {
		return err
	}
	if err := validateActionPolicy(m, info); err != nil {
		return err
	}
	if err := validateVariantPolicy(m, info); err != nil {
		return err
	}
	if err := validateResearchHosts(m); err != nil {
		return err
	}
	if err := validateAPTManifest(m, info); err != nil {
		return err
	}
	if err := validateGatedBashManifest(m, info); err != nil {
		return err
	}
	if m.Pack == policy.PackAutonomousAPT {
		if err := policy.ValidateM12ToolManifest(m.Pack, policy.ToolClass(m.Class), m.ApprovalClass, m.Risk, m.RequiresApproval); err != nil {
			return err
		}
	}
	if !policy.ValidPack(m.Pack) {
		return fmt.Errorf("pack must be a known policy pack; got %q", m.Pack)
	}
	return nil
}

// validateGatedBashManifest locks the gated_bash manifest to the fixed
// no-shell runner contract and strict input schema so the catalog cannot be
// used to bypass argvgate.Gate, swap in a shell binary/image, add credential
// or data staging, or widen network behavior.
func validateGatedBashManifest(m Manifest, info inputSchemaInfo) error {
	if m.Name != gatedBashTool {
		return nil
	}
	if m.Class != "active" {
		return fmt.Errorf("gated_bash class must be active; got %q", m.Class)
	}
	if m.Risk != "high" {
		return fmt.Errorf("gated_bash risk must be high; got %q", m.Risk)
	}
	if !m.RequiresApproval {
		return fmt.Errorf("gated_bash requires requires_approval:true")
	}
	if m.Image != gatedBashImage {
		return fmt.Errorf("gated_bash image must be %q; got %q", gatedBashImage, m.Image)
	}
	if m.Binary != gatedBashBinary {
		return fmt.Errorf("gated_bash binary must be %q; got %q", gatedBashBinary, m.Binary)
	}
	if len(m.ArgvPrefix) != 1 || m.ArgvPrefix[0] != gatedBashBinary {
		return fmt.Errorf("gated_bash argv_prefix must be exactly [%q]", gatedBashBinary)
	}
	if m.NetworkMode != "proxy" && m.NetworkMode != "gateway" {
		return fmt.Errorf("gated_bash network_mode must be proxy or gateway; got %q", m.NetworkMode)
	}
	if m.NetworkMode == "gateway" {
		hasTCP := false
		for _, proto := range m.GatewayProtocols {
			if proto == "tcp" {
				hasTCP = true
				break
			}
		}
		if !hasTCP {
			return fmt.Errorf("gated_bash gateway mode requires gateway_protocols to include tcp")
		}
	}
	if m.TimeoutMaxS < 1 || m.TimeoutMaxS > gatedBashMaxTMO {
		return fmt.Errorf("gated_bash timeout_max_s must be between 1 and %d; got %d", gatedBashMaxTMO, m.TimeoutMaxS)
	}
	if m.MaxOutputBytes < 1 || m.MaxOutputBytes > 1<<20 {
		return fmt.Errorf("gated_bash max_output_bytes must be between 1 and %d; got %d", 1<<20, m.MaxOutputBytes)
	}
	if m.OutputParser != "text" {
		return fmt.Errorf("gated_bash output_parser must be text; got %q", m.OutputParser)
	}
	if m.UsesCredentials || m.CredentialsOptional {
		return fmt.Errorf("gated_bash does not support credentials")
	}
	if len(m.DataInputs) > 0 || m.RawInputPath != "" {
		return fmt.Errorf("gated_bash does not support data inputs or raw input paths")
	}
	if len(m.GatewayPorts) > 0 || m.GatewayPortsByArg != nil || len(m.GatewayPortProtocols) > 0 {
		return fmt.Errorf("gated_bash gateway ports are resolved by argvgate.Gate and must not be declared in the manifest")
	}
	if len(m.ActionClasses) > 0 || len(m.ActionPolicy) > 0 || len(m.VariantPolicy) > 0 {
		return fmt.Errorf("gated_bash action policy is resolved by argvgate.Gate and must not be declared in the manifest")
	}
	if m.LabProfile != "" || m.LabOnly || m.LabLimits != nil || len(m.ResearchHosts) > 0 {
		return fmt.Errorf("gated_bash does not support lab/research manifest fields")
	}
	if m.SandboxLimits != nil {
		return fmt.Errorf("gated_bash sandbox limits must use the fixed default hardening")
	}
	if info.hasAction {
		return fmt.Errorf("gated_bash input_schema must not declare an action property")
	}
	schemaObj, err := decodeJSONValue(m.InputSchema)
	if err != nil {
		return fmt.Errorf("gated_bash input_schema: %w", err)
	}
	schemaMap, ok := schemaObj.(map[string]any)
	if !ok || len(schemaMap) != 4 {
		return fmt.Errorf("gated_bash input_schema must declare exactly type, additionalProperties, properties, and required")
	}
	for _, key := range []string{"type", "additionalProperties", "properties", "required"} {
		if _, ok := schemaMap[key]; !ok {
			return fmt.Errorf("gated_bash input_schema requires %s", key)
		}
	}
	if len(info.properties) != 4 {
		return fmt.Errorf("gated_bash input_schema must declare exactly command, timeout_s, input_artifact_id, and input_name properties")
	}
	if len(info.requiredSet) != 1 || !info.requiredSet["command"] {
		return fmt.Errorf("gated_bash input_schema must require exactly command")
	}
	cmdProp, ok := info.property("command")
	if !ok {
		return fmt.Errorf("gated_bash input_schema requires command property")
	}
	if err := validateGatedBashSchemaProp(cmdProp, "string", "minLength", 1, "maxLength", gatedBashMaxCmd); err != nil {
		return fmt.Errorf("gated_bash command schema: %w", err)
	}
	timeoutProp, ok := info.property("timeout_s")
	if !ok {
		return fmt.Errorf("gated_bash input_schema requires timeout_s property")
	}
	if err := validateGatedBashSchemaProp(timeoutProp, "integer", "minimum", 1, "maximum", m.TimeoutMaxS); err != nil {
		return fmt.Errorf("gated_bash timeout_s schema: %w", err)
	}
	artifactIDProp, ok := info.property("input_artifact_id")
	if !ok {
		return fmt.Errorf("gated_bash input_schema requires input_artifact_id property")
	}
	if err := validateGatedBashPatternStringProp(artifactIDProp, 1, 128, "^[A-Za-z0-9_-]+$"); err != nil {
		return fmt.Errorf("gated_bash input_artifact_id schema: %w", err)
	}
	inputNameProp, ok := info.property("input_name")
	if !ok {
		return fmt.Errorf("gated_bash input_schema requires input_name property")
	}
	if err := validateGatedBashPatternStringProp(inputNameProp, 1, 64, "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"); err != nil {
		return fmt.Errorf("gated_bash input_name schema: %w", err)
	}
	return nil
}

func validateGatedBashPatternStringProp(prop map[string]any, wantMin, wantMax int, wantPattern string) error {
	if len(prop) != 4 {
		return fmt.Errorf("must declare exactly type, minLength, maxLength, and pattern")
	}
	typ, _ := prop["type"].(string)
	if typ != "string" {
		return fmt.Errorf("type must be string; got %q", typ)
	}
	minRaw, ok := prop["minLength"]
	if !ok {
		return fmt.Errorf("minLength is required")
	}
	minN, err := JSONIntValue(minRaw)
	if err != nil || minN != wantMin {
		return fmt.Errorf("minLength must be %d", wantMin)
	}
	maxRaw, ok := prop["maxLength"]
	if !ok {
		return fmt.Errorf("maxLength is required")
	}
	maxN, err := JSONIntValue(maxRaw)
	if err != nil || maxN != wantMax {
		return fmt.Errorf("maxLength must be %d", wantMax)
	}
	pattern, _ := prop["pattern"].(string)
	if pattern != wantPattern {
		return fmt.Errorf("pattern must be %q", wantPattern)
	}
	return nil
}

func validateGatedBashSchemaProp(prop map[string]any, wantType, minKey string, minVal int, maxKey string, maxVal int) error {
	if len(prop) != 3 {
		return fmt.Errorf("must declare exactly type, %s, and %s", minKey, maxKey)
	}
	typ, _ := prop["type"].(string)
	if typ != wantType {
		return fmt.Errorf("type must be %s; got %q", wantType, typ)
	}
	minRaw, ok := prop[minKey]
	if !ok {
		return fmt.Errorf("%s is required", minKey)
	}
	minN, err := JSONIntValue(minRaw)
	if err != nil || minN != minVal {
		return fmt.Errorf("%s must be %d", minKey, minVal)
	}
	maxRaw, ok := prop[maxKey]
	if !ok {
		return fmt.Errorf("%s is required", maxKey)
	}
	maxN, err := JSONIntValue(maxRaw)
	if err != nil || maxN != maxVal {
		return fmt.Errorf("%s must be %d", maxKey, maxVal)
	}
	return nil
}

func validateRawInputPath(raw string, info inputSchemaInfo) error {
	if raw == "" {
		return nil
	}
	if raw != strings.TrimSpace(raw) || len(raw) > 255 || strings.ContainsAny(raw, "\x00\r\n\\:") {
		return fmt.Errorf("raw_input_path must be a clean /work/input/<filename> path")
	}
	cleaned := path.Clean(raw)
	if cleaned != raw || !strings.HasPrefix(cleaned, workInputPath+"/") || strings.Contains(cleaned, "..") {
		return fmt.Errorf("raw_input_path must be a clean /work/input/<filename> path without traversal")
	}
	filename := strings.TrimPrefix(cleaned, workInputPath+"/")
	if filename == "" || strings.Contains(filename, "/") {
		return fmt.Errorf("raw_input_path must name one fixed file directly under /work/input")
	}
	for _, r := range filename {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
		default:
			return fmt.Errorf("raw_input_path filename contains unsupported character %q", r)
		}
	}
	if _, ok := info.property("input_artifact_id"); !ok {
		return fmt.Errorf("raw_input_path requires an input_artifact_id schema property")
	}
	return nil
}

func validateImageRefValue(ref string) error {
	if strings.TrimSpace(ref) == "" || len(ref) > 512 || ref != strings.TrimSpace(ref) {
		return fmt.Errorf("image_ref is invalid")
	}
	for _, r := range ref {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("image_ref is invalid")
		}
	}
	return nil
}

func validatePolicyOverrideFields(prefix string, override ActionPolicyOverride) error {
	if override.ApprovalClass != "" && !policy.ValidApprovalClass(override.ApprovalClass) {
		return fmt.Errorf("%s approval_class is invalid; got %q", prefix, override.ApprovalClass)
	}
	if override.Risk != "" && !validRisks[override.Risk] {
		return fmt.Errorf("%s risk is invalid; got %q", prefix, override.Risk)
	}
	if override.LabProfile != "" && !validLabProfiles[override.LabProfile] {
		return fmt.Errorf("%s lab_profile is invalid; got %q", prefix, override.LabProfile)
	}
	if override.NetworkMode != "" && !validNetworkModes[override.NetworkMode] {
		return fmt.Errorf("%s network_mode is invalid; got %q", prefix, override.NetworkMode)
	}
	if override.ImageRef != "" {
		if err := validateImageRefValue(override.ImageRef); err != nil {
			return fmt.Errorf("%s %w", prefix, err)
		}
	}
	return nil
}

func validateOverrideAPTClass(m Manifest, prefix string, override ActionPolicyOverride) error {
	if !isAPTManifest(m) || override.ApprovalClass == "" {
		return nil
	}
	if !fixedAPTApprovalClasses[override.ApprovalClass] {
		return fmt.Errorf("%s approval_class %q is not in the fixed APT action class set", prefix, override.ApprovalClass)
	}
	return nil
}

func validateActionPolicy(m Manifest, info inputSchemaInfo) error {
	for key, override := range m.ActionPolicy {
		if key == "" || key != strings.TrimSpace(key) {
			return fmt.Errorf("action_policy contains an empty or malformed action key")
		}
		if !info.hasAction {
			if key != "_default" {
				return fmt.Errorf("action_policy key %q is not allowed for an action-less schema; only _default is allowed", key)
			}
		} else if key != "_default" && !info.actionEnumSet[key] {
			return fmt.Errorf("action_policy key %q is not in schema action enum", key)
		}
		if err := validatePolicyOverrideFields(fmt.Sprintf("action_policy[%q]", key), override); err != nil {
			return err
		}
		if err := validateOverrideAPTClass(m, fmt.Sprintf("action_policy[%q]", key), override); err != nil {
			return err
		}
		if override.Risk == "critical" {
			if !m.RequiresApproval {
				return fmt.Errorf("action_policy[%q] critical risk requires requires_approval:true", key)
			}
			resolved := override.ApprovalClass
			if resolved == "" && m.ActionClasses != nil {
				if c, ok := m.ActionClasses[key]; ok {
					resolved = c
				} else if c, ok := m.ActionClasses["_default"]; ok {
					resolved = c
				}
			}
			if resolved == "" {
				resolved = m.ApprovalClass
			}
			if strings.TrimSpace(resolved) == "" {
				return fmt.Errorf("action_policy[%q] critical risk requires a non-empty approval_class", key)
			}
		}
	}
	return nil
}

func validateVariantPolicy(m Manifest, info inputSchemaInfo) error {
	for i, variant := range m.VariantPolicy {
		prefix := fmt.Sprintf("variant_policy[%d]", i)
		if variant.WhenField == "" || variant.WhenField != strings.TrimSpace(variant.WhenField) {
			return fmt.Errorf("%s when_field is required", prefix)
		}
		prop, ok := info.property(variant.WhenField)
		if !ok {
			return fmt.Errorf("%s when_field %q does not exist in input_schema properties", prefix, variant.WhenField)
		}
		typ, _ := prop["type"].(string)
		switch typ {
		case "string":
			enumRaw, ok := prop["enum"].([]any)
			if !ok || len(enumRaw) == 0 {
				return fmt.Errorf("%s when_field %q must be an enum property", prefix, variant.WhenField)
			}
			val, ok := variant.WhenValue.(string)
			if !ok {
				return fmt.Errorf("%s when_value must be a string matching %q enum", prefix, variant.WhenField)
			}
			found := false
			for _, item := range enumRaw {
				if s, ok := item.(string); ok && s == val {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("%s when_value %q is not in %q enum", prefix, val, variant.WhenField)
			}
		case "boolean":
			if _, ok := variant.WhenValue.(bool); !ok {
				return fmt.Errorf("%s when_value must be a boolean for %q", prefix, variant.WhenField)
			}
		default:
			return fmt.Errorf("%s when_field %q must be an enum string or boolean property", prefix, variant.WhenField)
		}
		if err := validatePolicyOverrideFields(prefix, variant.ActionPolicyOverride); err != nil {
			return err
		}
		if err := validateOverrideAPTClass(m, prefix, variant.ActionPolicyOverride); err != nil {
			return err
		}
		if variant.Risk == "critical" {
			if !m.RequiresApproval {
				return fmt.Errorf("%s critical risk requires requires_approval:true", prefix)
			}
			resolved := variant.ApprovalClass
			if resolved == "" {
				resolved = m.ApprovalClass
			}
			if resolved == "" {
				if m.ActionClasses != nil && len(m.ActionClasses) > 0 {
					resolved = "declared"
				}
				if m.ActionPolicy != nil {
					for _, ov := range m.ActionPolicy {
						if ov.ApprovalClass != "" {
							resolved = "declared"
							break
						}
					}
				}
			}
			if strings.TrimSpace(resolved) == "" {
				return fmt.Errorf("%s critical risk requires a non-empty approval_class", prefix)
			}
		}
	}
	return nil
}

func validateResearchHosts(m Manifest) error {
	if len(m.ResearchHosts) > 0 {
		if m.NetworkMode != "research" || m.Class != "cloud_osint" {
			return fmt.Errorf("research_hosts is only allowed for cloud_osint manifests with network_mode research")
		}
		if len(m.ResearchHosts) > 32 {
			return fmt.Errorf("research_hosts exceeds 32 entries")
		}
		seen := map[string]bool{}
		for _, host := range m.ResearchHosts {
			if !allowedResearchHosts[host] {
				return fmt.Errorf("research_hosts contains host %q outside the fixed allowlist", host)
			}
			if seen[host] {
				return fmt.Errorf("research_hosts contains duplicate host %q", host)
			}
			seen[host] = true
		}
		return nil
	}
	if m.Class == "cloud_osint" && m.NetworkMode == "research" {
		return fmt.Errorf("research_hosts is required for cloud_osint manifests with network_mode research")
	}
	return nil
}

func schemaRequiresProperty(raw json.RawMessage, name string) bool {
	value, err := decodeJSONValue(raw)
	if err != nil {
		return false
	}
	return schemaRequiresPropertyValue(value, name, 0)
}

// manifestAllowsOptionalCredential documents the one APT action whose
// credential_ref is optional by design: unauthenticated GetNPUsers. The check
// is schema-derived and fail-closed: only impacket_action schemas that list
// GetNPUsers with a domain requirement and require credential_ref for every
// other action qualify.
func manifestAllowsOptionalCredential(m Manifest) bool {
	if m.Name != "impacket_action" {
		return false
	}
	value, err := decodeJSONValue(m.InputSchema)
	if err != nil {
		return false
	}
	root, ok := value.(map[string]any)
	if !ok {
		return false
	}
	if requiredContains(root["required"], "credential_ref") {
		return false
	}
	props, _ := root["properties"].(map[string]any)
	actionProp, _ := props["action"].(map[string]any)
	enum, _ := actionProp["enum"].([]any)
	actions := map[string]bool{}
	for _, item := range enum {
		if name, ok := item.(string); ok {
			actions[name] = true
		}
	}
	if !actions["GetNPUsers"] {
		return false
	}
	allOf, _ := root["allOf"].([]any)
	requiresCredential := map[string]bool{}
	getNPUsersOK := false
	for _, branch := range allOf {
		branchObj, _ := branch.(map[string]any)
		ifObj, _ := branchObj["if"].(map[string]any)
		ifProps, _ := ifObj["properties"].(map[string]any)
		actionCond, _ := ifProps["action"].(map[string]any)
		action, _ := actionCond["const"].(string)
		thenObj, _ := branchObj["then"].(map[string]any)
		requiresCred := requiredContains(thenObj["required"], "credential_ref")
		if action == "GetNPUsers" {
			if requiresCred || !requiredContains(thenObj["required"], "domain") {
				return false
			}
			getNPUsersOK = true
		} else if actions[action] {
			requiresCredential[action] = requiresCred
		}
	}
	if !getNPUsersOK {
		return false
	}
	for action := range actions {
		if action == "GetNPUsers" {
			continue
		}
		if !requiresCredential[action] {
			return false
		}
	}
	return true
}

func requiredContains(raw any, name string) bool {
	required, _ := raw.([]any)
	for _, item := range required {
		if s, ok := item.(string); ok && s == name {
			return true
		}
	}
	return false
}

func schemaRequiresPropertyValue(value any, name string, depth int) bool {
	if depth > 32 {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		if req, ok := typed["required"].([]any); ok {
			for _, item := range req {
				if s, ok := item.(string); ok && s == name {
					return true
				}
			}
		}
		// allOf: any branch requiring the property makes it unconditional.
		if allOf, ok := typed["allOf"].([]any); ok {
			for _, branch := range allOf {
				if schemaRequiresPropertyValue(branch, name, depth+1) {
					return true
				}
			}
		}
		// anyOf/oneOf: every branch must require the property; a single branch
		// requiring it does not prevent a valid invocation without it.
		for _, key := range []string{"anyOf", "oneOf"} {
			branches, ok := typed[key].([]any)
			if !ok || len(branches) == 0 {
				continue
			}
			allRequire := true
			for _, branch := range branches {
				if !schemaRequiresPropertyValue(branch, name, depth+1) {
					allRequire = false
					break
				}
			}
			if allRequire {
				return true
			}
		}
		// Conditional keywords (if/then/else, dependentSchemas, dependencies)
		// are intentionally ignored: they cannot prove that every valid
		// invocation requires the property.
		return false
	case []any:
		if len(typed) == 0 {
			return false
		}
		for _, item := range typed {
			if !schemaRequiresPropertyValue(item, name, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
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

const (
	defaultSandboxMemoryBytes    int64 = 512 * 1024 * 1024
	defaultSandboxNanoCPUs             = 0.5
	defaultSandboxPidsLimit            = 256
	maxEffectiveSandboxPidsLimit       = 1024
)

// EffectiveSandboxLimits resolves the runtime resource limits for a manifest.
// Defaults are 512MiB, 0.5 CPU, 256 pids; effective pids are capped at 1024
// (manifest pids bounds are 32..2048). Invalid manifest bounds fail closed.
func EffectiveSandboxLimits(manifest Manifest) (SandboxLimits, error) {
	defaults := SandboxLimits{
		MemoryBytes: defaultSandboxMemoryBytes,
		NanoCPUs:    defaultSandboxNanoCPUs,
		PidsLimit:   defaultSandboxPidsLimit,
	}
	if manifest.SandboxLimits == nil {
		return defaults, nil
	}
	if err := validateSandboxLimits(manifest.SandboxLimits); err != nil {
		return SandboxLimits{}, err
	}
	effective := *manifest.SandboxLimits
	if effective.MemoryBytes > maxSandboxMemoryBytes {
		effective.MemoryBytes = maxSandboxMemoryBytes
	}
	if effective.NanoCPUs > maxSandboxNanoCPUs {
		effective.NanoCPUs = maxSandboxNanoCPUs
	}
	if effective.PidsLimit > maxEffectiveSandboxPidsLimit {
		effective.PidsLimit = maxEffectiveSandboxPidsLimit
	}
	return effective, nil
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

func validateGatewayPortMetadata(m Manifest, info inputSchemaInfo) error {
	fixed := m.GatewayPorts
	spec := m.GatewayPortsByArg
	portProtocols := m.GatewayPortProtocols
	if len(fixed) == 0 && spec == nil && len(portProtocols) == 0 {
		return nil
	}
	if m.NetworkMode != "gateway" {
		return fmt.Errorf("gateway port metadata is only allowed when network_mode is gateway")
	}
	if _, hasPorts := info.property("ports"); hasPorts {
		return fmt.Errorf("gateway port metadata cannot be combined with a schema ports property")
	}
	if len(fixed) > 0 && spec != nil {
		return fmt.Errorf("gateway_ports and gateway_ports_by_arg are mutually exclusive")
	}
	declared := map[int]bool{}
	addPorts := func(label string, ports []int) error {
		if len(ports) == 0 {
			return fmt.Errorf("%s must contain at least one port", label)
		}
		seen := map[int]bool{}
		for _, port := range ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("%s port %d must be between 1 and 65535", label, port)
			}
			if seen[port] {
				return fmt.Errorf("%s contains duplicate port %d", label, port)
			}
			seen[port] = true
			declared[port] = true
		}
		return nil
	}
	if spec != nil {
		field := strings.TrimSpace(spec.Field)
		if field == "" || field != spec.Field {
			return fmt.Errorf("gateway_ports_by_arg.field must be a non-empty string without surrounding whitespace")
		}
		prop, ok := info.property(field)
		if !ok {
			return fmt.Errorf("gateway_ports_by_arg.field %q is not a schema property", field)
		}
		enumValues := schemaStringEnum(prop)
		if len(enumValues) == 0 {
			return fmt.Errorf("gateway_ports_by_arg.field %q must be a string enum", field)
		}
		if !info.requiredSet[field] {
			return fmt.Errorf("gateway_ports_by_arg.field %q must be required by input_schema", field)
		}
		allowed := make(map[string]bool, len(enumValues))
		for _, value := range enumValues {
			allowed[value] = true
			ports, ok := spec.Values[value]
			if !ok || len(ports) == 0 {
				return fmt.Errorf("gateway_ports_by_arg has no ports for %s=%q", field, value)
			}
			if err := addPorts("gateway_ports_by_arg."+value, ports); err != nil {
				return err
			}
		}
		for value := range spec.Values {
			if !allowed[value] {
				return fmt.Errorf("gateway_ports_by_arg contains unknown %s value %q", field, value)
			}
		}
	} else if err := addPorts("gateway_ports", fixed); err != nil {
		return err
	}
	if len(portProtocols) == 0 {
		// Legacy manifests may omit the per-port protocol map and keep the
		// gateway_protocols cross-product behavior; mapped manifests are
		// validated strictly below.
		return nil
	}
	if len(portProtocols) != len(declared) {
		return fmt.Errorf("gateway_port_protocols must cover exactly the %d declared ports", len(declared))
	}
	globalProtocols := map[string]bool{}
	for _, proto := range m.GatewayProtocols {
		globalProtocols[proto] = true
	}
	for key, protocols := range portProtocols {
		port, err := strconv.Atoi(key)
		if err != nil || strconv.Itoa(port) != key || !declared[port] {
			return fmt.Errorf("gateway_port_protocols contains unknown port key %q", key)
		}
		if len(protocols) == 0 {
			return fmt.Errorf("gateway_port_protocols port %s must contain at least one protocol", key)
		}
		seen := map[string]bool{}
		for _, proto := range protocols {
			if !validGatewayProtocols[proto] {
				return fmt.Errorf("gateway_port_protocols port %s contains invalid protocol %q", key, proto)
			}
			if !globalProtocols[proto] {
				return fmt.Errorf("gateway_port_protocols port %s protocol %q is not declared in gateway_protocols", key, proto)
			}
			if seen[proto] {
				return fmt.Errorf("gateway_port_protocols port %s contains duplicate protocol %q", key, proto)
			}
			seen[proto] = true
		}
	}
	return nil
}

func schemaStringEnum(prop map[string]any) []string {
	raw, ok := prop["enum"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		value, ok := item.(string)
		if !ok || strings.TrimSpace(value) == "" {
			return nil
		}
		out = append(out, value)
	}
	return out
}

func validateGatewayTargetArgs(m Manifest, info inputSchemaInfo) error {
	if len(m.GatewayTargetArgs) == 0 {
		return nil
	}
	if m.NetworkMode != "gateway" {
		return fmt.Errorf("gateway_target_args is only allowed when network_mode is gateway")
	}
	seen := map[string]bool{}
	for _, key := range m.GatewayTargetArgs {
		if key == "" || key != strings.TrimSpace(key) {
			return fmt.Errorf("gateway_target_args must contain non-empty field names without surrounding whitespace")
		}
		if seen[key] {
			return fmt.Errorf("gateway_target_args contains duplicate field %q", key)
		}
		seen[key] = true
		prop, ok := info.property(key)
		if !ok {
			return fmt.Errorf("gateway_target_args field %q is not a schema property", key)
		}
		switch typ, _ := prop["type"].(string); typ {
		case "string":
			switch key {
			case "target", "host", "dc", "domain", "domains":
			default:
				return fmt.Errorf("gateway_target_args scalar field %q is not a known target field", key)
			}
		case "array":
			items, _ := prop["items"].(map[string]any)
			if itemType, _ := items["type"].(string); itemType != "string" {
				return fmt.Errorf("gateway_target_args field %q must be a string or string array", key)
			}
		default:
			return fmt.Errorf("gateway_target_args field %q must be a string or string array", key)
		}
	}
	return nil
}

func validateAttackTechniqueIDs(m Manifest) error {
	if isM8ReconManifest(m) && len(m.AttackTechniqueIDs) == 0 {
		return fmt.Errorf("attack_technique_ids is required for M8 recon manifests")
	}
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
		// Data inputs may name a schema field whose enum selects curated data
		// IDs, or the curated data ID directly (the plan's users-small /
		// passwords-small form). Direct IDs stage unconditionally.
		if _, direct := GetDataSet(field); direct {
			continue
		}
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
			return fmt.Errorf("action_classes[%q] must be a valid approval_class; got %q", key, class)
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

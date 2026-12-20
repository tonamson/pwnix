// Package toolcatalog defines the embedded tool manifests and builds the
// fixed-argv command lines used for sandboxed tool execution.
package toolcatalog

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed manifests/*.json
var manifestFS embed.FS

const manifestsDir = "manifests"

// GatewayPortsByArg maps an enum argument value to the fixed destination ports
// a gateway manifest needs for that value. The field must name a required
// string-enum schema property and Values must cover every enum value exactly.
type GatewayPortsByArg struct {
	Field  string           `json:"field"`
	Values map[string][]int `json:"values"`
}

// GatewayPortsForArgs resolves the exact destination ports declared by a
// manifest's gateway_ports or gateway_ports_by_arg metadata. It reports
// found=false when the manifest declares neither. It fails closed on a
// missing/unknown action value or malformed metadata.
func GatewayPortsForArgs(m Manifest, args map[string]any) ([]int, bool, error) {
	if m.GatewayPortsByArg == nil {
		if len(m.GatewayPorts) == 0 {
			return nil, false, nil
		}
		return append([]int(nil), m.GatewayPorts...), true, nil
	}
	spec := m.GatewayPortsByArg
	raw, ok := args[spec.Field]
	if !ok {
		return nil, false, fmt.Errorf("gateway_ports_by_arg.field %q is required", spec.Field)
	}
	value, ok := raw.(string)
	if !ok {
		return nil, false, fmt.Errorf("gateway_ports_by_arg.field %q must be a string", spec.Field)
	}
	ports, ok := spec.Values[value]
	if !ok || len(ports) == 0 {
		return nil, false, fmt.Errorf("gateway_ports_by_arg has no ports for %s=%q", spec.Field, value)
	}
	return append([]int(nil), ports...), true, nil
}

// GatewayPortProtocolsForPorts resolves and validates the per-port protocol
// map for exactly the declared destination ports. When the manifest declares
// no map it returns nil (callers keep the legacy cross-product behavior).
func GatewayPortProtocolsForPorts(m Manifest, ports []int) (map[int][]string, error) {
	if len(m.GatewayPortProtocols) == 0 {
		return nil, nil
	}
	out := make(map[int][]string, len(ports))
	for _, port := range ports {
		key := strconv.Itoa(port)
		protocols, ok := m.GatewayPortProtocols[key]
		if !ok || len(protocols) == 0 {
			return nil, fmt.Errorf("gateway_port_protocols has no protocols for port %s", key)
		}
		out[port] = append([]string(nil), protocols...)
	}
	return out, nil
}

// Manifest describes a callable sandboxed tool: its image and binary paths,
// fixed argv contract, strict JSON input schema, risk/network metadata, and
// allowed worker roles.
//
// Checksum identifies the tool asset/image revision. It is optional and, when
// present, must be "sha256:" followed by exactly 64 lowercase hex characters.
type Manifest struct {
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Pack             string          `json:"pack"`
	Class            string          `json:"class"`
	Image            string          `json:"image"`
	Binary           string          `json:"binary"`
	ArgvPrefix       []string        `json:"argv_prefix"`
	InputSchema      json.RawMessage `json:"input_schema"`
	Risk             string          `json:"risk"`
	NetworkMode      string          `json:"network_mode"`
	OutputParser     string          `json:"output_parser"`
	AllowedRoles     []string        `json:"allowed_roles"`
	TimeoutMaxS      int             `json:"timeout_max_s"`
	MaxOutputBytes   int             `json:"max_output_bytes"`
	RequiresApproval bool            `json:"requires_approval"`
	Version          string          `json:"version"`
	Checksum         string          `json:"checksum"`
	License          string          `json:"license,omitempty"`
	LicenseNote      string          `json:"license_note,omitempty"`
	UsesCredentials  bool            `json:"uses_credentials,omitempty"`
	// CredentialsOptional marks a uses_credentials manifest whose
	// credential_ref is intentionally optional (anonymous enumeration). The
	// default preserves the M6 unconditional credential-ref invariant.
	CredentialsOptional bool `json:"credentials_optional,omitempty"`
	// GatewayTargetArgs optionally narrows the input fields treated as network
	// destinations (for example ["targets"] when an auth "domain" argument must
	// never be extracted as a destination). Empty preserves the Task 9 default.
	GatewayTargetArgs []string `json:"gateway_target_args,omitempty"`
	DataInputs        []string `json:"data_inputs,omitempty"`
	// RawInputPath, when set, declares the fixed read-only sandbox path for a
	// raw input_artifact_id staged byte-for-byte without archive extraction
	// (V4 desktop ASAR/native tools). It must be /work/input/<filename>.
	RawInputPath     string   `json:"raw_input_path,omitempty"`
	GatewayProtocols []string `json:"gateway_protocols,omitempty"`
	// GatewayPorts declares the exact fixed destination ports a gateway
	// manifest needs. It is mutually exclusive with gateway_ports_by_arg and
	// with a caller-supplied "ports" schema property.
	GatewayPorts []int `json:"gateway_ports,omitempty"`
	// GatewayPortsByArg declares the exact destination ports a gateway manifest
	// needs for the value of one required string-enum argument (for example
	// the Certipy action). It is mutually exclusive with gateway_ports and a
	// caller-supplied "ports" schema property.
	GatewayPortsByArg *GatewayPortsByArg `json:"gateway_ports_by_arg,omitempty"`
	// GatewayPortProtocols maps a declared destination port to the exact
	// protocols allowed for that port. It prevents the TCP/UDP cross-product
	// over-grant and is required whenever gateway_ports or
	// gateway_ports_by_arg is set.
	GatewayPortProtocols map[string][]string `json:"gateway_port_protocols,omitempty"`
	ApprovalClass        string              `json:"approval_class,omitempty"`
	ActionClasses        map[string]string   `json:"action_classes,omitempty"`
	// U2 APT additive fields (on top of the M6 unified baseline).
	Platform             string                          `json:"platform,omitempty"`
	RequiresCapabilities []string                        `json:"requires_capabilities,omitempty"`
	SecretExtractors     []string                        `json:"secret_extractors,omitempty"`
	CommandFields        []string                        `json:"command_fields,omitempty"`
	ActionPolicy         map[string]ActionPolicyOverride `json:"action_policy,omitempty"`
	VariantPolicy        []VariantPolicy                 `json:"variant_policy,omitempty"`
	LabProfile           string                          `json:"lab_profile,omitempty"`
	LabOnly              bool                            `json:"lab_only,omitempty"`
	LabLimits            *LabLimits                      `json:"lab_limits,omitempty"`
	SandboxLimits        *SandboxLimits                  `json:"sandbox_limits,omitempty"`
	AttackTechniqueIDs   []string                        `json:"attack_technique_ids,omitempty"`
	ResearchHosts        []string                        `json:"research_hosts,omitempty"`
}

// ActionPolicyOverride is a per-action/variant manifest policy override.
type ActionPolicyOverride struct {
	ApprovalClass string `json:"approval_class,omitempty"`
	Risk          string `json:"risk,omitempty"`
	LabProfile    string `json:"lab_profile,omitempty"`
	LabOnly       bool   `json:"lab_only,omitempty"`
	NetworkMode   string `json:"network_mode,omitempty"`
	ImageRef      string `json:"image_ref,omitempty"`
}

// VariantPolicy applies an override when a validated argument equals
// WhenValue. WhenField must be an enum or boolean schema property.
type VariantPolicy struct {
	WhenField string `json:"when_field"`
	WhenValue any    `json:"when_value"`
	ActionPolicyOverride
}

// SandboxLimits bounds the runtime resources for a tool container. Task 5
// maps these values onto sandbox.ToolRunSpec (defaults apply when the object
// is omitted; effective pids are capped at 1024).
type SandboxLimits struct {
	MemoryBytes int64   `json:"memory_bytes"`
	NanoCPUs    float64 `json:"nano_cpus"`
	PidsLimit   int     `json:"pids_limit"`
}

// LabLimits bounds lab instance lifecycle for future lab tools (M7). Bounds
// are validated now; M6 manifests omit it.
type LabLimits struct {
	TTLSeconds                int `json:"ttl_seconds"`
	MaxInstancesPerEngagement int `json:"max_instances_per_engagement"`
}

var (
	loadOnce sync.Once
	loaded   []Manifest
	loadErr  error
)

// Load returns copies of all embedded, validated manifests.
func Load() ([]Manifest, error) {
	loadOnce.Do(func() {
		loaded, loadErr = loadEmbedded()
	})
	if loadErr != nil {
		return nil, loadErr
	}
	return cloneManifests(loaded), nil
}

// Get returns a copy of the named manifest. It reports false for unknown
// names or if the embedded catalog failed to load.
func Get(name string) (Manifest, bool) {
	loadOnce.Do(func() {
		loaded, loadErr = loadEmbedded()
	})
	if loadErr != nil {
		return Manifest{}, false
	}
	for _, m := range loaded {
		if m.Name == name {
			return cloneManifest(m), true
		}
	}
	return Manifest{}, false
}

// List returns copies of all embedded manifests. It returns nil only if the
// embedded catalog failed to load (which is covered by tests).
func List() []Manifest {
	ms, err := Load()
	if err != nil {
		return nil
	}
	return ms
}

func loadEmbedded() ([]Manifest, error) {
	entries, err := fs.ReadDir(manifestFS, manifestsDir)
	if err != nil {
		return nil, fmt.Errorf("read embedded manifests: %w", err)
	}
	var out []Manifest
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := manifestsDir + "/" + entry.Name()
		data, err := manifestFS.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s: %w", entry.Name(), err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var m Manifest
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("decode manifest %s: %w", entry.Name(), err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			if err == nil {
				err = fmt.Errorf("unexpected trailing JSON")
			}
			return nil, fmt.Errorf("decode manifest %s: %w", entry.Name(), err)
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tool manifests found")
	}
	if err := validateManifests(out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func validateManifests(ms []Manifest) error {
	seen := make(map[string]bool, len(ms))
	for i, m := range ms {
		if err := Validate(m); err != nil {
			return fmt.Errorf("manifest #%d (%q): %w", i, m.Name, err)
		}
		if seen[m.Name] {
			return fmt.Errorf("duplicate manifest name %q", m.Name)
		}
		seen[m.Name] = true
	}
	return nil
}

func cloneManifest(m Manifest) Manifest {
	m.ArgvPrefix = cloneStrings(m.ArgvPrefix)
	m.AllowedRoles = cloneStrings(m.AllowedRoles)
	m.DataInputs = cloneStrings(m.DataInputs)
	m.GatewayProtocols = cloneStrings(m.GatewayProtocols)
	m.GatewayPorts = append([]int(nil), m.GatewayPorts...)
	m.GatewayTargetArgs = cloneStrings(m.GatewayTargetArgs)
	if m.GatewayPortsByArg != nil {
		values := make(map[string][]int, len(m.GatewayPortsByArg.Values))
		for key, ports := range m.GatewayPortsByArg.Values {
			values[key] = append([]int(nil), ports...)
		}
		m.GatewayPortsByArg = &GatewayPortsByArg{Field: m.GatewayPortsByArg.Field, Values: values}
	}
	if m.GatewayPortProtocols != nil {
		protocols := make(map[string][]string, len(m.GatewayPortProtocols))
		for key, values := range m.GatewayPortProtocols {
			protocols[key] = append([]string(nil), values...)
		}
		m.GatewayPortProtocols = protocols
	}
	m.RequiresCapabilities = cloneStrings(m.RequiresCapabilities)
	m.SecretExtractors = cloneStrings(m.SecretExtractors)
	m.CommandFields = cloneStrings(m.CommandFields)
	m.AttackTechniqueIDs = cloneStrings(m.AttackTechniqueIDs)
	m.ResearchHosts = cloneStrings(m.ResearchHosts)
	if m.InputSchema != nil {
		m.InputSchema = append(json.RawMessage(nil), m.InputSchema...)
	}
	if m.ActionClasses != nil {
		classes := make(map[string]string, len(m.ActionClasses))
		for k, v := range m.ActionClasses {
			classes[k] = v
		}
		m.ActionClasses = classes
	}
	if m.ActionPolicy != nil {
		policies := make(map[string]ActionPolicyOverride, len(m.ActionPolicy))
		for k, v := range m.ActionPolicy {
			policies[k] = v
		}
		m.ActionPolicy = policies
	}
	if m.VariantPolicy != nil {
		variants := make([]VariantPolicy, len(m.VariantPolicy))
		copy(variants, m.VariantPolicy)
		m.VariantPolicy = variants
	}
	if m.LabLimits != nil {
		cp := *m.LabLimits
		m.LabLimits = &cp
	}
	if m.SandboxLimits != nil {
		cp := *m.SandboxLimits
		m.SandboxLimits = &cp
	}
	return m
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneManifests(ms []Manifest) []Manifest {
	if ms == nil {
		return nil
	}
	out := make([]Manifest, len(ms))
	for i, m := range ms {
		out[i] = cloneManifest(m)
	}
	return out
}

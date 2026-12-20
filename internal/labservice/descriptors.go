package labservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
	"pwnix/internal/phase3"
)

// ResourceLimits are the validated per-service resource/TTL bounds.
type ResourceLimits struct {
	MemoryBytes int64
	NanoCPUs    float64
	PidsLimit   int
	TTL         time.Duration
	Timeout     time.Duration
}

// ActionSpec declares one allowlisted service action and its strict schema.
type ActionSpec struct {
	Name             string
	InputSchema      json.RawMessage
	Risk             string
	RequiresApproval bool
	Mutating         bool
}

// ServiceDescriptor describes one lab-gated Phase 3 service.
type ServiceDescriptor struct {
	Name                      string
	Title                     string
	Pack                      string
	Image                     string
	Version                   string
	License                   string
	LabProfile                domain.LabProfile
	LabOnly                   bool
	ProductionAllowable       bool
	ApprovalClass             string
	NetworkProfile            string
	RequiresPrivilegedNetwork bool
	Capabilities              []string
	ResourceLimits            ResourceLimits
	MaxInstancesPerEngagement int
	AllowedActions            []ActionSpec
	CleanupSpec               json.RawMessage
	Optional                  bool
	// UnavailableReason marks a descriptor whose image/tool could not be
	// verified; StartService fails closed with ErrServiceUnavailable.
	UnavailableReason string
}

var (
	descriptorNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,63}$`)
	actionNamePattern     = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
)

// ValidateActionSchema enforces a strict, compiled JSON Schema action input
// contract: object type, additionalProperties:false, bounded size, single
// JSON value, and no unknown top-level keywords ignored by validation.
func ValidateActionSchema(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("labservice: action input schema is required")
	}
	if len(trimmed) > 16*1024 {
		return errors.New("labservice: action input schema exceeds 16KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return fmt.Errorf("labservice: action input schema is invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("labservice: action input schema has trailing content")
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return errors.New("labservice: action input schema must be a JSON object")
	}
	if typ, _ := obj["type"].(string); typ != "object" {
		return errors.New("labservice: action input schema top-level type must be object")
	}
	if addl, ok := obj["additionalProperties"].(bool); !ok || addl {
		return errors.New("labservice: action input schema must set additionalProperties:false")
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat = true
	if err := compiler.AddResource("action.schema.json", bytes.NewReader(trimmed)); err != nil {
		return fmt.Errorf("labservice: action input schema: %w", err)
	}
	if _, err := compiler.Compile("action.schema.json"); err != nil {
		return fmt.Errorf("labservice: action input schema does not compile: %w", err)
	}
	return nil
}

// ValidateDescriptor validates one descriptor strictly.
func ValidateDescriptor(d ServiceDescriptor) error {
	if !descriptorNamePattern.MatchString(d.Name) {
		return fmt.Errorf("labservice: descriptor name %q is invalid", d.Name)
	}
	if strings.TrimSpace(d.Title) == "" || len(d.Title) > 128 {
		return fmt.Errorf("labservice: descriptor %q title is required", d.Name)
	}
	if d.Pack != PackPhase3 {
		return fmt.Errorf("labservice: descriptor %q pack must be %q", d.Name, PackPhase3)
	}
	if err := labrunner.ValidateLocalImageRef(d.Image); err != nil {
		return fmt.Errorf("labservice: descriptor %q image: %w", d.Name, err)
	}
	if strings.TrimSpace(d.Version) == "" || len(d.Version) > 64 {
		return fmt.Errorf("labservice: descriptor %q version is required", d.Name)
	}
	if len(d.UnavailableReason) > 1024 || strings.ContainsAny(d.UnavailableReason, "\r\n\x00") {
		return fmt.Errorf("labservice: descriptor %q unavailable_reason is invalid", d.Name)
	}
	if !AllowedLicenses[d.License] {
		return fmt.Errorf("labservice: descriptor %q license %q is not verified/allowed", d.Name, d.License)
	}
	if !AllowedLabProfiles[d.LabProfile] {
		return fmt.Errorf("labservice: descriptor %q lab profile %q is invalid", d.Name, d.LabProfile)
	}
	if !d.LabOnly {
		return fmt.Errorf("labservice: descriptor %q must be lab_only", d.Name)
	}
	if d.ProductionAllowable {
		return fmt.Errorf("labservice: descriptor %q must not be production-allowable", d.Name)
	}
	if !AllowedApprovalClasses[d.ApprovalClass] {
		return fmt.Errorf("labservice: descriptor %q approval class %q is invalid", d.Name, d.ApprovalClass)
	}
	if !AllowedNetworkProfiles[d.NetworkProfile] {
		return fmt.Errorf("labservice: descriptor %q network profile %q is invalid", d.Name, d.NetworkProfile)
	}
	if err := ValidateCapabilitiesAllowlist(d.Capabilities); err != nil {
		return fmt.Errorf("labservice: descriptor %q: %w", d.Name, err)
	}
	if d.NetworkProfile == NetworkProfileIsolatedL2 {
		if len(d.Capabilities) != 2 || d.Capabilities[0] != labrunner.CapabilityNetRaw || d.Capabilities[1] != labrunner.CapabilityNetAdmin {
			return fmt.Errorf("labservice: descriptor %q isolated_l2 requires NET_RAW and NET_ADMIN", d.Name)
		}
	}
	l := d.ResourceLimits
	if l.MemoryBytes < labrunner.MinMemoryBytes || l.MemoryBytes > labrunner.MaxMemoryBytes {
		return fmt.Errorf("labservice: descriptor %q memory_bytes out of bounds", d.Name)
	}
	if math.IsNaN(l.NanoCPUs) || math.IsInf(l.NanoCPUs, 0) || l.NanoCPUs < labrunner.MinNanoCPUs || l.NanoCPUs > labrunner.MaxNanoCPUs {
		return fmt.Errorf("labservice: descriptor %q nano_cpus out of bounds", d.Name)
	}
	if l.PidsLimit < labrunner.MinPidsLimit || l.PidsLimit > labrunner.MaxPidsLimit {
		return fmt.Errorf("labservice: descriptor %q pids_limit out of bounds", d.Name)
	}
	if l.TTL < labrunner.MinTTL || l.TTL > labrunner.MaxTTL {
		return fmt.Errorf("labservice: descriptor %q ttl out of bounds", d.Name)
	}
	if l.Timeout < labrunner.MinTimeout || l.Timeout > labrunner.MaxTimeout {
		return fmt.Errorf("labservice: descriptor %q timeout out of bounds", d.Name)
	}
	if d.MaxInstancesPerEngagement < 1 || d.MaxInstancesPerEngagement > 16 {
		return fmt.Errorf("labservice: descriptor %q max_instances_per_engagement out of bounds", d.Name)
	}
	if len(d.AllowedActions) == 0 {
		return fmt.Errorf("labservice: descriptor %q requires allowlisted actions", d.Name)
	}
	seenActions := map[string]bool{}
	for _, a := range d.AllowedActions {
		if !actionNamePattern.MatchString(a.Name) {
			return fmt.Errorf("labservice: descriptor %q action %q is invalid", d.Name, a.Name)
		}
		if seenActions[a.Name] {
			return fmt.Errorf("labservice: descriptor %q duplicate action %q", d.Name, a.Name)
		}
		seenActions[a.Name] = true
		if !AllowedRisks[a.Risk] {
			return fmt.Errorf("labservice: descriptor %q action %q risk %q is invalid", d.Name, a.Name, a.Risk)
		}
		if !a.RequiresApproval {
			return fmt.Errorf("labservice: descriptor %q action %q must require approval", d.Name, a.Name)
		}
		if err := ValidateActionSchema(a.InputSchema); err != nil {
			return fmt.Errorf("labservice: descriptor %q action %q: %w", d.Name, a.Name, err)
		}
	}
	if len(d.CleanupSpec) == 0 {
		return fmt.Errorf("labservice: descriptor %q cleanup spec is required", d.Name)
	}
	if err := domain.ValidateCleanupSpecJSON(d.CleanupSpec); err != nil {
		return fmt.Errorf("labservice: descriptor %q cleanup spec: %w", d.Name, err)
	}
	return nil
}

// ValidateDescriptors validates a descriptor set: unique names and each
// descriptor strict contract.
func ValidateDescriptors(descs []ServiceDescriptor) error {
	if len(descs) == 0 {
		return errors.New("labservice: descriptor list is empty")
	}
	seen := map[string]bool{}
	for _, d := range descs {
		if seen[d.Name] {
			return fmt.Errorf("labservice: duplicate descriptor %q", d.Name)
		}
		seen[d.Name] = true
		if err := ValidateDescriptor(d); err != nil {
			return err
		}
	}
	return nil
}

func actionSchema(raw string) json.RawMessage { return json.RawMessage(raw) }

const (
	emptyActionSchema = `{"type":"object","additionalProperties":false,"properties":{}}`
)

func cloneDescriptor(d ServiceDescriptor) ServiceDescriptor {
	out := d
	out.Capabilities = append([]string(nil), d.Capabilities...)
	out.CleanupSpec = append(json.RawMessage(nil), d.CleanupSpec...)
	out.AllowedActions = make([]ActionSpec, len(d.AllowedActions))
	for i, a := range d.AllowedActions {
		out.AllowedActions[i] = a
		out.AllowedActions[i].InputSchema = append(json.RawMessage(nil), a.InputSchema...)
	}
	return out
}

var phase3Descriptors = []ServiceDescriptor{
	{
		Name: "sliver", Title: "Sliver C2 Server", Pack: PackPhase3,
		Image: "pwnix-lab-sliver:local", Version: "1.6.0", License: "GPL-3.0",
		LabProfile: domain.LabProfileIsolated, LabOnly: true, ProductionAllowable: false,
		ApprovalClass: "c2_listener", NetworkProfile: NetworkProfileIsolated,
		ResourceLimits: ResourceLimits{
			MemoryBytes: 1024 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256,
			TTL: 30 * time.Minute, Timeout: 60 * time.Second,
		},
		MaxInstancesPerEngagement: 2,
		AllowedActions: []ActionSpec{
			{Name: "start_listener", Risk: "high", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"protocol":{"type":"string","enum":["tcp","http","mtls"]},"port":{"type":"integer","minimum":1024,"maximum":65535}},"required":["protocol","port"]}`)},
			{Name: "stop_listener", Risk: "medium", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"listener_id":{"type":"string","minLength":1,"maxLength":128}},"required":["listener_id"]}`)},
			{Name: "list_sessions", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
		},
		CleanupSpec: json.RawMessage(defaultCleanupSpecJSON),
	},
	{
		Name: "caldera", Title: "MITRE Caldera C2", Pack: PackPhase3,
		Image: "pwnix-lab-caldera:local", Version: "5.0.0", License: "Apache-2.0",
		UnavailableReason: phase3.CalderaUnavailableReason,
		LabProfile:        domain.LabProfileIsolated, LabOnly: true, ProductionAllowable: false,
		ApprovalClass: "c2_listener", NetworkProfile: NetworkProfileIsolated,
		ResourceLimits: ResourceLimits{
			MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256,
			TTL: 30 * time.Minute, Timeout: 60 * time.Second,
		},
		MaxInstancesPerEngagement: 1,
		AllowedActions: []ActionSpec{
			{Name: "list_agents", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
			{Name: "list_abilities", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
			{Name: "run_ability", Risk: "high", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"ability_id":{"type":"string","minLength":1,"maxLength":128},"agent_paw":{"type":"string","minLength":1,"maxLength":128}},"required":["ability_id","agent_paw"]}`)},
			{Name: "stop_operation", Risk: "medium", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"operation_id":{"type":"string","minLength":1,"maxLength":128}},"required":["operation_id"]}`)},
		},
		CleanupSpec: json.RawMessage(defaultCleanupSpecJSON),
	},
	{
		Name: "mythic", Title: "Mythic C2", Pack: PackPhase3,
		Image: "pwnix-lab-mythic:local", Version: "3.4", License: "BSD-3-Clause",
		UnavailableReason: phase3.MythicUnavailableReason,
		LabProfile:        domain.LabProfileIsolated, LabOnly: true, ProductionAllowable: false,
		ApprovalClass: "c2_listener", NetworkProfile: NetworkProfileIsolated,
		ResourceLimits: ResourceLimits{
			MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256,
			TTL: 30 * time.Minute, Timeout: 60 * time.Second,
		},
		MaxInstancesPerEngagement: 1, Optional: true,
		AllowedActions: []ActionSpec{
			{Name: "list_callbacks", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
			{Name: "issue_task", Risk: "high", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"callback_id":{"type":"string","minLength":1,"maxLength":128},"command":{"type":"string","minLength":1,"maxLength":256}},"required":["callback_id","command"]}`)},
		},
		CleanupSpec: json.RawMessage(defaultCleanupSpecJSON),
	},
	{
		Name: "empire", Title: "PowerShell Empire C2", Pack: PackPhase3,
		Image: "pwnix-lab-empire:local", Version: "7.1.0", License: "BSD-3-Clause",
		UnavailableReason: phase3.EmpireUnavailableReason,
		LabProfile:        domain.LabProfileIsolated, LabOnly: true, ProductionAllowable: false,
		ApprovalClass: "c2_listener", NetworkProfile: NetworkProfileIsolated,
		ResourceLimits: ResourceLimits{
			MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256,
			TTL: 30 * time.Minute, Timeout: 60 * time.Second,
		},
		MaxInstancesPerEngagement: 1, Optional: true,
		AllowedActions: []ActionSpec{
			{Name: "list_agents", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
			{Name: "run_module", Risk: "high", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"agent_id":{"type":"string","minLength":1,"maxLength":128},"module_id":{"type":"string","enum":["launcher","persistence","credentials"]}},"required":["agent_id","module_id"]}`)},
		},
		CleanupSpec: json.RawMessage(defaultCleanupSpecJSON),
	},
	{
		Name: "responder", Title: "Responder LLMNR/NBT-NS Poisoner", Pack: PackPhase3,
		Image: "pwnix-lab-tools:local", Version: "3.2.2.0", License: "GPL-3.0-only",
		UnavailableReason: phase3.ResponderUnavailableReason,
		LabProfile:        domain.LabProfileIsolated, LabOnly: true, ProductionAllowable: false,
		ApprovalClass: "l2_poisoning", NetworkProfile: NetworkProfileIsolatedL2,
		Capabilities: []string{labrunner.CapabilityNetRaw, labrunner.CapabilityNetAdmin},
		ResourceLimits: ResourceLimits{
			MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256,
			TTL: 15 * time.Minute, Timeout: 60 * time.Second,
		},
		MaxInstancesPerEngagement: 1,
		AllowedActions: []ActionSpec{
			{Name: "start_poisoning", Risk: "high", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"analyze":{"type":"boolean"},"interface":{"type":"string","enum":["eth0","eth1"]}}}`)},
			{Name: "stop_poisoning", Risk: "medium", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(emptyActionSchema)},
			{Name: "status", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
		},
		CleanupSpec: json.RawMessage(defaultCleanupSpecJSON),
	},
	{
		Name: "chisel", Title: "Chisel Pivot Tunnel", Pack: PackPhase3,
		Image: "pwnix-lab-pivot:local", Version: "1.10.1", License: "MIT",
		LabProfile: domain.LabProfileIsolated, LabOnly: true, ProductionAllowable: false,
		ApprovalClass: "pivot_tunnel", NetworkProfile: NetworkProfileMulti,
		ResourceLimits: ResourceLimits{
			MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256,
			TTL: 15 * time.Minute, Timeout: 60 * time.Second,
		},
		MaxInstancesPerEngagement: 2,
		AllowedActions: []ActionSpec{
			{Name: "start_tunnel", Risk: "high", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"remote":{"type":"string","minLength":3,"maxLength":256,"pattern":"^[A-Za-z0-9\\[][A-Za-z0-9._\\[\\]:-]*$"},"remotes":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"string","minLength":3,"maxLength":256,"pattern":"^[A-Za-z0-9\\[][A-Za-z0-9._\\[\\]:-]*$"}},"listen_port":{"type":"integer","minimum":1024,"maximum":65535}},"anyOf":[{"required":["remote"]},{"required":["remotes"]}]}`)},
			{Name: "stop_tunnel", Risk: "medium", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"tunnel_id":{"type":"string","minLength":1,"maxLength":128}},"required":["tunnel_id"]}`)},
			{Name: "status", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
		},
		CleanupSpec: json.RawMessage(defaultCleanupSpecJSON),
	},
	{
		Name: "ligolo-ng", Title: "Ligolo-ng Pivot Agent (privileged network required)", Pack: PackPhase3,
		Image: "pwnix-lab-pivot:local", Version: "0.9.3", License: "GPL-3.0",
		LabProfile: domain.LabProfileIsolated, LabOnly: true, ProductionAllowable: false,
		ApprovalClass: "pivot_tunnel", NetworkProfile: NetworkProfileMulti,
		RequiresPrivilegedNetwork: true,
		ResourceLimits: ResourceLimits{
			MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256,
			TTL: 15 * time.Minute, Timeout: 60 * time.Second,
		},
		MaxInstancesPerEngagement: 1,
		AllowedActions: []ActionSpec{
			{Name: "connect_agent", Risk: "high", RequiresApproval: true, Mutating: true,
				InputSchema: actionSchema(`{"type":"object","additionalProperties":false,"properties":{"agent_addr":{"type":"string","minLength":1,"maxLength":256}},"required":["agent_addr"]}`)},
			{Name: "status", Risk: "low", RequiresApproval: true, Mutating: false,
				InputSchema: actionSchema(emptyActionSchema)},
		},
		CleanupSpec: json.RawMessage(defaultCleanupSpecJSON),
	},
}

func init() {
	if err := ValidateDescriptors(phase3Descriptors); err != nil {
		panic("labservice: invalid phase3 descriptors: " + err.Error())
	}
}

// Phase3Descriptors returns a defensive copy of the canonical descriptor list.
func Phase3Descriptors() []ServiceDescriptor {
	out := make([]ServiceDescriptor, len(phase3Descriptors))
	for i, d := range phase3Descriptors {
		out[i] = cloneDescriptor(d)
	}
	return out
}

// AllDescriptors is an alias for Phase3Descriptors.
func AllDescriptors() []ServiceDescriptor { return Phase3Descriptors() }

// LookupDescriptor returns a validated descriptor by service name.
func LookupDescriptor(name string) (ServiceDescriptor, bool) {
	for _, d := range phase3Descriptors {
		if d.Name == name {
			return cloneDescriptor(d), true
		}
	}
	return ServiceDescriptor{}, false
}

// LookupAction returns an allowlisted action from a descriptor.
func (d ServiceDescriptor) LookupAction(name string) (ActionSpec, bool) {
	for _, a := range d.AllowedActions {
		if a.Name == name {
			return a, true
		}
	}
	return ActionSpec{}, false
}

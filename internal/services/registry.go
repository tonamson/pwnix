// Package services manages long-lived offensive lab services (C2, emulation,
// pivoting and Windows-native helpers) over the U1 sessions/session_actions
// store and runtime provider contract. Every side effect is gated by profile
// allowlists, LabOnly / RequiresLabDefault rules, runtime capability
// allowlists, shared single-use step-up approvals and engagement caps.
package services

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
)

// Registry holds the built-in service profiles. Profiles are immutable once
// registered; Get/List return defensive copies.
type Registry struct {
	profiles map[string]domain.ServiceProfile
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{profiles: map[string]domain.ServiceProfile{}}
}

// BuiltinRegistry returns the canonical U3 service profiles.
func BuiltinRegistry() *Registry {
	r := NewRegistry()
	for _, p := range builtinProfiles() {
		if err := r.Register(p); err != nil {
			panic(fmt.Sprintf("services: register builtin profile: %v", err))
		}
	}
	return r
}

func (r *Registry) Register(p domain.ServiceProfile) error {
	if r == nil {
		return errors.New("services: registry is nil")
	}
	if err := ValidateProfile(p); err != nil {
		return err
	}
	if _, ok := r.profiles[p.Name]; ok {
		return fmt.Errorf("services: duplicate profile %q", p.Name)
	}
	r.profiles[p.Name] = cloneProfile(p)
	return nil
}

func (r *Registry) Get(name string) (domain.ServiceProfile, bool) {
	if r == nil {
		return domain.ServiceProfile{}, false
	}
	p, ok := r.profiles[strings.TrimSpace(name)]
	if !ok {
		return domain.ServiceProfile{}, false
	}
	return cloneProfile(p), true
}

func (r *Registry) List() []domain.ServiceProfile {
	if r == nil {
		return []domain.ServiceProfile{}
	}
	names := make([]string, 0, len(r.profiles))
	for n := range r.profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]domain.ServiceProfile, 0, len(names))
	for _, n := range names {
		out = append(out, cloneProfile(r.profiles[n]))
	}
	return out
}

func cloneProfile(p domain.ServiceProfile) domain.ServiceProfile {
	p.Cmd = append([]string(nil), p.Cmd...)
	p.RequiresCapabilities = append([]string(nil), p.RequiresCapabilities...)
	p.AllowedActions = append([]string(nil), p.AllowedActions...)
	if p.Env != nil {
		env := make(map[string]string, len(p.Env))
		for k, v := range p.Env {
			env[k] = v
		}
		p.Env = env
	}
	srcActions := p.Actions
	p.Actions = make([]domain.ServiceActionSpec, len(srcActions))
	for i, a := range srcActions {
		p.Actions[i] = a
		p.Actions[i].InputSchema = append(json.RawMessage(nil), a.InputSchema...)
	}
	return p
}

// ValidateProfile validates the strict service profile contract including
// strict JSON schemas for every declared allowed action.
func ValidateProfile(p domain.ServiceProfile) error {
	if err := domain.ValidateServiceProfile(p); err != nil {
		return err
	}
	if p.Provider != "" && p.Provider != domain.SessionProviderDind && p.Provider != domain.SessionProviderQemu {
		return fmt.Errorf("service profile %q provider %q is invalid", p.Name, p.Provider)
	}
	if p.StepUpClass != "c2_listener" && p.StepUpClass != "l2_poisoning" && p.StepUpClass != "pivot_tunnel" &&
		p.StepUpClass != "credential_dump" && p.StepUpClass != "destructive" && p.StepUpClass != "cloud_write" &&
		p.StepUpClass != "persistence" {
		return fmt.Errorf("service profile %q step_up_class %q is invalid", p.Name, p.StepUpClass)
	}
	allowed := map[string]bool{}
	for _, a := range p.AllowedActions {
		if strings.TrimSpace(a) == "" || strings.ContainsAny(a, " \t\r\n") {
			return fmt.Errorf("service profile %q has invalid action name %q", p.Name, a)
		}
		allowed[a] = true
	}
	specs := map[string]bool{}
	for _, spec := range p.Actions {
		if spec.Name == "" || !allowed[spec.Name] {
			return fmt.Errorf("service profile %q action spec %q is not in allowed_actions", p.Name, spec.Name)
		}
		if specs[spec.Name] {
			return fmt.Errorf("service profile %q duplicate action spec %q", p.Name, spec.Name)
		}
		specs[spec.Name] = true
		if spec.Risk != "low" && spec.Risk != "medium" && spec.Risk != "high" && spec.Risk != "critical" {
			return fmt.Errorf("service profile %q action %q has invalid risk %q", p.Name, spec.Name, spec.Risk)
		}
		if spec.Risk == "critical" && !spec.RequiresApproval {
			return fmt.Errorf("service profile %q critical action %q must require approval", p.Name, spec.Name)
		}
		if err := ValidateActionSchema(spec.InputSchema); err != nil {
			return fmt.Errorf("service profile %q action %q: %w", p.Name, spec.Name, err)
		}
	}
	for action := range allowed {
		if !specs[action] {
			return fmt.Errorf("service profile %q action %q has no strict schema", p.Name, action)
		}
	}
	for k, v := range p.Env {
		lk := strings.ToLower(k)
		for _, forbidden := range []string{"secret", "password", "passwd", "token", "api_key", "private_key", "credential", "nthash"} {
			if strings.Contains(lk, forbidden) {
				return fmt.Errorf("service profile %q env key %q is not allowed (non-secret env only)", p.Name, k)
			}
		}
		if phase3.LooksLikeSecretValue(v) {
			return fmt.Errorf("service profile %q env value for %q looks secret", p.Name, k)
		}
	}
	if p.HealthCheckJSON != "" {
		if err := validateStrictObjectJSON(p.HealthCheckJSON, "health_check_json"); err != nil {
			return fmt.Errorf("service profile %q: %w", p.Name, err)
		}
	}
	if p.RotationJSON != "" {
		if err := validateStrictObjectJSON(p.RotationJSON, "rotation_json"); err != nil {
			return fmt.Errorf("service profile %q: %w", p.Name, err)
		}
	}
	if err := ValidateCapabilities(p.RequiresCapabilities); err != nil {
		return fmt.Errorf("service profile %q: %w", p.Name, err)
	}
	return nil
}

func validateStrictObjectJSON(raw, field string) error {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return fmt.Errorf("%s must be a JSON object", field)
	}
	return nil
}

// ValidateActionSchema enforces a strict compiled JSON Schema: object,
// additionalProperties:false, bounded, single JSON value.
func ValidateActionSchema(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("action input schema is required")
	}
	if len(trimmed) > 16*1024 {
		return errors.New("action input schema exceeds 16KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return fmt.Errorf("action input schema is invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("action input schema has trailing content")
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return errors.New("action input schema must be a JSON object")
	}
	if typ, _ := obj["type"].(string); typ != "object" {
		return errors.New("action input schema top-level type must be object")
	}
	if addl, ok := obj["additionalProperties"].(bool); !ok || addl {
		return errors.New("action input schema must set additionalProperties:false")
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat = true
	if err := compiler.AddResource("action.schema.json", bytes.NewReader(trimmed)); err != nil {
		return fmt.Errorf("action input schema: %w", err)
	}
	if _, err := compiler.Compile("action.schema.json"); err != nil {
		return fmt.Errorf("action input schema does not compile: %w", err)
	}
	return nil
}

// ValidateActionInput strictly validates inputJSON against the compiled action
// schema (single object value, no unknown fields).
func ValidateActionInput(schema json.RawMessage, inputJSON string) (map[string]any, error) {
	trimmed := strings.TrimSpace(inputJSON)
	if trimmed == "" {
		trimmed = "{}"
	}
	if len(trimmed) > 64*1024 {
		return nil, errors.New("action input exceeds 64KiB")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("action input must be valid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("action input has trailing content")
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("action input must be a JSON object")
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat = true
	if err := compiler.AddResource("action.schema.json", bytes.NewReader(schema)); err != nil {
		return nil, fmt.Errorf("compile action schema: %w", err)
	}
	compiled, err := compiler.Compile("action.schema.json")
	if err != nil {
		return nil, fmt.Errorf("compile action schema: %w", err)
	}
	if err := compiled.Validate(value); err != nil {
		return nil, fmt.Errorf("action input does not match schema: %w", err)
	}
	return obj, nil
}

// ValidateCapabilities enforces the lab-only capability allowlist.
func ValidateCapabilities(caps []string) error {
	seen := map[string]bool{}
	for _, capName := range caps {
		if capName != "NET_RAW" && capName != "NET_ADMIN" {
			return fmt.Errorf("capability %q is not allowlisted (NET_RAW, NET_ADMIN)", capName)
		}
		if seen[capName] {
			return fmt.Errorf("duplicate capability %q", capName)
		}
		seen[capName] = true
	}
	return nil
}

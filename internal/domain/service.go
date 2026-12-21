package domain

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ServiceKind is the profile category (service|c2|pivot).
type ServiceKind string

const (
	ServiceKindService ServiceKind = "service"
	ServiceKindC2      ServiceKind = "c2"
	ServiceKindPivot   ServiceKind = "pivot"
)

func (k ServiceKind) Valid() bool {
	return k == ServiceKindService || k == ServiceKindC2 || k == ServiceKindPivot
}

// ServiceActionSpec is one allowlisted service action with a strict JSON
// schema and its step-up approval class/risk.
type ServiceActionSpec struct {
	Name             string          `json:"name"`
	Risk             string          `json:"risk"`
	RequiresApproval bool            `json:"requires_approval"`
	ApprovalClass    string          `json:"approval_class,omitempty"`
	InputSchema      json.RawMessage `json:"input_schema"`
}

// ServiceProfile is the declarative long-lived lab service contract managed
// by internal/services over U1 sessions/session_actions and runtime providers.
type ServiceProfile struct {
	Name                 string              `json:"name"`
	Kind                 ServiceKind         `json:"kind"`
	Provider             SessionProvider     `json:"provider,omitempty"`
	ImageRef             string              `json:"image_ref"`
	Cmd                  []string            `json:"cmd,omitempty"`
	Env                  map[string]string   `json:"env,omitempty"`
	HealthCheckJSON      string              `json:"health_check_json,omitempty"`
	TTLMinutes           int                 `json:"ttl_minutes"`
	LabOnly              bool                `json:"lab_only"`
	RequiresLabDefault   bool                `json:"requires_lab_default"`
	RequiresCapabilities []string            `json:"requires_capabilities,omitempty"`
	StepUpClass          string              `json:"step_up_class"`
	LabProfile           string              `json:"lab_profile,omitempty"`
	AllowedActions       []string            `json:"allowed_actions"`
	Actions              []ServiceActionSpec `json:"actions,omitempty"`
	RotationJSON         string              `json:"rotation_json,omitempty"`
	LicenseNote          string              `json:"license_note,omitempty"`
	PortsJSON            string              `json:"ports_json,omitempty"`
}

// ServiceHealth is the persisted health observation for a service session.
type ServiceHealth struct {
	Status    string    `json:"status"` // healthy|unhealthy|starting
	CheckedAt time.Time `json:"checked_at"`
	Detail    string    `json:"detail,omitempty"`
}

func (h ServiceHealth) Valid() bool {
	return h.Status == "healthy" || h.Status == "unhealthy" || h.Status == "starting"
}

// ServiceSessionMetadata is the canonical JSON shape stored in
// sessions.metadata_json for service-backed sessions. It never contains
// secret material: secret_refs are vault credential IDs only.
type ServiceSessionMetadata struct {
	ServiceProfile string            `json:"service_profile"`
	Health         *ServiceHealth    `json:"health,omitempty"`
	Ports          []string          `json:"ports,omitempty"`
	Rotation       map[string]any    `json:"rotation,omitempty"`
	Listener       map[string]any    `json:"listener,omitempty"`
	Routes         []map[string]any  `json:"routes,omitempty"`
	SecretRefs     []string          `json:"secret_refs,omitempty"`
	Capabilities   []string          `json:"capabilities,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
}

// ValidateServiceProfile validates the strict service profile contract.
func ValidateServiceProfile(p ServiceProfile) error {
	if strings.TrimSpace(p.Name) == "" || strings.ContainsAny(p.Name, " \t\r\n/\\") {
		return fmt.Errorf("service profile name is required")
	}
	if !p.Kind.Valid() {
		return fmt.Errorf("service profile %q has invalid kind %q", p.Name, p.Kind)
	}
	if strings.TrimSpace(p.ImageRef) == "" {
		return fmt.Errorf("service profile %q image_ref is required", p.Name)
	}
	if p.TTLMinutes < 1 || p.TTLMinutes > 1440 {
		return fmt.Errorf("service profile %q ttl_minutes out of bounds", p.Name)
	}
	if strings.TrimSpace(p.StepUpClass) == "" {
		return fmt.Errorf("service profile %q step_up_class is required", p.Name)
	}
	if len(p.AllowedActions) == 0 {
		return fmt.Errorf("service profile %q must declare allowed actions", p.Name)
	}
	for _, capName := range p.RequiresCapabilities {
		if capName != "NET_RAW" && capName != "NET_ADMIN" {
			return fmt.Errorf("service profile %q capability %q is not allowlisted", p.Name, capName)
		}
	}
	return nil
}

// ServiceProfileFromSessionMetadata extracts the service_profile name from a
// session metadata JSON object.
func ServiceProfileFromSessionMetadata(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &meta); err != nil {
		return ""
	}
	var profile string
	_ = json.Unmarshal(meta["service_profile"], &profile)
	return strings.TrimSpace(profile)
}

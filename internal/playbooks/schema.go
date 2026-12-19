package playbooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const maxSpecBytes = 256 * 1024

// PlaybookSpec is the strict JSON playbook schema. Unknown fields are rejected
// by DecodeSpec/ParseSpec before validation.
type PlaybookSpec struct {
	Name           string              `json:"name"`
	Version        string              `json:"version"`
	Profile        string              `json:"profile"`
	Description    string              `json:"description"`
	Params         []PlaybookParam     `json:"params"`
	Techniques     []PlaybookTechnique `json:"techniques"`
	StopConditions []string            `json:"stop_conditions"`
	Cleanup        []string            `json:"cleanup"`
	Environment    string              `json:"environment"`
	License        string              `json:"license,omitempty"`
	LicenseNote    string              `json:"license_note,omitempty"`
}

// PlaybookParam declares one operator input. Credential references are IDs and
// never raw secrets; password-typed parameters are not supported.
type PlaybookParam struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Required bool     `json:"required"`
	Pattern  string   `json:"pattern,omitempty"`
	Enum     []string `json:"enum,omitempty"`
}

// PlaybookCleanupEntry is one cleanup obligation declared by a technique.
type PlaybookCleanupEntry struct {
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// PlaybookTechnique is one ATT&CK-mapped executable step.
type PlaybookTechnique struct {
	ID                   string                 `json:"id"`
	Tactic               string                 `json:"tactic"`
	Name                 string                 `json:"name"`
	NodeRole             string                 `json:"node_role"`
	Title                string                 `json:"title"`
	Instructions         string                 `json:"instructions"`
	ToolAllowlist        []string               `json:"tool_allowlist"`
	RequiresCapabilities []string               `json:"requires_capabilities"`
	RequiresCredentials  []string               `json:"requires_credentials"`
	Preconditions        []string               `json:"preconditions"`
	Inputs               map[string]any         `json:"inputs"`
	ExpectedEvidence     []string               `json:"expected_evidence"`
	Risk                 string                 `json:"risk"`
	ApprovalHint         string                 `json:"approval_hint"`
	StepUpClasses        []string               `json:"step_up_classes"`
	Cleanup              []PlaybookCleanupEntry `json:"cleanup"`
	Detection            []string               `json:"detection"`
	Verification         string                 `json:"verification"`
	DependsOn            []int                  `json:"depends_on,omitempty"`
}

// DecodeSpec strictly decodes a playbook spec (unknown fields, trailing data
// and oversize input rejected) without running validation.
func DecodeSpec(data []byte) (PlaybookSpec, error) {
	var spec PlaybookSpec
	if len(data) > maxSpecBytes {
		return spec, fmt.Errorf("playbook spec exceeds %d bytes", maxSpecBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return spec, fmt.Errorf("decode playbook spec: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return spec, errors.New("playbook spec contains trailing JSON data")
		}
		return spec, fmt.Errorf("decode playbook spec trailing data: %w", err)
	}
	return spec, nil
}

// ParseSpec strictly decodes and validates one playbook spec.
func ParseSpec(data []byte) (PlaybookSpec, error) {
	spec, err := DecodeSpec(data)
	if err != nil {
		return spec, err
	}
	if err := ValidateSpec(spec); err != nil {
		return spec, err
	}
	return spec, nil
}

// MarshalSpec returns the canonical compact JSON used for storage and content
// hashing.
func MarshalSpec(spec PlaybookSpec) ([]byte, error) {
	return json.Marshal(spec)
}

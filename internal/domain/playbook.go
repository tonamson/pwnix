package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// ATT&CK playbooks, playbook runs and the KB TTP/detection rows that back the
// U2 playbook layer. Specs and JSON columns never carry secret plaintext:
// credentials are referenced by vault credential_ref IDs only.

const (
	maxPlaybookSpecJSON  = 256 * 1024
	maxPlaybookText      = 4096
	maxPlaybookError     = 4096
	maxPlaybookJSONField = 16384
)

var (
	playbookNamePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)
	playbookVersionPattern = regexp.MustCompile(`^[0-9][A-Za-z0-9._-]{0,31}$`)
	playbookHashPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	attackTechniquePattern = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

// PlaybookTrust aliases the shared untrusted|derived|verified vocabulary.
type PlaybookTrust = CaseTrust

const (
	PlaybookTrustUntrusted = CaseTrustUntrusted
	PlaybookTrustDerived   = CaseTrustDerived
	PlaybookTrustVerified  = CaseTrustVerified
)

// PlaybookProfile is the operator-facing playbook family.
type PlaybookProfile string

const (
	PlaybookProfileWeb      PlaybookProfile = "web"
	PlaybookProfileAPT      PlaybookProfile = "apt"
	PlaybookProfileCloud    PlaybookProfile = "cloud"
	PlaybookProfileResearch PlaybookProfile = "research"
)

func (p PlaybookProfile) Valid() bool {
	switch p {
	case PlaybookProfileWeb, PlaybookProfileAPT, PlaybookProfileCloud, PlaybookProfileResearch:
		return true
	}
	return false
}

// Playbook is one versioned, compiled playbook catalog row.
type Playbook struct {
	ID             string
	Name           string
	Version        string
	Profile        PlaybookProfile
	Description    string
	SpecJSON       string
	License        string
	LicenseNote    string
	Trust          PlaybookTrust
	ProvenanceJSON string
	ContentHash    string
	Enabled        bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// EffectiveTrust normalizes the zero value to derived; embedded catalog rows
// and curator-derived rows are derived, never implicitly verified.
func (p Playbook) EffectiveTrust() PlaybookTrust {
	if p.Trust == "" {
		return PlaybookTrustDerived
	}
	return p.Trust
}

func (p Playbook) Validate() error {
	if err := validateTopologyID("playbook id", p.ID); err != nil {
		return err
	}
	if !playbookNamePattern.MatchString(p.Name) {
		return fmt.Errorf("playbook name %q must match %s", p.Name, playbookNamePattern)
	}
	if !playbookVersionPattern.MatchString(p.Version) {
		return fmt.Errorf("playbook version %q must match %s", p.Version, playbookVersionPattern)
	}
	if !p.Profile.Valid() {
		return fmt.Errorf("unknown playbook profile %q", p.Profile)
	}
	if err := validatePlaybookText("playbook description", p.Description, maxPlaybookText); err != nil {
		return err
	}
	if strings.TrimSpace(p.SpecJSON) == "" {
		return fmt.Errorf("playbook spec_json is required")
	}
	if len(p.SpecJSON) > maxPlaybookSpecJSON {
		return fmt.Errorf("playbook spec_json exceeds %d bytes", maxPlaybookSpecJSON)
	}
	if err := validatePlaybookJSONObject("playbook spec_json", p.SpecJSON); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("playbook license", p.License, 256); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("playbook license_note", p.LicenseNote, 1024); err != nil {
		return err
	}
	if !p.EffectiveTrust().Valid() {
		return fmt.Errorf("unknown playbook trust %q", p.Trust)
	}
	if err := validatePlaybookJSON("playbook provenance_json", p.ProvenanceJSON, "object"); err != nil {
		return err
	}
	if p.ContentHash != "" && !playbookHashPattern.MatchString(p.ContentHash) {
		return fmt.Errorf("playbook content_hash must be a lowercase sha256 hex digest")
	}
	if !p.UpdatedAt.IsZero() && !p.CreatedAt.IsZero() && p.UpdatedAt.Before(p.CreatedAt) {
		return fmt.Errorf("playbook updated_at precedes created_at")
	}
	return nil
}

// PlaybookRunStatus is the lifecycle of one playbook invocation.
type PlaybookRunStatus string

const (
	PlaybookRunPending   PlaybookRunStatus = "pending"
	PlaybookRunRunning   PlaybookRunStatus = "running"
	PlaybookRunCompleted PlaybookRunStatus = "completed"
	PlaybookRunFailed    PlaybookRunStatus = "failed"
	PlaybookRunStopped   PlaybookRunStatus = "stopped"
)

func (s PlaybookRunStatus) Valid() bool {
	switch s {
	case PlaybookRunPending, PlaybookRunRunning, PlaybookRunCompleted, PlaybookRunFailed, PlaybookRunStopped:
		return true
	}
	return false
}

func (s PlaybookRunStatus) Terminal() bool {
	switch s {
	case PlaybookRunCompleted, PlaybookRunFailed, PlaybookRunStopped:
		return true
	}
	return false
}

// PlaybookRun tracks one playbook invocation attached to an engine run.
type PlaybookRun struct {
	ID           string
	PlaybookID   string
	RunID        string
	EngagementID string
	Status       PlaybookRunStatus
	ParamsJSON   string
	Error        string
	StartedAt    time.Time
	EndedAt      time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func (r PlaybookRun) Validate() error {
	if err := validateTopologyID("playbook run id", r.ID); err != nil {
		return err
	}
	if err := validateTopologyID("playbook run playbook_id", r.PlaybookID); err != nil {
		return err
	}
	if strings.TrimSpace(r.EngagementID) == "" {
		return fmt.Errorf("playbook run engagement_id is required")
	}
	if r.RunID != "" && strings.TrimSpace(r.RunID) != r.RunID {
		return fmt.Errorf("playbook run run_id must not have surrounding whitespace")
	}
	if !r.Status.Valid() {
		return fmt.Errorf("unknown playbook run status %q", r.Status)
	}
	if err := validatePlaybookJSON("playbook run params_json", r.ParamsJSON, "object"); err != nil {
		return err
	}
	if err := validatePlaybookText("playbook run error", r.Error, maxPlaybookError); err != nil {
		return err
	}
	if !r.StartedAt.IsZero() && !r.EndedAt.IsZero() && r.EndedAt.Before(r.StartedAt) {
		return fmt.Errorf("playbook run ended_at precedes started_at")
	}
	return nil
}

// KB_TTP is one ATT&CK technique description with provenance for the KB.
type KB_TTP struct {
	ID                string
	TechniqueID       string
	Tactic            string
	Platform          string
	Name              string
	Description       string
	DetectionRefsJSON string
	PlaybookIDsJSON   string
	Source            string
	SourceURL         string
	SourceVersion     string
	License           string
	LicenseNote       string
	Trust             PlaybookTrust
	ProvenanceJSON    string
	ContentHash       string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

func (t KB_TTP) EffectiveTrust() PlaybookTrust {
	if t.Trust == "" {
		return PlaybookTrustUntrusted
	}
	return t.Trust
}

func (t KB_TTP) Validate() error {
	if err := validateTopologyID("kb ttp id", t.ID); err != nil {
		return err
	}
	if !attackTechniquePattern.MatchString(t.TechniqueID) {
		return fmt.Errorf("kb ttp technique_id %q must match %s", t.TechniqueID, attackTechniquePattern)
	}
	if err := validatePlaybookText("kb ttp tactic", t.Tactic, 128); err != nil {
		return err
	}
	if strings.TrimSpace(t.Platform) == "" {
		return fmt.Errorf("kb ttp platform is required")
	}
	if err := validatePlaybookText("kb ttp platform", t.Platform, 64); err != nil {
		return err
	}
	if strings.TrimSpace(t.Name) == "" {
		return fmt.Errorf("kb ttp name is required")
	}
	if err := validatePlaybookText("kb ttp name", t.Name, 512); err != nil {
		return err
	}
	if err := validatePlaybookText("kb ttp description", t.Description, maxPlaybookText); err != nil {
		return err
	}
	if err := validatePlaybookJSON("kb ttp detection_refs_json", t.DetectionRefsJSON, "array"); err != nil {
		return err
	}
	if err := validatePlaybookJSON("kb ttp playbook_ids_json", t.PlaybookIDsJSON, "array"); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("kb ttp source", t.Source, 128); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("kb ttp source_url", t.SourceURL, 2048); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("kb ttp source_version", t.SourceVersion, 128); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("kb ttp license", t.License, 256); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("kb ttp license_note", t.LicenseNote, 1024); err != nil {
		return err
	}
	if !t.EffectiveTrust().Valid() {
		return fmt.Errorf("unknown kb ttp trust %q", t.Trust)
	}
	if err := validatePlaybookJSON("kb ttp provenance_json", t.ProvenanceJSON, "object"); err != nil {
		return err
	}
	return validatePlaybookKBHash(t.ContentHash)
}

// DetectionRule is one detection/hunt rule mapped to an ATT&CK technique.
type DetectionRule struct {
	ID             string
	TechniqueID    string
	Source         string
	Name           string
	Description    string
	Content        string
	SourceURL      string
	SourceVersion  string
	License        string
	LicenseNote    string
	Trust          PlaybookTrust
	ProvenanceJSON string
	ContentHash    string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func (d DetectionRule) EffectiveTrust() PlaybookTrust {
	if d.Trust == "" {
		return PlaybookTrustUntrusted
	}
	return d.Trust
}

func (d DetectionRule) Validate() error {
	if err := validateTopologyID("detection rule id", d.ID); err != nil {
		return err
	}
	if !attackTechniquePattern.MatchString(d.TechniqueID) {
		return fmt.Errorf("detection rule technique_id %q must match %s", d.TechniqueID, attackTechniquePattern)
	}
	if strings.TrimSpace(d.Source) == "" {
		return fmt.Errorf("detection rule source is required")
	}
	if err := validatePlaybookText("detection rule source", d.Source, 128); err != nil {
		return err
	}
	if strings.TrimSpace(d.Name) == "" {
		return fmt.Errorf("detection rule name is required")
	}
	if err := validatePlaybookText("detection rule name", d.Name, 512); err != nil {
		return err
	}
	if err := validatePlaybookText("detection rule description", d.Description, maxPlaybookText); err != nil {
		return err
	}
	if err := validatePlaybookText("detection rule content", d.Content, maxPlaybookJSONField); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("detection rule source_url", d.SourceURL, 2048); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("detection rule source_version", d.SourceVersion, 128); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("detection rule license", d.License, 256); err != nil {
		return err
	}
	if err := validatePlaybookOptionalText("detection rule license_note", d.LicenseNote, 1024); err != nil {
		return err
	}
	if !d.EffectiveTrust().Valid() {
		return fmt.Errorf("unknown detection rule trust %q", d.Trust)
	}
	if err := validatePlaybookJSON("detection rule provenance_json", d.ProvenanceJSON, "object"); err != nil {
		return err
	}
	return validatePlaybookKBHash(d.ContentHash)
}

func validatePlaybookKBHash(hash string) error {
	if hash == "" {
		return nil
	}
	if !playbookHashPattern.MatchString(hash) {
		return fmt.Errorf("content_hash must be a lowercase sha256 hex digest")
	}
	return nil
}

func validatePlaybookText(field, v string, max int) error {
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if strings.ContainsRune(v, '\x00') {
		return fmt.Errorf("%s contains NUL", field)
	}
	for _, r := range v {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			return fmt.Errorf("%s contains control characters", field)
		}
	}
	return nil
}

func validatePlaybookOptionalText(field, v string, max int) error {
	if v == "" {
		return nil
	}
	return validatePlaybookText(field, v, max)
}

func validatePlaybookJSON(field, raw, want string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > maxPlaybookJSONField {
		return fmt.Errorf("%s exceeds %d bytes", field, maxPlaybookJSONField)
	}
	if !json.Valid([]byte(trimmed)) {
		return fmt.Errorf("%s is not valid JSON", field)
	}
	switch want {
	case "object":
		if trimmed[0] != '{' {
			return fmt.Errorf("%s must be a JSON object", field)
		}
	case "array":
		if trimmed[0] != '[' {
			return fmt.Errorf("%s must be a JSON array", field)
		}
	}
	return nil
}

func validatePlaybookJSONObject(field, raw string) error {
	return validatePlaybookJSON(field, raw, "object")
}

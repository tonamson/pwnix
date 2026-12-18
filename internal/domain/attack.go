package domain

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// ATT&CK / persistence / cleanup domain types (V2 U1 Task 10).
//
// These records never carry secret plaintext. JSON columns are bounded,
// top-level typed objects/arrays, and reject obvious secret-like object keys
// as defense in depth; secret material belongs in the vault and is referenced
// only by credential_ref IDs.

const maxAttackTextLen = 8192

// RollbackStatus is the lifecycle of rolling back an installed persistence
// item. pending is the default; done and not_required are terminal; failed
// may be retried (back to pending or directly done).
type RollbackStatus string

const (
	RollbackStatusPending     RollbackStatus = "pending"
	RollbackStatusDone        RollbackStatus = "done"
	RollbackStatusFailed      RollbackStatus = "failed"
	RollbackStatusNotRequired RollbackStatus = "not_required"
)

func (s RollbackStatus) Valid() bool {
	switch s {
	case RollbackStatusPending, RollbackStatusDone, RollbackStatusFailed, RollbackStatusNotRequired:
		return true
	}
	return false
}

func (s RollbackStatus) Terminal() bool {
	return s == RollbackStatusDone || s == RollbackStatusNotRequired
}

var rollbackTransitions = map[RollbackStatus][]RollbackStatus{
	RollbackStatusPending:     {RollbackStatusDone, RollbackStatusFailed, RollbackStatusNotRequired},
	RollbackStatusFailed:      {RollbackStatusPending, RollbackStatusDone, RollbackStatusNotRequired},
	RollbackStatusDone:        {},
	RollbackStatusNotRequired: {},
}

// CanTransitionTo reports whether next is a legal rollback status change.
// Staying in the same status is allowed (idempotent updates).
func (s RollbackStatus) CanTransitionTo(next RollbackStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range rollbackTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

// CleanupKind identifies what a cleanup action removes or undoes.
type CleanupKind string

const (
	CleanupKindSession       CleanupKind = "session"
	CleanupKindPersistence   CleanupKind = "persistence"
	CleanupKindAccount       CleanupKind = "account"
	CleanupKindCloudResource CleanupKind = "cloud_resource"
	CleanupKindFile          CleanupKind = "file"
	CleanupKindDNS           CleanupKind = "dns"
	CleanupKindOther         CleanupKind = "other"
)

func (k CleanupKind) Valid() bool {
	switch k {
	case CleanupKindSession, CleanupKindPersistence, CleanupKindAccount,
		CleanupKindCloudResource, CleanupKindFile, CleanupKindDNS, CleanupKindOther:
		return true
	}
	return false
}

// CleanupStatus is the lifecycle state of a cleanup action.
type CleanupStatus string

const (
	CleanupStatusPending CleanupStatus = "pending"
	CleanupStatusRunning CleanupStatus = "running"
	CleanupStatusDone    CleanupStatus = "done"
	CleanupStatusFailed  CleanupStatus = "failed"
	CleanupStatusSkipped CleanupStatus = "skipped"
)

func (s CleanupStatus) Valid() bool {
	switch s {
	case CleanupStatusPending, CleanupStatusRunning, CleanupStatusDone, CleanupStatusFailed, CleanupStatusSkipped:
		return true
	}
	return false
}

func (s CleanupStatus) Terminal() bool {
	return s == CleanupStatusDone || s == CleanupStatusFailed || s == CleanupStatusSkipped
}

// pending -> running -> done/failed is the normal execution path; skipping is
// possible from pending or running. done/failed/skipped are terminal, while
// staying in the same status is allowed for idempotent attestation updates.
var cleanupTransitions = map[CleanupStatus][]CleanupStatus{
	CleanupStatusPending: {CleanupStatusRunning, CleanupStatusSkipped},
	CleanupStatusRunning: {CleanupStatusDone, CleanupStatusFailed, CleanupStatusSkipped},
	CleanupStatusDone:    {},
	CleanupStatusFailed:  {},
	CleanupStatusSkipped: {},
}

func (s CleanupStatus) CanTransitionTo(next CleanupStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range cleanupTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

// AttackStep is one ATT&CK technique observation in a run's attack timeline.
type AttackStep struct {
	ID              string    `json:"id"`
	EngagementID    string    `json:"engagement_id"`
	RunID           string    `json:"run_id"`
	NodeID          string    `json:"node_id"`
	EventID         string    `json:"event_id"`
	InvocationID    string    `json:"invocation_id"`
	SessionID       string    `json:"session_id"`
	Tactic          string    `json:"tactic"`
	TechniqueID     string    `json:"technique_id"`
	TechniqueName   string    `json:"technique_name"`
	Platform        string    `json:"platform"`
	Target          string    `json:"target"`
	Outcome         string    `json:"outcome"`
	Timestamp       time.Time `json:"timestamp"`
	EvidenceRefJSON string    `json:"evidence_ref_json"`
}

func (s AttackStep) Validate() error {
	if err := validateAttackID("attack step id", s.ID); err != nil {
		return err
	}
	if err := validateAttackID("attack step engagement_id", s.EngagementID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"attack step run_id":        s.RunID,
		"attack step node_id":       s.NodeID,
		"attack step event_id":      s.EventID,
		"attack step invocation_id": s.InvocationID,
		"attack step session_id":    s.SessionID,
	} {
		if err := validateOptionalAttackID(field, v); err != nil {
			return err
		}
	}
	if !ValidAttackTechniqueID(s.TechniqueID) {
		return fmt.Errorf("attack step technique_id %q is invalid", s.TechniqueID)
	}
	if err := validateAttackRequiredText("attack step tactic", s.Tactic); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"attack step technique_name": s.TechniqueName,
		"attack step platform":       s.Platform,
		"attack step target":         s.Target,
		"attack step outcome":        s.Outcome,
	} {
		if err := validateAttackText(field, v); err != nil {
			return err
		}
	}
	return validateAttackJSON("attack step evidence_ref_json", s.EvidenceRefJSON, "array")
}

// PersistenceItem is a host/account/cloud persistence mechanism that must be
// rolled back and attested during cleanup.
type PersistenceItem struct {
	ID                string         `json:"id"`
	EngagementID      string         `json:"engagement_id"`
	RunID             string         `json:"run_id"`
	TechniqueID       string         `json:"technique_id"`
	Target            string         `json:"target"`
	Description       string         `json:"description"`
	ArtifactID        string         `json:"artifact_id"`
	InstalledAt       time.Time      `json:"installed_at"`
	CleanupActionID   string         `json:"cleanup_action_id"`
	RollbackStatus    RollbackStatus `json:"rollback_status"`
	DetectionGuidance string         `json:"detection_guidance"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

func (p PersistenceItem) Validate() error {
	if err := validateAttackID("persistence item id", p.ID); err != nil {
		return err
	}
	if err := validateAttackID("persistence item engagement_id", p.EngagementID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"persistence item run_id":            p.RunID,
		"persistence item artifact_id":       p.ArtifactID,
		"persistence item cleanup_action_id": p.CleanupActionID,
	} {
		if err := validateOptionalAttackID(field, v); err != nil {
			return err
		}
	}
	if !ValidAttackTechniqueID(p.TechniqueID) {
		return fmt.Errorf("persistence item technique_id %q is invalid", p.TechniqueID)
	}
	if err := validateAttackRequiredText("persistence item target", p.Target); err != nil {
		return err
	}
	if !p.RollbackStatus.Valid() {
		return fmt.Errorf("unknown persistence rollback_status %q", p.RollbackStatus)
	}
	for field, v := range map[string]string{
		"persistence item description":        p.Description,
		"persistence item detection_guidance": p.DetectionGuidance,
	} {
		if err := validateAttackText(field, v); err != nil {
			return err
		}
	}
	return nil
}

// CleanupAction is one registered cleanup obligation for a run.
type CleanupAction struct {
	ID               string        `json:"id"`
	EngagementID     string        `json:"engagement_id"`
	RunID            string        `json:"run_id"`
	Kind             CleanupKind   `json:"kind"`
	TargetRef        string        `json:"target_ref"`
	CommandJSON      string        `json:"command_json"`
	Status           CleanupStatus `json:"status"`
	ResultArtifactID string        `json:"result_artifact_id"`
	AttestationJSON  string        `json:"attestation_json"`
	CreatedAt        time.Time     `json:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at"`
}

func (a CleanupAction) Validate() error {
	if err := validateAttackID("cleanup action id", a.ID); err != nil {
		return err
	}
	if err := validateAttackID("cleanup action engagement_id", a.EngagementID); err != nil {
		return err
	}
	if err := validateOptionalAttackID("cleanup action run_id", a.RunID); err != nil {
		return err
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("unknown cleanup kind %q", a.Kind)
	}
	if err := validateAttackRequiredText("cleanup action target_ref", a.TargetRef); err != nil {
		return err
	}
	if !a.Status.Valid() {
		return fmt.Errorf("unknown cleanup status %q", a.Status)
	}
	if err := validateOptionalAttackID("cleanup action result_artifact_id", a.ResultArtifactID); err != nil {
		return err
	}
	if err := validateAttackJSON("cleanup action command_json", a.CommandJSON, "object"); err != nil {
		return err
	}
	return validateAttackJSON("cleanup action attestation_json", a.AttestationJSON, "object")
}

// ValidAttackTechniqueID reports whether id is a syntactically valid MITRE
// ATT&CK technique ID (T#### or T####.###).
func ValidAttackTechniqueID(id string) bool {
	if len(id) != 5 && len(id) != 9 {
		return false
	}
	if id[0] != 'T' {
		return false
	}
	for i := 1; i < 5; i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	if len(id) == 9 {
		if id[5] != '.' {
			return false
		}
		for i := 6; i < 9; i++ {
			if id[i] < '0' || id[i] > '9' {
				return false
			}
		}
	}
	return true
}

// --- Validation helpers shared by attack.go / research.go ---

func validateAttackID(field, v string) error {
	return validateTopologyID(field, v)
}

func validateOptionalAttackID(field, v string) error {
	if v == "" {
		return nil
	}
	return validateAttackID(field, v)
}

func validateAttackRequiredText(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return validateAttackText(field, v)
}

func validateAttackText(field, v string) error {
	if len(v) > maxAttackTextLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxAttackTextLen)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range v {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

// validateAttackJSON accepts an empty string (the store normalizes it to the
// column default) or a bounded JSON value whose top level is want, and rejects
// obvious secret-like object keys.
func validateAttackJSON(field, raw, want string) error {
	if err := validateTopologyJSON(field, raw, want); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var value any
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		return fmt.Errorf("%s is not valid JSON", field)
	}
	return validateNoSecretKeys(field, value, 0)
}

func validateNoSecretKeys(field string, value any, depth int) error {
	if depth > 16 {
		return fmt.Errorf("%s exceeds maximum JSON depth", field)
	}
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if isSecretLikeJSONKey(key) {
				return fmt.Errorf("%s contains secret-like key %q", field, key)
			}
			if err := validateNoSecretKeys(field, item, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := validateNoSecretKeys(field, item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func isSecretLikeJSONKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "secret", "password", "passwd", "token", "api_key", "apikey",
		"access_token", "refresh_token", "private_key", "client_secret",
		"secret_key", "aws_secret_access_key":
		return true
	}
	for _, suffix := range []string{"_secret", "_password", "_passwd", "_token", "_private_key", "_api_key"} {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

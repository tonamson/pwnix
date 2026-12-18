package domain

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Session domain types (V2 U1).
//
// Provider mapping: the APT design spec names the container-backed provider
// "container"; SessionProviderDind is its canonical persisted value.
// ParseSessionProvider accepts "container" as an alias and returns "dind"
// ("qemu" and "cloud" map 1:1). The alias is never persisted.
//
// Session.MetadataJSON is a free-form JSON object. The optional "secret_refs"
// key (SessionMetadataSecretRefsKey) is an array of credential_ref IDs (vault
// credential IDs). Each ref adapts 1:1 to a runtime SecretBinding
// (runtime.SecretBinding{CredentialID: ref, ...}); there is no separate
// binding format.

const (
	maxSessionIDLen      = 128
	maxSessionTextLen    = 1024
	maxSessionJSON       = 64 * 1024
	maxSessionSecretRefs = 32
)

// SessionProvider is the backing runtime of a session.
type SessionProvider string

const (
	SessionProviderDind  SessionProvider = "dind"
	SessionProviderQemu  SessionProvider = "qemu"
	SessionProviderCloud SessionProvider = "cloud"
)

// SessionProviderSpecContainer is the provider name used by the V2 spec for
// the container runtime. It is an alias for SessionProviderDind and is never
// persisted.
const SessionProviderSpecContainer = "container"

func (p SessionProvider) Valid() bool {
	switch p {
	case SessionProviderDind, SessionProviderQemu, SessionProviderCloud:
		return true
	}
	return false
}

// ParseSessionProvider maps a spec/runtime provider name to its canonical
// persisted value: "container" (spec alias) -> "dind", while "dind", "qemu"
// and "cloud" map 1:1. Unknown names (including the empty string) are
// rejected.
func ParseSessionProvider(raw string) (SessionProvider, error) {
	switch raw {
	case SessionProviderSpecContainer:
		return SessionProviderDind, nil
	case string(SessionProviderDind), string(SessionProviderQemu), string(SessionProviderCloud):
		return SessionProvider(raw), nil
	}
	return "", fmt.Errorf("unknown session provider %q", raw)
}

// SessionKind is what a session is used for.
type SessionKind string

const (
	SessionKindShell       SessionKind = "shell"
	SessionKindService     SessionKind = "service"
	SessionKindC2          SessionKind = "c2"
	SessionKindPivot       SessionKind = "pivot"
	SessionKindVM          SessionKind = "vm"
	SessionKindCloudRunner SessionKind = "cloud_runner"
)

func (k SessionKind) Valid() bool {
	switch k {
	case SessionKindShell, SessionKindService, SessionKindC2, SessionKindPivot, SessionKindVM, SessionKindCloudRunner:
		return true
	}
	return false
}

// SessionStatus is the session lifecycle state.
type SessionStatus string

const (
	SessionStatusCreating SessionStatus = "creating"
	SessionStatusRunning  SessionStatus = "running"
	SessionStatusStopped  SessionStatus = "stopped"
	SessionStatusFailed   SessionStatus = "failed"
	SessionStatusCleaned  SessionStatus = "cleaned"
)

func (s SessionStatus) Valid() bool {
	switch s {
	case SessionStatusCreating, SessionStatusRunning, SessionStatusStopped, SessionStatusFailed, SessionStatusCleaned:
		return true
	}
	return false
}

// sessionTransitions is the documented session lifecycle. cleaned is
// terminal; stopped sessions may be restarted and failed sessions retried.
var sessionTransitions = map[SessionStatus][]SessionStatus{
	SessionStatusCreating: {SessionStatusRunning, SessionStatusStopped, SessionStatusFailed, SessionStatusCleaned},
	SessionStatusRunning:  {SessionStatusStopped, SessionStatusFailed, SessionStatusCleaned},
	SessionStatusStopped:  {SessionStatusRunning, SessionStatusCleaned},
	SessionStatusFailed:   {SessionStatusCreating, SessionStatusRunning, SessionStatusStopped, SessionStatusCleaned},
	SessionStatusCleaned:  {},
}

// CanTransitionTo reports whether next is a legal session status change.
// Staying in the same status is allowed (idempotent metadata updates).
func (s SessionStatus) CanTransitionTo(next SessionStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range sessionTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

// Session is one runtime workload (container, VM or cloud runner) belonging to
// an engagement.
type Session struct {
	ID              string          `json:"id"`
	EngagementID    string          `json:"engagement_id"`
	RunID           string          `json:"run_id"`
	NodeID          string          `json:"node_id"`
	Provider        SessionProvider `json:"provider"`
	Kind            SessionKind     `json:"kind"`
	Status          SessionStatus   `json:"status"`
	NetworkID       string          `json:"network_id"`
	SegmentID       string          `json:"segment_id"`
	ImageRef        string          `json:"image_ref"`
	ContainerID     string          `json:"container_id"`
	VMID            string          `json:"vm_id"`
	ExpiresAt       time.Time       `json:"expires_at"`
	CleanupSpecJSON string          `json:"cleanup_spec_json"`
	MetadataJSON    string          `json:"metadata_json"`
	LogsArtifactID  string          `json:"logs_artifact_id"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	StoppedAt       time.Time       `json:"stopped_at"`
}

// SessionMetadataSecretRefsKey is the MetadataJSON key holding credential_ref
// IDs that the runtime adapts 1:1 to SecretBindings.
const SessionMetadataSecretRefsKey = "secret_refs"

// SecretRefs returns the credential_ref IDs stored under metadata_json
// "secret_refs". A missing key (or null) returns an empty slice. The value
// must be an array of bounded, non-empty ID strings.
func (s Session) SecretRefs() ([]string, error) {
	trimmed := strings.TrimSpace(s.MetadataJSON)
	if trimmed == "" || trimmed == "{}" {
		return nil, nil
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &meta); err != nil {
		return nil, fmt.Errorf("session metadata_json must be a JSON object")
	}
	raw, ok := meta[SessionMetadataSecretRefsKey]
	if !ok {
		return nil, nil
	}
	var refs []string
	if err := json.Unmarshal(raw, &refs); err != nil {
		return nil, fmt.Errorf("session metadata %q must be an array of credential_ref strings", SessionMetadataSecretRefsKey)
	}
	if len(refs) > maxSessionSecretRefs {
		return nil, fmt.Errorf("session metadata %q exceeds %d entries", SessionMetadataSecretRefsKey, maxSessionSecretRefs)
	}
	for i, ref := range refs {
		if err := validateSessionID(fmt.Sprintf("session metadata %s[%d]", SessionMetadataSecretRefsKey, i), ref); err != nil {
			return nil, err
		}
	}
	return refs, nil
}

func (s Session) Validate() error {
	if err := validateSessionID("session id", s.ID); err != nil {
		return err
	}
	if err := validateSessionID("session engagement_id", s.EngagementID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"session run_id":           s.RunID,
		"session node_id":          s.NodeID,
		"session network_id":       s.NetworkID,
		"session segment_id":       s.SegmentID,
		"session container_id":     s.ContainerID,
		"session vm_id":            s.VMID,
		"session logs_artifact_id": s.LogsArtifactID,
	} {
		if err := validateOptionalSessionID(field, v); err != nil {
			return err
		}
	}
	if !s.Provider.Valid() {
		return fmt.Errorf("unknown session provider %q", s.Provider)
	}
	if !s.Kind.Valid() {
		return fmt.Errorf("unknown session kind %q", s.Kind)
	}
	if !s.Status.Valid() {
		return fmt.Errorf("unknown session status %q", s.Status)
	}
	// An empty image_ref is allowed only for cloud, where the provider manages the image.
	switch s.Provider {
	case SessionProviderDind, SessionProviderQemu:
		if strings.TrimSpace(s.ImageRef) == "" {
			return fmt.Errorf("session image_ref is required for provider %q", s.Provider)
		}
	}
	if err := validateSessionText("session image_ref", s.ImageRef); err != nil {
		return err
	}
	if err := validateSessionJSON("session cleanup_spec_json", s.CleanupSpecJSON, "object"); err != nil {
		return err
	}
	if err := validateSessionJSON("session metadata_json", s.MetadataJSON, "object"); err != nil {
		return err
	}
	if _, err := s.SecretRefs(); err != nil {
		return err
	}
	return nil
}

// SessionActionStatus is the lifecycle state of one action executed inside a
// session.
type SessionActionStatus string

const (
	SessionActionPending SessionActionStatus = "pending"
	SessionActionRunning SessionActionStatus = "running"
	SessionActionDone    SessionActionStatus = "done"
	SessionActionFailed  SessionActionStatus = "failed"
	SessionActionDenied  SessionActionStatus = "denied"
)

func (s SessionActionStatus) Valid() bool {
	switch s {
	case SessionActionPending, SessionActionRunning, SessionActionDone, SessionActionFailed, SessionActionDenied:
		return true
	}
	return false
}

func (s SessionActionStatus) Terminal() bool {
	return s == SessionActionDone || s == SessionActionFailed || s == SessionActionDenied
}

// sessionActionTransitions is the documented action lifecycle. done, failed
// and denied are terminal.
var sessionActionTransitions = map[SessionActionStatus][]SessionActionStatus{
	SessionActionPending: {SessionActionRunning, SessionActionDone, SessionActionFailed, SessionActionDenied},
	SessionActionRunning: {SessionActionDone, SessionActionFailed, SessionActionDenied},
	SessionActionDone:    {},
	SessionActionFailed:  {},
	SessionActionDenied:  {},
}

// CanTransitionTo reports whether next is a legal action status change.
// Staying in the same status is allowed (idempotent metadata updates).
func (s SessionActionStatus) CanTransitionTo(next SessionActionStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range sessionActionTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

// SessionAction is one recorded operation (exec, upload, listener, ...) inside
// a session. InputJSON never contains secret plaintext; secrets travel as
// credential_ref IDs resolved by the vault at execution time.
type SessionAction struct {
	ID               string              `json:"id"`
	SessionID        string              `json:"session_id"`
	RunID            string              `json:"run_id"`
	NodeID           string              `json:"node_id"`
	ApprovalID       string              `json:"approval_id"`
	Action           string              `json:"action"`
	InputJSON        string              `json:"input_json"`
	OutputArtifactID string              `json:"output_artifact_id"`
	Status           SessionActionStatus `json:"status"`
	Error            string              `json:"error"`
	StartedAt        time.Time           `json:"started_at"`
	EndedAt          time.Time           `json:"ended_at"`
	CreatedAt        time.Time           `json:"created_at"`
}

func (a SessionAction) Validate() error {
	if err := validateSessionID("session action id", a.ID); err != nil {
		return err
	}
	if err := validateSessionID("session action session_id", a.SessionID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"session action run_id":             a.RunID,
		"session action node_id":            a.NodeID,
		"session action approval_id":        a.ApprovalID,
		"session action output_artifact_id": a.OutputArtifactID,
	} {
		if err := validateOptionalSessionID(field, v); err != nil {
			return err
		}
	}
	if strings.TrimSpace(a.Action) == "" {
		return fmt.Errorf("session action action is required")
	}
	if err := validateSessionText("session action action", a.Action); err != nil {
		return err
	}
	if !a.Status.Valid() {
		return fmt.Errorf("unknown session action status %q", a.Status)
	}
	if err := validateSessionJSON("session action input_json", a.InputJSON, "object"); err != nil {
		return err
	}
	if err := validateSessionText("session action error", a.Error); err != nil {
		return err
	}
	if !a.StartedAt.IsZero() && !a.EndedAt.IsZero() && a.EndedAt.Before(a.StartedAt) {
		return fmt.Errorf("session action ended_at is before started_at")
	}
	return nil
}

// --- Validation helpers ---

func validateSessionID(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(v) > maxSessionIDLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxSessionIDLen)
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return validateSessionText(field, v)
}

func validateOptionalSessionID(field, v string) error {
	if v == "" {
		return nil
	}
	return validateSessionID(field, v)
}

// validateSessionText rejects invalid UTF-8, NUL and other control characters
// (tab/newline/CR are allowed in free text).
func validateSessionText(field, v string) error {
	if len(v) > maxSessionTextLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxSessionTextLen)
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

// validateSessionJSON accepts an empty string (the store normalizes it to the
// column default) or a bounded JSON value whose top level is want ("object" or
// "array").
func validateSessionJSON(field, raw, want string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > maxSessionJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, maxSessionJSON)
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

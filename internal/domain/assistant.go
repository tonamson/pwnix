package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Global site assistant domain contract. Threads are independent of
// engagements; context is an advisory whitelist, never authorization. An
// assistant action is a proposal only: the model creates it, the operator
// confirms it, and the API executor is solely responsible for mutations.

const (
	AssistantRoleOperator  = "operator"
	AssistantRoleAssistant = "assistant"

	AssistantMaxTitleRunes   = 200
	AssistantMaxTextRunes    = 8000
	AssistantMaxContextBytes = 4096
	AssistantMaxContextKeys  = 20

	AssistantActionPending    = "pending"
	AssistantActionExecuting  = "executing"
	AssistantActionSucceeded  = "succeeded"
	AssistantActionFailed     = "failed"
	AssistantActionRejected   = "rejected"
	AssistantActionExpired    = "expired"
	AssistantActionSuperseded = "superseded"

	AssistantActionTTL = 15 * time.Minute

	AssistantSummaryMaxFields      = 64
	AssistantSummaryMaxBytes       = 16 * 1024
	AssistantSummaryMaxValueRunes  = 2048
	AssistantSummaryMaxTargetLabel = 200
)

const (
	AssistantActionEngagementCreate   = "engagement.create"
	AssistantActionEngagementUpdate   = "engagement.update"
	AssistantActionEngagementActivate = "engagement.activate"
	AssistantActionEngagementArchive  = "engagement.archive"
	AssistantActionScopeAdd           = "scope.add"
	AssistantActionScopeDelete        = "scope.delete"
	AssistantActionPolicyUpdate       = "policy.update"
	AssistantActionRunStart           = "run.start"
	AssistantActionPlaybookRun        = "playbook.run"
	AssistantActionReportRequest      = "report.request"
	AssistantActionRunControl         = "run.control"
	AssistantActionCleanupPropose     = "cleanup.propose"
)

const (
	AssistantActionTargetEngagement = "engagement"
	AssistantActionTargetScope      = "scope"
	AssistantActionTargetPolicy     = "policy"
	AssistantActionTargetRun        = "run"
	AssistantActionTargetPlaybook   = "playbook"
	AssistantActionTargetReport     = "report"
	AssistantActionTargetCleanup    = "cleanup"
)

// Assistant context keys. Unknown keys are rejected rather than ignored so a
// client cannot smuggle authority or prompt data through the context map.
var assistantContextKeys = map[string]bool{
	"page_path":      true,
	"locale":         true,
	"engagement_id":  true,
	"run_id":         true,
	"finding_id":     true,
	"cve_id":         true,
	"approval_id":    true,
	"loot_id":        true,
	"curator_run_id": true,
	"asset_id":       true,
	"selected_tab":   true,
}

var (
	ErrAssistantInvalidContext = errors.New("invalid_context")
	ErrAssistantInvalidTitle   = errors.New("invalid_title")
	ErrAssistantInvalidText    = errors.New("invalid_text")
	ErrAssistantInvalidCursor  = errors.New("invalid_cursor")
	ErrAssistantSummaryInvalid = errors.New("summary_incomplete")
	// ErrAssistantSummaryIncomplete is a compatibility alias for callers that
	// name the summary_incomplete error directly.
	ErrAssistantSummaryIncomplete = ErrAssistantSummaryInvalid
)

var (
	assistantIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	assistantCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

var assistantActionTypes = map[string]bool{
	AssistantActionEngagementCreate:   true,
	AssistantActionEngagementUpdate:   true,
	AssistantActionEngagementActivate: true,
	AssistantActionEngagementArchive:  true,
	AssistantActionScopeAdd:           true,
	AssistantActionScopeDelete:        true,
	AssistantActionPolicyUpdate:       true,
	AssistantActionRunStart:           true,
	AssistantActionPlaybookRun:        true,
	AssistantActionReportRequest:      true,
	AssistantActionRunControl:         true,
	AssistantActionCleanupPropose:     true,
}

var assistantActionStatuses = map[string]bool{
	AssistantActionPending:    true,
	AssistantActionExecuting:  true,
	AssistantActionSucceeded:  true,
	AssistantActionFailed:     true,
	AssistantActionRejected:   true,
	AssistantActionExpired:    true,
	AssistantActionSuperseded: true,
}

var assistantTargetKinds = map[string]bool{
	AssistantActionTargetEngagement: true,
	AssistantActionTargetScope:      true,
	AssistantActionTargetPolicy:     true,
	AssistantActionTargetRun:        true,
	AssistantActionTargetPlaybook:   true,
	AssistantActionTargetReport:     true,
	AssistantActionTargetCleanup:    true,
}

var assistantConsequenceKeys = map[string]bool{
	"createsDraft":               true,
	"updatesFields":              true,
	"activates":                  true,
	"archives":                   true,
	"addsScope":                  true,
	"deletesScope":               true,
	"updatesPolicy":              true,
	"startsRun":                  true,
	"startsPlaybook":             true,
	"requestsReport":             true,
	"controlsRun":                true,
	"cleanupAdvisory":            true,
	"existingApprovalsApply":     true,
	"authorizationWindowApplies": true,
	"capsApply":                  true,
}

// ValidAssistantActionType reports whether actionType is a supported proposal
// type. The set is closed: no confirm/execute action is ever a tool action.
func ValidAssistantActionType(actionType string) bool {
	return assistantActionTypes[actionType]
}

// ValidAssistantActionStatus reports whether status is a supported action
// lifecycle state.
func ValidAssistantActionStatus(status string) bool {
	return assistantActionStatuses[status]
}

type AssistantThread struct {
	ID          string
	Title       string
	ContextJSON string
	// EngagementID is the engagement this thread created via a confirmed
	// engagement.create action, empty if the thread never created one. It binds
	// the global assistant conversation to an engagement so Supervisor Chat can
	// surface it.
	EngagementID string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type AssistantOperatorContent struct {
	Text   string   `json:"text"`
	Images []string `json:"images,omitempty"`
}

type AssistantMessage struct {
	ID            string
	ThreadID      string
	Role          string
	ContentJSON   string
	ContextJSON   string
	UsageRecordID string
	CreatedAt     time.Time
}

type AssistantAction struct {
	ID               string
	ThreadID         string
	RequestMessageID string
	ReplyMessageID   string
	ContextJSON      string
	ActionType       string
	TargetKey        string
	Status           string
	PayloadJSON      string
	PayloadHash      string
	SummaryJSON      string
	ResultJSON       string
	ErrorCode        string
	ErrorMessage     string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	ExpiresAt        time.Time
	ConfirmedAt      time.Time
	ExecutedAt       time.Time
	ConfirmedBy      string
}

type AssistantCursor struct {
	CreatedAt time.Time
	ID        string
}

// Encode returns an opaque cursor token. Callers must treat it as a black box.
func (c AssistantCursor) Encode() string {
	if c.CreatedAt.IsZero() && strings.TrimSpace(c.ID) == "" {
		return ""
	}
	raw := c.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + c.ID
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// ParseAssistantCursor decodes a cursor produced by Encode. Invalid or
// truncated cursor values fail closed with ErrAssistantInvalidCursor.
func ParseAssistantCursor(raw string) (AssistantCursor, error) {
	if strings.TrimSpace(raw) == "" {
		return AssistantCursor{}, fmt.Errorf("%w: empty", ErrAssistantInvalidCursor)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return AssistantCursor{}, fmt.Errorf("%w: encoding", ErrAssistantInvalidCursor)
	}
	parts := strings.SplitN(string(decoded), "|", 2)
	if len(parts) != 2 || parts[1] == "" {
		return AssistantCursor{}, fmt.Errorf("%w: shape", ErrAssistantInvalidCursor)
	}
	createdAt, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil || createdAt.IsZero() {
		return AssistantCursor{}, fmt.Errorf("%w: timestamp", ErrAssistantInvalidCursor)
	}
	return AssistantCursor{CreatedAt: createdAt.UTC(), ID: parts[1]}, nil
}

// NormalizeAssistantContext validates a whitelisted string map and returns the
// canonical JSON object (map keys are sorted by encoding/json). Empty or null
// input becomes "{}"; any other non-object input fails closed.
func NormalizeAssistantContext(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage(`{}`), nil
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: context must be a JSON object", ErrAssistantInvalidContext)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &object); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAssistantInvalidContext, err)
	}
	if object == nil {
		object = map[string]json.RawMessage{}
	}
	norm := make(map[string]string, len(object))
	for key, rawValue := range object {
		if !assistantContextKeys[key] {
			return nil, fmt.Errorf("%w: unknown key %q", ErrAssistantInvalidContext, key)
		}
		var value string
		if err := json.Unmarshal(rawValue, &value); err != nil {
			return nil, fmt.Errorf("%w: %s must be a string", ErrAssistantInvalidContext, key)
		}
		switch key {
		case "page_path":
			if err := validateAssistantPagePath(value); err != nil {
				return nil, err
			}
		case "locale":
			if value != "en" && value != "vi" {
				return nil, fmt.Errorf("%w: locale", ErrAssistantInvalidContext)
			}
		case "selected_tab":
			if value != "policy" && value != "approvals" {
				return nil, fmt.Errorf("%w: selected_tab", ErrAssistantInvalidContext)
			}
		case "cve_id":
			value = strings.ToUpper(strings.TrimSpace(value))
			if !assistantCVEPattern.MatchString(value) {
				return nil, fmt.Errorf("%w: cve_id", ErrAssistantInvalidContext)
			}
		default:
			if !assistantIDPattern.MatchString(value) {
				return nil, fmt.Errorf("%w: %s", ErrAssistantInvalidContext, key)
			}
		}
		norm[key] = value
	}
	if len(norm) > AssistantMaxContextKeys {
		return nil, fmt.Errorf("%w: too many keys", ErrAssistantInvalidContext)
	}
	encoded, err := json.Marshal(norm)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAssistantInvalidContext, err)
	}
	if len(encoded) > AssistantMaxContextBytes {
		return nil, fmt.Errorf("%w: context exceeds %d bytes", ErrAssistantInvalidContext, AssistantMaxContextBytes)
	}
	return json.RawMessage(encoded), nil
}

func validateAssistantPagePath(value string) error {
	if value == "" || !strings.HasPrefix(value, "/") {
		return fmt.Errorf("%w: page_path must start with /", ErrAssistantInvalidContext)
	}
	if len(value) > 256 {
		return fmt.Errorf("%w: page_path exceeds 256 bytes", ErrAssistantInvalidContext)
	}
	if strings.Contains(value, "//") || strings.Contains(value, "://") {
		return fmt.Errorf("%w: page_path must be a relative path", ErrAssistantInvalidContext)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: page_path is not valid UTF-8", ErrAssistantInvalidContext)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: page_path contains a control character", ErrAssistantInvalidContext)
		}
	}
	return nil
}

// ValidateAssistantTitle trims and validates an operator-facing thread title.
// Empty titles are allowed; they are filled from the first message by the API.
func ValidateAssistantTitle(title string) (string, error) {
	title = strings.TrimSpace(title)
	if utf8.RuneCountInString(title) > AssistantMaxTitleRunes {
		return "", fmt.Errorf("%w: title exceeds %d runes", ErrAssistantInvalidTitle, AssistantMaxTitleRunes)
	}
	if !utf8.ValidString(title) {
		return "", fmt.Errorf("%w: title is not valid UTF-8", ErrAssistantInvalidTitle)
	}
	for _, r := range title {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: title contains a control character", ErrAssistantInvalidTitle)
		}
	}
	return title, nil
}

// ValidateAssistantText trims and validates operator/assistant chat text.
// Newlines, tabs and carriage returns are allowed; whitespace-only text is not.
func ValidateAssistantText(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", fmt.Errorf("%w: text is required", ErrAssistantInvalidText)
	}
	if utf8.RuneCountInString(text) > AssistantMaxTextRunes {
		return "", fmt.Errorf("%w: text exceeds %d runes", ErrAssistantInvalidText, AssistantMaxTextRunes)
	}
	if !utf8.ValidString(text) {
		return "", fmt.Errorf("%w: text is not valid UTF-8", ErrAssistantInvalidText)
	}
	for _, r := range text {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return "", fmt.Errorf("%w: text contains a control character", ErrAssistantInvalidText)
		}
	}
	return text, nil
}

// HashAssistantActionPayload returns the lowercase SHA-256 hex digest of the
// exact payload bytes. Callers must store and hash the same canonical bytes;
// confirm never re-marshals the payload.
func HashAssistantActionPayload(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// AssistantActionTarget, AssistantActionField and AssistantActionSummary are
// the UI-renderable action preview. summary_json never contains payload_json,
// hashes, secrets or free-form model prose.
type AssistantActionTarget struct {
	Kind   string `json:"kind"`
	ID     string `json:"id,omitempty"`
	Label  string `json:"label"`
	UIPath string `json:"ui_path,omitempty"`
}

type AssistantActionField struct {
	Key   string `json:"key"`
	From  any    `json:"from,omitempty"`
	To    any    `json:"to,omitempty"`
	Value any    `json:"value,omitempty"`
}

type AssistantActionSummary struct {
	Complete     bool                   `json:"complete"`
	Target       AssistantActionTarget  `json:"target"`
	Fields       []AssistantActionField `json:"fields"`
	Consequences []string               `json:"consequences"`
}

// Validate enforces the complete, bounded action preview contract.
func (s AssistantActionSummary) Validate() error {
	return ValidateAssistantActionSummary(s)
}

// normalizeAssistantActionSummary returns a copy with nil slices rendered as
// empty JSON arrays. A complete summary always carries both arrays.
func normalizeAssistantActionSummary(s AssistantActionSummary) AssistantActionSummary {
	if s.Fields == nil {
		s.Fields = []AssistantActionField{}
	}
	if s.Consequences == nil {
		s.Consequences = []string{}
	}
	return s
}

// ValidateAssistantActionSummary rejects an incomplete, unbounded or malformed
// summary. A proposal whose full change set cannot be shown must not be
// inserted; there is no truncation path. Nil fields/consequences normalize to
// empty arrays and the 16 KiB bound is checked against canonical JSON bytes.
func ValidateAssistantActionSummary(s AssistantActionSummary) error {
	s = normalizeAssistantActionSummary(s)
	if !s.Complete {
		return fmt.Errorf("%w: complete must be true", ErrAssistantSummaryInvalid)
	}
	if !assistantTargetKinds[s.Target.Kind] {
		return fmt.Errorf("%w: target kind", ErrAssistantSummaryInvalid)
	}
	if utf8.RuneCountInString(s.Target.Label) > AssistantSummaryMaxTargetLabel {
		return fmt.Errorf("%w: target label exceeds %d runes", ErrAssistantSummaryInvalid, AssistantSummaryMaxTargetLabel)
	}
	if !utf8.ValidString(s.Target.Label) {
		return fmt.Errorf("%w: target label is not valid UTF-8", ErrAssistantSummaryInvalid)
	}
	if len(s.Fields) > AssistantSummaryMaxFields {
		return fmt.Errorf("%w: too many fields", ErrAssistantSummaryInvalid)
	}
	for i, field := range s.Fields {
		if strings.TrimSpace(field.Key) == "" || utf8.RuneCountInString(field.Key) > 128 {
			return fmt.Errorf("%w: field %d key", ErrAssistantSummaryInvalid, i)
		}
		if !utf8.ValidString(field.Key) {
			return fmt.Errorf("%w: field %d key is not valid UTF-8", ErrAssistantSummaryInvalid, i)
		}
		for _, r := range field.Key {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%w: field %d key contains a control character", ErrAssistantSummaryInvalid, i)
			}
		}
		if err := validateAssistantSummaryValue(field.From); err != nil {
			return fmt.Errorf("%w: field %q from: %v", ErrAssistantSummaryInvalid, field.Key, err)
		}
		if err := validateAssistantSummaryValue(field.To); err != nil {
			return fmt.Errorf("%w: field %q to: %v", ErrAssistantSummaryInvalid, field.Key, err)
		}
		if err := validateAssistantSummaryValue(field.Value); err != nil {
			return fmt.Errorf("%w: field %q value: %v", ErrAssistantSummaryInvalid, field.Key, err)
		}
	}
	for _, consequence := range s.Consequences {
		if !assistantConsequenceKeys[consequence] {
			return fmt.Errorf("%w: consequence %q", ErrAssistantSummaryInvalid, consequence)
		}
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAssistantSummaryInvalid, err)
	}
	if len(encoded) > AssistantSummaryMaxBytes {
		return fmt.Errorf("%w: summary exceeds %d bytes", ErrAssistantSummaryInvalid, AssistantSummaryMaxBytes)
	}
	return nil
}

func validateAssistantSummaryValue(value any) error {
	if value == nil {
		return nil
	}
	switch v := value.(type) {
	case string:
		if utf8.RuneCountInString(v) > AssistantSummaryMaxValueRunes {
			return fmt.Errorf("string exceeds %d runes", AssistantSummaryMaxValueRunes)
		}
		if !utf8.ValidString(v) {
			return fmt.Errorf("string is not valid UTF-8")
		}
		return nil
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return nil
	case []string:
		for _, item := range v {
			if utf8.RuneCountInString(item) > AssistantSummaryMaxValueRunes || !utf8.ValidString(item) {
				return fmt.Errorf("array string exceeds bounds")
			}
		}
		return nil
	case []any:
		for _, item := range v {
			text, ok := item.(string)
			if !ok {
				return fmt.Errorf("array must contain only strings")
			}
			if utf8.RuneCountInString(text) > AssistantSummaryMaxValueRunes || !utf8.ValidString(text) {
				return fmt.Errorf("array string exceeds bounds")
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported value type %T", value)
	}
}

// MarshalAssistantActionSummary validates and marshals a complete summary.
// Nil fields/consequences serialize as empty arrays; the returned bytes are
// the canonical bytes that must be persisted.
func MarshalAssistantActionSummary(s AssistantActionSummary) (json.RawMessage, error) {
	if err := ValidateAssistantActionSummary(s); err != nil {
		return nil, err
	}
	s = normalizeAssistantActionSummary(s)
	encoded, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAssistantSummaryInvalid, err)
	}
	return json.RawMessage(encoded), nil
}

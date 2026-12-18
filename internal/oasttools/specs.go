package oasttools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/policy"
)

const (
	// ToolName is the shared internal-tool registry name.
	ToolName = "interactsh_poll"

	// License and LicenseNote describe the underlying interactsh protocol
	// implementation/tooling.
	License     = "MIT"
	LicenseNote = "interactsh 1.4.1 (projectdiscovery/interactsh) MIT license; OAST client runs in the rtw control plane only; operator token is DB-encrypted and never passed to sandboxes"
)

var (
	correlationIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

	attackTechniqueIDs = []string{"T1190"}
)

// Args is the validated/canonical input for interactsh_poll.
type Args struct {
	Action        string `json:"action"`
	CorrelationID string `json:"correlation_id,omitempty"`
}

var schema = json.RawMessage(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "action": {
      "type": "string",
      "enum": ["register", "poll"],
      "description": "register creates a fresh self-hosted interactsh session and returns its correlation_id; poll fetches interactions for a previously registered correlation_id."
    },
    "correlation_id": {
      "type": "string",
      "pattern": "^[A-Za-z0-9_-]{1,64}$",
      "description": "Required for action=poll; must be omitted for action=register."
    }
  },
  "required": ["action"],
  "allOf": [
    {
      "if": {
        "properties": {"action": {"const": "poll"}},
        "required": ["action"]
      },
      "then": {"required": ["correlation_id"]},
      "else": {"not": {"required": ["correlation_id"]}}
    }
  ]
}`)

// Schema returns a copy of the strict interactsh_poll input schema.
func Schema() json.RawMessage {
	return append(json.RawMessage(nil), schema...)
}

// Roles returns the agent roles allowed to call interactsh_poll.
func Roles() []string {
	return []string{"analyst", "exploit", "verifier"}
}

// AttackTechniqueIDs returns the ATT&CK technique IDs associated with the tool.
func AttackTechniqueIDs() []string {
	return append([]string(nil), attackTechniqueIDs...)
}

// ValidateArgs validates raw JSON strictly and returns the parsed args plus
// canonical JSON. correlation_id is required iff action == poll and must match
// ^[A-Za-z0-9_-]{1,64}$.
func ValidateArgs(raw json.RawMessage) (Args, json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Args{}, nil, errors.New("interactsh_poll args are required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var in struct {
		Action        *string         `json:"action"`
		CorrelationID json.RawMessage `json:"correlation_id"`
	}
	if err := dec.Decode(&in); err != nil {
		return Args{}, nil, fmt.Errorf("invalid interactsh_poll args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON value")
		}
		return Args{}, nil, fmt.Errorf("invalid interactsh_poll args: %w", err)
	}
	if in.Action == nil {
		return Args{}, nil, errors.New("action is required")
	}
	action := *in.Action
	if action != "register" && action != "poll" {
		return Args{}, nil, fmt.Errorf("action must be register or poll; got %q", action)
	}
	args := Args{Action: action}
	if len(in.CorrelationID) > 0 {
		var corr string
		if err := json.Unmarshal(in.CorrelationID, &corr); err != nil {
			return Args{}, nil, errors.New("correlation_id must be a string")
		}
		if action != "poll" {
			return Args{}, nil, errors.New("correlation_id is only allowed for action=poll")
		}
		if !correlationIDPattern.MatchString(corr) {
			return Args{}, nil, errors.New("correlation_id must match ^[A-Za-z0-9_-]{1,64}$")
		}
		args.CorrelationID = corr
	} else if action == "poll" {
		return Args{}, nil, errors.New("correlation_id is required for action=poll")
	}
	canonical, err := marshalCanonical(args)
	if err != nil {
		return Args{}, nil, err
	}
	return args, canonical, nil
}

func marshalCanonical(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// ValidateToolArgs adapts ValidateArgs to the engine.InternalToolSpec shape.
func ValidateToolArgs(raw json.RawMessage) (json.RawMessage, error) {
	_, canonical, err := ValidateArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

// ParseCanonicalArgs decodes already-validated canonical args.
func ParseCanonicalArgs(raw json.RawMessage) (Args, error) {
	args, _, err := ValidateArgs(raw)
	return args, err
}

// SanitizeToolArgs revalidates canonical args and returns canonical JSON. The
// tool accepts no secrets/tokens in its arguments; correlation_id is an opaque
// generated handle constrained by the strict pattern and is preserved.
func SanitizeToolArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	args, out, err := ValidateArgs(canonical)
	if err != nil {
		return nil, err
	}
	if redactor != nil {
		// No secret-bearing fields exist; revalidate after applying redaction
		// to the action is a no-op, while correlation_id must remain valid.
		_ = redactor.RedactString(args.Action)
		_ = redactor.RedactString(args.CorrelationID)
	}
	return out, nil
}

// PolicyMeta returns the static policy metadata for interactsh_poll: pack
// web-phase2, class web_research, risk high, network local, approval class
// web_scan, action _default -> web_scan, requires approval every invocation.
func PolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             ToolName,
		Pack:             policy.PackWebPhase2,
		Class:            policy.ClassWebResearch,
		Risk:             "high",
		RequiresApproval: true,
		NetworkMode:      "local",
		ApprovalClass:    "web_scan",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "web_scan"},
	}, nil
}

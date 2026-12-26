// Package exfittools implements the M9 exfil_stage control-plane internal
// tool: strict schema validation, policy metadata, engagement sanitization
// and delegation to internal/exfil staging.
package exfittools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/exfil"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

// StageToolName is the canonical M9 exfil staging internal tool name.
const StageToolName = "exfil_stage"

// StageSchemaJSON is the strict input schema for exfil_stage.
const StageSchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"max_bytes":{"type":"integer","minimum":1024,"maximum":1048576,"default":65536},"channels":{"type":"array","minItems":1,"maxItems":4,"uniqueItems":true,"items":{"type":"string","enum":["http","dns","smb","c2"]}},"ttl_minutes":{"type":"integer","minimum":1,"maximum":120,"default":30}},"required":["channels"]}`

// StageRoles are the allowed agent roles for exfil_stage.
var StageRoles = []string{"exploit", "verifier"}

// StageAttackTechniqueIDs are the ATT&CK techniques exercised by staging.
var StageAttackTechniqueIDs = []string{"T1074", "T1074.001"}

// StageArgs are the validated exfil_stage arguments.
type StageArgs struct {
	MaxBytes   int64    `json:"max_bytes"`
	Channels   []string `json:"channels"`
	TTLMinutes int      `json:"ttl_minutes"`
}

type rawStageArgs struct {
	MaxBytes   *int64   `json:"max_bytes"`
	Channels   []string `json:"channels"`
	TTLMinutes *int     `json:"ttl_minutes"`
}

const (
	stageMinBytes     = int64(1024)
	stageDefaultBytes = int64(65536)
	stageDefaultTTL   = 30
	maxStageTTL       = 120
)

// DecodeStageArgs strictly decodes and validates exfil_stage arguments.
func DecodeStageArgs(raw json.RawMessage) (StageArgs, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return StageArgs{}, errors.New("exfil_stage args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in rawStageArgs
	if err := dec.Decode(&in); err != nil {
		return StageArgs{}, fmt.Errorf("exfil_stage args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return StageArgs{}, errors.New("exfil_stage args: unexpected trailing content")
	}
	if len(in.Channels) == 0 || len(in.Channels) > 4 {
		return StageArgs{}, errors.New("exfil_stage args: channels must contain between 1 and 4 entries")
	}
	seen := map[string]bool{}
	channels := make([]string, 0, len(in.Channels))
	for _, rawCh := range in.Channels {
		ch := strings.TrimSpace(rawCh)
		if ch != rawCh {
			return StageArgs{}, errors.New("exfil_stage args: channel must not have surrounding whitespace")
		}
		if !exfil.Channel(ch).Valid() {
			return StageArgs{}, fmt.Errorf("exfil_stage args: unsupported channel %q", ch)
		}
		if seen[ch] {
			return StageArgs{}, fmt.Errorf("exfil_stage args: duplicate channel %q", ch)
		}
		seen[ch] = true
		channels = append(channels, ch)
	}
	maxBytes := stageDefaultBytes
	if in.MaxBytes != nil {
		maxBytes = *in.MaxBytes
	}
	if maxBytes < stageMinBytes || maxBytes > exfil.StageMaxBytes {
		return StageArgs{}, fmt.Errorf("exfil_stage args: max_bytes must be between %d and %d", stageMinBytes, exfil.StageMaxBytes)
	}
	ttl := stageDefaultTTL
	if in.TTLMinutes != nil {
		ttl = *in.TTLMinutes
	}
	if ttl < 1 || ttl > maxStageTTL {
		return StageArgs{}, fmt.Errorf("exfil_stage args: ttl_minutes must be between 1 and %d", maxStageTTL)
	}
	return StageArgs{MaxBytes: maxBytes, Channels: channels, TTLMinutes: ttl}, nil
}

func canonicalStageArgs(a StageArgs) (json.RawMessage, error) {
	raw, err := json.Marshal(map[string]any{
		"max_bytes":   a.MaxBytes,
		"channels":    a.Channels,
		"ttl_minutes": a.TTLMinutes,
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// ValidateStageArgs strictly validates raw exfil_stage arguments and returns
// canonical sorted-key JSON.
func ValidateStageArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeStageArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalStageArgs(args)
}

// StagePolicyMeta returns the fixed local low-risk exfil_stage metadata
// (staging is local; sending is the exfiltration step-up).
func StagePolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             StageToolName,
		Pack:             policy.PackExfiltration,
		Class:            policy.ClassInternal,
		Risk:             "low",
		NetworkMode:      "local",
		ApprovalClass:    policy.ApprovalClassCollection,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": policy.ApprovalClassCollection},
		RequiresApproval: false,
	}, nil
}

// SanitizeStageArgs re-validates canonical arguments and checks engagement
// ownership/active status before execution.
func SanitizeStageArgs(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeStageArgs(canonical)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(eng.ID) == "" {
		return nil, errors.New("exfil_stage: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("exfil_stage: engagement %q is not active", eng.ID)
	}
	return canonicalStageArgs(args)
}

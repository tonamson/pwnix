// Package detectiontools implements the M9 coverage_validate control-plane
// internal tool: strict schema validation, active/research policy metadata,
// engagement sanitization and delegation to internal/detection.Runner.
package detectiontools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/detection"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

const ToolName = "coverage_validate"

const SchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"technique_ids":{"type":"array","minItems":1,"maxItems":20,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":16}},"sources":{"type":"array","minItems":1,"maxItems":7,"uniqueItems":true,"items":{"type":"string","enum":["winlog","syslog","http","dns","smb","c2","harness"]}},"gated":{"type":"boolean","default":false},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256}},"required":["target_id","technique_ids","sources"]}`

var Roles = []string{"exploit", "vuln_researcher", "verifier"}

type Args struct {
	TargetID     string   `json:"target_id"`
	TechniqueIDs []string `json:"technique_ids"`
	Sources      []string `json:"sources"`
	Gated        bool     `json:"gated"`
	ApprovalID   string   `json:"approval_id,omitempty"`
	ApprovalHash string   `json:"approval_hash,omitempty"`
}

type rawArgs struct {
	TargetID     string   `json:"target_id"`
	TechniqueIDs []string `json:"technique_ids"`
	Sources      []string `json:"sources"`
	Gated        *bool    `json:"gated"`
	ApprovalID   *string  `json:"approval_id"`
	ApprovalHash *string  `json:"approval_hash"`
}

func validID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("coverage_validate args: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("coverage_validate args: %s contains an invalid character", field)
		}
	}
	return nil
}

func DecodeArgs(raw json.RawMessage) (Args, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Args{}, errors.New("coverage_validate args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in rawArgs
	if err := dec.Decode(&in); err != nil {
		return Args{}, fmt.Errorf("coverage_validate args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Args{}, errors.New("coverage_validate args: unexpected trailing content")
	}
	if err := validID("target_id", in.TargetID); err != nil {
		return Args{}, err
	}
	if len(in.TechniqueIDs) == 0 || len(in.TechniqueIDs) > 20 {
		return Args{}, errors.New("coverage_validate args: technique_ids must contain 1..20 entries")
	}
	seenTech := map[string]bool{}
	techs := make([]string, 0, len(in.TechniqueIDs))
	for _, rawTech := range in.TechniqueIDs {
		tech := strings.ToUpper(strings.TrimSpace(rawTech))
		if tech == "" || tech != rawTech || len(tech) > 16 {
			return Args{}, errors.New("coverage_validate args: technique_ids must be bounded uppercase technique ids")
		}
		if seenTech[tech] {
			return Args{}, fmt.Errorf("coverage_validate args: duplicate technique id %q", tech)
		}
		seenTech[tech] = true
		techs = append(techs, tech)
	}
	if len(in.Sources) == 0 || len(in.Sources) > 7 {
		return Args{}, errors.New("coverage_validate args: sources must contain 1..7 entries")
	}
	validSources := map[string]bool{
		"winlog": true, "syslog": true, "http": true, "dns": true,
		"smb": true, "c2": true, "harness": true,
	}
	seenSrc := map[string]bool{}
	sources := make([]string, 0, len(in.Sources))
	for _, rawSrc := range in.Sources {
		if !validSources[rawSrc] {
			return Args{}, fmt.Errorf("coverage_validate args: unsupported source %q", rawSrc)
		}
		if seenSrc[rawSrc] {
			return Args{}, fmt.Errorf("coverage_validate args: duplicate source %q", rawSrc)
		}
		seenSrc[rawSrc] = true
		sources = append(sources, rawSrc)
	}
	gated := false
	if in.Gated != nil {
		gated = *in.Gated
	}
	approvalID, approvalHash := "", ""
	if in.ApprovalID != nil {
		approvalID = *in.ApprovalID
	}
	if in.ApprovalHash != nil {
		approvalHash = *in.ApprovalHash
	}
	if (approvalID == "") != (approvalHash == "") {
		return Args{}, errors.New("coverage_validate args: approval_id and approval_hash must be provided together")
	}
	if approvalID != "" {
		if err := validID("approval_id", approvalID); err != nil {
			return Args{}, err
		}
		if len(approvalHash) > 256 || approvalHash != strings.TrimSpace(approvalHash) {
			return Args{}, errors.New("coverage_validate args: approval_hash is invalid")
		}
	}
	return Args{
		TargetID: in.TargetID, TechniqueIDs: techs, Sources: sources, Gated: gated,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}, nil
}

func canonicalArgs(a Args) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": a.TargetID, "technique_ids": a.TechniqueIDs,
		"sources": a.Sources, "gated": a.Gated,
	}
	if a.ApprovalID != "" {
		payload["approval_id"] = a.ApprovalID
		payload["approval_hash"] = a.ApprovalHash
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func ValidateArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalArgs(args)
}

func PolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             ToolName,
		Pack:             policy.PackAttackValidation,
		Class:            policy.ClassActive,
		Risk:             "high",
		NetworkMode:      "local",
		ApprovalClass:    "research",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "research"},
		RequiresApproval: true,
	}, nil
}

func Sanitize(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeArgs(canonical)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(eng.ID) == "" {
		return nil, errors.New("coverage_validate: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("coverage_validate: engagement %q is not active", eng.ID)
	}
	return canonicalArgs(args)
}

type Request struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

type Result struct {
	Output string
}

type Executor struct {
	Runner *detection.Runner
}

func (e *Executor) Execute(ctx context.Context, req Request) (Result, error) {
	if e == nil || e.Runner == nil {
		return Result{}, errors.New("coverage_validate: runner is not configured")
	}
	canonical, err := ValidateArgs(req.Args)
	if err != nil {
		return Result{}, err
	}
	a, err := DecodeArgs(canonical)
	if err != nil {
		return Result{}, err
	}
	res, err := e.Runner.Run(ctx, detection.RunRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, TargetID: a.TargetID,
		TechniqueIDs: a.TechniqueIDs, Sources: a.Sources, Gated: a.Gated,
		ApprovalID: a.ApprovalID, ApprovalHash: a.ApprovalHash,
	})
	if err != nil {
		return Result{}, err
	}
	out, err := json.Marshal(map[string]any{
		"report_artifact_id":    res.ReportArtifactID,
		"navigator_artifact_id": res.NavigatorArtifactID,
		"metrics":               res.Metrics,
		"summary":               res.Report.Summary,
	})
	if err != nil {
		return Result{}, err
	}
	return Result{Output: string(out)}, nil
}

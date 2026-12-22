package argvgate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// PlanSchemaVersion is the canonical plan JSON schema version consumed by
	// the structured runner.
	PlanSchemaVersion = 1
	// PlanPath is the fixed read-only sandbox path for the canonical plan.
	PlanPath = "/work/plan.json"
	// RunnerPath is the fixed sandbox path of the no-shell structured runner.
	RunnerPath = "/usr/local/bin/pwnix-argv-runner"
	// MaxInputArtifactBytes bounds a gated_bash staged read-only input artifact.
	MaxInputArtifactBytes = 1 << 20
)

// InputArtifact binds an executor-staged read-only input artifact into the
// canonical plan/approval hash. Only the non-secret artifact id, safe staged
// basename, content SHA-256, and byte size are recorded; artifact bytes are
// staged separately at /work/input/<name>.
type InputArtifact struct {
	ID     string `json:"artifact_id"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validateInputArtifactBinding(a *InputArtifact) error {
	if a == nil {
		return nil
	}
	if err := ValidateInputArtifactID(a.ID); err != nil {
		return err
	}
	if err := ValidateInputArtifactName(a.Name); err != nil {
		return err
	}
	if !validSHA256Hex(a.SHA256) {
		return errors.New("argvgate: input artifact sha256 is invalid")
	}
	if a.Size < 1 || a.Size > MaxInputArtifactBytes {
		return errors.New("argvgate: input artifact size is out of range")
	}
	return nil
}

// GatewayPlan binds the single-target L3 gateway destination for gateway-mode
// gated commands.
type GatewayPlan struct {
	Target    string   `json:"target"`
	Ports     []int    `json:"ports"`
	Protocols []string `json:"protocols"`
}

// ScopeCheck records the pre-approval scope decision for one target.
type ScopeCheck struct {
	Target          string `json:"target"`
	Allowed         bool   `json:"allowed"`
	MatchedRuleID   string `json:"matched_rule_id,omitempty"`
	MatchedRuleKind string `json:"matched_rule_kind,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// PlanSegment is the per-segment validation metadata bound into the plan.
type PlanSegment struct {
	Index              int             `json:"index"`
	Name               string          `json:"name"`
	Executable         string          `json:"executable"`
	Argv               []string        `json:"argv"`
	Env                []EnvAssignment `json:"env"`
	Redirects          []SafeRedirect  `json:"redirects"`
	Targets            []string        `json:"targets"`
	NetworkMode        string          `json:"network_mode"`
	Risk               string          `json:"risk"`
	ApprovalClass      string          `json:"approval_class"`
	RequiresApproval   bool            `json:"requires_approval"`
	RequiresCredential bool            `json:"requires_credential"`
	OutputParser       string          `json:"output_parser"`
	Classification     string          `json:"classification,omitempty"`
}

// Plan is the complete non-secret canonical execution plan bound into the
// approval hash and staged read-only into the sandbox at /work/plan.json.
type Plan struct {
	SchemaVersion    int            `json:"schema_version"`
	Tool             string         `json:"tool"`
	Command          Command        `json:"command"`
	Segments         []PlanSegment  `json:"segments"`
	Targets          []string       `json:"targets"`
	NetworkMode      string         `json:"network_mode"`
	Gateway          *GatewayPlan   `json:"gateway,omitempty"`
	TimeoutSeconds   int            `json:"timeout_seconds"`
	Image            string         `json:"image"`
	Risk             string         `json:"risk"`
	ApprovalClass    string         `json:"approval_class"`
	RequiresApproval bool           `json:"requires_approval"`
	Redirects        []SafeRedirect `json:"redirects"`
	ScopeCheck       []ScopeCheck   `json:"scope_check"`
	ScopeRulesSHA256 string         `json:"scope_rules_sha256"`
	RateRulesSHA256  string         `json:"rate_rules_sha256"`
	OutputParser     string         `json:"output_parser"`
	InputArtifact    *InputArtifact `json:"input_artifact,omitempty"`
	LabProfile       string         `json:"lab_profile,omitempty"`
	LabOnly          bool           `json:"lab_only,omitempty"`
}

func normalizeCommandForPlan(cmd Command) Command {
	out := cmd
	out.Segments = make([]Segment, 0, len(cmd.Segments))
	for _, seg := range cmd.Segments {
		s := seg
		s.Argv = append([]string{}, seg.Argv...)
		s.Env = append([]EnvAssignment{}, seg.Env...)
		s.Redirects = append([]Redirect{}, seg.Redirects...)
		out.Segments = append(out.Segments, s)
	}
	out.Ops = append([]Operator{}, cmd.Ops...)
	out.Redirects = append([]Redirect{}, cmd.Redirects...)
	return out
}

// CanonicalPlanJSON validates a Plan and returns deterministic JSON bytes.
func CanonicalPlanJSON(plan Plan) ([]byte, error) {
	if plan.SchemaVersion != PlanSchemaVersion {
		return nil, fmt.Errorf("argvgate: plan: unsupported schema version %d", plan.SchemaVersion)
	}
	if plan.Tool != ToolName {
		return nil, errors.New("argvgate: plan: invalid tool")
	}
	if _, err := Canonicalize(plan.Command); err != nil {
		return nil, fmt.Errorf("argvgate: plan: invalid command ast: %w", err)
	}
	if len(plan.Segments) != len(plan.Command.Segments) {
		return nil, errors.New("argvgate: plan: segment metadata does not match command")
	}
	if plan.TimeoutSeconds <= 0 {
		return nil, errors.New("argvgate: plan: timeout_seconds must be positive")
	}
	if strings.TrimSpace(plan.Image) == "" {
		return nil, errors.New("argvgate: plan: image is required")
	}
	if !validRuleNetworkMode(plan.NetworkMode) {
		return nil, fmt.Errorf("argvgate: plan: unknown network mode %q", plan.NetworkMode)
	}
	if !validRiskClass(plan.Risk) {
		return nil, fmt.Errorf("argvgate: plan: unknown risk %q", plan.Risk)
	}
	if plan.ApprovalClass == "" {
		return nil, errors.New("argvgate: plan: approval class is required")
	}
	if strings.TrimSpace(plan.OutputParser) == "" {
		return nil, errors.New("argvgate: plan: output parser is required")
	}
	if err := validateInputArtifactBinding(plan.InputArtifact); err != nil {
		return nil, fmt.Errorf("argvgate: plan: invalid input artifact: %w", err)
	}
	if plan.Gateway != nil {
		if plan.NetworkMode != NetworkGateway {
			return nil, errors.New("argvgate: plan: gateway metadata requires gateway network mode")
		}
		if strings.TrimSpace(plan.Gateway.Target) == "" || len(plan.Gateway.Ports) == 0 || len(plan.Gateway.Protocols) == 0 {
			return nil, errors.New("argvgate: plan: gateway metadata is incomplete")
		}
	}

	out := plan
	out.Command = normalizeCommandForPlan(plan.Command)
	out.Segments = make([]PlanSegment, 0, len(plan.Segments))
	for _, seg := range plan.Segments {
		s := seg
		s.Argv = append([]string{}, seg.Argv...)
		s.Env = append([]EnvAssignment{}, seg.Env...)
		s.Redirects = append([]SafeRedirect{}, seg.Redirects...)
		s.Targets = append([]string{}, seg.Targets...)
		out.Segments = append(out.Segments, s)
	}
	out.Targets = append([]string{}, plan.Targets...)
	out.Redirects = append([]SafeRedirect{}, plan.Redirects...)
	out.ScopeCheck = append([]ScopeCheck{}, plan.ScopeCheck...)
	if plan.InputArtifact != nil {
		cp := *plan.InputArtifact
		out.InputArtifact = &cp
	}
	if plan.Gateway != nil {
		g := *plan.Gateway
		g.Ports = append([]int{}, plan.Gateway.Ports...)
		g.Protocols = append([]string{}, plan.Gateway.Protocols...)
		out.Gateway = &g
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, fmt.Errorf("argvgate: plan: encode: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CanonicalPlanSHA256 returns canonical plan JSON and its lowercase hex SHA-256.
func CanonicalPlanSHA256(plan Plan) ([]byte, string, error) {
	canonical, err := CanonicalPlanJSON(plan)
	if err != nil {
		return nil, "", err
	}
	return canonical, SHA256Hex(canonical), nil
}

// RunnerArgv returns the fixed no-shell runner argv for a plan hash.
func RunnerArgv(planSHA256 string) []string {
	return []string{RunnerPath, PlanPath, "sha256:" + planSHA256}
}

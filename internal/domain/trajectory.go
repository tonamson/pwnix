package domain

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// Trajectory capture domain types (V2 U7).
//
// These records reference encrypted capture artifacts by opaque ID only. The
// captured plaintext lives in the encrypted blob store
// (PWNIX_DATA_DIR/blobs/objects/<sha256>), never in these structs or their SQLite
// columns. Artifact-reference fields are the U6 retention/certification
// contract and must keep their exact names.

const (
	maxTrajectoryIDLen   = 128
	maxTrajectoryNameLen = 255
	maxTrajectoryTextLen = 4096
	maxTrajectoryJSON    = 64 * 1024
)

// TraceCaptureMode controls how much of an LLM call is persisted for training.
// The zero value normalizes to full: every harness/agent chat is captured for
// training by default (no UI opt-in). Operators can still set an explicit
// off/metadata override, and the PWNIX_TRACE_CAPTURE server ceiling applies.
type TraceCaptureMode string

const (
	TraceCaptureOff      TraceCaptureMode = "off"
	TraceCaptureMetadata TraceCaptureMode = "metadata"
	TraceCaptureFull     TraceCaptureMode = "full"
)

func (m TraceCaptureMode) Valid() bool {
	switch m {
	case TraceCaptureOff, TraceCaptureMetadata, TraceCaptureFull:
		return true
	}
	return false
}

// Effective normalizes the zero value to full: capture is always-on unless an
// operator sets an explicit off/metadata override. Non-zero values are
// returned unchanged for Valid to check.
func (m TraceCaptureMode) Effective() TraceCaptureMode {
	if m == "" {
		return TraceCaptureFull
	}
	return m
}

// Global settings keys (generic settings table) for training capture.
// DefaultTraceCaptureModeSetting seeds trace_capture_mode on engagements and
// campaigns created without an explicit mode; AssistantTraceCaptureModeSetting
// gates capture of the site-wide assistant chat, which has no engagement.
const (
	DefaultTraceCaptureModeSetting   = "default_trace_capture_mode"
	AssistantTraceCaptureModeSetting = "assistant_trace_capture_mode"
)

// TrajectorySource identifies what produced a trajectory. Chat sources keep
// exactly one trajectory per (source, thread_id); thread_id is the
// supervisor_threads.id / assistant_threads.id.
type TrajectorySource string

const (
	TrajectorySourceRun        TrajectorySource = "run"
	TrajectorySourceSupervisor TrajectorySource = "supervisor"
	TrajectorySourceAssistant  TrajectorySource = "assistant"
)

func (s TrajectorySource) Valid() bool {
	switch s {
	case TrajectorySourceRun, TrajectorySourceSupervisor, TrajectorySourceAssistant:
		return true
	}
	return false
}

// Effective normalizes the zero value to run (pre-00022 rows).
func (s TrajectorySource) Effective() TrajectorySource {
	if s == "" {
		return TrajectorySourceRun
	}
	return s
}

// LLMCallKind distinguishes trajectory-bearing chat calls from provider
// format-probe calls, which are excluded from trajectories and datasets.
type LLMCallKind string

const (
	LLMCallKindChat  LLMCallKind = "chat"
	LLMCallKindProbe LLMCallKind = "probe"
)

func (k LLMCallKind) Valid() bool {
	switch k {
	case LLMCallKindChat, LLMCallKindProbe:
		return true
	}
	return false
}

// TrajectoryStepKind is the ordered role of one message/observation inside a
// trajectory.
type TrajectoryStepKind string

const (
	TrajectoryStepSystem      TrajectoryStepKind = "system"
	TrajectoryStepUser        TrajectoryStepKind = "user"
	TrajectoryStepAssistant   TrajectoryStepKind = "assistant"
	TrajectoryStepTool        TrajectoryStepKind = "tool"
	TrajectoryStepObservation TrajectoryStepKind = "observation"
	TrajectoryStepReport      TrajectoryStepKind = "report"
)

func (k TrajectoryStepKind) Valid() bool {
	switch k {
	case TrajectoryStepSystem, TrajectoryStepUser, TrajectoryStepAssistant,
		TrajectoryStepTool, TrajectoryStepObservation, TrajectoryStepReport:
		return true
	}
	return false
}

// Severity is the canonical finding severity shared by trajectory rewards and
// (as U1 lands) canonical findings. Zero/unknown values normalize to info when
// a reward label needs a concrete severity bucket.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

func (s Severity) Effective() Severity {
	if s == "" {
		return SeverityInfo
	}
	return s
}

// RewardSource identifies which verifier produced a trajectory reward.
type RewardSource string

const (
	RewardSourceVerifier  RewardSource = "verifier"
	RewardSourcePOCReplay RewardSource = "poc_replay"
	RewardSourceCleanup   RewardSource = "cleanup"
	RewardSourceGrounding RewardSource = "grounding"
	RewardSourceScope     RewardSource = "scope"
	RewardSourceApproval  RewardSource = "approval"
	RewardSourceRoute     RewardSource = "route"
	RewardSourceOperator  RewardSource = "operator"
)

func (s RewardSource) Valid() bool {
	switch s {
	case RewardSourceVerifier, RewardSourcePOCReplay, RewardSourceCleanup,
		RewardSourceGrounding, RewardSourceScope, RewardSourceApproval,
		RewardSourceRoute, RewardSourceOperator:
		return true
	}
	return false
}

// DatasetKind is the export format of a dataset.
type DatasetKind string

const (
	DatasetKindSFT DatasetKind = "sft"
	DatasetKindDPO DatasetKind = "dpo"
	DatasetKindRL  DatasetKind = "rl"
	DatasetKindRaw DatasetKind = "raw"
)

func (k DatasetKind) Valid() bool {
	switch k {
	case DatasetKindSFT, DatasetKindDPO, DatasetKindRL, DatasetKindRaw:
		return true
	}
	return false
}

// Trajectory is one captured run/thread execution. Profile and Environment
// snapshot the engagement at capture time; their zero values normalize to
// web/production like Engagement.
type Trajectory struct {
	ID string `json:"id"`
	// Source is run|supervisor|assistant; zero normalizes to run.
	Source TrajectorySource `json:"source"`
	// EngagementID is empty only for assistant trajectories (stored NULL).
	EngagementID   string            `json:"engagement_id"`
	RunID          string            `json:"run_id"`
	ThreadID       string            `json:"thread_id"`
	Profile        EngagementProfile `json:"profile"`
	Environment    Environment       `json:"environment"`
	TeacherModel   string            `json:"teacher_model"`
	PromptVersion  string            `json:"prompt_version"`
	HarnessVersion string            `json:"harness_version"`
	Status         string            `json:"status"`
	Outcome        string            `json:"outcome"`
	RewardJSON     string            `json:"reward_json"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

func (t Trajectory) Validate() error {
	if err := validateTrajectoryID("trajectory id", t.ID); err != nil {
		return err
	}
	source := t.Source.Effective()
	if !source.Valid() {
		return fmt.Errorf("unknown trajectory source %q", t.Source)
	}
	if source == TrajectorySourceAssistant {
		if t.EngagementID != "" {
			return fmt.Errorf("assistant trajectory must not have an engagement_id")
		}
	} else if err := validateTrajectoryID("trajectory engagement_id", t.EngagementID); err != nil {
		return err
	}
	if source != TrajectorySourceRun && t.ThreadID == "" {
		return fmt.Errorf("%s trajectory requires thread_id", source)
	}
	if t.RunID != "" {
		if err := validateTrajectoryID("trajectory run_id", t.RunID); err != nil {
			return err
		}
	}
	if t.ThreadID != "" {
		if err := validateTrajectoryID("trajectory thread_id", t.ThreadID); err != nil {
			return err
		}
	}
	if p := t.Profile.Effective(); !p.Valid() {
		return fmt.Errorf("unknown trajectory profile %q", p)
	}
	if env := t.Environment.Effective(); !env.Valid() {
		return fmt.Errorf("unknown trajectory environment %q", env)
	}
	if t.TeacherModel != "" {
		if err := validateTrajectoryName("trajectory teacher_model", t.TeacherModel); err != nil {
			return err
		}
	}
	for _, f := range []struct{ field, value string }{
		{"trajectory prompt_version", t.PromptVersion},
		{"trajectory harness_version", t.HarnessVersion},
		{"trajectory status", t.Status},
		{"trajectory outcome", t.Outcome},
	} {
		if err := validateTrajectoryText(f.field, f.value); err != nil {
			return err
		}
	}
	return validateTrajectoryJSON("trajectory reward_json", t.RewardJSON, "object")
}

// TrajectoryStep is one ordered message/observation of a trajectory. Content
// and reasoning are referenced as encrypted artifacts, never inline text.
type TrajectoryStep struct {
	ID                  string             `json:"id"`
	TrajectoryID        string             `json:"trajectory_id"`
	Seq                 int                `json:"seq"`
	Kind                TrajectoryStepKind `json:"kind"`
	Role                string             `json:"role"`
	NodeID              string             `json:"node_id"`
	ToolName            string             `json:"tool_name"`
	ToolCallID          string             `json:"tool_call_id"`
	ContentArtifactID   string             `json:"content_artifact_id"`
	ReasoningArtifactID string             `json:"reasoning_artifact_id"`
	UsageRecordID       string             `json:"usage_record_id"`
	EventID             string             `json:"event_id"`
	CreatedAt           time.Time          `json:"created_at"`
}

func (s TrajectoryStep) Validate() error {
	if err := validateTrajectoryID("trajectory step id", s.ID); err != nil {
		return err
	}
	if err := validateTrajectoryID("trajectory step trajectory_id", s.TrajectoryID); err != nil {
		return err
	}
	if s.Seq < 0 {
		return fmt.Errorf("trajectory step seq must be >= 0")
	}
	if !s.Kind.Valid() {
		return fmt.Errorf("unknown trajectory step kind %q", s.Kind)
	}
	for _, f := range []struct{ field, value string }{
		{"trajectory step role", s.Role},
		{"trajectory step node_id", s.NodeID},
		{"trajectory step tool_name", s.ToolName},
		{"trajectory step tool_call_id", s.ToolCallID},
		{"trajectory step usage_record_id", s.UsageRecordID},
		{"trajectory step event_id", s.EventID},
	} {
		if err := validateTrajectoryText(f.field, f.value); err != nil {
			return err
		}
	}
	for _, f := range []struct{ field, value string }{
		{"trajectory step content_artifact_id", s.ContentArtifactID},
		{"trajectory step reasoning_artifact_id", s.ReasoningArtifactID},
	} {
		if err := validateArtifactRef(f.field, f.value); err != nil {
			return err
		}
	}
	return nil
}

// TrajectoryReward is one metric emitted by a verifier for a trajectory.
type TrajectoryReward struct {
	ID           string       `json:"id"`
	TrajectoryID string       `json:"trajectory_id"`
	Source       RewardSource `json:"source"`
	Metric       string       `json:"metric"`
	Value        float64      `json:"value"`
	Weight       float64      `json:"weight"`
	DetailsJSON  string       `json:"details_json"`
	CreatedAt    time.Time    `json:"created_at"`
}

func (r TrajectoryReward) Validate() error {
	if err := validateTrajectoryID("trajectory reward id", r.ID); err != nil {
		return err
	}
	if err := validateTrajectoryID("trajectory reward trajectory_id", r.TrajectoryID); err != nil {
		return err
	}
	if !r.Source.Valid() {
		return fmt.Errorf("unknown trajectory reward source %q", r.Source)
	}
	if err := validateTrajectoryName("trajectory reward metric", r.Metric); err != nil {
		return err
	}
	if math.IsNaN(r.Value) || math.IsInf(r.Value, 0) {
		return fmt.Errorf("trajectory reward value must be finite")
	}
	if math.IsNaN(r.Weight) || math.IsInf(r.Weight, 0) {
		return fmt.Errorf("trajectory reward weight must be finite")
	}
	return validateTrajectoryJSON("trajectory reward details_json", r.DetailsJSON, "object")
}

// LLMCall is one provider attempt. Artifact IDs point at encrypted request,
// response and reasoning blobs; metadata-mode capture leaves them empty.
type LLMCall struct {
	ID                  string      `json:"id"`
	TrajectoryID        string      `json:"trajectory_id"`
	RunID               string      `json:"run_id"`
	NodeID              string      `json:"node_id"`
	ThreadID            string      `json:"thread_id"`
	EngagementID        string      `json:"engagement_id"`
	AgentRole           string      `json:"agent_role"`
	ProviderProfileID   string      `json:"provider_profile_id"`
	Protocol            string      `json:"protocol"`
	Model               string      `json:"model"`
	PromptVersion       string      `json:"prompt_version"`
	HarnessVersion      string      `json:"harness_version"`
	Attempt             int         `json:"attempt"`
	RequestHash         string      `json:"request_hash"`
	RequestArtifactID   string      `json:"request_artifact_id"`
	ResponseArtifactID  string      `json:"response_artifact_id"`
	ReasoningArtifactID string      `json:"reasoning_artifact_id"`
	ToolsHash           string      `json:"tools_hash"`
	SamplingParamsJSON  string      `json:"sampling_params_json"`
	UsageJSON           string      `json:"usage_json"`
	StopReason          string      `json:"stop_reason"`
	Error               string      `json:"error"`
	LatencyMS           int         `json:"latency_ms"`
	ReasoningAvailable  bool        `json:"reasoning_available"`
	Kind                LLMCallKind `json:"kind"`
	CreatedAt           time.Time   `json:"created_at"`
}

func (c LLMCall) Validate() error {
	if err := validateTrajectoryID("llm call id", c.ID); err != nil {
		return err
	}
	if !c.Kind.Valid() {
		return fmt.Errorf("unknown llm call kind %q", c.Kind)
	}
	if c.TrajectoryID != "" {
		if err := validateTrajectoryID("llm call trajectory_id", c.TrajectoryID); err != nil {
			return err
		}
	} else if c.Kind == LLMCallKindChat {
		return fmt.Errorf("llm call trajectory_id is required for chat calls")
	}
	if c.Attempt < 0 {
		return fmt.Errorf("llm call attempt must be >= 0")
	}
	if c.LatencyMS < 0 {
		return fmt.Errorf("llm call latency_ms must be >= 0")
	}
	for _, f := range []struct{ field, value string }{
		{"llm call run_id", c.RunID},
		{"llm call node_id", c.NodeID},
		{"llm call thread_id", c.ThreadID},
		{"llm call engagement_id", c.EngagementID},
		{"llm call agent_role", c.AgentRole},
		{"llm call provider_profile_id", c.ProviderProfileID},
		{"llm call protocol", c.Protocol},
		{"llm call model", c.Model},
		{"llm call prompt_version", c.PromptVersion},
		{"llm call harness_version", c.HarnessVersion},
		{"llm call request_hash", c.RequestHash},
		{"llm call tools_hash", c.ToolsHash},
		{"llm call stop_reason", c.StopReason},
		{"llm call error", c.Error},
	} {
		if err := validateTrajectoryText(f.field, f.value); err != nil {
			return err
		}
	}
	for _, f := range []struct{ field, value string }{
		{"llm call request_artifact_id", c.RequestArtifactID},
		{"llm call response_artifact_id", c.ResponseArtifactID},
		{"llm call reasoning_artifact_id", c.ReasoningArtifactID},
	} {
		if err := validateArtifactRef(f.field, f.value); err != nil {
			return err
		}
	}
	if err := validateTrajectoryJSON("llm call sampling_params_json", c.SamplingParamsJSON, "object"); err != nil {
		return err
	}
	return validateTrajectoryJSON("llm call usage_json", c.UsageJSON, "object")
}

// DatasetExport records one exported dataset and the encrypted manifest blob
// that describes it.
type DatasetExport struct {
	ID                 string      `json:"id"`
	Name               string      `json:"name"`
	Kind               DatasetKind `json:"kind"`
	FilterJSON         string      `json:"filter_json"`
	SchemaVersion      string      `json:"schema_version"`
	ManifestArtifactID string      `json:"manifest_artifact_id"`
	RowCount           int         `json:"row_count"`
	Hash               string      `json:"hash"`
	CreatedAt          time.Time   `json:"created_at"`
}

func (e DatasetExport) Validate() error {
	if err := validateTrajectoryID("dataset export id", e.ID); err != nil {
		return err
	}
	if err := validateTrajectoryName("dataset export name", e.Name); err != nil {
		return err
	}
	if !e.Kind.Valid() {
		return fmt.Errorf("unknown dataset export kind %q", e.Kind)
	}
	if e.RowCount < 0 {
		return fmt.Errorf("dataset export row_count must be >= 0")
	}
	for _, f := range []struct{ field, value string }{
		{"dataset export schema_version", e.SchemaVersion},
		{"dataset export hash", e.Hash},
	} {
		if err := validateTrajectoryText(f.field, f.value); err != nil {
			return err
		}
	}
	if err := validateArtifactRef("dataset export manifest_artifact_id", e.ManifestArtifactID); err != nil {
		return err
	}
	return validateTrajectoryJSON("dataset export filter_json", e.FilterJSON, "object")
}

// ValidateTrajectoryOutcome checks the bounded status/outcome strings written
// by UpdateTrajectoryOutcome.
func ValidateTrajectoryOutcome(status, outcome string) error {
	if err := validateTrajectoryText("trajectory status", status); err != nil {
		return err
	}
	return validateTrajectoryText("trajectory outcome", outcome)
}

// --- Validation helpers ---

func validateTrajectoryID(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return validateTrajectoryString(field, v, maxTrajectoryIDLen)
}

func validateTrajectoryName(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return validateTrajectoryString(field, v, maxTrajectoryNameLen)
}

func validateTrajectoryText(field, v string) error {
	return validateTrajectoryString(field, v, maxTrajectoryTextLen)
}

func validateArtifactRef(field, v string) error {
	if v == "" {
		return nil
	}
	return validateTrajectoryID(field, v)
}

// validateTrajectoryString rejects invalid UTF-8, NUL and other control
// characters (tab/newline/CR are allowed in free text).
func validateTrajectoryString(field, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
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

func validateTrajectoryJSON(field, raw, want string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > maxTrajectoryJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, maxTrajectoryJSON)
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

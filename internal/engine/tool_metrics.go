package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
)

// H9 tool-call metrics: deterministic, bounded counters and durable
// `tool_metric` audit events for tool results. They are additive operational
// telemetry for A7/U6 and never duplicate the A7 Scorecard (which continues to
// derive its fields from impactplanner ledger events).
const (
	ToolMetricsSchemaVersion = "tool_metrics_v1"
	EventKindToolMetric      = "tool_metric"

	ToolMetricSuccess       = "tool_success"
	ToolMetricError         = "tool_error"
	ToolMetricApprovalPause = "tool_approval_pause"
	ToolMetricLoopStop      = "tool_loop_stop"
	ToolMetricEvidenceBound = "tool_evidence_bound"
	ToolMetricTruncated     = "tool_truncated"
	ToolMetricArtifact      = "tool_artifact"

	maxToolMetricToolBuckets  = 256
	maxToolMetricErrorBuckets = 64
	maxToolMetricRefs         = 32
)

type toolMetricRedactor interface {
	ContainsExactSecret(string) bool
	RedactString(string) string
}

// ToolMetricSink is an optional low-cardinality hook that existing metrics
// implementations (for example U6 later) may implement alongside
// impactproof.Metrics without changing that interface.
type ToolMetricSink interface {
	ToolMetric(metric, toolName, outcome, errorCode string, retryable bool)
}

// ToolMetricCounts is one set of bounded tool outcome counters.
type ToolMetricCounts struct {
	Success       int `json:"success"`
	Error         int `json:"error"`
	ApprovalPause int `json:"approval_pause"`
	LoopStop      int `json:"loop_stop"`
	EvidenceBound int `json:"evidence_bound"`
	Truncated     int `json:"truncated"`
	Artifact      int `json:"artifact"`
}

// ToolMetricsSnapshot is the bounded aggregated tool metrics read-model for an
// Engine (or derived from durable tool_metric events). It contains only
// deterministic names/counts/refs and no raw arguments, output, evidence or
// secrets.
type ToolMetricsSnapshot struct {
	SchemaVersion string                      `json:"schema_version"`
	EventKind     string                      `json:"event_kind"`
	Total         ToolMetricCounts            `json:"total"`
	ByTool        map[string]ToolMetricCounts `json:"by_tool"`
	ErrorsByCode  map[string]int              `json:"errors_by_code,omitempty"`
}

type toolMetricEventPayload struct {
	SchemaVersion    string   `json:"schema_version"`
	Metric           string   `json:"metric"`
	Tool             string   `json:"tool"`
	Role             string   `json:"role,omitempty"`
	Outcome          string   `json:"outcome,omitempty"`
	ErrorCode        string   `json:"error_code,omitempty"`
	Retryable        bool     `json:"retryable"`
	Truncated        bool     `json:"truncated"`
	ProvenanceLinked bool     `json:"provenance_linked"`
	InvocationID     string   `json:"invocation_id,omitempty"`
	ApprovalID       string   `json:"approval_id,omitempty"`
	ApprovalKind     string   `json:"approval_kind,omitempty"`
	ArtifactRefs     []string `json:"artifact_refs,omitempty"`
	EvidenceRefs     []string `json:"evidence_refs,omitempty"`
}

type toolMetricsRecorder struct {
	mu       sync.Mutex
	snapshot ToolMetricsSnapshot
}

func newToolMetricsSnapshot() ToolMetricsSnapshot {
	return ToolMetricsSnapshot{
		SchemaVersion: ToolMetricsSchemaVersion,
		EventKind:     EventKindToolMetric,
		ByTool:        map[string]ToolMetricCounts{},
		ErrorsByCode:  map[string]int{},
	}
}

func (s *ToolMetricsSnapshot) add(metric, tool, errorCode string) bool {
	if s == nil {
		return false
	}
	if s.ByTool == nil {
		s.ByTool = map[string]ToolMetricCounts{}
	}
	if s.ErrorsByCode == nil {
		s.ErrorsByCode = map[string]int{}
	}
	tool = strings.TrimSpace(tool)
	if tool == "" {
		tool = "unknown"
	}
	if _, exists := s.ByTool[tool]; !exists && len(s.ByTool) >= maxToolMetricToolBuckets {
		tool = "_other"
	}
	increment := func(c *ToolMetricCounts) {
		switch metric {
		case ToolMetricSuccess:
			c.Success++
		case ToolMetricError:
			c.Error++
		case ToolMetricApprovalPause:
			c.ApprovalPause++
		case ToolMetricLoopStop:
			c.LoopStop++
		case ToolMetricEvidenceBound:
			c.EvidenceBound++
		case ToolMetricTruncated:
			c.Truncated++
		case ToolMetricArtifact:
			c.Artifact++
		default:
			return
		}
	}
	if metric == ToolMetricSuccess || metric == ToolMetricError || metric == ToolMetricApprovalPause ||
		metric == ToolMetricLoopStop || metric == ToolMetricEvidenceBound ||
		metric == ToolMetricTruncated || metric == ToolMetricArtifact {
		increment(&s.Total)
		toolCounts := s.ByTool[tool]
		increment(&toolCounts)
		s.ByTool[tool] = toolCounts
	}
	if metric == ToolMetricError {
		code := strings.TrimSpace(errorCode)
		if code == "" {
			code = "unknown"
		}
		if _, exists := s.ErrorsByCode[code]; !exists && len(s.ErrorsByCode) >= maxToolMetricErrorBuckets {
			code = "_other"
		}
		s.ErrorsByCode[code]++
	}
	return true
}

func (s ToolMetricsSnapshot) clone() ToolMetricsSnapshot {
	out := s
	out.ByTool = make(map[string]ToolMetricCounts, len(s.ByTool))
	for tool, counts := range s.ByTool {
		out.ByTool[tool] = counts
	}
	out.ErrorsByCode = make(map[string]int, len(s.ErrorsByCode))
	for code, count := range s.ErrorsByCode {
		out.ErrorsByCode[code] = count
	}
	return out
}

func (r *toolMetricsRecorder) record(metric, tool, errorCode string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.snapshot.SchemaVersion == "" {
		r.snapshot = newToolMetricsSnapshot()
	}
	r.snapshot.add(metric, tool, errorCode)
}

// ToolMetrics returns a bounded, deterministic snapshot of tool metrics
// aggregated by this Engine instance. It is safe for concurrent use and nil
// safe.
func (e *Engine) ToolMetrics() ToolMetricsSnapshot {
	if e == nil {
		return newToolMetricsSnapshot()
	}
	e.toolMetrics.mu.Lock()
	defer e.toolMetrics.mu.Unlock()
	if e.toolMetrics.snapshot.SchemaVersion == "" {
		return newToolMetricsSnapshot()
	}
	return e.toolMetrics.snapshot.clone()
}

// AggregateToolMetrics derives the bounded metrics snapshot from durable
// events (tool_metric events only; other event kinds are ignored). Malformed
// tool_metric payloads and unknown metrics fail closed.
func AggregateToolMetrics(events []domain.Event) (ToolMetricsSnapshot, error) {
	snap := newToolMetricsSnapshot()
	for _, ev := range events {
		if ev.Kind != EventKindToolMetric {
			continue
		}
		var payload toolMetricEventPayload
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &payload); err != nil {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: decode %s payload: %w", EventKindToolMetric, err)
		}
		if payload.SchemaVersion != ToolMetricsSchemaVersion {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: unsupported %s schema_version", EventKindToolMetric)
		}
		switch payload.Metric {
		case ToolMetricSuccess, ToolMetricError, ToolMetricApprovalPause,
			ToolMetricLoopStop, ToolMetricEvidenceBound, ToolMetricTruncated, ToolMetricArtifact:
		default:
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: unknown %s metric", EventKindToolMetric)
		}
		if strings.TrimSpace(payload.Tool) == "" {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event missing tool", EventKindToolMetric)
		}
		if safeToolMetricLabel(payload.Tool, 128, nil) != payload.Tool {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid tool label", EventKindToolMetric)
		}
		if payload.ErrorCode != "" && safeToolMetricLabel(payload.ErrorCode, 64, nil) != payload.ErrorCode {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid error_code label", EventKindToolMetric)
		}
		if payload.Role != "" && safeToolMetricLabel(payload.Role, 64, nil) != payload.Role {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid role label", EventKindToolMetric)
		}
		if payload.Outcome != "" && safeToolMetricLabel(payload.Outcome, 32, nil) != payload.Outcome {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid outcome label", EventKindToolMetric)
		}
		if payload.ApprovalKind != "" && safeToolMetricLabel(payload.ApprovalKind, 64, nil) != payload.ApprovalKind {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid approval_kind label", EventKindToolMetric)
		}
		if payload.InvocationID != "" && safeToolMetricRef(payload.InvocationID, nil) != payload.InvocationID {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid invocation_id", EventKindToolMetric)
		}
		if payload.ApprovalID != "" && safeToolMetricRef(payload.ApprovalID, nil) != payload.ApprovalID {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid approval_id", EventKindToolMetric)
		}
		if len(payload.ArtifactRefs) > maxToolMetricRefs || len(payload.EvidenceRefs) > maxToolMetricRefs {
			return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has too many refs", EventKindToolMetric)
		}
		for _, refs := range [][]string{payload.ArtifactRefs, payload.EvidenceRefs} {
			for _, ref := range refs {
				if safeToolMetricRef(ref, nil) != ref {
					return ToolMetricsSnapshot{}, fmt.Errorf("engine: %s event has invalid ref", EventKindToolMetric)
				}
			}
		}
		snap.add(payload.Metric, payload.Tool, payload.ErrorCode)
	}
	return snap, nil
}

func safeToolMetricLabel(raw string, max int, redactor toolMetricRedactor) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || max <= 0 {
		return ""
	}
	if inteltools.RedactText(raw) != raw {
		return ""
	}
	if redactor != nil && (redactor.ContainsExactSecret(raw) || redactor.RedactString(raw) != raw) {
		return ""
	}
	out := sanitizeMatrixSummaryField(raw)
	if out == "" || out != raw || len(out) > max {
		return ""
	}
	for i := 0; i < len(out); i++ {
		c := out[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' {
			continue
		}
		return ""
	}
	return out
}

func safeToolMetricRef(raw string, redactor toolMetricRedactor) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 256 {
		return ""
	}
	if inteltools.RedactText(raw) != raw {
		return ""
	}
	if redactor != nil && (redactor.ContainsExactSecret(raw) || redactor.RedactString(raw) != raw) {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f {
			return ""
		}
	}
	return raw
}

func safeToolMetricRefs(values []string, redactor toolMetricRedactor) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		ref := safeToolMetricRef(raw, redactor)
		if ref == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		out = append(out, ref)
	}
	sort.Strings(out)
	if len(out) > maxToolMetricRefs {
		out = out[:maxToolMetricRefs]
	}
	return out
}

// auditToolName redacts a model-supplied tool name before it is written to
// durable tool audit/metric events. Known registry names are unchanged; exact
// operator/vault secrets or secret-shaped names are masked.
func (e *Engine) auditToolName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "unknown"
	}
	redacted := redactOutcomeText(e.effectiveRedactor(), name)
	if strings.TrimSpace(redacted) == "" {
		return "unknown"
	}
	return redacted
}

// recordToolMetrics emits bounded tool_metric events + counters for one tool
// outcome. callers pass only outcome metadata; raw args, output, descriptions
// and raw evidence never enter metrics. Best-effort event append errors never
// change the authoritative tool outcome.
func (e *Engine) recordToolMetrics(
	ctx context.Context,
	run *domain.Run,
	node *domain.Node,
	toolName, invocationID string,
	outcome *agents.ToolCallOutcome,
	provenanceLinked bool,
) {
	if e == nil || outcome == nil {
		return
	}
	runID, nodeID, role := "", "", ""
	if run != nil {
		runID = run.ID
	}
	if node != nil {
		nodeID = node.ID
		role = node.AgentRole
	}
	redactor := e.effectiveRedactor()
	safeTool := safeToolMetricLabel(toolName, 128, redactor)
	if safeTool == "" {
		safeTool = "unknown"
	}
	safeRole := safeToolMetricLabel(role, 64, redactor)
	safeOutcome := safeToolMetricLabel(outcome.Status, 32, redactor)
	if safeOutcome == "" {
		safeOutcome = "unknown"
	}
	safeErrorCode := safeToolMetricLabel(outcome.ErrorCode, 64, redactor)
	safeInvocationID := safeToolMetricRef(invocationID, redactor)
	safeApprovalID := safeToolMetricRef(outcome.ApprovalID, redactor)
	safeApprovalKind := safeToolMetricLabel(outcome.ApprovalKind, 64, redactor)
	artifactRefs := safeToolMetricRefs(mergeUniqueRefs(outcome.ArtifactRefs, outcome.ArtifactIDs), redactor)
	evidenceRefs := safeToolMetricRefs(outcome.EvidenceRefs, redactor)

	primary := ToolMetricError
	switch {
	case outcome.Status == agents.ToolStatusNeedsApproval:
		primary = ToolMetricApprovalPause
	case outcome.ErrorCode == "duplicate_tool_call":
		primary = ToolMetricLoopStop
	case outcome.Status == agents.ToolStatusDone && strings.TrimSpace(outcome.Error) == "":
		primary = ToolMetricSuccess
	}
	metrics := []string{primary}
	if primary == ToolMetricSuccess && (provenanceLinked || len(evidenceRefs) > 0) {
		metrics = append(metrics, ToolMetricEvidenceBound)
	}
	if outcome.Truncated {
		metrics = append(metrics, ToolMetricTruncated)
	}
	if len(artifactRefs) > 0 {
		metrics = append(metrics, ToolMetricArtifact)
	}

	for _, metric := range metrics {
		e.toolMetrics.record(metric, safeTool, safeErrorCode)
		payload := toolMetricEventPayload{
			SchemaVersion:    ToolMetricsSchemaVersion,
			Metric:           metric,
			Tool:             safeTool,
			Role:             safeRole,
			Outcome:          safeOutcome,
			ErrorCode:        safeErrorCode,
			Retryable:        outcome.Retryable,
			Truncated:        outcome.Truncated,
			ProvenanceLinked: provenanceLinked,
			InvocationID:     safeInvocationID,
			ApprovalID:       safeApprovalID,
			ApprovalKind:     safeApprovalKind,
			ArtifactRefs:     artifactRefs,
			EvidenceRefs:     evidenceRefs,
		}
		if e.Store != nil {
			var runPtr *string
			if runID != "" {
				runIDCopy := runID
				runPtr = &runIDCopy
			}
			_ = e.appendEvent(ctx, runPtr, nodeID, EventKindToolMetric, domain.EventActorTool, "tool_metrics", payload)
		}
		if sink, ok := e.Metrics.(ToolMetricSink); ok && sink != nil {
			sink.ToolMetric(metric, safeTool, safeOutcome, safeErrorCode, outcome.Retryable)
		}
	}
}

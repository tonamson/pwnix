package trajectory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	eventKindTrajectoryCaptured = "trajectory_captured"
	captureMediaTypeJSON        = "application/json"
	captureMediaTypeText        = "text/plain"
	maxCaptureErrorBytes        = 4096
	maxCaptureModelBytes        = 255
)

// CaptureService persists every gateway LLM attempt into trajectories,
// llm_calls and trajectory_steps, redacting content before any blob or DB
// write. Capture mode is resolved per engagement (off|metadata|full); nil
// redactor and sanitization failures fail closed and never write raw data.
type CaptureService struct {
	Store    *store.Store
	Blobs    *BlobStore
	Redactor *vault.Redactor
	Now      func() time.Time
	Mode     func(ctx context.Context, engagementID string) domain.TraceCaptureMode
	// AssistantMode resolves the capture mode for the site-wide assistant
	// chat (no engagement). When nil the assistant_trace_capture_mode
	// setting is read directly (default off).
	AssistantMode func(ctx context.Context) domain.TraceCaptureMode

	// mu serializes trajectory get-or-create, step sequencing and writes so
	// concurrent captures for the same run share one trajectory and event.
	mu sync.Mutex
}

var _ gateway.Capturer = (*CaptureService)(nil)

type captureRequestPayload struct {
	Model       string               `json:"model"`
	System      string               `json:"system"`
	Messages    []providers.Message  `json:"messages"`
	Tools       []providers.ToolSpec `json:"tools,omitempty"`
	MaxTokens   int                  `json:"max_tokens"`
	Temperature *float64             `json:"temperature,omitempty"`
}

type captureResponsePayload struct {
	Text               string               `json:"text"`
	ToolCalls          []providers.ToolCall `json:"tool_calls,omitempty"`
	ReasoningText      string               `json:"reasoning_text,omitempty"`
	StopReason         string               `json:"stop_reason,omitempty"`
	Usage              providers.Usage      `json:"usage"`
	Error              string               `json:"error,omitempty"`
	LatencyMS          int                  `json:"latency_ms"`
	ProviderRequestID  string               `json:"provider_request_id,omitempty"`
	ReasoningAvailable bool                 `json:"reasoning_available"`
}

type captureSamplingParams struct {
	MaxTokens   int      `json:"max_tokens,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
}

type captureAssistantPayload struct {
	Text      string               `json:"text,omitempty"`
	ToolCalls []providers.ToolCall `json:"tool_calls,omitempty"`
}

type trajectoryCapturedPayload struct {
	TrajectoryID string `json:"trajectory_id"`
	EngagementID string `json:"engagement_id"`
	Source       string `json:"source,omitempty"`
	ThreadID     string `json:"thread_id,omitempty"`
}

type captureStep struct {
	kind       domain.TrajectoryStepKind
	role       string
	toolName   string
	toolCallID string
	content    []byte
	isResponse bool
}

type preparedCapture struct {
	nodeID            string
	agentRole         string
	providerProfileID string
	protocol          string
	model             string
	promptVersion     string
	requestBytes      []byte
	requestHash       string
	toolsHash         string
	responseBytes     []byte
	reasoningBytes    []byte
	hasReasoning      bool
	errorText         string
	stopReason        string
	samplingJSON      string
	usageJSON         string
	providerRequestID string
	steps             []captureStep
}

func (s *CaptureService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// captureTarget is where one call is recorded: a run trajectory, or the
// single chat trajectory of a (source, thread_id) pair.
type captureTarget struct {
	source     domain.TrajectorySource
	run        *domain.Run
	engagement *domain.Engagement // nil for the assistant
	threadID   string
	mode       domain.TraceCaptureMode
}

func (t captureTarget) runID() string {
	if t.run == nil {
		return ""
	}
	return t.run.ID
}

func (t captureTarget) engagementID() string {
	if t.engagement == nil {
		return ""
	}
	return t.engagement.ID
}

// resolveTarget picks the trajectory and capture mode for rec. Calls with a
// RunID behave exactly as before; run-less Supervisor chat uses its
// engagement's mode and the assistant uses the global assistant setting.
func (s *CaptureService) resolveTarget(ctx context.Context, rec gateway.CallCapture) (captureTarget, error) {
	if rec.RunID != "" || rec.ThreadSource == "" {
		run, err := s.Store.GetRun(ctx, rec.RunID)
		if err != nil {
			return captureTarget{}, fmt.Errorf("trajectory: capture lookup run: %w", err)
		}
		engagement, err := s.Store.GetEngagement(ctx, run.EngagementID)
		if err != nil {
			return captureTarget{}, fmt.Errorf("trajectory: capture lookup engagement: %w", err)
		}
		return captureTarget{source: domain.TrajectorySourceRun, run: run, engagement: engagement, mode: s.engagementMode(ctx, engagement)}, nil
	}
	if strings.TrimSpace(rec.ThreadID) == "" {
		return captureTarget{}, errors.New("trajectory: capture chat thread id is required")
	}
	switch rec.ThreadSource {
	case domain.TrajectorySourceSupervisor:
		engagement, err := s.Store.GetEngagement(ctx, rec.EngagementID)
		if err != nil {
			return captureTarget{}, fmt.Errorf("trajectory: capture lookup engagement: %w", err)
		}
		return captureTarget{source: rec.ThreadSource, engagement: engagement, threadID: rec.ThreadID, mode: s.engagementMode(ctx, engagement)}, nil
	case domain.TrajectorySourceAssistant:
		var mode domain.TraceCaptureMode
		if s.AssistantMode != nil {
			mode = s.AssistantMode(ctx)
		} else {
			m, err := s.Store.TraceCaptureModeSetting(ctx, domain.AssistantTraceCaptureModeSetting)
			if err != nil {
				return captureTarget{}, fmt.Errorf("trajectory: capture assistant mode: %w", err)
			}
			mode = m
		}
		return captureTarget{source: rec.ThreadSource, threadID: rec.ThreadID, mode: mode.Effective()}, nil
	default:
		return captureTarget{}, fmt.Errorf("trajectory: capture unknown thread source %q", rec.ThreadSource)
	}
}

func (s *CaptureService) engagementMode(ctx context.Context, engagement *domain.Engagement) domain.TraceCaptureMode {
	if s.Mode != nil {
		return s.Mode(ctx, engagement.ID).Effective()
	}
	return engagement.TraceCaptureMode.Effective()
}

// CaptureCall implements gateway.Capturer. It resolves the target trajectory
// (run, Supervisor chat or assistant chat) and capture mode, redacts every
// request/response/reasoning field with SanitizeForCapture before writes, and
// stores metadata or full encrypted blobs depending on the mode.
func (s *CaptureService) CaptureCall(ctx context.Context, rec gateway.CallCapture) error {
	if s == nil || s.Store == nil {
		return errors.New("trajectory: capture store is required")
	}
	target, err := s.resolveTarget(ctx, rec)
	if err != nil {
		return err
	}
	mode := target.mode
	if !mode.Valid() {
		return fmt.Errorf("trajectory: capture unknown mode %q", mode)
	}
	if mode == domain.TraceCaptureOff {
		return nil
	}
	if s.Redactor == nil {
		return fmt.Errorf("trajectory: capture: %w", ErrRedactorRequired)
	}
	if s.Blobs == nil {
		return errors.New("trajectory: capture blob store is required")
	}
	if mode == domain.TraceCaptureFull {
		if err := s.Blobs.validate(); err != nil {
			return err
		}
	}

	prepared, err := prepareCapture(s.Redactor, rec)
	if err != nil {
		return err
	}
	now := s.nowUTC()

	// Serialize trajectory/step mutation so concurrent captures share one
	// trajectory and append the captured event once.
	s.mu.Lock()
	defer s.mu.Unlock()

	trajectory, err := s.getOrCreateTrajectory(ctx, target, prepared, now)
	if err != nil {
		return err
	}
	existingSteps, err := s.Store.ListTrajectorySteps(ctx, trajectory.ID)
	if err != nil {
		return fmt.Errorf("trajectory: capture list steps: %w", err)
	}
	nextSeq := 0
	for _, st := range existingSteps {
		if st.Seq >= nextSeq {
			nextSeq = st.Seq + 1
		}
	}

	requestArtifactID, responseArtifactID, reasoningArtifactID := "", "", ""
	if mode == domain.TraceCaptureFull {
		reqRef, err := s.Blobs.Put(ctx, prepared.requestBytes, captureMediaTypeJSON)
		if err != nil {
			return fmt.Errorf("trajectory: capture store request blob: %w", err)
		}
		respRef, err := s.Blobs.Put(ctx, prepared.responseBytes, captureMediaTypeJSON)
		if err != nil {
			return fmt.Errorf("trajectory: capture store response blob: %w", err)
		}
		requestArtifactID = reqRef.ID
		responseArtifactID = respRef.ID
		if prepared.hasReasoning {
			reasonRef, err := s.Blobs.Put(ctx, prepared.reasoningBytes, captureMediaTypeText)
			if err != nil {
				return fmt.Errorf("trajectory: capture store reasoning blob: %w", err)
			}
			reasoningArtifactID = reasonRef.ID
		}
	}

	type stepArtifacts struct {
		content   string
		reasoning string
	}
	stepRefs := make([]stepArtifacts, len(prepared.steps))
	if mode == domain.TraceCaptureFull {
		for i, step := range prepared.steps {
			if step.isResponse {
				stepRefs[i].content = responseArtifactID
				if step.kind == domain.TrajectoryStepAssistant {
					stepRefs[i].reasoning = reasoningArtifactID
				}
				continue
			}
			contentRef, err := s.Blobs.Put(ctx, step.content, captureMediaTypeForStep(step))
			if err != nil {
				return fmt.Errorf("trajectory: capture store step blob: %w", err)
			}
			stepRefs[i].content = contentRef.ID
		}
	}

	latencyMS := rec.LatencyMS
	if latencyMS < 0 {
		latencyMS = 0
	}
	call := domain.LLMCall{
		ID:                  uuid.NewString(),
		TrajectoryID:        trajectory.ID,
		RunID:               target.runID(),
		NodeID:              prepared.nodeID,
		ThreadID:            target.threadID,
		EngagementID:        target.engagementID(),
		AgentRole:           prepared.agentRole,
		ProviderProfileID:   prepared.providerProfileID,
		Protocol:            prepared.protocol,
		Model:               prepared.model,
		PromptVersion:       prepared.promptVersion,
		HarnessVersion:      "",
		Attempt:             rec.Attempt,
		RequestHash:         prepared.requestHash,
		RequestArtifactID:   requestArtifactID,
		ResponseArtifactID:  responseArtifactID,
		ReasoningArtifactID: reasoningArtifactID,
		ToolsHash:           prepared.toolsHash,
		SamplingParamsJSON:  prepared.samplingJSON,
		UsageJSON:           prepared.usageJSON,
		StopReason:          prepared.stopReason,
		Error:               prepared.errorText,
		LatencyMS:           latencyMS,
		ReasoningAvailable:  prepared.hasReasoning,
		Kind:                domain.LLMCallKindChat,
		CreatedAt:           now,
	}
	if err := s.Store.CreateLLMCall(ctx, call); err != nil {
		return fmt.Errorf("trajectory: capture create llm call: %w", err)
	}

	for i, step := range prepared.steps {
		row := domain.TrajectoryStep{
			ID:                  uuid.NewString(),
			TrajectoryID:        trajectory.ID,
			Seq:                 nextSeq + i,
			Kind:                step.kind,
			Role:                step.role,
			NodeID:              prepared.nodeID,
			ToolName:            step.toolName,
			ToolCallID:          step.toolCallID,
			ContentArtifactID:   stepRefs[i].content,
			ReasoningArtifactID: stepRefs[i].reasoning,
			CreatedAt:           now,
		}
		if err := s.Store.CreateTrajectoryStep(ctx, row); err != nil {
			return fmt.Errorf("trajectory: capture create step: %w", err)
		}
	}
	return nil
}

func (s *CaptureService) getOrCreateTrajectory(ctx context.Context, target captureTarget, prepared *preparedCapture, now time.Time) (*domain.Trajectory, error) {
	if target.run != nil {
		existing, err := s.Store.ListTrajectoriesByRun(ctx, target.run.ID)
		if err != nil {
			return nil, fmt.Errorf("trajectory: capture list trajectories: %w", err)
		}
		if len(existing) > 0 {
			tr := existing[0]
			return &tr, nil
		}
	} else {
		existing, err := s.Store.GetChatTrajectory(ctx, target.source, target.threadID)
		if err == nil {
			return existing, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("trajectory: capture get chat trajectory: %w", err)
		}
	}
	trajectory := domain.Trajectory{
		ID:            uuid.NewString(),
		Source:        target.source,
		EngagementID:  target.engagementID(),
		RunID:         target.runID(),
		ThreadID:      target.threadID,
		TeacherModel:  prepared.model,
		PromptVersion: prepared.promptVersion,
		Status:        "active",
		RewardJSON:    "{}",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if target.engagement != nil {
		trajectory.Profile = target.engagement.Profile
		trajectory.Environment = target.engagement.Environment
	}
	if err := s.Store.CreateTrajectory(ctx, trajectory); err != nil {
		return nil, fmt.Errorf("trajectory: capture create trajectory: %w", err)
	}
	captured := trajectoryCapturedPayload{TrajectoryID: trajectory.ID, EngagementID: trajectory.EngagementID}
	if target.run == nil {
		captured.Source = string(trajectory.Source)
		captured.ThreadID = trajectory.ThreadID
	}
	payload, err := json.Marshal(captured)
	if err != nil {
		return nil, fmt.Errorf("trajectory: capture encode event: %w", err)
	}
	var runID *string
	if target.run != nil {
		id := target.run.ID
		runID = &id
	}
	if _, err := s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runID,
		Ts:          now,
		Kind:        eventKindTrajectoryCaptured,
		ActorType:   domain.EventActorSystem,
		ActorID:     "trajectory_capture",
		PayloadJSON: string(payload),
	}); err != nil {
		return nil, fmt.Errorf("trajectory: capture append event: %w", err)
	}
	return &trajectory, nil
}

func prepareCapture(redactor *vault.Redactor, rec gateway.CallCapture) (*preparedCapture, error) {
	if redactor == nil {
		return nil, fmt.Errorf("trajectory: capture: %w", ErrRedactorRequired)
	}
	prepared := &preparedCapture{}
	var err error
	if prepared.nodeID, err = sanitizeMetadataString(redactor, rec.NodeID, maxCaptureErrorBytes); err != nil {
		return nil, err
	}
	if prepared.agentRole, err = sanitizeMetadataString(redactor, rec.AgentRole, maxCaptureErrorBytes); err != nil {
		return nil, err
	}
	if prepared.providerProfileID, err = sanitizeMetadataString(redactor, rec.ProviderProfileID, maxCaptureErrorBytes); err != nil {
		return nil, err
	}
	if prepared.protocol, err = sanitizeMetadataString(redactor, rec.Protocol, maxCaptureErrorBytes); err != nil {
		return nil, err
	}
	if prepared.model, err = sanitizeMetadataString(redactor, rec.Model, maxCaptureModelBytes); err != nil {
		return nil, err
	}
	if prepared.promptVersion, err = sanitizeMetadataString(redactor, rec.PromptVersion, maxCaptureErrorBytes); err != nil {
		return nil, err
	}
	if prepared.errorText, err = sanitizeMetadataString(redactor, rec.Error, maxCaptureErrorBytes); err != nil {
		return nil, err
	}
	if prepared.stopReason, err = sanitizeMetadataString(redactor, rec.StopReason, maxCaptureErrorBytes); err != nil {
		return nil, err
	}
	if prepared.providerRequestID, err = sanitizeMetadataString(redactor, rec.ProviderRequestID, maxCaptureErrorBytes); err != nil {
		return nil, err
	}

	system, err := sanitizeCaptureText(redactor, rec.System)
	if err != nil {
		return nil, err
	}
	messages, err := sanitizeCaptureMessages(redactor, rec.Messages)
	if err != nil {
		return nil, err
	}
	tools, err := sanitizeCaptureTools(redactor, rec.Tools)
	if err != nil {
		return nil, err
	}
	responseText, err := sanitizeCaptureText(redactor, rec.ResponseText)
	if err != nil {
		return nil, err
	}
	toolCalls, err := sanitizeCaptureToolCalls(redactor, rec.ToolCalls)
	if err != nil {
		return nil, err
	}
	reasoning, err := sanitizeCaptureText(redactor, rec.ReasoningText)
	if err != nil {
		return nil, err
	}
	prepared.hasReasoning = rec.ReasoningAvailable || reasoning != ""
	prepared.reasoningBytes = []byte(reasoning)
	if !prepared.hasReasoning {
		prepared.reasoningBytes = nil
	}

	// Canonical redacted request JSON: hash and (in full mode) store.
	requestJSON, err := json.Marshal(captureRequestPayload{
		Model:       prepared.model,
		System:      system,
		Messages:    messages,
		Tools:       tools,
		MaxTokens:   rec.MaxTokens,
		Temperature: cloneTemperature(rec.Temperature),
	})
	if err != nil {
		return nil, fmt.Errorf("trajectory: capture encode request: %w", err)
	}
	requestBytes, err := sanitizeCaptureJSONBytes(redactor, requestJSON)
	if err != nil {
		return nil, err
	}
	prepared.requestBytes = requestBytes
	prepared.requestHash = sha256Hex(requestBytes)

	if len(tools) == 0 {
		prepared.toolsHash = ""
	} else {
		toolsJSON, err := json.Marshal(tools)
		if err != nil {
			return nil, fmt.Errorf("trajectory: capture encode tools: %w", err)
		}
		toolsBytes, err := sanitizeCaptureJSONBytes(redactor, toolsJSON)
		if err != nil {
			return nil, err
		}
		prepared.toolsHash = sha256Hex(toolsBytes)
	}

	// Canonical redacted response JSON: hash and (in full mode) store.
	latencyMS := rec.LatencyMS
	if latencyMS < 0 {
		latencyMS = 0
	}
	responseJSON, err := json.Marshal(captureResponsePayload{
		Text:               responseText,
		ToolCalls:          toolCalls,
		ReasoningText:      reasoning,
		StopReason:         prepared.stopReason,
		Usage:              rec.Usage,
		Error:              prepared.errorText,
		LatencyMS:          latencyMS,
		ProviderRequestID:  prepared.providerRequestID,
		ReasoningAvailable: prepared.hasReasoning,
	})
	if err != nil {
		return nil, fmt.Errorf("trajectory: capture encode response: %w", err)
	}
	responseBytes, err := sanitizeCaptureJSONBytes(redactor, responseJSON)
	if err != nil {
		return nil, err
	}
	prepared.responseBytes = responseBytes

	samplingJSON, err := json.Marshal(captureSamplingParams{
		MaxTokens:   rec.MaxTokens,
		Temperature: cloneTemperature(rec.Temperature),
	})
	if err != nil {
		return nil, fmt.Errorf("trajectory: capture encode sampling params: %w", err)
	}
	prepared.samplingJSON = string(samplingJSON)
	usageJSON, err := json.Marshal(rec.Usage)
	if err != nil {
		return nil, fmt.Errorf("trajectory: capture encode usage: %w", err)
	}
	prepared.usageJSON = string(usageJSON)

	prepared.steps, err = buildCaptureSteps(redactor, system, messages, responseText, toolCalls, prepared.hasReasoning)
	if err != nil {
		return nil, err
	}
	return prepared, nil
}

func buildCaptureSteps(redactor *vault.Redactor, system string, messages []providers.Message, responseText string, toolCalls []providers.ToolCall, hasReasoning bool) ([]captureStep, error) {
	var steps []captureStep
	addStep := func(step captureStep) error {
		if !step.isResponse {
			sanitized, err := SanitizeForCapture(redactor, step.content)
			if err != nil {
				return err
			}
			step.content = sanitized
		}
		steps = append(steps, step)
		return nil
	}
	if system != "" {
		if err := addStep(captureStep{
			kind:    domain.TrajectoryStepSystem,
			role:    string(providers.RoleSystem),
			content: []byte(system),
		}); err != nil {
			return nil, err
		}
	}
	for _, msg := range messages {
		switch msg.Role {
		case providers.RoleUser:
			if err := addStep(captureStep{
				kind:    domain.TrajectoryStepUser,
				role:    string(providers.RoleUser),
				content: []byte(joinMessageText(msg)),
			}); err != nil {
				return nil, err
			}
		case providers.RoleSystem:
			if err := addStep(captureStep{
				kind:    domain.TrajectoryStepSystem,
				role:    string(providers.RoleSystem),
				content: []byte(joinMessageText(msg)),
			}); err != nil {
				return nil, err
			}
		case providers.RoleAssistant:
			content, err := assistantMessageBytes(msg)
			if err != nil {
				return nil, err
			}
			if err := addStep(captureStep{
				kind:    domain.TrajectoryStepAssistant,
				role:    string(providers.RoleAssistant),
				content: content,
			}); err != nil {
				return nil, err
			}
		case providers.RoleTool:
			toolName, toolCallID := toolResultMeta(msg)
			if err := addStep(captureStep{
				kind:       domain.TrajectoryStepTool,
				role:       string(providers.RoleTool),
				toolName:   cleanTrajectoryText(toolName, maxCaptureErrorBytes),
				toolCallID: cleanTrajectoryText(toolCallID, maxCaptureErrorBytes),
				content:    []byte(toolResultText(msg)),
			}); err != nil {
				return nil, err
			}
		default:
			if err := addStep(captureStep{
				kind:    domain.TrajectoryStepObservation,
				role:    cleanTrajectoryText(string(msg.Role), maxCaptureErrorBytes),
				content: []byte(joinMessageText(msg)),
			}); err != nil {
				return nil, err
			}
		}
	}
	if responseText != "" || len(toolCalls) > 0 || hasReasoning {
		steps = append(steps, captureStep{
			kind:       domain.TrajectoryStepAssistant,
			role:       string(providers.RoleAssistant),
			isResponse: true,
		})
	}
	return steps, nil
}

func sanitizeCaptureText(redactor *vault.Redactor, s string) (string, error) {
	if s == "" {
		return "", nil
	}
	out, err := SanitizeForCapture(redactor, []byte(s))
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func sanitizeCaptureJSONBytes(redactor *vault.Redactor, raw []byte) ([]byte, error) {
	out, err := SanitizeForCapture(redactor, raw)
	if err != nil {
		return nil, err
	}
	if !json.Valid(out) {
		// Oversized JSON is truncated at MaxCaptureBytes with the standard
		// marker; accept that truncated form only when the input exceeded the
		// cap. Any other corruption fails closed.
		if len(raw) > MaxCaptureBytes && bytes.HasSuffix(out, []byte(TruncationMarker)) {
			return out, nil
		}
		return nil, errors.New("trajectory: capture sanitized JSON is invalid")
	}
	return out, nil
}

func sanitizeMetadataString(redactor *vault.Redactor, s string, max int) (string, error) {
	if s == "" {
		return "", nil
	}
	out, err := SanitizeForCapture(redactor, []byte(s))
	if err != nil {
		return "", err
	}
	return cleanTrajectoryText(string(out), max), nil
}

func cleanTrajectoryText(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			// Drop control characters rejected by domain validation.
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if max > 0 && len(out) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return out
}

func sanitizeCaptureMessages(redactor *vault.Redactor, in []providers.Message) ([]providers.Message, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]providers.Message, len(in))
	for i, msg := range in {
		role, err := sanitizeMetadataString(redactor, string(msg.Role), maxCaptureErrorBytes)
		if err != nil {
			return nil, err
		}
		cp := providers.Message{Role: providers.Role(role)}
		if len(msg.Content) > 0 {
			cp.Content = make([]providers.ContentPart, len(msg.Content))
			for j, part := range msg.Content {
				p := providers.ContentPart{Type: part.Type, IsError: part.IsError}
				var err error
				if p.Text, err = sanitizeCaptureText(redactor, part.Text); err != nil {
					return nil, err
				}
				if p.ToolCallID, err = sanitizeCaptureText(redactor, part.ToolCallID); err != nil {
					return nil, err
				}
				if p.ToolName, err = sanitizeCaptureText(redactor, part.ToolName); err != nil {
					return nil, err
				}
				if p.Arguments, err = sanitizeCaptureText(redactor, part.Arguments); err != nil {
					return nil, err
				}
				if p.Output, err = sanitizeCaptureText(redactor, part.Output); err != nil {
					return nil, err
				}
				cp.Content[j] = p
			}
		}
		out[i] = cp
	}
	return out, nil
}

func sanitizeCaptureTools(redactor *vault.Redactor, in []providers.ToolSpec) ([]providers.ToolSpec, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]providers.ToolSpec, len(in))
	for i, tool := range in {
		cp := providers.ToolSpec{}
		var err error
		if cp.Name, err = sanitizeCaptureText(redactor, tool.Name); err != nil {
			return nil, err
		}
		if cp.Description, err = sanitizeCaptureText(redactor, tool.Description); err != nil {
			return nil, err
		}
		if len(tool.InputSchema) > 0 {
			schema, err := SanitizeForCapture(redactor, tool.InputSchema)
			if err != nil {
				return nil, err
			}
			if !json.Valid(schema) {
				fallback, marshalErr := json.Marshal(string(schema))
				if marshalErr != nil {
					return nil, fmt.Errorf("trajectory: capture sanitize tool schema: %w", marshalErr)
				}
				schema = fallback
			}
			cp.InputSchema = json.RawMessage(schema)
		}
		out[i] = cp
	}
	return out, nil
}

func sanitizeCaptureToolCalls(redactor *vault.Redactor, in []providers.ToolCall) ([]providers.ToolCall, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]providers.ToolCall, len(in))
	for i, call := range in {
		var err error
		if out[i].ID, err = sanitizeCaptureText(redactor, call.ID); err != nil {
			return nil, err
		}
		if out[i].Name, err = sanitizeCaptureText(redactor, call.Name); err != nil {
			return nil, err
		}
		if out[i].Arguments, err = sanitizeCaptureText(redactor, call.Arguments); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func joinMessageText(msg providers.Message) string {
	var parts []string
	for _, part := range msg.Content {
		if part.Text != "" {
			parts = append(parts, part.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func assistantMessageBytes(msg providers.Message) ([]byte, error) {
	var textParts []string
	var calls []providers.ToolCall
	for _, part := range msg.Content {
		if part.Type == "tool_call" {
			calls = append(calls, providers.ToolCall{ID: part.ToolCallID, Name: part.ToolName, Arguments: part.Arguments})
			continue
		}
		if part.Text != "" {
			textParts = append(textParts, part.Text)
		}
	}
	text := strings.Join(textParts, "\n")
	if len(calls) == 0 {
		return []byte(text), nil
	}
	payload, err := json.Marshal(captureAssistantPayload{Text: text, ToolCalls: calls})
	if err != nil {
		return nil, fmt.Errorf("trajectory: capture encode assistant message: %w", err)
	}
	return payload, nil
}

func toolResultMeta(msg providers.Message) (name, callID string) {
	for _, part := range msg.Content {
		if part.Type == "tool_result" || part.ToolCallID != "" || part.ToolName != "" {
			return part.ToolName, part.ToolCallID
		}
	}
	return "", ""
}

func toolResultText(msg providers.Message) string {
	var parts []string
	for _, part := range msg.Content {
		if part.Output != "" {
			parts = append(parts, part.Output)
		} else if part.Type == "tool_result" && part.Text != "" {
			parts = append(parts, part.Text)
		}
	}
	if len(parts) == 0 {
		return joinMessageText(msg)
	}
	return strings.Join(parts, "\n")
}

func cloneTemperature(in *float64) *float64 {
	if in == nil {
		return nil
	}
	v := *in
	return &v
}

func captureMediaTypeForStep(step captureStep) string {
	if step.kind == domain.TrajectoryStepAssistant && !step.isResponse {
		return captureMediaTypeJSON
	}
	return captureMediaTypeText
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

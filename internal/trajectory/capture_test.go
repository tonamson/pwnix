package trajectory_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

type captureHarness struct {
	st           *store.Store
	dbPath       string
	baseDir      string
	blobsDir     string
	blobs        *trajectory.BlobStore
	sealer       *secrets.Sealer
	redactor     *vault.Redactor
	engagementID string
	runID        string
	now          time.Time
	svc          *trajectory.CaptureService
}

func newCaptureHarness(t *testing.T, mode domain.TraceCaptureMode) *captureHarness {
	t.Helper()
	ctx := context.Background()
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "capture.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	blobsDir := filepath.Join(baseDir, "blobs")
	blobs := &trajectory.BlobStore{Dir: blobsDir, Sealer: sealer}
	redactor := vault.NewRedactor()
	redactor.AddSecret("Sup3rSecret!")

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	engagementID := uuid.NewString()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID:               engagementID,
		Name:             "capture-test",
		Status:           domain.EngagementActive,
		ValidFrom:        now.Add(-time.Hour),
		ValidTo:          now.Add(time.Hour),
		Profile:          domain.EngagementProfileWeb,
		Environment:      domain.EnvironmentLab,
		TraceCaptureMode: mode,
		CreatedAt:        now,
		UpdatedAt:        now,
	}))
	runID := uuid.NewString()
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID:               runID,
		EngagementID:     engagementID,
		Goal:             "capture test",
		Origin:           domain.OriginAPI,
		Status:           domain.RunRunning,
		ModelRoutingJSON: "{}",
		CreatedAt:        now,
		StartedAt:        now,
	}))

	h := &captureHarness{
		st:           st,
		dbPath:       dbPath,
		baseDir:      baseDir,
		blobsDir:     blobsDir,
		blobs:        blobs,
		sealer:       sealer,
		redactor:     redactor,
		engagementID: engagementID,
		runID:        runID,
		now:          now,
	}
	h.svc = &trajectory.CaptureService{
		Store:    st,
		Blobs:    blobs,
		Redactor: redactor,
		Now:      func() time.Time { return now },
	}
	return h
}

func captureCountRows(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n))
	return n
}

func captureEvents(t *testing.T, h *captureHarness) []domain.Event {
	t.Helper()
	evs, err := h.st.ListEvents(context.Background(), &h.runID, 0, 100)
	require.NoError(t, err)
	return evs
}

func captureEventsOfKind(evs []domain.Event, kind string) []domain.Event {
	var out []domain.Event
	for _, ev := range evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func assertNoForbiddenInDBAndBlobs(t *testing.T, dbPath string, blobsDir string, forbidden []string) {
	t.Helper()
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, secret := range forbidden {
			require.NotContains(t, string(data), secret, "secret %q leaked in %s", secret, path)
		}
	}
	objectsDir := filepath.Join(blobsDir, "objects")
	entries, err := os.ReadDir(objectsDir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	require.NoError(t, err)
	if len(entries) > 0 {
		info, err := os.Stat(objectsDir)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(objectsDir, entry.Name())
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.True(t, bytes.HasPrefix(raw, []byte("RTENC1")), "blob %s must use RTENC1 header", path)
		info, err := entry.Info()
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		for _, secret := range forbidden {
			require.NotContains(t, string(raw), secret, "secret %q leaked in blob %s", secret, path)
		}
	}
}

func fullCaptureRecord(runID string) gateway.CallCapture {
	temp := 0.2
	return gateway.CallCapture{
		RunID:             runID,
		NodeID:            "node-1",
		AgentRole:         "recon",
		PromptVersion:     "u7-v1",
		ProviderProfileID: "prof-1",
		Protocol:          "openai_chat",
		Model:             "deepseek-v4.1-flash",
		Attempt:           0,
		System:            "system prompt Authorization: Bearer sk-1234567890abcdef",
		Messages: []providers.Message{
			{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "find Sup3rSecret! and mail a@b.com"}}},
			{Role: providers.RoleTool, Content: []providers.ContentPart{{
				Type: "tool_result", ToolCallID: "tc-1", ToolName: "http_fetch",
				Output: "cookie: sid=abc123\nSup3rSecret!",
			}}},
		},
		Tools: []providers.ToolSpec{{
			Name: "http_fetch", Description: "fetch a URL",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		}},
		MaxTokens:    1024,
		Temperature:  &temp,
		ResponseText: "answer with Sup3rSecret! key sk-1234567890abcdef",
		ToolCalls: []providers.ToolCall{{
			ID: "tc-2", Name: "case_add", Arguments: `{"note":"Sup3rSecret!"}`,
		}},
		ReasoningText:      "think about Sup3rSecret! and bob@example.com",
		StopReason:         "stop",
		Usage:              providers.Usage{InputTokens: 10, OutputTokens: 5, ReasoningTokens: 2, TotalTokens: 17},
		LatencyMS:          123,
		ProviderRequestID:  "req-abc",
		ReasoningAvailable: true,
	}
}

func TestCaptureServiceFullModeRedactsAndStores(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	rec := fullCaptureRecord(h.runID)
	forbidden := []string{"Sup3rSecret!", "sk-1234567890abcdef", "a@b.com", "bob@example.com", "sid=abc123"}

	require.NoError(t, h.svc.CaptureCall(ctx, rec))

	// Trajectory created for the run with engagement snapshot metadata.
	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	tr := trajectories[0]
	require.NotEmpty(t, tr.ID)
	require.Equal(t, h.engagementID, tr.EngagementID)
	require.Equal(t, h.runID, tr.RunID)
	require.Equal(t, domain.EngagementProfileWeb, tr.Profile)
	require.Equal(t, domain.EnvironmentLab, tr.Environment)
	require.Equal(t, "deepseek-v4.1-flash", tr.TeacherModel)
	require.Equal(t, "u7-v1", tr.PromptVersion)
	require.Equal(t, "active", tr.Status)
	require.True(t, tr.CreatedAt.Equal(h.now))
	require.True(t, tr.UpdatedAt.Equal(h.now))

	// LLM call metadata and artifact references.
	calls, err := h.st.ListLLMCallsByTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, calls, 1)
	call := calls[0]
	require.Equal(t, tr.ID, call.TrajectoryID)
	require.Equal(t, h.runID, call.RunID)
	require.Equal(t, "node-1", call.NodeID)
	require.Empty(t, call.ThreadID)
	require.Equal(t, h.engagementID, call.EngagementID)
	require.Equal(t, "recon", call.AgentRole)
	require.Equal(t, "prof-1", call.ProviderProfileID)
	require.Equal(t, "openai_chat", call.Protocol)
	require.Equal(t, "deepseek-v4.1-flash", call.Model)
	require.Equal(t, "u7-v1", call.PromptVersion)
	require.Equal(t, 0, call.Attempt)
	require.Equal(t, domain.LLMCallKindChat, call.Kind)
	require.Equal(t, "stop", call.StopReason)
	require.Empty(t, call.Error)
	require.Equal(t, 123, call.LatencyMS)
	require.True(t, call.ReasoningAvailable)
	require.Len(t, call.RequestHash, 64)
	require.Len(t, call.ToolsHash, 64)
	require.Len(t, call.RequestArtifactID, 64)
	require.Len(t, call.ResponseArtifactID, 64)
	require.Len(t, call.ReasoningArtifactID, 64)
	require.Equal(t, call.RequestArtifactID, call.RequestHash, "untruncated request hash matches stored request blob id")

	var usage providers.Usage
	require.NoError(t, json.Unmarshal([]byte(call.UsageJSON), &usage))
	require.Equal(t, rec.Usage, usage)
	var sampling struct {
		MaxTokens   int      `json:"max_tokens"`
		Temperature *float64 `json:"temperature"`
	}
	require.NoError(t, json.Unmarshal([]byte(call.SamplingParamsJSON), &sampling))
	require.Equal(t, 1024, sampling.MaxTokens)
	require.NotNil(t, sampling.Temperature)
	require.Equal(t, 0.2, *sampling.Temperature)

	// Encrypted blobs decrypt to redacted, valid content and live at
	// blobsDir/objects/<sha256>.
	requestBytes, err := h.blobs.Get(ctx, call.RequestArtifactID)
	require.NoError(t, err)
	require.True(t, json.Valid(requestBytes))
	require.Contains(t, string(requestBytes), "[REDACTED]")
	require.Contains(t, string(requestBytes), "find [REDACTED]")
	for _, secret := range forbidden {
		require.NotContains(t, string(requestBytes), secret)
	}
	responseBytes, err := h.blobs.Get(ctx, call.ResponseArtifactID)
	require.NoError(t, err)
	require.True(t, json.Valid(responseBytes))
	require.Contains(t, string(responseBytes), `"answer with [REDACTED]`)
	require.Contains(t, string(responseBytes), `"case_add"`)
	for _, secret := range forbidden {
		require.NotContains(t, string(responseBytes), secret)
	}
	var responsePayload map[string]any
	require.NoError(t, json.Unmarshal(responseBytes, &responsePayload))
	require.Equal(t, true, responsePayload["reasoning_available"])
	require.Equal(t, "stop", responsePayload["stop_reason"])
	require.Equal(t, "req-abc", responsePayload["provider_request_id"])
	reasoningBytes, err := h.blobs.Get(ctx, call.ReasoningArtifactID)
	require.NoError(t, err)
	require.Contains(t, string(reasoningBytes), "think about [REDACTED]")
	require.Contains(t, string(reasoningBytes), "[REDACTED]")
	for _, secret := range forbidden {
		require.NotContains(t, string(reasoningBytes), secret)
	}

	for _, id := range []string{call.RequestArtifactID, call.ResponseArtifactID, call.ReasoningArtifactID} {
		path := filepath.Join(h.blobsDir, "objects", id)
		_, err := os.Stat(path)
		require.NoError(t, err, "blob must exist at objects/<sha256>")
	}

	// Steps: system, request messages in order (user, tool), assistant response.
	steps, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, steps, 4)
	require.Equal(t, []domain.TrajectoryStepKind{
		domain.TrajectoryStepSystem, domain.TrajectoryStepUser,
		domain.TrajectoryStepTool, domain.TrajectoryStepAssistant,
	}, []domain.TrajectoryStepKind{steps[0].Kind, steps[1].Kind, steps[2].Kind, steps[3].Kind})
	require.Equal(t, []string{"system", "user", "tool", "assistant"}, []string{steps[0].Role, steps[1].Role, steps[2].Role, steps[3].Role})
	for i, step := range steps {
		require.Equal(t, i, step.Seq)
		require.Equal(t, "node-1", step.NodeID)
		require.NotEmpty(t, step.ContentArtifactID)
	}
	require.Empty(t, steps[0].ReasoningArtifactID)
	require.Empty(t, steps[1].ReasoningArtifactID)
	require.Empty(t, steps[2].ReasoningArtifactID)
	require.Equal(t, "http_fetch", steps[2].ToolName)
	require.Equal(t, "tc-1", steps[2].ToolCallID)
	require.Equal(t, call.ResponseArtifactID, steps[3].ContentArtifactID)
	require.Equal(t, call.ReasoningArtifactID, steps[3].ReasoningArtifactID)

	stepContents := make(map[string]string, len(steps))
	for _, step := range steps {
		content, err := h.blobs.Get(ctx, step.ContentArtifactID)
		require.NoError(t, err)
		stepContents[step.Role] = string(content)
		for _, secret := range forbidden {
			require.NotContains(t, string(content), secret)
		}
	}
	require.Contains(t, stepContents["system"], "[REDACTED]")
	require.Contains(t, stepContents["user"], "find [REDACTED]")
	require.Contains(t, stepContents["tool"], "[REDACTED]")
	require.Equal(t, string(responseBytes), stepContents["assistant"])

	// trajectory_captured event once, minimal payload, chain valid.
	events := captureEvents(t, h)
	capturedEvents := captureEventsOfKind(events, "trajectory_captured")
	require.Len(t, capturedEvents, 1)
	require.NotNil(t, capturedEvents[0].RunID)
	require.Equal(t, h.runID, *capturedEvents[0].RunID)
	require.Equal(t, domain.EventActorSystem, capturedEvents[0].ActorType)
	require.Contains(t, capturedEvents[0].PayloadJSON, tr.ID)
	for _, secret := range forbidden {
		require.NotContains(t, capturedEvents[0].PayloadJSON, secret)
	}
	require.NoError(t, h.st.VerifyEventChain(ctx))

	before := captureCountRows(t, h.st, "llm_calls")
	require.Equal(t, 1, before)
	assertNoForbiddenInDBAndBlobs(t, h.dbPath, h.blobsDir, forbidden)
}

func TestCaptureServiceMetadataModeStoresNoContent(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureMetadata)
	temp := 0.4
	rec := gateway.CallCapture{
		RunID:             h.runID,
		NodeID:            "node-meta",
		AgentRole:         "analyst",
		PromptVersion:     "u7-v1",
		ProviderProfileID: "prof-1",
		Protocol:          "openai_chat",
		Model:             "deepseek-v4.1-flash",
		Attempt:           1,
		System:            "system supersekret UNIQUE_SYSTEM_SNIPPET",
		Messages: []providers.Message{
			{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "UNIQUE_USER_SNIPPET Sup3rSecret! mail meta@example.com"}}},
		},
		Tools:              []providers.ToolSpec{{Name: "http_fetch", Description: "fetch"}},
		MaxTokens:          512,
		Temperature:        &temp,
		ResponseText:       "UNIQUE_RESPONSE_SNIPPET Sup3rSecret!",
		ReasoningText:      "UNIQUE_REASONING_SNIPPET Sup3rSecret!",
		StopReason:         "stop",
		Usage:              providers.Usage{InputTokens: 4, OutputTokens: 2, TotalTokens: 6},
		Error:              "provider rejected Sup3rSecret! sk-1234567890abcdef for meta@example.com",
		LatencyMS:          77,
		ProviderRequestID:  "req-meta",
		ReasoningAvailable: true,
	}
	forbidden := []string{"Sup3rSecret!", "sk-1234567890abcdef", "meta@example.com"}

	require.NoError(t, h.svc.CaptureCall(ctx, rec))

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	calls, err := h.st.ListLLMCallsByTrajectory(ctx, trajectories[0].ID)
	require.NoError(t, err)
	require.Len(t, calls, 1)
	call := calls[0]
	require.Empty(t, call.RequestArtifactID)
	require.Empty(t, call.ResponseArtifactID)
	require.Empty(t, call.ReasoningArtifactID)
	require.Len(t, call.RequestHash, 64)
	require.Len(t, call.ToolsHash, 64)
	require.NotEmpty(t, call.SamplingParamsJSON)
	require.NotEmpty(t, call.UsageJSON)
	require.Equal(t, "stop", call.StopReason)
	require.Contains(t, call.Error, "[REDACTED]")
	for _, secret := range forbidden {
		require.NotContains(t, call.Error, secret)
	}
	require.Equal(t, 1, call.Attempt)
	require.Equal(t, 77, call.LatencyMS)
	require.True(t, call.ReasoningAvailable)

	steps, err := h.st.ListTrajectorySteps(ctx, trajectories[0].ID)
	require.NoError(t, err)
	require.Len(t, steps, 3)
	require.Equal(t, []string{"system", "user", "assistant"}, []string{steps[0].Role, steps[1].Role, steps[2].Role})
	for _, step := range steps {
		require.Empty(t, step.ContentArtifactID)
		require.Empty(t, step.ReasoningArtifactID)
	}

	// No content blobs are written in metadata mode.
	_, err = os.Stat(filepath.Join(h.blobsDir, "objects"))
	require.ErrorIs(t, err, os.ErrNotExist)

	events := captureEvents(t, h)
	require.Len(t, captureEventsOfKind(events, "trajectory_captured"), 1)

	// No raw secrets or content snippets in DB raw bytes.
	assertNoForbiddenInDBAndBlobs(t, h.dbPath, h.blobsDir, append(forbidden, "UNIQUE_USER_SNIPPET", "UNIQUE_RESPONSE_SNIPPET", "UNIQUE_REASONING_SNIPPET", "UNIQUE_SYSTEM_SNIPPET"))
}

func TestCaptureServiceOffModeAndModeResolver(t *testing.T) {
	ctx := context.Background()

	t.Run("off mode creates nothing", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureOff)
		require.NoError(t, h.svc.CaptureCall(ctx, fullCaptureRecord(h.runID)))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectory_steps"))
		require.Equal(t, 0, captureCountRows(t, h.st, "events"))
		_, err := os.Stat(filepath.Join(h.blobsDir, "objects"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("mode callback overrides engagement mode", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureOff)
		var gotEngagementID string
		h.svc.Mode = func(_ context.Context, engagementID string) domain.TraceCaptureMode {
			gotEngagementID = engagementID
			return domain.TraceCaptureFull
		}
		require.NoError(t, h.svc.CaptureCall(ctx, fullCaptureRecord(h.runID)))
		require.Equal(t, h.engagementID, gotEngagementID)
		require.Equal(t, 1, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 1, captureCountRows(t, h.st, "llm_calls"))
	})

	t.Run("mode callback can disable full engagement", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureFull)
		h.svc.Mode = func(context.Context, string) domain.TraceCaptureMode { return domain.TraceCaptureOff }
		require.NoError(t, h.svc.CaptureCall(ctx, fullCaptureRecord(h.runID)))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
	})

	t.Run("empty callback mode maps to full (always-on)", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureFull)
		h.svc.Mode = func(context.Context, string) domain.TraceCaptureMode { return "" }
		require.NoError(t, h.svc.CaptureCall(ctx, fullCaptureRecord(h.runID)))
		require.Equal(t, 1, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 1, captureCountRows(t, h.st, "llm_calls"))
	})

	t.Run("invalid callback mode fails closed", func(t *testing.T) {
		h := newCaptureHarness(t, domain.TraceCaptureFull)
		h.svc.Mode = func(context.Context, string) domain.TraceCaptureMode { return domain.TraceCaptureMode("bogus") }
		require.Error(t, h.svc.CaptureCall(ctx, fullCaptureRecord(h.runID)))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
		require.Equal(t, 0, captureCountRows(t, h.st, "events"))
	})
}

func TestCaptureServiceFailsClosedWithoutRedactorOrDependencies(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	rec := fullCaptureRecord(h.runID)

	var nilSvc *trajectory.CaptureService
	require.Error(t, nilSvc.CaptureCall(ctx, rec))
	require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))

	t.Run("nil redactor skips all writes", func(t *testing.T) {
		h.svc.Redactor = nil
		err := h.svc.CaptureCall(ctx, rec)
		require.ErrorIs(t, err, trajectory.ErrRedactorRequired)
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectory_steps"))
		require.Equal(t, 0, captureCountRows(t, h.st, "events"))
		_, statErr := os.Stat(filepath.Join(h.blobsDir, "objects"))
		require.ErrorIs(t, statErr, os.ErrNotExist)
		h.svc.Redactor = h.redactor
	})

	t.Run("nil blob store fails", func(t *testing.T) {
		h.svc.Blobs = nil
		require.Error(t, h.svc.CaptureCall(ctx, rec))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "events"))
		h.svc.Blobs = h.blobs
	})

	t.Run("invalid blob store fails before any write", func(t *testing.T) {
		badBlobs := &trajectory.BlobStore{Dir: h.blobsDir, Sealer: nil}
		h.svc.Blobs = badBlobs
		require.Error(t, h.svc.CaptureCall(ctx, rec))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
		require.Equal(t, 0, captureCountRows(t, h.st, "events"))
		h.svc.Blobs = h.blobs
	})

	t.Run("missing run fails", func(t *testing.T) {
		missing := rec
		missing.RunID = uuid.NewString()
		require.Error(t, h.svc.CaptureCall(ctx, missing))
		require.Equal(t, 0, captureCountRows(t, h.st, "trajectories"))
		require.Equal(t, 0, captureCountRows(t, h.st, "llm_calls"))
	})

	t.Run("nil store fails", func(t *testing.T) {
		svc := &trajectory.CaptureService{Blobs: h.blobs, Redactor: h.redactor}
		require.Error(t, svc.CaptureCall(ctx, rec))
	})
}

func TestCaptureServiceRedactsSecretInErrorField(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	rec := fullCaptureRecord(h.runID)
	rec.System = ""
	rec.Messages = nil
	rec.ResponseText = ""
	rec.ToolCalls = nil
	rec.ReasoningText = ""
	rec.ReasoningAvailable = false
	rec.Error = "upstream rejected Sup3rSecret! sk-1234567890abcdef for a@b.com"
	forbidden := []string{"Sup3rSecret!", "sk-1234567890abcdef", "a@b.com"}

	require.NoError(t, h.svc.CaptureCall(ctx, rec))

	calls, err := h.st.ListLLMCallsByTrajectory(ctx, mustCaptureTrajectory(t, h))
	require.NoError(t, err)
	require.Len(t, calls, 1)
	require.Contains(t, calls[0].Error, "[REDACTED]")
	for _, secret := range forbidden {
		require.NotContains(t, calls[0].Error, secret)
	}
	responseBytes, err := h.blobs.Get(ctx, calls[0].ResponseArtifactID)
	require.NoError(t, err)
	require.Contains(t, string(responseBytes), "[REDACTED]")
	for _, secret := range forbidden {
		require.NotContains(t, string(responseBytes), secret)
	}
	// No system/user/assistant response content means no steps are emitted for
	// the failed empty attempt.
	steps, err := h.st.ListTrajectorySteps(ctx, mustCaptureTrajectory(t, h))
	require.NoError(t, err)
	require.Empty(t, steps)
	assertNoForbiddenInDBAndBlobs(t, h.dbPath, h.blobsDir, forbidden)
}

func mustCaptureTrajectory(t *testing.T, h *captureHarness) string {
	t.Helper()
	trajectories, err := h.st.ListTrajectoriesByRun(context.Background(), h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	return trajectories[0].ID
}

func TestCaptureServiceReasoningUnavailableAndToolCalls(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	rec := gateway.CallCapture{
		RunID:             h.runID,
		NodeID:            "node-tools",
		AgentRole:         "recon",
		PromptVersion:     "u7-v1",
		ProviderProfileID: "prof-1",
		Protocol:          "openai_chat",
		Model:             "deepseek-v4.1-flash",
		System:            "sys",
		Messages:          []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "scan 10.0.0.5"}}}},
		ResponseText:      "running nuclei",
		ToolCalls: []providers.ToolCall{{
			ID: "tc-9", Name: "nuclei", Arguments: `{"target":"https://10.0.0.5"}`,
		}},
		StopReason:         "tool_calls",
		Usage:              providers.Usage{InputTokens: 3, OutputTokens: 2, TotalTokens: 5},
		LatencyMS:          55,
		ReasoningAvailable: false,
	}

	require.NoError(t, h.svc.CaptureCall(ctx, rec))

	trID := mustCaptureTrajectory(t, h)
	calls, err := h.st.ListLLMCallsByTrajectory(ctx, trID)
	require.NoError(t, err)
	require.Len(t, calls, 1)
	call := calls[0]
	require.False(t, call.ReasoningAvailable)
	require.Empty(t, call.ReasoningArtifactID)
	require.NotEmpty(t, call.ResponseArtifactID)
	require.Equal(t, 55, call.LatencyMS)

	responseBytes, err := h.blobs.Get(ctx, call.ResponseArtifactID)
	require.NoError(t, err)
	require.Contains(t, string(responseBytes), "running nuclei")
	require.Contains(t, string(responseBytes), "nuclei")
	require.Contains(t, string(responseBytes), "10.0.0.5", "IPv4 targets are preserved for training")
	require.Contains(t, string(responseBytes), `"reasoning_available":false`)
	var payload struct {
		ToolCalls []providers.ToolCall `json:"tool_calls"`
	}
	require.NoError(t, json.Unmarshal(responseBytes, &payload))
	require.Equal(t, rec.ToolCalls, payload.ToolCalls)

	steps, err := h.st.ListTrajectorySteps(ctx, trID)
	require.NoError(t, err)
	require.Len(t, steps, 3)
	require.Equal(t, domain.TrajectoryStepAssistant, steps[2].Kind)
	require.Equal(t, call.ResponseArtifactID, steps[2].ContentArtifactID)
	require.Empty(t, steps[2].ReasoningArtifactID)

	// Exactly request, response, system step, user step blobs exist; no
	// reasoning blob was written.
	entries, err := os.ReadDir(filepath.Join(h.blobsDir, "objects"))
	require.NoError(t, err)
	require.Len(t, entries, 4)
}

func TestCaptureServiceReusesTrajectoryAndAppendsEventOnce(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	first := fullCaptureRecord(h.runID)
	require.NoError(t, h.svc.CaptureCall(ctx, first))

	second := gateway.CallCapture{
		RunID:              h.runID,
		NodeID:             "node-2",
		AgentRole:          "reporter",
		PromptVersion:      "u7-v1",
		ProviderProfileID:  "prof-1",
		Protocol:           "openai_chat",
		Model:              "deepseek-v4.1-flash",
		Attempt:            0,
		System:             "system two",
		Messages:           []providers.Message{{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "summarize"}}}},
		ResponseText:       "done",
		StopReason:         "stop",
		Usage:              providers.Usage{InputTokens: 2, OutputTokens: 1, TotalTokens: 3},
		LatencyMS:          9,
		ReasoningAvailable: false,
	}
	require.NoError(t, h.svc.CaptureCall(ctx, second))

	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	tr := trajectories[0]

	calls, err := h.st.ListLLMCallsByTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, calls, 2)
	for _, call := range calls {
		require.Equal(t, tr.ID, call.TrajectoryID)
	}

	steps, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, steps, 7)
	for i, step := range steps {
		require.Equal(t, i, step.Seq)
		require.NotEmpty(t, step.ContentArtifactID)
	}
	require.Equal(t, []string{"system", "user", "assistant"}, []string{steps[4].Role, steps[5].Role, steps[6].Role})
	require.Equal(t, "node-2", steps[4].NodeID)
	require.Equal(t, "node-2", steps[6].NodeID)
	require.Equal(t, domain.TrajectoryStepAssistant, steps[6].Kind)
	require.Empty(t, steps[6].ReasoningArtifactID)

	events := captureEvents(t, h)
	require.Len(t, captureEventsOfKind(events, "trajectory_captured"), 1)
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

type captureCancelAdapter struct {
	protocol domain.Protocol
	cancel   context.CancelFunc
	ch       chan providers.StreamEvent
}

func (a *captureCancelAdapter) Protocol() domain.Protocol { return a.protocol }

func (a *captureCancelAdapter) Stream(_ context.Context, _ domain.ProviderProfile, _ providers.Credentials, _ providers.Request) (<-chan providers.StreamEvent, error) {
	a.ch = make(chan providers.StreamEvent)
	ch := a.ch
	cancel := a.cancel
	go func() {
		ch <- providers.StreamEvent{Type: providers.EventTextDelta, Text: "partial output"}
		ch <- providers.StreamEvent{Type: providers.EventReasoningDelta, Text: "partial think"}
		cancel()
	}()
	return ch, nil
}

func TestCaptureServiceCapturesEvenWhenCallerContextCanceled(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureFull)
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	adapter := &captureCancelAdapter{protocol: domain.ProtocolOpenAIChat, cancel: cancel}
	reg := providers.NewRegistryWith(map[domain.Protocol]providers.Adapter{domain.ProtocolOpenAIChat: adapter})
	client := gateway.New(reg, nil)
	client.Capturer = h.svc

	result, err := client.Call(callCtx, gateway.CallRequest{
		Profile: domain.ProviderProfile{
			ID: "prof-1", Name: "Test", Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://provider.invalid", DefaultModel: "deepseek-v4.1-flash",
		},
		Req: providers.Request{
			Model:  "deepseek-v4.1-flash",
			System: "sys",
			Messages: []providers.Message{{
				Role:    providers.RoleUser,
				Content: []providers.ContentPart{{Type: "text", Text: "hello"}},
			}},
		},
		RunID:         h.runID,
		NodeID:        "node-cancel",
		AgentRole:     "recon",
		PromptVersion: "u7-v1",
	})
	if adapter.ch != nil {
		close(adapter.ch)
	}

	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, "partial output", result.Text)

	trID := mustCaptureTrajectory(t, h)
	calls, err := h.st.ListLLMCallsByTrajectory(ctx, trID)
	require.NoError(t, err)
	require.Len(t, calls, 1)
	call := calls[0]
	require.Contains(t, call.Error, "context canceled")
	require.True(t, call.ReasoningAvailable)
	require.NotEmpty(t, call.ResponseArtifactID)
	require.NotEmpty(t, call.ReasoningArtifactID)
	responseBytes, err := h.blobs.Get(ctx, call.ResponseArtifactID)
	require.NoError(t, err)
	require.Contains(t, string(responseBytes), "partial output")
	require.Contains(t, string(responseBytes), "partial think")
	reasoningBytes, err := h.blobs.Get(ctx, call.ReasoningArtifactID)
	require.NoError(t, err)
	require.Equal(t, "partial think", string(reasoningBytes))
}

func TestCaptureServicePreservesToolResultMetadataInSteps(t *testing.T) {
	ctx := context.Background()
	h := newCaptureHarness(t, domain.TraceCaptureMetadata)
	rec := gateway.CallCapture{
		RunID:             h.runID,
		NodeID:            "node-meta",
		AgentRole:         "analyst",
		PromptVersion:     "u7-v1",
		ProviderProfileID: "prof-1",
		Protocol:          "openai_chat",
		Model:             "deepseek-v4.1-flash",
		System:            "sys",
		Messages: []providers.Message{{
			Role: providers.RoleTool,
			Content: []providers.ContentPart{{
				Type: "tool_result", ToolCallID: "call/1:with space/email a@b.com", ToolName: "http_fetch", Output: "doc body",
			}},
		}},
		ResponseText: "ok",
		StopReason:   "stop",
		Usage:        providers.Usage{InputTokens: 1, OutputTokens: 1, TotalTokens: 2},
	}
	require.NoError(t, h.svc.CaptureCall(ctx, rec))
	steps, err := h.st.ListTrajectorySteps(ctx, mustCaptureTrajectory(t, h))
	require.NoError(t, err)
	require.Len(t, steps, 3)
	toolStep := steps[1]
	require.Equal(t, domain.TrajectoryStepTool, toolStep.Kind)
	require.Equal(t, "http_fetch", toolStep.ToolName)
	require.NotContains(t, toolStep.ToolCallID, "a@b.com", "step metadata is redacted")
	require.Contains(t, toolStep.ToolCallID, "[REDACTED]")
	require.Empty(t, toolStep.ContentArtifactID)
	require.True(t, strings.HasPrefix(toolStep.ToolCallID, "call/1:with space/email"))
}

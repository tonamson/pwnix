package trajectory_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/trajectory"
	"rtresearch/internal/vault"
)

type assemblyHarness struct {
	t            *testing.T
	ctx          context.Context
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
	assembler    *trajectory.Assembler
	capture      *trajectory.CaptureService
}

func newAssemblyHarness(t *testing.T, profile domain.EngagementProfile, env domain.Environment, mode domain.TraceCaptureMode, runStatus domain.RunStatus) *assemblyHarness {
	t.Helper()
	ctx := context.Background()
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "trajectory.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	blobsDir := filepath.Join(baseDir, "blobs")
	blobs := &trajectory.BlobStore{Dir: blobsDir, Sealer: sealer}
	redactor := vault.NewRedactor()
	redactor.AddSecret("Sup3rSecret!")

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	engagementID := uuid.NewString()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID:               engagementID,
		Name:             "assembly-test",
		Status:           domain.EngagementActive,
		ValidFrom:        now.Add(-time.Hour),
		ValidTo:          now.Add(24 * time.Hour),
		Profile:          profile,
		Environment:      env,
		TraceCaptureMode: mode,
		CreatedAt:        now,
		UpdatedAt:        now,
	}))
	runID := uuid.NewString()
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID:               runID,
		EngagementID:     engagementID,
		Goal:             "assembly test goal",
		Origin:           domain.OriginAPI,
		Status:           runStatus,
		ModelRoutingJSON: "{}",
		CreatedAt:        now,
		StartedAt:        now,
	}))
	h := &assemblyHarness{
		t: t, ctx: ctx, st: st, dbPath: dbPath, baseDir: baseDir,
		blobsDir: blobsDir, blobs: blobs, sealer: sealer, redactor: redactor,
		engagementID: engagementID, runID: runID, now: now,
	}
	h.assembler = &trajectory.Assembler{Store: st, Now: func() time.Time { return h.now }}
	h.capture = &trajectory.CaptureService{Store: st, Blobs: blobs, Redactor: redactor, Now: func() time.Time { return h.now }}
	return h
}

func (h *assemblyHarness) seedLabServiceCleanup(id, name string, state domain.LabServiceCleanupState, status domain.LabServiceStatus, at time.Time) {
	h.t.Helper()
	require.NoError(h.t, h.st.CreateLabService(h.ctx, domain.LabService{
		ID: id, EngagementID: h.engagementID, RunID: h.runID, NodeID: "node-cleanup",
		ServiceName: name, ImageRef: "rt-lab-tools:local", Status: status,
		Health: domain.LabServiceHealthUnknown, CleanupState: state,
		LimitsJSON: []byte(`{}`), CleanupSpecJSON: []byte(`{"timeout_seconds":30}`),
		MetadataJSON: []byte(`{}`), CreatedAt: at, UpdatedAt: at,
	}))
}

func (h *assemblyHarness) seedFindingCaseItem(id, title, severity, status string, contentExtra map[string]any, at time.Time) {
	h.t.Helper()
	content := map[string]any{"title": title, "severity": severity, "summary": "finding summary Sup3rSecret!"}
	for k, v := range contentExtra {
		content[k] = v
	}
	raw, err := json.Marshal(content)
	require.NoError(h.t, err)
	require.NoError(h.t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: id, RunID: h.runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: title + " Sup3rSecret!", ContentJSON: string(raw),
		ProvenanceAgent: "analyst", ProvenanceNode: "node-finding", ArtifactRefsJSON: "[]",
		CreatedAt: at, UpdatedAt: at,
	}))
	if status != "" && status != string(domain.CaseStatusOpen) {
		require.NoError(h.t, h.st.UpdateCaseItemStatus(h.ctx, id, domain.CaseStatus(status), at.Add(time.Second)))
	}
}

func (h *assemblyHarness) seedObservationCaseItem(id, artifactRef string, at time.Time) {
	h.t.Helper()
	require.NoError(h.t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: id, RunID: h.runID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "observation Sup3rSecret!",
		ContentJSON:     `{"text":"observation Sup3rSecret!"}`,
		ProvenanceAgent: "recon", ProvenanceNode: "node-recon",
		ArtifactRefsJSON: `["` + artifactRef + `"]`,
		CreatedAt:        at, UpdatedAt: at,
	}))
}

func (h *assemblyHarness) seedReportCaseItem(id string, content map[string]any, at time.Time) {
	h.t.Helper()
	raw, err := json.Marshal(content)
	require.NoError(h.t, err)
	require.NoError(h.t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: id, RunID: h.runID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: string(raw),
		ProvenanceAgent: "reporter", ProvenanceNode: "node-report", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: at, UpdatedAt: at,
	}))
}

func (h *assemblyHarness) appendEvent(kind, actorType, actorID, nodeID, payload string, at time.Time) domain.Event {
	h.t.Helper()
	rid := h.runID
	ev, err := h.st.AppendEvent(h.ctx, domain.Event{
		RunID: &rid, Ts: at, Kind: kind, ActorType: actorType, ActorID: actorID,
		NodeID: nodeID, PayloadJSON: payload,
	})
	require.NoError(h.t, err)
	return ev
}

func (h *assemblyHarness) seedChatLLMCall(trajectoryID, id, nodeID, model, promptVersion, harnessVersion, reqArtifact, respArtifact, reasoningArtifact, usageJSON string, at time.Time) {
	h.t.Helper()
	require.NoError(h.t, h.st.CreateLLMCall(h.ctx, domain.LLMCall{
		ID: id, TrajectoryID: trajectoryID, RunID: h.runID, NodeID: nodeID,
		EngagementID: h.engagementID, AgentRole: "worker", ProviderProfileID: "prof-1",
		Protocol: "openai_chat", Model: model, PromptVersion: promptVersion, HarnessVersion: harnessVersion,
		Attempt: 0, RequestHash: "reqhash-" + id, RequestArtifactID: reqArtifact,
		ResponseArtifactID: respArtifact, ReasoningArtifactID: reasoningArtifact,
		ReasoningAvailable: reasoningArtifact != "", SamplingParamsJSON: "{}", UsageJSON: usageJSON,
		StopReason: "stop", Kind: domain.LLMCallKindChat, CreatedAt: at,
	}))
}

func (h *assemblyHarness) seedProbeLLMCall(id, nodeID, model string, at time.Time) {
	h.t.Helper()
	require.NoError(h.t, h.st.CreateLLMCall(h.ctx, domain.LLMCall{
		ID: id, TrajectoryID: "", RunID: h.runID, NodeID: nodeID,
		EngagementID: h.engagementID, AgentRole: "provider_probe", ProviderProfileID: "prof-1",
		Protocol: "openai_chat", Model: model, PromptVersion: "probe-prompt-v1", HarnessVersion: "probe-harness-v1",
		Attempt: 0, RequestHash: "probe-reqhash", RequestArtifactID: "probe-request-artifact",
		ResponseArtifactID: "probe-response-artifact", ReasoningArtifactID: "probe-reasoning-artifact",
		ReasoningAvailable: true, SamplingParamsJSON: "{}", UsageJSON: `{"total_tokens":999}`,
		StopReason: "stop", Kind: domain.LLMCallKindProbe, CreatedAt: at,
	}))
}

func parseRewardJSON(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &m), "reward_json must be valid object: %s", raw)
	return m
}

func TestAssembleRunIdempotentUpdatesAndPreservesCaptureSteps(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileAPTInternal, domain.EnvironmentLab, domain.TraceCaptureFull, domain.RunRunning)
	ctx := h.ctx

	require.NoError(t, h.capture.CaptureCall(ctx, fullCaptureRecord(h.runID)))
	trajectories, err := h.st.ListTrajectoriesByRun(ctx, h.runID)
	require.NoError(t, err)
	require.Len(t, trajectories, 1)
	trBefore := trajectories[0]
	stepsBefore, err := h.st.ListTrajectorySteps(ctx, trBefore.ID)
	require.NoError(t, err)
	require.Len(t, stepsBefore, 4)
	require.Equal(t, trBefore.ID, stepsBefore[0].TrajectoryID)
	require.NotEmpty(t, stepsBefore[0].ContentArtifactID)
	require.NotEmpty(t, stepsBefore[3].ContentArtifactID)
	require.NotEmpty(t, stepsBefore[3].ReasoningArtifactID)

	// A later chat call updates derived prompt/harness/model; a probe call is
	// newer still but must be ignored.
	h.seedChatLLMCall(trBefore.ID, "chat-2", "node-2", "deepseek-v4.1-flash", "u7-v2", "harness-v2",
		"req-artifact-2", "resp-artifact-2", "", `{"total_tokens":12}`, h.now.Add(time.Minute))
	h.seedProbeLLMCall("probe-1", "probe-node", "probe-model", h.now.Add(2*time.Minute))

	h.seedFindingCaseItem("finding-1", "High finding", "high", string(domain.CaseStatusVerified), map[string]any{"evidence": "ev-ref-1"}, h.now.Add(3*time.Minute))
	h.seedObservationCaseItem("obs-1", "art-e1", h.now.Add(4*time.Minute))
	h.seedReportCaseItem("report-1", map[string]any{"report_kind": "report", "summary": "grounded Sup3rSecret!"}, h.now.Add(5*time.Minute))
	h.seedLabServiceCleanup("cleanup-1", "lab-web", domain.LabServiceCleanupStateDone, domain.LabServiceStatusCleaned, h.now.Add(6*time.Minute))
	require.NoError(t, h.st.UpdateRunStatus(ctx, h.runID, domain.RunCompleted, ""))

	h.now = time.Date(2026, 12, 18, 12, 10, 0, 0, time.UTC)
	got, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, trBefore.ID, got.ID)
	require.Equal(t, h.engagementID, got.EngagementID)
	require.Equal(t, h.runID, got.RunID)
	require.Equal(t, domain.EngagementProfileAPTInternal, got.Profile)
	require.Equal(t, domain.EnvironmentLab, got.Environment)
	require.Equal(t, "deepseek-v4.1-flash", got.TeacherModel)
	require.Equal(t, "u7-v2", got.PromptVersion)
	require.Equal(t, "harness-v2", got.HarnessVersion)
	require.Equal(t, "completed", got.Status)
	require.Equal(t, "success", got.Outcome)
	require.True(t, got.CreatedAt.Equal(trBefore.CreatedAt))
	require.True(t, got.UpdatedAt.Equal(h.now))

	// CaptureService steps are preserved verbatim, ordered, with artifact refs.
	steps, err := h.st.ListTrajectorySteps(ctx, got.ID)
	require.NoError(t, err)
	require.Len(t, steps, len(stepsBefore))
	for i := range stepsBefore {
		require.Equal(t, i, steps[i].Seq)
		require.Equal(t, stepsBefore[i].ID, steps[i].ID)
		require.Equal(t, stepsBefore[i].Kind, steps[i].Kind)
		require.Equal(t, stepsBefore[i].Role, steps[i].Role)
		require.Equal(t, stepsBefore[i].ContentArtifactID, steps[i].ContentArtifactID)
		require.Equal(t, stepsBefore[i].ReasoningArtifactID, steps[i].ReasoningArtifactID)
	}

	// Links are recorded in reward_json without titles/content/secrets/probe data.
	rewardState := parseRewardJSON(t, got.RewardJSON)
	links, ok := rewardState["links"].(map[string]any)
	require.True(t, ok, "expected links object in reward_json: %s", got.RewardJSON)
	require.NotContains(t, got.RewardJSON, "Sup3rSecret!")
	require.NotContains(t, got.RewardJSON, "probe-model")
	require.NotContains(t, got.RewardJSON, "probe-node")
	require.NotContains(t, got.RewardJSON, "probe-response-artifact")
	findings := links["findings"].([]any)
	require.Len(t, findings, 1)
	require.Equal(t, "finding-1", findings[0].(map[string]any)["id"])
	require.Equal(t, "high", findings[0].(map[string]any)["severity"])
	require.Equal(t, "verified", findings[0].(map[string]any)["status"])
	evidence := links["evidence"].([]any)
	require.NotEmpty(t, evidence)
	foundObs := false
	for _, e := range evidence {
		em := e.(map[string]any)
		if em["id"] == "obs-1" {
			foundObs = true
			require.Equal(t, "art-e1", em["artifact_id"])
		}
		if em["id"] == "ev-ref-1" {
			require.Equal(t, "finding-1", em["finding_id"])
		}
	}
	require.True(t, foundObs)
	cleanup := links["cleanup_actions"].([]any)
	require.Len(t, cleanup, 1)
	require.Equal(t, "cleanup-1", cleanup[0].(map[string]any)["id"])
	require.Equal(t, "done", cleanup[0].(map[string]any)["status"])
	reportIDs := links["report_case_item_ids"].([]any)
	require.Equal(t, []any{"report-1"}, reportIDs)

	// Assembly did not append extra trajectory_captured events.
	eventsBefore, err := h.st.ListEventsFiltered(ctx, store.EventFilter{RunID: h.runID, Limit: 1000})
	require.NoError(t, err)
	capturedCount := 0
	for _, ev := range eventsBefore {
		if ev.Kind == "trajectory_captured" {
			capturedCount++
		}
	}
	require.Equal(t, 1, capturedCount)

	// Second call with the same deterministic Now is a no-op.
	second, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, got, second)
	stepsSecond, err := h.st.ListTrajectorySteps(ctx, got.ID)
	require.NoError(t, err)
	require.Len(t, stepsSecond, len(steps))
	eventsAfter, err := h.st.ListEventsFiltered(ctx, store.EventFilter{RunID: h.runID, Limit: 1000})
	require.NoError(t, err)
	require.Len(t, eventsAfter, len(eventsBefore))

	// Later changes update outcome/profile/model/prompt/harness without
	// recreating the trajectory or steps.
	eng, err := h.st.GetEngagement(ctx, h.engagementID)
	require.NoError(t, err)
	eng.Profile = domain.EngagementProfileWeb
	eng.UpdatedAt = h.now.Add(time.Minute)
	require.NoError(t, h.st.UpdateEngagement(ctx, *eng))
	require.NoError(t, h.st.UpdateRunStatus(ctx, h.runID, domain.RunFailed, "boom"))
	h.seedChatLLMCall(got.ID, "chat-3", "node-3", "teacher-v3", "u7-v3", "harness-v3",
		"req-artifact-3", "resp-artifact-3", "", `{"total_tokens":5}`, h.now.Add(2*time.Minute))
	h.now = time.Date(2026, 12, 18, 12, 20, 0, 0, time.UTC)
	third, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, got.ID, third.ID)
	require.Equal(t, domain.EngagementProfileWeb, third.Profile)
	require.Equal(t, "failed", third.Status)
	require.Equal(t, "failure", third.Outcome)
	require.Equal(t, "teacher-v3", third.TeacherModel)
	require.Equal(t, "u7-v3", third.PromptVersion)
	require.Equal(t, "harness-v3", third.HarnessVersion)
	require.True(t, third.UpdatedAt.Equal(h.now))
	stepsThird, err := h.st.ListTrajectorySteps(ctx, got.ID)
	require.NoError(t, err)
	require.Len(t, stepsThird, len(stepsBefore))
	for i := range stepsBefore {
		require.Equal(t, stepsBefore[i].ID, stepsThird[i].ID)
		require.Equal(t, stepsBefore[i].ContentArtifactID, stepsThird[i].ContentArtifactID)
		require.Equal(t, stepsBefore[i].ReasoningArtifactID, stepsThird[i].ReasoningArtifactID)
	}

	// Blob files remain encrypted and do not contain plaintext secrets.
	entries, err := os.ReadDir(filepath.Join(h.blobsDir, "objects"))
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(h.blobsDir, "objects", entry.Name()))
		require.NoError(t, err)
		require.NotContains(t, string(raw), "Sup3rSecret!")
	}
}

func TestAssembleRunFallbackStepsFromAgentMessagesEventsToolInvocations(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunRunning)
	ctx := h.ctx
	base := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)

	require.NoError(t, h.st.CreateAgentThread(ctx, domain.AgentThread{
		ID: "thread-1", RunID: h.runID, NodeID: "node-a", CreatedAt: base, UpdatedAt: base,
	}))
	require.NoError(t, h.st.AppendAgentMessage(ctx, domain.AgentMessage{
		ID: "msg-sys", ThreadID: "thread-1", Role: "system",
		ContentJSON: `{"role":"system","content":[{"type":"text","text":"system Sup3rSecret!"}]}`,
		CreatedAt:   base,
	}))
	require.NoError(t, h.st.AppendAgentMessage(ctx, domain.AgentMessage{
		ID: "msg-user", ThreadID: "thread-1", Role: "user",
		ContentJSON: `{"role":"user","content":[{"type":"text","text":"user goal Sup3rSecret!"}]}`,
		CreatedAt:   base.Add(time.Second),
	}))
	require.NoError(t, h.st.AppendAgentMessage(ctx, domain.AgentMessage{
		ID: "msg-assistant", ThreadID: "thread-1", Role: "assistant",
		ContentJSON: `{"role":"assistant","content":[{"type":"text","text":"assistant plan Sup3rSecret!"}]}`,
		CreatedAt:   base.Add(2 * time.Second),
	}))
	require.NoError(t, h.st.AppendAgentMessage(ctx, domain.AgentMessage{
		ID: "msg-tool", ThreadID: "thread-1", Role: "tool",
		ContentJSON:   `{"role":"tool","content":[{"type":"tool_result","tool_name":"http_fetch","tool_call_id":"tc-1","output":"tool output Sup3rSecret!"}]}`,
		UsageRecordID: "usage-1", CreatedAt: base.Add(3 * time.Second),
	}))

	require.NoError(t, h.st.CreateToolInvocation(ctx, domain.ToolInvocation{
		ID: "inv-1", RunID: h.runID, NodeID: "node-b", ToolName: "nmap",
		ArgsJSON: `{}`, NormalizedArgvJSON: `[]`, Status: domain.InvocationDone,
		ScopeCheckJSON: `{"allowed":true}`, CreatedAt: base.Add(4 * time.Second), UpdatedAt: base.Add(4 * time.Second),
	}))

	// Event linked to invocation is represented by the invocation step with
	// event_id; a standalone event becomes its own observation step.
	linkedEvent := h.appendEvent("tool_result", domain.EventActorTool, "nmap", "node-b",
		`{"invocation_id":"inv-1","tool_name":"nmap","status":"done"}`, base.Add(4500*time.Millisecond))
	standaloneEvent := h.appendEvent("scope_check", domain.EventActorTool, "scope", "node-b",
		`{"decision":"allow","tool_name":"nmap"}`, base.Add(5*time.Second))
	reportEvent := h.appendEvent("report_created", domain.EventActorSystem, "", "node-report",
		`{"report_case_item_id":"report-1","summary":"grounded"}`, base.Add(7*time.Second))

	h.seedReportCaseItem("report-1", map[string]any{"report_kind": "report", "summary": "grounded Sup3rSecret!"}, base.Add(7*time.Second))
	h.seedObservationCaseItem("obs-fallback", "art-fallback", base.Add(8*time.Second))

	h.now = base.Add(10 * time.Second)
	tr, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, "active", tr.Status)
	require.Equal(t, "in_progress", tr.Outcome)
	require.Empty(t, tr.TeacherModel)
	require.Empty(t, tr.PromptVersion)
	require.Empty(t, tr.HarnessVersion)

	steps, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, steps, 7)
	require.Equal(t, []domain.TrajectoryStepKind{
		domain.TrajectoryStepSystem, domain.TrajectoryStepUser, domain.TrajectoryStepAssistant,
		domain.TrajectoryStepTool, domain.TrajectoryStepTool, domain.TrajectoryStepObservation,
		domain.TrajectoryStepReport,
	}, []domain.TrajectoryStepKind{steps[0].Kind, steps[1].Kind, steps[2].Kind, steps[3].Kind, steps[4].Kind, steps[5].Kind, steps[6].Kind})
	for i, st := range steps {
		require.Equal(t, i, st.Seq)
		require.Equal(t, tr.ID, st.TrajectoryID)
	}
	require.Equal(t, "http_fetch", steps[3].ToolName)
	require.Equal(t, "tc-1", steps[3].ToolCallID)
	require.Equal(t, "usage-1", steps[3].UsageRecordID)
	require.Equal(t, "nmap", steps[4].ToolName)
	require.Equal(t, "node-b", steps[4].NodeID)
	require.Equal(t, "node-b", steps[5].NodeID)
	require.Equal(t, strconv.FormatInt(standaloneEvent.Seq, 10), steps[5].EventID)
	require.Equal(t, "reporter", steps[6].Role)
	require.Equal(t, "node-report", steps[6].NodeID)
	require.Equal(t, strconv.FormatInt(reportEvent.Seq, 10), steps[6].EventID)
	for _, st := range steps {
		require.NotContains(t, st.Role, "Sup3rSecret!")
		require.NotContains(t, st.NodeID, "Sup3rSecret!")
		require.NotContains(t, st.ToolName, "Sup3rSecret!")
		require.Empty(t, st.ContentArtifactID)
		require.Empty(t, st.ReasoningArtifactID)
	}
	require.NotEmpty(t, linkedEvent.Seq)
	require.NotEmpty(t, standaloneEvent.Seq)
	require.NotEmpty(t, reportEvent.Seq)
	// The linked tool_result event is reflected on the invocation step.
	require.Equal(t, strconv.FormatInt(linkedEvent.Seq, 10), steps[4].EventID)

	// Idempotent: second call does not duplicate fallback steps.
	tr2, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, tr.ID, tr2.ID)
	steps2, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, steps2, len(steps))
	for i := range steps {
		require.Equal(t, steps[i].ID, steps2[i].ID)
		require.Equal(t, steps[i].Seq, steps2[i].Seq)
	}
}

func TestAssembleRunLlmCallFallbackExcludesProbe(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunCompleted)
	ctx := h.ctx
	tr, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, "completed", tr.Status)
	require.Equal(t, "success", tr.Outcome)
	require.Empty(t, tr.TeacherModel)

	h.seedChatLLMCall(tr.ID, "chat-fallback", "node-chat", "teacher-chat", "u7-v1", "h1",
		"req-chat", "resp-chat", "reason-chat", `{"total_tokens":25}`, h.now.Add(time.Minute))
	h.seedProbeLLMCall("probe-fallback", "probe-node", "probe-model", h.now.Add(2*time.Minute))
	h.now = h.now.Add(5 * time.Minute)

	got, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, tr.ID, got.ID)
	require.Equal(t, "teacher-chat", got.TeacherModel)
	require.Equal(t, "u7-v1", got.PromptVersion)
	require.Equal(t, "h1", got.HarnessVersion)
	require.NotContains(t, got.RewardJSON, "probe")

	steps, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, domain.TrajectoryStepAssistant, steps[0].Kind)
	require.Equal(t, "node-chat", steps[0].NodeID)
	require.Equal(t, "resp-chat", steps[0].ContentArtifactID)
	require.Equal(t, "reason-chat", steps[0].ReasoningArtifactID)
	require.NotContains(t, steps[0].ContentArtifactID, "probe")
	require.NotContains(t, steps[0].ReasoningArtifactID, "probe")

	again, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.Equal(t, got, again)
	stepsAgain, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, stepsAgain, 1)
}

func TestAssembleRunMissingDataAndErrors(t *testing.T) {
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunQueued)
	ctx := h.ctx

	tr, err := h.assembler.AssembleRun(ctx, h.runID)
	require.NoError(t, err)
	require.NotEmpty(t, tr.ID)
	require.Equal(t, "queued", tr.Status)
	require.Equal(t, "pending", tr.Outcome)
	require.Equal(t, domain.EngagementProfileWeb, tr.Profile)
	require.Equal(t, domain.EnvironmentLab, tr.Environment)
	require.Empty(t, tr.TeacherModel)
	require.Empty(t, tr.PromptVersion)
	require.Empty(t, tr.HarnessVersion)
	require.Equal(t, "{}", tr.RewardJSON)
	steps, err := h.st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.Empty(t, steps)

	_, err = h.assembler.AssembleRun(ctx, "missing-run")
	require.Error(t, err)

	nilStore := &trajectory.Assembler{}
	_, err = nilStore.AssembleRun(ctx, h.runID)
	require.Error(t, err)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = h.assembler.AssembleRun(cancelled, h.runID)
	require.Error(t, err)
}

func TestAssemblyHelpersDoNotCopyContentOrSecrets(t *testing.T) {
	// Guard against accidental raw content mapping in fallback step builders.
	h := newAssemblyHarness(t, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureOff, domain.RunRunning)
	base := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	require.NoError(t, h.st.CreateAgentThread(h.ctx, domain.AgentThread{
		ID: "thread-secret", RunID: h.runID, NodeID: "node-safe", CreatedAt: base, UpdatedAt: base,
	}))
	require.NoError(t, h.st.AppendAgentMessage(h.ctx, domain.AgentMessage{
		ID: "msg-secret", ThreadID: "thread-secret", Role: "user",
		ContentJSON: `{"role":"user","content":[{"type":"text","text":"Authorization: Bearer sk-1234567890abcdef Sup3rSecret! a@b.com"}]}`,
		CreatedAt:   base,
	}))
	h.now = base.Add(time.Minute)
	tr, err := h.assembler.AssembleRun(h.ctx, h.runID)
	require.NoError(t, err)
	steps, err := h.st.ListTrajectorySteps(h.ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, steps, 1)
	rawSteps, err := json.Marshal(steps)
	require.NoError(t, err)
	for _, forbidden := range []string{"Sup3rSecret!", "sk-1234567890abcdef", "a@b.com", "Authorization:"} {
		require.NotContains(t, string(rawSteps), forbidden)
		require.NotContains(t, tr.RewardJSON, forbidden)
	}
	// The step kind/role are metadata-only; no content artifact was fabricated.
	require.Empty(t, steps[0].ContentArtifactID)
	require.Empty(t, steps[0].ReasoningArtifactID)
}

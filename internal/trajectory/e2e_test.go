package trajectory_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

const (
	e2eKnownSecret = "KnownCaptureSecret!"
	e2eAPIKey      = "sk-e2e-provider-secret-1234567890"
	e2eModel       = "cmd/deepseek/deepseek-v4.1-flash"
)

type e2eRecordedRequest struct {
	Path string
	Auth string
	Body map[string]any
}

type e2eFakeLLM struct {
	t        *testing.T
	mu       sync.Mutex
	requests []e2eRecordedRequest
	respond  func(w http.ResponseWriter, idx int)
}

func (f *e2eFakeLLM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		http.Error(w, "decode error", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	idx := len(f.requests)
	f.requests = append(f.requests, e2eRecordedRequest{Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Body: body})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "text/event-stream")
	f.respond(w, idx)
}

func (f *e2eFakeLLM) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func writeE2ESSE(w http.ResponseWriter, chunks ...any) {
	for _, chunk := range chunks {
		b, err := json.Marshal(chunk)
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	}
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

func e2eUsageChunk(in, out, reasoning int) any {
	usage := map[string]any{
		"prompt_tokens":     in,
		"completion_tokens": out,
	}
	if reasoning > 0 {
		usage["completion_tokens_details"] = map[string]any{"reasoning_tokens": reasoning}
	}
	return map[string]any{"choices": []any{}, "usage": usage}
}

func e2eTextChunks(text, reasoning string, in, out, reasoningTokens int) []any {
	chunks := make([]any, 0, 3)
	if reasoning != "" {
		chunks = append(chunks, map[string]any{"choices": []any{map[string]any{
			"delta": map[string]any{"reasoning_content": reasoning},
		}}})
	}
	chunks = append(chunks,
		map[string]any{"choices": []any{map[string]any{
			"delta":         map[string]any{"content": text},
			"finish_reason": "stop",
		}}},
		e2eUsageChunk(in, out, reasoningTokens),
	)
	return chunks
}

func e2eToolCallChunks(id, name, args, reasoning string, in, out int) []any {
	chunks := make([]any, 0, 4)
	if reasoning != "" {
		chunks = append(chunks, map[string]any{"choices": []any{map[string]any{
			"delta": map[string]any{"reasoning_content": reasoning},
		}}})
	}
	chunks = append(chunks,
		map[string]any{"choices": []any{map[string]any{"delta": map[string]any{
			"tool_calls": []any{map[string]any{
				"index": 0,
				"id":    id,
				"function": map[string]any{
					"name":      name,
					"arguments": args,
				},
			}},
		}}}},
		map[string]any{"choices": []any{map[string]any{
			"delta":         map[string]any{},
			"finish_reason": "tool_calls",
		}}},
		e2eUsageChunk(in, out, 0),
	)
	return chunks
}

type e2eRouter struct {
	result engine.RouteResult
}

func (r *e2eRouter) Route(_ context.Context, _ domain.Run, _ string) (engine.RouteResult, error) {
	return r.result, nil
}

type e2eTools struct {
	mu    sync.Mutex
	calls []toolexec.ExecuteRequest
}

func (t *e2eTools) Execute(_ context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
	t.mu.Lock()
	t.calls = append(t.calls, req)
	t.mu.Unlock()
	return toolexec.ExecuteResult{
		Invocation: domain.ToolInvocation{
			ID:       "inv-e2e-capture",
			RunID:    req.RunID,
			NodeID:   req.NodeID,
			ToolName: req.ToolName,
			Status:   domain.InvocationDone,
		},
		Output: "status: 200\nbody: example login page",
		Artifacts: []domain.Artifact{{
			ID: "artifact-e2e-capture", RunID: req.RunID, Provenance: "tool:" + req.ToolName,
		}},
	}, nil
}

func (t *e2eTools) callCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.calls)
}

func e2eReplanJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.PlanResult{
		Rationale: "Depth escalation for the remaining candidate finding",
		AddNodes: []agents.PlanNode{{
			Title:           "Depth check",
			AgentRole:       agents.RoleRecon,
			Instructions:    "Confirm whether the candidate finding needs further escalation",
			ToolIntent:      []string{},
			ExpectedOutput:  "Short depth verdict",
			SuccessCriteria: "verdict recorded",
		}},
	})
	require.NoError(t, err)
	return string(b)
}

func e2eReplanReportJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.AgentReport{
		Status:       agents.ReportStatusDone,
		Summary:      "Depth check complete; no additional escalation required",
		Observations: []string{"candidate finding already carries its evidence"},
	})
	require.NoError(t, err)
	return string(b)
}

func e2ePlanJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.PlanResult{
		Rationale: "one recon step",
		AddNodes: []agents.PlanNode{{
			Title:            "Recon step",
			AgentRole:        agents.RoleRecon,
			Instructions:     "Fetch http://example.com and report observations",
			ToolIntent:       []string{"http_fetch"},
			ExpectedOutput:   "observations",
			SuccessCriteria:  "page fetched and summarized",
			DependsOnNodeIDs: nil,
		}},
	})
	require.NoError(t, err)
	return string(b)
}

func e2eReportJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.AgentReport{
		Status:       agents.ReportStatusDone,
		Summary:      "recon done",
		Observations: []string{"example login page observed"},
		Hypotheses:   []string{},
		Findings: []agents.AgentFinding{{
			Title:       "Exposed login page",
			Severity:    "medium",
			Evidence:    "HTTP 200 /login",
			Impact:      "login surface exposed",
			Remediation: "restrict access",
			Confidence:  "high",
		}},
		Artifacts:    []string{"artifact-e2e-capture"},
		ProposedNext: []string{},
	})
	require.NoError(t, err)
	return string(b)
}

func TestCaptureE2E(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	dataDir := filepath.Join(baseDir, "data")
	require.NoError(t, os.MkdirAll(dataDir, 0o700))
	dbPath := filepath.Join(dataDir, "rt.db")
	masterKeyPath := filepath.Join(dataDir, "master.key")
	blobsDir := filepath.Join(dataDir, "blobs")

	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.LoadOrCreate(masterKeyPath)
	require.NoError(t, err)
	blobs := &trajectory.BlobStore{Dir: blobsDir, Sealer: sealer, MaxBytes: 2 << 20}
	redactor := vault.NewRedactor()
	redactor.AddSecret(e2eKnownSecret)
	redactor.AddSecret(e2eAPIKey)

	captureSvc := &trajectory.CaptureService{
		Store:    st,
		Blobs:    blobs,
		Redactor: redactor,
		Now:      time.Now,
	}

	const engID = "eng-u7-e2e"
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID:               engID,
		Name:             "U7 capture e2e",
		Client:           "Lab",
		AuthorizedBy:     "operator",
		Status:           domain.EngagementActive,
		ValidFrom:        now.Add(-time.Hour),
		ValidTo:          now.Add(24 * time.Hour),
		Profile:          domain.EngagementProfileWeb,
		Environment:      domain.EnvironmentLab,
		TraceCaptureMode: domain.TraceCaptureFull,
		CreatedAt:        now,
		UpdatedAt:        now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-e2e", EngagementID: engID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "80,443", Note: "e2e scope", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID:          engID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"passive"},
		AllowedPacksTools:     []string{"web-mvp"},
		MaxRatePerMin:         60,
		DefaultBudgetTokens:   100000,
		UpdatedAt:             now,
	}))

	plan := e2ePlanJSON(t)
	workerReport := e2eReportJSON(t)
	const reporterNarrative = "Recon completed on the lab target. The exposed login page remains a candidate finding. Persistence and evasion activity was not performed."

	llm := &e2eFakeLLM{t: t}
	llm.respond = func(w http.ResponseWriter, idx int) {
		switch idx {
		case 0:
			writeE2ESSE(w, e2eTextChunks(plan, "planner reasoning "+e2eKnownSecret, 100, 20, 5)...)
		case 1:
			writeE2ESSE(w, e2eToolCallChunks("call-e2e-1", "http_fetch", `{"url":"http://example.com"}`, "worker reasoning "+e2eKnownSecret, 120, 12)...)
		case 2:
			writeE2ESSE(w, e2eTextChunks(workerReport, "worker report reasoning "+e2eKnownSecret, 130, 30, 7)...)
		case 3, 5, 7:
			// Depth-escalation replan rounds (capped at maxDepthReplans=3): the
			// worker report leaves a candidate finding, so the engine injects a
			// planner node; add one no-tool node per round.
			writeE2ESSE(w, e2eTextChunks(e2eReplanJSON(t), "replan reasoning "+e2eKnownSecret, 140, 20, 4)...)
		case 4, 6, 8:
			writeE2ESSE(w, e2eTextChunks(e2eReplanReportJSON(t), "replan report reasoning "+e2eKnownSecret, 150, 20, 4)...)
		case 9:
			writeE2ESSE(w, e2eTextChunks(reporterNarrative, "reporter reasoning "+e2eKnownSecret, 200, 40, 9)...)
		default:
			t.Errorf("unexpected fake LLM request #%d", idx)
			http.Error(w, "unexpected request", http.StatusInternalServerError)
		}
	}
	llmSrv := httptest.NewServer(llm)
	t.Cleanup(llmSrv.Close)

	q := queue.NewSQLite(st.DB())
	gwClient := gateway.New(providers.NewRegistry(), st)
	gwClient.Capturer = captureSvc
	agentSet := agents.NewSet(gwClient)
	router := &e2eRouter{result: engine.RouteResult{
		Profile: domain.ProviderProfile{
			ID:           "profile-e2e-capture",
			Name:         "Fake LLM",
			Protocol:     domain.ProtocolOpenAIChat,
			BaseURL:      llmSrv.URL + "/v1",
			DefaultModel: e2eModel,
			Status:       "active",
		},
		Creds: providers.Credentials{APIKey: e2eAPIKey},
		Model: e2eModel,
	}}
	tools := &e2eTools{}
	eng := engine.New(engine.Config{
		Store:    st,
		Queue:    q,
		Agents:   agentSet,
		Tools:    tools,
		Router:   router,
		WorkerID: "e2e-capture-worker",
	})

	run, err := eng.StartRun(ctx, engID, "assess http://example.com in the lab", domain.OriginAPI, "")
	require.NoError(t, err)
	require.NoError(t, eng.ExecuteRun(ctx, run.ID))
	finalRun, err := st.GetRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunCompleted, finalRun.Status, "run error: %s", finalRun.Error)
	// planner + worker tool call + worker report + 3 depth-replan rounds
	// (planner + worker each) + reporter = 10 LLM calls.
	require.Equal(t, 10, llm.requestCount(), "planner, worker, depth replans and reporter calls")
	require.Equal(t, 1, tools.callCount())
	require.Equal(t, "Bearer "+e2eAPIKey, llm.requests[0].Auth)

	// Trajectory + llm_calls captured for every role with attempt/usage/stop reason.
	trajs, err := st.ListTrajectoriesByRun(ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, trajs, 1)
	tr := trajs[0]
	require.Equal(t, engID, tr.EngagementID)
	require.Equal(t, e2eModel, tr.TeacherModel)
	require.Equal(t, agents.PromptSchemaVersion, tr.PromptVersion)

	calls, err := st.ListLLMCallsByTrajectory(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, calls, 10)
	roles := map[string]int{}
	stopReasons := map[string]int{}
	reasoningBlobIDs := map[string]bool{}
	for _, call := range calls {
		require.Equal(t, domain.LLMCallKindChat, call.Kind)
		require.Equal(t, tr.ID, call.TrajectoryID)
		require.Equal(t, run.ID, call.RunID)
		require.Equal(t, agents.PromptSchemaVersion, call.PromptVersion)
		require.Equal(t, 0, call.Attempt)
		require.NotEmpty(t, call.AgentRole)
		require.NotEmpty(t, call.RequestHash)
		require.NotEmpty(t, call.RequestArtifactID)
		require.NotEmpty(t, call.ResponseArtifactID)
		require.NotEmpty(t, call.ReasoningArtifactID)
		require.True(t, call.ReasoningAvailable)
		require.NotEmpty(t, call.StopReason)
		require.NotEmpty(t, call.UsageJSON)
		var usage providers.Usage
		require.NoError(t, json.Unmarshal([]byte(call.UsageJSON), &usage))
		require.Greater(t, usage.TotalTokens, 0)
		require.Greater(t, usage.OutputTokens, 0)
		roles[call.AgentRole]++
		stopReasons[call.StopReason]++
		reasoningBlobIDs[call.ReasoningArtifactID] = true
		for _, id := range []string{call.RequestArtifactID, call.ResponseArtifactID, call.ReasoningArtifactID} {
			path := filepath.Join(blobsDir, "objects", id)
			raw, err := os.ReadFile(path)
			require.NoError(t, err, "blob %s must exist at objects/<sha256>", id)
			require.True(t, bytes.HasPrefix(raw, []byte("RTENC1")))
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			require.NotContains(t, string(raw), e2eKnownSecret)
			require.NotContains(t, string(raw), e2eAPIKey)
		}
	}
	require.Equal(t, map[string]int{"planner": 4, "recon": 5, "reporter": 1}, roles)
	require.Equal(t, 1, stopReasons["tool_calls"])
	require.Equal(t, 9, stopReasons["stop"])
	info, err := os.Stat(filepath.Join(blobsDir, "objects"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	// Reasoning blobs decrypt to redacted text and are referenced by assistant steps.
	for reasoningID := range reasoningBlobIDs {
		plain, err := blobs.Get(ctx, reasoningID)
		require.NoError(t, err)
		require.Contains(t, string(plain), "[REDACTED]")
		require.NotContains(t, string(plain), e2eKnownSecret)
	}

	assembler := &trajectory.Assembler{Store: st, Now: time.Now}
	assembled, err := assembler.AssembleRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, "completed", assembled.Status)
	require.Equal(t, "success", assembled.Outcome)
	require.Equal(t, e2eModel, assembled.TeacherModel)
	require.Equal(t, agents.PromptSchemaVersion, assembled.PromptVersion)

	steps, err := st.ListTrajectorySteps(ctx, tr.ID)
	require.NoError(t, err)
	require.NotEmpty(t, steps)
	var assistantReasoningSteps int
	for i, step := range steps {
		require.Equal(t, i, step.Seq)
		if step.Kind == domain.TrajectoryStepAssistant && step.ReasoningArtifactID != "" {
			assistantReasoningSteps++
		}
	}
	require.GreaterOrEqual(t, assistantReasoningSteps, 4)
	require.NotEmpty(t, steps[0].ContentArtifactID)

	rewards, err := assembler.ComputeRewards(ctx, run.ID, trajectory.DefaultRewardWeights())
	require.NoError(t, err)
	require.NotEmpty(t, rewards)
	var totalReward float64
	for _, reward := range rewards {
		totalReward += reward.Value * reward.Weight
	}
	require.Greater(t, totalReward, 0.0)
	listedRewards, err := st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, listedRewards, len(rewards))

	// Export SFT through the real rtexport CLI with the captured database.
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(repoRoot, "go.mod"))
	binPath := filepath.Join(t.TempDir(), "rtexport")
	build := exec.CommandContext(ctx, "go", "build", "-o", binPath, "./cmd/pwnixexport")
	build.Dir = repoRoot
	buildOut, err := build.CombinedOutput()
	require.NoError(t, err, string(buildOut))

	exportCmd := exec.CommandContext(ctx, binPath, "-out", "sft-e2e", "-format", "sft")
	exportCmd.Env = append(os.Environ(),
		"PWNIX_DATA_DIR="+dataDir,
		"PWNIX_LLM_API_KEY="+e2eKnownSecret,
	)
	var exportStdout, exportStderr bytes.Buffer
	exportCmd.Stdout = &exportStdout
	exportCmd.Stderr = &exportStderr
	require.NoError(t, exportCmd.Run(), "rtexport stderr: %s", exportStderr.String())
	require.NotContains(t, exportStdout.String(), e2eKnownSecret)
	require.NotContains(t, exportStdout.String(), e2eAPIKey)
	require.NotContains(t, exportStderr.String(), e2eKnownSecret)
	require.NotContains(t, exportStderr.String(), e2eAPIKey)
	var summary struct {
		Kind     string `json:"kind"`
		RowCount int    `json:"row_count"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(exportStdout.String())), &summary))
	require.Equal(t, "sft", summary.Kind)
	require.Equal(t, 1, summary.RowCount)

	outBase := filepath.Join(dataDir, "datasets", "sft-e2e")
	gzBytes, err := os.ReadFile(outBase + ".jsonl.gz")
	require.NoError(t, err)
	manifestBytes, err := os.ReadFile(outBase + ".manifest.json")
	require.NoError(t, err)
	zr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	require.NoError(t, err)
	jsonlBytes, err := io.ReadAll(zr)
	require.NoError(t, err)
	require.NoError(t, zr.Close())
	require.NotEmpty(t, jsonlBytes)
	lines := bytes.Split(bytes.TrimRight(jsonlBytes, "\n"), []byte("\n"))
	require.Len(t, lines, 1)
	var sftRow struct {
		ID                string `json:"id"`
		EngagementProfile string `json:"engagement_profile"`
		Environment       string `json:"environment"`
		TeacherModel      string `json:"teacher_model"`
		PromptVersion     string `json:"prompt_version"`
		Tools             []struct {
			Name string `json:"name"`
		} `json:"tools"`
		Messages []struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			Reasoning string `json:"reasoning"`
			ToolCalls []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"tool_calls"`
		} `json:"messages"`
		Reward   float64        `json:"reward"`
		Metadata map[string]any `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(lines[0], &sftRow), string(lines[0]))
	require.Equal(t, tr.ID, sftRow.ID)
	require.Equal(t, "web", sftRow.EngagementProfile)
	require.Equal(t, "lab", sftRow.Environment)
	require.Equal(t, e2eModel, sftRow.TeacherModel)
	require.Equal(t, agents.PromptSchemaVersion, sftRow.PromptVersion)
	require.Equal(t, totalReward, sftRow.Reward)
	require.NotEmpty(t, sftRow.Tools)
	var sawHTTPFetchTool, sawAssistantToolCall, sawReasoning, sawToolResult bool
	for _, tool := range sftRow.Tools {
		if tool.Name == "http_fetch" {
			sawHTTPFetchTool = true
		}
	}
	for _, msg := range sftRow.Messages {
		if msg.Role == "assistant" && len(msg.ToolCalls) > 0 && msg.ToolCalls[0].Name == "http_fetch" {
			sawAssistantToolCall = true
		}
		if msg.Role == "assistant" && strings.Contains(msg.Reasoning, "[REDACTED]") {
			sawReasoning = true
		}
		if msg.Role == "tool" && strings.Contains(msg.Content, "example login page") {
			sawToolResult = true
		}
	}
	require.True(t, sawHTTPFetchTool)
	require.True(t, sawAssistantToolCall)
	require.True(t, sawReasoning)
	require.True(t, sawToolResult)
	require.Equal(t, []any{"assistant"}, sftRow.Metadata["train_on"])

	// Manifest and encrypted manifest artifact row.
	var manifest struct {
		SchemaVersion string         `json:"schema_version"`
		Kind          string         `json:"kind"`
		RowCount      int            `json:"row_count"`
		SHA256        string         `json:"sha256"`
		Splits        map[string]int `json:"splits"`
	}
	require.NoError(t, json.Unmarshal(manifestBytes, &manifest))
	require.Equal(t, "v1", manifest.SchemaVersion)
	require.Equal(t, "sft", manifest.Kind)
	require.Equal(t, 1, manifest.RowCount)
	sum := sha256.Sum256(gzBytes)
	require.Equal(t, hex.EncodeToString(sum[:]), manifest.SHA256)
	exports, err := st.ListDatasetExports(ctx)
	require.NoError(t, err)
	require.Len(t, exports, 1)
	exportRow := exports[0]
	require.Equal(t, domain.DatasetKindSFT, exportRow.Kind)
	require.Equal(t, 1, exportRow.RowCount)
	require.NotEmpty(t, exportRow.ManifestArtifactID)
	require.Len(t, exportRow.ManifestArtifactID, 64)
	require.Equal(t, manifest.SHA256, exportRow.Hash)
	manifestBlobPath := filepath.Join(blobsDir, "objects", exportRow.ManifestArtifactID)
	rawManifestBlob, err := os.ReadFile(manifestBlobPath)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(rawManifestBlob, []byte("RTENC1")))
	info, err = os.Stat(manifestBlobPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	decryptedManifest, err := blobs.Get(ctx, exportRow.ManifestArtifactID)
	require.NoError(t, err)
	require.Equal(t, manifestBytes, decryptedManifest)

	// No plaintext secret in DB raw bytes, encrypted blobs or export bytes.
	forbidden := []string{e2eKnownSecret, e2eAPIKey}
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, secret := range forbidden {
			require.NotContains(t, string(data), secret, "secret %q leaked in %s", secret, path)
		}
	}
	entries, err := os.ReadDir(filepath.Join(blobsDir, "objects"))
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(blobsDir, "objects", entry.Name()))
		require.NoError(t, err)
		require.True(t, bytes.HasPrefix(raw, []byte("RTENC1")))
		for _, secret := range forbidden {
			require.NotContains(t, string(raw), secret, "secret %q leaked in blob %s", secret, entry.Name())
		}
	}
	for _, data := range [][]byte{gzBytes, jsonlBytes, manifestBytes, decryptedManifest} {
		for _, secret := range forbidden {
			require.NotContains(t, string(data), secret)
		}
	}
	require.NoError(t, st.VerifyEventChain(ctx))
}

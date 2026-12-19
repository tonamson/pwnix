package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/knowledge"
	"rtresearch/internal/providers"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/trajectory"
	"rtresearch/internal/vault"
)

const (
	testSecret      = "Sup3rSecret!"
	testAPIKey      = "sk-1234567890abcdef"
	testProviderKey = "sk-live-ProviderKey9876543210"
	testRawKey      = "sk-raw-abcdef1234567890"
	testCredSecret  = "ExactVaultSecret!"
	testEnvSecret   = "EnvOnlySecretValue!"
	testEmail       = "analyst@example.test"
	testBaseTime    = "2026-12-18T12:00:00Z"
)

type exportHarness struct {
	t           *testing.T
	baseDir     string
	dataDir     string
	dbPath      string
	keyPath     string
	blobsDir    string
	datasetsDir string
	st          *store.Store
	sealer      *secrets.Sealer
	blobs       *trajectory.BlobStore
	redactor    *vault.Redactor
	capture     *trajectory.CaptureService
	knowledge   *knowledge.Service
	now         time.Time
	extraEnv    map[string]string
}

func newExportHarness(t *testing.T) *exportHarness {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	require.NoError(t, os.MkdirAll(dataDir, 0o700))
	dbPath := filepath.Join(dataDir, "rt.db")
	keyPath := filepath.Join(dataDir, "master.key")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.LoadOrCreate(keyPath)
	require.NoError(t, err)
	blobsDir := filepath.Join(dataDir, "blobs")
	blobs := &trajectory.BlobStore{Dir: blobsDir, Sealer: sealer}
	redactor := vault.NewRedactor()
	redactor.AddSecret(testSecret)
	now := mustTime(t, testBaseTime)
	h := &exportHarness{
		t:           t,
		baseDir:     base,
		dataDir:     dataDir,
		dbPath:      dbPath,
		keyPath:     keyPath,
		blobsDir:    blobsDir,
		datasetsDir: filepath.Join(dataDir, "datasets"),
		st:          st,
		sealer:      sealer,
		blobs:       blobs,
		redactor:    redactor,
		now:         now,
		extraEnv:    map[string]string{},
	}
	h.capture = &trajectory.CaptureService{
		Store:    st,
		Blobs:    blobs,
		Redactor: redactor,
		Now:      func() time.Time { return h.now },
	}
	h.knowledge = &knowledge.Service{
		Store:    st,
		Blobs:    blobs,
		Redactor: redactor,
		Now:      func() time.Time { return h.now },
	}
	return h
}

func mustTime(t *testing.T, raw string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, raw)
	require.NoError(t, err)
	return ts.UTC()
}

func (h *exportHarness) env() func(string) string {
	env := map[string]string{
		"RT_DATA_DIR":        h.dataDir,
		"RT_DB_PATH":         h.dbPath,
		"RT_MASTER_KEY_PATH": h.keyPath,
	}
	for k, v := range h.extraEnv {
		env[k] = v
	}
	return func(key string) string { return env[key] }
}

func (h *exportHarness) run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runMain(args, h.env(), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (h *exportHarness) ensureEngagement(id string, profile domain.EngagementProfile, env domain.Environment, mode domain.TraceCaptureMode, createdAt time.Time) {
	h.t.Helper()
	ctx := context.Background()
	if _, err := h.st.GetEngagement(ctx, id); err == nil {
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		require.NoError(h.t, err)
	}
	if createdAt.IsZero() {
		createdAt = h.now
	}
	if mode == "" {
		mode = domain.TraceCaptureFull
	}
	if profile == "" {
		profile = domain.EngagementProfileWeb
	}
	if env == "" {
		env = domain.EnvironmentLab
	}
	require.NoError(h.t, h.st.CreateEngagement(ctx, domain.Engagement{
		ID:               id,
		Name:             "engagement " + id,
		Status:           domain.EngagementActive,
		ValidFrom:        createdAt.Add(-24 * time.Hour),
		ValidTo:          createdAt.Add(30 * 24 * time.Hour),
		Profile:          profile,
		Environment:      env,
		TraceCaptureMode: mode,
		CreatedAt:        createdAt,
		UpdatedAt:        createdAt,
	}))
}

func (h *exportHarness) createRun(engID, runID, goal string, budget int, createdAt time.Time) {
	h.t.Helper()
	if runID == "" {
		runID = uuid.NewString()
	}
	if createdAt.IsZero() {
		createdAt = h.now
	}
	require.NoError(h.t, h.st.CreateRun(context.Background(), domain.Run{
		ID:               runID,
		EngagementID:     engID,
		Goal:             goal,
		Origin:           domain.OriginAPI,
		Status:           domain.RunCompleted,
		BudgetTokens:     budget,
		ModelRoutingJSON: "{}",
		CreatedAt:        createdAt,
		StartedAt:        createdAt,
		EndedAt:          createdAt.Add(time.Minute),
	}))
}

func (h *exportHarness) putBlob(data []byte, mediaType string) string {
	h.t.Helper()
	ref, err := h.blobs.Put(context.Background(), data, mediaType)
	require.NoError(h.t, err)
	return ref.ID
}

type knowledgeSeed struct {
	Title          string
	Content        string
	ProvenanceJSON string
	Kind           domain.KnowledgeKind
	Trust          domain.KnowledgeTrust
}

type trajectorySeed struct {
	engID        string
	runID        string
	profile      domain.EngagementProfile
	environment  domain.Environment
	goal         string
	budgetTokens int
	createdAt    time.Time
	system       string
	user         string
	toolResult   string
	response     string
	reasoning    string
	tools        []providers.ToolSpec
	toolCalls    []providers.ToolCall
	usage        providers.Usage
	reward       float64
	rewardMetric string
	knowledge    []knowledgeSeed
}

func (h *exportHarness) seedCaptured(seed trajectorySeed) domain.Trajectory {
	h.t.Helper()
	ctx := context.Background()
	if seed.engID == "" {
		seed.engID = uuid.NewString()
	}
	if seed.runID == "" {
		seed.runID = uuid.NewString()
	}
	if seed.createdAt.IsZero() {
		seed.createdAt = h.now
	}
	if seed.profile == "" {
		seed.profile = domain.EngagementProfileWeb
	}
	if seed.environment == "" {
		seed.environment = domain.EnvironmentLab
	}
	if seed.goal == "" {
		seed.goal = "goal " + seed.runID
	}
	if seed.user == "" {
		seed.user = "do the task"
	}
	if seed.response == "" {
		seed.response = "final answer"
	}
	if seed.rewardMetric == "" {
		seed.rewardMetric = "verified_finding"
	}
	h.ensureEngagement(seed.engID, seed.profile, seed.environment, domain.TraceCaptureFull, seed.createdAt)
	h.createRun(seed.engID, seed.runID, seed.goal, seed.budgetTokens, seed.createdAt)

	messages := []providers.Message{{
		Role:    providers.RoleUser,
		Content: []providers.ContentPart{{Type: "text", Text: seed.user}},
	}}
	if seed.toolResult != "" {
		messages = append(messages, providers.Message{
			Role: providers.RoleTool,
			Content: []providers.ContentPart{{
				Type: "tool_result", ToolName: "http_fetch", ToolCallID: "call-1", Output: seed.toolResult,
			}},
		})
	}
	h.capture.Now = func() time.Time { return seed.createdAt }
	err := h.capture.CaptureCall(ctx, gateway.CallCapture{
		RunID:              seed.runID,
		NodeID:             "node-1",
		AgentRole:          "worker",
		PromptVersion:      "u7-v1",
		ProviderProfileID:  "prof-1",
		Protocol:           "openai_chat",
		Model:              "deepseek-v4.1-flash",
		Attempt:            0,
		System:             seed.system,
		Messages:           messages,
		Tools:              seed.tools,
		MaxTokens:          1024,
		ResponseText:       seed.response,
		ToolCalls:          seed.toolCalls,
		ReasoningText:      seed.reasoning,
		ReasoningAvailable: seed.reasoning != "",
		Usage:              seed.usage,
		StopReason:         "stop",
		LatencyMS:          25,
	})
	require.NoError(h.t, err)
	trajectories, err := h.st.ListTrajectoriesByRun(ctx, seed.runID)
	require.NoError(h.t, err)
	require.Len(h.t, trajectories, 1)
	tr := trajectories[0]
	if seed.reward != 0 {
		require.NoError(h.t, h.st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
			ID:           uuid.NewString(),
			TrajectoryID: tr.ID,
			Source:       domain.RewardSourceVerifier,
			Metric:       seed.rewardMetric,
			Value:        1,
			Weight:       seed.reward,
			DetailsJSON:  `{"severity":"high","count":1}`,
			CreatedAt:    seed.createdAt,
		}))
	}
	for i, ks := range seed.knowledge {
		kind := ks.Kind
		if kind == "" {
			kind = domain.KnowledgeKindTechniqueNote
		}
		trust := ks.Trust
		if trust == "" {
			trust = domain.KnowledgeTrustDerived
		}
		prov := ks.ProvenanceJSON
		if prov == "" {
			prov = `{"run_id":"` + seed.runID + `"}`
		}
		title := ks.Title
		if title == "" {
			title = "knowledge-" + string(rune('a'+i))
		}
		_, err := h.knowledge.Ingest(ctx, knowledge.IngestInput{
			Kind:           kind,
			Title:          title,
			Content:        []byte(ks.Content),
			ProvenanceJSON: prov,
			LicenseNote:    "CC0",
			Trust:          trust,
			SourceRef:      "test",
			Version:        1,
		})
		require.NoError(h.t, err)
	}
	return tr
}

type exportOutput struct {
	outBase       string
	gzPath        string
	manifestPath  string
	gzBytes       []byte
	jsonlBytes    []byte
	manifestBytes []byte
	manifest      exportManifest
	rows          []map[string]any
}

func (h *exportHarness) resolveOut(out string) string {
	if filepath.IsAbs(out) {
		return filepath.Clean(out)
	}
	return filepath.Clean(filepath.Join(h.datasetsDir, out))
}

func (h *exportHarness) readOutput(out string) exportOutput {
	h.t.Helper()
	base := h.resolveOut(out)
	gzPath := base + ".jsonl.gz"
	manifestPath := base + ".manifest.json"
	gzBytes, err := os.ReadFile(gzPath)
	require.NoError(h.t, err)
	manifestBytes, err := os.ReadFile(manifestPath)
	require.NoError(h.t, err)
	var manifest exportManifest
	require.NoError(h.t, json.Unmarshal(manifestBytes, &manifest))
	zr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	require.NoError(h.t, err)
	jsonlBytes, err := io.ReadAll(zr)
	require.NoError(h.t, err)
	require.NoError(h.t, zr.Close())
	var rows []map[string]any
	if len(jsonlBytes) > 0 {
		for _, line := range bytes.Split(bytes.TrimRight(jsonlBytes, "\n"), []byte("\n")) {
			require.NotEmpty(h.t, line)
			var row map[string]any
			require.NoError(h.t, json.Unmarshal(line, &row))
			rows = append(rows, row)
		}
	}
	return exportOutput{
		outBase: base, gzPath: gzPath, manifestPath: manifestPath,
		gzBytes: gzBytes, jsonlBytes: jsonlBytes, manifestBytes: manifestBytes,
		manifest: manifest, rows: rows,
	}
}

func (h *exportHarness) blobFiles() []string {
	h.t.Helper()
	dir := filepath.Join(h.blobsDir, "objects")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	require.NoError(h.t, err)
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func (h *exportHarness) verifyManifestAndExport(out exportOutput, expectedKind domain.DatasetKind, expectedRows int) domain.DatasetExport {
	h.t.Helper()
	require.Equal(h.t, "v1", out.manifest.SchemaVersion)
	require.Equal(h.t, string(expectedKind), out.manifest.Kind)
	require.Equal(h.t, expectedRows, out.manifest.RowCount)
	require.Equal(h.t, expectedRows, len(out.rows))
	require.False(h.t, out.manifest.CreatedAt.IsZero())
	require.Equal(h.t, time.UTC, out.manifest.CreatedAt.Location())

	sum := sha256.Sum256(out.gzBytes)
	expectedHash := hex.EncodeToString(sum[:])
	require.Equal(h.t, expectedHash, out.manifest.SHA256)
	require.Equal(h.t, expectedRows, out.manifest.Splits["train"]+out.manifest.Splits["val"]+out.manifest.Splits["test"])

	exports, err := h.st.ListDatasetExports(context.Background())
	require.NoError(h.t, err)
	var matched []domain.DatasetExport
	for _, e := range exports {
		if e.Hash == expectedHash && e.RowCount == expectedRows && e.Kind == expectedKind {
			matched = append(matched, e)
		}
	}
	require.NotEmpty(h.t, matched, "dataset_exports row for hash %s", expectedHash)
	exp := matched[len(matched)-1]
	require.Equal(h.t, "v1", exp.SchemaVersion)
	require.Equal(h.t, out.manifest.SHA256, exp.Hash)
	require.Equal(h.t, time.UTC, exp.CreatedAt.Location())
	require.NotEmpty(h.t, exp.ID)
	require.NotEmpty(h.t, exp.Name)
	require.LessOrEqual(h.t, len(exp.Name), 255)
	var filterObj map[string]any
	require.NoError(h.t, json.Unmarshal([]byte(exp.FilterJSON), &filterObj))
	require.Contains(h.t, filterObj, "split")

	blobBytes, err := h.blobs.Get(context.Background(), exp.ManifestArtifactID)
	require.NoError(h.t, err)
	require.Equal(h.t, out.manifestBytes, blobBytes)
	rawPath := filepath.Join(h.blobsDir, "objects", exp.ManifestArtifactID)
	rawBlob, err := os.ReadFile(rawPath)
	require.NoError(h.t, err)
	require.True(h.t, bytes.HasPrefix(rawBlob, []byte("RTENC1")))
	info, err := os.Stat(rawPath)
	require.NoError(h.t, err)
	require.Equal(h.t, os.FileMode(0o600), info.Mode().Perm())
	return exp
}

func assertNoForbidden(t *testing.T, data []byte, forbidden []string, where string) {
	t.Helper()
	text := string(data)
	for _, secret := range forbidden {
		require.NotContains(t, text, secret, "secret %q leaked in %s", secret, where)
	}
}

func TestExportSFTManifestAndNoSecrets(t *testing.T) {
	h := newExportHarness(t)
	engID := "eng-sft-secret"
	runID := "run-sft-secret"
	tr := h.seedCaptured(trajectorySeed{
		engID:       engID,
		runID:       runID,
		profile:     domain.EngagementProfileWeb,
		environment: domain.EnvironmentLab,
		system:      "system prompt Authorization: Bearer " + testAPIKey + " " + testSecret,
		user:        "find " + testSecret + " and mail " + testEmail + " on 10.0.0.5",
		toolResult:  "Set-Cookie: sid=abc123\noutput 10.0.0.5 " + testSecret + " password=hunter2",
		response:    "answer " + testSecret + " password=pw123",
		reasoning:   "thinking " + testSecret + " " + testAPIKey,
		tools: []providers.ToolSpec{
			{Name: "http_fetch", Description: "fetch a URL", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`)},
		},
		toolCalls: []providers.ToolCall{
			{ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://10.0.0.5/login","password":"` + testSecret + `"}`},
		},
		usage:  providers.Usage{InputTokens: 11, OutputTokens: 7, TotalTokens: 18},
		reward: 2.5,
		knowledge: []knowledgeSeed{{
			Title:   "technique note",
			Content: "use tool http_fetch with " + testSecret + " mail " + testEmail + " at 10.0.0.5",
		}},
	})

	// Probe calls must be excluded from datasets (and their tools ignored).
	probeToolsID := h.putBlob([]byte(`{"tools":[{"name":"probe_only","description":"probe"}]}`), "application/json")
	require.NoError(t, h.st.CreateLLMCall(context.Background(), domain.LLMCall{
		ID:                 uuid.NewString(),
		RunID:              runID,
		EngagementID:       engID,
		AgentRole:          "probe",
		ProviderProfileID:  "prof-1",
		Protocol:           "openai_chat",
		Model:              "deepseek-v4.1-flash",
		Kind:               domain.LLMCallKindProbe,
		RequestArtifactID:  probeToolsID,
		UsageJSON:          `{"input_tokens":999}`,
		StopReason:         "stop",
		ReasoningAvailable: false,
		CreatedAt:          h.now.Add(time.Second),
	}))

	code, stdout, stderr := h.run("-out", "sft-secret", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr)
	require.Equal(t, 1, strings.Count(strings.TrimRight(stdout, "\n"), "\n")+1)
	forbidden := []string{testSecret, testAPIKey, testEmail, "hunter2", "pw123", "sid=abc123", "password="}
	assertNoForbidden(t, []byte(stdout), forbidden, "stdout")

	out := h.readOutput("sft-secret")
	exp := h.verifyManifestAndExport(out, domain.DatasetKindSFT, 1)
	require.Equal(t, "sft-secret", exp.Name)
	require.Equal(t, "all", out.manifest.Filters.Split)
	require.Equal(t, 1, out.manifest.Splits[splitForEngagement(engID)])

	assertNoForbidden(t, out.gzBytes, forbidden, "gzip bytes")
	assertNoForbidden(t, out.jsonlBytes, forbidden, "jsonl")
	assertNoForbidden(t, out.manifestBytes, forbidden, "manifest")
	blobBytes, err := h.blobs.Get(context.Background(), exp.ManifestArtifactID)
	require.NoError(t, err)
	assertNoForbidden(t, blobBytes, forbidden, "decrypted manifest blob")

	row := out.rows[0]
	require.Equal(t, tr.ID, row["id"])
	require.Equal(t, "web", row["engagement_profile"])
	require.Equal(t, "lab", row["environment"])
	require.Equal(t, "deepseek-v4.1-flash", row["teacher_model"])
	require.Equal(t, "u7-v1", row["prompt_version"])
	require.Equal(t, 2.5, row["reward"])

	jsonl := string(out.jsonlBytes)
	require.NotContains(t, jsonl, `"probe_only"`)
	require.Contains(t, jsonl, "[REDACTED]")
	require.Contains(t, jsonl, "10.0.0.5")

	var typed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		Messages []struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			Reasoning string `json:"reasoning"`
			ToolCalls []struct {
				ID        string `json:"id"`
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"tool_calls"`
			ToolCallID string `json:"tool_call_id"`
			Name       string `json:"name"`
		} `json:"messages"`
		Metadata struct {
			TrainOn   []string `json:"train_on"`
			Knowledge []struct {
				Title   string `json:"title"`
				Content string `json:"content"`
			} `json:"knowledge"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(out.jsonlBytes, &typed))
	require.Len(t, typed.Tools, 1)
	require.Equal(t, "http_fetch", typed.Tools[0].Name)
	require.Len(t, typed.Messages, 4)
	require.Equal(t, []string{"system", "user", "tool", "assistant"}, []string{
		typed.Messages[0].Role, typed.Messages[1].Role, typed.Messages[2].Role, typed.Messages[3].Role,
	})
	require.Equal(t, "call-1", typed.Messages[2].ToolCallID)
	require.Equal(t, "http_fetch", typed.Messages[2].Name)
	require.NotContains(t, typed.Messages[2].Content, testSecret)
	require.Contains(t, typed.Messages[2].Content, "10.0.0.5")
	assistant := typed.Messages[3]
	require.Contains(t, assistant.Content, "[REDACTED]")
	require.Contains(t, assistant.Reasoning, "[REDACTED]")
	require.Len(t, assistant.ToolCalls, 1)
	require.Equal(t, "call-1", assistant.ToolCalls[0].ID)
	require.Equal(t, "http_fetch", assistant.ToolCalls[0].Name)
	require.Contains(t, assistant.ToolCalls[0].Arguments, "[REDACTED]")
	require.Equal(t, []string{"assistant"}, typed.Metadata.TrainOn)
	require.Len(t, typed.Metadata.Knowledge, 1)
	require.Equal(t, "technique note", typed.Metadata.Knowledge[0].Title)
	require.Contains(t, typed.Metadata.Knowledge[0].Content, "10.0.0.5")
	require.Contains(t, typed.Metadata.Knowledge[0].Content, "[REDACTED]")
	assertNoForbidden(t, []byte(typed.Metadata.Knowledge[0].Content), forbidden, "knowledge metadata")

	// Event audit trail has no secrets.
	events, err := h.st.ListEvents(context.Background(), nil, 0, 100)
	require.NoError(t, err)
	var exportedEvents int
	for _, ev := range events {
		if ev.Kind == eventKindDatasetExported {
			exportedEvents++
			assertNoForbidden(t, []byte(ev.PayloadJSON), forbidden, "dataset_exported event")
		}
	}
	require.Equal(t, 1, exportedEvents)

	// Raw DB/WAL/SHM must not contain captured secrets.
	for _, path := range []string{h.dbPath, h.dbPath + "-wal", h.dbPath + "-shm"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		assertNoForbidden(t, data, forbidden, path)
	}
}

func TestExportFormatsAndKnowledge(t *testing.T) {
	h := newExportHarness(t)
	t0 := mustTime(t, testBaseTime)
	engA := "eng-format-a"
	engB := "eng-format-b"
	engC := "eng-format-c"

	chosenA := h.seedCaptured(trajectorySeed{
		engID: engA, runID: "run-a-pos", profile: domain.EngagementProfileWeb, environment: domain.EnvironmentLab,
		goal: "web goal A", budgetTokens: 5000, createdAt: t0,
		system: "system A", user: "prompt A", toolResult: "tool output A", response: "chosen answer",
		reasoning: "chosen reasoning", tools: []providers.ToolSpec{{Name: "http_fetch", Description: "fetch", InputSchema: json.RawMessage(`{"type":"object"}`)}},
		usage: providers.Usage{InputTokens: 11, OutputTokens: 3, TotalTokens: 14}, reward: 3.0,
		knowledge: []knowledgeSeed{{
			Title: "matched knowledge", Content: "use " + testSecret + " at 10.0.0.5",
		}},
	})
	rejectedA := h.seedCaptured(trajectorySeed{
		engID: engA, runID: "run-a-neg", profile: domain.EngagementProfileWeb, environment: domain.EnvironmentLab,
		createdAt: t0.Add(time.Minute), system: "system A", user: "prompt A", response: "rejected answer", reward: -1.5,
	})
	h.seedCaptured(trajectorySeed{
		engID: engA, runID: "run-a-zero", profile: domain.EngagementProfileWeb, environment: domain.EnvironmentLab,
		createdAt: t0.Add(2 * time.Minute), response: "zero reward trajectory", reward: 0,
	})
	h.seedCaptured(trajectorySeed{
		engID: engB, runID: "run-b-pos", profile: domain.EngagementProfileAPTInternal, environment: domain.EnvironmentLab,
		goal: "apt goal B", budgetTokens: 7000, createdAt: t0.Add(3 * time.Minute), response: "apt positive", reward: 1.0,
	})
	h.seedCaptured(trajectorySeed{
		engID: engC, runID: "run-c-pos1", profile: domain.EngagementProfileCloud, environment: domain.EnvironmentLab,
		createdAt: t0.Add(4 * time.Minute), response: "cloud pos 1", reward: 2.0,
	})
	h.seedCaptured(trajectorySeed{
		engID: engC, runID: "run-c-pos2", profile: domain.EngagementProfileCloud, environment: domain.EnvironmentLab,
		createdAt: t0.Add(5 * time.Minute), response: "cloud pos 2", reward: 1.0,
	})
	h.seedCaptured(trajectorySeed{
		engID: engC, runID: "run-c-neg", profile: domain.EngagementProfileCloud, environment: domain.EnvironmentLab,
		createdAt: t0.Add(6 * time.Minute), response: "cloud neg", reward: -2.0,
	})

	// An unmatched knowledge item must not be attached to rows.
	_, err := h.knowledge.Ingest(context.Background(), knowledge.IngestInput{
		Kind: domain.KnowledgeKindWriteup, Title: "unmatched", Content: []byte("UNMATCHED_CONTENT"),
		ProvenanceJSON: `{"source":"elsewhere"}`, LicenseNote: "CC0", Trust: domain.KnowledgeTrustUntrusted,
		SourceRef: "test", Version: 1,
	})
	require.NoError(t, err)

	const totalTrajectories = 7
	for _, spec := range []struct {
		format string
		rows   int
		kind   domain.DatasetKind
	}{
		{"sft", totalTrajectories, domain.DatasetKindSFT},
		{"raw", totalTrajectories, domain.DatasetKindRaw},
		{"rl", totalTrajectories, domain.DatasetKindRL},
		{"dpo", 2, domain.DatasetKindDPO},
	} {
		code, stdout, stderr := h.run("-out", "dataset-"+spec.format, "-format", spec.format)
		require.Equal(t, 0, code, "format %s: %s", spec.format, stderr)
		require.Empty(t, stderr)
		require.NotContains(t, stdout, testSecret)
		out := h.readOutput("dataset-" + spec.format)
		h.verifyManifestAndExport(out, spec.kind, spec.rows)
		require.NotContains(t, string(out.jsonlBytes), "UNMATCHED_CONTENT")
		require.NotContains(t, string(out.jsonlBytes), testSecret)
		assertNoForbidden(t, out.jsonlBytes, []string{testEmail, testAPIKey}, "format "+spec.format)
		switch spec.kind {
		case domain.DatasetKindSFT:
			ids := map[string]bool{}
			for _, row := range out.rows {
				ids[row["id"].(string)] = true
				md := row["metadata"].(map[string]any)
				require.Equal(t, []any{"assistant"}, md["train_on"])
				require.Equal(t, splitForEngagement(md["engagement_id"].(string)), md["split"].(string))
			}
			require.True(t, ids[chosenA.ID])
			require.True(t, ids[rejectedA.ID])
		case domain.DatasetKindRaw:
			var foundToolOutput, foundReasoning, foundUsage, foundKnowledge, foundReward bool
			for _, row := range out.rows {
				steps := row["steps"].([]any)
				require.NotEmpty(t, steps)
				for _, rawStep := range steps {
					step := rawStep.(map[string]any)
					text, _ := step["content_text"].(string)
					if text == "tool output A" {
						foundToolOutput = true
					}
					if text == "chosen reasoning" || step["reasoning_text"] == "chosen reasoning" {
						foundReasoning = true
					}
					if usage, ok := step["usage"].(map[string]any); ok {
						if usage["input_tokens"] == float64(11) && usage["total_tokens"] == float64(14) {
							foundUsage = true
						}
					}
				}
				md := row["metadata"].(map[string]any)
				if knowledge, ok := md["knowledge"].([]any); ok && len(knowledge) == 1 {
					entry := knowledge[0].(map[string]any)
					require.Equal(t, "matched knowledge", entry["title"])
					require.Contains(t, entry["content"].(string), "10.0.0.5")
					require.Contains(t, entry["content"].(string), "[REDACTED]")
					foundKnowledge = true
				}
				if rewards, ok := row["rewards"].([]any); ok && len(rewards) == 1 {
					reward := rewards[0].(map[string]any)
					require.Equal(t, "verified_finding", reward["metric"])
					require.Equal(t, map[string]any{"severity": "high", "count": float64(1)}, reward["details"])
					foundReward = true
				}
				trajectoryObj := row["trajectory"].(map[string]any)
				require.Equal(t, row["id"], trajectoryObj["id"])
				require.Equal(t, splitForEngagement(row["trajectory"].(map[string]any)["engagement_id"].(string)), trajectoryObj["split"])
			}
			require.True(t, foundToolOutput)
			require.True(t, foundReasoning)
			require.True(t, foundUsage)
			require.True(t, foundKnowledge)
			require.True(t, foundReward)
		case domain.DatasetKindRL:
			byID := map[string]map[string]any{}
			for _, row := range out.rows {
				byID[row["id"].(string)] = row
				task := row["task"].(map[string]any)
				require.NotEmpty(t, task["goal"])
				require.Contains(t, []any{"web", "apt_internal", "cloud", "research"}, task["engagement_profile"])
				require.Equal(t, "lab", task["environment"])
				require.GreaterOrEqual(t, task["max_steps"], float64(1))
				require.GreaterOrEqual(t, task["budget_tokens"], float64(0))
				require.Equal(t, row["id"], row["reference_trajectory_id"])
				spec := row["reward_spec"].(map[string]any)
				require.Equal(t, "trajectory_rewards", spec["type"])
				require.Contains(t, spec, "weights")
				require.Contains(t, spec["weights"].(map[string]any), "verified_finding")
			}
			task := byID[chosenA.ID]["task"].(map[string]any)
			require.Equal(t, "web goal A", task["goal"])
			require.Equal(t, float64(5000), task["budget_tokens"])
			spec := byID[chosenA.ID]["reward_spec"].(map[string]any)
			require.Equal(t, 3.0, spec["reference_reward"])
			require.Len(t, spec["metrics"].([]any), 1)
		case domain.DatasetKindDPO:
			for _, row := range out.rows {
				require.True(t, strings.HasPrefix(row["id"].(string), "dpo-"))
				require.Greater(t, row["chosen_reward"].(float64), 0.0)
				require.Less(t, row["rejected_reward"].(float64), 0.0)
				require.NotEmpty(t, row["reason"])
				require.NotEmpty(t, row["prompt_messages"])
				require.NotEmpty(t, row["chosen"])
				require.NotEmpty(t, row["rejected"])
			}
			// Deterministic pairing: second export has identical row bytes.
			code2, _, stderr2 := h.run("-out", "dataset-dpo-2", "-format", "dpo")
			require.Equal(t, 0, code2, stderr2)
			out2 := h.readOutput("dataset-dpo-2")
			require.Equal(t, out.jsonlBytes, out2.jsonlBytes)
			require.Equal(t, out.gzBytes, out2.gzBytes)
		}
	}
	exports, err := h.st.ListDatasetExports(context.Background())
	require.NoError(t, err)
	require.Len(t, exports, 5)
}

func TestExportSplitDeterministic(t *testing.T) {
	h := newExportHarness(t)
	findID := func(want string) string {
		for i := 0; i < 100000; i++ {
			id := "split-" + want + "-" + strings.Repeat("x", i%7) + "-" + strconvItoa(i)
			if splitForEngagement(id) == want {
				return id
			}
		}
		t.Fatalf("could not find engagement id for split %s", want)
		return ""
	}
	engTrain := findID(splitTrain)
	engVal := findID(splitVal)
	engTest := findID(splitTest)
	t0 := mustTime(t, testBaseTime)
	trTrain1 := h.seedCaptured(trajectorySeed{engID: engTrain, runID: "run-split-t1", createdAt: t0, response: "train 1", reward: 1})
	trTrain2 := h.seedCaptured(trajectorySeed{engID: engTrain, runID: "run-split-t2", createdAt: t0.Add(time.Minute), response: "train 2", reward: 1})
	trVal := h.seedCaptured(trajectorySeed{engID: engVal, runID: "run-split-v", createdAt: t0.Add(2 * time.Minute), response: "val", reward: 1})
	trTest := h.seedCaptured(trajectorySeed{engID: engTest, runID: "run-split-s", createdAt: t0.Add(3 * time.Minute), response: "test", reward: 1})
	require.Equal(t, splitTrain, splitForEngagement(trTrain1.EngagementID))
	require.Equal(t, splitTrain, splitForEngagement(trTrain2.EngagementID))
	require.Equal(t, splitVal, splitForEngagement(trVal.EngagementID))
	require.Equal(t, splitTest, splitForEngagement(trTest.EngagementID))

	code, _, stderr := h.run("-out", "split-all", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	out := h.readOutput("split-all")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 4)
	require.Equal(t, map[string]int{"train": 2, "val": 1, "test": 1}, out.manifest.Splits)
	for _, row := range out.rows {
		md := row["metadata"].(map[string]any)
		eng := md["engagement_id"].(string)
		require.Equal(t, splitForEngagement(eng), md["split"])
	}

	// Re-running produces byte-identical dataset (deterministic ordering/split).
	code, _, stderr = h.run("-out", "split-all-2", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	out2 := h.readOutput("split-all-2")
	require.Equal(t, out.jsonlBytes, out2.jsonlBytes)
	require.Equal(t, out.gzBytes, out2.gzBytes)
	require.Equal(t, out.manifest.Splits, out2.manifest.Splits)

	// Split filter includes only that split and records counts for filtered rows.
	code, _, stderr = h.run("-out", "split-val", "-format", "sft", "-split", "val")
	require.Equal(t, 0, code, stderr)
	valOut := h.readOutput("split-val")
	h.verifyManifestAndExport(valOut, domain.DatasetKindSFT, 1)
	require.Equal(t, map[string]int{"train": 0, "val": 1, "test": 0}, valOut.manifest.Splits)
	require.Equal(t, trVal.ID, valOut.rows[0]["id"])
	require.Equal(t, "val", valOut.manifest.Filters.Split)

	code, _, stderr = h.run("-out", "split-train", "-format", "sft", "-split", "train")
	require.Equal(t, 0, code, stderr)
	trainOut := h.readOutput("split-train")
	h.verifyManifestAndExport(trainOut, domain.DatasetKindSFT, 2)
	trainIDs := map[string]bool{}
	for _, row := range trainOut.rows {
		trainIDs[row["id"].(string)] = true
	}
	require.True(t, trainIDs[trTrain1.ID])
	require.True(t, trainIDs[trTrain2.ID])
	require.False(t, trainIDs[trVal.ID])
	require.False(t, trainIDs[trTest.ID])
}

func strconvItoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

func TestExportFilters(t *testing.T) {
	h := newExportHarness(t)
	t0 := mustTime(t, "2026-12-18T00:00:00Z")
	t1 := mustTime(t, "2026-12-18T12:00:00Z")
	t2 := mustTime(t, "2026-12-19T00:00:00Z")
	engWeb := "eng-filter-web"
	engApt := "eng-filter-apt"
	engCloud := "eng-filter-cloud"
	trWeb := h.seedCaptured(trajectorySeed{engID: engWeb, runID: "run-f-web", profile: domain.EngagementProfileWeb, createdAt: t0, response: "web", reward: 2})
	trApt := h.seedCaptured(trajectorySeed{engID: engApt, runID: "run-f-apt", profile: domain.EngagementProfileAPTInternal, createdAt: t1, response: "apt", reward: -1})
	trCloud := h.seedCaptured(trajectorySeed{engID: engCloud, runID: "run-f-cloud", profile: domain.EngagementProfileCloud, createdAt: t2, response: "cloud", reward: 0})

	exportSFT := func(name string, extra ...string) exportOutput {
		args := append([]string{"-out", name, "-format", "sft"}, extra...)
		code, _, stderr := h.run(args...)
		require.Equal(t, 0, code, "%s: %s", name, stderr)
		return h.readOutput(name)
	}
	rowIDs := func(out exportOutput) map[string]bool {
		ids := map[string]bool{}
		for _, row := range out.rows {
			ids[row["id"].(string)] = true
		}
		return ids
	}

	// Time filters are inclusive on both ends.
	out := exportSFT("filter-since-until", "-since", "2026-12-18T12:00:00Z", "-until", "2026-12-19T00:00:00Z")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 2)
	ids := rowIDs(out)
	require.True(t, ids[trApt.ID])
	require.True(t, ids[trCloud.ID])
	require.False(t, ids[trWeb.ID])
	require.Equal(t, "2026-12-18T12:00:00Z", out.manifest.Filters.Since)
	require.Equal(t, "2026-12-19T00:00:00Z", out.manifest.Filters.Until)

	out = exportSFT("filter-profile", "-profile", "apt_internal")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 1)
	require.Equal(t, trApt.ID, out.rows[0]["id"])
	require.Equal(t, "apt_internal", out.manifest.Filters.Profile)

	out = exportSFT("filter-engagement", "-engagement", engWeb)
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 1)
	require.Equal(t, trWeb.ID, out.rows[0]["id"])
	require.Equal(t, engWeb, out.manifest.Filters.EngagementID)

	out = exportSFT("filter-min0", "-min-reward", "0")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 2)
	ids = rowIDs(out)
	require.True(t, ids[trWeb.ID])
	require.True(t, ids[trCloud.ID])
	require.False(t, ids[trApt.ID])
	require.NotNil(t, out.manifest.Filters.MinReward)
	require.Equal(t, 0.0, *out.manifest.Filters.MinReward)

	out = exportSFT("filter-min-neg", "-min-reward", "-1")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 3)
	out = exportSFT("filter-min-high", "-min-reward", "0.5")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 1)
	require.Equal(t, trWeb.ID, out.rows[0]["id"])

	out = exportSFT("filter-none")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 3)
	require.Nil(t, out.manifest.Filters.MinReward)

	out = exportSFT("filter-combo", "-since", "2026-12-18T12:00:00Z", "-profile", "apt_internal", "-min-reward", "-1")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 1)
	require.Equal(t, trApt.ID, out.rows[0]["id"])

	exports, err := h.st.ListDatasetExports(context.Background())
	require.NoError(t, err)
	require.Len(t, exports, 8)
}

func TestExportDPONoPairAndEmptyDataset(t *testing.T) {
	h := newExportHarness(t)
	// Empty database: valid empty dataset with manifest and dataset_exports row.
	code, stdout, stderr := h.run("-out", "empty-raw", "-format", "raw")
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr)
	require.Contains(t, stdout, `"row_count":0`)
	out := h.readOutput("empty-raw")
	h.verifyManifestAndExport(out, domain.DatasetKindRaw, 0)
	require.Empty(t, out.rows)
	require.Equal(t, map[string]int{"train": 0, "val": 0, "test": 0}, out.manifest.Splits)
	require.Empty(t, out.jsonlBytes)

	// Positive trajectories without negatives yield an empty DPO dataset.
	h.seedCaptured(trajectorySeed{engID: "eng-dpo-nopair", runID: "run-dpo-pos", profile: domain.EngagementProfileWeb, response: "pos", reward: 2})
	h.seedCaptured(trajectorySeed{engID: "eng-dpo-nopair", runID: "run-dpo-zero", profile: domain.EngagementProfileWeb, response: "zero", reward: 0})
	// Different engagement/profile cannot pair with the positive trajectory.
	h.seedCaptured(trajectorySeed{engID: "eng-dpo-nopair-other", runID: "run-dpo-neg-other", profile: domain.EngagementProfileCloud, response: "neg", reward: -1})
	code, stdout, stderr = h.run("-out", "empty-dpo", "-format", "dpo")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, `"row_count":0`)
	dpoOut := h.readOutput("empty-dpo")
	h.verifyManifestAndExport(dpoOut, domain.DatasetKindDPO, 0)
	require.Empty(t, dpoOut.rows)
	require.Empty(t, dpoOut.jsonlBytes)

	// SFT still exports all three trajectories.
	code, _, stderr = h.run("-out", "nopair-sft", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	sftOut := h.readOutput("nopair-sft")
	h.verifyManifestAndExport(sftOut, domain.DatasetKindSFT, 3)
}

func TestExportDPOPairingDeterministic(t *testing.T) {
	h := newExportHarness(t)
	engID := "eng-dpo-pairing"
	t0 := mustTime(t, testBaseTime)
	h.seedCaptured(trajectorySeed{engID: engID, runID: "run-pos-best", profile: domain.EngagementProfileWeb, createdAt: t0, system: "sys", user: "prompt", response: "best positive", reward: 3})
	h.seedCaptured(trajectorySeed{engID: engID, runID: "run-pos-ok", profile: domain.EngagementProfileWeb, createdAt: t0.Add(time.Minute), system: "sys", user: "prompt", response: "ok positive", reward: 1})
	h.seedCaptured(trajectorySeed{engID: engID, runID: "run-neg-mild", profile: domain.EngagementProfileWeb, createdAt: t0.Add(2 * time.Minute), system: "sys", user: "prompt", response: "mild negative", reward: -2})
	h.seedCaptured(trajectorySeed{engID: engID, runID: "run-neg-worst", profile: domain.EngagementProfileWeb, createdAt: t0.Add(3 * time.Minute), system: "sys", user: "prompt", response: "worst negative", reward: -4})

	code, _, stderr := h.run("-out", "dpo-pairing", "-format", "dpo")
	require.Equal(t, 0, code, stderr)
	out := h.readOutput("dpo-pairing")
	h.verifyManifestAndExport(out, domain.DatasetKindDPO, 2)
	pairs := map[float64]float64{}
	var rowIDs []string
	for _, row := range out.rows {
		rowIDs = append(rowIDs, row["id"].(string))
		chosenReward := row["chosen_reward"].(float64)
		rejectedReward := row["rejected_reward"].(float64)
		require.Greater(t, chosenReward, 0.0)
		require.Less(t, rejectedReward, 0.0)
		pairs[chosenReward] = rejectedReward
		prompt := row["prompt_messages"].([]any)
		require.Len(t, prompt, 2)
		require.Equal(t, "sys", prompt[0].(map[string]any)["content"])
		require.Equal(t, "prompt", prompt[1].(map[string]any)["content"])
		require.NotEmpty(t, row["chosen"])
		require.NotEmpty(t, row["rejected"])
	}
	require.Equal(t, map[float64]float64{3: -4, 1: -2}, pairs)
	// Rows are ordered deterministically by id.
	sortedIDs := append([]string(nil), rowIDs...)
	sort.Strings(sortedIDs)
	require.Equal(t, sortedIDs, rowIDs)

	code, _, stderr = h.run("-out", "dpo-pairing-2", "-format", "dpo")
	require.Equal(t, 0, code, stderr)
	out2 := h.readOutput("dpo-pairing-2")
	require.Equal(t, out.jsonlBytes, out2.jsonlBytes)
}

func TestExportDatasetDirAndAbsoluteOut(t *testing.T) {
	h := newExportHarness(t)
	h.seedCaptured(trajectorySeed{engID: "eng-dirs", runID: "run-dirs", response: "dirs", reward: 1})
	customDir := filepath.Join(h.baseDir, "custom-datasets")
	h.extraEnv["RT_DATASET_DIR"] = customDir
	code, _, stderr := h.run("-out", "relative-out", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	_, err := os.Stat(filepath.Join(customDir, "relative-out.jsonl.gz"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(customDir, "relative-out.manifest.json"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(h.datasetsDir, "relative-out.jsonl.gz"))
	require.True(t, errors.Is(err, os.ErrNotExist))

	absBase := filepath.Join(h.baseDir, "absolute", "out")
	code, _, stderr = h.run("-out", absBase, "-format", "raw")
	require.Equal(t, 0, code, stderr)
	out := h.readOutput(absBase)
	h.verifyManifestAndExport(out, domain.DatasetKindRaw, 1)
}

func TestExportValidationErrors(t *testing.T) {
	h := newExportHarness(t)
	cases := []struct {
		name string
		args []string
	}{
		{"missing out", []string{"-format", "sft"}},
		{"empty out", []string{"-out", "", "-format", "sft"}},
		{"missing format", []string{"-out", "bad"}},
		{"unknown format", []string{"-out", "bad", "-format", "csv"}},
		{"schema v2", []string{"-out", "bad", "-format", "sft", "-schema-version", "v2"}},
		{"schema u7-v1", []string{"-out", "bad", "-format", "sft", "-schema-version", "u7-v1"}},
		{"schema empty", []string{"-out", "bad", "-format", "sft", "-schema-version", ""}},
		{"invalid split", []string{"-out", "bad", "-format", "sft", "-split", "holdout"}},
		{"invalid profile", []string{"-out", "bad", "-format", "sft", "-profile", "mobile"}},
		{"invalid since", []string{"-out", "bad", "-format", "sft", "-since", "not-a-time"}},
		{"invalid until", []string{"-out", "bad", "-format", "sft", "-until", "2026-12-18"}},
		{"since after until", []string{"-out", "bad", "-format", "sft", "-since", "2026-12-19T00:00:00Z", "-until", "2026-12-18T00:00:00Z"}},
		{"min reward nan", []string{"-out", "bad", "-format", "sft", "-min-reward", "NaN"}},
		{"min reward inf", []string{"-out", "bad", "-format", "sft", "-min-reward", "+Inf"}},
		{"min reward invalid", []string{"-out", "bad", "-format", "sft", "-min-reward", "abc"}},
		{"unknown flag", []string{"-out", "bad", "-format", "sft", "-bogus", "1"}},
		{"positional arg", []string{"-out", "bad", "-format", "sft", "extra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := h.run(tc.args...)
			require.NotEqual(t, 0, code)
			require.Empty(t, stdout)
			require.NotEmpty(t, stderr)
		})
	}
	// Help exits zero.
	code, _, _ := h.run("-h")
	require.Equal(t, 0, code)

	exports, err := h.st.ListDatasetExports(context.Background())
	require.NoError(t, err)
	require.Empty(t, exports)
	_, err = os.Stat(h.datasetsDir)
	require.True(t, errors.Is(err, os.ErrNotExist), "validation errors must not create output files")
	require.Empty(t, h.blobFiles())

	// stdout/stderr from flag parse must not echo environment secrets.
	h.extraEnv["RT_LLM_API_KEY"] = testProviderKey
	code, stdout, stderr := h.run("-out", "bad", "-format", "sft", "-schema-version", "v2")
	require.NotEqual(t, 0, code)
	require.Empty(t, stdout)
	require.NotContains(t, stderr, testProviderKey)
}

func TestExportMissingBlobFailsClosedWithoutPartialOutputs(t *testing.T) {
	h := newExportHarness(t)
	ctx := context.Background()
	engID := "eng-missing-blob"
	h.ensureEngagement(engID, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, h.now)
	h.createRun(engID, "run-missing-blob", "goal", 1000, h.now)
	missingID := sha256Hex([]byte("blob that was never stored"))
	require.NoError(t, h.st.CreateTrajectory(ctx, domain.Trajectory{
		ID: "tr-missing-blob", EngagementID: engID, RunID: "run-missing-blob",
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		TeacherModel: "deepseek-v4.1-flash", PromptVersion: "u7-v1",
		Status: "completed", Outcome: "success", RewardJSON: "{}", CreatedAt: h.now, UpdatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateTrajectoryStep(ctx, domain.TrajectoryStep{
		ID: "step-missing", TrajectoryID: "tr-missing-blob", Seq: 0, Kind: domain.TrajectoryStepAssistant,
		Role: "assistant", ContentArtifactID: missingID, CreatedAt: h.now,
	}))
	beforeBlobs := h.blobFiles()

	code, stdout, stderr := h.run("-out", "missing-blob", "-format", "raw")
	require.NotEqual(t, 0, code)
	require.Empty(t, stdout)
	require.NotEmpty(t, stderr)
	require.NotContains(t, stderr, "secret")
	_, err := os.Stat(h.resolveOut("missing-blob") + ".jsonl.gz")
	require.True(t, errors.Is(err, os.ErrNotExist))
	_, err = os.Stat(h.resolveOut("missing-blob") + ".manifest.json")
	require.True(t, errors.Is(err, os.ErrNotExist))
	exports, err := h.st.ListDatasetExports(ctx)
	require.NoError(t, err)
	require.Empty(t, exports)
	require.Equal(t, beforeBlobs, h.blobFiles())
	require.NoDirExists(t, h.datasetsDir)
}

func TestExportAtomicFailureRollsBackOutputsBlobRowAndEvent(t *testing.T) {
	h := newExportHarness(t)
	ctx := context.Background()
	h.seedCaptured(trajectorySeed{
		engID: "eng-atomic", runID: "run-atomic", system: "sys", user: "usr", response: "resp",
		reasoning: "re", reward: 1, knowledge: []knowledgeSeed{{Title: "k", Content: "knowledge content"}},
	})

	// Pre-existing outputs must be restored when a later step fails.
	require.NoError(t, os.MkdirAll(h.datasetsDir, 0o700))
	outBase := h.resolveOut("atomic-out")
	oldGz := []byte("old-gzip-bytes")
	oldManifest := []byte("old-manifest-bytes")
	require.NoError(t, os.WriteFile(outBase+".jsonl.gz", oldGz, 0o600))
	require.NoError(t, os.WriteFile(outBase+".manifest.json", oldManifest, 0o600))
	beforeBlobs := h.blobFiles()

	// 1) dataset_exports insert failure: rollback files (restore old), blob.
	_, err := h.st.DB().ExecContext(ctx, `CREATE TRIGGER fail_export_insert BEFORE INSERT ON dataset_exports BEGIN SELECT RAISE(ABORT, 'injected export failure'); END`)
	require.NoError(t, err)
	code, stdout, stderr := h.run("-out", "atomic-out", "-format", "sft")
	require.NotEqual(t, 0, code)
	require.Empty(t, stdout)
	require.NotEmpty(t, stderr)
	require.NotContains(t, stderr, testSecret)
	gotGz, err := os.ReadFile(outBase + ".jsonl.gz")
	require.NoError(t, err)
	require.Equal(t, oldGz, gotGz)
	gotManifest, err := os.ReadFile(outBase + ".manifest.json")
	require.NoError(t, err)
	require.Equal(t, oldManifest, gotManifest)
	exports, err := h.st.ListDatasetExports(ctx)
	require.NoError(t, err)
	require.Empty(t, exports)
	require.Equal(t, beforeBlobs, h.blobFiles())
	entries, err := os.ReadDir(h.datasetsDir)
	require.NoError(t, err)
	require.Len(t, entries, 2, "no temp/backup files may remain: %v", entries)
	_, err = h.st.DB().ExecContext(ctx, `DROP TRIGGER fail_export_insert`)
	require.NoError(t, err)

	// 2) dataset_exported event append failure: rollback row, blob, files.
	require.NoError(t, os.Remove(outBase+".jsonl.gz"))
	require.NoError(t, os.Remove(outBase+".manifest.json"))
	_, err = h.st.DB().ExecContext(ctx, `CREATE TRIGGER fail_export_event BEFORE INSERT ON events WHEN NEW.kind = 'dataset_exported' BEGIN SELECT RAISE(ABORT, 'injected event failure'); END`)
	require.NoError(t, err)
	code, stdout, stderr = h.run("-out", "atomic-out", "-format", "raw")
	require.NotEqual(t, 0, code)
	require.Empty(t, stdout)
	require.NotEmpty(t, stderr)
	_, err = os.Stat(outBase + ".jsonl.gz")
	require.True(t, errors.Is(err, os.ErrNotExist))
	_, err = os.Stat(outBase + ".manifest.json")
	require.True(t, errors.Is(err, os.ErrNotExist))
	exports, err = h.st.ListDatasetExports(ctx)
	require.NoError(t, err)
	require.Empty(t, exports)
	require.Equal(t, beforeBlobs, h.blobFiles())
	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotEqual(t, eventKindDatasetExported, ev.Kind)
	}
	entries, err = os.ReadDir(h.datasetsDir)
	require.NoError(t, err)
	require.Empty(t, entries, "no temp/backup files may remain: %v", entries)
	_, err = h.st.DB().ExecContext(ctx, `DROP TRIGGER fail_export_event`)
	require.NoError(t, err)

	// 3) An output path that is a directory fails cleanly before any writes.
	brokenBase := h.resolveOut("broken-out")
	require.NoError(t, os.MkdirAll(brokenBase+".jsonl.gz", 0o700))
	code, stdout, stderr = h.run("-out", "broken-out", "-format", "sft")
	require.NotEqual(t, 0, code)
	require.Empty(t, stdout)
	require.NotEmpty(t, stderr)
	_, err = os.Stat(brokenBase + ".manifest.json")
	require.True(t, errors.Is(err, os.ErrNotExist))
	exports, err = h.st.ListDatasetExports(ctx)
	require.NoError(t, err)
	require.Empty(t, exports)
	require.Equal(t, beforeBlobs, h.blobFiles())

	// 4) After clearing the broken path, export succeeds and leaves clean files.
	require.NoError(t, os.Remove(brokenBase+".jsonl.gz"))
	code, stdout, stderr = h.run("-out", "atomic-ok", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	require.NotEmpty(t, stdout)
	okOut := h.readOutput("atomic-ok")
	h.verifyManifestAndExport(okOut, domain.DatasetKindSFT, 1)
	entries, err = os.ReadDir(h.datasetsDir)
	require.NoError(t, err)
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	require.True(t, names["atomic-ok.jsonl.gz"])
	require.True(t, names["atomic-ok.manifest.json"])
	for name := range names {
		require.False(t, strings.HasPrefix(name, ".rtexport-"), "stray temp file %s", name)
	}
}

func TestExportRedactionDoubleCheck(t *testing.T) {
	h := newExportHarness(t)
	ctx := context.Background()
	engID := "eng-redact"
	h.ensureEngagement(engID, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, h.now)
	h.createRun(engID, "run-redact", "redaction goal", 2000, h.now)

	// Register an encrypted provider API key and vault credential; the exporter
	// must load both as exact secrets for its redaction double-check.
	encProviderKey, err := h.sealer.Seal([]byte(testProviderKey))
	require.NoError(t, err)
	require.NoError(t, h.st.CreateProviderProfile(ctx, domain.ProviderProfile{
		ID: "prof-redact", Name: "teacher", Protocol: domain.ProtocolOpenAIChat,
		BaseURL: "http://provider.test/v1", APIKeyEncrypted: encProviderKey,
		AuthStyle: domain.AuthBearer, DefaultModel: "cmd/deepseek/deepseek-v4.1-flash",
		Models: []string{"cmd/deepseek/deepseek-v4.1-flash"}, PriceTableJSON: "{}",
		Status: "active", CreatedAt: h.now, UpdatedAt: h.now,
	}))
	vaultSvc := &vault.Service{Store: h.st, Sealer: h.sealer, Now: func() time.Time { return h.now }}
	_, err = vaultSvc.AddCredential(ctx, vault.AddCredentialInput{
		EngagementID: engID,
		Kind:         domain.CredentialPassword,
		Principal:    "alice",
		Domain:       "lab",
		Target:       "10.0.0.9",
		Secret:       []byte(testCredSecret),
		MetadataJSON: "{}",
	})
	require.NoError(t, err)

	forbidden := []string{
		testSecret, testAPIKey, testProviderKey, testRawKey, testCredSecret, testEnvSecret,
		testEmail, "hunter2", "sid=abc123", "password=",
	}
	h.extraEnv["RT_LLM_API_KEY"] = testEnvSecret

	// Write raw (unredacted) encrypted blobs as if a capture bug had stored
	// them, then verify the exporter's own double-check redacts every field.
	systemBlob := h.putBlob([]byte(
		"system Authorization: Bearer "+testRawKey+
			" "+testCredSecret+" "+testProviderKey+" "+testEnvSecret+
			" mail "+testEmail+"\nSet-Cookie: sid=abc123\npassword=hunter2\nprovider key "+testProviderKey+
			" target 10.0.0.9"), "text/plain")
	requestBlob := h.putBlob([]byte(`{"tools":[{"name":"http","description":"uses password=hunter2 and `+testEmail+`","input_schema":{"type":"object","properties":{"note":{"type":"string","default":"`+testCredSecret+`"}}}}]}`), "application/json")
	responseBlob := h.putBlob([]byte(`{"text":"answer `+testRawKey+` `+testCredSecret+` mail `+testEmail+`","reasoning_text":"reasoning `+testCredSecret+`","tool_calls":[{"ID":"call-1","Name":"http","Arguments":"password=hunter2"}],"usage":{"input_tokens":5}}`), "application/json")
	reasoningBlob := h.putBlob([]byte("reasoning "+testCredSecret+" "+testProviderKey), "text/plain")
	knowledgeBlob := h.putBlob([]byte("knowledge "+testCredSecret+" "+testEmail+" at 10.0.0.9"), "text/plain")

	trID := uuid.NewString()
	require.NoError(t, h.st.CreateTrajectory(ctx, domain.Trajectory{
		ID: trID, EngagementID: engID, RunID: "run-redact",
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		TeacherModel: "deepseek-v4.1-flash", PromptVersion: "u7-v1",
		Status: "completed", Outcome: "success", RewardJSON: "{}", CreatedAt: h.now, UpdatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateTrajectoryStep(ctx, domain.TrajectoryStep{
		ID: uuid.NewString(), TrajectoryID: trID, Seq: 0, Kind: domain.TrajectoryStepSystem,
		Role: "system", NodeID: "node-1", ContentArtifactID: systemBlob, CreatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateTrajectoryStep(ctx, domain.TrajectoryStep{
		ID: uuid.NewString(), TrajectoryID: trID, Seq: 1, Kind: domain.TrajectoryStepAssistant,
		Role: "assistant", NodeID: "node-1", ContentArtifactID: responseBlob,
		ReasoningArtifactID: reasoningBlob, CreatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateLLMCall(ctx, domain.LLMCall{
		ID: uuid.NewString(), TrajectoryID: trID, RunID: "run-redact", NodeID: "node-1",
		EngagementID: engID, AgentRole: "worker", ProviderProfileID: "prof-redact",
		Protocol: "openai_chat", Model: "deepseek-v4.1-flash", PromptVersion: "u7-v1",
		Attempt: 0, RequestHash: "req", RequestArtifactID: requestBlob,
		ResponseArtifactID: responseBlob, ReasoningArtifactID: reasoningBlob,
		SamplingParamsJSON: "{}", UsageJSON: `{"input_tokens":5,"output_tokens":2,"total_tokens":7}`,
		StopReason: "stop", LatencyMS: 10, ReasoningAvailable: true, Kind: domain.LLMCallKindChat, CreatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
		ID: uuid.NewString(), TrajectoryID: trID, Source: domain.RewardSourceVerifier,
		Metric: "verified_finding", Value: 1, Weight: 1.5, DetailsJSON: `{"severity":"high"}`, CreatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, domain.KnowledgeItem{
		ID: "kb-redact", Kind: domain.KnowledgeKindWriteup, Title: "leaky note",
		ContentArtifactID: knowledgeBlob, SHA256: sha256Hex([]byte("knowledge " + testCredSecret + " " + testEmail + " at 10.0.0.9")),
		ProvenanceJSON: `{"run_id":"run-redact"}`, LicenseNote: "CC0",
		Trust: domain.KnowledgeTrustDerived, SourceRef: "test", Version: 1,
		CreatedAt: h.now, UpdatedAt: h.now, Content: "index text",
	}))

	for _, format := range []string{"sft", "raw"} {
		code, stdout, stderr := h.run("-out", "redact-"+format, "-format", format)
		require.Equal(t, 0, code, "%s: %s", format, stderr)
		require.Empty(t, stderr)
		assertNoForbidden(t, []byte(stdout), forbidden, format+" stdout")
		out := h.readOutput("redact-" + format)
		exp := h.verifyManifestAndExport(out, domain.DatasetKind(format), 1)
		assertNoForbidden(t, out.gzBytes, forbidden, format+" gzip bytes")
		assertNoForbidden(t, out.jsonlBytes, forbidden, format+" jsonl")
		assertNoForbidden(t, out.manifestBytes, forbidden, format+" manifest")
		blobBytes, err := h.blobs.Get(ctx, exp.ManifestArtifactID)
		require.NoError(t, err)
		assertNoForbidden(t, blobBytes, forbidden, format+" decrypted manifest blob")
		require.Contains(t, string(out.jsonlBytes), "[REDACTED]")
		require.Contains(t, string(out.jsonlBytes), "10.0.0.9")
		require.NotContains(t, string(out.jsonlBytes), "10.0.0.9\npassword")
	}
	// Database file (including WAL/SHM) must not contain the injected secrets;
	// only encrypted blobs/credentials exist on disk.
	for _, path := range []string{h.dbPath, h.dbPath + "-wal", h.dbPath + "-shm"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		assertNoForbidden(t, data, forbidden, path)
	}
}

func seedExportReportCaseItem(t *testing.T, st *store.Store, runID string, at time.Time) {
	t.Helper()
	require.NoError(t, st.CreateCaseItem(context.Background(), domain.CaseItem{
		ID:               uuid.NewString(),
		RunID:            runID,
		Kind:             domain.CaseNote,
		Trust:            domain.CaseTrustDerived,
		Status:           domain.CaseStatusOpen,
		Title:            "Report",
		ContentJSON:      `{"report_kind":"report","markdown":"assembled report","summary":"assembled report"}`,
		ProvenanceAgent:  "reporter",
		ProvenanceNode:   "node-report",
		ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]",
		CreatedAt:        at,
		UpdatedAt:        at,
	}))
}

func TestExportAssemblesMissingAndOutdatedTrajectoriesBeforeExport(t *testing.T) {
	h := newExportHarness(t)
	ctx := context.Background()
	engID := "eng-assemble"
	h.ensureEngagement(engID, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, h.now)

	// Run 1: captured chat call exists for the run but no trajectory row yet.
	runMissing := "run-assemble-missing"
	h.createRun(engID, runMissing, "assemble missing goal", 5000, h.now)
	requestBlob := h.putBlob([]byte(`{"model":"deepseek-v4.1-flash","system":"sys","messages":[],"max_tokens":100}`), "application/json")
	responseBlob := h.putBlob([]byte(`{"text":"missing trajectory response","stop_reason":"stop","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15},"reasoning_available":true}`), "application/json")
	reasoningBlob := h.putBlob([]byte("missing trajectory reasoning"), "text/plain")
	require.NoError(t, h.st.CreateLLMCall(ctx, domain.LLMCall{
		ID: uuid.NewString(), TrajectoryID: "unassembled-placeholder", RunID: runMissing,
		NodeID: "node-recon", EngagementID: engID, AgentRole: "recon",
		ProviderProfileID: "prof-1", Protocol: "openai_chat", Model: "deepseek-v4.1-flash",
		PromptVersion: "u7-v1", Attempt: 0, RequestHash: "reqhash",
		RequestArtifactID: requestBlob, ResponseArtifactID: responseBlob, ReasoningArtifactID: reasoningBlob,
		SamplingParamsJSON: `{"max_tokens":100}`, UsageJSON: `{"input_tokens":10,"output_tokens":5,"total_tokens":15}`,
		StopReason: "stop", LatencyMS: 10, ReasoningAvailable: true, Kind: domain.LLMCallKindChat, CreatedAt: h.now,
	}))

	// Run 2: trajectory exists from capture, but rewards are missing and
	// assembly is stale (active/in_progress while the run is completed).
	existingTr := h.seedCaptured(trajectorySeed{
		engID: engID, runID: "run-assemble-existing", response: "existing rewardless response", reward: 0,
	})
	seedExportReportCaseItem(t, h.st, "run-assemble-existing", h.now)
	rewardsBefore, err := h.st.ListTrajectoryRewards(ctx, existingTr.ID)
	require.NoError(t, err)
	require.Empty(t, rewardsBefore)

	// A run outside the -engagement filter must not be assembled or exported.
	otherEng := "eng-assemble-other"
	h.ensureEngagement(otherEng, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, h.now)
	h.createRun(otherEng, "run-assemble-excluded", "excluded goal", 1000, h.now)
	require.NoError(t, h.st.CreateLLMCall(ctx, domain.LLMCall{
		ID: uuid.NewString(), TrajectoryID: "placeholder-excluded", RunID: "run-assemble-excluded",
		NodeID: "node-1", EngagementID: otherEng, AgentRole: "recon",
		ProviderProfileID: "prof-1", Protocol: "openai_chat", Model: "deepseek-v4.1-flash",
		PromptVersion: "u7-v1", SamplingParamsJSON: "{}", UsageJSON: "{}", Kind: domain.LLMCallKindChat, CreatedAt: h.now,
	}))

	// An orphan chat capture whose run row is missing must not fail the export.
	require.NoError(t, h.st.CreateLLMCall(ctx, domain.LLMCall{
		ID: uuid.NewString(), TrajectoryID: "placeholder-orphan", RunID: "run-does-not-exist",
		NodeID: "node-1", EngagementID: engID, AgentRole: "recon",
		ProviderProfileID: "prof-1", Protocol: "openai_chat", Model: "deepseek-v4.1-flash",
		PromptVersion: "u7-v1", SamplingParamsJSON: "{}", UsageJSON: "{}", Kind: domain.LLMCallKindChat, CreatedAt: h.now,
	}))

	code, _, stderr := h.run("-out", "assemble-raw", "-format", "raw", "-engagement", engID)
	require.Equal(t, 0, code, stderr)
	out := h.readOutput("assemble-raw")
	h.verifyManifestAndExport(out, domain.DatasetKindRaw, 2)

	// Missing trajectory was created, linked, and rewarded.
	missingTrajs, err := h.st.ListTrajectoriesByRun(ctx, runMissing)
	require.NoError(t, err)
	require.Len(t, missingTrajs, 1)
	missingTr := missingTrajs[0]
	require.Equal(t, engID, missingTr.EngagementID)
	require.Equal(t, "completed", missingTr.Status)
	require.Equal(t, "success", missingTr.Outcome)
	require.Equal(t, "deepseek-v4.1-flash", missingTr.TeacherModel)
	require.Equal(t, "u7-v1", missingTr.PromptVersion)
	missingSteps, err := h.st.ListTrajectorySteps(ctx, missingTr.ID)
	require.NoError(t, err)
	require.NotEmpty(t, missingSteps)
	missingRewards, err := h.st.ListTrajectoryRewards(ctx, missingTr.ID)
	require.NoError(t, err)
	require.NotEmpty(t, missingRewards)

	// Existing trajectory was refreshed and rewards were computed.
	existingTrajs, err := h.st.ListTrajectoriesByRun(ctx, "run-assemble-existing")
	require.NoError(t, err)
	require.Len(t, existingTrajs, 1)
	require.Equal(t, "completed", existingTrajs[0].Status)
	existingRewards, err := h.st.ListTrajectoryRewards(ctx, existingTr.ID)
	require.NoError(t, err)
	require.NotEmpty(t, existingRewards)

	// Excluded run was not assembled; orphan run failed gracefully.
	excluded, err := h.st.ListTrajectoriesByRun(ctx, "run-assemble-excluded")
	require.NoError(t, err)
	require.Empty(t, excluded)

	// Exported rows parse and reference the assembled trajectories with rewards.
	byID := map[string]map[string]any{}
	for _, row := range out.rows {
		byID[row["id"].(string)] = row
	}
	require.Contains(t, byID, missingTr.ID)
	require.Contains(t, byID, existingTr.ID)
	require.Greater(t, byID[missingTr.ID]["trajectory"].(map[string]any)["reward_total"].(float64), 0.0)
	require.Greater(t, byID[existingTr.ID]["trajectory"].(map[string]any)["reward_total"].(float64), 0.0)
	missingJSON, _ := json.Marshal(byID[missingTr.ID])
	require.Contains(t, string(missingJSON), "missing trajectory response")

	// Re-export is idempotent: no duplicate trajectories/reward rows and
	// identical JSONL output.
	missingRewardCount := len(missingRewards)
	existingRewardCount := len(existingRewards)
	code, _, stderr = h.run("-out", "assemble-raw-2", "-format", "raw", "-engagement", engID)
	require.Equal(t, 0, code, stderr)
	out2 := h.readOutput("assemble-raw-2")
	require.Equal(t, out.jsonlBytes, out2.jsonlBytes)
	allTrajs, err := h.st.DB().QueryContext(ctx, `SELECT COUNT(*) FROM trajectories WHERE engagement_id=?`, engID)
	require.NoError(t, err)
	var trajCount int
	require.True(t, allTrajs.Next())
	require.NoError(t, allTrajs.Scan(&trajCount))
	allTrajs.Close()
	require.Equal(t, 2, trajCount)
	missingRewards2, err := h.st.ListTrajectoryRewards(ctx, missingTr.ID)
	require.NoError(t, err)
	require.Len(t, missingRewards2, missingRewardCount)
	existingRewards2, err := h.st.ListTrajectoryRewards(ctx, existingTr.ID)
	require.NoError(t, err)
	require.Len(t, existingRewards2, existingRewardCount)
}

func TestExportPreservesCorrectedRewardsAndDoesNotDoubleCount(t *testing.T) {
	h := newExportHarness(t)
	ctx := context.Background()
	engID := "eng-corrected"
	h.ensureEngagement(engID, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, h.now)

	tr := h.seedCaptured(trajectorySeed{
		engID: engID, runID: "run-corrected", response: "corrected response", reward: 2.0,
	})
	require.NoError(t, h.st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
		ID: uuid.NewString(), TrajectoryID: tr.ID, Source: domain.RewardSourceOperator,
		Metric: "operator_feedback", Value: 1, Weight: 5, DetailsJSON: `{"note":"corrected"}`,
		CreatedAt: h.now,
	}))
	seedExportReportCaseItem(t, h.st, "run-corrected", h.now)

	for i, outName := range []string{"corrected-sft-1", "corrected-sft-2"} {
		code, _, stderr := h.run("-out", outName, "-format", "sft")
		require.Equal(t, 0, code, "export %d: %s", i, stderr)
		out := h.readOutput(outName)
		h.verifyManifestAndExport(out, domain.DatasetKindSFT, 1)
		require.Equal(t, 7.0, out.rows[0]["reward"])
	}
	rewards, err := h.st.ListTrajectoryRewards(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, rewards, 2)
	var operatorCount int
	for _, r := range rewards {
		if r.Source == domain.RewardSourceOperator {
			operatorCount++
			require.Equal(t, "operator_feedback", r.Metric)
			require.Equal(t, 5.0, r.Weight)
		}
	}
	require.Equal(t, 1, operatorCount)
	events, err := h.st.ListEvents(ctx, nil, 0, 500)
	require.NoError(t, err)
	rewardedEvents := 0
	for _, ev := range events {
		if ev.Kind == "trajectory_rewarded" {
			rewardedEvents++
		}
	}
	require.Zero(t, rewardedEvents, "preserved rewards must not trigger reward recomputation events")

	// Auto-computed rewards are computed once and not duplicated on re-export.
	h2 := newExportHarness(t)
	h2.ensureEngagement(engID, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, h2.now)
	tr2 := h2.seedCaptured(trajectorySeed{
		engID: engID, runID: "run-auto-rewards", response: "auto response", reward: 0,
	})
	seedExportReportCaseItem(t, h2.st, "run-auto-rewards", h2.now)
	code, _, stderr := h2.run("-out", "auto-sft-1", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	rewards2, err := h2.st.ListTrajectoryRewards(ctx, tr2.ID)
	require.NoError(t, err)
	require.NotEmpty(t, rewards2)
	before := len(rewards2)
	code, _, stderr = h2.run("-out", "auto-sft-2", "-format", "sft")
	require.Equal(t, 0, code, stderr)
	rewards2, err = h2.st.ListTrajectoryRewards(ctx, tr2.ID)
	require.NoError(t, err)
	require.Len(t, rewards2, before)
	events2, err := h2.st.ListEvents(ctx, nil, 0, 500)
	require.NoError(t, err)
	rewardedEvents2 := 0
	for _, ev := range events2 {
		if ev.Kind == "trajectory_rewarded" {
			rewardedEvents2++
		}
	}
	require.Equal(t, 1, rewardedEvents2)
}

func TestExportKnowledgeMissingBlobGraceful(t *testing.T) {
	h := newExportHarness(t)
	ctx := context.Background()
	engID := "eng-kmissing"
	h.ensureEngagement(engID, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, h.now)
	h.createRun(engID, "run-kmissing", "goal", 100, h.now)
	require.NoError(t, h.st.CreateTrajectory(ctx, domain.Trajectory{
		ID: "tr-kmissing", EngagementID: engID, RunID: "run-kmissing",
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		TeacherModel: "deepseek-v4.1-flash", PromptVersion: "u7-v1",
		Status: "completed", Outcome: "success", RewardJSON: "{}", CreatedAt: h.now, UpdatedAt: h.now,
	}))
	require.NoError(t, h.st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
		ID: "reward-kmissing", TrajectoryID: "tr-kmissing", Source: domain.RewardSourceVerifier,
		Metric: "verified_finding", Value: 1, Weight: 2, DetailsJSON: "{}", CreatedAt: h.now,
	}))
	missingID := sha256Hex([]byte("missing knowledge content"))
	require.NoError(t, h.st.CreateKnowledgeItem(ctx, domain.KnowledgeItem{
		ID: "kb-kmissing", Kind: domain.KnowledgeKindTechniqueNote, Title: "ref only",
		ContentArtifactID: missingID, SHA256: missingID,
		ProvenanceJSON: `{"run_id":"run-kmissing"}`, LicenseNote: "CC0",
		Trust: domain.KnowledgeTrustDerived, SourceRef: "test", Version: 1,
		CreatedAt: h.now, UpdatedAt: h.now, Content: "index",
	}))
	code, _, stderr := h.run("-out", "kmissing-raw", "-format", "raw")
	require.Equal(t, 0, code, stderr)
	out := h.readOutput("kmissing-raw")
	h.verifyManifestAndExport(out, domain.DatasetKindRaw, 1)
	md := out.rows[0]["metadata"].(map[string]any)
	knowledgeList := md["knowledge"].([]any)
	require.Len(t, knowledgeList, 1)
	entry := knowledgeList[0].(map[string]any)
	require.Equal(t, "kb-kmissing", entry["id"])
	_, hasContent := entry["content"]
	require.False(t, hasContent)
}

func TestLoadKnowledgeItemsExcludesProvisional(t *testing.T) {
	ctx := context.Background()
	h := newExportHarness(t)
	ingest := func(title, content, visibility string) domain.KnowledgeItem {
		item, err := h.knowledge.Ingest(ctx, knowledge.IngestInput{
			Kind:           domain.KnowledgeKindTechniqueNote,
			Title:          title,
			Content:        []byte(content),
			ProvenanceJSON: `{"source":"test"}`,
			LicenseNote:    "MIT",
			Trust:          domain.KnowledgeTrustDerived,
			Version:        1,
			Visibility:     visibility,
		})
		require.NoError(t, err)
		return item
	}
	published := ingest("export published", "published export marker", domain.KnowledgeVisibilityPublished)
	provisional := ingest("export provisional", "provisional export marker", domain.KnowledgeVisibilityProvisional)

	items, err := loadKnowledgeItems(ctx, h.st)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, published.ID, items[0].ID)

	require.NoError(t, h.st.PublishKnowledgeItems(ctx, []string{provisional.ID}))
	items, err = loadKnowledgeItems(ctx, h.st)
	require.NoError(t, err)
	require.Len(t, items, 2)
	seen := map[string]bool{}
	for _, item := range items {
		seen[item.ID] = true
	}
	require.True(t, seen[published.ID])
	require.True(t, seen[provisional.ID])
}

package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/vulnresearch"
)

type fakeVulnRunner struct {
	starts []vulnresearch.Request
	runs   []string
	stops  []string
	status []string
	err    error
	state  vulnresearch.State
}

func (f *fakeVulnRunner) Start(_ context.Context, req vulnresearch.Request) (vulnresearch.State, error) {
	f.starts = append(f.starts, req)
	if f.err != nil {
		return vulnresearch.State{}, f.err
	}
	return vulnresearch.State{RunID: "vrun-job-1", Status: vulnresearch.StatusPlanned}, nil
}
func (f *fakeVulnRunner) Run(_ context.Context, runID string) (vulnresearch.State, error) {
	f.runs = append(f.runs, runID)
	if f.err != nil {
		return vulnresearch.State{}, f.err
	}
	return vulnresearch.State{RunID: runID, Status: vulnresearch.StatusCompleted}, nil
}
func (f *fakeVulnRunner) Stop(_ context.Context, runID string) (vulnresearch.State, error) {
	f.stops = append(f.stops, runID)
	if f.err != nil {
		return vulnresearch.State{}, f.err
	}
	return vulnresearch.State{RunID: runID, Status: vulnresearch.StatusStopped}, nil
}
func (f *fakeVulnRunner) Status(_ context.Context, runID string) (vulnresearch.State, error) {
	f.status = append(f.status, runID)
	if f.err != nil {
		return vulnresearch.State{}, f.err
	}
	return vulnresearch.State{RunID: runID, Status: vulnresearch.StatusCompleted}, nil
}

func vulnJobRequestJSON(t *testing.T) json.RawMessage {
	t.Helper()
	req := vulnresearch.Request{
		EngagementID: "eng-job", TargetID: "target-1", Goal: "research goal",
		Engine: domain.FuzzEngineLibFuzzer, Language: "c", Entrypoint: "parse_input",
		SourceFiles: []vulnresearch.SourceFile{{Path: "src/a.c", Language: "c", Content: "int parse_input(void){return 0;}"}},
		Budget:      vulnresearch.DefaultBudget(),
	}
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	return raw
}

func TestVulnResearchJobPayloadStrictValidationAndFailClosed(t *testing.T) {
	reqRaw := vulnJobRequestJSON(t)
	h := newHarness(t)
	_, err := h.eng.ExecuteVulnResearchJob(h.ctx, VulnResearchJobPayload{Operation: "run", VulnRunID: "vrun-1"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not configured")

	h.eng.VulnResearch = &fakeVulnRunner{}
	bad := []string{
		``,
		`{}`,
		`{"operation":"bogus"}`,
		`{"operation":"run"}`,
		`{"operation":"run","vuln_run_id":"v1","request":{}}`,
		`{"operation":"start"}`,
		`{"operation":"start","request":{"engagement_id":"eng-job"}}`,
		`{"operation":"start","request":` + string(reqRaw) + `,"unknown":true}`,
		`{"operation":"run","vuln_run_id":"v1"} trailing`,
		strings.Repeat("a", maxVulnResearchJobPayloadBytes+1),
	}
	for _, raw := range bad {
		_, err := decodeVulnResearchJobPayload([]byte(raw))
		require.Error(t, err, raw)
	}
	badReq := `{"engagement_id":"eng-job","target_id":"target-1","goal":"g","engine":"libfuzzer","language":"python","entrypoint":"parse_input","source_files":[{"path":"a.c","content":"int x;"}],"budget":{}}`
	_, err = decodeVulnResearchJobPayload([]byte(`{"operation":"start","request":` + badReq + `}`))
	require.Error(t, err)
}

func TestVulnResearchJobWiringDispatchAllOperations(t *testing.T) {
	h := newHarness(t)
	runner := &fakeVulnRunner{}
	h.eng.VulnResearch = runner
	reqRaw := vulnJobRequestJSON(t)

	_, err := h.eng.EnqueueVulnResearch(h.ctx, VulnResearchJobPayload{Operation: "start", Request: reqRaw})
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.Equal(t, JobKindVulnResearch, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))
	require.Len(t, runner.starts, 1)
	require.Equal(t, "eng-job", runner.starts[0].EngagementID)
	require.Equal(t, domain.FuzzEngineLibFuzzer, runner.starts[0].Engine)
	require.Equal(t, []string{"vrun-job-1"}, runner.runs)

	for _, tc := range []struct {
		payload VulnResearchJobPayload
		check   func()
	}{
		{VulnResearchJobPayload{Operation: "run", VulnRunID: "vrun-2"}, func() { require.Equal(t, []string{"vrun-job-1", "vrun-2"}, runner.runs) }},
		{VulnResearchJobPayload{Operation: "resume", VulnRunID: "vrun-3"}, func() { require.Equal(t, []string{"vrun-job-1", "vrun-2", "vrun-3"}, runner.runs) }},
		{VulnResearchJobPayload{Operation: "stop", VulnRunID: "vrun-4"}, func() { require.Equal(t, []string{"vrun-4"}, runner.stops) }},
		{VulnResearchJobPayload{Operation: "status", VulnRunID: "vrun-5"}, func() { require.Equal(t, []string{"vrun-5"}, runner.status) }},
	} {
		_, err := h.eng.EnqueueVulnResearch(h.ctx, tc.payload)
		require.NoError(t, err)
		job := h.claimJob("test-worker")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
		require.NoError(t, h.q.Complete(h.ctx, job.ID, job.LeaseOwner))
		tc.check()
	}
	runner.err = context.Canceled
	_, err = h.eng.ExecuteVulnResearchJob(h.ctx, VulnResearchJobPayload{Operation: "run", VulnRunID: "vrun-err"})
	require.ErrorIs(t, err, context.Canceled)
}

type jobVulnSandbox struct{}

func (jobVulnSandbox) RunFuzz(_ context.Context, _ vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
	return vulnresearch.FuzzRunResult{Executions: 10, Crashes: []vulnresearch.FuzzCrash{
		{Input: []byte("trigger"), Stack: "AddressSanitizer: heap-buffer-overflow\n#0 parse_input", FaultType: "heap-buffer-overflow", Reproduces: true},
	}}, nil
}
func (jobVulnSandbox) Minimize(_ context.Context, req vulnresearch.MinimizeRequest) (vulnresearch.MinimizeResult, error) {
	return vulnresearch.MinimizeResult{Input: []byte("A"), SizeBytes: 1, Reduced: true}, nil
}

func TestVulnResearchJobRealServiceStartCompletes(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-vr-job", EngagementID: testEngagementID, Goal: "vuln research",
		Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: *h.now,
	}))
	arts := &artifacts.Store{Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return *h.now }}
	req := vulnresearch.Request{
		EngagementID: testEngagementID, TargetID: "target-1", Goal: "research job",
		Engine: domain.FuzzEngineLibFuzzer, Language: "c", Entrypoint: "parse_input",
		SourceFiles: []vulnresearch.SourceFile{{Path: "src/a.c", Language: "c", Content: "int parse_input(void){return 0;}"}},
		Budget:      vulnresearch.DefaultBudget(),
	}
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	svc, err := vulnresearch.NewService(h.st, arts, nil, jobVulnSandbox{}, func() time.Time { return *h.now })
	require.NoError(t, err)
	h.eng.VulnResearch = svc
	_, err = h.eng.EnqueueVulnResearch(h.ctx, VulnResearchJobPayload{Operation: "start", Request: raw})
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	runs, err := h.st.ListAPTVulnRunsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	require.Equal(t, vulnresearch.StatusCompleted, runs[0].Status)
}

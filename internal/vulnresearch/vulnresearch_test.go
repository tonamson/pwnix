package vulnresearch_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/vulnresearch"
)

type fakeSandbox struct {
	mu       sync.Mutex
	fuzzReqs []vulnresearch.FuzzRunRequest
	minReqs  []vulnresearch.MinimizeRequest
	fuzzFn   func(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error)
	minFn    func(ctx context.Context, req vulnresearch.MinimizeRequest) (vulnresearch.MinimizeResult, error)
}

func (f *fakeSandbox) RunFuzz(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
	f.mu.Lock()
	f.fuzzReqs = append(f.fuzzReqs, req)
	fn := f.fuzzFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return defaultFuzzResult(), nil
}

func (f *fakeSandbox) Minimize(ctx context.Context, req vulnresearch.MinimizeRequest) (vulnresearch.MinimizeResult, error) {
	f.mu.Lock()
	f.minReqs = append(f.minReqs, req)
	fn := f.minFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	min := []byte("A")
	return vulnresearch.MinimizeResult{Input: min, SizeBytes: int64(len(min)), Reduced: true}, nil
}

func defaultFuzzResult() vulnresearch.FuzzRunResult {
	input := []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	return vulnresearch.FuzzRunResult{
		Executions: 100,
		Crashes: []vulnresearch.FuzzCrash{
			{Input: input, Stack: "AddressSanitizer: heap-buffer-overflow\n#0 0x1111 in parse_input /src/vuln.c:6", FaultType: "heap-buffer-overflow", Reproduces: true},
			// Duplicate with a different volatile address must dedup to the same crash.
			{Input: input, Stack: "AddressSanitizer: heap-buffer-overflow\n#0 0x2222 in parse_input /src/vuln.c:6", FaultType: "heap-buffer-overflow", Reproduces: true},
			// Non-reproducing/empty-stack observations must never be counted as crashes.
			{Input: input, Stack: "AddressSanitizer: heap-buffer-overflow\n#0 0x3333 in fake", FaultType: "heap-buffer-overflow", Reproduces: false},
			{Input: input, Stack: "", FaultType: "heap-buffer-overflow", Reproduces: true},
		},
	}
}

type vrEnv struct {
	t    *testing.T
	ctx  context.Context
	now  time.Time
	st   *store.Store
	arts *artifacts.Store
	sb   *fakeSandbox
	svc  *vulnresearch.Service
}

func newVREnv(t *testing.T) *vrEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vulnresearch.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 17, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-vr", Name: "Vuln Research", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(48 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-vr", EngagementID: "eng-vr", Goal: "research", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	sb := &fakeSandbox{}
	svc, err := vulnresearch.NewService(st, arts, nil, sb, func() time.Time { return now })
	require.NoError(t, err)
	return &vrEnv{t: t, ctx: ctx, now: now, st: st, arts: arts, sb: sb, svc: svc}
}

func fixtureSource(t *testing.T) []vulnresearch.SourceFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "vuln.c"))
	require.NoError(t, err)
	return []vulnresearch.SourceFile{{Path: "src/vuln.c", Language: "c", Content: string(data)}}
}

func baseRequest(t *testing.T) vulnresearch.Request {
	t.Helper()
	return vulnresearch.Request{
		EngagementID: "eng-vr", CampaignID: "camp-vr", TargetID: "target-1",
		Goal: "find memory safety bugs in parse_input", Engine: domain.FuzzEngineLibFuzzer,
		Language: "c", Entrypoint: "parse_input", SourceFiles: fixtureSource(t),
		Budget: vulnresearch.DefaultBudget(),
	}
}

func TestVulnResearchDeterministicFixtureLoop(t *testing.T) {
	env := newVREnv(t)
	req := baseRequest(t)
	state, err := env.svc.StartAndRun(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, vulnresearch.StatusCompleted, state.Status)
	require.Equal(t, vulnresearch.PhaseCompleted, state.Phase)
	require.Len(t, state.SourceFiles, 1)
	require.NotEmpty(t, state.Sinks)
	require.Equal(t, "memcpy", state.Sinks[0].Pattern)
	require.NotNil(t, state.Harness)
	require.Equal(t, "libfuzzer", state.Harness.Engine)
	require.Equal(t, "fuzz_harness.c", state.Harness.Files[0].Path)
	require.Contains(t, state.Harness.Files[0].Content, "LLVMFuzzerTestOneInput")
	require.NotEmpty(t, state.Harness.ArtifactID)
	require.Equal(t, int64(100), state.Executions)
	require.Len(t, state.Crashes, 1)
	require.Equal(t, 1, state.CrashesDeduped)
	require.Equal(t, 2, state.CrashesIgnored)
	crash := state.Crashes[0]
	require.Equal(t, "heap-buffer-overflow", crash.FaultClass)
	require.Equal(t, "CWE-787", crash.CWE)
	require.Equal(t, "high", crash.Exploitability)
	require.Equal(t, 0.9, crash.Confidence)
	require.NotEmpty(t, crash.DedupKey)
	require.NotEmpty(t, crash.StackHash)
	require.NotEmpty(t, crash.MinimizedArtifactID)
	require.Equal(t, int64(1), crash.MinimizedSize)
	require.NotEmpty(t, crash.EvidenceArtifactID)
	require.False(t, state.NoCrashFound)
	require.NotEmpty(t, state.Hypotheses)
	kinds := map[string]bool{}
	for _, h := range state.Hypotheses {
		kinds[h.Kind] = true
		require.NotEmpty(t, h.ID)
	}
	require.True(t, kinds["variant"])
	require.True(t, kinds["differential"])
	require.True(t, kinds["patch_diff"])
	require.Len(t, state.Candidates, 1)
	require.Equal(t, crash.ID, state.Candidates[0].CrashID)
	require.Equal(t, "candidate", state.Candidates[0].Status)
	require.NotEmpty(t, state.FindingsArtifactID)

	// Minimized input artifact is readable and exact.
	minData, _, err := env.arts.Read(env.ctx, crash.MinimizedArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, []byte("A"), minData)
	// Harness artifact is readable and valid.
	harnessData, _, err := env.arts.Read(env.ctx, state.Harness.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.Contains(t, string(harnessData), "LLVMFuzzerTestOneInput")

	// Durable run row + candidate row.
	run, err := env.st.GetAPTVulnRun(env.ctx, state.RunID)
	require.NoError(t, err)
	require.Equal(t, vulnresearch.StatusCompleted, run.Status)
	require.Equal(t, state.FindingsArtifactID, run.ArtifactID)
	cands, err := env.st.ListAPTExploitCandidatesByRun(env.ctx, state.RunID)
	require.NoError(t, err)
	require.Len(t, cands, 1)
	require.Equal(t, state.Candidates[0].ID, cands[0].ID)
	require.Equal(t, "candidate", cands[0].Status)
	require.Equal(t, 0.9, cands[0].Confidence)

	// Events are metadata-only and the audit chain verifies.
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: state.RunID, Limit: 200})
	require.NoError(t, err)
	kindsEvent := map[string]int{}
	for _, ev := range events {
		kindsEvent[ev.Kind]++
		require.NotContains(t, ev.PayloadJSON, "AAAAAAAAAAAAAAAA")
	}
	require.Equal(t, 1, kindsEvent["m12_vulnresearch_started"])
	require.Equal(t, 1, kindsEvent["m12_vulnresearch_completed"])
	require.Equal(t, 1, kindsEvent["m12_vulnresearch_harness"])
	require.Equal(t, 1, kindsEvent["m12_vulnresearch_crash"])
	require.Equal(t, 1, kindsEvent["m12_vulnresearch_crash_duplicate"])
	require.Equal(t, 2, kindsEvent["m12_vulnresearch_crash_ignored"])
	require.Equal(t, 1, kindsEvent["m12_vulnresearch_candidate"])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Completed run is idempotent and does not re-run the sandbox.
	again, err := env.svc.Run(env.ctx, state.RunID)
	require.NoError(t, err)
	require.Equal(t, vulnresearch.StatusCompleted, again.Status)
	require.Len(t, env.sb.fuzzReqs, 1)
}

func TestVulnResearchNoFakeCrash(t *testing.T) {
	env := newVREnv(t)
	env.sb.fuzzFn = func(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
		return vulnresearch.FuzzRunResult{Executions: 10, Crashes: []vulnresearch.FuzzCrash{
			{Input: []byte("x"), Stack: "AddressSanitizer: heap-buffer-overflow\n#0 foo", FaultType: "heap-buffer-overflow", Reproduces: false},
			{Input: []byte("y"), Stack: "", FaultType: "crash", Reproduces: true},
			{Input: []byte("z"), Stack: "some stack", FaultType: "unknown-fault", Reproduces: true},
		}}, nil
	}
	state, err := env.svc.StartAndRun(env.ctx, baseRequest(t))
	require.NoError(t, err)
	require.Equal(t, vulnresearch.StatusCompleted, state.Status)
	require.True(t, state.NoCrashFound)
	require.Empty(t, state.Crashes)
	require.Empty(t, state.Candidates)
	require.Equal(t, 3, state.CrashesIgnored)
	cands, err := env.st.ListAPTExploitCandidatesByRun(env.ctx, state.RunID)
	require.NoError(t, err)
	require.Empty(t, cands)
}

func TestVulnResearchBudgetTimeoutAndCancelResume(t *testing.T) {
	t.Run("time budget stops", func(t *testing.T) {
		env := newVREnv(t)
		req := baseRequest(t)
		req.Budget.MaxSeconds = 10
		state, err := env.svc.Start(env.ctx, req)
		require.NoError(t, err)
		env.now = env.now.Add(11 * time.Second)
		// Update service clock closure: env svc uses func() { return env.now }? It captured local now value, so construct clock via pointer test helper instead.
		svc2, err := vulnresearch.NewService(env.st, env.arts, nil, env.sb, func() time.Time { return env.now })
		require.NoError(t, err)
		_, err = svc2.Run(env.ctx, state.RunID)
		require.ErrorIs(t, err, vulnresearch.ErrBudgetExceeded)
		st, err := svc2.Status(env.ctx, state.RunID)
		require.NoError(t, err)
		require.Equal(t, vulnresearch.StatusStopped, st.Status)
		require.Contains(t, st.Error, "time_budget")
	})

	t.Run("sandbox timeout stops", func(t *testing.T) {
		env := newVREnv(t)
		env.sb.fuzzFn = func(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
			return vulnresearch.FuzzRunResult{Executions: 5, TimedOut: true}, nil
		}
		_, err := env.svc.StartAndRun(env.ctx, baseRequest(t))
		require.ErrorIs(t, err, vulnresearch.ErrBudgetExceeded)
		runs, err := env.st.ListAPTVulnRunsByEngagement(env.ctx, "eng-vr")
		require.NoError(t, err)
		require.Len(t, runs, 1)
		require.Equal(t, vulnresearch.StatusStopped, runs[0].Status)
	})

	t.Run("execution budget stops", func(t *testing.T) {
		env := newVREnv(t)
		req := baseRequest(t)
		req.Budget.MaxExecutions = 5
		env.sb.fuzzFn = func(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
			return vulnresearch.FuzzRunResult{Executions: 50}, nil
		}
		_, err := env.svc.StartAndRun(env.ctx, req)
		require.ErrorIs(t, err, vulnresearch.ErrBudgetExceeded)
	})

	t.Run("crash budget stops and never over-ingests", func(t *testing.T) {
		env := newVREnv(t)
		req := baseRequest(t)
		req.Budget.MaxCrashes = 1
		env.sb.fuzzFn = func(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
			return vulnresearch.FuzzRunResult{Executions: 5, Crashes: []vulnresearch.FuzzCrash{
				{Input: []byte("a"), Stack: "AddressSanitizer: heap-buffer-overflow\n#0 foo", FaultType: "heap-buffer-overflow", Reproduces: true},
				{Input: []byte("b"), Stack: "AddressSanitizer: use-after-free\n#0 bar", FaultType: "use-after-free", Reproduces: true},
			}}, nil
		}
		state, err := env.svc.StartAndRun(env.ctx, req)
		require.ErrorIs(t, err, vulnresearch.ErrBudgetExceeded)
		require.Equal(t, vulnresearch.StatusStopped, state.Status)
		require.Len(t, state.Crashes, 1)
	})

	t.Run("cancel then resume without duplicate work", func(t *testing.T) {
		env := newVREnv(t)
		calls := 0
		env.sb.fuzzFn = func(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
			calls++
			if calls == 1 {
				return vulnresearch.FuzzRunResult{}, context.Canceled
			}
			return defaultFuzzResult(), nil
		}
		started, err := env.svc.Start(env.ctx, baseRequest(t))
		require.NoError(t, err)
		_, err = env.svc.Run(env.ctx, started.RunID)
		require.ErrorIs(t, err, context.Canceled)
		mid, err := env.svc.Status(env.ctx, started.RunID)
		require.NoError(t, err)
		require.Equal(t, vulnresearch.StatusRunning, mid.Status)
		require.Equal(t, vulnresearch.PhaseFuzz, mid.Phase)
		require.NotNil(t, mid.Harness)
		harnessID := mid.Harness.ArtifactID

		final, err := env.svc.Run(env.ctx, started.RunID)
		require.NoError(t, err)
		require.Equal(t, vulnresearch.StatusCompleted, final.Status)
		require.Equal(t, 2, calls)
		require.Equal(t, harnessID, final.Harness.ArtifactID, "resume must reuse persisted harness")
		require.Len(t, final.Candidates, 1)
		require.Len(t, env.sb.minReqs, 1, "resume must not duplicate crash minimization")
		events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: started.RunID, Kind: "m12_vulnresearch_resumed", Limit: 10})
		require.NoError(t, err)
		require.Len(t, events, 1)
	})
}

func TestVulnResearchSecretRedactionAndValidation(t *testing.T) {
	secret := "PWNIX-VR-SECRET-SENTINEL"
	env := newVREnv(t)
	red := vault.NewRedactor()
	red.AddSecret(secret)
	env.svc.Redactor = red
	req := baseRequest(t)
	req.Goal = "find bug token=" + secret
	req.SourceFiles[0].Content += "\n// leaked " + secret + "\n"
	env.sb.fuzzFn = func(ctx context.Context, req vulnresearch.FuzzRunRequest) (vulnresearch.FuzzRunResult, error) {
		return vulnresearch.FuzzRunResult{Executions: 10, Crashes: []vulnresearch.FuzzCrash{
			{Input: []byte("trigger"), Stack: "AddressSanitizer: heap-buffer-overflow\n#0 parse_input token=" + secret, FaultType: "heap-buffer-overflow", Reproduces: true},
		}}, nil
	}
	state, err := env.svc.StartAndRun(env.ctx, req)
	require.NoError(t, err)
	require.NotContains(t, state.Goal, secret)
	require.NotContains(t, state.SourceFiles[0].Content, secret)
	require.NotContains(t, state.Crashes[0].RootCause, secret)
	// Check every stored artifact/event for the sentinel.
	for _, id := range []string{state.StateArtifactID, state.FindingsArtifactID, state.Harness.ArtifactID, state.Crashes[0].MinimizedArtifactID, state.Crashes[0].EvidenceArtifactID} {
		data, _, err := env.arts.Read(env.ctx, id, 4<<20)
		require.NoError(t, err)
		require.NotContains(t, string(data), secret, "artifact %s leaked secret", id)
	}
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: state.RunID, Limit: 200})
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secret)
	}

	// Validation failures fail closed.
	bad := baseRequest(t)
	bad.SourceFiles = []vulnresearch.SourceFile{{Path: "../escape.c", Language: "c", Content: "int x;"}}
	_, err = env.svc.Start(env.ctx, bad)
	require.ErrorIs(t, err, vulnresearch.ErrInvalidRequest)
	bad = baseRequest(t)
	bad.Engine = domain.FuzzEngineLibFuzzer
	bad.Language = "python"
	_, err = env.svc.Start(env.ctx, bad)
	require.ErrorIs(t, err, vulnresearch.ErrUnsupportedEngine)
	bad = baseRequest(t)
	bad.Entrypoint = "bad entrypoint; rm -rf /"
	_, err = env.svc.Start(env.ctx, bad)
	require.ErrorIs(t, err, vulnresearch.ErrInvalidRequest)
	bad = baseRequest(t)
	bad.SourceFiles[0].Content = strings.Repeat("A", vulnresearch.MaxSourceFileBytes+1)
	_, err = env.svc.Start(env.ctx, bad)
	require.ErrorIs(t, err, vulnresearch.ErrInvalidRequest)
	bad = baseRequest(t)
	bad.Budget.MaxRounds = 99
	_, err = env.svc.Start(env.ctx, bad)
	require.ErrorIs(t, err, vulnresearch.ErrInvalidRequest)
	_, err = vulnresearch.NewService(env.st, env.arts, nil, nil)
	require.ErrorIs(t, err, vulnresearch.ErrSandboxUnavailable)

	// Harness validation rejects forbidden capabilities and bad engines.
	good, err := vulnresearch.SynthesizeHarness(domain.FuzzEngineGoFuzz, "go", "parse_input")
	require.NoError(t, err)
	require.Equal(t, "go_fuzz", good.Engine)
	good.Files[0].Content = "package x\nimport \"net/http\"\n"
	sum := sha256.Sum256([]byte(good.Files[0].Content))
	good.Files[0].SHA256 = hex.EncodeToString(sum[:])
	require.ErrorIs(t, vulnresearch.ValidateHarness(good), vulnresearch.ErrValidationFailed)
	_, err = vulnresearch.SynthesizeHarness(domain.FuzzEngineAtheris, "python", "parse_input")
	require.NoError(t, err)
	_, err = vulnresearch.SynthesizeHarness(domain.FuzzEngineAtheris, "java", "parse_input")
	require.ErrorIs(t, err, vulnresearch.ErrUnsupportedEngine)
}

func TestVulnResearchNoHostExecutionOrNetworkSource(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		src := string(raw)
		for _, forbidden := range []string{"os/exec", "exec.Command", "syscall.Exec", "os.WriteFile", "net.Dial", "net/http", "os.StartProcess"} {
			require.NotContains(t, src, forbidden, "%s contains forbidden host interaction %s", file, forbidden)
		}
	}
}

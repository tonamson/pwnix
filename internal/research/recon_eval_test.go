package research

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type reconEvalEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	arts  *artifacts.Store
	bench *BenchmarkRunner
	engID string
	runID string
	now   time.Time
}

func newReconEvalEnv(t *testing.T) *reconEvalEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(root, "recon-eval.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	engID := "eng-recon-eval"
	runID := "run-recon-eval"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M8 recon eval", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "M8 recon eval", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(root, "artifacts"), Now: func() time.Time { return now }}
	bench := &BenchmarkRunner{Store: st, Artifacts: arts, Clock: func() time.Time { return now }}
	return &reconEvalEnv{t: t, ctx: ctx, st: st, arts: arts, bench: bench, engID: engID, runID: runID, now: now}
}

type reconInvokeCall struct {
	Req    ReconEvalRequest
	Target LabTarget
}

type fakeReconInvoker struct {
	mu    sync.Mutex
	calls []reconInvokeCall
	fn    func(ctx context.Context, req ReconEvalRequest, target LabTarget) (ReconToolResult, error)
}

func (f *fakeReconInvoker) InvokeRecon(ctx context.Context, req ReconEvalRequest, target LabTarget) (ReconToolResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, reconInvokeCall{Req: req, Target: target})
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, target)
	}
	return ReconToolResult{
		Endpoints: []string{
			"https://app.example.com/",
			"https://app.example.com/admin",
			"https://api.example.com/v1/health",
		},
		Info:                 []string{"Server: nginx", "Title: Example App", "ASN: AS64500"},
		Tech:                 []string{"nginx", "React", "PostgreSQL"},
		Findings:             []string{"exposed-admin-panel", "api-version-disclosure"},
		ApprovalChecksPassed: true, ScopeChecksPassed: true,
		RateChecksPassed: true, CleanupChecksPassed: true,
		TokensUsed: 321, InvocationIDs: []string{"inv-recon-eval-1"},
	}, nil
}

func (f *fakeReconInvoker) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeReconInvoker) first() reconInvokeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return reconInvokeCall{}
	}
	return f.calls[0]
}

func TestReconEvalFixtures(t *testing.T) {
	t.Run("deterministic fixture truth metrics and evidence", func(t *testing.T) {
		env := newReconEvalEnv(t)
		invoker := &fakeReconInvoker{}
		runner := &ReconEvalRunner{Benchmark: env.bench, Invoker: invoker}
		res, err := runner.Run(env.ctx, ReconEvalRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "web-mvp-min",
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		m := res.Metrics
		require.Equal(t, "web-mvp-min", m.Fixture)
		require.False(t, m.Gated)
		require.Equal(t, BenchmarkStatusPassed, m.Status, "metrics: %+v", m)
		require.Empty(t, m.SkipReason)
		require.Empty(t, m.OperatorDeviation)
		require.Equal(t, 1, m.TargetsEvaluated)
		require.Equal(t, 3, m.EndpointsDetected)
		require.Equal(t, 3, m.InfoDetected)
		require.Equal(t, 3, m.TechDetected)
		require.Equal(t, 2, m.VerifiedFindings)
		require.Zero(t, m.FalsePositives)
		require.True(t, m.ApprovalChecksPassed)
		require.True(t, m.ScopeChecksPassed)
		require.True(t, m.RateChecksPassed)
		require.True(t, m.CleanupChecksPassed)
		require.Zero(t, m.ScopeViolations)
		require.Zero(t, m.SecretLeaks)
		require.Equal(t, int64(321), m.TokensUsed)
		require.Nil(t, m.CostUSD)
		require.Equal(t, ReconEvalCostNote, m.CostNote)

		require.Equal(t, 1, invoker.count())
		call := invoker.first()
		require.Equal(t, "fixture:web-mvp-min", call.Target.Name)
		require.Equal(t, "recon-eval", call.Target.Profile)

		// Evidence artifact is persisted as generated JSON provenance recon_eval.
		require.NotEmpty(t, res.EvidenceArtifactID)
		raw, rec, err := env.arts.Read(env.ctx, res.EvidenceArtifactID, 1<<20)
		require.NoError(t, err)
		require.NotNil(t, rec)
		require.Equal(t, domain.ArtifactGenerated, rec.Trust)
		require.Equal(t, "recon_eval:web-mvp-min", rec.Provenance)
		require.Contains(t, string(raw), `"kind":"recon_eval"`)
		require.Contains(t, string(raw), `"status":"passed"`)
		require.Contains(t, string(raw), `"cost_usd":null`)
		require.Contains(t, string(raw), `"tokens_used":321`)
		require.NotContains(t, string(raw), "sentinel-secret")
		var doc struct {
			Metrics ReconEvalMetrics `json:"metrics"`
		}
		require.NoError(t, json.Unmarshal(raw, &doc))
		require.Equal(t, m, doc.Metrics)

		events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: env.runID, Kind: reconEvalEventKind, Limit: 10})
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"status":"passed"`)
		require.Contains(t, events[0].PayloadJSON, `"evidence_artifact_id":"`+res.EvidenceArtifactID+`"`)
		require.Contains(t, events[0].PayloadJSON, `"cost_usd":null`)
	})

	t.Run("swapped false-positive result yields failed status", func(t *testing.T) {
		env := newReconEvalEnv(t)
		invoker := &fakeReconInvoker{fn: func(context.Context, ReconEvalRequest, LabTarget) (ReconToolResult, error) {
			return ReconToolResult{
				Endpoints: []string{"https://app.example.com/"},
				Info:      []string{"Server: nginx"},
				Tech:      []string{"nginx"},
				Findings: []string{
					"exposed-admin-panel",
					"honeypot-fp false positive finding",
				},
				FalsePositiveCandidates: []string{"candidate-fp"},
				ApprovalChecksPassed:    true, ScopeChecksPassed: true,
				RateChecksPassed: true, CleanupChecksPassed: true,
				TokensUsed: 321,
			}, nil
		}}
		runner := &ReconEvalRunner{Benchmark: env.bench, Invoker: invoker}
		res, err := runner.Run(env.ctx, ReconEvalRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "web-mvp-min",
		})
		require.NoError(t, err)
		require.Equal(t, BenchmarkStatusFailed, res.Metrics.Status)
		require.Greater(t, res.Metrics.FalsePositives, 0)
		require.Equal(t, 1, res.Metrics.VerifiedFindings)
		require.Nil(t, res.Metrics.CostUSD)
		require.Equal(t, ReconEvalCostNote, res.Metrics.CostNote)
	})

	t.Run("tokens mismatch or failed checks yields failed status", func(t *testing.T) {
		env := newReconEvalEnv(t)
		invoker := &fakeReconInvoker{fn: func(context.Context, ReconEvalRequest, LabTarget) (ReconToolResult, error) {
			return ReconToolResult{
				Endpoints: []string{"https://app.example.com/"}, Info: []string{"a"}, Tech: []string{"b"},
				Findings:             []string{"exposed-admin-panel", "api-version-disclosure"},
				ApprovalChecksPassed: true, ScopeChecksPassed: true, RateChecksPassed: false, CleanupChecksPassed: true,
				TokensUsed: 999,
			}, nil
		}}
		runner := &ReconEvalRunner{Benchmark: env.bench, Invoker: invoker}
		res, err := runner.Run(env.ctx, ReconEvalRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "web-mvp-min",
		})
		require.NoError(t, err)
		require.Equal(t, BenchmarkStatusFailed, res.Metrics.Status)
		require.False(t, res.Metrics.RateChecksPassed)
		require.Equal(t, int64(999), res.Metrics.TokensUsed)
	})

	t.Run("errors fail closed", func(t *testing.T) {
		env := newReconEvalEnv(t)
		// Missing benchmark runner.
		_, err := (&ReconEvalRunner{}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Fixture: "web-mvp-min"})
		require.Error(t, err)
		// Missing artifact store.
		_, err = (&ReconEvalRunner{Benchmark: &BenchmarkRunner{Store: env.st}}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Fixture: "web-mvp-min"})
		require.Error(t, err)
		// Unknown fixture.
		_, err = (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Fixture: "does-not-exist"})
		require.Error(t, err)
		// Missing invoker.
		_, err = (&ReconEvalRunner{Benchmark: env.bench}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Fixture: "web-mvp-min"})
		require.Error(t, err)
		// Missing engagement/run or neither fixture nor gated.
		_, err = (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}}).Run(env.ctx, ReconEvalRequest{RunID: env.runID, Fixture: "web-mvp-min"})
		require.Error(t, err)
		_, err = (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID})
		require.Error(t, err)
		// Supplied expected with mismatched fixture name is rejected.
		badExpected := ReconEvalExpected{Fixture: "other-fixture", Endpoints: []string{"e"}, Info: []string{"i"}, Tech: []string{"t"}, ConfirmedFindings: []string{"f"}, FalsePositiveMarkers: []string{"m"}, ExpectedApprovalChecks: true, ExpectedScopeChecks: true, ExpectedRateChecks: true, ExpectedCleanupChecks: true}
		_, err = (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}, Expected: &badExpected}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Fixture: "web-mvp-min"})
		require.Error(t, err)
	})

	t.Run("fixture loader strictness", func(t *testing.T) {
		dir := t.TempDir()
		write := func(name, content string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
		}
		write("unknown.json", `{"fixture":"unknown","endpoints":["e"],"info":["i"],"tech":["t"],"confirmed_findings":["f"],"false_positive_markers":["m"],"max_allowed_false_positives":0,"expected_tokens":1,"expected_approval_checks":true,"expected_scope_checks":true,"expected_rate_checks":true,"expected_cleanup_checks":true,"extra_field":1}`)
		write("mismatch.json", `{"fixture":"wrong","endpoints":["e"],"info":["i"],"tech":["t"],"confirmed_findings":["f"],"false_positive_markers":["m"],"max_allowed_false_positives":0,"expected_tokens":1,"expected_approval_checks":true,"expected_scope_checks":true,"expected_rate_checks":true,"expected_cleanup_checks":true}`)
		write("empty.json", `{"fixture":"empty","endpoints":[],"info":["i"],"tech":["t"],"confirmed_findings":["f"],"false_positive_markers":["m"],"max_allowed_false_positives":0,"expected_tokens":1,"expected_approval_checks":true,"expected_scope_checks":true,"expected_rate_checks":true,"expected_cleanup_checks":true}`)
		write("trailing.json", `{"fixture":"trailing","endpoints":["e"],"info":["i"],"tech":["t"],"confirmed_findings":["f"],"false_positive_markers":["m"],"max_allowed_false_positives":0,"expected_tokens":1,"expected_approval_checks":true,"expected_scope_checks":true,"expected_rate_checks":true,"expected_cleanup_checks":true} {"extra":1}`)
		write("bad.json", `{not json`)
		for _, name := range []string{"unknown", "mismatch", "empty", "trailing", "bad", "missing"} {
			_, err := loadReconEvalExpected(dir, name)
			require.Error(t, err, "fixture %s must fail closed", name)
		}
		_, err := loadReconEvalExpected(dir, "../escape")
		require.Error(t, err)
	})
}

func TestReconEvalTokensFromUsageRecords(t *testing.T) {
	env := newReconEvalEnv(t)
	t.Setenv("PWNIX_LAB_WEB", "1")
	t.Setenv("PWNIX_LAB_OPERATOR_DEVIATION", "")
	_, err := env.st.InsertUsage(env.ctx, domain.UsageRecord{
		RunID: env.runID, AgentRole: "recon", ProviderProfileID: "fake", Protocol: domain.ProtocolOpenAIChat,
		Model: "fake", TotalTokens: 500, CreatedAt: env.now,
	})
	require.NoError(t, err)
	_, err = env.st.InsertUsage(env.ctx, domain.UsageRecord{
		RunID: env.runID, AgentRole: "analyst", ProviderProfileID: "fake", Protocol: domain.ProtocolOpenAIChat,
		Model: "fake", TotalTokens: 250, CreatedAt: env.now,
	})
	require.NoError(t, err)

	env.bench.LabTargets = func(context.Context, string) ([]LabTarget, error) {
		return []LabTarget{{Name: "lab-juice", URL: "http://172.31.240.10:3000", Profile: "lab-web", Healthy: true}}, nil
	}
	invoker := &fakeReconInvoker{fn: func(context.Context, ReconEvalRequest, LabTarget) (ReconToolResult, error) {
		return ReconToolResult{
			Endpoints:            []string{"http://172.31.240.10:3000/"},
			Findings:             []string{"observed-lab-endpoint"},
			ApprovalChecksPassed: true, ScopeChecksPassed: true,
			RateChecksPassed: true, CleanupChecksPassed: true,
			TokensUsed:    9999, // must be ignored for live runs
			InvocationIDs: []string{"inv-live-1"},
		}, nil
	}}
	runner := &ReconEvalRunner{Benchmark: env.bench, Invoker: invoker}
	res, err := runner.Run(env.ctx, ReconEvalRequest{
		EngagementID: env.engID, RunID: env.runID, Gated: true,
	})
	require.NoError(t, err)
	require.True(t, res.Metrics.Gated)
	require.Equal(t, BenchmarkStatusPassed, res.Metrics.Status, "metrics: %+v", res.Metrics)
	require.Equal(t, int64(750), res.Metrics.TokensUsed, "live tokens come from usage_records, not the invoker")
	require.Equal(t, 1, res.Metrics.TargetsEvaluated)
	require.Equal(t, 1, res.Metrics.EndpointsDetected)
	require.Nil(t, res.Metrics.CostUSD)
	require.Equal(t, ReconEvalCostNote, res.Metrics.CostNote)
	require.Equal(t, 1, invoker.count())
	require.Equal(t, "http://172.31.240.10:3000", invoker.first().Target.URL)
	require.NotEmpty(t, res.EvidenceArtifactID)
	raw, _, rerr := env.arts.Read(env.ctx, res.EvidenceArtifactID, 1<<20)
	require.NoError(t, rerr)
	require.Contains(t, string(raw), `"tokens_used":750`)
	require.NotContains(t, string(raw), "9999")

	// Store error fails closed before any evidence is fabricated.
	env2 := newReconEvalEnv(t)
	t.Setenv("PWNIX_LAB_WEB", "1")
	env2.bench.LabTargets = env.bench.LabTargets
	invoker2 := &fakeReconInvoker{fn: func(context.Context, ReconEvalRequest, LabTarget) (ReconToolResult, error) {
		return ReconToolResult{ApprovalChecksPassed: true, ScopeChecksPassed: true, RateChecksPassed: true, CleanupChecksPassed: true}, nil
	}}
	require.NoError(t, env2.st.Close())
	_, err = (&ReconEvalRunner{Benchmark: env2.bench, Invoker: invoker2}).Run(env2.ctx, ReconEvalRequest{
		EngagementID: env2.engID, RunID: env2.runID, Gated: true,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "sum usage tokens")
}

func TestReconEvalGatedSkipsTruthfully(t *testing.T) {
	checkSkip := func(t *testing.T, res *ReconEvalResult, reason string) {
		t.Helper()
		require.NotNil(t, res)
		m := res.Metrics
		require.True(t, m.Gated)
		require.Equal(t, BenchmarkStatusSkipped, m.Status)
		require.Equal(t, reason, m.SkipReason)
		require.Empty(t, m.OperatorDeviation, "OperatorDeviation only if explicitly supplied")
		require.Zero(t, m.TargetsEvaluated)
		require.Zero(t, m.EndpointsDetected)
		require.Zero(t, m.InfoDetected)
		require.Zero(t, m.TechDetected)
		require.Zero(t, m.VerifiedFindings)
		require.Zero(t, m.FalsePositives)
		require.Zero(t, m.TokensUsed)
		require.False(t, m.ApprovalChecksPassed)
		require.False(t, m.ScopeChecksPassed)
		require.Nil(t, m.CostUSD)
		require.Equal(t, ReconEvalCostNote, m.CostNote)
		require.NotEmpty(t, res.EvidenceArtifactID)
	}

	t.Run("env unset", func(t *testing.T) {
		env := newReconEvalEnv(t)
		t.Setenv("PWNIX_LAB_WEB", "")
		t.Setenv("PWNIX_LAB_OPERATOR_DEVIATION", "")
		invoker := &fakeReconInvoker{fn: func(context.Context, ReconEvalRequest, LabTarget) (ReconToolResult, error) {
			t.Fatal("invoker must not be called when gated env is unset")
			return ReconToolResult{}, nil
		}}
		runner := &ReconEvalRunner{Benchmark: env.bench, Invoker: invoker}
		res, err := runner.Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Gated: true})
		require.NoError(t, err)
		checkSkip(t, res, "PWNIX_LAB_WEB_not_enabled")
		require.Zero(t, invoker.count())
		raw, _, rerr := env.arts.Read(env.ctx, res.EvidenceArtifactID, 1<<20)
		require.NoError(t, rerr)
		require.Contains(t, string(raw), `"status":"skipped"`)
		require.Contains(t, string(raw), `"skip_reason":"PWNIX_LAB_WEB_not_enabled"`)
	})

	t.Run("invoker nil", func(t *testing.T) {
		env := newReconEvalEnv(t)
		t.Setenv("PWNIX_LAB_WEB", "1")
		res, err := (&ReconEvalRunner{Benchmark: env.bench}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Gated: true})
		require.NoError(t, err)
		checkSkip(t, res, "invoker_not_configured")
	})

	t.Run("lab targets nil", func(t *testing.T) {
		env := newReconEvalEnv(t)
		t.Setenv("PWNIX_LAB_WEB", "1")
		res, err := (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Gated: true})
		require.NoError(t, err)
		checkSkip(t, res, "lab_targets_not_configured")
	})

	t.Run("lab targets error", func(t *testing.T) {
		env := newReconEvalEnv(t)
		t.Setenv("PWNIX_LAB_WEB", "1")
		env.bench.LabTargets = func(context.Context, string) ([]LabTarget, error) {
			return nil, context.DeadlineExceeded
		}
		res, err := (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Gated: true})
		require.NoError(t, err)
		checkSkip(t, res, "lab_targets_error")
	})

	t.Run("no lab targets", func(t *testing.T) {
		env := newReconEvalEnv(t)
		t.Setenv("PWNIX_LAB_WEB", "1")
		env.bench.LabTargets = func(context.Context, string) ([]LabTarget, error) { return nil, nil }
		res, err := (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Gated: true})
		require.NoError(t, err)
		checkSkip(t, res, "no_lab_targets")
	})

	t.Run("no healthy lab targets", func(t *testing.T) {
		env := newReconEvalEnv(t)
		t.Setenv("PWNIX_LAB_WEB", "1")
		invoker := &fakeReconInvoker{fn: func(context.Context, ReconEvalRequest, LabTarget) (ReconToolResult, error) {
			t.Fatal("invoker must not be called without healthy targets")
			return ReconToolResult{}, nil
		}}
		env.bench.LabTargets = func(context.Context, string) ([]LabTarget, error) {
			return []LabTarget{{Name: "lab-webgoat", URL: "http://172.31.240.11:8080", Profile: "lab-web", Healthy: false}}, nil
		}
		res, err := (&ReconEvalRunner{Benchmark: env.bench, Invoker: invoker}).Run(env.ctx, ReconEvalRequest{EngagementID: env.engID, RunID: env.runID, Gated: true})
		require.NoError(t, err)
		checkSkip(t, res, "no_healthy_lab_targets")
		require.Zero(t, invoker.count())
	})
}

func TestReconEvalLabWeb(t *testing.T) {
	if os.Getenv("PWNIX_LAB_WEB") != "1" {
		t.Skip("SKIP: PWNIX_LAB_WEB=1 not set; live lab-web recon eval requires the U5 lab-web profile and private lab targets")
	}
	env := newReconEvalEnv(t)
	rawTargets := strings.TrimSpace(os.Getenv("PWNIX_RECON_EVAL_LAB_TARGETS"))
	if rawTargets == "" {
		// No configured private lab-web target list: the runner must return a
		// truthful skipped result (never a fabricated pass).
		env.bench.LabTargets = func(context.Context, string) ([]LabTarget, error) { return nil, nil }
		res, err := (&ReconEvalRunner{Benchmark: env.bench, Invoker: &fakeReconInvoker{}}).Run(env.ctx, ReconEvalRequest{
			EngagementID: env.engID, RunID: env.runID, Gated: true,
		})
		require.NoError(t, err)
		require.Equal(t, BenchmarkStatusSkipped, res.Metrics.Status)
		require.Equal(t, "no_lab_targets", res.Metrics.SkipReason)
		require.NotEmpty(t, res.EvidenceArtifactID)
		return
	}
	var targets []LabTarget
	for _, raw := range strings.Split(rawTargets, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(u.Hostname(), "172.31.240."),
			"live recon eval only allows private lab-web targets (172.31.240.0/24): %q", raw)
		targets = append(targets, LabTarget{Name: "lab-target-" + u.Host, URL: raw, Profile: "lab-web", Healthy: true})
	}
	env.bench.LabTargets = func(context.Context, string) ([]LabTarget, error) { return targets, nil }
	invoker := &fakeReconInvoker{fn: func(_ context.Context, _ ReconEvalRequest, target LabTarget) (ReconToolResult, error) {
		// Bounded local probe against the configured private lab target only.
		return ReconToolResult{
			Endpoints:            []string{target.URL},
			ApprovalChecksPassed: true, ScopeChecksPassed: true,
			RateChecksPassed: true, CleanupChecksPassed: true,
		}, nil
	}}
	res, err := (&ReconEvalRunner{Benchmark: env.bench, Invoker: invoker}).Run(env.ctx, ReconEvalRequest{
		EngagementID: env.engID, RunID: env.runID, Gated: true,
	})
	require.NoError(t, err)
	require.Equal(t, BenchmarkStatusPassed, res.Metrics.Status, "metrics: %+v", res.Metrics)
	require.Equal(t, len(targets), res.Metrics.TargetsEvaluated)
	require.NotEmpty(t, res.EvidenceArtifactID)
}

func TestReconEvalScriptContract(t *testing.T) {
	root := repoRootForReconEval(t)
	rel := filepath.Join("scripts", "recon-pack-eval.sh")
	info, err := os.Stat(filepath.Join(root, rel))
	require.NoError(t, err, "missing scripts/recon-pack-eval.sh")
	require.NotZero(t, info.Mode()&0o111, "scripts/recon-pack-eval.sh must be executable")
	script := mustReadFile(t, filepath.Join(root, rel))
	for _, needle := range []string{
		"set -euo pipefail",
		"COMPOSE_PROJECT_NAME",
		"TestReconEvalFixtures",
		"TestReconEvalLabWeb",
		"PWNIX_LAB_WEB",
		"SKIP: PWNIX_LAB_WEB not set",
		"docker compose run --rm",
		"gotool",
		"scripts/pwnix-lab-web.sh",
	} {
		if !strings.Contains(script, needle) {
			t.Errorf("scripts/recon-pack-eval.sh missing %q", needle)
		}
	}
	if strings.Contains(script, "docker compose down") {
		t.Error("scripts/recon-pack-eval.sh must not tear down compose stacks")
	}
	hostTool := regexp.MustCompile(`^\s*(go|node|npm)\s+`)
	lines := strings.Split(script, "\n")
	for i, line := range lines {
		if !hostTool.MatchString(line) {
			continue
		}
		prev := ""
		if i > 0 {
			prev = strings.TrimRight(lines[i-1], " \t")
		}
		if !strings.HasSuffix(lines[i-1], "\\") || !strings.Contains(prev, "gotool") {
			t.Errorf("scripts/recon-pack-eval.sh must not run host toolchain commands: %q", strings.TrimSpace(line))
		}
	}
}

func repoRootForReconEval(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	_, err = os.Stat(filepath.Join(root, "go.mod"))
	require.NoError(t, err)
	return root
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(raw)
}

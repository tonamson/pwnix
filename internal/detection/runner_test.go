package detection_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/detection"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

type fakeAtomics struct {
	outcomes map[string]detection.AtomicOutcome
}

func (f *fakeAtomics) ExecuteTechnique(_ context.Context, req detection.AtomicRequest) (detection.AtomicOutcome, error) {
	if o, ok := f.outcomes[req.TechniqueID]; ok {
		return o, nil
	}
	return detection.AtomicOutcome{Executed: true}, nil
}

type fakeKB struct{ rules map[string][]detection.Rule }

func (f *fakeKB) RulesForTechnique(_ context.Context, techID string) ([]detection.Rule, error) {
	return f.rules[techID], nil
}

type fakeServiceLogs struct{ data map[string][]byte }

func (f *fakeServiceLogs) Logs(_ context.Context, _, source string) ([]byte, error) {
	return f.data[source], nil
}

func newCoverageEnv(t *testing.T) (*detection.Runner, *store.Store, *approval.Service, string, string, time.Time) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cov.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "banner")
	}))
	t.Cleanup(srv.Close)
	u := strings.TrimPrefix(srv.URL, "http://")
	host, portStr, err := net.SplitHostPort(u)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	probe := domain.AssignedTargetEndpoint{
		Ref: "ep-1", Host: host, Port: port, Protocol: "http",
		FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
	}
	_ = sha256.Sum256
	_ = hex.EncodeToString

	engID, runID := "eng-cov", "run-cov"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 coverage", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "coverage", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: engID, Type: domain.ScopeIP, Value: host,
		Ports: strconv.Itoa(port), CreatedAt: now,
	}))
	raw, _ := json.Marshal([]domain.AssignedTarget{{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints: []domain.AssignedTargetEndpoint{probe},
	}})
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), UpdatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	approvals := &approval.Service{Store: st, Now: func() time.Time { return now }}
	caps := &policy.CapTracker{Store: st, Now: func() time.Time { return now }}
	targets := &assignedtarget.Resolver{Store: st, Now: func() time.Time { return now }}

	telemetry := `{"channel":"process","event_id":"1","timestamp":"2026-12-26T10:00:00Z","fields":{"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell -enc abc"},"raw":""}` + "\n"
	collector := &detection.Collector{
		Store: st, Artifacts: arts, Targets: targets,
		Services: &fakeServiceLogs{data: map[string][]byte{"syslog": []byte(telemetry)}},
		Now:      func() time.Time { return now },
	}
	ruleYaml := []byte("title: PowerShell execution\nid: 11111111-0000-0000-0000-000000000001\nlevel: high\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image|contains: 'powershell.exe'\n  condition: selection\ntags:\n  - attack.t1059.001\n")
	rule, err := detection.ParseSigma(ruleYaml)
	require.NoError(t, err)
	missYaml := []byte("title: LSA dump\nid: 22222222-0000-0000-0000-000000000002\nlevel: high\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image|contains: 'lsass-unused'\n  condition: selection\ntags:\n  - attack.t1003.006\n")
	missRule, err := detection.ParseSigma(missYaml)
	require.NoError(t, err)
	runner := &detection.Runner{
		Store: st, Artifacts: arts, Targets: targets,
		Atomics: &fakeAtomics{outcomes: map[string]detection.AtomicOutcome{
			"T1059.001": {Executed: true}, "T1003.006": {Executed: true},
			"T1218": {Executed: false, SkipReason: "atomic unavailable"},
		}},
		Collector: collector,
		KB:        &fakeKB{rules: map[string][]detection.Rule{"T1059.001": {rule}, "T1003.006": {missRule}}},
		Approvals: approvals, Caps: caps, Now: func() time.Time { return now },
	}
	return runner, st, approvals, engID, runID, now
}

func TestCoverageRunner(t *testing.T) {
	runner, st, approvals, engID, runID, _ := newCoverageEnv(t)
	req := detection.RunRequest{
		EngagementID: engID, RunID: runID, TargetID: "tgt-1",
		TechniqueIDs: []string{"T1059.001", "T1003.006", "T1218"},
		Sources:      []string{"syslog"},
	}
	_, err := runner.Run(context.Background(), req)
	var step *detection.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEmpty(t, step.ApprovalID)
	_, err = approvals.Decide(context.Background(), step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	res, err := runner.Run(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, 3, res.Report.Summary.TotalTechniques)
	require.Equal(t, 1, res.Report.Summary.Detected)
	require.Equal(t, 1, res.Report.Summary.Missed)
	require.Equal(t, 1, res.Report.Summary.NotExecuted)
	require.Equal(t, 1, res.Metrics.Detected)
	require.Equal(t, 1, res.Metrics.Missed)
	require.InDelta(t, 0.5, res.Metrics.DetectionRate, 0.0001)
	require.NotEmpty(t, res.ReportArtifactID)
	require.NotEmpty(t, res.NavigatorArtifactID)
	nav, rec, err := runner.Artifacts.Read(context.Background(), res.NavigatorArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactGenerated, rec.Trust)
	var navObj map[string]any
	require.NoError(t, json.Unmarshal(nav, &navObj))
	require.Contains(t, navObj, "techniques")

	events, err := st.ListEvents(context.Background(), &runID, 0, 100)
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		if ev.Kind == "coverage_validation_completed" {
			found = true
			require.Contains(t, ev.PayloadJSON, `"detected":1`)
			require.NotContains(t, ev.PayloadJSON, "powershell")
		}
	}
	require.True(t, found)

	// Replay rejected.
	_, err = runner.Run(context.Background(), req)
	require.Error(t, err)

	// Missing atomic/telemetry marks not_executed, no fake detection.
	req2 := detection.RunRequest{
		EngagementID: engID, RunID: runID, TargetID: "tgt-1",
		TechniqueIDs: []string{"T1218"}, Sources: []string{"syslog"},
	}
	_, err = runner.Run(context.Background(), req2)
	require.ErrorAs(t, err, &step)
	_, err = approvals.Decide(context.Background(), step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req2.ApprovalID, req2.ApprovalHash = step.ApprovalID, step.ApprovalHash
	res2, err := runner.Run(context.Background(), req2)
	require.NoError(t, err)
	require.Equal(t, 1, res2.Report.Summary.NotExecuted)
	require.Equal(t, 0, res2.Report.Summary.Detected)
}

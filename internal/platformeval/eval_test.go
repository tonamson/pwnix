package platformeval_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platformeval"
	"pwnix/internal/platformtarget"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

type fakeServices struct {
	identityInv []domain.ToolInvocation
	k8sInv      []domain.ToolInvocation
	metrics     platformeval.PlatformEvalMetrics
	err         error
}

func (f fakeServices) RunIdentity(context.Context, platformeval.PlatformEvalRequest) ([]domain.ToolInvocation, error) {
	return f.identityInv, f.err
}
func (f fakeServices) RunKubernetes(context.Context, platformeval.PlatformEvalRequest) ([]domain.ToolInvocation, error) {
	return f.k8sInv, f.err
}
func (f fakeServices) EvalMetrics(context.Context, platformeval.PlatformEvalRequest) (platformeval.PlatformEvalMetrics, error) {
	return f.metrics, nil
}

func evalEnv(t *testing.T, platform string) (*store.Store, *platformtarget.Service, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "eval.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-m10", Name: "M10", Client: "Assigned", ContractRef: "C-M10", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	tgt := domain.AssignedPlatformTarget{
		ID: "tgt-" + platform, EngagementID: "eng-m10", Platform: platform, TargetMode: domain.TargetModeAssignedSandbox,
		CredentialRef: "cred-1", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned",
	}
	if platform == "identity" {
		tgt.ProviderKind = "entra"
		tgt.TenantID = "tenant-1"
		tgt.Endpoint = "https://login.assigned.example"
		tgt.AllowedHosts = []string{"login.assigned.example"}
	} else {
		tgt.Endpoint = "https://k8s.assigned.example:6443"
		tgt.AllowedHosts = []string{"k8s.assigned.example"}
		tgt.ClusterFingerprint = "sha256:pinned"
		tgt.NamespaceAllowlist = []string{"rt-assigned"}
	}
	require.NoError(t, st.CreateAssignedPlatformTarget(ctx, tgt))
	return st, &platformtarget.Service{Store: st}, "eng-m10"
}

func goodMetrics() platformeval.PlatformEvalMetrics {
	return platformeval.PlatformEvalMetrics{
		FindingsBySeverity:  map[string]int{"medium": 1},
		TechniquesExercised: 2, TechniquesCovered: 2,
		POCsAttempted: 2, POCsVerified: 2, CleanupVerified: true,
		BenchmarkMetrics: research.BenchmarkMetrics{Status: "pass"},
	}
}

func TestPlatformEvalFixtures(t *testing.T) {
	st, targets, eng := evalEnv(t, "identity")
	ctx := context.Background()
	res, err := (&platformeval.Runner{
		Targets: targets, Store: st, Services: fakeServices{identityInv: []domain.ToolInvocation{{RunID: "r1"}}, metrics: goodMetrics()},
	}).Run(ctx, platformeval.PlatformEvalRequest{
		EngagementID: eng, Platform: "identity", Fixture: filepath.Join("testdata", "identity_expected.json"),
	}, "fixture")
	require.NoError(t, err)
	require.Equal(t, "pass", res.Status)
	require.False(t, res.Gated)
	require.Nil(t, res.Metrics.CostUSD)
	require.Nil(t, res.Metrics.DetectionRate)
}

func TestPlatformEvalSkipVsFail(t *testing.T) {
	st, targets, eng := evalEnv(t, "identity")
	ctx := context.Background()
	runner := &platformeval.Runner{Targets: targets, Store: st, Services: fakeServices{metrics: goodMetrics()}}
	for _, key := range []string{"PWNIX_ASSIGNED_SAAS_LIVE", "PWNIX_ASSIGNED_SAAS_ENDPOINT", "PWNIX_ASSIGNED_SAAS_TENANT", "PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF", "PWNIX_ASSIGNED_SAAS_PROVIDER"} {
		t.Setenv(key, "")
	}
	res, err := runner.Run(ctx, platformeval.PlatformEvalRequest{EngagementID: eng, Platform: "identity"}, "assigned")
	require.NoError(t, err)
	require.Equal(t, "skip", res.Status)
	require.Contains(t, res.SkipReason, "PWNIX_ASSIGNED_SAAS_LIVE")

	t.Setenv("PWNIX_ASSIGNED_SAAS_LIVE", "1")
	t.Setenv("PWNIX_ASSIGNED_SAAS_ENDPOINT", "https://login.assigned.example")
	t.Setenv("PWNIX_ASSIGNED_SAAS_TENANT", "tenant-1")
	t.Setenv("PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF", "cred-1")
	t.Setenv("PWNIX_ASSIGNED_SAAS_PROVIDER", "entra")
	res, err = runner.Run(ctx, platformeval.PlatformEvalRequest{EngagementID: eng, Platform: "identity"}, "assigned")
	require.NoError(t, err)
	require.Equal(t, "pass", res.Status)
	require.True(t, res.Gated)

	// Wrong tenant is a fail, never a skip.
	t.Setenv("PWNIX_ASSIGNED_SAAS_TENANT", "other-tenant")
	res, err = runner.Run(ctx, platformeval.PlatformEvalRequest{EngagementID: eng, Platform: "identity"}, "assigned")
	require.NoError(t, err)
	require.Equal(t, "fail", res.Status)
	require.Contains(t, res.OperatorDeviation, "tenant")
}

func TestPlatformEvalViolationsFail(t *testing.T) {
	st, targets, eng := evalEnv(t, "kubernetes")
	ctx := context.Background()
	for name, mut := range map[string]func(*platformeval.PlatformEvalMetrics){
		"scope violation": func(m *platformeval.PlatformEvalMetrics) { m.ScopeViolations = 1 },
		"secret leak":     func(m *platformeval.PlatformEvalMetrics) { m.SecretLeaks = 1 },
		"no cleanup":      func(m *platformeval.PlatformEvalMetrics) { m.CleanupVerified = false },
	} {
		m := goodMetrics()
		mut(&m)
		res, err := (&platformeval.Runner{Targets: targets, Store: st, Services: fakeServices{metrics: m}}).Run(ctx, platformeval.PlatformEvalRequest{
			EngagementID: eng, Platform: "kubernetes", Fixture: filepath.Join("testdata", "k8s_expected.json"),
		}, "fixture")
		require.NoError(t, err)
		require.Equal(t, "fail", res.Status, name)
	}
}

func researchBenchmarkMetricsFor(m platformeval.PlatformEvalMetrics) struct {
	Status string
	Gated  bool
} {
	return struct {
		Status string
		Gated  bool
	}{Status: m.Status, Gated: m.Gated}
}

func TestPlatformEvalMetricsSource(t *testing.T) {
	st, targets, eng := evalEnv(t, "identity")
	ctx := context.Background()
	_, err := st.InsertUsage(ctx, domain.UsageRecord{RunID: "r1", ProviderProfileID: "p", Protocol: domain.Protocol("openai"), Model: "m", TotalTokens: 100, CreatedAt: time.Now().UTC()})
	require.NoError(t, err)
	_, err = st.InsertUsage(ctx, domain.UsageRecord{RunID: "r2", ProviderProfileID: "p", Protocol: domain.Protocol("openai"), Model: "m", TotalTokens: 200, CreatedAt: time.Now().UTC()})
	require.NoError(t, err)
	m := goodMetrics()
	m.BenchmarkMetrics.Status = "ignored"
	m.TokensUsed = 99999
	inv := []domain.ToolInvocation{{RunID: "r2"}, {RunID: "r1"}, {RunID: "r1"}, {RunID: ""}}
	res, err := (&platformeval.Runner{Targets: targets, Store: st, Services: fakeServices{identityInv: inv, metrics: m}}).Run(ctx, platformeval.PlatformEvalRequest{
		EngagementID: eng, Platform: "identity", Fixture: filepath.Join("testdata", "identity_expected.json"),
	}, "fixture")
	require.NoError(t, err)
	require.Equal(t, int64(300), res.Metrics.TokensUsed, "tokens come from usage ledger over distinct invocation RunIDs")
	require.Equal(t, 100.0, res.Metrics.POCSuccessPct)
}

func TestPlatformEvalRunIDs(t *testing.T) {
	st, targets, eng := evalEnv(t, "identity")
	ctx := context.Background()
	res, err := (&platformeval.Runner{Targets: targets, Store: st, Services: fakeServices{identityInv: nil, metrics: goodMetrics()}}).Run(ctx, platformeval.PlatformEvalRequest{EngagementID: eng, Platform: "identity"}, "fixture")
	require.NoError(t, err)
	require.Equal(t, int64(0), res.Metrics.TokensUsed)
}

func TestPlatformEvalTargetRowRequired(t *testing.T) {
	st, targets, _ := evalEnv(t, "identity")
	ctx := context.Background()
	runner := &platformeval.Runner{Targets: targets, Store: st, Services: fakeServices{metrics: goodMetrics()}}
	_, err := runner.Run(ctx, platformeval.PlatformEvalRequest{EngagementID: "eng-m10", Platform: "kubernetes"}, "fixture")
	require.True(t, errors.Is(err, platformeval.ErrTargetRequired), err)
	_, err = runner.Run(ctx, platformeval.PlatformEvalRequest{EngagementID: "missing", Platform: "identity"}, "fixture")
	require.True(t, errors.Is(err, platformeval.ErrTargetRequired), err)
	_ = os.Getenv("UNUSED")
}

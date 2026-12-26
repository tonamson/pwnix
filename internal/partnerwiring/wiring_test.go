package partnerwiring

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/anon"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impact"
	"pwnix/internal/oast"
	"pwnix/internal/partner"
	"pwnix/internal/research"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
)

type stubResolver struct{}

func (stubResolver) LookupIP(context.Context, string) ([]net.IP, error) {
	return []net.IP{net.ParseIP("93.184.216.34")}, nil
}

type stubTorProvider struct{}

func (stubTorProvider) BuildSpec(context.Context, string) (sandbox.TorSpec, error) {
	return sandbox.TorSpec{Enabled: true}, nil
}
func (stubTorProvider) EnsureTor(context.Context, string, sandbox.TorSpec) (sandbox.TorEndpoint, error) {
	return sandbox.TorEndpoint{SOCKSAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353"}, nil
}
func (stubTorProvider) Retry(ctx context.Context, _ string, op func(context.Context) error) error {
	return op(ctx)
}
func (stubTorProvider) Rotate(context.Context, string) (domain.TorProfile, error) {
	return domain.TorProfile{}, nil
}

type stubJump struct{}

func (stubJump) EnsureJumpSession(context.Context, partner.JumpSessionRequest) (string, error) {
	return "sess", nil
}
func (stubJump) ExecInSession(context.Context, string, []string) ([]byte, int, error) {
	return nil, 0, nil
}

type stubProofClient struct{}

func (stubProofClient) CircuitStatus(context.Context) ([]tor.Circuit, error) { return nil, nil }

type stubPlatform struct{}

func (stubPlatform) Has(string) bool { return true }

type stubPlatformTargets struct{}

func (stubPlatformTargets) RequireActive(context.Context, string, string) (*domain.AssignedPlatformTarget, error) {
	return &domain.AssignedPlatformTarget{}, nil
}

type stubImpact struct{}

func (stubImpact) Execute(context.Context, impact.Request) (impact.Result, error) {
	return impact.Result{}, nil
}

type stubAssigned struct{}

func (stubAssigned) Merge(context.Context, string, string) (domain.AssignedTarget, error) {
	return domain.AssignedTarget{}, nil
}
func (stubAssigned) Remove(context.Context, string, string) error { return nil }

type stubLeaks struct{}

func (stubLeaks) Run(context.Context, partner.LeakRequest) (partner.LeakReport, error) {
	return partner.LeakReport{Status: "passed"}, nil
}

type stubU5Ingest struct{}

func (stubU5Ingest) IngestArchive(context.Context, research.IngestArchiveRequest) (*domain.SourceAsset, error) {
	return &domain.SourceAsset{ID: "asset"}, nil
}

type stubSessionCollector struct{}

func (stubSessionCollector) CollectViaSession(context.Context, partner.SessionCollectRequest, domain.RawCaptureSink) (string, error) {
	return "art", nil
}

type stubSourceSession struct{}

func (stubSourceSession) List(context.Context, string, string) ([]partner.SourceEntry, error) {
	return nil, nil
}
func (stubSourceSession) ReadChunk(context.Context, string, string, int64, int64) (partner.SourceRead, error) {
	return partner.SourceRead{}, nil
}

type stubSourceSessions struct{}

func (stubSourceSessions) GetSession(context.Context, string) (*domain.Session, error) {
	return &domain.Session{Status: domain.SessionStatusRunning}, nil
}

type stubNetwork struct{}

func (stubNetwork) EnsureEngagementNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-eng-anon", ProxyURL: "http://rtguard:8080"}, nil
}

type stubGuards struct{}

func (stubGuards) PushAnonymity(context.Context, string, rtguard.AnonymityProfile, bool) error {
	return nil
}

type stubTorHealth struct{}

func (stubTorHealth) TestTor(context.Context) (partner.TorHealthStatus, error) {
	return partner.TorHealthStatus{Ready: true, BootstrapPercent: 100}, nil
}

func validDeps(t *testing.T) Deps {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x33}, 32))
	require.NoError(t, err)
	matcher, err := scope.Compile([]domain.ScopeRule{{ID: "r", EngagementID: "e", Type: domain.ScopeDomain, Value: "example.test"}})
	require.NoError(t, err)
	policy := oast.AnonymousPolicy{Mode: oast.OASTDisabled}
	return Deps{
		Store: st, Vault: &vault.Service{Store: st, Sealer: sealer}, Approvals: &approval.Service{Store: st},
		Artifacts: &artifacts.Store{Records: st, Dir: t.TempDir()}, Sealer: sealer,
		Tor: &tor.ProfileService{Store: st, Sealer: sealer}, TorSettings: &tor.SettingsService{Store: st, Sealer: sealer},
		TorHealth: stubTorHealth{}, TorProvider: stubTorProvider{}, Jump: stubJump{},
		Resolver: stubResolver{}, Matcher: matcher, ProofClient: stubProofClient{},
		Evidence: &evidence.Registry{}, Platform: stubPlatform{}, PlatformTargets: stubPlatformTargets{},
		Impact: stubImpact{}, AssignedTargets: stubAssigned{}, Leaks: stubLeaks{}, U5Ingest: stubU5Ingest{},
		SessionCollector: stubSessionCollector{}, SourceSession: stubSourceSession{}, SourceSessions: stubSourceSessions{},
		SourceCaps:   &partner.SourceCaps{ChunkBytes: 1 << 20, MaxTotalBytes: 8 << 20, MaxFiles: 100, MaxPathBytes: 4096},
		UploadTmpDir: t.TempDir(), U5MaxArchiveBytes: 64 << 20, Network: stubNetwork{}, GuardProfiles: stubGuards{},
		TorEndpoint: func() (sandbox.TorEndpoint, bool) { return sandbox.TorEndpoint{}, true },
		ProxySecret: func(string) string { return "secret" }, OAST: &oast.Service{}, OASTPolicy: &policy,
		Exempt: anon.NewExemptionRegistry(), BaseRedactor: func(s string) string { return s },
		Now: func() time.Time { return time.Unix(0, 0).UTC() },
	}
}

func TestBuildServicesWiring(t *testing.T) {
	deps := validDeps(t)
	services, err := BuildServices(deps)
	require.NoError(t, err)
	require.NotNil(t, services.Partner)
	require.NotNil(t, services.Operations)
	require.NotNil(t, services.Collection)
	require.NotNil(t, services.Flags)
	require.NotNil(t, services.Source)
	require.NotNil(t, services.ImpactProof)
	require.NotNil(t, services.Proof)
	require.NotNil(t, services.Scorecard)
	require.NotNil(t, services.Reports)
	require.NotNil(t, services.Retention)
	require.NotNil(t, services.Notifications)
	require.NotNil(t, services.Egress)
	require.NotNil(t, services.Exemptor)
	require.NotNil(t, services.PartnerSections)
	require.Same(t, services.Partner, services.Operations.Partner)
	require.Same(t, services.Flags, services.PartnerSections.Flags)
	require.NotNil(t, services.PartnerSections.Now)
	require.NotNil(t, services.Source.Whitebox)
	tools := services.Tools()
	require.Same(t, services.Source, tools.Source)
	require.Same(t, services.Proof, tools.Proof)
	require.Same(t, services.Reports, tools.Reports)
	require.NoError(t, services.LoadExemptions(context.Background()))

	// Missing dependencies fail closed with the field name.
	deps.Store = nil
	_, err = BuildServices(deps)
	require.ErrorIs(t, err, ErrMissingDependency)
	require.Contains(t, err.Error(), "Store")
	deps = validDeps(t)
	deps.UploadTmpDir = ""
	_, err = BuildServices(deps)
	require.ErrorIs(t, err, ErrMissingDependency)
	require.Contains(t, err.Error(), "UploadTmpDir")
}

func TestAdaptersFailClosed(t *testing.T) {
	_, err := TorResolver{}.LookupIP(context.Background(), "example.test")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	require.Error(t, GuardAdminPusher{}.PushAnonymity(context.Background(), "e", rtguard.AnonymityProfile{}, true))
	_, err = TorHealthTester{}.TestTor(context.Background())
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	_, err = (&TorManagerProvider{}).BuildSpec(context.Background(), "e")
	require.Error(t, err)
	_ = http.MethodGet
	_ = oast.OASTDisabled
}

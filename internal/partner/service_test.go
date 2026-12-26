package partner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/oast"
	"pwnix/internal/platformtarget"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
)

type partnerEnv struct {
	t            *testing.T
	ctx          context.Context
	st           *store.Store
	sealer       *secrets.Sealer
	now          time.Time
	engID        string
	artifactID   string
	svc          *Service
	torSvc       *tor.ProfileService
	oastSvc      *oast.Service
	lastTargetID string
}

func newPartnerEnv(t *testing.T) *partnerEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "partner.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC)
	engID := "eng-partner"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "Partner engagement", Client: "Partner", ContractRef: "C-1", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentProduction,
		CreatedAt: now, UpdatedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	art, err := arts.Put(ctx, "", "authorization", domain.ArtifactTrusted, "text/markdown", []byte("# authorization\n"))
	require.NoError(t, err)
	torSvc := &tor.ProfileService{Store: st, Sealer: sealer, Now: func() time.Time { return now }}
	settingsSvc := &tor.SettingsService{Store: st, Sealer: sealer, Now: func() time.Time { return now }}
	oastSvc := oast.NewService(st, sealer)
	oastSvc.Now = func() time.Time { return now }
	svc := &Service{
		Store: st, Vault: &vault.Service{Store: st, Sealer: sealer}, Sealer: sealer,
		Tor: torSvc, TorSettings: settingsSvc, OAST: oastSvc, Now: func() time.Time { return now },
	}
	return &partnerEnv{t: t, ctx: ctx, st: st, sealer: sealer, now: now, engID: engID, artifactID: art.ID, svc: svc, torSvc: torSvc, oastSvc: oastSvc}
}

func validConfigure(e *partnerEnv) ConfigureRequest {
	return ConfigureRequest{
		EngagementID: e.engID, PartnerName: "Acme Partner", TargetKind: domain.TargetKindWeb,
		AuthorizationRecordArtifactID: e.artifactID, PartnerContact: "soc@example.test",
		BlueTeamTelemetry: domain.BlueTeamTelemetryOnRequest, EgressMode: domain.PartnerEgressTorOnly,
	}
}

func TestPartnerConfigure(t *testing.T) {
	e := newPartnerEnv(t)
	row, err := e.svc.Configure(e.ctx, validConfigure(e))
	require.NoError(t, err)
	require.Equal(t, e.engID, row.EngagementID)
	require.Len(t, row.FlagFingerprintSalt, 32)
	stored, err := e.st.GetPartnerEngagement(e.ctx, e.engID)
	require.NoError(t, err)
	require.Equal(t, "Acme Partner", stored.PartnerName)
	require.Len(t, stored.FlagFingerprintSalt, 32)

	profile, err := e.st.GetTorProfile(e.ctx, e.engID)
	require.NoError(t, err)
	require.True(t, profile.Enabled)
	require.NotEmpty(t, profile.SocksPasswordEncrypted)
	creds, err := e.torSvc.Resolve(e.ctx, e.engID)
	require.NoError(t, err)
	require.NotEmpty(t, creds.Password)
	require.NotEqual(t, []byte(creds.Password), profile.SocksPasswordEncrypted)
	require.Equal(t, 1, profile.CircuitGeneration)

	// Repeated Configure is stable (same salt and sealed Tor credentials).
	row2, err := e.svc.Configure(e.ctx, validConfigure(e))
	require.NoError(t, err)
	require.Equal(t, row.FlagFingerprintSalt, row2.FlagFingerprintSalt)
	profile2, err := e.st.GetTorProfile(e.ctx, e.engID)
	require.NoError(t, err)
	require.Equal(t, profile.SocksUsername, profile2.SocksUsername)
	require.Equal(t, profile.SocksPasswordEncrypted, profile2.SocksPasswordEncrypted)

	// Missing artifact.
	req := validConfigure(e)
	req.AuthorizationRecordArtifactID = "missing"
	_, err = e.svc.Configure(e.ctx, req)
	require.Error(t, err)
	// Jump half-set.
	req = validConfigure(e)
	req.JumpHostEndpoint = "jump.example.test:22"
	_, err = e.svc.Configure(e.ctx, req)
	require.Error(t, err)
	// Caps out of bounds.
	req = validConfigure(e)
	req.RetentionDays = 999
	_, err = e.svc.Configure(e.ctx, req)
	require.Error(t, err)

	// Lab environment rejected.
	labID := "eng-lab"
	require.NoError(t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: labID, Name: "Lab", Status: domain.EngagementActive,
		ValidFrom: e.now.Add(-time.Hour), ValidTo: e.now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
	labReq := validConfigure(e)
	labReq.EngagementID = labID
	_, err = e.svc.Configure(e.ctx, labReq)
	require.ErrorIs(t, err, ErrLabProfileNotSupported)

	// Lab profile policy rejected.
	polID := "eng-labpolicy"
	require.NoError(t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: polID, Name: "Policy", Status: domain.EngagementActive,
		ValidFrom: e.now.Add(-time.Hour), ValidTo: e.now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentProduction,
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
	require.NoError(t, e.st.UpsertEngagementPolicy(e.ctx, domain.EngagementPolicy{
		EngagementID: polID, ApprovalMode: domain.ApprovalModeRiskBased,
		LabProfiles: []string{"lab-cloud"}, UpdatedAt: e.now,
	}))
	polReq := validConfigure(e)
	polReq.EngagementID = polID
	_, err = e.svc.Configure(e.ctx, polReq)
	require.ErrorIs(t, err, ErrLabProfileNotSupported)

	// Inactive/expired authorization window rejected.
	expiredID := "eng-expired"
	require.NoError(t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: expiredID, Name: "Expired", Status: domain.EngagementActive,
		ValidFrom: e.now.Add(-48 * time.Hour), ValidTo: e.now.Add(-time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentProduction,
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
	expReq := validConfigure(e)
	expReq.EngagementID = expiredID
	_, err = e.svc.Configure(e.ctx, expReq)
	require.Error(t, err)

	// Jump credential cross-engagement rejected; matching jump_host role accepted.
	ownerCred, err := (&vault.Service{Store: e.st, Sealer: e.sealer}).AddCredential(e.ctx, vault.AddCredentialInput{
		EngagementID: polID, Kind: domain.CredentialSSHKey, Principal: "jump", Secret: []byte("key"),
		MetadataJSON: `{"role":"jump_host"}`,
	})
	require.NoError(t, err)
	jumpReq := validConfigure(e)
	jumpReq.JumpHostEndpoint = "jump.example.test:22"
	jumpReq.JumpHostCredentialRef = ownerCred.ID
	jumpReq.EgressMode = domain.PartnerEgressTorOrJump
	_, err = e.svc.Configure(e.ctx, jumpReq)
	require.Error(t, err)
	okCred, err := (&vault.Service{Store: e.st, Sealer: e.sealer}).AddCredential(e.ctx, vault.AddCredentialInput{
		EngagementID: e.engID, Kind: domain.CredentialSSHKey, Principal: "jump", Secret: []byte("key"),
		MetadataJSON: `{"role":"jump_host"}`,
	})
	require.NoError(t, err)
	jumpReq.JumpHostCredentialRef = okCred.ID
	_, err = e.svc.Configure(e.ctx, jumpReq)
	require.NoError(t, err)

	// Tor failure -> ErrTorProfileRequired and no partner row.
	failID := "eng-torfail"
	require.NoError(t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: failID, Name: "Tor fail", Status: domain.EngagementActive,
		ValidFrom: e.now.Add(-time.Hour), ValidTo: e.now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentProduction,
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
	failSvc := *e.svc
	failSvc.Tor = &tor.ProfileService{Store: e.st, Sealer: nil}
	failReq := validConfigure(e)
	failReq.EngagementID = failID
	_, err = failSvc.Configure(e.ctx, failReq)
	require.ErrorIs(t, err, tor.ErrTorProfileRequired)
	_, gerr := e.st.GetPartnerEngagement(e.ctx, failID)
	require.ErrorIs(t, gerr, store.ErrNotFound)
}

func TestPartnerTargetScope(t *testing.T) {
	e := newPartnerEnv(t)
	_, err := e.svc.Configure(e.ctx, validConfigure(e))
	require.NoError(t, err)
	// Scope: example.test on 443 plus an exclude rule.
	for _, r := range []domain.ScopeRule{
		{ID: "rule-allow", EngagementID: e.engID, Type: domain.ScopeDomain, Value: "example.test", Ports: "443", CreatedAt: e.now},
		{ID: "rule-exclude", EngagementID: e.engID, Type: domain.ScopeExclude, Value: "blocked.example.test", CreatedAt: e.now},
	} {
		require.NoError(t, e.st.AddScopeRule(e.ctx, r))
	}
	// Allowed host/port.
	tgt, err := e.svc.AddTarget(e.ctx, TargetRequest{
		EngagementID: e.engID, Label: "web", Kind: "host", Endpoint: "app.example.test", Port: 443,
		FingerprintKind: "protocol_banner_sha256", ExpectedFingerprint: strings.Repeat("a", 64),
	})
	require.NoError(t, err)
	require.Equal(t, "rule-allow", tgt.ScopeRuleID)
	require.Equal(t, strings.Repeat("a", 64), tgt.ExpectedFingerprint)
	require.Equal(t, "tcp", tgt.Protocol)

	// Out of scope.
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "bad", Kind: "host", Endpoint: "evil.test", Port: 443})
	require.ErrorIs(t, err, ErrOutOfScope)
	// Mismatched port.
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "badport", Kind: "host", Endpoint: "app.example.test", Port: 8443})
	require.ErrorIs(t, err, ErrOutOfScope)
	// Excluded host.
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "blocked", Kind: "host", Endpoint: "blocked.example.test", Port: 443})
	require.ErrorIs(t, err, ErrOutOfScope)
	// UDP rejected.
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "udp", Kind: "host", Endpoint: "app.example.test", Port: 443, Protocol: "udp"})
	require.ErrorIs(t, err, ErrTorUnsupportedProtocol)
	// Fingerprint invalid / half-set.
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "fp1", Kind: "host", Endpoint: "app.example.test", Port: 443, FingerprintKind: "protocol_banner_sha256"})
	require.Error(t, err)
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "fp2", Kind: "host", Endpoint: "app.example.test", Port: 443, ExpectedFingerprint: strings.Repeat("a", 64)})
	require.Error(t, err)
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "fp3", Kind: "host", Endpoint: "app.example.test", Port: 443, FingerprintKind: "protocol_banner_sha256", ExpectedFingerprint: strings.Repeat("A", 64)})
	require.Error(t, err)

	// Optional engagement credential persisted.
	cred, err := (&vault.Service{Store: e.st, Sealer: e.sealer}).AddCredential(e.ctx, vault.AddCredentialInput{
		EngagementID: e.engID, Kind: domain.CredentialPassword, Principal: "svc", Secret: []byte("pw"),
	})
	require.NoError(t, err)
	withCred, err := e.svc.AddTarget(e.ctx, TargetRequest{
		EngagementID: e.engID, Label: "web-cred", Kind: "host", Endpoint: "app.example.test", Port: 443, CredentialRef: cred.ID,
	})
	require.NoError(t, err)
	require.Equal(t, cred.ID, withCred.CredentialRef)

	// k8s and saas require matching M10 assigned platform targets.
	platformSvc := &platformtarget.Service{Store: e.st, Now: func() time.Time { return e.now }}
	e.svc.PlatformTargets = platformSvc
	k8sTarget := domain.AssignedPlatformTarget{
		ID: "k8s-1", EngagementID: e.engID, Platform: "kubernetes", TargetMode: domain.TargetModeAssignedSandbox,
		ProviderKind: "kubeconfig", Endpoint: "k8s.example.test", CredentialRef: cred.ID,
		Status: "active", AssignedBy: "operator", AuthorizationNote: "approved",
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(t, e.st.CreateAssignedPlatformTarget(e.ctx, k8sTarget))
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "k8s-missing", Kind: "k8s_cluster", Endpoint: "k8s.example.test", CredentialRef: cred.ID})
	require.Error(t, err)
	_, err = e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "k8s-mismatch", Kind: "k8s_cluster", Endpoint: "other.example.test", PlatformTargetID: "k8s-1", CredentialRef: cred.ID})
	require.Error(t, err)
	k8sAdded, err := e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "k8s-ok", Kind: "k8s_cluster", Endpoint: "k8s.example.test", PlatformTargetID: "k8s-1", CredentialRef: cred.ID})
	require.NoError(t, err)
	require.Equal(t, "k8s-1", k8sAdded.PlatformTargetID)

	saasTarget := domain.AssignedPlatformTarget{
		ID: "saas-1", EngagementID: e.engID, Platform: "identity", TargetMode: domain.TargetModeAssignedSandbox,
		ProviderKind: "oidc", TenantID: "tenant.example.test", Endpoint: "identity.example.test", CredentialRef: cred.ID,
		Status: "active", AssignedBy: "operator", AuthorizationNote: "approved",
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(t, e.st.CreateAssignedPlatformTarget(e.ctx, saasTarget))
	saasAdded, err := e.svc.AddTarget(e.ctx, TargetRequest{EngagementID: e.engID, Label: "saas-ok", Kind: "saas_tenant", Endpoint: "identity.example.test", PlatformTargetID: "saas-1", CredentialRef: cred.ID})
	require.NoError(t, err)
	require.Equal(t, "saas-1", saasAdded.PlatformTargetID)
	require.Equal(t, "k8s-1", k8sAdded.PlatformTargetID)

	// Delete target.
	require.NoError(t, e.svc.DeleteTarget(e.ctx, e.engID, tgt.ID))
	_, err = e.st.GetPartnerTarget(e.ctx, tgt.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
}

type roundTripFuncT func(*http.Request) (*http.Response, error)

func (f roundTripFuncT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fakeTorHealth struct {
	status TorHealthStatus
	err    error
	called bool
}

func (f *fakeTorHealth) TestTor(context.Context) (TorHealthStatus, error) {
	f.called = true
	return f.status, f.err
}

func seedPartnerOASTConfig(t *testing.T, st *store.Store, sealer *secrets.Sealer, serverURL string) {
	t.Helper()
	sealed, err := sealer.Seal([]byte("test-token-123456"))
	require.NoError(t, err)
	raw, err := json.Marshal(oast.Config{Enabled: true, ServerURL: serverURL, TokenEncrypted: base64.StdEncoding.EncodeToString(sealed)})
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(context.Background(), oast.ConfigKey, string(raw), time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC)))
}

func validTorUpdate(mode string) domain.TorSettingsUpdate {
	return domain.TorSettingsUpdate{
		Enabled: true, SocksPort: 9050, DNSPort: 5353, ControlPort: 9051,
		ControlEnabled: true, Bridges: "obfs4 192.0.2.1:443 cert=abc",
		BootstrapTimeoutSeconds: 120, MaxRetryAttempts: 5, RetryBaseMS: 2000, RetryMaxMS: 60000,
		RotationStrategy: "socks_credentials", RequestTimeoutSeconds: 60, OASTMode: mode, UpdatedBy: "operator",
	}
}

func TestPartnerAnonymitySettingsAndOASTPolicy(t *testing.T) {
	e := newPartnerEnv(t)
	onionURL := "https://" + strings.Repeat("a", 56) + ".onion"
	seedPartnerOASTConfig(t, e.st, e.sealer, onionURL)
	e.svc.OASTPolicy = oast.AnonymousPolicy{
		Mode:         oast.OASTOnionOnly,
		TorResolver:  func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil },
		TorTransport: roundTripFuncT(func(*http.Request) (*http.Response, error) { return nil, errors.New("not called") }),
	}
	e.oastSvc.AnonymousRequired = true

	// ApplyOASTPolicy fail-closed deps.
	badSvc := *e.svc
	badSvc.OAST = nil
	require.ErrorIs(t, badSvc.ApplyOASTPolicy(e.ctx), ErrOASTRequired)
	badSvc = *e.svc
	badSvc.Sealer = nil
	require.ErrorIs(t, badSvc.ApplyOASTPolicy(e.ctx), ErrSealerRequired)
	badSvc = *e.svc
	badSvc.TorSettings = nil
	require.ErrorIs(t, badSvc.ApplyOASTPolicy(e.ctx), ErrTorSettingsRequired)

	// Update succeeds: bridges sealed, control password generated/sealed, masked out.
	masked, err := e.svc.UpdateAnonymitySettings(e.ctx, validTorUpdate("onion_only"))
	require.NoError(t, err)
	require.True(t, masked.ControlEnabled)
	require.Nil(t, masked.ControlPasswordEncrypted)
	require.Nil(t, masked.BridgesEncrypted)
	row, err := e.st.GetTorSettings(e.ctx)
	require.NoError(t, err)
	require.True(t, row.ControlEnabled)
	require.NotEmpty(t, row.ControlPasswordEncrypted)
	require.NotContains(t, string(row.ControlPasswordEncrypted), "obfs4")
	require.NotEmpty(t, row.BridgesEncrypted)
	require.NotContains(t, string(row.BridgesEncrypted), "obfs4 192.0.2.1")
	plain, err := e.svc.TorSettings.ControlPassword(e.ctx)
	require.NoError(t, err)
	require.Len(t, plain, 64)
	require.NotEqual(t, []byte(plain), row.ControlPasswordEncrypted)

	// Cleartext endpoint rejected before any persist.
	seedPartnerOASTConfig(t, e.st, e.sealer, "http://"+strings.Repeat("a", 56)+".onion")
	before, err := e.st.GetTorSettings(e.ctx)
	require.NoError(t, err)
	_, err = e.svc.UpdateAnonymitySettings(e.ctx, validTorUpdate("onion_only"))
	require.ErrorIs(t, err, oast.ErrOASTCleartext)
	after, err := e.st.GetTorSettings(e.ctx)
	require.NoError(t, err)
	require.Equal(t, before.UpdatedAt, after.UpdatedAt)
	require.Equal(t, before.BridgesEncrypted, after.BridgesEncrypted)

	// Toggle control off clears the sealed password.
	seedPartnerOASTConfig(t, e.st, e.sealer, onionURL)
	off := validTorUpdate("onion_only")
	off.ControlEnabled = false
	masked, err = e.svc.UpdateAnonymitySettings(e.ctx, off)
	require.NoError(t, err)
	require.False(t, masked.ControlEnabled)
	row, err = e.st.GetTorSettings(e.ctx)
	require.NoError(t, err)
	require.False(t, row.ControlEnabled)
	require.Empty(t, row.ControlPasswordEncrypted)

	// Missing service deps fail closed.
	_, err = (&Service{}).UpdateAnonymitySettings(e.ctx, validTorUpdate("disabled"))
	require.ErrorIs(t, err, ErrTorSettingsRequired)
	noOAST := *e.svc
	noOAST.OAST = nil
	_, err = noOAST.UpdateAnonymitySettings(e.ctx, validTorUpdate("disabled"))
	require.ErrorIs(t, err, ErrOASTRequired)
	noSealer := *e.svc
	noSealer.Sealer = nil
	_, err = noSealer.UpdateAnonymitySettings(e.ctx, validTorUpdate("disabled"))
	require.ErrorIs(t, err, ErrSealerRequired)

	// TestTor requires tester; fake returns status.
	_, err = e.svc.TestTor(e.ctx)
	require.ErrorIs(t, err, ErrTorHealthTesterRequired)
	fh := &fakeTorHealth{status: TorHealthStatus{Ready: true, BootstrapPercent: 100}}
	e.svc.TorHealth = fh
	status, err := e.svc.TestTor(e.ctx)
	require.NoError(t, err)
	require.True(t, status.Ready)
	require.Equal(t, 100, status.BootstrapPercent)
	require.False(t, status.CheckedAt.IsZero())
	require.True(t, fh.called)
}

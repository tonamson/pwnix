package assignedtarget_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type resolverEnv struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	engID  string
	now    time.Time
	host   string
	port   int
	url    string
	banner string
}

func newResolverEnv(t *testing.T, scopeHost string, scopePort int) *resolverEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "resolver.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "m9-resolver-banner")
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	host, portStr, err := net.SplitHostPort(u.Host)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	engID := "eng-m9"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 assigned target", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	if scopeHost == "" {
		scopeHost = host
	}
	if scopePort == 0 {
		scopePort = port
	}
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: engID, Type: domain.ScopeIP,
		Value: scopeHost, Ports: strconv.Itoa(scopePort), CreatedAt: now,
	}))
	return &resolverEnv{t: t, ctx: ctx, st: st, engID: engID, now: now, host: host, port: port, url: srv.URL, banner: "m9-resolver-banner"}
}

func (e *resolverEnv) probeEndpoint() domain.AssignedTargetEndpoint {
	e.t.Helper()
	ep := domain.AssignedTargetEndpoint{
		Ref: "ep-1", Host: e.host, Port: e.port, Protocol: "http",
		FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
	}
	observed, err := (&assignedtarget.Resolver{}).ObserveFingerprint(e.ctx, ep)
	require.NoError(e.t, err)
	ep.ExpectedFingerprint = observed.SHA256
	return ep
}

func (e *resolverEnv) seedTarget(expectedFingerprint string, credentialRefs ...string) domain.AssignedTarget {
	e.t.Helper()
	ep := domain.AssignedTargetEndpoint{
		Ref: "ep-1", Host: e.host, Port: e.port, Protocol: "http",
		FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: expectedFingerprint,
	}
	target := domain.AssignedTarget{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints:      []domain.AssignedTargetEndpoint{ep},
		CredentialRefs: credentialRefs,
		Services: []domain.AssignedTargetService{
			{ID: "svc-1", Kind: "http_landing", EndpointRef: "ep-1", LandingPath: "/landing", CapturePath: "/capture"},
		},
	}
	raw, err := json.Marshal([]domain.AssignedTarget{target})
	require.NoError(e.t, err)
	require.NoError(e.t, e.st.UpsertEngagementPolicy(e.ctx, domain.EngagementPolicy{
		EngagementID: e.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), UpdatedAt: e.now,
	}))
	return target
}

func TestM9ResolverResolveScopeEndpointAndService(t *testing.T) {
	env := newResolverEnv(t, "", 0)
	ep := env.probeEndpoint()
	env.seedTarget(ep.ExpectedFingerprint)
	resolver := &assignedtarget.Resolver{Store: env.st, Now: func() time.Time { return env.now }}

	resolved, err := resolver.Resolve(env.ctx, env.engID, "tgt-1")
	require.NoError(t, err)
	require.Equal(t, "tgt-1", resolved.Target.ID)
	require.Equal(t, env.engID, resolved.Engagement.ID)

	// Policy round-trip persists assigned_targets_json without a migration.
	pol, err := env.st.GetEngagementPolicy(env.ctx, env.engID)
	require.NoError(t, err)
	require.Contains(t, pol.AssignedTargetsJSON, "tgt-1")

	// Endpoint pins the observed fingerprint and records IDs + hash only.
	gotEp, err := resolver.Endpoint(env.ctx, resolved, "ep-1")
	require.NoError(t, err)
	require.Equal(t, ep.Ref, gotEp.Ref)
	events, err := env.st.ListEvents(env.ctx, nil, 0, 50)
	require.NoError(t, err)
	var identityEvents []domain.Event
	for _, ev := range events {
		if ev.Kind == "target_identity_verified" {
			identityEvents = append(identityEvents, ev)
		}
	}
	require.Len(t, identityEvents, 1)
	require.Contains(t, identityEvents[0].PayloadJSON, `"fingerprint_sha256":"`+ep.ExpectedFingerprint+`"`)
	require.Contains(t, identityEvents[0].PayloadJSON, `"endpoint_ref":"ep-1"`)
	require.NotContains(t, identityEvents[0].PayloadJSON, env.host, "only IDs and fingerprint hash reach events")

	// Service resolves and pins its endpoint; unknown service/endpoint fail closed.
	svc, svcEp, err := resolver.Service(env.ctx, resolved, "svc-1")
	require.NoError(t, err)
	require.Equal(t, "svc-1", svc.ID)
	require.Equal(t, "ep-1", svcEp.Ref)
	_, _, err = resolver.Service(env.ctx, resolved, "svc-missing")
	require.ErrorIs(t, err, assignedtarget.ErrTargetServiceUnavailable)
	_, err = resolver.Endpoint(env.ctx, resolved, "ep-missing")
	require.ErrorIs(t, err, assignedtarget.ErrTargetNotFound)
	_, err = resolver.Resolve(env.ctx, env.engID, "tgt-missing")
	require.ErrorIs(t, err, assignedtarget.ErrTargetNotFound)
	_, err = resolver.Resolve(env.ctx, "eng-missing", "tgt-1")
	require.ErrorIs(t, err, assignedtarget.ErrTargetNotFound)
}

func TestM9ResolverScopeMismatchIdentityInactive(t *testing.T) {
	t.Run("endpoint out of scope denied at Resolve", func(t *testing.T) {
		env := newResolverEnv(t, "", 0)
		ep := env.probeEndpoint()
		// Replace scope rule with a different port so the endpoint is out of scope.
		require.NoError(t, env.st.DeleteScopeRule(env.ctx, "scope-1"))
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-2", EngagementID: env.engID, Type: domain.ScopeIP,
			Value: env.host, Ports: strconv.Itoa(env.port + 1), CreatedAt: env.now,
		}))
		env.seedTarget(ep.ExpectedFingerprint)
		resolver := &assignedtarget.Resolver{Store: env.st, Now: func() time.Time { return env.now }}
		_, err := resolver.Resolve(env.ctx, env.engID, "tgt-1")
		require.ErrorIs(t, err, assignedtarget.ErrTargetOutOfScope)
	})

	t.Run("fingerprint mismatch denied before returning endpoint", func(t *testing.T) {
		env := newResolverEnv(t, "", 0)
		ep := env.probeEndpoint()
		env.seedTarget(strings.Repeat("b", 64))
		resolver := &assignedtarget.Resolver{Store: env.st, Now: func() time.Time { return env.now }}
		resolved, err := resolver.Resolve(env.ctx, env.engID, "tgt-1")
		require.NoError(t, err)
		_, err = resolver.Endpoint(env.ctx, resolved, "ep-1")
		require.ErrorIs(t, err, assignedtarget.ErrTargetIdentityMismatch)
		require.NotEmpty(t, ep.ExpectedFingerprint)
		events, _ := env.st.ListEvents(env.ctx, nil, 0, 50)
		for _, ev := range events {
			require.NotEqual(t, "target_identity_verified", ev.Kind, "mismatch must not record identity verified")
		}
	})

	t.Run("inactive engagement denied", func(t *testing.T) {
		env := newResolverEnv(t, "", 0)
		ep := env.probeEndpoint()
		env.seedTarget(ep.ExpectedFingerprint)
		eng, err := env.st.GetEngagement(env.ctx, env.engID)
		require.NoError(t, err)
		eng.Status = domain.EngagementArchived
		require.NoError(t, env.st.UpdateEngagement(env.ctx, *eng))
		resolver := &assignedtarget.Resolver{Store: env.st, Now: func() time.Time { return env.now }}
		_, err = resolver.Resolve(env.ctx, env.engID, "tgt-1")
		require.ErrorIs(t, err, assignedtarget.ErrTargetNotFound)
	})

	t.Run("expired engagement denied", func(t *testing.T) {
		env := newResolverEnv(t, "", 0)
		ep := env.probeEndpoint()
		env.seedTarget(ep.ExpectedFingerprint)
		resolver := &assignedtarget.Resolver{Store: env.st, Now: func() time.Time { return env.now.Add(48 * time.Hour) }}
		_, err := resolver.Resolve(env.ctx, env.engID, "tgt-1")
		require.ErrorIs(t, err, assignedtarget.ErrTargetNotFound)
	})
}

func TestM9ResolverCredentialRefs(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	sealer, err := secrets.New(bytes.Repeat([]byte{6}, 32))
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: nil, Sealer: sealer, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}

	t.Run("missing credential ref fails closed", func(t *testing.T) {
		env := newResolverEnv(t, "", 0)
		ep := env.probeEndpoint()
		env.seedTarget(ep.ExpectedFingerprint, "cred-missing")
		vaultWithStore := &vault.Service{Store: env.st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
		resolver := &assignedtarget.Resolver{Store: env.st, Vault: vaultWithStore, Now: func() time.Time { return now }}
		_, err := resolver.Resolve(ctx, env.engID, "tgt-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "credential_ref")
	})

	t.Run("nil vault fails closed when refs present", func(t *testing.T) {
		env := newResolverEnv(t, "", 0)
		ep := env.probeEndpoint()
		env.seedTarget(ep.ExpectedFingerprint, "cred-1")
		resolver := &assignedtarget.Resolver{Store: env.st, Now: func() time.Time { return now }}
		_, err := resolver.Resolve(ctx, env.engID, "tgt-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "vault")
	})

	t.Run("resolvable credential succeeds", func(t *testing.T) {
		env := newResolverEnv(t, "", 0)
		ep := env.probeEndpoint()
		env.seedTarget(ep.ExpectedFingerprint, "cred-1")
		sealed, err := sealer.Seal([]byte("super-secret-m9"))
		require.NoError(t, err)
		require.NoError(t, env.st.CreateCredential(ctx, domain.Credential{
			ID: "cred-1", EngagementID: env.engID, Kind: domain.CredentialPassword,
			SecretEncrypted: sealed, MetadataJSON: "{}", Confidence: 0.5,
			Status: domain.CredentialStatusActive, CreatedAt: now, UpdatedAt: now,
		}))
		vaultWithStore := &vault.Service{Store: env.st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
		resolver := &assignedtarget.Resolver{Store: env.st, Vault: vaultWithStore, Now: func() time.Time { return now }}
		resolved, err := resolver.Resolve(ctx, env.engID, "tgt-1")
		require.NoError(t, err)
		require.Equal(t, "tgt-1", resolved.Target.ID)
	})
	_ = vaultSvc
}

func TestM9ResolverSessionHostMapping(t *testing.T) {
	env := newResolverEnv(t, "", 0)
	ep := env.probeEndpoint()
	env.seedTarget(ep.ExpectedFingerprint)
	resolver := &assignedtarget.Resolver{Store: env.st, Now: func() time.Time { return env.now }}
	resolved, err := resolver.Resolve(env.ctx, env.engID, "tgt-1")
	require.NoError(t, err)

	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "eng-other", Name: "Other", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	mkSession := func(id, engID, metadata string) {
		require.NoError(t, env.st.CreateSession(env.ctx, domain.Session{
			ID: id, EngagementID: engID, Provider: domain.SessionProviderDind,
			Kind: domain.SessionKindShell, Status: domain.SessionStatusRunning,
			ImageRef: "pwnix-sandbox-web:local", CleanupSpecJSON: "{}", MetadataJSON: metadata,
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
	}
	mkSession("sess-host", env.engID, `{"host":"`+env.host+`"}`)
	mkSession("sess-ref", env.engID, `{"endpoint_ref":"ep-1"}`)
	mkSession("sess-net", env.engID, `{"networks":[{"alias":"`+env.host+`"}]}`)
	mkSession("sess-other-host", env.engID, `{"host":"10.99.99.99"}`)
	mkSession("sess-other-eng", "eng-other", `{"host":"`+env.host+`"}`)

	got, err := resolver.SessionHost(env.ctx, resolved, "ep-1", "sess-host")
	require.NoError(t, err)
	require.Equal(t, "ep-1", got.Ref)
	_, err = resolver.SessionHost(env.ctx, resolved, "ep-1", "sess-ref")
	require.NoError(t, err)
	_, err = resolver.SessionHost(env.ctx, resolved, "ep-1", "sess-net")
	require.NoError(t, err)

	_, err = resolver.SessionHost(env.ctx, resolved, "ep-1", "sess-other-host")
	require.ErrorIs(t, err, assignedtarget.ErrTargetServiceUnavailable)
	_, err = resolver.SessionHost(env.ctx, resolved, "ep-1", "sess-other-eng")
	require.ErrorIs(t, err, assignedtarget.ErrTargetOutOfScope)
	_, err = resolver.SessionHost(env.ctx, resolved, "ep-1", "sess-missing")
	require.ErrorIs(t, err, assignedtarget.ErrTargetServiceUnavailable)
	_, err = resolver.SessionHost(env.ctx, resolved, "ep-missing", "sess-host")
	require.ErrorIs(t, err, assignedtarget.ErrTargetNotFound)
}

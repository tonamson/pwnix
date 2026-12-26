package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/oast"
	"pwnix/internal/partner"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type partnerAPIFakeHealth struct{ status partner.TorHealthStatus }

func (f partnerAPIFakeHealth) TestTor(context.Context) (partner.TorHealthStatus, error) {
	return f.status, nil
}

type partnerAPIRoundTrip func(*http.Request) (*http.Response, error)

func (f partnerAPIRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type partnerAPITestEnv struct {
	ts       *httptest.Server
	st       *store.Store
	sealer   *secrets.Sealer
	token    string
	now      time.Time
	engID    string
	artifact string
	partner  *partner.Service
	torSvc   *tor.ProfileService
	oastSvc  *oast.Service
	settings *tor.SettingsService
}

func newPartnerAPITestEnv(t *testing.T) *partnerAPITestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x24}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	now := time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: clock}
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: clock}
	engID := "eng-api-partner"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "API Partner", Client: "Partner", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentProduction,
		CreatedAt: now, UpdatedAt: now,
	}))
	authArt, err := art.Put(ctx, "", "authorization", domain.ArtifactTrusted, "text/markdown", []byte("# authorization\n"))
	require.NoError(t, err)
	torSvc := &tor.ProfileService{Store: st, Sealer: sealer, Now: clock}
	settingsSvc := &tor.SettingsService{Store: st, Sealer: sealer, Now: clock}
	oastSvc := oast.NewService(st, sealer)
	oastSvc.Now = clock
	oastSvc.AnonymousRequired = true
	sealedToken, err := sealer.Seal([]byte("test-token-123456"))
	require.NoError(t, err)
	onionURL := "https://" + strings.Repeat("a", 56) + ".onion"
	raw, err := json.Marshal(oast.Config{Enabled: true, ServerURL: onionURL, TokenEncrypted: base64.StdEncoding.EncodeToString(sealedToken)})
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(ctx, oast.ConfigKey, string(raw), now))
	require.NoError(t, st.UpsertTorSettings(ctx, domain.TorSettings{
		Enabled: true, SocksPort: 9050, DNSPort: 5353, ControlPort: 9051, ControlEnabled: false,
		BootstrapTimeoutSeconds: 120, MaxRetryAttempts: 5, RetryBaseMS: 2000, RetryMaxMS: 60000,
		RotationStrategy: "socks_credentials", RequestTimeoutSeconds: 60, OASTMode: "onion_only", UpdatedAt: now,
	}))
	partnerSvc := &partner.Service{
		Store: st, Vault: vaultSvc, Sealer: sealer, Tor: torSvc, TorSettings: settingsSvc,
		OAST: oastSvc, Now: clock,
		OASTPolicy: oast.AnonymousPolicy{
			Mode:         oast.OASTOnionOnly,
			TorResolver:  func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil },
			TorTransport: partnerAPIRoundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("not called") }),
		},
	}
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Now: clock,
		Vault: vaultSvc, Verify: &verify.Service{Store: st, Now: clock},
		Approvals: &approval.Service{Store: st, Now: clock},
		Caps:      &policy.CapTracker{Store: st, Now: clock},
		OAST:      oastSvc,
		Partner:   PartnerServices{Partner: partnerSvc},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &partnerAPITestEnv{ts: ts, st: st, sealer: sealer, token: token, now: now, engID: engID, artifact: authArt.ID, partner: partnerSvc, torSvc: torSvc, oastSvc: oastSvc, settings: settingsSvc}
}

func TestPartnerAPI(t *testing.T) {
	env := newPartnerAPITestEnv(t)
	base := env.ts.URL + "/api/v1/engagements/" + env.engID + "/partner"

	// Auth required.
	resp, _ := doJSON(t, http.MethodGet, base, "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Strict JSON rejects unknown fields.
	var data []byte
	resp, data = doJSON(t, http.MethodPut, base, env.token, map[string]any{
		"partner_name": "Acme", "target_kind": "web", "authorization_record_artifact_id": env.artifact,
		"unexpected": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, "bad_request", errorCode(t, data))

	// Configure via API enables the Tor profile.
	resp, data = doJSON(t, http.MethodPut, base, env.token, map[string]any{
		"partner_name": "Acme Partner", "target_kind": "web",
		"authorization_record_artifact_id": env.artifact, "partner_contact": "soc@example.test",
		"egress_mode": "tor_only",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	profile, err := env.st.GetTorProfile(context.Background(), env.engID)
	require.NoError(t, err)
	require.True(t, profile.Enabled)
	require.NotEmpty(t, profile.SocksPasswordEncrypted)

	// Bundle masks Tor sealed credentials.
	resp, data = doJSON(t, http.MethodGet, base, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "password_encrypted")
	require.Contains(t, string(data), "Acme Partner")
	obj := decodeObject(t, data)
	require.Contains(t, obj, "targets")
	require.Contains(t, obj, "source_summary")

	// Add scope rule then target roundtrip.
	require.NoError(t, env.st.AddScopeRule(context.Background(), domain.ScopeRule{
		ID: "api-rule", EngagementID: env.engID, Type: domain.ScopeDomain, Value: "example.test", Ports: "443", CreatedAt: env.now,
	}))
	resp, data = doJSON(t, http.MethodPost, base+"/targets", env.token, map[string]any{
		"label": "web", "kind": "host", "endpoint": "app.example.test", "port": 443,
		"fingerprint_kind": "protocol_banner_sha256", "expected_fingerprint": strings.Repeat("b", 64),
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	targetObj := decodeObject(t, data)
	require.Equal(t, "protocol_banner_sha256", targetObj["fingerprint_kind"])
	require.Equal(t, strings.Repeat("b", 64), targetObj["expected_fingerprint"])
	targetID, _ := targetObj["id"].(string)
	require.NotEmpty(t, targetID)

	resp, data = doJSON(t, http.MethodGet, base+"/targets", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), targetID)

	// Missing engagement / target 404.
	resp, _ = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements/missing/partner", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodDelete, base+"/targets/missing", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodDelete, base+"/targets/"+targetID, env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	// Rotate increments circuit generation and never returns secrets.
	before, err := env.st.GetTorProfile(context.Background(), env.engID)
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, base+"/anonymity/rotate", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "password")
	rotated := decodeObject(t, data)
	require.EqualValues(t, before.CircuitGeneration+1, rotated["circuit_generation"])

	// Shared OAST instance: fail-closed before policy, configured after.
	_, err = env.oastSvc.RegisterSession(context.Background(), env.engID)
	require.ErrorIs(t, err, oast.ErrOASTPolicyNotConfigured)
	require.NoError(t, env.partner.ApplyOASTPolicy(context.Background()))
	_, err = env.oastSvc.RegisterSession(context.Background(), env.engID)
	require.NotErrorIs(t, err, oast.ErrOASTPolicyNotConfigured)
	require.NotErrorIs(t, err, oast.ErrOASTDisabled)

	// Anonymity settings GET masked; PUT seals bridges/control password.
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/settings/anonymity", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "encrypted")

	update := map[string]any{
		"enabled": true, "socks_port": 9050, "dns_port": 5353, "control_port": 9051,
		"control_enabled": true, "bridges": "obfs4 192.0.2.55:443 cert=abc",
		"bootstrap_timeout_seconds": 120, "max_retry_attempts": 5, "retry_base_ms": 2000, "retry_max_ms": 60000,
		"rotation_strategy": "socks_credentials", "request_timeout_seconds": 60,
		"oast_mode": "onion_only", "updated_by": "operator",
	}
	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/anonymity", env.token, update)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "obfs4 192.0.2.55")
	obj = decodeObject(t, data)
	require.Equal(t, true, obj["has_bridges"])
	require.Equal(t, true, obj["has_control_password"])
	row, err := env.st.GetTorSettings(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, row.BridgesEncrypted)
	require.NotContains(t, string(row.BridgesEncrypted), "obfs4 192.0.2.55")
	require.NotEmpty(t, row.ControlPasswordEncrypted)

	// Cleartext server URL is rejected before persist.
	raw, err := json.Marshal(oast.Config{Enabled: true, ServerURL: "http://" + strings.Repeat("a", 56) + ".onion"})
	require.NoError(t, err)
	require.NoError(t, env.st.PutSetting(context.Background(), oast.ConfigKey, string(raw), env.now))
	update["oast_mode"] = "onion_only"
	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/anonymity", env.token, update)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Contains(t, string(data), "cleartext")

	// TestTor nil tester fails closed 503; fake tester succeeds.
	resp, _ = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/settings/anonymity/test", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	env.partner.TorHealth = partnerAPIFakeHealth{status: partner.TorHealthStatus{Ready: true, BootstrapPercent: 100}}
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/settings/anonymity/test", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "\"ready\":true")

	// Nil partner carrier fails closed 503.
	noPartner := New(Deps{Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: func() time.Time { return env.now }})
	tsNo := httptest.NewServer(noPartner.Handler())
	defer tsNo.Close()
	resp, _ = doJSON(t, http.MethodGet, tsNo.URL+"/api/v1/settings/anonymity", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, tsNo.URL+"/api/v1/engagements/"+env.engID+"/partner", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

func TestPartnerOperationAndNotificationAPI(t *testing.T) {
	env := newPartnerAPITestEnv(t)
	ops := &partner.OperationService{Store: env.st, Now: func() time.Time { return env.now }}
	notifs := partner.NewPartnerNotificationService(env.st, func() time.Time { return env.now })
	srv := New(Deps{
		Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: func() time.Time { return env.now },
		Partner: PartnerServices{Partner: env.partner, Operations: ops, Notifications: notifs},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	_, err := env.partner.Configure(context.Background(), partner.ConfigureRequest{
		EngagementID: env.engID, PartnerName: "Acme Partner", TargetKind: domain.TargetKindWeb,
		AuthorizationRecordArtifactID: env.artifact, EgressMode: domain.PartnerEgressTorOnly,
	})
	require.NoError(t, err)

	require.NoError(t, env.st.UpsertPartnerOperation(context.Background(), domain.PartnerOperation{
		ID: "op-1", EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Kind: "recon", Plane: "tor", Status: "pending", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreatePartnerNotification(context.Background(), domain.PartnerNotification{
		ID: "notif-1", EngagementID: env.engID, Kind: "incident", Severity: "high",
		Status: "pending", Summary: "finding=f1 event=new_finding", CreatedAt: env.now,
	}))

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/partner/operations/op-1", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "\"plane\":\"tor\"")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+env.engID+"/partner/operations", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "op-1")
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/partner/operations/missing", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Ack requires strict JSON and acks the row.
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/partner/notifications/notif-1/ack", env.token, map[string]any{"unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/partner/notifications/notif-1/ack", env.token, map[string]any{"acknowledged_by": "operator"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	row, err := env.st.GetPartnerNotification(context.Background(), "notif-1")
	require.NoError(t, err)
	require.Equal(t, "acknowledged", row.Status)
	require.Equal(t, "operator", row.AcknowledgedBy)

	// Missing notification returns 404; nil carrier returns 503.
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/partner/notifications/missing/ack", env.token, map[string]any{"by": "operator"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	noCarrier := httptest.NewServer(New(Deps{Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: func() time.Time { return env.now }}).Handler())
	defer noCarrier.Close()
	resp, _ = doJSON(t, http.MethodGet, noCarrier.URL+"/api/v1/partner/operations/op-1", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

func TestPartnerSourceReadAPI(t *testing.T) {
	env := newPartnerAPITestEnv(t)
	require.NoError(t, env.st.CreatePartnerSourceTransfer(context.Background(), domain.SourceTransfer{
		ID: "tr-1", EngagementID: env.engID, OperationID: "op-src", SessionID: "sess-1",
		RootPath: "/src", ManifestSHA256: "sha", TotalBytes: 10, Status: "pending",
		ManifestEvidenceRef: "ev-1", UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreatePartnerSourceFindingForOperation(context.Background(), env.engID, "op-src", domain.SourceFinding{
		ID: "sf-1", Path: "a.txt", Line: 1, Kind: "heuristic", Severity: "high", Title: "finding", Description: "rule",
	}))
	srv := New(Deps{
		Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: func() time.Time { return env.now },
		Partner: PartnerServices{Partner: env.partner, Source: &partner.SourceService{Store: env.st}},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	base := ts.URL + "/api/v1/engagements/" + env.engID + "/partner/source"
	resp, data := doJSON(t, http.MethodGet, base+"?operation_id=op-src", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "tr-1")
	resp, data = doJSON(t, http.MethodGet, base+"/findings?operation_id=op-src", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "sf-1")
	// Strict JSON capture body 400; nil source service fails closed 503.
	resp, _ = doJSON(t, http.MethodPost, base+"/capture", env.token, map[string]any{"unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	noSrc := httptest.NewServer(New(Deps{Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: func() time.Time { return env.now }}).Handler())
	defer noSrc.Close()
	resp, _ = doJSON(t, http.MethodGet, noSrc.URL+"/api/v1/engagements/"+env.engID+"/partner/source?operation_id=op-src", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

func TestPartnerTask10API(t *testing.T) {
	env := newPartnerAPITestEnv(t)
	_, err := env.partner.Configure(context.Background(), partner.ConfigureRequest{
		EngagementID: env.engID, PartnerName: "Acme Partner", TargetKind: domain.TargetKindWeb,
		AuthorizationRecordArtifactID: env.artifact, EgressMode: domain.PartnerEgressTorOnly,
	})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, env.st.UpsertAnonymityProof(ctx, domain.AnonymityProof{
		ID: "proof-1", EngagementID: env.engID, RunID: "run-1", OperationID: "op-1",
		CircuitGeneration: 1, Status: "passed", LeakChecksJSON: "[]", CreatedAt: env.now,
	}))
	arts := &artifacts.Store{Records: env.st, Dir: t.TempDir(), Now: func() time.Time { return env.now }}
	dossierRaw, _ := json.Marshal(partner.ImpactDossier{
		OperationID: "op-1", Actions: []partner.DossierAction{{Action: "impact_simulate"}}, Restored: true,
	})
	dossierArt, err := arts.Put(ctx, "run-1", "dossier", domain.ArtifactGenerated, "application/json", dossierRaw)
	require.NoError(t, err)
	require.NoError(t, env.st.UpsertPartnerOperation(ctx, domain.PartnerOperation{
		ID: "op-1", EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Kind: "impact", Plane: "tor", Status: "running", ImpactDossierArtifactID: dossierArt.ID, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	confirmArt, err := arts.Put(ctx, "run-1", "confirmation", domain.ArtifactTrusted, "application/pdf", []byte("signed"))
	require.NoError(t, err)

	srv := New(Deps{
		Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Artifacts: arts, Now: func() time.Time { return env.now },
		Partner: PartnerServices{
			Partner:     env.partner,
			Proof:       &partner.ProofService{Store: env.st, Artifacts: arts},
			ImpactProof: &partner.ImpactProofService{Store: env.st},
			Scorecard:   &partner.ScorecardService{Store: env.st, Artifacts: arts},
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	base := ts.URL + "/api/v1/partner/operations/op-1"

	resp, data := doJSON(t, http.MethodGet, base+"/anonymity", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "proof-1")

	resp, data = doJSON(t, http.MethodPost, base+"/anonymity/partner-confirmation", env.token, map[string]any{
		"artifact_id": confirmArt.ID, "confirmed_by": "partner-soc",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stored, err := env.st.GetAnonymityProof(ctx, "proof-1")
	require.NoError(t, err)
	require.True(t, stored.PartnerConfirmed)
	require.Equal(t, "partner-soc", stored.PartnerConfirmedBy)
	// Unknown field rejected with strict JSON.
	resp, _ = doJSON(t, http.MethodPost, base+"/anonymity/partner-confirmation", env.token, map[string]any{"artifact_id": confirmArt.ID, "confirmed_by": "x", "extra": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// GET scorecard with empty inputs returns insufficient_data, high impact map from dossier.
	resp, data = doJSON(t, http.MethodGet, base+"/scorecard", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	sc := decodeObject(t, data)
	require.Equal(t, "insufficient_data", sc["status"])
	// POST scorecard computes high-impact detection from persisted dossier.
	resp, data = doJSON(t, http.MethodPost, base+"/scorecard", env.token, map[string]any{
		"inputs": []map[string]any{
			{"action_ref": "impact_simulate", "outcome": "detected", "time_to_detect_seconds": 15, "evidence_artifact_id": "ev-1"},
		},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	sc = decodeObject(t, data)
	require.EqualValues(t, 1, sc["detected"])
	require.EqualValues(t, 1, sc["high_impact_detected"])
	// Caller cannot supply high_impact field.
	resp, _ = doJSON(t, http.MethodPost, base+"/scorecard", env.token, map[string]any{
		"inputs": []map[string]any{{"action_ref": "a", "outcome": "unknown", "high_impact": true}},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	resp, data = doJSON(t, http.MethodGet, base+"/impact", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "impact_simulate")
	// Missing dossier -> 404; nil services -> 503.
	require.NoError(t, env.st.UpsertPartnerOperation(ctx, domain.PartnerOperation{
		ID: "op-empty", EngagementID: env.engID, Kind: "impact", Plane: "tor", Status: "running", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/partner/operations/op-empty/impact", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	noSvc := httptest.NewServer(New(Deps{Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: func() time.Time { return env.now }}).Handler())
	defer noSvc.Close()
	resp, _ = doJSON(t, http.MethodGet, noSvc.URL+"/api/v1/partner/operations/op-1/scorecard", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

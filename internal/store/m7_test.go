package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func m7CreateEngagement(t *testing.T, st *Store, id string) {
	t.Helper()
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "Engagement " + id, Status: domain.EngagementActive,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func TestM7CloudAccountCredentialStoreAndMismatch(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m7CreateEngagement(t, st, "eng-a")
	m7CreateEngagement(t, st, "eng-b")
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

	acct := domain.CloudAccount{
		ID: "acct-1", EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", DisplayName: "Prod Read",
		Regions: []string{"us-east-1", "us-west-2"}, Labels: map[string]string{"env": "lab"},
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCloudAccount(ctx, acct))
	require.ErrorIs(t, st.CreateCloudAccount(ctx, domain.CloudAccount{
		ID: "acct-dup", EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", Enabled: true, CreatedAt: now, UpdatedAt: now,
	}), ErrConflict)
	err := st.CreateCloudAccount(ctx, domain.CloudAccount{
		ID: "acct-bad-provider", EngagementID: "eng-a", Provider: "oracle",
		AccountID: "x", CreatedAt: now, UpdatedAt: now,
	})
	require.Error(t, err)
	err = st.CreateCloudAccount(ctx, domain.CloudAccount{
		ID: "acct-bad-label", EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "other", Labels: map[string]string{"secret_token": "nope"},
		CreatedAt: now, UpdatedAt: now,
	})
	require.Error(t, err)

	got, err := st.GetCloudAccount(ctx, "acct-1")
	require.NoError(t, err)
	require.Equal(t, acct.Regions, got.Regions)
	require.Equal(t, acct.Labels, got.Labels)
	require.True(t, got.Enabled)
	list, err := st.ListCloudAccountsByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Disabled account rejects credential creation.
	disabled := domain.CloudAccount{
		ID: "acct-disabled", EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "999999999999", Enabled: false, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCloudAccount(ctx, disabled))
	baseCred := domain.CloudCredential{
		ID: "cred-bad", EngagementID: "eng-a", CloudAccountID: "acct-disabled",
		Provider: domain.CloudProviderAWS, Label: "bad", CredentialType: "access_key",
		SecretEncrypted: []byte{1, 2, 3}, MetadataJSON: []byte(`{"region":"us-east-1"}`),
		Status: domain.CloudCredentialStatusActive, CreatedAt: now, UpdatedAt: now,
	}
	require.ErrorIs(t, st.CreateCloudCredential(ctx, baseCred), ErrAccountDenied)

	// Provider mismatch.
	wrongProvider := baseCred
	wrongProvider.ID = "cred-wrong-provider"
	wrongProvider.CloudAccountID = "acct-1"
	wrongProvider.Provider = domain.CloudProviderGCP
	require.ErrorIs(t, st.CreateCloudCredential(ctx, wrongProvider), ErrCloudProviderMismatch)

	// Wrong engagement.
	wrongEng := baseCred
	wrongEng.ID = "cred-wrong-eng"
	wrongEng.CloudAccountID = "acct-1"
	wrongEng.EngagementID = "eng-b"
	require.ErrorIs(t, st.CreateCloudCredential(ctx, wrongEng), ErrCloudProviderMismatch)

	// Missing account.
	missing := baseCred
	missing.ID = "cred-missing"
	missing.CloudAccountID = "no-such-account"
	require.ErrorIs(t, st.CreateCloudCredential(ctx, missing), ErrCloudProviderMismatch)

	// Secret-like metadata rejected.
	badMeta := baseCred
	badMeta.ID = "cred-bad-meta"
	badMeta.CloudAccountID = "acct-1"
	badMeta.MetadataJSON = []byte(`{"password":"plaintext"}`)
	require.Error(t, st.CreateCloudCredential(ctx, badMeta))

	// Valid credential; store returns the already-encrypted bytes unchanged and
	// never decrypts them.
	ciphertext := []byte{0xde, 0xad, 0xbe, 0xef, 0x01}
	cred := baseCred
	cred.ID = "cred-1"
	cred.CloudAccountID = "acct-1"
	cred.SecretEncrypted = ciphertext
	cred.MetadataJSON = []byte(`{"region":"us-east-1"}`)
	require.NoError(t, st.CreateCloudCredential(ctx, cred))
	gotCred, err := st.GetCloudCredential(ctx, "cred-1")
	require.NoError(t, err)
	require.Equal(t, ciphertext, gotCred.SecretEncrypted)
	require.Equal(t, domain.CloudCredentialStatusActive, gotCred.Status)
	require.JSONEq(t, `{"region":"us-east-1"}`, string(gotCred.MetadataJSON))
	creds, err := st.ListCloudCredentialsByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, creds, 1)

	// Status updates and revocation.
	require.NoError(t, st.UpdateCloudCredentialStatus(ctx, "cred-1", domain.CloudCredentialStatusRevoked, now.Add(time.Hour)))
	gotCred, err = st.GetCloudCredential(ctx, "cred-1")
	require.NoError(t, err)
	require.Equal(t, domain.CloudCredentialStatusRevoked, gotCred.Status)
	require.False(t, gotCred.RevokedAt.IsZero())
	require.Error(t, st.UpdateCloudCredentialStatus(ctx, "cred-1", "bogus", now))
	require.ErrorIs(t, st.UpdateCloudCredentialStatus(ctx, "missing", domain.CloudCredentialStatusRevoked, now), ErrNotFound)
	require.NoError(t, st.UpdateCloudCredentialStatus(ctx, "cred-1", domain.CloudCredentialStatusActive, now.Add(2*time.Hour)))
	gotCred, err = st.GetCloudCredential(ctx, "cred-1")
	require.NoError(t, err)
	require.Equal(t, domain.CloudCredentialStatusActive, gotCred.Status)
	require.True(t, gotCred.RevokedAt.IsZero())
	require.NoError(t, st.RevokeCloudCredential(ctx, "cred-1", now.Add(3*time.Hour)))
	gotCred, err = st.GetCloudCredential(ctx, "cred-1")
	require.NoError(t, err)
	require.Equal(t, domain.CloudCredentialStatusRevoked, gotCred.Status)
	require.False(t, gotCred.RevokedAt.IsZero())
	require.ErrorIs(t, st.RevokeCloudCredential(ctx, "missing", now), ErrNotFound)

	// Credential uses validate ownership and cascade with credential delete.
	use := domain.CloudCredentialUse{
		ID: "use-1", CredentialID: "cred-1", EngagementID: "eng-a", CloudAccountID: "acct-1",
		RunID: "run-1", ToolInvocationID: "inv-1", Purpose: "prowler", UsedAt: now,
	}
	require.NoError(t, st.CreateCloudCredentialUse(ctx, use))
	badUse := use
	badUse.ID = "use-bad"
	badUse.EngagementID = "eng-b"
	require.Error(t, st.CreateCloudCredentialUse(ctx, badUse))
	badUse = use
	badUse.ID = "use-bad2"
	badUse.CloudAccountID = "acct-disabled"
	require.Error(t, st.CreateCloudCredentialUse(ctx, badUse))
	badUse = use
	badUse.ID = "use-bad3"
	badUse.CredentialID = "missing"
	require.Error(t, st.CreateCloudCredentialUse(ctx, badUse))
	uses, err := st.ListCloudCredentialUses(ctx, "cred-1")
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, "use-1", uses[0].ID)

	require.NoError(t, st.DeleteCloudAccount(ctx, "acct-1"))
	_, err = st.GetCloudAccount(ctx, "acct-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetCloudCredential(ctx, "cred-1")
	require.ErrorIs(t, err, ErrNotFound)
	uses, err = st.ListCloudCredentialUses(ctx, "cred-1")
	require.NoError(t, err)
	require.Empty(t, uses)
	require.ErrorIs(t, st.DeleteCloudAccount(ctx, "acct-1"), ErrNotFound)
}

func TestM7CloudSettingsTTLBoundsAndRate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	got, err := st.GetCloudSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, json.RawMessage(`{}`), got.EndpointAllowlistJSON)
	require.False(t, got.LabCloudEnabled)
	require.False(t, got.AllowInsecureLabEndpoints)
	require.Equal(t, 300, got.CredentialTTLSeconds)
	require.Equal(t, domain.CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}, got.RateLimit)
	require.Equal(t, time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC), got.UpdatedAt)

	ttl, err := st.CloudCredentialTTL(ctx)
	require.NoError(t, err)
	require.Equal(t, 300*time.Second, ttl)

	settings := domain.CloudSettings{
		EndpointAllowlistJSON:     []byte(`{"aws":["amazonaws.com"],"azure":[]}`),
		LabCloudEnabled:           true,
		AllowInsecureLabEndpoints: true,
		CredentialTTLSeconds:      900,
		RateLimit:                 domain.CloudRatePolicy{RequestsPerMinute: 120, Burst: 20, MaxConcurrent: 4},
		UpdatedAt:                 now,
	}
	require.NoError(t, st.UpsertCloudSettings(ctx, settings))
	got, err = st.GetCloudSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, json.RawMessage(settings.EndpointAllowlistJSON), got.EndpointAllowlistJSON)
	require.True(t, got.LabCloudEnabled)
	require.True(t, got.AllowInsecureLabEndpoints)
	require.Equal(t, 900, got.CredentialTTLSeconds)
	require.Equal(t, settings.RateLimit, got.RateLimit)
	require.Equal(t, now, got.UpdatedAt)
	ttl, err = st.CloudCredentialTTL(ctx)
	require.NoError(t, err)
	require.Equal(t, 900*time.Second, ttl)

	// Boundary validation.
	for _, mut := range []func(*domain.CloudSettings){
		func(s *domain.CloudSettings) { s.CredentialTTLSeconds = 29 },
		func(s *domain.CloudSettings) { s.CredentialTTLSeconds = 3601 },
		func(s *domain.CloudSettings) {
			s.RateLimit = domain.CloudRatePolicy{RequestsPerMinute: 0, Burst: 10, MaxConcurrent: 2}
		},
		func(s *domain.CloudSettings) {
			s.RateLimit = domain.CloudRatePolicy{RequestsPerMinute: 601, Burst: 10, MaxConcurrent: 2}
		},
		func(s *domain.CloudSettings) {
			s.RateLimit = domain.CloudRatePolicy{RequestsPerMinute: 60, Burst: 0, MaxConcurrent: 2}
		},
		func(s *domain.CloudSettings) {
			s.RateLimit = domain.CloudRatePolicy{RequestsPerMinute: 60, Burst: 101, MaxConcurrent: 2}
		},
		func(s *domain.CloudSettings) {
			s.RateLimit = domain.CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 17}
		},
		func(s *domain.CloudSettings) { s.EndpointAllowlistJSON = []byte(`{"aws":"not-array"}`) },
		func(s *domain.CloudSettings) { s.EndpointAllowlistJSON = []byte(`{"unknown":["x"]}`) },
		func(s *domain.CloudSettings) { s.EndpointAllowlistJSON = []byte(`not-json`) },
	} {
		bad := settings
		mut(&bad)
		require.Error(t, st.UpsertCloudSettings(ctx, bad), "mutation should reject: %+v", bad)
	}

	// Zero RateLimit normalizes to documented defaults on write.
	defaultRate := settings
	defaultRate.RateLimit = domain.CloudRatePolicy{}
	require.NoError(t, st.UpsertCloudSettings(ctx, defaultRate))
	got, err = st.GetCloudSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, domain.CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}, got.RateLimit)

	// DB CHECK enforces TTL bounds independently.
	_, err = st.DB().ExecContext(ctx, `UPDATE cloud_settings SET credential_ttl_seconds=29 WHERE id=1`)
	require.Error(t, err)
	_, err = st.DB().ExecContext(ctx, `UPDATE cloud_settings SET credential_ttl_seconds=3601 WHERE id=1`)
	require.Error(t, err)

	// Stored malformed JSON fails closed on read.
	_, err = st.DB().ExecContext(ctx, `UPDATE cloud_settings SET cloud_rate_limit_json='not-json' WHERE id=1`)
	require.NoError(t, err)
	_, err = st.GetCloudSettings(ctx)
	require.Error(t, err)
	_, err = st.CloudCredentialTTL(ctx)
	require.Error(t, err)
	_, err = st.DB().ExecContext(ctx, `UPDATE cloud_settings SET cloud_rate_limit_json='{"requests_per_minute":60,"burst":10,"max_concurrent":2}', endpoint_allowlist_json='bad' WHERE id=1`)
	require.NoError(t, err)
	_, err = st.GetCloudSettings(ctx)
	require.Error(t, err)
}

func TestM7LabSettingsServicesActionsAvailability(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m7CreateEngagement(t, st, "eng-lab")
	m7CreateEngagement(t, st, "eng-other")
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)

	labSettings, err := st.GetLabSettings(ctx)
	require.NoError(t, err)
	require.Empty(t, labSettings.AllowedLabProfiles)
	require.Empty(t, labSettings.EnabledServices)
	require.Equal(t, time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC), labSettings.UpdatedAt)

	ls := domain.LabSettings{
		AllowedLabProfiles: []string{"lab-cloud", "lab-windows"},
		EnabledServices:    []string{"sliver", "caldera"},
		UpdatedAt:          now,
	}
	require.NoError(t, st.UpsertLabSettings(ctx, ls))
	gotLS, err := st.GetLabSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, ls, *gotLS)
	for _, bad := range []domain.LabSettings{
		{AllowedLabProfiles: []string{"lab-home"}, UpdatedAt: now},
		{AllowedLabProfiles: []string{"lab-cloud", "lab-cloud"}, UpdatedAt: now},
		{EnabledServices: []string{"../bad"}, UpdatedAt: now},
		{EnabledServices: []string{"sliver", "sliver"}, UpdatedAt: now},
	} {
		require.Error(t, st.UpsertLabSettings(ctx, bad), "bad lab settings should reject: %+v", bad)
	}

	service := domain.LabService{
		ID: "svc-1", EngagementID: "eng-lab", RunID: "run-1", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status:          domain.LabServiceStatusCreating,
		Health:          domain.LabServiceHealthUnknown,
		CleanupState:    domain.LabServiceCleanupStateNone,
		LabProfile:      "lab-isolated",
		LimitsJSON:      []byte(`{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256,"ttl_seconds":600,"timeout_seconds":60}`),
		CleanupSpecJSON: []byte(`{"containers":["c1"],"volumes":["v1"],"networks":["n1"],"labels":{"k":"v"},"timeout_seconds":30}`),
		MetadataJSON:    []byte(`{"purpose":"lab"}`),
		ExpiresAt:       now.Add(24 * time.Hour),
		CreatedAt:       now, UpdatedAt: now,
	}
	// Empty defaults normalize on create.
	minimal := service
	minimal.ID = "svc-min"
	minimal.ServiceName = "atomic"
	minimal.ImageRef = "pwnix-lab-tools:local"
	minimal.RunID = "run-min"
	minimal.Health = ""
	minimal.CleanupState = ""
	minimal.LimitsJSON = nil
	minimal.CleanupSpecJSON = nil
	minimal.MetadataJSON = nil
	require.NoError(t, st.CreateLabService(ctx, minimal))
	gotMin, err := st.GetLabService(ctx, "svc-min")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceHealthUnknown, gotMin.Health)
	require.Equal(t, domain.LabServiceCleanupStateNone, gotMin.CleanupState)
	require.JSONEq(t, `{}`, string(gotMin.LimitsJSON))
	require.JSONEq(t, `{}`, string(gotMin.CleanupSpecJSON))
	require.JSONEq(t, `{}`, string(gotMin.MetadataJSON))

	require.NoError(t, st.CreateLabService(ctx, service))
	for _, mutate := range []func(*domain.LabService){
		func(s *domain.LabService) { s.ID = "svc-bad-limits"; s.LimitsJSON = []byte(`{"unknown":1}`) },
		func(s *domain.LabService) { s.ID = "svc-bad-limits2"; s.LimitsJSON = []byte(`{"memory_bytes":1}`) },
		func(s *domain.LabService) { s.ID = "svc-bad-cleanup"; s.CleanupSpecJSON = []byte(`{"secret_stuff":1}`) },
		func(s *domain.LabService) { s.ID = "svc-bad-meta"; s.MetadataJSON = []byte(`{"token":"x"}`) },
		func(s *domain.LabService) { s.ID = "svc-bad-status"; s.Status = "bogus" },
		func(s *domain.LabService) { s.ID = "svc-bad-profile"; s.LabProfile = "lab-home" },
	} {
		bad := service
		mutate(&bad)
		require.Error(t, st.CreateLabService(ctx, bad), "bad service should reject: %+v", bad)
	}

	other := service
	other.ID = "svc-other"
	other.EngagementID = "eng-other"
	other.RunID = "run-2"
	other.Status = domain.LabServiceStatusRunning
	require.NoError(t, st.CreateLabService(ctx, other))

	byEng, err := st.ListLabServicesByEngagement(ctx, "eng-lab")
	require.NoError(t, err)
	require.Len(t, byEng, 2)
	byRun, err := st.ListLabServicesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 1)
	active, err := st.ListActiveLabServices(ctx)
	require.NoError(t, err)
	require.Len(t, active, 3)

	updated := service
	updated.Health = domain.LabServiceHealthHealthy
	updated.ContainerID = "container-123"
	updated.NetworkName = "pwnix-lab-eng"
	updated.ApprovalID = "appr-1"
	updated.UpdatedAt = now.Add(time.Minute)
	require.NoError(t, st.UpdateLabService(ctx, updated))
	gotSvc, err := st.GetLabService(ctx, "svc-1")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceHealthHealthy, gotSvc.Health)
	require.Equal(t, "container-123", gotSvc.ContainerID)
	require.Equal(t, "pwnix-lab-eng", gotSvc.NetworkName)

	// Atomic stop transitions only creating/running.
	require.NoError(t, st.RequestLabServiceStop(ctx, "svc-1", now.Add(2*time.Minute)))
	gotSvc, err = st.GetLabService(ctx, "svc-1")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, gotSvc.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, gotSvc.CleanupState)
	require.ErrorIs(t, st.RequestLabServiceStop(ctx, "svc-1", now.Add(3*time.Minute)), ErrConflict)
	require.NoError(t, st.RequestLabServiceStop(ctx, "svc-min", now.Add(2*time.Minute)))
	gotMin, err = st.GetLabService(ctx, "svc-min")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, gotMin.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, gotMin.CleanupState)
	require.ErrorIs(t, st.RequestLabServiceStop(ctx, "missing", now), ErrNotFound)
	require.ErrorIs(t, st.RequestLabServiceStop(ctx, "svc-min", now), ErrConflict)
	require.Error(t, st.UpdateLabServiceStatus(ctx, "svc-1", "bogus", now))
	require.NoError(t, st.UpdateLabServiceStatus(ctx, "svc-1", domain.LabServiceStatusStopped, now.Add(4*time.Minute)))
	gotSvc, err = st.GetLabService(ctx, "svc-1")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopped, gotSvc.Status)
	require.False(t, gotSvc.StoppedAt.IsZero())
	require.ErrorIs(t, st.UpdateLabServiceStatus(ctx, "missing", domain.LabServiceStatusStopped, now), ErrNotFound)

	// Active list excludes stopped services; other running remains.
	active, err = st.ListActiveLabServices(ctx)
	require.NoError(t, err)
	require.Len(t, active, 2)
	require.Error(t, func() error {
		bad := updated
		bad.ID = ""
		return st.UpdateLabService(ctx, bad)
	}())
	require.ErrorIs(t, st.UpdateLabService(ctx, domain.LabService{ID: "missing-ok", EngagementID: "eng-lab", ServiceName: "x", ImageRef: "y", Status: domain.LabServiceStatusRunning, CreatedAt: now, UpdatedAt: now}), ErrNotFound)

	// Corrupt stored JSON fails closed on read.
	_, err = st.DB().ExecContext(ctx, `UPDATE lab_services SET metadata_json='{"token":"x"}' WHERE id='svc-other'`)
	require.NoError(t, err)
	_, err = st.GetLabService(ctx, "svc-other")
	require.Error(t, err)
	_, err = st.ListLabServicesByEngagement(ctx, "eng-other")
	require.Error(t, err)

	// Conditional running transition never resurrects a stopped row.
	casSvc := minimal
	casSvc.ID = "svc-cas"
	require.NoError(t, st.CreateLabService(ctx, casSvc))
	require.NoError(t, st.UpdateLabServiceRunningIfCreating(ctx, "svc-cas", now.Add(5*time.Minute), now.Add(35*time.Minute)))
	casGot, err := st.GetLabService(ctx, "svc-cas")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, casGot.Status)
	require.Equal(t, domain.LabServiceHealthHealthy, casGot.Health)
	require.Equal(t, domain.LabServiceCleanupStateNone, casGot.CleanupState)
	require.Equal(t, now.Add(35*time.Minute), casGot.ExpiresAt)
	require.ErrorIs(t, st.UpdateLabServiceRunningIfCreating(ctx, "svc-cas", now.Add(6*time.Minute), now.Add(time.Hour)), ErrConflict)
	require.ErrorIs(t, st.UpdateLabServiceRunningIfCreating(ctx, "missing", now, now), ErrNotFound)
	casStopped := minimal
	casStopped.ID = "svc-cas-stopped"
	require.NoError(t, st.CreateLabService(ctx, casStopped))
	require.NoError(t, st.RequestLabServiceStop(ctx, "svc-cas-stopped", now.Add(time.Minute)))
	require.ErrorIs(t, st.UpdateLabServiceRunningIfCreating(ctx, "svc-cas-stopped", now.Add(2*time.Minute), now.Add(time.Hour)), ErrConflict)
	casStoppedGot, err := st.GetLabService(ctx, "svc-cas-stopped")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, casStoppedGot.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, casStoppedGot.CleanupState)

	// Lab service actions validate schema input and ownership.
	schema := []byte(`{"type":"object","additionalProperties":false,"properties":{"target":{"type":"string","minLength":1},"count":{"type":"integer","minimum":1,"maximum":10}},"required":["target"]}`)
	action := domain.LabServiceAction{
		ID: "act-1", ServiceID: "svc-1", EngagementID: "eng-lab", RunID: "run-1", NodeID: "node-1",
		Action: "status", InputJSON: []byte(`{"target":"10.0.0.5","count":2}`),
		Status: domain.LabServiceActionStatusPending, CreatedAt: now,
	}
	require.NoError(t, st.CreateLabServiceAction(ctx, action, schema))
	for _, mutate := range []func(*domain.LabServiceAction){
		func(a *domain.LabServiceAction) {
			a.ID = "act-unknown"
			a.InputJSON = []byte(`{"target":"10.0.0.5","extra":true}`)
		},
		func(a *domain.LabServiceAction) {
			a.ID = "act-traversal"
			a.InputJSON = []byte(`{"target":"../etc/passwd"}`)
		},
		func(a *domain.LabServiceAction) { a.ID = "act-missing"; a.InputJSON = []byte(`{}`) },
		func(a *domain.LabServiceAction) {
			a.ID = "act-control"
			a.InputJSON = []byte(`{"target":"10.0.0.5\u0000"}`)
		},
		func(a *domain.LabServiceAction) { a.ID = "act-eng"; a.EngagementID = "eng-other" },
		func(a *domain.LabServiceAction) { a.ID = "act-status"; a.Status = "bogus" },
		func(a *domain.LabServiceAction) { a.ID = "act-action"; a.Action = "../bad" },
	} {
		bad := action
		mutate(&bad)
		require.Error(t, st.CreateLabServiceAction(ctx, bad, schema), "bad action should reject: %+v", bad)
	}
	otherAction := action
	otherAction.ID = "act-2"
	otherAction.ServiceID = "svc-other"
	otherAction.EngagementID = "eng-other"
	require.NoError(t, st.CreateLabServiceAction(ctx, otherAction, schema))
	actions, err := st.ListLabServiceActions(ctx, "svc-1")
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, "act-1", actions[0].ID)

	updatedAction := action
	updatedAction.Status = domain.LabServiceActionStatusDone
	updatedAction.ApprovalID = "appr-2"
	updatedAction.OutputArtifactID = "art-1"
	updatedAction.EndedAt = now.Add(30 * time.Second)
	require.NoError(t, st.UpdateLabServiceAction(ctx, updatedAction))
	actions, err = st.ListLabServiceActions(ctx, "svc-1")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceActionStatusDone, actions[0].Status)
	require.Equal(t, "art-1", actions[0].OutputArtifactID)
	require.False(t, actions[0].EndedAt.IsZero())
	badAction := updatedAction
	badAction.Status = "bogus"
	require.Error(t, st.UpdateLabServiceAction(ctx, badAction))
	missingAction := updatedAction
	missingAction.ID = "missing"
	require.ErrorIs(t, st.UpdateLabServiceAction(ctx, missingAction), ErrNotFound)
	// Ownership predicate: an action cannot be updated through another service.
	crossService := updatedAction
	crossService.ServiceID = "svc-other"
	crossService.EngagementID = "eng-other"
	require.ErrorIs(t, st.UpdateLabServiceAction(ctx, crossService), ErrNotFound)
	actions, err = st.ListLabServiceActions(ctx, "svc-1")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceActionStatusDone, actions[0].Status)
	require.Equal(t, "art-1", actions[0].OutputArtifactID)

	// Cascades on service deletion.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM lab_services WHERE id='svc-1'`)
	require.NoError(t, err)
	actions, err = st.ListLabServiceActions(ctx, "svc-1")
	require.NoError(t, err)
	require.Empty(t, actions)

	// Availability upsert/get/list.
	avail := domain.LabAvailability{
		ID: "avail-1", Kind: domain.LabAvailabilityKindRunner, Name: "dind",
		Available: true, Reason: "healthy", UpdatedAt: now,
	}
	require.NoError(t, st.UpsertLabAvailability(ctx, avail))
	gotAvail, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "dind")
	require.NoError(t, err)
	require.Equal(t, avail, *gotAvail)
	avail2 := avail
	avail2.Reason = "unhealthy"
	avail2.Available = false
	avail2.UpdatedAt = now.Add(time.Hour)
	require.NoError(t, st.UpsertLabAvailability(ctx, avail2))
	gotAvail, err = st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "dind")
	require.NoError(t, err)
	require.False(t, gotAvail.Available)
	require.Equal(t, "unhealthy", gotAvail.Reason)
	listAvail, err := st.ListLabAvailability(ctx)
	require.NoError(t, err)
	require.Len(t, listAvail, 1)
	_, err = st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, "missing")
	require.ErrorIs(t, err, ErrNotFound)
	require.Error(t, st.UpsertLabAvailability(ctx, domain.LabAvailability{
		ID: "avail-bad", Kind: "bogus", Name: "x", UpdatedAt: now,
	}))
	require.Error(t, st.UpsertLabAvailability(ctx, domain.LabAvailability{
		ID: "avail-bad2", Kind: domain.LabAvailabilityKindImage, Name: "../bad", UpdatedAt: now,
	}))
}

func TestM7EngagementPolicyOptInFieldsAndFailClosed(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m7CreateEngagement(t, st, "eng-policy")
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	legacy := domain.EngagementPolicy{
		EngagementID: "eng-policy", ApprovalMode: domain.ApprovalModeRiskBased,
		UpdatedAt: now,
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, legacy))
	got, err := st.GetEngagementPolicy(ctx, "eng-policy")
	require.NoError(t, err)
	require.False(t, got.CloudEnabled)
	require.False(t, got.Phase3Enabled)
	require.Empty(t, got.LabProfiles)

	full := legacy
	full.CloudEnabled = true
	full.Phase3Enabled = true
	full.LabProfiles = []string{"lab-cloud", "lab-windows"}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, full))
	got, err = st.GetEngagementPolicy(ctx, "eng-policy")
	require.NoError(t, err)
	require.Equal(t, full, *got)

	// Invalid profile lists are rejected at the store boundary.
	bad := full
	bad.LabProfiles = []string{"lab-home"}
	require.Error(t, st.UpsertEngagementPolicy(ctx, bad))

	// Legacy SQL rows (new columns defaulted) read as off/empty.
	_, err = st.DB().ExecContext(ctx, `
		INSERT INTO engagements (id, name, status, created_at, updated_at)
		VALUES ('eng-legacy', 'Legacy', 'active', ?, ?)`, formatTime(now), formatTime(now))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `
		INSERT INTO engagement_policies (engagement_id, approval_mode, updated_at)
		VALUES ('eng-legacy', 'risk_based', ?)`, formatTime(now))
	require.NoError(t, err)
	got, err = st.GetEngagementPolicy(ctx, "eng-legacy")
	require.NoError(t, err)
	require.False(t, got.CloudEnabled)
	require.False(t, got.Phase3Enabled)
	require.Empty(t, got.LabProfiles)

	// Malformed stored lab profile JSON fails closed.
	_, err = st.DB().ExecContext(ctx, `UPDATE engagement_policies SET lab_profiles_json='not-json' WHERE engagement_id='eng-legacy'`)
	require.NoError(t, err)
	_, err = st.GetEngagementPolicy(ctx, "eng-legacy")
	require.Error(t, err)
	_, err = st.DB().ExecContext(ctx, `UPDATE engagement_policies SET lab_profiles_json='["lab-home"]' WHERE engagement_id='eng-legacy'`)
	require.NoError(t, err)
	_, err = st.GetEngagementPolicy(ctx, "eng-legacy")
	require.Error(t, err)
	require.False(t, strings.Contains(err.Error(), "secret"))
}

func TestRollbackLabServiceStopGuardedCAS(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m7CreateEngagement(t, st, "eng-lab")
	now := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	svc := domain.LabService{
		ID: "svc-rollback", EngagementID: "eng-lab", RunID: "run-1", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
		ContainerID: "ctr-1", ExpiresAt: now.Add(30 * time.Minute), CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateLabService(ctx, svc))
	requestedAt := now.Add(time.Minute)
	require.NoError(t, st.RequestLabServiceStop(ctx, svc.ID, requestedAt))
	stopping, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, stopping.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, stopping.CleanupState)
	require.Equal(t, requestedAt, stopping.UpdatedAt)

	// Guarded rollback requires the exact requested_at/status/cleanup state.
	ok, err := st.RollbackLabServiceStop(ctx, svc.ID, domain.LabServiceStatusRunning, domain.LabServiceCleanupStateNone, requestedAt.Add(-time.Second), now.Add(2*time.Minute))
	require.NoError(t, err)
	require.False(t, ok)
	still, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, still.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, still.CleanupState)

	ok, err = st.RollbackLabServiceStop(ctx, svc.ID, domain.LabServiceStatusCreating, domain.LabServiceCleanupStateNone, requestedAt, now.Add(2*time.Minute))
	require.NoError(t, err)
	require.True(t, ok)
	rolledBack, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCreating, rolledBack.Status)
	require.Equal(t, domain.LabServiceCleanupStateNone, rolledBack.CleanupState)
	require.Equal(t, now.Add(2*time.Minute), rolledBack.UpdatedAt)

	// Rollback never overwrites a concurrent transition away from stopping.
	requestedAgain := now.Add(3 * time.Minute)
	require.NoError(t, st.RequestLabServiceStop(ctx, svc.ID, requestedAgain))
	concurrent := rolledBack
	concurrent.Status = domain.LabServiceStatusFailed
	concurrent.CleanupState = domain.LabServiceCleanupStateFailed
	concurrent.UpdatedAt = requestedAgain.Add(time.Second)
	require.NoError(t, st.UpdateLabService(ctx, *concurrent))
	ok, err = st.RollbackLabServiceStop(ctx, svc.ID, domain.LabServiceStatusRunning, domain.LabServiceCleanupStateNone, requestedAgain, now.Add(4*time.Minute))
	require.NoError(t, err)
	require.False(t, ok)
	final, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusFailed, final.Status)
	require.Equal(t, domain.LabServiceCleanupStateFailed, final.CleanupState)

	// Invalid rollback inputs fail closed.
	_, err = st.RollbackLabServiceStop(ctx, svc.ID, domain.LabServiceStatusStopping, domain.LabServiceCleanupStateNone, requestedAgain, now)
	require.Error(t, err)
	_, err = st.RollbackLabServiceStop(ctx, svc.ID, domain.LabServiceStatusRunning, domain.LabServiceCleanupState("bogus"), requestedAgain, now)
	require.Error(t, err)
}

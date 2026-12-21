package cloud

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	testMasterKey  = "0123456789abcdef0123456789abcdef"
	testAccessKey  = "AKIAIOSFODNN7EXAMPLE"
	testSecretKey  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	testEngagement = "eng-cloud-u3"
	testAccountID  = "123456789012"
	testRegion     = "us-east-1"
)

var testNow = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

type cloudFixture struct {
	st       *store.Store
	sealer   *secrets.Sealer
	vaultSvc *vault.Service
	broker   *cloudbroker.Broker
	caps     *policy.CapTracker
	cred     *domain.CloudCredential
}

func newTestRedactor(secrets ...string) *vault.Redactor {
	r := vault.NewRedactor()
	for _, s := range secrets {
		r.AddSecret(s)
	}
	return r
}

func newCloudFixture(t *testing.T, readOnly bool, capsJSON string, endpoint string, allowlist string) *cloudFixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/cloud.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New([]byte(testMasterKey))
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: func() time.Time { return testNow }}
	broker := cloudbroker.NewVaultBroker(st, vaultSvc, vaultSvc.Redactor)
	broker.Now = func() time.Time { return testNow }
	broker.AllowInsecureLabEndpoints = true
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: testEngagement, Name: "Cloud U3", Status: domain.EngagementActive,
		Environment: domain.EnvironmentLab, Profile: domain.EngagementProfileCloud,
		CreatedAt: testNow, UpdatedAt: testNow,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: testEngagement, ApprovalMode: domain.ApprovalModeRiskBased,
		CloudEnabled: true, LabProfiles: []string{"lab-cloud"}, CapsJSON: capsJSON,
		UpdatedAt: testNow,
	}))
	allow := allowlist
	if allow == "" {
		allow = `{}`
	}
	require.NoError(t, st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON:     json.RawMessage(allow),
		LabCloudEnabled:           endpoint != "",
		AllowInsecureLabEndpoints: endpoint != "",
		CredentialTTLSeconds:      300,
		RateLimit:                 domain.DefaultCloudRatePolicy(),
		UpdatedAt:                 testNow,
	}))
	attrs := map[string]any{
		"provider": "aws", "account_id": testAccountID, "regions": []string{testRegion},
	}
	if endpoint != "" {
		attrs["cloud_endpoint"] = endpoint
	}
	attrsJSON, err := json.Marshal(attrs)
	require.NoError(t, err)
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{
		ID: "cloud-asset-1", EngagementID: testEngagement, Kind: domain.AssetCloudResource,
		Name: testAccountID, AttributesJSON: string(attrsJSON), CreatedAt: testNow, UpdatedAt: testNow,
	}))
	cred, err := broker.AddCredential(ctx, cloudbroker.AddCredentialInput{
		EngagementID: testEngagement, Provider: domain.CloudProviderAWS, AccountID: testAccountID,
		Regions: []string{testRegion}, CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
		SecretJSON: json.RawMessage(`{"access_key_id":"` + testAccessKey + `","secret_access_key":"` + testSecretKey + `"}`),
		Label:      "cloud fixt", ReadOnly: &readOnly,
	})
	require.NoError(t, err)
	return &cloudFixture{
		st: st, sealer: sealer, vaultSvc: vaultSvc, broker: broker,
		caps: &policy.CapTracker{Store: st, Now: func() time.Time { return testNow }},
		cred: cred,
	}
}

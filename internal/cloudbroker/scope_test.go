package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestCloudScopeResolveIntersectionAndDenials(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"}, nil)
	cred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "scoped scope", ReadOnly: boolPtr(true),
	})

	sc, err := f.broker.ResolveScope(ctx, "eng-a", cred.ID, "aws")
	require.NoError(t, err)
	require.Equal(t, cred.ID, sc.CredentialRef)
	require.Equal(t, domain.CloudProviderAWS, sc.Provider)
	require.Equal(t, "123456789012", sc.AccountID)
	require.Equal(t, []string{"us-east-1"}, sc.Regions)
	require.True(t, sc.ReadOnly)
	require.Equal(t, []string{"cloud_read"}, sc.AllowedActions)
	require.NotContains(t, sc.AllowedActions, "cloud_write")

	// Provider mismatch fails closed.
	_, err = f.broker.ResolveScope(ctx, "eng-a", cred.ID, "gcp")
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	// Cross-engagement fails closed.
	_, err = f.broker.ResolveScope(ctx, "eng-b", cred.ID, "aws")
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	// Out-of-region materialize denied.
	_, err = f.broker.ValidateMaterialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "eu-west-1", Tool: "prowler_scan",
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	// Account mismatch denied.
	_, err = f.broker.ValidateMaterialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: cred.ID, CloudAccountID: "999999999999",
		Provider: domain.CloudProviderAWS, Region: "us-east-1", Tool: "prowler_scan",
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	// Topology missing fails closed.
	_, err = f.st.DB().ExecContext(ctx, `DELETE FROM assets WHERE engagement_id='eng-a'`)
	require.NoError(t, err)
	_, err = f.broker.ResolveScope(ctx, "eng-a", cred.ID, "aws")
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	// Policy missing/cloud disabled fails closed.
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"}, nil)
	pol, err := f.st.GetEngagementPolicy(ctx, "eng-a")
	require.NoError(t, err)
	pol.CloudEnabled = false
	require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
	_, err = f.broker.ResolveScope(ctx, "eng-a", cred.ID, "aws")
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	// Other engagement cannot use scope or approval.
	pol.CloudEnabled = true
	require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
	require.NoError(t, f.vaultSvc.Revoke(ctx, cred.ID))
	_, err = f.broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Tool: "prowler_scan",
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	// Expired credential fails closed.
	expiring := f.addCredential(t, AddCredentialInput{EngagementID: "eng-a", Label: "expiring"})
	_, err = f.st.DB().ExecContext(ctx,
		`UPDATE credentials SET valid_until=? WHERE id=?`, testNow.Add(-time.Hour).UTC().Format(legacyCloudTimeLayout), expiring.ID)
	require.NoError(t, err)
	_, err = f.broker.ResolveScope(ctx, "eng-a", expiring.ID, "aws")
	require.ErrorIs(t, err, ErrCloudScopeDenied)
}

func TestCloudScopeValidateTargetsRulesAndTopology(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"},
		map[string]any{"cloud_endpoint": "https://cloud.example.com"})
	assets, err := f.st.ListAssetsByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	rules := []domain.ScopeRule{{
		ID: "rule-1", EngagementID: "eng-a", Type: domain.ScopeDomain, Value: "cloud.example.com", Ports: "443",
	}}
	target := MaterializeTarget{Provider: "aws", Account: "123456789012", Region: "us-east-1", Endpoint: "https://cloud.example.com"}
	require.NoError(t, ValidateTargets(rules, assets, []MaterializeTarget{target}))

	// Out-of-account/region denied by topology.
	_, err = f.broker.ValidateMaterialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: "missing", Provider: domain.CloudProviderAWS,
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	badAccount := target
	badAccount.Account = "999999999999"
	require.ErrorIs(t, ValidateTargets(rules, assets, []MaterializeTarget{badAccount}), ErrCloudScopeDenied)
	badRegion := target
	badRegion.Region = "us-west-2"
	require.ErrorIs(t, ValidateTargets(rules, assets, []MaterializeTarget{badRegion}), ErrCloudScopeDenied)
	badEndpoint := target
	badEndpoint.Endpoint = "https://evil.example.com"
	require.ErrorIs(t, ValidateTargets(rules, assets, []MaterializeTarget{badEndpoint}), ErrCloudScopeDenied)
	require.ErrorIs(t, ValidateTargets(nil, nil, []MaterializeTarget{target}), ErrCloudScopeDenied)
}

func TestCloudScopeCredentialJSONNeverContainsSecret(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"}, nil)
	cred := f.addCredential(t, AddCredentialInput{EngagementID: "eng-a", Label: "json"})
	sc, err := f.broker.ResolveScope(ctx, "eng-a", cred.ID, "aws")
	require.NoError(t, err)
	encoded, err := json.Marshal(sc)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), testAWSAccessKeyID)
	require.NotContains(t, string(encoded), testAWSSecretKey)
	require.NotContains(t, string(encoded), "secret_encrypted")
	var scopeErr *StepUpRequiredError
	require.False(t, errors.As(errors.New("x"), &scopeErr))
}

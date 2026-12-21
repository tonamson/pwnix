package cloudbroker

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func seedLegacyCloud(t *testing.T, st *store.Store, sealer interface {
	Seal([]byte) ([]byte, error)
}, engineID string) (account *domain.CloudAccount, creds []*domain.CloudCredential) {
	t.Helper()
	ctx := context.Background()
	legacyBroker := NewBroker(st, nil)
	legacyBroker.Sealer = nil
	// Build legacy rows through store methods directly to avoid sealer plumbing
	// inside the test helper.
	acct := domain.CloudAccount{
		ID: "legacy-acct-" + engineID, EngagementID: engineID,
		Provider: domain.CloudProviderAWS, AccountID: "123456789012",
		DisplayName: "Legacy AWS", Regions: []string{"us-east-1", "us-west-2"}, Enabled: true,
		CreatedAt: testNow, UpdatedAt: testNow,
	}
	require.NoError(t, st.CreateCloudAccount(ctx, acct))
	seal := func(raw string) []byte {
		out, err := sealer.Seal([]byte(raw))
		require.NoError(t, err)
		return out
	}
	for _, tc := range []struct {
		id, provider, credType, secretRaw string
	}{
		{"legacy-aws", "aws", CredentialTypeAWSAccessKey, string(awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey))},
		{"legacy-azure", "azure", CredentialTypeAzureClientSecret, `{"tenant_id":"tenant-1","client_id":"client-1","client_secret":"azure-secret-value"}`},
		{"legacy-gcp", "gcp", CredentialTypeGCPServiceAccount, `{"type":"service_account","project_id":"proj-1","private_key_id":"keyid-1","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n","client_email":"rt-lab@proj-1.iam.gserviceaccount.com","client_id":"123456789012345678901"}`},
	} {
		if tc.provider != "aws" {
			acctID := "legacy-acct-" + tc.provider
			require.NoError(t, st.CreateCloudAccount(ctx, domain.CloudAccount{
				ID: acctID, EngagementID: engineID, Provider: domain.CloudProvider(tc.provider),
				AccountID: "provider-" + tc.provider, Regions: []string{"us-east-1"}, Enabled: true,
				CreatedAt: testNow, UpdatedAt: testNow,
			}))
		}
		acctID := acct.ID
		if tc.provider != "aws" {
			acctID = "legacy-acct-" + tc.provider
		}
		c := domain.CloudCredential{
			ID: tc.id, EngagementID: engineID, CloudAccountID: acctID,
			Provider: domain.CloudProvider(tc.provider), Label: "legacy " + tc.provider,
			CredentialType: tc.credType, SecretEncrypted: seal(tc.secretRaw),
			MetadataJSON: json.RawMessage(`{"owner":"legacy"}`),
			Status:       domain.CloudCredentialStatusActive, CreatedAt: testNow, UpdatedAt: testNow,
		}
		require.NoError(t, st.CreateCloudCredential(ctx, c))
		cp := c
		creds = append(creds, &cp)
	}
	require.NoError(t, st.CreateCloudCredentialUse(ctx, domain.CloudCredentialUse{
		ID: "legacy-use-1", CredentialID: "legacy-aws", EngagementID: engineID,
		CloudAccountID: acct.ID, RunID: "run-old", ToolInvocationID: "inv-old",
		Purpose: "prowler_scan", UsedAt: testNow,
	}))
	return &acct, creds
}

func TestLegacyCloudMigrationMigratesVaultBackedAndRetiresLegacyWrites(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newBrokerTestStore(t)
	sealer := newTestSealer(t)
	createTestEngagement(t, st, "eng-a")
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: "eng-a", ApprovalMode: domain.ApprovalModeRiskBased,
		CloudEnabled: true, UpdatedAt: testNow,
	}))
	require.NoError(t, st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		CredentialTTLSeconds:  300,
		RateLimit:             domain.DefaultCloudRatePolicy(),
		UpdatedAt:             testNow,
	}))
	eng, err := st.GetEngagement(ctx, "eng-a")
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentLab
	require.NoError(t, st.UpdateEngagement(ctx, *eng))
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: func() time.Time { return testNow }}
	broker := NewVaultBroker(st, vaultSvc, vaultSvc.Redactor)
	broker.Now = func() time.Time { return testNow }

	_, creds := seedLegacyCloud(t, st, sealer, "eng-a")
	// Seed matching cloud topology for the AWS legacy account so migrated
	// credential resolves through the vault-backed broker.
	raw, _ := json.Marshal(map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1", "us-west-2"},
	})
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{
		ID: "cloud-asset-aws", EngagementID: "eng-a", Kind: domain.AssetCloudResource,
		Name: "123456789012", AttributesJSON: string(raw),
		CreatedAt: testNow, UpdatedAt: testNow,
	}))

	res, err := broker.MigrateLegacyCloudCredentials(ctx)
	require.NoError(t, err)
	require.False(t, res.AlreadyMigrated)
	require.Equal(t, 3, res.MigratedAccounts)
	require.Equal(t, 3, res.MigratedCredentials)
	require.Equal(t, 1, res.MigratedUses)

	// Marker present and idempotent second run creates no duplicates.
	migrated, err := st.IsCloudLegacyMigrated(ctx)
	require.NoError(t, err)
	require.True(t, migrated)
	again, err := broker.MigrateLegacyCloudCredentials(ctx)
	require.NoError(t, err)
	require.True(t, again.AlreadyMigrated)
	scopes, err := st.ListCloudAccountScopesByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, scopes, 3)
	var credCount int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE engagement_id='eng-a' AND kind='cloud'`).Scan(&credCount))
	require.Equal(t, 3, credCount)
	var useCount int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE engagement_id='eng-a' AND purpose LIKE 'legacy:%'`).Scan(&useCount))
	require.Equal(t, 1, useCount)

	// Migrated AWS credential works through Materialize and preserves scope.
	var awsRef string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT credential_ref FROM cloud_account_scopes WHERE legacy_cloud_credential_id='legacy-aws'`).Scan(&awsRef))
	require.NotEmpty(t, awsRef)
	mat, err := broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", RunID: "run-new", InvocationID: "inv-new",
		CredentialRef: awsRef, CloudAccountID: "legacy-acct-eng-a",
		Provider: domain.CloudProviderAWS, Region: "us-west-2", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.NotNil(t, mat)
	require.Equal(t, "123456789012", mat.AccountID)
	require.Equal(t, "legacy-acct-eng-a", mat.CloudAccountID)
	require.Equal(t, "us-west-2", mat.Region)
	mat.Zero()

	// Original vault credential encrypted at rest; db file has no plaintext.
	assertNoPlaintextInDB(t, dbPath, testAWSAccessKeyID, testAWSSecretKey, "azure-secret-value", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC")
	storedCred, err := st.GetCredential(ctx, awsRef)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialCloud, storedCred.Kind)
	require.NotContains(t, string(storedCred.SecretEncrypted), testAWSAccessKeyID)

	// Legacy writes are retired after migration.
	require.ErrorIs(t, st.CreateCloudAccount(ctx, domain.CloudAccount{
		ID: "after-marker", EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "x", Enabled: true,
	}), store.ErrLegacyCloudStoreRetired)
	require.ErrorIs(t, st.CreateCloudCredential(ctx, *creds[0]), store.ErrLegacyCloudStoreRetired)
	require.ErrorIs(t, st.CreateCloudCredentialUse(ctx, domain.CloudCredentialUse{
		ID: "use-after", CredentialID: creds[0].ID, EngagementID: "eng-a",
		CloudAccountID: creds[0].CloudAccountID, UsedAt: testNow,
	}), store.ErrLegacyCloudStoreRetired)
	require.ErrorIs(t, st.UpdateCloudCredentialStatus(ctx, creds[0].ID, domain.CloudCredentialStatusRevoked, testNow), store.ErrLegacyCloudStoreRetired)
	require.ErrorIs(t, st.DeleteCloudAccount(ctx, creds[0].CloudAccountID), store.ErrLegacyCloudStoreRetired)

	// Legacy broker mode refuses after migration.
	legacyBroker := NewBroker(st, sealer)
	legacyBroker.Now = func() time.Time { return testNow }
	_, err = legacyBroker.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: "legacy-acct-eng-a", CredentialID: "legacy-aws",
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.Error(t, err)
	require.ErrorIs(t, err, store.ErrLegacyCloudStoreRetired)
}

func TestLegacyCloudMigrationRollbackAndAbsentTables(t *testing.T) {
	ctx := context.Background()
	t.Run("rollback on corrupt legacy credential", func(t *testing.T) {
		st, _ := newBrokerTestStore(t)
		sealer := newTestSealer(t)
		createTestEngagement(t, st, "eng-r")
		vaultSvc := &vault.Service{Store: st, Sealer: sealer, Now: func() time.Time { return testNow }}
		require.NoError(t, st.CreateCloudAccount(ctx, domain.CloudAccount{
			ID: "acct-r", EngagementID: "eng-r", Provider: domain.CloudProviderAWS,
			AccountID: "111122223333", Regions: []string{"us-east-1"}, Enabled: true,
			CreatedAt: testNow, UpdatedAt: testNow,
		}))
		proper, err := sealer.Seal(awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey))
		require.NoError(t, err)
		require.NoError(t, st.CreateCloudCredential(ctx, domain.CloudCredential{
			ID: "cred-good", EngagementID: "eng-r", CloudAccountID: "acct-r",
			Provider: domain.CloudProviderAWS, CredentialType: CredentialTypeAWSAccessKey,
			SecretEncrypted: proper, Status: domain.CloudCredentialStatusActive,
			CreatedAt: testNow, UpdatedAt: testNow,
		}))
		// Corrupt second credential ciphertext bypasses API validation.
		_, err = st.DB().ExecContext(ctx, `INSERT INTO cloud_credentials
			(id, engagement_id, cloud_account_id, provider, label, credential_type, secret_encrypted, metadata_json, status, created_at, updated_at, revoked_at)
			VALUES ('cred-bad','eng-r','acct-r','aws','bad','access_key',X'000102030405','{}','active',?,?,'')`,
			testNow.UTC().Format(legacyCloudTimeLayout), testNow.UTC().Format(legacyCloudTimeLayout))
		require.NoError(t, err)
		_, err = MigrateLegacyCloudCredentials(ctx, st, vaultSvc, sealer)
		require.Error(t, err)
		require.NotContains(t, err.Error(), testAWSAccessKeyID)
		migrated, err := st.IsCloudLegacyMigrated(ctx)
		require.NoError(t, err)
		require.False(t, migrated, "failed migration must roll back marker")
		var count int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE kind='cloud'`).Scan(&count))
		require.Zero(t, count)
		var scopeCount int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_account_scopes`).Scan(&scopeCount))
		require.Zero(t, scopeCount)
	})

	t.Run("absent legacy tables marker", func(t *testing.T) {
		st, _ := newBrokerTestStore(t)
		sealer := newTestSealer(t)
		vaultSvc := &vault.Service{Store: st, Sealer: sealer, Now: func() time.Time { return testNow }}
		_, err := st.DB().ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
		require.NoError(t, err)
		for _, table := range []string{"cloud_credential_uses", "cloud_credentials", "cloud_accounts"} {
			_, err := st.DB().ExecContext(ctx, `DROP TABLE `+table)
			require.NoError(t, err)
		}
		_, err = st.DB().ExecContext(ctx, `PRAGMA foreign_keys=ON`)
		require.NoError(t, err)
		res, err := MigrateLegacyCloudCredentials(ctx, st, vaultSvc, sealer)
		require.NoError(t, err)
		require.True(t, res.LegacyTablesAbsent)
		require.Zero(t, res.MigratedCredentials)
		migrated, err := st.IsCloudLegacyMigrated(ctx)
		require.NoError(t, err)
		require.True(t, migrated)
		marker, err := st.GetCloudLegacyMigration(ctx)
		require.NoError(t, err)
		require.Zero(t, marker.MigratedCredentials)
	})
}

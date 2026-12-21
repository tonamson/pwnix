package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// TestM7CloudVaultBackedAccountRoutesAfterStartupMigration mirrors the
// production rtw wiring: vault-backed broker, startup legacy migration marker
// (empty legacy tables), and M7 API routes for accounts/credentials.
func TestM7CloudVaultBackedAccountRoutesAfterStartupMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
	broker := cloudbroker.NewVaultBroker(st, vaultSvc, vaultSvc.Redactor)
	broker.Now = func() time.Time { return now }
	mig, err := cloudbroker.MigrateLegacyCloudCredentials(ctx, st, vaultSvc, sealer)
	require.NoError(t, err)
	require.False(t, mig.LegacyTablesAbsent)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-cloud-vault", Name: "Vault API", Status: domain.EngagementActive,
		CreatedAt: now, UpdatedAt: now,
	}))
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	ts := httptest.NewServer(New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), CloudBroker: broker, Now: func() time.Time { return now },
	}).Handler())
	t.Cleanup(ts.Close)
	base := ts.URL + "/api/v1/engagements/eng-cloud-vault/cloud/accounts"

	resp, data := doJSON(t, http.MethodPost, base, token, map[string]any{
		"provider": "aws", "account_id": "123456789012",
		"display_name": "Vault account", "regions": []string{"us-east-1", "us-west-2"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	accountID := created["id"].(string)
	require.NotEmpty(t, accountID)
	require.Equal(t, "aws", created["provider"])
	require.Equal(t, true, created["enabled"])

	resp, data = doJSON(t, http.MethodGet, base, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var listed struct {
		Data []domain.CloudAccount `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &listed))
	require.Len(t, listed.Data, 1)
	require.Equal(t, accountID, listed.Data[0].ID)
	require.Equal(t, []string{"us-east-1", "us-west-2"}, listed.Data[0].Regions)

	credBase := ts.URL + "/api/v1/engagements/eng-cloud-vault/cloud/credentials"
	resp, data = doJSON(t, http.MethodPost, credBase, token, map[string]any{
		"cloud_account_id": accountID, "label": "vault cred", "credential_type": "access_key",
		"secret": awsTestSecret,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	credObj := decodeObject(t, data)
	credID := credObj["id"].(string)
	require.NotEmpty(t, credID)
	require.Equal(t, accountID, credObj["cloud_account_id"])
	require.NotContains(t, string(data), "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, string(data), "wJalrXUtnFEMI")

	// Legacy credential table guard remains intact after marker.
	require.ErrorIs(t, st.CreateCloudCredential(ctx, domain.CloudCredential{
		ID: "legacy-write", EngagementID: "eng-cloud-vault", CloudAccountID: accountID,
		Provider: domain.CloudProviderAWS, CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
		SecretEncrypted: []byte{1, 2, 3}, Status: domain.CloudCredentialStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}), store.ErrLegacyCloudStoreRetired)

	resp, data = doJSON(t, http.MethodGet, credBase, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var creds struct {
		Data []cloudbroker.MaskedCredential `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &creds))
	require.Len(t, creds.Data, 1)
	require.Equal(t, credID, creds.Data[0].ID)
	require.Equal(t, cloudbroker.SecretMasked, creds.Data[0].SecretMasked)

	resp, data = doJSON(t, http.MethodDelete, base+"/"+accountID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, base, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &listed))
	require.Empty(t, listed.Data)
	stored, err := st.GetCredential(ctx, credID)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, stored.Status)
}

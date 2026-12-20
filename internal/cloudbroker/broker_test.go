package cloudbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const testMasterKey = "0123456789abcdef0123456789abcdef"

var testNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func newBrokerTestStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rt.db")
	st, err := store.Open(context.Background(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st, path
}

func newTestSealer(t *testing.T) *secrets.Sealer {
	t.Helper()
	sealer, err := secrets.New([]byte(testMasterKey))
	require.NoError(t, err)
	return sealer
}

func createTestEngagement(t *testing.T, st *store.Store, id string) {
	t.Helper()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "Engagement " + id, Status: domain.EngagementActive,
		CreatedAt: testNow, UpdatedAt: testNow,
	}))
}

func upsertPolicy(t *testing.T, st *store.Store, engagementID string, profiles ...string) {
	t.Helper()
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), domain.EngagementPolicy{
		EngagementID: engagementID,
		ApprovalMode: domain.ApprovalModeStrict,
		LabProfiles:  profiles,
		UpdatedAt:    testNow,
	}))
}

func newTestBroker(t *testing.T, st *store.Store, sealer *secrets.Sealer) *Broker {
	t.Helper()
	b := NewBroker(st, sealer)
	b.Now = func() time.Time { return testNow }
	return b
}

func addTestAccount(t *testing.T, b *Broker, engagementID string, provider domain.CloudProvider, accountID string, regions ...string) *domain.CloudAccount {
	t.Helper()
	acct, err := b.AddAccount(context.Background(), domain.CloudAccount{
		EngagementID: engagementID,
		Provider:     provider,
		AccountID:    accountID,
		DisplayName:  "Test " + string(provider),
		Regions:      regions,
		Enabled:      true,
	})
	require.NoError(t, err)
	return acct
}

func awsSecretJSON(accessKey, secretKey string) json.RawMessage {
	return json.RawMessage(`{"access_key_id":"` + accessKey + `","secret_access_key":"` + secretKey + `"}`)
}

const (
	testAWSAccessKeyID = "AKIAIOSFODNN7EXAMPLE"
	testAWSSecretKey   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// countingBackend wraps a CredentialBackend and records every operation so
// tests can prove preview/denied paths never decrypt or record uses.
type countingBackend struct {
	inner CredentialBackend

	mu           sync.Mutex
	previewCalls int
	activeCalls  int
	decryptCalls int
	recordCalls  int

	activeErr  error
	decryptErr error
	recordErr  error
}

func (c *countingBackend) PreviewCredentialMetadata(ctx context.Context, engagementID, credentialID string) (*CredentialMetadata, error) {
	c.mu.Lock()
	c.previewCalls++
	c.mu.Unlock()
	return c.inner.PreviewCredentialMetadata(ctx, engagementID, credentialID)
}

func (c *countingBackend) CheckCredentialActive(ctx context.Context, engagementID, credentialID string) error {
	c.mu.Lock()
	c.activeCalls++
	err := c.activeErr
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.inner.CheckCredentialActive(ctx, engagementID, credentialID)
}

func (c *countingBackend) DecryptCredential(ctx context.Context, engagementID, credentialID string) ([]byte, error) {
	c.mu.Lock()
	c.decryptCalls++
	err := c.decryptErr
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return c.inner.DecryptCredential(ctx, engagementID, credentialID)
}

func (c *countingBackend) RecordUse(ctx context.Context, use domain.CloudCredentialUse) error {
	c.mu.Lock()
	c.recordCalls++
	err := c.recordErr
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.inner.RecordUse(ctx, use)
}

func (c *countingBackend) counts() (preview, active, decrypt, record int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.previewCalls, c.activeCalls, c.decryptCalls, c.recordCalls
}

func TestBrokerAccountCRUDAndOwnership(t *testing.T) {
	ctx := context.Background()
	st, _ := newBrokerTestStore(t)
	b := newTestBroker(t, st, newTestSealer(t))
	createTestEngagement(t, st, "eng-a")
	createTestEngagement(t, st, "eng-b")

	acct, err := b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a",
		Provider:     domain.CloudProviderAWS,
		AccountID:    "123456789012",
		DisplayName:  "Prod",
		Regions:      []string{"us-east-1", "us-west-2"},
		Enabled:      true,
	})
	require.NoError(t, err)
	require.NotEmpty(t, acct.ID)
	require.Equal(t, "eng-a", acct.EngagementID)
	require.Equal(t, domain.CloudProviderAWS, acct.Provider)
	require.Equal(t, "123456789012", acct.AccountID)
	require.Equal(t, []string{"us-east-1", "us-west-2"}, acct.Regions)
	require.True(t, acct.Enabled)
	require.Equal(t, testNow, acct.CreatedAt)
	require.Equal(t, testNow, acct.UpdatedAt)

	// Duplicate provider/account in the same engagement conflicts.
	_, err = b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a",
		Provider:     domain.CloudProviderAWS,
		AccountID:    "123456789012",
		Enabled:      true,
	})
	require.ErrorIs(t, err, store.ErrConflict)

	// Same provider/account in another engagement is independent.
	other := addTestAccount(t, b, "eng-b", domain.CloudProviderAWS, "123456789012", "us-east-1")
	require.NotEqual(t, acct.ID, other.ID)

	// Missing engagement and invalid provider fail closed.
	_, err = b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "does-not-exist",
		Provider:     domain.CloudProviderAWS,
		AccountID:    "999999999999",
		Enabled:      true,
	})
	require.Error(t, err)
	_, err = b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a",
		Provider:     domain.CloudProvider("oracle"),
		AccountID:    "x",
		Enabled:      true,
	})
	require.Error(t, err)
	_, err = b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a",
		Provider:     domain.CloudProviderAWS,
		AccountID:    "123456789012",
		DisplayName:  strings.Repeat("a", 257),
		Enabled:      true,
	})
	require.ErrorIs(t, err, ErrValidation)
	_, err = b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a",
		Provider:     domain.CloudProviderAWS,
		AccountID:    "123456789012",
		DisplayName:  "bad\x01name",
		Enabled:      true,
	})
	require.ErrorIs(t, err, ErrValidation)
	_, err = b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a",
		Provider:     domain.CloudProviderAWS,
		AccountID:    "bad id",
		Enabled:      true,
	})
	require.ErrorIs(t, err, ErrValidation)

	// List is scoped to engagement.
	listA, err := b.ListAccounts(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, listA, 1)
	require.Equal(t, acct.ID, listA[0].ID)
	listB, err := b.ListAccounts(ctx, "eng-b")
	require.NoError(t, err)
	require.Len(t, listB, 1)
	require.Equal(t, other.ID, listB[0].ID)
	listC, err := b.ListAccounts(ctx, "eng-c")
	require.NoError(t, err)
	require.Empty(t, listC)

	// Cross-engagement delete is denied without deleting the account.
	require.Error(t, b.DeleteAccount(ctx, "eng-b", acct.ID))
	still, err := st.GetCloudAccount(ctx, acct.ID)
	require.NoError(t, err)
	require.Equal(t, acct.ID, still.ID)
	require.Error(t, b.DeleteAccount(ctx, "eng-a", "missing-account"))

	// Owner delete removes the account.
	require.NoError(t, b.DeleteAccount(ctx, "eng-a", acct.ID))
	_, err = st.GetCloudAccount(ctx, acct.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.Error(t, b.DeleteAccount(ctx, "eng-a", acct.ID))
}

func TestBrokerCredentialSchemasStrictValidation(t *testing.T) {
	ctx := context.Background()
	st, _ := newBrokerTestStore(t)
	b := newTestBroker(t, st, newTestSealer(t))
	createTestEngagement(t, st, "eng-a")
	awsAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "111122223333", "us-east-1")
	azureAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderAzure, "tenant-sub", "eastus")
	gcpAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderGCP, "my-project", "us-central1")

	valid := []struct {
		name       string
		accountID  string
		credType   string
		secretJSON json.RawMessage
	}{
		{
			name: "aws access key", accountID: awsAcct.ID, credType: CredentialTypeAWSAccessKey,
			secretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
		},
		{
			name: "aws session token", accountID: awsAcct.ID, credType: CredentialTypeAWSSessionToken,
			secretJSON: json.RawMessage(`{"access_key_id":"ASIAIOSFODNN7EXAMPLE","secret_access_key":"` + testAWSSecretKey + `","session_token":"FwoGZXIvYXdzEBYaDExampleSessionToken"}`),
		},
		{
			name: "aws role arn", accountID: awsAcct.ID, credType: CredentialTypeAWSRoleARN,
			secretJSON: json.RawMessage(`{"role_arn":"arn:aws:iam::111122223333:role/pwnix-lab","external_id":"rt-ext-id-123"}`),
		},
		{
			name: "azure client secret", accountID: azureAcct.ID, credType: CredentialTypeAzureClientSecret,
			secretJSON: json.RawMessage(`{"tenant_id":"00000000-0000-0000-0000-000000000001","client_id":"00000000-0000-0000-0000-000000000002","client_secret":"azure-client-secret-value"}`),
		},
		{
			name: "azure federated token", accountID: azureAcct.ID, credType: CredentialTypeAzureFederatedToken,
			secretJSON: json.RawMessage(`{"tenant_id":"tenant-1","client_id":"client-1","federated_token":"eyJhbGciOiJSUzI1NiJ9.payload.sig"}`),
		},
		{
			name: "azure federated token alias", accountID: azureAcct.ID, credType: CredentialTypeAzureFederatedToken,
			secretJSON: json.RawMessage(`{"tenant_id":"tenant-1","client_id":"client-1","token":"eyJhbGciOiJSUzI1NiJ9.payload.sig"}`),
		},
		{
			name: "gcp service account", accountID: gcpAcct.ID, credType: CredentialTypeGCPServiceAccount,
			secretJSON: json.RawMessage(`{"type":"service_account","project_id":"my-project","private_key_id":"abc123def456","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n","client_email":"rt-lab@my-project.iam.gserviceaccount.com","client_id":"123456789012345678901","token_uri":"https://oauth2.googleapis.com/token"}`),
		},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			cred, err := b.AddCredential(ctx, AddCredentialInput{
				EngagementID:   "eng-a",
				CloudAccountID: tc.accountID,
				Label:          "test credential",
				CredentialType: tc.credType,
				SecretJSON:     tc.secretJSON,
				MetadataJSON:   json.RawMessage(`{"purpose":"testing"}`),
			})
			require.NoError(t, err)
			require.NotEmpty(t, cred.ID)
			require.Equal(t, tc.credType, cred.CredentialType)
			require.Equal(t, domain.CloudCredentialStatusActive, cred.Status)
			require.Nil(t, cred.SecretEncrypted, "returned credential must not carry ciphertext")
		})
	}

	const leakMarker = "TOPSECRETLEAKMARKER"
	invalid := []struct {
		name       string
		accountID  string
		credType   string
		secretJSON string
		metadata   string
	}{
		{"empty secret", awsAcct.ID, CredentialTypeAWSAccessKey, ``, ``},
		{"not json", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"` + leakMarker + `"`, ``},
		{"not object", awsAcct.ID, CredentialTypeAWSAccessKey, `["` + leakMarker + `"]`, ``},
		{"missing field", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"AKIAIOSFODNN7EXAMPLE"}`, ``},
		{"unknown field", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"s3cr3t","extra":"` + leakMarker + `"}`, ``},
		{"wrong field type", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":42,"secret_access_key":"s3cr3t"}`, ``},
		{"invalid access key chars", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"akiaiosfodnn7example","secret_access_key":"s3cr3t"}`, ``},
		{"oversized secret", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"` + strings.Repeat("a", 300) + `"}`, ``},
		{"invalid role arn", awsAcct.ID, CredentialTypeAWSRoleARN, `{"role_arn":"not-an-arn-` + leakMarker + `"}`, ``},
		{"aws control char", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"bad\nvalue"}`, ``},
		{"azure missing secret", azureAcct.ID, CredentialTypeAzureClientSecret, `{"tenant_id":"t","client_id":"c"}`, ``},
		{"azure unknown field", azureAcct.ID, CredentialTypeAzureClientSecret, `{"tenant_id":"t","client_id":"c","client_secret":"x","extra":"` + leakMarker + `"}`, ``},
		{"azure both token fields", azureAcct.ID, CredentialTypeAzureFederatedToken, `{"tenant_id":"t","client_id":"c","token":"a","federated_token":"b"}`, ``},
		{"gcp unknown field", gcpAcct.ID, CredentialTypeGCPServiceAccount, `{"type":"service_account","project_id":"p","private_key_id":"k","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----","client_email":"a@b.iam.gserviceaccount.com","client_id":"1","extra":"` + leakMarker + `"}`, ``},
		{"gcp bad key header", gcpAcct.ID, CredentialTypeGCPServiceAccount, `{"type":"service_account","project_id":"p","private_key_id":"k","private_key":"not-a-pem-` + leakMarker + `","client_email":"a@b.iam.gserviceaccount.com","client_id":"1"}`, ``},
		{"gcp wrong type field", gcpAcct.ID, CredentialTypeGCPServiceAccount, `{"type":"external_account","project_id":"p","private_key_id":"k","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----","client_email":"a@b.iam.gserviceaccount.com","client_id":"1"}`, ``},
		{"provider/type mismatch", awsAcct.ID, CredentialTypeAzureClientSecret, `{"tenant_id":"t","client_id":"c","client_secret":"x"}`, ``},
		{"unknown credential type", awsAcct.ID, "bogus_type", `{"x":"` + leakMarker + `"}`, ``},
		{"duplicate json key", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"AKIAIOSFODNN7EXAMPLE","access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"s3cr3t"}`, ``},
		{"metadata secret", awsAcct.ID, CredentialTypeAWSAccessKey, `{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"s3cr3t"}`, `{"password":"` + leakMarker + `"}`},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			metadata := tc.metadata
			if metadata == "" {
				metadata = `{"purpose":"testing"}`
			}
			cred, err := b.AddCredential(ctx, AddCredentialInput{
				EngagementID:   "eng-a",
				CloudAccountID: tc.accountID,
				Label:          "bad credential",
				CredentialType: tc.credType,
				SecretJSON:     json.RawMessage(tc.secretJSON),
				MetadataJSON:   json.RawMessage(metadata),
			})
			require.Error(t, err)
			require.ErrorIs(t, err, ErrValidation)
			require.Nil(t, cred)
			require.NotContains(t, err.Error(), leakMarker)
		})
	}
}

func TestBrokerCredentialEncryptionAtRestAndMaskedList(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newBrokerTestStore(t)
	sealer := newTestSealer(t)
	b := newTestBroker(t, st, sealer)
	createTestEngagement(t, st, "eng-a")
	createTestEngagement(t, st, "eng-b")
	acct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "111122223333", "us-east-1")

	cred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID:   "eng-a",
		CloudAccountID: acct.ID,
		Label:          "prod read-only",
		CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON:     awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
		MetadataJSON:   json.RawMessage(`{"note":"safe metadata"}`),
	})
	require.NoError(t, err)
	require.NotEmpty(t, cred.ID)

	// Stored ciphertext decrypts back to the strict secret JSON and is not
	// plaintext.
	stored, err := st.GetCloudCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.NotEmpty(t, stored.SecretEncrypted)
	require.NotContains(t, string(stored.SecretEncrypted), testAWSAccessKeyID)
	require.NotContains(t, string(stored.SecretEncrypted), testAWSSecretKey)
	plain, err := sealer.Open(stored.SecretEncrypted)
	require.NoError(t, err)
	require.Contains(t, string(plain), testAWSAccessKeyID)
	require.Contains(t, string(plain), testAWSSecretKey)

	// Database file (after WAL checkpoint) contains no plaintext secret.
	_, err = st.DB().ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	require.NoError(t, err)
	for _, path := range []string{dbPath, dbPath + "-wal"} {
		data, readErr := os.ReadFile(path)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		require.NoError(t, readErr)
		require.False(t, bytes.Contains(data, []byte(testAWSAccessKeyID)), "plaintext access key in %s", path)
		require.False(t, bytes.Contains(data, []byte(testAWSSecretKey)), "plaintext secret in %s", path)
	}

	// Masked list never exposes secrets or ciphertext.
	masked, err := b.ListCredentialsMasked(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, masked, 1)
	require.Equal(t, cred.ID, masked[0].ID)
	require.Equal(t, "prod read-only", masked[0].Label)
	require.Equal(t, CredentialTypeAWSAccessKey, masked[0].CredentialType)
	require.Equal(t, domain.CloudCredentialStatusActive, masked[0].Status)
	require.Equal(t, domain.CloudProviderAWS, masked[0].Provider)
	require.Equal(t, acct.ID, masked[0].CloudAccountID)
	require.True(t, masked[0].SecretSet)
	require.Equal(t, "****", masked[0].SecretMasked)
	encoded, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), testAWSAccessKeyID)
	require.NotContains(t, string(encoded), testAWSSecretKey)
	require.NotContains(t, string(encoded), "secret_encrypted")
	require.NotContains(t, string(encoded), "access_key_id")

	// List is engagement scoped.
	empty, err := b.ListCredentialsMasked(ctx, "eng-b")
	require.NoError(t, err)
	require.Empty(t, empty)

	// Credential response JSON does not include ciphertext.
	encodedCred, err := json.Marshal(cred)
	require.NoError(t, err)
	require.NotContains(t, string(encodedCred), "secret_encrypted")
	require.NotContains(t, string(encodedCred), testAWSAccessKeyID)
}

func TestBrokerAddCredentialDenialsAndRevokeOwnership(t *testing.T) {
	ctx := context.Background()
	st, _ := newBrokerTestStore(t)
	b := newTestBroker(t, st, newTestSealer(t))
	createTestEngagement(t, st, "eng-a")
	createTestEngagement(t, st, "eng-b")
	acct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "111122223333", "us-east-1")
	disabled, err := b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "999999999999", Enabled: false,
	})
	require.NoError(t, err)
	require.False(t, disabled.Enabled)

	// Cross-engagement credential creation is denied even though the account
	// exists.
	_, err = b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-b", CloudAccountID: acct.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.ErrorIs(t, err, ErrAccountDenied)
	require.ErrorIs(t, err, store.ErrCloudProviderMismatch)

	// Disabled account denies credential creation.
	_, err = b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: disabled.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.ErrorIs(t, err, ErrAccountDenied)

	// Unknown account denies credential creation.
	_, err = b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: "missing-account", CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.ErrorIs(t, err, ErrAccountDenied)

	// Sealer is required.
	noSealer := NewBroker(st, nil)
	noSealer.Now = func() time.Time { return testNow }
	_, err = noSealer.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrValidation)

	// Valid credential for revoke ownership tests.
	cred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)

	// Revoking via another engagement (or unknown id) is denied and leaves the
	// credential active.
	require.Error(t, b.RevokeCredential(ctx, "eng-b", cred.ID))
	require.Error(t, b.RevokeCredential(ctx, "eng-a", "missing-cred"))
	got, err := st.GetCloudCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CloudCredentialStatusActive, got.Status)

	// Owner revoke marks revoked with revoked_at; repeat is idempotent.
	require.NoError(t, b.RevokeCredential(ctx, "eng-a", cred.ID))
	got, err = st.GetCloudCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CloudCredentialStatusRevoked, got.Status)
	require.Equal(t, testNow, got.RevokedAt)
	require.NoError(t, b.RevokeCredential(ctx, "eng-a", cred.ID))
	got, err = st.GetCloudCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, testNow, got.RevokedAt)

	masked, err := b.ListCredentialsMasked(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, masked, 1)
	require.Equal(t, domain.CloudCredentialStatusRevoked, masked[0].Status)
	require.True(t, masked[0].SecretSet)
}

func fileByPath(t *testing.T, files []SecretFile, path string) SecretFile {
	t.Helper()
	for _, f := range files {
		if f.Path == path {
			return f
		}
	}
	t.Fatalf("secret file %q not found in lease", path)
	return SecretFile{}
}

func TestResolveLeaseAWSValidSingleUseAndCountingSealer(t *testing.T) {
	ctx := context.Background()
	st, _ := newBrokerTestStore(t)
	sealer := newTestSealer(t)
	b := newTestBroker(t, st, sealer)
	createTestEngagement(t, st, "eng-a")
	acct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "111122223333", "us-east-1", "us-west-2")
	cred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, Label: "aws",
		CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON:     awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)

	// Count actual sealer Open calls through the narrow backend boundary.
	sb := newStoreBackend(st, sealer)
	opens := 0
	sb.openFn = func(ciphertext []byte) ([]byte, error) {
		opens++
		return sealer.Open(ciphertext)
	}
	b.Backend = sb

	// Preview never calls sealer.Open.
	preview, err := b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-west-2",
	})
	require.NoError(t, err)
	require.Equal(t, "https://sts.amazonaws.com", preview.Endpoint)
	require.Zero(t, opens)
	require.Zero(t, countCredentialUses(t, st, cred.ID))

	resolveInput := ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		RunID: "run-1", ToolInvocationID: "inv-1", Purpose: "prowler_scan",
		Provider: domain.CloudProviderAWS, Region: "us-west-2",
		Endpoint: preview.Endpoint,
	}
	lease, err := b.ResolveLease(ctx, resolveInput)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Equal(t, 1, opens, "ResolveLease decrypts via Sealer exactly once")
	require.Equal(t, acct.ID, lease.AccountID)
	require.Equal(t, acct.AccountID, lease.ProviderAccountID)
	require.Equal(t, domain.CloudProviderAWS, lease.Provider)
	require.Equal(t, "https://sts.amazonaws.com", lease.Endpoint)
	require.Equal(t, "us-west-2", lease.Region)
	require.Equal(t, []string{"us-east-1", "us-west-2"}, lease.Regions)
	require.Equal(t, cred.ID, lease.CredentialID)
	require.Equal(t, CredentialTypeAWSAccessKey, lease.CredentialType)
	require.Equal(t, testNow.Add(300*time.Second), lease.ExpiresAt)

	require.Len(t, lease.SecretFiles, 2)
	for _, f := range lease.SecretFiles {
		require.True(t, strings.HasPrefix(f.Path, "/run/pwnix-cloud/"), f.Path)
		require.Equal(t, int64(0o400), f.Mode)
		require.NotEmpty(t, f.Data)
		require.NotContains(t, f.Path, "..")
	}
	credFile := fileByPath(t, lease.SecretFiles, "/run/pwnix-cloud/credentials")
	require.Contains(t, string(credFile.Data), "[pwnix-cloud]")
	require.Contains(t, string(credFile.Data), "aws_access_key_id = "+testAWSAccessKeyID)
	require.Contains(t, string(credFile.Data), "aws_secret_access_key = "+testAWSSecretKey)
	configFile := fileByPath(t, lease.SecretFiles, "/run/pwnix-cloud/config")
	require.Contains(t, string(configFile.Data), "[profile pwnix-cloud]")
	require.Contains(t, string(configFile.Data), "region = us-west-2")
	require.NotContains(t, string(configFile.Data), testAWSSecretKey)

	require.Equal(t, map[string]string{
		"AWS_SHARED_CREDENTIALS_FILE": "/run/pwnix-cloud/credentials",
		"AWS_CONFIG_FILE":             "/run/pwnix-cloud/config",
		"AWS_PROFILE":                 "pwnix-cloud",
		"AWS_EC2_METADATA_DISABLED":   "true",
	}, lease.Env)
	require.Contains(t, lease.RedactTokens, testAWSAccessKeyID)
	require.Contains(t, lease.RedactTokens, testAWSSecretKey)

	// Lease JSON serialization never leaks secret material or redaction tokens.
	encoded, err := json.Marshal(lease)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), testAWSAccessKeyID)
	require.NotContains(t, string(encoded), testAWSSecretKey)
	require.NotContains(t, string(encoded), "aws_secret_access_key")

	// One use row with exact audit fields and used_at=Now().
	uses, err := st.ListCloudCredentialUses(ctx, cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, cred.ID, uses[0].CredentialID)
	require.Equal(t, "eng-a", uses[0].EngagementID)
	require.Equal(t, acct.ID, uses[0].CloudAccountID)
	require.Equal(t, "run-1", uses[0].RunID)
	require.Equal(t, "inv-1", uses[0].ToolInvocationID)
	require.Equal(t, "prowler_scan", uses[0].Purpose)
	require.Equal(t, testNow, uses[0].UsedAt)
	require.NotEmpty(t, uses[0].ID)

	// Lease is valid before expiry and rejected at/after expiry.
	require.False(t, lease.Expired(testNow))
	require.NoError(t, b.ValidateLease(lease))
	b.Now = func() time.Time { return testNow.Add(300 * time.Second) }
	require.True(t, lease.Expired(testNow.Add(300*time.Second)))
	require.ErrorIs(t, b.ValidateLease(lease), ErrLeaseExpired)
	require.ErrorIs(t, b.ValidateLease(nil), ErrLeaseExpired)
}

func TestResolveLeaseAzureAndGCPSecretFiles(t *testing.T) {
	ctx := context.Background()
	st, _ := newBrokerTestStore(t)
	b := newTestBroker(t, st, newTestSealer(t))
	createTestEngagement(t, st, "eng-a")

	azureAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderAzure, "sub-1", "eastus")
	azureSecret := `{"tenant_id":"tenant-1","client_id":"client-1","client_secret":"azure-client-secret-value"}`
	azureCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: azureAcct.ID,
		CredentialType: CredentialTypeAzureClientSecret, SecretJSON: json.RawMessage(azureSecret),
	})
	require.NoError(t, err)
	lease, err := b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: azureAcct.ID, CredentialID: azureCred.ID,
		RunID: "run-az", ToolInvocationID: "inv-az", Purpose: "scoutsuite_scan",
		Provider: domain.CloudProviderAzure, Region: "eastus",
		Endpoint: "https://management.azure.com",
	})
	require.NoError(t, err)
	require.Equal(t, domain.CloudProviderAzure, lease.Provider)
	require.Equal(t, "https://management.azure.com", lease.Endpoint)
	require.Equal(t, map[string]string{"AZURE_CONFIG_DIR": "/run/pwnix-cloud"}, lease.Env)
	require.Contains(t, lease.RedactTokens, "azure-client-secret-value")
	require.Len(t, lease.SecretFiles, 2)
	for _, f := range lease.SecretFiles {
		require.Equal(t, int64(0o400), f.Mode)
		require.True(t, strings.HasPrefix(f.Path, "/run/pwnix-cloud/"))
	}
	azCreds := fileByPath(t, lease.SecretFiles, "/run/pwnix-cloud/credentials")
	var decoded map[string]string
	require.NoError(t, json.Unmarshal(azCreds.Data, &decoded))
	require.Equal(t, map[string]string{
		"tenant_id": "tenant-1", "client_id": "client-1", "client_secret": "azure-client-secret-value",
	}, decoded)
	azConfig := fileByPath(t, lease.SecretFiles, "/run/pwnix-cloud/config")
	require.Contains(t, string(azConfig.Data), `"provider":"azure"`)
	require.NotContains(t, string(azConfig.Data), "azure-client-secret-value")

	gcpAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderGCP, "proj-1", "us-central1")
	gcpSecret := `{"type":"service_account","project_id":"proj-1","private_key_id":"keyid-1","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n","client_email":"rt-lab@proj-1.iam.gserviceaccount.com","client_id":"123456789012345678901","token_uri":"https://oauth2.googleapis.com/token"}`
	gcpCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: gcpAcct.ID,
		CredentialType: CredentialTypeGCPServiceAccount, SecretJSON: json.RawMessage(gcpSecret),
	})
	require.NoError(t, err)
	lease, err = b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: gcpAcct.ID, CredentialID: gcpCred.ID,
		RunID: "run-gcp", ToolInvocationID: "inv-gcp", Purpose: "prowler_scan",
		Provider: domain.CloudProviderGCP, Region: "us-central1",
		Endpoint: "https://cloudresourcemanager.googleapis.com",
	})
	require.NoError(t, err)
	require.Equal(t, domain.CloudProviderGCP, lease.Provider)
	require.Equal(t, map[string]string{
		"GOOGLE_APPLICATION_CREDENTIALS": "/run/pwnix-cloud/gcp.json",
		"GOOGLE_CLOUD_PROJECT":           "proj-1",
	}, lease.Env)
	require.Contains(t, lease.RedactTokens, "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n")
	require.Contains(t, lease.RedactTokens, "keyid-1")
	gcpFile := fileByPath(t, lease.SecretFiles, "/run/pwnix-cloud/gcp.json")
	var gcpDecoded map[string]any
	require.NoError(t, json.Unmarshal(gcpFile.Data, &gcpDecoded))
	require.Equal(t, "service_account", gcpDecoded["type"])
	require.Equal(t, "proj-1", gcpDecoded["project_id"])
	gcpConfig := fileByPath(t, lease.SecretFiles, "/run/pwnix-cloud/config")
	require.Contains(t, string(gcpConfig.Data), `"provider":"gcp"`)
	require.NotContains(t, string(gcpConfig.Data), "PRIVATE KEY")

	// Azure federated token is normalized to federated_token in the lease file.
	fedCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: azureAcct.ID,
		CredentialType: CredentialTypeAzureFederatedToken,
		SecretJSON:     json.RawMessage(`{"tenant_id":"tenant-1","client_id":"client-1","token":"federated.jwt.value"}`),
	})
	require.NoError(t, err)
	lease, err = b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: azureAcct.ID, CredentialID: fedCred.ID,
		Provider: domain.CloudProviderAzure, Region: "eastus",
		Endpoint: "https://management.azure.com",
	})
	require.NoError(t, err)
	fedFile := fileByPath(t, lease.SecretFiles, "/run/pwnix-cloud/credentials")
	var fedDecoded map[string]string
	require.NoError(t, json.Unmarshal(fedFile.Data, &fedDecoded))
	require.Equal(t, "federated.jwt.value", fedDecoded["federated_token"])
	require.NotContains(t, fedDecoded, "token")
	require.Contains(t, lease.RedactTokens, "federated.jwt.value")
}

func TestResolveLeaseTTLDefaultCustomAndBounds(t *testing.T) {
	ctx := context.Background()
	st, b, _, acct, cred := previewFixture(t)

	resolve := ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		RunID: "r", ToolInvocationID: "i", Purpose: "test",
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Endpoint: "https://sts.amazonaws.com",
	}
	lease, err := b.ResolveLease(ctx, resolve)
	require.NoError(t, err)
	require.Equal(t, testNow.Add(300*time.Second), lease.ExpiresAt)

	require.NoError(t, st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		CredentialTTLSeconds:  900,
		RateLimit:             domain.DefaultCloudRatePolicy(),
		UpdatedAt:             testNow,
	}))
	lease, err = b.ResolveLease(ctx, resolve)
	require.NoError(t, err)
	require.Equal(t, testNow.Add(900*time.Second), lease.ExpiresAt)
	require.Equal(t, 2, countCredentialUses(t, st, cred.ID))

	// Boundary values accepted by TTL helper; out-of-range rejected fail-closed.
	for _, ttl := range []int{30, 3600} {
		s := domain.CloudSettings{CredentialTTLSeconds: ttl}
		d, err := leaseTTL(s)
		require.NoError(t, err)
		require.Equal(t, time.Duration(ttl)*time.Second, d)
	}
	for _, ttl := range []int{29, 3601, 0, -1} {
		_, err := leaseTTL(domain.CloudSettings{CredentialTTLSeconds: ttl})
		require.Error(t, err)
	}

	// Direct SQL bypass of the CHECK constraint must still be rejected by
	// ResolveLease (fail-closed re-validation), with zero decrypt/use.
	conn, err := st.DB().Conn(ctx)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA ignore_check_constraints = ON`)
	if err == nil {
		_, updateErr := conn.ExecContext(ctx, `UPDATE cloud_settings SET credential_ttl_seconds=29 WHERE id=1`)
		if updateErr == nil {
			beforeDecrypt, beforeRecord := 0, 0
			counting := &countingBackend{inner: newStoreBackend(st, b.Sealer)}
			b.Backend = counting
			lease, err = b.ResolveLease(ctx, resolve)
			require.Error(t, err)
			require.Nil(t, lease)
			_, _, dc, rc := counting.counts()
			require.Equal(t, beforeDecrypt, dc)
			require.Equal(t, beforeRecord, rc)
			require.Equal(t, 2, countCredentialUses(t, st, cred.ID))
			_, _ = conn.ExecContext(ctx, `UPDATE cloud_settings SET credential_ttl_seconds=300 WHERE id=1`)
		}
		_, _ = conn.ExecContext(ctx, `PRAGMA ignore_check_constraints = OFF`)
	}
}

func TestResolveLeaseDenialsZeroDecryptUseAndSanitizedErrors(t *testing.T) {
	ctx := context.Background()
	validResolve := func(acct *domain.CloudAccount, cred *domain.CloudCredential) ResolveInput {
		return ResolveInput{
			EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
			RunID: "run-1", ToolInvocationID: "inv-1", Purpose: "test",
			Provider: domain.CloudProviderAWS, Region: "us-east-1",
			Endpoint: "https://sts.amazonaws.com",
		}
	}

	t.Run("revoked", func(t *testing.T) {
		st, b, counted, acct, cred := previewFixture(t)
		require.NoError(t, b.RevokeCredential(ctx, "eng-a", cred.ID))
		lease, err := b.ResolveLease(ctx, validResolve(acct, cred))
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
		require.Zero(t, countCredentialUses(t, st, cred.ID))
	})
	t.Run("disabled account", func(t *testing.T) {
		st, b, counted, acct, cred := previewFixture(t)
		_, err := st.DB().ExecContext(ctx, `UPDATE cloud_accounts SET enabled=0 WHERE id=?`, acct.ID)
		require.NoError(t, err)
		lease, err := b.ResolveLease(ctx, validResolve(acct, cred))
		require.ErrorIs(t, err, ErrAccountDenied)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
		require.Zero(t, countCredentialUses(t, st, cred.ID))
	})
	t.Run("wrong engagement", func(t *testing.T) {
		_, b, counted, acct, cred := previewFixture(t)
		in := validResolve(acct, cred)
		in.EngagementID = "eng-b"
		lease, err := b.ResolveLease(ctx, in)
		require.ErrorIs(t, err, ErrAccountDenied)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
	})
	t.Run("wrong account", func(t *testing.T) {
		_, b, counted, _, cred := previewFixture(t)
		otherAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "999900001111", "us-east-1")
		in := validResolve(otherAcct, cred)
		lease, err := b.ResolveLease(ctx, in)
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
	})
	t.Run("provider mismatch", func(t *testing.T) {
		_, b, counted, acct, cred := previewFixture(t)
		in := validResolve(acct, cred)
		in.Provider = domain.CloudProviderAzure
		lease, err := b.ResolveLease(ctx, in)
		require.Error(t, err)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
	})
	t.Run("region not allowed", func(t *testing.T) {
		_, b, counted, acct, cred := previewFixture(t)
		in := validResolve(acct, cred)
		in.Region = "eu-west-1"
		lease, err := b.ResolveLease(ctx, in)
		require.Error(t, err)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
	})
	t.Run("endpoint not allowlisted", func(t *testing.T) {
		_, b, counted, acct, cred := previewFixture(t)
		in := validResolve(acct, cred)
		in.Endpoint = "https://evil.example.com"
		lease, err := b.ResolveLease(ctx, in)
		require.ErrorIs(t, err, ErrEndpointDenied)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
	})
	t.Run("insecure endpoint without lab opt-in", func(t *testing.T) {
		_, b, counted, acct, cred := previewFixture(t)
		in := validResolve(acct, cred)
		in.Endpoint = "http://127.0.0.1:4566"
		lease, err := b.ResolveLease(ctx, in)
		require.ErrorIs(t, err, ErrEndpointDenied)
		require.Nil(t, lease)
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
	})
	t.Run("check active race", func(t *testing.T) {
		st, b, counted, acct, cred := previewFixture(t)
		counted.activeErr = errors.New("LEAK_ACTIVE_SECRET_MARKER")
		lease, err := b.ResolveLease(ctx, validResolve(acct, cred))
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Nil(t, lease)
		require.NotContains(t, err.Error(), "LEAK_ACTIVE_SECRET_MARKER")
		_, _, dc, rc := counted.counts()
		require.Zero(t, dc)
		require.Zero(t, rc)
		require.Zero(t, countCredentialUses(t, st, cred.ID))
	})
	t.Run("decrypt error sanitized", func(t *testing.T) {
		st, b, counted, acct, cred := previewFixture(t)
		counted.decryptErr = errors.New("LEAK_DECRYPT_SECRET_MARKER")
		lease, err := b.ResolveLease(ctx, validResolve(acct, cred))
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Nil(t, lease)
		require.NotContains(t, err.Error(), "LEAK_DECRYPT_SECRET_MARKER")
		require.NotContains(t, err.Error(), testAWSAccessKeyID)
		require.NotContains(t, err.Error(), testAWSSecretKey)
		_, _, dc, rc := counted.counts()
		require.Equal(t, 1, dc)
		require.Zero(t, rc)
		require.Zero(t, countCredentialUses(t, st, cred.ID))
	})
	t.Run("record use error sanitized", func(t *testing.T) {
		st, b, counted, acct, cred := previewFixture(t)
		counted.recordErr = errors.New("LEAK_RECORD_SECRET_MARKER")
		lease, err := b.ResolveLease(ctx, validResolve(acct, cred))
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Nil(t, lease)
		require.NotContains(t, err.Error(), "LEAK_RECORD_SECRET_MARKER")
		require.NotContains(t, err.Error(), testAWSAccessKeyID)
		require.NotContains(t, err.Error(), testAWSSecretKey)
		_, _, dc, rc := counted.counts()
		require.Equal(t, 1, dc)
		require.Equal(t, 1, rc)
		require.Zero(t, countCredentialUses(t, st, cred.ID))
	})
}

func TestResolveLeaseAllowlistedEndpointOverride(t *testing.T) {
	ctx := context.Background()
	st, b, counted, acct, cred := previewFixture(t)
	lease, err := b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Endpoint: "https://iam.amazonaws.com",
	})
	require.NoError(t, err)
	require.Equal(t, "https://iam.amazonaws.com", lease.Endpoint)
	require.Equal(t, 1, countCredentialUses(t, st, cred.ID))
	_, _, dc, rc := counted.counts()
	require.Equal(t, 1, dc)
	require.Equal(t, 1, rc)
}

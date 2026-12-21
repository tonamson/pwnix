package cloudbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type vaultBrokerFixture struct {
	st       *store.Store
	dbPath   string
	vaultSvc *vault.Service
	broker   *Broker
	sealer   *secrets.Sealer
}

func newVaultBrokerFixture(t *testing.T) *vaultBrokerFixture {
	t.Helper()
	st, dbPath := newBrokerTestStore(t)
	sealer := newTestSealer(t)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: func() time.Time { return testNow }}
	broker := NewVaultBroker(st, vaultSvc, vaultSvc.Redactor)
	broker.Now = func() time.Time { return testNow }
	createTestEngagement(t, st, "eng-a")
	createTestEngagement(t, st, "eng-b")
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), domain.EngagementPolicy{
		EngagementID: "eng-a", ApprovalMode: domain.ApprovalModeRiskBased,
		CloudEnabled: true, UpdatedAt: testNow,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), domain.EngagementPolicy{
		EngagementID: "eng-b", ApprovalMode: domain.ApprovalModeRiskBased,
		CloudEnabled: true, UpdatedAt: testNow,
	}))
	require.NoError(t, st.UpsertCloudSettings(context.Background(), domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		CredentialTTLSeconds:  300,
		RateLimit:             domain.DefaultCloudRatePolicy(),
		UpdatedAt:             testNow,
	}))
	// Engagement is lab by default? createTestEngagement sets empty environment
	// (production). For read-only cloud_read risk medium production requires
	// step-up; switch to lab to test read auto-allow and explicit lab endpoint.
	eng, err := st.GetEngagement(context.Background(), "eng-a")
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentLab
	require.NoError(t, st.UpdateEngagement(context.Background(), *eng))
	return &vaultBrokerFixture{st: st, dbPath: dbPath, vaultSvc: vaultSvc, broker: broker, sealer: sealer}
}

func (f *vaultBrokerFixture) seedCloudTopology(t *testing.T, engagementID, provider, account string, regions []string, attrs map[string]any) {
	t.Helper()
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs["provider"] = provider
	attrs["account_id"] = account
	attrs["regions"] = regions
	raw, err := json.Marshal(attrs)
	require.NoError(t, err)
	require.NoError(t, f.st.CreateAsset(context.Background(), domain.Asset{
		ID: "asset-" + engagementID + "-" + provider, EngagementID: engagementID,
		Kind: domain.AssetCloudResource, Name: account,
		AttributesJSON: string(raw), CreatedAt: testNow, UpdatedAt: testNow,
	}))
}

func (f *vaultBrokerFixture) addCredential(t *testing.T, input AddCredentialInput) *domain.CloudCredential {
	t.Helper()
	if input.Provider == "" {
		input.Provider = domain.CloudProviderAWS
	}
	if input.AccountID == "" {
		input.AccountID = "123456789012"
	}
	if len(input.Regions) == 0 {
		input.Regions = []string{"us-east-1", "us-west-2"}
	}
	if input.CredentialType == "" {
		input.CredentialType = CredentialTypeAWSAccessKey
	}
	if len(input.SecretJSON) == 0 {
		input.SecretJSON = awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey)
	}
	cred, err := f.broker.AddCredential(context.Background(), input)
	require.NoError(t, err)
	return cred
}

func assertNoPlaintextInDB(t *testing.T, dbPath string, values ...string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, dbPath)
	if err == nil {
		_, _ = st.DB().ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
		_ = st.Close()
	}
	for _, path := range []string{dbPath, dbPath + "-wal"} {
		data, readErr := os.ReadFile(path)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		require.NoError(t, readErr)
		for _, value := range values {
			require.False(t, bytes.Contains(data, []byte(value)), "plaintext secret leaked in %s", path)
		}
	}
}

func TestCloudBrokerVaultScopedMaterializationNoPlaintext(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1", "us-west-2"}, nil)

	cred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "aws read-only", ReadOnly: boolPtr(true),
		MetadataJSON: json.RawMessage(`{"owner":"lab"}`),
	})
	require.NotEmpty(t, cred.ID)

	// Vault credential stored as kind cloud, scope row persisted, legacy table unused.
	stored, err := f.st.GetCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialCloud, stored.Kind)
	require.NotEmpty(t, stored.SecretEncrypted)
	require.NotContains(t, string(stored.SecretEncrypted), testAWSAccessKeyID)
	scopeRow, err := f.st.GetCloudAccountScope(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, "123456789012", scopeRow.AccountID)
	require.True(t, scopeRow.ReadOnly)
	legacy, err := f.st.ListCloudCredentialsByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Empty(t, legacy)

	// Preview/validate never decrypts or records a use.
	preview, err := f.broker.ValidateMaterialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "us-west-2", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.False(t, preview.StepUpRequired)
	require.Equal(t, "cloud_read", preview.ActionClass)
	require.Equal(t, "us-west-2", preview.Scope.Regions[1])
	uses, err := f.vaultSvc.ListMasked(ctx, "eng-a")
	require.NoError(t, err)
	require.NotEmpty(t, uses)
	var secretUses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, cred.ID).Scan(&secretUses))
	require.Zero(t, secretUses)

	mat, err := f.broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", RunID: "run-1", NodeID: "node-1", InvocationID: "inv-1",
		CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "us-west-2", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.NotNil(t, mat)
	require.Equal(t, "123456789012", mat.AccountID)
	require.Equal(t, "https://sts.amazonaws.com", mat.Endpoint)
	require.Equal(t, "us-west-2", mat.Region)
	require.Equal(t, "rt", mat.Env["AWS_PROFILE"])
	require.Equal(t, "us-west-2", mat.Env["AWS_DEFAULT_REGION"])
	require.Equal(t, "/run/pwnix-cloud/credentials", mat.Env["AWS_SHARED_CREDENTIALS_FILE"])
	require.Equal(t, "/run/pwnix-cloud/config", mat.Env["AWS_CONFIG_FILE"])
	require.Equal(t, "true", mat.Env["AWS_EC2_METADATA_DISABLED"])
	require.Len(t, mat.Files, 2)
	for _, file := range mat.Files {
		require.Equal(t, int64(0o400), file.Mode)
		require.True(t, strings.HasPrefix(file.Path, "/run/pwnix-cloud/"))
	}
	credFile := fileByPath(t, mat.Files, "/run/pwnix-cloud/credentials")
	require.Contains(t, string(credFile.Data), "[rt]")
	require.Contains(t, string(credFile.Data), "[pwnix-cloud]")
	require.Contains(t, string(credFile.Data), "aws_access_key_id = "+testAWSAccessKeyID)
	for _, token := range mat.RedactTokens {
		require.NotEmpty(t, token)
	}
	encoded, err := json.Marshal(mat)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), testAWSAccessKeyID)
	require.NotContains(t, string(encoded), testAWSSecretKey)

	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=? AND purpose=? AND invocation_id=?`, cred.ID, "cloud_tool:prowler_scan", "inv-1").Scan(&secretUses))
	require.Equal(t, 1, secretUses)
	events, err := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cloud_credential_used", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, cred.ID)
	require.NotContains(t, events[0].PayloadJSON, testAWSAccessKeyID)
	require.NotContains(t, events[0].PayloadJSON, testAWSSecretKey)

	// At-rest DB contains no plaintext secret.
	assertNoPlaintextInDB(t, f.dbPath, testAWSAccessKeyID, testAWSSecretKey)

	// Read-only scope rejects write even before approval.
	_, err = f.broker.ValidateMaterialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "us-east-1", Write: true, Tool: "pacu_action",
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)
}

func boolPtr(v bool) *bool { return &v }

func TestCloudBrokerVaultWriteApprovalLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"}, nil)
	cred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "aws write", ReadOnly: boolPtr(false),
	})

	input := MaterializeInput{
		EngagementID: "eng-a", RunID: "run-w", NodeID: "node-w", InvocationID: "inv-w",
		CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Write: true, Tool: "stratus_run", ActionKey: "technique",
		ArgsJSON: []byte(`{"technique_id":"aws.defense-evasion.cloudtrail-stop"}`),
		ImageRef: "pwnix-cloud-tools:local", ImageDigest: "sha256:abc", NetworkMode: "cloud_lab",
	}

	// Preview requests a pending U1 cloud_action approval with no decrypt/use.
	preview, err := f.broker.ValidateMaterialize(ctx, input)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotNil(t, preview)
	require.True(t, preview.StepUpRequired)
	require.Equal(t, []string{"cloud_write"}, step.RequiredClasses)
	require.NotEmpty(t, step.ApprovalID)
	require.Len(t, step.ApprovalHash, 64)
	var secretUses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, cred.ID).Scan(&secretUses))
	require.Zero(t, secretUses)
	approval, err := f.st.GetApproval(ctx, step.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindCloudAction, approval.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.Equal(t, step.ApprovalHash, approval.InvocationHash)

	// Pending approval cannot materialize.
	_, err = f.broker.Materialize(ctx, withApproval(input, step.ApprovalID, step.ApprovalHash))
	require.ErrorIs(t, err, store.ErrApprovalInvalid)

	// Approve, then replay/expired/tamper/double-consume tests.
	require.NoError(t, f.st.DecideApproval(ctx, step.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	tampered := withApproval(input, step.ApprovalID, strings.Repeat("0", 64))
	_, err = f.broker.Materialize(ctx, tampered)
	require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, cred.ID).Scan(&secretUses))
	require.Zero(t, secretUses)

	// Concurrent double-consume: exactly one succeeds.
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			in := withApproval(input, step.ApprovalID, step.ApprovalHash)
			in.InvocationID = "inv-w-" + string(rune('a'+i))
			mat, merr := f.broker.Materialize(ctx, in)
			if mat != nil {
				mat.Zero()
			}
			results <- merr
		}(i)
	}
	wg.Wait()
	close(results)
	successes, consumed := 0, 0
	for rerr := range results {
		if rerr == nil {
			successes++
		} else if errors.Is(rerr, store.ErrApprovalConsumed) {
			consumed++
		} else {
			t.Fatalf("unexpected concurrent error: %v", rerr)
		}
	}
	require.Equal(t, 1, successes)
	require.Equal(t, 1, consumed)

	// Replay with same approval is consumed.
	_, err = f.broker.Materialize(ctx, withApproval(input, step.ApprovalID, step.ApprovalHash))
	require.ErrorIs(t, err, store.ErrApprovalConsumed)

	// Expired approval rejected.
	_, err = f.broker.ValidateMaterialize(ctx, input)
	var step2 *StepUpRequiredError
	require.ErrorAs(t, err, &step2)
	require.NoError(t, f.st.DecideApproval(ctx, step2.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	f.broker.Now = func() time.Time { return testNow.Add(cloudMaterialApprovalTTL + time.Second) }
	_, err = f.broker.Materialize(ctx, withApproval(input, step2.ApprovalID, step2.ApprovalHash))
	require.ErrorIs(t, err, store.ErrApprovalExpired)
	f.broker.Now = func() time.Time { return testNow }

	// Minimal approval hash binding changes on credential_ref/account/endpoint/args/image/version.
	_, err = f.broker.ValidateMaterialize(ctx, input)
	require.ErrorAs(t, err, &step2)
	baseHash := step2.ApprovalHash
	mut := input
	mut.ImageDigest = "sha256:other"
	_, err = f.broker.ValidateMaterialize(ctx, mut)
	var stepMut *StepUpRequiredError
	require.ErrorAs(t, err, &stepMut)
	require.NotEqual(t, baseHash, stepMut.ApprovalHash)
	mut = input
	mut.ArgsJSON = []byte(`{"technique_id":"aws.persistence.iam-create-admin-user"}`)
	_, err = f.broker.ValidateMaterialize(ctx, mut)
	require.ErrorAs(t, err, &stepMut)
	require.NotEqual(t, baseHash, stepMut.ApprovalHash)

	// Rotation bumps version/updated_at and invalidates prior approval hash.
	_, err = f.broker.ValidateMaterialize(ctx, input)
	var step3 *StepUpRequiredError
	require.ErrorAs(t, err, &step3)
	require.NoError(t, f.st.DecideApproval(ctx, step3.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	f.vaultSvc.Now = func() time.Time { return testNow.Add(time.Minute) }
	rot, err := f.broker.Rotate(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, "2", rot.Version)
	require.True(t, rot.UpdatedAt.After(testNow))
	_, err = f.broker.Materialize(ctx, withApproval(input, step3.ApprovalID, step3.ApprovalHash))
	require.ErrorIs(t, err, store.ErrApprovalHashMismatch)

	// Revocation fails closed for subsequent previews/materialization.
	require.NoError(t, f.broker.Revoke(ctx, cred.ID))
	_, err = f.broker.ValidateMaterialize(ctx, input)
	require.ErrorIs(t, err, ErrCloudScopeDenied)
	_, err = f.broker.Materialize(ctx, input)
	require.ErrorIs(t, err, ErrCloudScopeDenied)
}

func withApproval(in MaterializeInput, id, hash string) MaterializeInput {
	in.ApprovalID = id
	in.ApprovalHash = hash
	return in
}

func TestCloudBrokerVaultMaterializeGCPAzureAndFakeLabEndpoint(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "gcp", "proj-1", []string{"us-central1"}, nil)
	gcpSecret := `{"type":"service_account","project_id":"proj-1","private_key_id":"keyid-1","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n","client_email":"rt-lab@proj-1.iam.gserviceaccount.com","client_id":"123456789012345678901","token_uri":"https://oauth2.googleapis.com/token"}`
	gcpCred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Provider: domain.CloudProviderGCP, AccountID: "proj-1",
		Regions: []string{"us-central1"}, CredentialType: CredentialTypeGCPServiceAccount,
		SecretJSON: json.RawMessage(gcpSecret),
	})
	mat, err := f.broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: gcpCred.ID, CloudAccountID: "proj-1",
		Provider: domain.CloudProviderGCP, Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.NotNil(t, mat)
	require.Equal(t, "https://cloudresourcemanager.googleapis.com", mat.Endpoint)
	require.Equal(t, "/run/pwnix-cloud/gcp.json", mat.Env["GOOGLE_APPLICATION_CREDENTIALS"])

	// Lab LocalStack-style endpoint only allowed with full opt-in chain.
	f.seedCloudTopology(t, "eng-a", "aws", "999999999999", []string{"us-east-1"},
		map[string]any{"cloud_endpoint": "http://127.0.0.1:4566"})
	awsCred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", AccountID: "999999999999", Regions: []string{"us-east-1"},
	})
	_, err = f.broker.ValidateMaterialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: awsCred.ID, CloudAccountID: "999999999999",
		Provider: domain.CloudProviderAWS, Tool: "prowler_scan",
	})
	require.ErrorIs(t, err, ErrEndpointDenied)

	// Enable full double opt-in chain.
	require.NoError(t, f.st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON:     json.RawMessage(`{"aws":["http://127.0.0.1:4566"]}`),
		LabCloudEnabled:           true,
		AllowInsecureLabEndpoints: true,
		CredentialTTLSeconds:      300,
		RateLimit:                 domain.DefaultCloudRatePolicy(),
		UpdatedAt:                 testNow,
	}))
	f.broker.AllowInsecureLabEndpoints = true
	pol, err := f.st.GetEngagementPolicy(ctx, "eng-a")
	require.NoError(t, err)
	pol.LabProfiles = []string{"lab-cloud"}
	require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
	mat, err = f.broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: awsCred.ID, CloudAccountID: "999999999999",
		Provider: domain.CloudProviderAWS, Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:4566", mat.Endpoint)

	// Production environment denies explicit lab endpoint.
	eng, err := f.st.GetEngagement(ctx, "eng-a")
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentProduction
	require.NoError(t, f.st.UpdateEngagement(ctx, *eng))
	_, err = f.broker.ValidateMaterialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: awsCred.ID, CloudAccountID: "999999999999",
		Provider: domain.CloudProviderAWS, Tool: "prowler_scan",
	})
	require.ErrorIs(t, err, ErrEndpointDenied)
}

func TestCloudBrokerVaultMetadataMaskedListAndErrorsNoSecrets(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	cred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "masked", MetadataJSON: json.RawMessage(`{"owner":"ops"}`),
	})
	masked, err := f.broker.ListCredentialsMasked(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, masked, 1)
	require.Equal(t, cred.ID, masked[0].ID)
	require.Equal(t, SecretMasked, masked[0].SecretMasked)
	require.True(t, masked[0].SecretSet)
	encoded, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), testAWSAccessKeyID)
	require.NotContains(t, string(encoded), testAWSSecretKey)
	require.NotContains(t, string(encoded), "secret_encrypted")

	// Legacy legacy-table write/read paths fail closed after migration marker.
	require.NoError(t, f.vaultSvc.Revoke(ctx, cred.ID))
	_, err = f.broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Tool: "prowler_scan",
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), testAWSAccessKeyID)
	require.NotContains(t, err.Error(), testAWSSecretKey)
}

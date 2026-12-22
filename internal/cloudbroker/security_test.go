package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudtools"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

func u3BrokerWriteInput(credRef, invocation string) MaterializeInput {
	return MaterializeInput{
		EngagementID: "eng-a", RunID: "run-u3-write", NodeID: "node-u3-write",
		InvocationID: invocation, CredentialRef: credRef, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Write: true, Tool: "stratus_run", ActionKey: "technique",
		ArgsJSON: []byte(`{"technique_id":"aws.defense-evasion.cloudtrail-stop"}`),
		ImageRef: "pwnix-cloud-tools:local", ImageDigest: "sha256:u3-e2e",
		NetworkMode: "cloud", SegmentID: "seg-cloud", LabProfile: "lab-cloud",
	}
}

func u3BrokerReadInput(credRef, region string) MaterializeInput {
	return MaterializeInput{
		EngagementID: "eng-a", RunID: "run-u3-read", NodeID: "node-u3-read",
		InvocationID: "inv-u3-read", CredentialRef: credRef, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: region,
		Tool: "prowler_scan",
	}
}

func u3CountSecretUses(t *testing.T, st *store.Store, credentialRef string) int {
	t.Helper()
	var count int
	require.NoError(t, st.DB().QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, credentialRef).Scan(&count))
	return count
}

func u3AssertNoSecretsInApprovalsAndEvents(t *testing.T, st *store.Store, secrets ...string) {
	t.Helper()
	ctx := context.Background()
	approvals, err := st.ListApprovals(ctx, "", "")
	require.NoError(t, err)
	raw, err := json.Marshal(approvals)
	require.NoError(t, err)
	for _, secret := range secrets {
		require.NotContains(t, string(raw), secret, "approval JSON leaked a secret")
	}
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{Limit: 200})
	require.NoError(t, err)
	raw, err = json.Marshal(events)
	require.NoError(t, err)
	for _, secret := range secrets {
		require.NotContains(t, string(raw), secret, "event JSON leaked a secret")
	}
	for _, ev := range events {
		require.NotContains(t, strings.ToLower(ev.PayloadJSON), "secret_access_key")
	}
}

func u3AssertNoPlaintextInTables(t *testing.T, st *store.Store, secrets ...string) {
	t.Helper()
	ctx := context.Background()
	rows, err := st.DB().QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'goose_%'`)
	require.NoError(t, err)
	var tables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, table := range tables {
		q := fmt.Sprintf(`SELECT * FROM %q`, table)
		dataRows, qerr := st.DB().QueryContext(ctx, q)
		require.NoError(t, qerr, q)
		cols, cerr := dataRows.Columns()
		require.NoError(t, cerr)
		for dataRows.Next() {
			values := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range values {
				ptrs[i] = &values[i]
			}
			require.NoError(t, dataRows.Scan(ptrs...))
			for i, value := range values {
				if value == nil {
					continue
				}
				var text string
				switch v := value.(type) {
				case []byte:
					text = string(v)
				case string:
					text = v
				default:
					text = fmt.Sprint(v)
				}
				for _, secret := range secrets {
					require.NotContains(t, text, secret, "table %s column %s leaked secret plaintext", table, cols[i])
				}
			}
		}
		require.NoError(t, dataRows.Err())
		require.NoError(t, dataRows.Close())
	}
}

func TestSecurityU3CloudBrokerSecretLeakScanApprovalsAndScopeFailClosed(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1", "us-west-2"}, nil)
	cred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "u3 write scope", ReadOnly: boolPtr(false),
	})
	secrets := []string{testAWSAccessKeyID, testAWSSecretKey}

	// Read preview never decrypts or records a credential use, and its JSON
	// contains only credential_ref/scope metadata.
	preview, err := f.broker.ValidateMaterialize(ctx, u3BrokerReadInput(cred.ID, "us-west-2"))
	require.NoError(t, err)
	require.False(t, preview.StepUpRequired)
	require.Equal(t, "cloud_read", preview.ActionClass)
	rawPreview, err := json.Marshal(preview)
	require.NoError(t, err)
	for _, secret := range secrets {
		require.NotContains(t, string(rawPreview), secret)
	}
	require.Zero(t, u3CountSecretUses(t, f.st, cred.ID))

	// Read-scope denials fail closed without decrypt/use and never leak secret
	// material in error strings.
	otherCred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "read only", ReadOnly: boolPtr(true),
	})
	roWrite := u3BrokerWriteInput(otherCred.ID, "inv-ro-write")
	_, err = f.broker.ValidateMaterialize(ctx, roWrite)
	require.ErrorIs(t, err, ErrCloudScopeDenied)
	_, err = f.broker.Materialize(ctx, roWrite)
	require.ErrorIs(t, err, ErrCloudScopeDenied)
	require.Zero(t, u3CountSecretUses(t, f.st, otherCred.ID))

	badInputs := []struct {
		name  string
		input MaterializeInput
	}{
		{"region outside scope", u3BrokerReadInput(cred.ID, "eu-west-1")},
		{"account mismatch", func() MaterializeInput {
			in := u3BrokerReadInput(cred.ID, "us-east-1")
			in.CloudAccountID = "999999999999"
			return in
		}()},
		{"provider mismatch", func() MaterializeInput {
			in := u3BrokerReadInput(cred.ID, "us-east-1")
			in.Provider = domain.CloudProviderAzure
			return in
		}()},
		{"cross engagement", func() MaterializeInput {
			in := u3BrokerReadInput(cred.ID, "us-east-1")
			in.EngagementID = "eng-b"
			return in
		}()},
		{"read-only write materialize", u3BrokerWriteInput(otherCred.ID, "inv-ro-write-2")},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			usesBefore := u3CountSecretUses(t, f.st, cred.ID) + u3CountSecretUses(t, f.st, otherCred.ID)
			_, verr := f.broker.ValidateMaterialize(ctx, tc.input)
			require.Error(t, verr)
			for _, secret := range secrets {
				require.NotContains(t, verr.Error(), secret)
			}
			_, merr := f.broker.Materialize(ctx, tc.input)
			require.Error(t, merr)
			for _, secret := range secrets {
				require.NotContains(t, merr.Error(), secret)
			}
			require.Equal(t, usesBefore, u3CountSecretUses(t, f.st, cred.ID)+u3CountSecretUses(t, f.st, otherCred.ID))
		})
	}

	// Stratus cloud_write step-up: request -> approve -> consume -> replay
	// rejected. Tamper/expired are rejected without consuming or decrypting.
	writeIn := u3BrokerWriteInput(cred.ID, "inv-write-1")
	writePreview, err := f.broker.ValidateMaterialize(ctx, writeIn)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotNil(t, writePreview)
	require.True(t, writePreview.StepUpRequired)
	require.Equal(t, []string{"cloud_write"}, step.RequiredClasses)
	require.NotEmpty(t, step.ApprovalID)
	require.Equal(t, "access_key", writePreview.Scope.CredentialType)
	require.Zero(t, u3CountSecretUses(t, f.st, cred.ID))
	approval, err := f.st.GetApproval(ctx, step.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindCloudAction, approval.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.Equal(t, step.ApprovalHash, approval.InvocationHash)
	require.NotContains(t, approval.ProposedActionJSON, testAWSAccessKeyID)
	require.NotContains(t, approval.ProposedActionJSON, testAWSSecretKey)

	require.NoError(t, f.st.DecideApproval(ctx, step.ApprovalID, domain.ApprovalApproved, "ok", testNow))

	// Pending/wrong-run/wrong-node/tampered approvals fail before consume.
	tampered := writeIn
	tampered.ApprovalID = step.ApprovalID
	tampered.ApprovalHash = strings.Repeat("0", 64)
	_, err = f.broker.Materialize(ctx, tampered)
	require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
	wrongRun := writeIn
	wrongRun.ApprovalID = step.ApprovalID
	wrongRun.ApprovalHash = step.ApprovalHash
	wrongRun.RunID = "run-other"
	_, err = f.broker.Materialize(ctx, wrongRun)
	require.Error(t, err)
	still, err := f.st.GetApproval(ctx, step.ApprovalID)
	require.NoError(t, err)
	require.True(t, still.ConsumedAt.IsZero(), "invalid attempts must not burn the approval")
	require.Zero(t, u3CountSecretUses(t, f.st, cred.ID))

	approvedInput := writeIn
	approvedInput.ApprovalID = step.ApprovalID
	approvedInput.ApprovalHash = step.ApprovalHash
	mat, err := f.broker.Materialize(ctx, approvedInput)
	require.NoError(t, err)
	require.NotNil(t, mat)
	require.Equal(t, "123456789012", mat.AccountID)
	require.False(t, mat.ReadOnly)
	require.Equal(t, step.ApprovalID, mat.ApprovalID)
	// Secret material exists only in the transient material file map.
	foundAccess, foundSecret := false, false
	for _, file := range mat.Files {
		if strings.Contains(string(file.Data), testAWSAccessKeyID) {
			foundAccess = true
		}
		if strings.Contains(string(file.Data), testAWSSecretKey) {
			foundSecret = true
		}
	}
	require.True(t, foundAccess)
	require.True(t, foundSecret)
	require.NotContains(t, strings.Join(mapValues(mat.Env), "\n"), testAWSAccessKeyID)
	require.NotContains(t, strings.Join(mapValues(mat.Env), "\n"), testAWSSecretKey)
	matJSON, err := json.Marshal(mat)
	require.NoError(t, err)
	require.NotContains(t, string(matJSON), testAWSAccessKeyID)
	require.NotContains(t, string(matJSON), testAWSSecretKey)
	mat.Zero()
	for _, file := range mat.Files {
		for _, b := range file.Data {
			require.Zero(t, b, "zeroed material must not retain secret bytes")
		}
	}
	consumed, err := f.st.GetApproval(ctx, step.ApprovalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "inv-write-1", consumed.ConsumedRef)
	require.Equal(t, 1, u3CountSecretUses(t, f.st, cred.ID))

	// Replay rejected (single-use) with no further credential use.
	_, err = f.broker.Materialize(ctx, approvedInput)
	require.ErrorIs(t, err, store.ErrApprovalConsumed)
	require.Equal(t, 1, u3CountSecretUses(t, f.st, cred.ID))

	// Expired approval rejected without decrypt/use.
	expIn := u3BrokerWriteInput(cred.ID, "inv-write-expired")
	_, err = f.broker.ValidateMaterialize(ctx, expIn)
	var expStep *StepUpRequiredError
	require.ErrorAs(t, err, &expStep)
	require.NoError(t, f.st.DecideApproval(ctx, expStep.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	f.broker.Now = func() time.Time { return testNow.Add(cloudMaterialApprovalTTL + time.Second) }
	expIn.ApprovalID, expIn.ApprovalHash = expStep.ApprovalID, expStep.ApprovalHash
	_, err = f.broker.Materialize(ctx, expIn)
	require.ErrorIs(t, err, store.ErrApprovalExpired)
	require.Equal(t, 1, u3CountSecretUses(t, f.st, cred.ID))
	f.broker.Now = func() time.Time { return testNow }

	// Rotation invalidates prior approval hashes and bumps bound version.
	rotIn := u3BrokerWriteInput(cred.ID, "inv-write-rot")
	_, err = f.broker.ValidateMaterialize(ctx, rotIn)
	var rotStep *StepUpRequiredError
	require.ErrorAs(t, err, &rotStep)
	require.NoError(t, f.st.DecideApproval(ctx, rotStep.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	f.vaultSvc.Now = func() time.Time { return testNow.Add(time.Minute) }
	rot, err := f.broker.Rotate(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, "2", rot.Version)
	rotIn.ApprovalID, rotIn.ApprovalHash = rotStep.ApprovalID, rotStep.ApprovalHash
	_, err = f.broker.Materialize(ctx, rotIn)
	require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
	rotApproval, err := f.st.GetApproval(ctx, rotStep.ApprovalID)
	require.NoError(t, err)
	require.True(t, rotApproval.ConsumedAt.IsZero())

	// Endpoint allowlist rejects non-allowlisted/public research endpoints.
	require.ErrorIs(t, f.broker.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://evil.example.com"), ErrEndpointDenied)
	require.ErrorIs(t, f.broker.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "http://169.254.169.254"), ErrEndpointDenied)
	enumManifest, ok := toolcatalog.Get("cloud_enum_scan")
	require.True(t, ok)
	require.Equal(t, cloudtools.ResearchCloudStorageHosts(), enumManifest.ResearchHosts)
	require.False(t, cloudtools.MatchResearchCloudStorageHost("evil.example.com"))
	require.False(t, cloudtools.MatchResearchCloudStorageHost("169.254.169.254"))
	require.False(t, cloudtools.MatchResearchCloudStorageHost("metadata.google.internal"))

	// Masked list/preview/approval/event JSON must not contain key material;
	// revoked credentials fail closed.
	masked, err := f.broker.ListCredentialsMasked(ctx, "eng-a")
	require.NoError(t, err)
	rawMasked, err := json.Marshal(masked)
	require.NoError(t, err)
	for _, secret := range secrets {
		require.NotContains(t, string(rawMasked), secret)
	}
	u3AssertNoSecretsInApprovalsAndEvents(t, f.st, secrets...)
	u3AssertNoPlaintextInTables(t, f.st, secrets...)

	require.NoError(t, f.broker.Revoke(ctx, cred.ID))
	revokedIn := u3BrokerReadInput(cred.ID, "us-east-1")
	_, err = f.broker.ValidateMaterialize(ctx, revokedIn)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrCloudScopeDenied)
	_, err = f.broker.Materialize(ctx, revokedIn)
	require.Error(t, err)
	for _, secret := range secrets {
		require.NotContains(t, err.Error(), secret)
	}
	credAfter, err := f.st.GetCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, credAfter.Status)
	u3AssertNoPlaintextInTables(t, f.st, secrets...)

	// Checkpoint and scan raw SQLite/WAL bytes; no plaintext may exist outside
	// the vault's encrypted blob.
	assertNoPlaintextInDB(t, f.dbPath, secrets...)
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestSecurityU3MigratedLegacyCloudCredentialWorksWithCredentialRef(t *testing.T) {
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

	_, legacyCreds := seedLegacyCloud(t, st, sealer, "eng-a")
	rawAttrs, err := json.Marshal(map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1", "us-west-2"},
	})
	require.NoError(t, err)
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{
		ID: "asset-legacy-aws", EngagementID: "eng-a", Kind: domain.AssetCloudResource,
		Name: "123456789012", AttributesJSON: string(rawAttrs),
		CreatedAt: testNow, UpdatedAt: testNow,
	}))

	first, err := broker.MigrateLegacyCloudCredentials(ctx)
	require.NoError(t, err)
	require.False(t, first.AlreadyMigrated)
	require.Equal(t, 3, first.MigratedCredentials)
	second, err := broker.MigrateLegacyCloudCredentials(ctx)
	require.NoError(t, err)
	require.True(t, second.AlreadyMigrated, "migration must be idempotent")
	scopes, err := st.ListCloudAccountScopesByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, scopes, 3, "second migration must not duplicate scopes")
	var awsRef string
	for _, scope := range scopes {
		if scope.Provider == string(domain.CloudProviderAWS) && scope.AccountID == "123456789012" {
			awsRef = scope.CredentialRef
		}
	}
	require.NotEmpty(t, awsRef)
	require.NotEqual(t, awsRef, legacyCreds[0].ID, "migrated credential is a new vault credential_ref")

	mat, err := broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", RunID: "run-migrate", NodeID: "node-migrate",
		InvocationID: "inv-migrate", CredentialRef: awsRef,
		CloudAccountID: "legacy-acct-eng-a", Provider: domain.CloudProviderAWS,
		Region: "us-west-2", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.NotNil(t, mat)
	require.Equal(t, "123456789012", mat.AccountID)
	require.Equal(t, "us-west-2", mat.Region)
	require.NotEmpty(t, mat.Files)
	found := false
	for _, file := range mat.Files {
		if strings.Contains(string(file.Data), testAWSSecretKey) {
			found = true
		}
	}
	require.True(t, found, "migrated credential must resolve only into the transient file map")
	mat.Zero()

	// No plaintext in legacy/vault rows, events, approvals or raw DB/WAL bytes.
	secrets := []string{testAWSAccessKeyID, testAWSSecretKey, "azure-secret-value", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"}
	u3AssertNoSecretsInApprovalsAndEvents(t, st, secrets...)
	u3AssertNoPlaintextInTables(t, st, secrets...)
	assertNoPlaintextInDB(t, dbPath, secrets...)

	// Legacy writes remain retired after migration (no duplicate store).
	require.ErrorIs(t, st.CreateCloudAccount(ctx, domain.CloudAccount{
		ID: "legacy-after-marker", EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "x", Enabled: true,
	}), store.ErrLegacyCloudStoreRetired)
	legacyBroker := NewBroker(st, sealer)
	legacyBroker.Now = func() time.Time { return testNow }
	_, err = legacyBroker.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: "legacy-acct-eng-a",
		CredentialID: "legacy-aws", Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.ErrorIs(t, err, store.ErrLegacyCloudStoreRetired)

	// Revoked migrated credential fails closed.
	require.NoError(t, broker.Revoke(ctx, awsRef))
	_, err = broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", RunID: "run-migrate-2", InvocationID: "inv-migrate-2",
		CredentialRef: awsRef, CloudAccountID: "legacy-acct-eng-a",
		Provider: domain.CloudProviderAWS, Region: "us-west-2", Tool: "prowler_scan",
	})
	require.Error(t, err)
	require.False(t, errors.Is(err, nil))
}

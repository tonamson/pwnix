package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func TestVaultPreviewAndLeaseEnforceReadOnlyWriteIntent(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1", "us-west-2"}, nil)
	cred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "read-only", ReadOnly: boolPtr(true),
	})

	preview, err := f.broker.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: "123456789012", CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.True(t, preview.ReadOnly)
	require.Equal(t, []string{"cloud_read"}, preview.AllowedActions)
	require.NotContains(t, preview.AllowedActions, "cloud_write")

	// Write preview and lease resolution fail closed before decrypt/use.
	_, err = f.broker.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: "123456789012", CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1", Tool: "stratus_run", Write: true,
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)
	_, err = f.broker.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: "123456789012", CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, Region: "us-east-1", Purpose: "cloud_tool:pacu_action", Write: true,
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)
	_, err = f.broker.Materialize(ctx, MaterializeInput{
		EngagementID: "eng-a", RunID: "run-ro", NodeID: "node-ro", InvocationID: "inv-ro",
		CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "us-east-1", Tool: "pacu_action", Write: true,
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	var uses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, cred.ID).Scan(&uses))
	require.Zero(t, uses, "read-only write denial must not decrypt or record credential use")

	// Read lease still works with the read-only scope.
	lease, err := f.broker.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: "123456789012", CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, Region: "us-east-1", Purpose: "cloud_tool:prowler_scan",
	})
	require.NoError(t, err)
	require.NotNil(t, lease)
}

func TestVaultMaterializeApprovalBindsRunNodeAndPolicyBeforeConsume(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"}, nil)
	cred := f.addCredential(t, AddCredentialInput{
		EngagementID: "eng-a", Label: "write", ReadOnly: boolPtr(false),
	})
	base := MaterializeInput{
		EngagementID: "eng-a", RunID: "run-A", NodeID: "node-A", InvocationID: "inv-A",
		CredentialRef: cred.ID, CloudAccountID: "123456789012",
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Write: true, Tool: "stratus_run", ActionKey: "_default",
		LabProfile: "lab-cloud", LabOnly: true,
		ArgsJSON: []byte(`{"technique_id":"aws.defense-evasion.cloudtrail-stop"}`),
		ImageRef: "pwnix-cloud-tools:local", ImageDigest: "sha256:abc", NetworkMode: "cloud_lab",
	}
	basePreview, err := f.broker.prepareMaterialPreview(ctx, base, false)
	require.NoError(t, err)
	require.True(t, basePreview.StepUpRequired)

	for name, mutate := range map[string]func(*MaterializeInput){
		"run":         func(in *MaterializeInput) { in.RunID = "run-B" },
		"node":        func(in *MaterializeInput) { in.NodeID = "node-B" },
		"lab-profile": func(in *MaterializeInput) { in.LabProfile = "lab-isolated" },
		"lab-only":    func(in *MaterializeInput) { in.LabOnly = false },
	} {
		mut := base
		mutate(&mut)
		prev, err := f.broker.prepareMaterialPreview(ctx, mut, false)
		require.NoError(t, err, name)
		require.NotEqual(t, basePreview.ApprovalHash, prev.ApprovalHash, "approval hash must bind %s", name)
	}

	// A wrong-run approval whose stored hash matches the requested run must
	// fail ownership validation BEFORE ConsumeApproval (no burned approval).
	wrongRun := base
	wrongRun.RunID = "run-B"
	prevB, err := f.broker.prepareMaterialPreview(ctx, wrongRun, false)
	require.NoError(t, err)
	wrongRunApproval := domain.Approval{
		ID: "appr-wrong-run", EngagementID: "eng-a", ApprovalKind: domain.ApprovalKindCloudAction,
		RunID: "run-A", NodeID: wrongRun.NodeID, InvocationHash: prevB.ApprovalHash,
		Status: domain.ApprovalApproved, RequestedAt: testNow, ExpiresAt: testNow.Add(cloudMaterialApprovalTTL),
	}
	require.NoError(t, f.st.RequestApproval(ctx, wrongRunApproval))
	_, err = f.broker.Materialize(ctx, withApproval(wrongRun, wrongRunApproval.ID, prevB.ApprovalHash))
	require.ErrorIs(t, err, store.ErrApprovalInvalid)
	got, err := f.st.GetApproval(ctx, wrongRunApproval.ID)
	require.NoError(t, err)
	require.True(t, got.ConsumedAt.IsZero(), "invalid run approval must not be consumed")
	require.Empty(t, got.ConsumedRef)

	// Wrong node, wrong engagement, wrong kind, pending and expired approvals
	// fail before consume and never decrypt.
	prevA, err := f.broker.prepareMaterialPreview(ctx, base, false)
	require.NoError(t, err)
	cases := []struct {
		name     string
		approval domain.Approval
		input    MaterializeInput
		want     error
	}{
		{
			name: "wrong-node",
			approval: domain.Approval{
				ID: "appr-wrong-node", EngagementID: "eng-a", ApprovalKind: domain.ApprovalKindCloudAction,
				RunID: base.RunID, NodeID: "node-other", InvocationHash: prevA.ApprovalHash,
				Status: domain.ApprovalApproved, RequestedAt: testNow, ExpiresAt: testNow.Add(cloudMaterialApprovalTTL),
			},
			input: base, want: store.ErrApprovalInvalid,
		},
		{
			name: "wrong-engagement",
			approval: domain.Approval{
				ID: "appr-wrong-eng", EngagementID: "eng-b", ApprovalKind: domain.ApprovalKindCloudAction,
				RunID: base.RunID, NodeID: base.NodeID, InvocationHash: prevA.ApprovalHash,
				Status: domain.ApprovalApproved, RequestedAt: testNow, ExpiresAt: testNow.Add(cloudMaterialApprovalTTL),
			},
			input: base, want: store.ErrApprovalInvalid,
		},
		{
			name: "wrong-kind",
			approval: domain.Approval{
				ID: "appr-wrong-kind", EngagementID: "eng-a", ApprovalKind: domain.ApprovalKindToolInvocation,
				RunID: base.RunID, NodeID: base.NodeID, InvocationHash: prevA.ApprovalHash,
				Status: domain.ApprovalApproved, RequestedAt: testNow, ExpiresAt: testNow.Add(cloudMaterialApprovalTTL),
			},
			input: base, want: store.ErrApprovalInvalid,
		},
		{
			name: "pending",
			approval: domain.Approval{
				ID: "appr-pending", EngagementID: "eng-a", ApprovalKind: domain.ApprovalKindCloudAction,
				RunID: base.RunID, NodeID: base.NodeID, InvocationHash: prevA.ApprovalHash,
				Status: domain.ApprovalPending, RequestedAt: testNow, ExpiresAt: testNow.Add(cloudMaterialApprovalTTL),
			},
			input: base, want: store.ErrApprovalInvalid,
		},
		{
			name: "expired",
			approval: domain.Approval{
				ID: "appr-expired", EngagementID: "eng-a", ApprovalKind: domain.ApprovalKindCloudAction,
				RunID: base.RunID, NodeID: base.NodeID, InvocationHash: prevA.ApprovalHash,
				Status: domain.ApprovalApproved, RequestedAt: testNow, ExpiresAt: testNow.Add(-time.Second),
			},
			input: base, want: store.ErrApprovalExpired,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, f.st.RequestApproval(ctx, tc.approval))
			_, err := f.broker.Materialize(ctx, withApproval(tc.input, tc.approval.ID, prevA.ApprovalHash))
			require.ErrorIs(t, err, tc.want)
			row, gerr := f.st.GetApproval(ctx, tc.approval.ID)
			require.NoError(t, gerr)
			require.True(t, row.ConsumedAt.IsZero(), "%s must not be consumed", tc.name)
			require.Empty(t, row.ConsumedRef)
		})
	}
	var uses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, cred.ID).Scan(&uses))
	require.Zero(t, uses)

	// Valid run/node approval succeeds and consumes exactly once.
	validPreview, err := f.broker.ValidateMaterialize(ctx, base)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NoError(t, f.st.DecideApproval(ctx, step.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	mat, err := f.broker.Materialize(ctx, withApproval(base, step.ApprovalID, step.ApprovalHash))
	require.NoError(t, err)
	require.NotNil(t, mat)
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, cred.ID).Scan(&uses))
	require.Equal(t, 1, uses)
	mat.Zero()
	_ = validPreview
}

func TestVaultScopeRulesEnforcedOnResolvedEndpoint(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"},
		map[string]any{"cloud_endpoint": "https://cloud.example.com"})
	require.NoError(t, f.st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{"aws":["https://cloud.example.com"]}`),
		LabCloudEnabled:       false, AllowInsecureLabEndpoints: false,
		CredentialTTLSeconds: 300, RateLimit: domain.DefaultCloudRatePolicy(), UpdatedAt: testNow,
	}))
	cred := f.addCredential(t, AddCredentialInput{EngagementID: "eng-a", Label: "scoped"})
	require.NoError(t, f.st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "rule-cloud", EngagementID: "eng-a", Type: domain.ScopeDomain,
		Value: "other.example.com", Ports: "443", CreatedAt: testNow,
	}))
	_, err := f.broker.ResolveScope(ctx, "eng-a", cred.ID, "aws")
	require.ErrorIs(t, err, ErrEndpointDenied)

	require.NoError(t, f.st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "rule-cloud-ok", EngagementID: "eng-a", Type: domain.ScopeDomain,
		Value: "cloud.example.com", Ports: "443", CreatedAt: testNow,
	}))
	_, err = f.broker.ResolveScope(ctx, "eng-a", cred.ID, "aws")
	require.NoError(t, err)
}

func TestVaultRevokeRotateOwnershipAndValidateTargets(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"}, nil)
	cred := f.addCredential(t, AddCredentialInput{EngagementID: "eng-a", Label: "owned"})

	_, err := f.broker.Rotate(ctx, cred.ID, "eng-b")
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	err = f.broker.Revoke(ctx, cred.ID, "eng-b")
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	// Correct ownership works.
	rot, err := f.broker.Rotate(ctx, cred.ID, "eng-a")
	require.NoError(t, err)
	require.Equal(t, "2", rot.Version)
	require.NoError(t, f.broker.Revoke(ctx, cred.ID, "eng-a"))

	assets, err := f.st.ListAssetsByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	valid := MaterializeTarget{Provider: "aws", Account: "123456789012", Region: "us-east-1"}
	require.NoError(t, ValidateTargets(nil, assets, []MaterializeTarget{valid}))
	noRegion := valid
	noRegion.Region = ""
	require.ErrorIs(t, ValidateTargets(nil, assets, []MaterializeTarget{noRegion}), ErrCloudScopeDenied)
	rules := []domain.ScopeRule{{ID: "r1", EngagementID: "eng-a", Type: domain.ScopeDomain, Value: "cloud.example.com", Ports: "443"}}
	require.ErrorIs(t, ValidateTargets(rules, assets, []MaterializeTarget{valid}), ErrEndpointDenied)
	withEndpoint := valid
	withEndpoint.Endpoint = "https://cloud.example.com"
	require.NoError(t, ValidateTargets(rules, assets, []MaterializeTarget{withEndpoint}))
	outOfScope := withEndpoint
	outOfScope.Endpoint = "https://evil.example.com"
	require.ErrorIs(t, ValidateTargets(rules, assets, []MaterializeTarget{outOfScope}), ErrCloudScopeDenied)
}

func TestVaultAccountRoutesAfterMigrationMarker(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "123456789012", []string{"us-east-1"}, nil)
	res, err := MigrateLegacyCloudCredentials(ctx, f.st, f.vaultSvc, f.sealer)
	require.NoError(t, err)
	require.False(t, res.LegacyTablesAbsent)
	migrated, err := f.st.IsCloudLegacyMigrated(ctx)
	require.NoError(t, err)
	require.True(t, migrated)

	acct, err := f.broker.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", DisplayName: "Vault account",
		Regions: []string{"us-east-1"}, Enabled: true,
	})
	require.NoError(t, err)
	require.NotEmpty(t, acct.ID)
	// Account-only rows have no cloud_account_scopes rows yet; duplicate
	// detection must include them instead of scanning scopes only.
	scopeRows, err := f.st.ListCloudAccountScopesByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Empty(t, scopeRows)
	_, err = f.broker.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", Enabled: true,
	})
	require.ErrorIs(t, err, store.ErrConflict)

	cred, err := f.broker.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, Label: "vault account cred",
		CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON:     awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)
	require.Equal(t, acct.ID, cred.CloudAccountID)

	list, err := f.broker.ListAccounts(ctx, "eng-a")
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, acct.ID, list[0].ID)
	require.Equal(t, []string{"us-east-1"}, list[0].Regions)

	// Legacy credential table retirement guard stays intact.
	require.ErrorIs(t, f.st.CreateCloudCredential(ctx, domain.CloudCredential{
		ID: "legacy-after", EngagementID: "eng-a", CloudAccountID: acct.ID,
		Provider: domain.CloudProviderAWS, CredentialType: CredentialTypeAWSAccessKey,
		SecretEncrypted: []byte{1, 2, 3}, Status: domain.CloudCredentialStatusActive,
		CreatedAt: testNow, UpdatedAt: testNow,
	}), store.ErrLegacyCloudStoreRetired)

	// Missing/foreign account credential creation fails closed.
	otherCredInput := AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: "missing-account",
		CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON:     awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	}
	_, err = f.broker.AddCredential(ctx, otherCredInput)
	require.ErrorIs(t, err, ErrAccountDenied)
	require.ErrorIs(t, err, store.ErrNotFound)
	foreignInput := otherCredInput
	foreignInput.EngagementID = "eng-b"
	foreignInput.CloudAccountID = acct.ID
	foreignInput.Provider = domain.CloudProviderAWS
	foreignInput.AccountID = "123456789012"
	foreignInput.Regions = []string{"us-east-1"}
	_, err = f.broker.AddCredential(ctx, foreignInput)
	require.ErrorIs(t, err, ErrAccountDenied)

	// Wrong-engagement delete cannot remove the account.
	err = f.broker.DeleteAccount(ctx, "eng-b", acct.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NoError(t, f.broker.DeleteAccount(ctx, "eng-a", acct.ID))
	list, err = f.broker.ListAccounts(ctx, "eng-a")
	require.NoError(t, err)
	require.Empty(t, list)
	stored, err := f.st.GetCredential(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, stored.Status)
	_, err = f.st.GetCloudAccountScope(ctx, cred.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_ = errors.Is
	_ = json.Marshal
}

func TestVaultCredentialBindsSelectedAccountAndRegions(t *testing.T) {
	ctx := context.Background()
	f := newVaultBrokerFixture(t)
	f.seedCloudTopology(t, "eng-a", "aws", "111111111111", []string{"us-east-1"}, nil)
	acct, err := f.broker.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "111111111111", DisplayName: "Selected vault account",
		Regions: []string{"us-east-1"}, Enabled: true,
	})
	require.NoError(t, err)
	base := AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, Provider: domain.CloudProviderAWS,
		CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON:     awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
		Label:          "bound credential", ReadOnly: boolPtr(true),
	}

	// A metadata account_id that differs from the selected account must be
	// denied instead of being copied into metadata/scopes.
	mismatchMeta := base
	mismatchMeta.MetadataJSON = json.RawMessage(`{"account_id":"222222222222"}`)
	_, err = f.broker.AddCredential(ctx, mismatchMeta)
	require.ErrorIs(t, err, ErrAccountDenied)
	// An explicit input AccountID must also match the selected account.
	mismatchInput := base
	mismatchInput.AccountID = "222222222222"
	_, err = f.broker.AddCredential(ctx, mismatchInput)
	require.ErrorIs(t, err, ErrAccountDenied)
	// Regions must stay inside the selected account's allowed regions.
	for _, regions := range [][]string{{"us-west-2"}, {"us-east-1", "us-west-2"}} {
		escalated := base
		escalated.Regions = regions
		_, err = f.broker.AddCredential(ctx, escalated)
		require.ErrorIs(t, err, ErrAccountDenied)
	}
	scopeRows, err := f.st.ListCloudAccountScopesByEngagement(ctx, "eng-a")
	require.NoError(t, err)
	require.Empty(t, scopeRows, "denied credential creation must not persist scope rows")
	masked, err := f.vaultSvc.ListMasked(ctx, "eng-a")
	require.NoError(t, err)
	require.Empty(t, masked, "denied credential creation must not persist vault credentials")

	// Matching account/region succeeds and keeps response, metadata and scope
	// row on the selected account.
	matching := base
	matching.AccountID = "111111111111"
	matching.Regions = []string{"us-east-1"}
	matching.MetadataJSON = json.RawMessage(`{"account_id":"111111111111","owner":"lab"}`)
	cred, err := f.broker.AddCredential(ctx, matching)
	require.NoError(t, err)
	require.Equal(t, acct.ID, cred.CloudAccountID)

	scopeRow, err := f.st.GetCloudAccountScope(ctx, cred.ID)
	require.NoError(t, err)
	require.Equal(t, "111111111111", scopeRow.AccountID)
	require.Equal(t, acct.ID, scopeRow.LegacyCloudAccountID)
	var scopeRegions []string
	require.NoError(t, json.Unmarshal([]byte(scopeRow.RegionsJSON), &scopeRegions))
	require.Equal(t, []string{"us-east-1"}, scopeRegions)

	for _, raw := range []json.RawMessage{cred.MetadataJSON, json.RawMessage(mustStoredCredentialMetadata(t, f, cred.ID))} {
		var meta map[string]any
		require.NoError(t, json.Unmarshal(raw, &meta))
		require.Equal(t, "111111111111", meta["account_id"])
		require.Equal(t, acct.ID, meta["legacy_cloud_account_id"])
		var regions []string
		rawRegions, err := json.Marshal(meta["regions"])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(rawRegions, &regions))
		require.Equal(t, []string{"us-east-1"}, regions)
	}
	resolved, err := f.broker.ResolveScope(ctx, "eng-a", cred.ID, "aws")
	require.NoError(t, err)
	require.Equal(t, "111111111111", resolved.AccountID)
	require.Equal(t, acct.ID, resolved.CloudAccountID)
	require.Equal(t, []string{"us-east-1"}, resolved.Regions)
	require.True(t, resolved.ReadOnly)
}

func mustStoredCredentialMetadata(t *testing.T, f *vaultBrokerFixture, credentialID string) string {
	t.Helper()
	cred, err := f.st.GetCredential(context.Background(), credentialID)
	require.NoError(t, err)
	return cred.MetadataJSON
}

func TestLegacyResolveLeaseEnforcesReadOnlyWriteIntent(t *testing.T) {
	ctx := context.Background()
	st, _ := newBrokerTestStore(t)
	sealer := newTestSealer(t)
	b := newTestBroker(t, st, sealer)
	createTestEngagement(t, st, "eng-a")
	acct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "111122223333", "us-east-1")
	cred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, Label: "legacy read-only",
		CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON:     awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
		MetadataJSON:   json.RawMessage(`{"read_only":true}`),
	})
	require.NoError(t, err)
	counted := &countingBackend{inner: newStoreBackend(st, sealer)}
	b.Backend = counted

	preview, err := b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.NoError(t, err)
	require.True(t, preview.ReadOnly)
	require.Equal(t, []string{"cloud_read"}, preview.AllowedActions)
	_, err = b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1", Write: true,
	})
	require.ErrorIs(t, err, ErrCloudScopeDenied)

	resolve := ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, Region: "us-east-1", Purpose: "pacu_action", Write: true,
	}
	lease, err := b.ResolveLease(ctx, resolve)
	require.ErrorIs(t, err, ErrCloudScopeDenied)
	require.Nil(t, lease)
	_, _, decryptCalls, recordCalls := counted.counts()
	require.Zero(t, decryptCalls, "read-only write denial must fail before decrypt")
	require.Zero(t, recordCalls, "read-only write denial must fail before recording a use")
	require.Zero(t, countCredentialUses(t, st, cred.ID))

	resolve.Write = false
	resolve.Purpose = "prowler_scan"
	lease, err = b.ResolveLease(ctx, resolve)
	require.NoError(t, err)
	require.NotNil(t, lease)
	_, _, decryptCalls, recordCalls = counted.counts()
	require.Equal(t, 1, decryptCalls)
	require.Equal(t, 1, recordCalls)
	require.Equal(t, 1, countCredentialUses(t, st, cred.ID))
}

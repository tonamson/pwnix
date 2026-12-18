package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func countCredentialUses(t *testing.T, st *store.Store, credentialID string) int {
	t.Helper()
	var count int
	require.NoError(t, st.DB().QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM cloud_credential_uses WHERE credential_id=?`, credentialID).Scan(&count))
	return count
}

// fixedMetadataBackend serves caller-supplied credential metadata without a
// database, allowing tests to exercise ownership/provider mismatch checks.
type fixedMetadataBackend struct {
	meta *CredentialMetadata
	err  error
}

func (f fixedMetadataBackend) PreviewCredentialMetadata(context.Context, string, string) (*CredentialMetadata, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.meta == nil {
		return nil, store.ErrNotFound
	}
	cp := *f.meta
	cp.MetadataJSON = append([]byte(nil), f.meta.MetadataJSON...)
	return &cp, nil
}

func (fixedMetadataBackend) CheckCredentialActive(context.Context, string, string) error {
	return errors.New("unexpected CheckCredentialActive call")
}

func (fixedMetadataBackend) DecryptCredential(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("unexpected DecryptCredential call")
}

func (fixedMetadataBackend) RecordUse(context.Context, domain.CloudCredentialUse) error {
	return errors.New("unexpected RecordUse call")
}

func previewFixture(t *testing.T) (*store.Store, *Broker, *countingBackend, *domain.CloudAccount, *domain.CloudCredential) {
	t.Helper()
	st, _ := newBrokerTestStore(t)
	b := newTestBroker(t, st, newTestSealer(t))
	createTestEngagement(t, st, "eng-a")
	createTestEngagement(t, st, "eng-b")
	acct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "111122223333", "us-east-1", "us-west-2")
	cred, err := b.AddCredential(context.Background(), AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, Label: "lab read",
		CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON:     awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
		MetadataJSON:   json.RawMessage(`{"scope":"read"}`),
	})
	require.NoError(t, err)
	counted := &countingBackend{inner: newStoreBackend(st, b.Sealer)}
	b.Backend = counted
	return st, b, counted, acct, cred
}

func TestPreviewScopeValidAndZeroDecryptUse(t *testing.T) {
	ctx := context.Background()
	st, b, counted, acct, cred := previewFixture(t)

	preview, err := b.PreviewScope(ctx, PreviewInput{
		EngagementID:    "eng-a",
		CloudAccountID:  acct.ID,
		CredentialID:    cred.ID,
		Provider:        domain.CloudProviderAWS,
		RequestedRegion: "us-west-2",
		Purpose:         "audit",
		Tool:            "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, acct.ID, preview.CloudAccountID)
	require.Equal(t, acct.ID, preview.ResolvedCloudContext.CloudAccountID)
	require.Equal(t, domain.CloudProviderAWS, preview.Provider)
	require.Equal(t, "111122223333", preview.ProviderAccountID)
	require.Equal(t, []string{"us-east-1", "us-west-2"}, preview.Regions)
	require.Equal(t, "us-west-2", preview.Region)
	require.Equal(t, "https://sts.amazonaws.com", preview.Endpoint)
	require.Equal(t, cred.ID, preview.CredentialID)
	require.Equal(t, CredentialTypeAWSAccessKey, preview.CredentialType)
	require.True(t, preview.SecretSet)
	require.False(t, preview.LabCloudRequired)
	require.Equal(t, domain.DefaultCloudRatePolicy(), preview.RatePolicy)

	previewCalls, _, decryptCalls, recordCalls := counted.counts()
	require.Equal(t, 1, previewCalls)
	require.Zero(t, decryptCalls, "PreviewScope must never decrypt secrets")
	require.Zero(t, recordCalls, "PreviewScope must never record credential uses")
	require.Zero(t, countCredentialUses(t, st, cred.ID))

	// Empty requested region resolves deterministically to the first account
	// region.
	preview, err = b.PreviewScope(ctx, PreviewInput{
		EngagementID:   "eng-a",
		CloudAccountID: acct.ID,
		CredentialID:   cred.ID,
		Provider:       domain.CloudProviderAWS,
	})
	require.NoError(t, err)
	require.Equal(t, "us-east-1", preview.Region)
	previewCalls, _, decryptCalls, recordCalls = counted.counts()
	require.Equal(t, 2, previewCalls)
	require.Zero(t, decryptCalls)
	require.Zero(t, recordCalls)
	require.Zero(t, countCredentialUses(t, st, cred.ID))

	// The returned regions slice is a copy, not shared with the stored account.
	preview.Regions[0] = "mutated"
	reloaded, err := b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.NoError(t, err)
	require.Equal(t, "us-east-1", reloaded.Regions[0])

	// Custom rate policy is returned from cloud_settings.
	require.NoError(t, st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		CredentialTTLSeconds:  300,
		RateLimit:             domain.CloudRatePolicy{RequestsPerMinute: 120, Burst: 20, MaxConcurrent: 4},
		UpdatedAt:             testNow,
	}))
	reloaded, err = b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.NoError(t, err)
	require.Equal(t, domain.CloudRatePolicy{RequestsPerMinute: 120, Burst: 20, MaxConcurrent: 4}, reloaded.RatePolicy)
}

func TestPreviewScopeNeverDecryptsCorruptedCiphertext(t *testing.T) {
	ctx := context.Background()
	st, _ := newBrokerTestStore(t)
	sealer := newTestSealer(t)
	b := newTestBroker(t, st, sealer)
	createTestEngagement(t, st, "eng-a")
	acct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "111122223333", "us-east-1")

	// Store a credential whose ciphertext cannot be decrypted. PreviewScope
	// succeeds (metadata only) while ResolveLease fails closed.
	cred := domain.CloudCredential{
		ID: "cred-corrupt", EngagementID: "eng-a", CloudAccountID: acct.ID,
		Provider: domain.CloudProviderAWS, Label: "corrupt", CredentialType: CredentialTypeAWSAccessKey,
		SecretEncrypted: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
		MetadataJSON:    json.RawMessage(`{}`), Status: domain.CloudCredentialStatusActive,
		CreatedAt: testNow, UpdatedAt: testNow,
	}
	require.NoError(t, st.CreateCloudCredential(ctx, cred))

	preview, err := b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.NoError(t, err)
	require.Equal(t, cred.ID, preview.CredentialID)
	require.True(t, preview.SecretSet)
	require.Zero(t, countCredentialUses(t, st, cred.ID))

	lease, err := b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Endpoint: "https://sts.amazonaws.com", Purpose: "scan",
	})
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Nil(t, lease)
	require.Zero(t, countCredentialUses(t, st, cred.ID))
}

func TestPreviewScopeDenials(t *testing.T) {
	ctx := context.Background()
	st, b, counted, acct, cred := previewFixture(t)
	createTestEngagement(t, st, "eng-c")

	// A second AWS account in the same engagement with its own credential.
	acct2 := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "444455556666", "us-east-1")
	cred2, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct2.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)

	// Credential in another engagement.
	otherAcct := addTestAccount(t, b, "eng-b", domain.CloudProviderAWS, "222233334444", "us-east-1")
	otherCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-b", CloudAccountID: otherAcct.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)

	// Revoked credential.
	revoked, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct2.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)
	require.NoError(t, b.RevokeCredential(ctx, "eng-a", revoked.ID))

	// Disabled account with an existing credential (account disabled after
	// credential creation).
	disabledAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "555566667777", "us-east-1")
	disabledCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: disabledAcct.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `UPDATE cloud_accounts SET enabled=0 WHERE id=?`, disabledAcct.ID)
	require.NoError(t, err)

	// Account with no configured regions.
	noRegionAcct, err := b.AddAccount(ctx, domain.CloudAccount{
		EngagementID: "eng-a", Provider: domain.CloudProviderAWS, AccountID: "666677778888", Enabled: true,
	})
	require.NoError(t, err)
	noRegionCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: noRegionAcct.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)

	cases := []struct {
		name      string
		input     PreviewInput
		sentinels []error
	}{
		{
			name:      "wrong engagement account",
			input:     PreviewInput{EngagementID: "eng-c", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrAccountDenied},
		},
		{
			name:      "missing account",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: "missing", CredentialID: cred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrAccountDenied},
		},
		{
			name:      "disabled account",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: disabledAcct.ID, CredentialID: disabledCred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrAccountDenied},
		},
		{
			name:      "provider mismatch",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAzure},
			sentinels: []error{ErrAccountDenied, ErrScopePreviewInvalid},
		},
		{
			name:      "invalid provider",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: "oracle"},
			sentinels: []error{ErrScopePreviewInvalid},
		},
		{
			name:      "missing credential",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: "missing-cred", Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrCredentialUnavailable},
		},
		{
			name:      "credential from another engagement",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: otherCred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrCredentialUnavailable},
		},
		{
			name:      "credential belongs to another account",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred2.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrCredentialUnavailable},
		},
		{
			name:      "revoked credential",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct2.ID, CredentialID: revoked.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrCredentialUnavailable},
		},
		{
			name:      "region not allowed",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAWS, RequestedRegion: "eu-west-1"},
			sentinels: []error{ErrScopePreviewInvalid, ErrAccountDenied},
		},
		{
			name:      "region control characters",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1\n"},
			sentinels: []error{ErrScopePreviewInvalid},
		},
		{
			name:      "account has no regions",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: noRegionAcct.ID, CredentialID: noRegionCred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrScopePreviewInvalid, ErrAccountDenied},
		},
		{
			name:      "empty engagement id",
			input:     PreviewInput{CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrScopePreviewInvalid},
		},
		{
			name:      "empty account id",
			input:     PreviewInput{EngagementID: "eng-a", CredentialID: cred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrScopePreviewInvalid},
		},
		{
			name:      "empty credential id",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrScopePreviewInvalid},
		},
		{
			name:      "control character in purpose",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAWS, Purpose: "bad\npurpose"},
			sentinels: []error{ErrScopePreviewInvalid},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			preview, err := b.PreviewScope(ctx, tc.input)
			require.Error(t, err)
			require.Nil(t, preview)
			for _, sentinel := range tc.sentinels {
				require.ErrorIs(t, err, sentinel)
			}
		})
	}

	// Metadata-provider mismatch from backend never decrypts.
	badMeta := &CredentialMetadata{
		ID: cred.ID, EngagementID: "eng-a", CloudAccountID: acct.ID,
		Provider: domain.CloudProviderAzure, CredentialType: CredentialTypeAWSAccessKey,
		Status: domain.CloudCredentialStatusActive, HasSecret: true, UpdatedAt: testNow,
	}
	badBackend := &countingBackend{inner: fixedMetadataBackend{meta: badMeta}}
	orig := b.Backend
	b.Backend = badBackend
	_, err = b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	_, _, decryptCalls, recordCalls := badBackend.counts()
	require.Zero(t, decryptCalls)
	require.Zero(t, recordCalls)
	b.Backend = orig

	// Metadata with no secret set fails closed.
	noSecretMeta := *badMeta
	noSecretMeta.Provider = domain.CloudProviderAWS
	noSecretMeta.HasSecret = false
	noSecretBackend := &countingBackend{inner: fixedMetadataBackend{meta: &noSecretMeta}}
	b.Backend = noSecretBackend
	_, err = b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	_, _, decryptCalls, recordCalls = noSecretBackend.counts()
	require.Zero(t, decryptCalls)
	require.Zero(t, recordCalls)
	b.Backend = orig

	// All denied preview paths performed zero decrypts and zero use records.
	_, _, decryptCalls, recordCalls = counted.counts()
	require.Zero(t, decryptCalls)
	require.Zero(t, recordCalls)
	require.Zero(t, countCredentialUses(t, st, cred.ID))
	for _, id := range []string{cred2.ID, otherCred.ID, revoked.ID, disabledCred.ID, noRegionCred.ID} {
		require.Zero(t, countCredentialUses(t, st, id))
	}
}

func TestPreviewScopeEndpointDeniedAndLabCloudDoubleOptIn(t *testing.T) {
	ctx := context.Background()
	st, b, _, acct, cred := previewFixture(t)

	previewInput := PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	}

	labSettings := func() domain.CloudSettings {
		return domain.CloudSettings{
			EndpointAllowlistJSON:     json.RawMessage(`{"aws":["http://127.0.0.1:4566"]}`),
			LabCloudEnabled:           true,
			AllowInsecureLabEndpoints: true,
			CredentialTTLSeconds:      300,
			RateLimit:                 domain.DefaultCloudRatePolicy(),
			UpdatedAt:                 testNow,
		}
	}

	// An insecure lab endpoint is denied unless every gate is enabled.
	require.NoError(t, st.UpsertCloudSettings(ctx, labSettings()))
	b.AllowInsecureLabEndpoints = false
	upsertPolicy(t, st, "eng-a", "lab-cloud")
	preview, err := b.PreviewScope(ctx, previewInput)
	require.ErrorIs(t, err, ErrEndpointDenied)
	require.Nil(t, preview)

	b.AllowInsecureLabEndpoints = true
	require.NoError(t, st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{"aws":["http://127.0.0.1:4566"]}`),
		LabCloudEnabled:       false, AllowInsecureLabEndpoints: true,
		CredentialTTLSeconds: 300, RateLimit: domain.DefaultCloudRatePolicy(), UpdatedAt: testNow,
	}))
	_, err = b.PreviewScope(ctx, previewInput)
	require.ErrorIs(t, err, ErrEndpointDenied)

	require.NoError(t, st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{"aws":["http://127.0.0.1:4566"]}`),
		LabCloudEnabled:       true, AllowInsecureLabEndpoints: false,
		CredentialTTLSeconds: 300, RateLimit: domain.DefaultCloudRatePolicy(), UpdatedAt: testNow,
	}))
	_, err = b.PreviewScope(ctx, previewInput)
	require.ErrorIs(t, err, ErrEndpointDenied)

	// All cloud settings gates true, but engagement has no lab-cloud profile.
	require.NoError(t, st.UpsertCloudSettings(ctx, labSettings()))
	upsertPolicy(t, st, "eng-a", "lab-isolated")
	_, err = b.PreviewScope(ctx, previewInput)
	require.ErrorIs(t, err, ErrEndpointDenied)

	// Missing policy row also denies for a fresh engagement fixture.
	stMissing, bMissing, countedMissing, acctMissing, credMissing := previewFixture(t)
	require.NoError(t, stMissing.UpsertCloudSettings(ctx, labSettings()))
	bMissing.AllowInsecureLabEndpoints = true
	_, err = bMissing.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acctMissing.ID, CredentialID: credMissing.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.ErrorIs(t, err, ErrEndpointDenied)
	_, _, dcMissing, rcMissing := countedMissing.counts()
	require.Zero(t, dcMissing)
	require.Zero(t, rcMissing)

	// Fresh fixture for full opt-in success and per-gate denials.
	st2, b2, counted2, acct2, cred2 := previewFixture(t)
	input2 := PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct2.ID, CredentialID: cred2.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	}
	require.NoError(t, st2.UpsertCloudSettings(ctx, labSettings()))
	upsertPolicy(t, st2, "eng-a", "lab-cloud")
	b2.AllowInsecureLabEndpoints = true
	preview, err = b2.PreviewScope(ctx, input2)
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:4566", preview.Endpoint)
	require.True(t, preview.LabCloudRequired)
	_, _, decryptCalls, recordCalls := counted2.counts()
	require.Zero(t, decryptCalls)
	require.Zero(t, recordCalls)

	// Metadata link-local endpoint allowed only under full explicit lab opt-in.
	metadataSettings := labSettings()
	metadataSettings.EndpointAllowlistJSON = json.RawMessage(`{"aws":["http://169.254.169.254"]}`)
	require.NoError(t, st2.UpsertCloudSettings(ctx, metadataSettings))
	preview, err = b2.PreviewScope(ctx, input2)
	require.NoError(t, err)
	require.Equal(t, "http://169.254.169.254", preview.Endpoint)
	require.True(t, preview.LabCloudRequired)

	// Same metadata endpoint without the broker deployment opt-in is denied.
	b2.AllowInsecureLabEndpoints = false
	_, err = b2.PreviewScope(ctx, input2)
	require.ErrorIs(t, err, ErrEndpointDenied)
	b2.AllowInsecureLabEndpoints = true

	// HTTPS private IP is also considered insecure and requires lab opt-in.
	privateSettings := labSettings()
	privateSettings.EndpointAllowlistJSON = json.RawMessage(`{"aws":["https://10.0.0.5:4566"]}`)
	require.NoError(t, st2.UpsertCloudSettings(ctx, privateSettings))
	b2.AllowInsecureLabEndpoints = false
	_, err = b2.PreviewScope(ctx, input2)
	require.ErrorIs(t, err, ErrEndpointDenied)
	b2.AllowInsecureLabEndpoints = true
	preview, err = b2.PreviewScope(ctx, input2)
	require.NoError(t, err)
	require.Equal(t, "https://10.0.0.5:4566", preview.Endpoint)
	require.True(t, preview.LabCloudRequired)

	// A configured HTTPS public allowlist restricts resolution to the
	// provider's allowlisted host when the default is absent.
	restricted := domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{"aws":["iam.amazonaws.com"]}`),
		CredentialTTLSeconds:  300, RateLimit: domain.DefaultCloudRatePolicy(), UpdatedAt: testNow,
	}
	require.NoError(t, st2.UpsertCloudSettings(ctx, restricted))
	preview, err = b2.PreviewScope(ctx, input2)
	require.NoError(t, err)
	require.Equal(t, "https://iam.amazonaws.com", preview.Endpoint)
	require.False(t, preview.LabCloudRequired)

	// Explicit empty provider allowlist denies all endpoints.
	emptyAllow := restricted
	emptyAllow.EndpointAllowlistJSON = json.RawMessage(`{"aws":[]}`)
	require.NoError(t, st2.UpsertCloudSettings(ctx, emptyAllow))
	_, err = b2.PreviewScope(ctx, input2)
	require.ErrorIs(t, err, ErrEndpointDenied)

	_, _, decryptCalls, recordCalls = counted2.counts()
	require.Zero(t, decryptCalls)
	require.Zero(t, recordCalls)
	require.Zero(t, countCredentialUses(t, st2, cred2.ID))
}

func TestPreviewScopeToolAndPurposeBounds(t *testing.T) {
	ctx := context.Background()
	_, b, _, acct, cred := previewFixture(t)
	_, err := b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
		Tool: string(make([]byte, 300)),
	})
	require.ErrorIs(t, err, ErrScopePreviewInvalid)
}

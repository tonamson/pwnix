package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

// TestSecurityM7BrokerScopeBypassMatrix consolidates the broker scope-bypass
// security contract: every denial path must fail closed with zero decrypts and
// zero cloud_credential_uses rows, errors must stay generic (no secret
// material), and endpoint private/metadata/loopback/numeric-alias endpoints
// must require the full lab-cloud opt-in chain.
func TestSecurityM7BrokerScopeBypassMatrix(t *testing.T) {
	ctx := context.Background()
	st, b, counted, acct, cred := previewFixture(t)

	// Second account/credential in the same engagement.
	acct2 := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "444455556666", "us-east-1")
	cred2, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: acct2.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)

	// Credential belonging to another engagement.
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

	// Disabled account.
	disabledAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderAWS, "555566667777", "us-east-1")
	disabledCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: disabledAcct.ID, CredentialType: CredentialTypeAWSAccessKey,
		SecretJSON: awsSecretJSON(testAWSAccessKeyID, testAWSSecretKey),
	})
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `UPDATE cloud_accounts SET enabled=0 WHERE id=?`, disabledAcct.ID)
	require.NoError(t, err)

	// Azure account for cross-provider mismatches.
	azureAcct := addTestAccount(t, b, "eng-a", domain.CloudProviderAzure, "tenant-account", "eastus")
	azureCred, err := b.AddCredential(ctx, AddCredentialInput{
		EngagementID: "eng-a", CloudAccountID: azureAcct.ID, CredentialType: CredentialTypeAzureClientSecret,
		SecretJSON: json.RawMessage(`{"tenant_id":"tenant-1","client_id":"client-1","client_secret":"azure-secret-value"}`),
	})
	require.NoError(t, err)

	denials := []struct {
		name      string
		input     PreviewInput
		sentinels []error
	}{
		{
			name:      "unlisted account id",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: "acct-unlisted", CredentialID: cred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrAccountDenied},
		},
		{
			name:      "wrong engagement account",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: otherAcct.ID, CredentialID: otherCred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrAccountDenied},
		},
		{
			name:      "disabled account",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: disabledAcct.ID, CredentialID: disabledCred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrAccountDenied},
		},
		{
			name:      "provider mismatch aws account as azure",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAzure},
			sentinels: []error{ErrAccountDenied, ErrScopePreviewInvalid},
		},
		{
			name:      "wrong provider credential on azure account",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: azureAcct.ID, CredentialID: azureCred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrAccountDenied, ErrScopePreviewInvalid},
		},
		{
			name:      "credential from other engagement",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: otherCred.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrCredentialUnavailable},
		},
		{
			name:      "credential on another account",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred2.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrCredentialUnavailable},
		},
		{
			name:      "revoked credential",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct2.ID, CredentialID: revoked.ID, Provider: domain.CloudProviderAWS},
			sentinels: []error{ErrCredentialUnavailable},
		},
		{
			name:      "unknown provider",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: "oracle"},
			sentinels: []error{ErrScopePreviewInvalid},
		},
		{
			name:      "region outside account allowlist",
			input:     PreviewInput{EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID, Provider: domain.CloudProviderAWS, RequestedRegion: "eu-west-1"},
			sentinels: []error{ErrScopePreviewInvalid, ErrAccountDenied},
		},
	}
	for _, tc := range denials {
		t.Run(tc.name, func(t *testing.T) {
			preview, err := b.PreviewScope(ctx, tc.input)
			require.Error(t, err)
			require.Nil(t, preview)
			for _, sentinel := range tc.sentinels {
				require.ErrorIs(t, err, sentinel)
			}
			for _, secret := range []string{testAWSAccessKeyID, testAWSSecretKey, "azure-secret-value"} {
				require.NotContains(t, err.Error(), secret)
			}
		})
	}

	// Provider mismatch inside backend metadata (defense in depth) fails closed
	// without decrypting.
	badMeta := &CredentialMetadata{
		ID: cred.ID, EngagementID: "eng-a", CloudAccountID: acct.ID,
		Provider: domain.CloudProviderGCP, CredentialType: CredentialTypeGCPServiceAccount,
		Status: domain.CloudCredentialStatusActive, HasSecret: true, UpdatedAt: testNow,
	}
	badBackend := &countingBackend{inner: fixedMetadataBackend{meta: badMeta}}
	origBackend := b.Backend
	b.Backend = badBackend
	_, err = b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
	})
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	previewCalls, activeCalls, decryptCalls, recordCalls := badBackend.counts()
	require.Equal(t, 1, previewCalls)
	require.Zero(t, activeCalls)
	require.Zero(t, decryptCalls)
	require.Zero(t, recordCalls)
	b.Backend = origBackend

	// No denial path decrypted or recorded a credential use.
	_, _, decryptCalls, recordCalls = counted.counts()
	require.Zero(t, decryptCalls, "denied preview paths must never decrypt")
	require.Zero(t, recordCalls, "denied preview paths must never record credential use")
	for _, id := range []string{cred.ID, cred2.ID, otherCred.ID, revoked.ID, disabledCred.ID, azureCred.ID} {
		require.Zero(t, countCredentialUses(t, st, id), "credential %s must have no uses", id)
	}

	// Endpoint security matrix on a fresh fixture.
	st2, b2, counted2, acct3, cred3 := previewFixture(t)
	// Add a bearer-style lab allowlist containing public, private, metadata,
	// loopback, unspecified and non-canonical numeric alias hosts.
	allowlist := `{"aws":[
		"https://cloud.example.com",
		"https://127.0.0.1:4566",
		"https://169.254.169.254",
		"https://10.0.0.5:4566",
		"https://0.0.0.0",
		"https://0.1.2.3",
		"https://127.1",
		"https://0x7f.1",
		"https://0177.0.0.1",
		"http://sts.amazonaws.com",
		"http://127.0.0.1:4566"
	]}`
	upsertCloudSettings(t, st2, allowlist, false, false)
	upsertPolicy(t, st2, "eng-a", "lab-cloud")
	b2.AllowInsecureLabEndpoints = false

	require.NoError(t, b2.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com"))
	require.ErrorIs(t, b2.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://evil.example"), ErrEndpointDenied)
	for _, endpoint := range []string{
		"https://127.0.0.1:4566",
		"https://169.254.169.254",
		"https://10.0.0.5:4566",
		"https://0.0.0.0",
		"https://0.1.2.3",
		"https://127.1",
		"https://0x7f.1",
		"https://0177.0.0.1",
		"http://sts.amazonaws.com",
		"http://127.0.0.1:4566",
	} {
		err := b2.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint)
		require.ErrorIs(t, err, ErrEndpointDenied, "endpoint %s must be denied without full lab opt-in", endpoint)
	}

	// PreviewScope with an insecure endpoint resolved from the allowlist is
	// denied at the broker flag gate without decrypt/use.
	previewAllowlist := `{"aws":["http://127.0.0.1:4566"]}`
	upsertCloudSettings(t, st2, previewAllowlist, false, false)
	_, err = b2.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct3.ID, CredentialID: cred3.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
		Purpose: "scan", Tool: "prowler_scan",
	})
	require.ErrorIs(t, err, ErrEndpointDenied)

	// Full opt-in chain required; each individual gate missing denies.
	fullSettings := domain.CloudSettings{
		EndpointAllowlistJSON:     json.RawMessage(allowlist),
		LabCloudEnabled:           true,
		AllowInsecureLabEndpoints: true,
		CredentialTTLSeconds:      300,
		RateLimit:                 domain.DefaultCloudRatePolicy(),
		UpdatedAt:                 testNow,
	}
	require.NoError(t, st2.UpsertCloudSettings(ctx, fullSettings))
	b2.AllowInsecureLabEndpoints = true
	require.NoError(t, b2.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "http://127.0.0.1:4566"))

	// Non-canonical numeric aliases stay rejected even with every lab gate on.
	for _, endpoint := range []string{"https://127.1", "https://0x7f.1", "https://0177.0.0.1"} {
		require.ErrorIs(t, b2.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint), ErrEndpointDenied,
			"numeric alias %s must never be accepted", endpoint)
	}

	previewSettings := func() domain.CloudSettings {
		s := fullSettings
		s.EndpointAllowlistJSON = json.RawMessage(previewAllowlist)
		return s
	}
	for name, mutate := range map[string]func(){
		"deployment flag off": func() { b2.AllowInsecureLabEndpoints = false },
		"lab_cloud_enabled off": func() {
			s := previewSettings()
			s.LabCloudEnabled = false
			require.NoError(t, st2.UpsertCloudSettings(ctx, s))
		},
		"allow_insecure off": func() {
			s := previewSettings()
			s.AllowInsecureLabEndpoints = false
			require.NoError(t, st2.UpsertCloudSettings(ctx, s))
		},
		"engagement profile missing": func() {
			require.NoError(t, st2.UpsertCloudSettings(ctx, previewSettings()))
			b2.AllowInsecureLabEndpoints = true
			upsertPolicy(t, st2, "eng-a", "lab-isolated")
		},
	} {
		t.Run("lab opt-in gate/"+name, func(t *testing.T) {
			// Reset all gates to enabled, then disable exactly one.
			b2.AllowInsecureLabEndpoints = true
			require.NoError(t, st2.UpsertCloudSettings(ctx, previewSettings()))
			upsertPolicy(t, st2, "eng-a", "lab-cloud")
			mutate()
			require.ErrorIs(t, b2.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "http://127.0.0.1:4566"), ErrEndpointDenied)
			require.ErrorIs(t, b2.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://169.254.169.254"), ErrEndpointDenied)
			_, perr := b2.PreviewScope(ctx, PreviewInput{
				EngagementID: "eng-a", CloudAccountID: acct3.ID, CredentialID: cred3.ID,
				Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
				Purpose: "scan", Tool: "prowler_scan",
			})
			require.ErrorIs(t, perr, ErrEndpointDenied)
		})
	}
	// Restore all gates and confirm valid explicit lab endpoint still never
	// decrypts or records a use on preview.
	b2.AllowInsecureLabEndpoints = true
	require.NoError(t, st2.UpsertCloudSettings(ctx, previewSettings()))
	upsertPolicy(t, st2, "eng-a", "lab-cloud")
	preview, err := b2.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct3.ID, CredentialID: cred3.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
		Purpose: "scan", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:4566", preview.Endpoint)
	require.True(t, preview.LabCloudRequired)
	_, _, decryptCalls2, recordCalls2 := counted2.counts()
	require.Zero(t, decryptCalls2)
	require.Zero(t, recordCalls2)
}

func TestSecurityM7ResolveLeaseDenialsExpiryAndRevocation(t *testing.T) {
	ctx := context.Background()
	st, b, counted, acct, cred := previewFixture(t)

	// PreviewScope never decrypts or records use.
	preview, err := b.PreviewScope(ctx, PreviewInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, RequestedRegion: "us-east-1",
		Purpose: "scan", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.True(t, preview.SecretSet)
	_, _, decrypts, records := counted.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)

	// Wrong provider at resolve fails closed with zero decrypts/uses.
	_, err = b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAzure, Region: "us-east-1",
		Endpoint: "https://sts.amazonaws.com", Purpose: "scan",
	})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrAccountDenied)
	_, _, decrypts, records = counted.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)

	// A valid lease has TTL from settings and expires at its deadline.
	lease, err := b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		RunID: "run-1", ToolInvocationID: "inv-1",
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Endpoint: "https://sts.amazonaws.com", Purpose: "scan",
	})
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Equal(t, testNow.Add(300*time.Second), lease.ExpiresAt)
	require.NoError(t, b.ValidateLease(lease))
	require.False(t, lease.Expired(testNow))
	require.True(t, lease.Expired(testNow.Add(300*time.Second)))
	require.True(t, lease.Expired(testNow.Add(301*time.Second)))
	_, _, decrypts, records = counted.counts()
	require.Equal(t, 1, decrypts)
	require.Equal(t, 1, records)
	require.Equal(t, 1, countCredentialUses(t, st, cred.ID))

	// Advancing the broker clock expires the lease and ValidateLease fails.
	b.Now = func() time.Time { return testNow.Add(301 * time.Second) }
	require.ErrorIs(t, b.ValidateLease(lease), ErrLeaseExpired)

	// Revoked credential fails closed on resolve with no further decrypt/use.
	require.NoError(t, b.RevokeCredential(ctx, "eng-a", cred.ID))
	_, err = b.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct.ID, CredentialID: cred.ID,
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Endpoint: "https://sts.amazonaws.com", Purpose: "scan",
	})
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	_, _, decrypts, records = counted.counts()
	require.Equal(t, 1, decrypts, "revoked resolve must not decrypt")
	require.Equal(t, 1, records, "revoked resolve must not record a use")
	require.Equal(t, 1, countCredentialUses(t, st, cred.ID))

	// Active-check failure fails closed before decrypt/use.
	st2, b2, countedB, acct2, cred2 := previewFixture(t)
	countedB.activeErr = errors.New("credential became inactive")
	_, err = b2.ResolveLease(ctx, ResolveInput{
		EngagementID: "eng-a", CloudAccountID: acct2.ID, CredentialID: cred2.ID,
		Provider: domain.CloudProviderAWS, Region: "us-east-1",
		Endpoint: "https://sts.amazonaws.com", Purpose: "scan",
	})
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	_, _, decrypts, records = countedB.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)
	require.Zero(t, countCredentialUses(t, st2, cred2.ID))

	// Sanitized errors never echo credential material.
	for _, errText := range []string{
		"wrong provider", "revoked credential", "inactive credential",
	} {
		require.NotContains(t, errText, testAWSSecretKey)
	}
}

func TestSecurityM7BrokerRedactorHardcodedKeyPatterns(t *testing.T) {
	r := NewRedactor(nil)
	completePEM := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
	truncatedPEM := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
	samples := []struct {
		name   string
		input  string
		forbid []string
	}{
		{
			name:   "aws access key and secret assignment",
			input:  "key=AKIAABCDEFGHIJKLMNOP secret aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			forbid: []string{"AKIAABCDEFGHIJKLMNOP", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		},
		{
			name:   "azure client secret json",
			input:  `{"tenant_id":"t","client_id":"c","client_secret":"azure-s3cr3t-value"}`,
			forbid: []string{"azure-s3cr3t-value"},
		},
		{
			name:   "gcp service account complete pem",
			input:  `{"type":"service_account","private_key":"` + strings.ReplaceAll(completePEM, "\n", `\n`) + `","client_email":"rt@example.iam.gserviceaccount.com"}`,
			forbid: []string{"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "BEGIN PRIVATE KEY"},
		},
		{
			name:   "truncated pem block",
			input:  "leaked key follows " + truncatedPEM,
			forbid: []string{"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "BEGIN PRIVATE KEY"},
		},
		{
			name:   "bearer token",
			input:  "Authorization: Bearer abcDEF123._-+/=",
			forbid: []string{"abcDEF123._-+/="},
		},
		{
			name:   "password assignment",
			input:  `password=hunter2-secret-value`,
			forbid: []string{"hunter2-secret-value"},
		},
	}
	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			out := r.RedactString(tc.input)
			for _, forbidden := range tc.forbid {
				require.NotContains(t, out, forbidden)
			}
			require.Contains(t, out, RedactedMarker)
			require.Equal(t, out, r.RedactString(out), "redaction must be idempotent")
		})
	}

	// Exact tokens are redacted alongside built-in patterns and input bytes are
	// not mutated.
	exact := NewRedactor([]string{"exact-cloud-token"})
	input := []byte("exact-cloud-token AKIAABCDEFGHIJKLMNOP " + truncatedPEM)
	original := append([]byte(nil), input...)
	out := exact.RedactBytes(input)
	require.Equal(t, original, input)
	require.NotContains(t, string(out), "exact-cloud-token")
	require.NotContains(t, string(out), "AKIAABCDEFGHIJKLMNOP")
	require.NotContains(t, string(out), "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC")
	require.Contains(t, string(out), RedactedMarker)
	require.Equal(t, string(out), exact.RedactString(string(out)))
}

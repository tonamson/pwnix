package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func upsertCloudSettings(t *testing.T, st *store.Store, allowlist string, labCloud, insecure bool) {
	t.Helper()
	require.NoError(t, st.UpsertCloudSettings(context.Background(), domain.CloudSettings{
		EndpointAllowlistJSON:     json.RawMessage(allowlist),
		LabCloudEnabled:           labCloud,
		AllowInsecureLabEndpoints: insecure,
		CredentialTTLSeconds:      300,
		RateLimit:                 domain.DefaultCloudRatePolicy(),
		UpdatedAt:                 testNow,
	}))
}

func newEndpointFixture(t *testing.T) (*store.Store, *Broker) {
	t.Helper()
	st, _ := newBrokerTestStore(t)
	b := newTestBroker(t, st, newTestSealer(t))
	createTestEngagement(t, st, "eng-a")
	return st, b
}

type noDialTransport struct {
	calls int
}

func (n *noDialTransport) RoundTrip(*http.Request) (*http.Response, error) {
	n.calls++
	return nil, errors.New("network dial forbidden in endpoint validation")
}

func TestEndpointDefaultsAndOfficialAllowlist(t *testing.T) {
	ctx := context.Background()
	st, b := newEndpointFixture(t)
	_ = st

	defaults := map[domain.CloudProvider]string{
		domain.CloudProviderAWS:   "https://sts.amazonaws.com",
		domain.CloudProviderAzure: "https://management.azure.com",
		domain.CloudProviderGCP:   "https://cloudresourcemanager.googleapis.com",
	}
	for provider, want := range defaults {
		endpoint, err := b.ResolveEndpoint(ctx, "eng-a", provider)
		require.NoError(t, err, string(provider))
		require.Equal(t, want, endpoint)
		require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", provider, want))
	}

	allowed := []struct {
		provider domain.CloudProvider
		endpoint string
	}{
		{domain.CloudProviderAWS, "https://sts.amazonaws.com"},
		{domain.CloudProviderAWS, "https://sts.us-east-1.amazonaws.com"},
		{domain.CloudProviderAWS, "https://iam.amazonaws.com"},
		{domain.CloudProviderAWS, "https://ec2.us-west-2.amazonaws.com"},
		{domain.CloudProviderAWS, "https://s3.amazonaws.com"},
		{domain.CloudProviderAWS, "https://s3.eu-west-1.amazonaws.com"},
		{domain.CloudProviderAWS, "https://STS.AMAZONAWS.COM/"},
		{domain.CloudProviderAzure, "https://management.azure.com"},
		{domain.CloudProviderAzure, "https://login.microsoftonline.com"},
		{domain.CloudProviderAzure, "https://graph.microsoft.com"},
		{domain.CloudProviderGCP, "https://cloudresourcemanager.googleapis.com"},
		{domain.CloudProviderGCP, "https://oauth2.googleapis.com"},
		{domain.CloudProviderGCP, "https://accounts.google.com"},
	}
	for _, tc := range allowed {
		require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", tc.provider, tc.endpoint), tc.endpoint)
	}

	denied := []struct {
		provider domain.CloudProvider
		endpoint string
	}{
		// Unlisted hosts and suffix boundary tricks.
		{domain.CloudProviderAWS, "https://evil-amazonaws.com"},
		{domain.CloudProviderAWS, "https://amazonaws.com.evil.example"},
		{domain.CloudProviderAWS, "https://notamazonaws.com"},
		{domain.CloudProviderAWS, "https://example.com"},
		{domain.CloudProviderAzure, "https://management.azure.com.evil.example"},
		{domain.CloudProviderAzure, "https://evilmanagement.azure.com"},
		{domain.CloudProviderGCP, "https://evilgoogleapis.com"},
		{domain.CloudProviderGCP, "https://googleapis.com.evil.example"},
		// Wrong provider.
		{domain.CloudProviderAzure, "https://sts.amazonaws.com"},
		{domain.CloudProviderAWS, "https://management.azure.com"},
		{domain.CloudProviderGCP, "https://sts.amazonaws.com"},
		// Scheme/syntax/userinfo/query/fragment/path traversal.
		{domain.CloudProviderAWS, "http://sts.amazonaws.com"},
		{domain.CloudProviderAWS, "ftp://sts.amazonaws.com"},
		{domain.CloudProviderAWS, "sts.amazonaws.com"},
		{domain.CloudProviderAWS, ""},
		{domain.CloudProviderAWS, "https://user:pass@sts.amazonaws.com"},
		{domain.CloudProviderAWS, "https://user@sts.amazonaws.com"},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com?x=1"},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com/?x=1"},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com#frag"},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com/../x"},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com/latest/meta-data"},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com."},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com\n"},
		{domain.CloudProviderAWS, "https://sts.amazonaws.com:notaport"},
		// Private/loopback/link-local/metadata without lab opt-in.
		{domain.CloudProviderAWS, "https://127.0.0.1"},
		{domain.CloudProviderAWS, "https://127.0.0.1:4566"},
		{domain.CloudProviderAWS, "https://10.0.0.5"},
		{domain.CloudProviderAWS, "https://172.16.0.5"},
		{domain.CloudProviderAWS, "https://192.168.1.5"},
		{domain.CloudProviderAWS, "https://169.254.169.254"},
		{domain.CloudProviderAWS, "https://169.254.169.254/latest/meta-data"},
		{domain.CloudProviderAWS, "https://0.0.0.0"},
		{domain.CloudProviderAWS, "https://[::1]"},
		{domain.CloudProviderAWS, "https://[fc00::1]"},
		{domain.CloudProviderAWS, "https://[fe80::1]"},
		{domain.CloudProviderAWS, "https://localhost"},
		{domain.CloudProviderAWS, "https://foo.localhost"},
		{domain.CloudProviderAWS, "https://metadata.google.internal"},
		{domain.CloudProviderAWS, "https://host.docker.internal"},
		{domain.CloudProviderAWS, "https://singlelabel"},
	}
	for _, tc := range denied {
		err := b.ValidateEndpoint(ctx, "eng-a", tc.provider, tc.endpoint)
		require.Error(t, err, "endpoint should be denied: %s", tc.endpoint)
		require.ErrorIs(t, err, ErrEndpointDenied, tc.endpoint)
	}
}

func TestEndpointCustomAllowlistExactSuffixOverride(t *testing.T) {
	ctx := context.Background()
	st, b := newEndpointFixture(t)

	// Custom public HTTPS endpoint allowlist overrides provider defaults.
	upsertCloudSettings(t, st, `{"aws":["https://cloud.example.com"],"gcp":["*.example.org","exact.example.net"]}`, false, false)
	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com"))
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://sts.amazonaws.com"), ErrEndpointDenied)
	endpoint, err := b.ResolveEndpoint(ctx, "eng-a", domain.CloudProviderAWS)
	require.NoError(t, err)
	require.Equal(t, "https://cloud.example.com", endpoint)

	// Bare domain entries match exact and subdomain suffixes with a dot
	// boundary only.
	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderGCP, "https://exact.example.net"))
	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderGCP, "https://api.example.org"))
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderGCP, "https://badexample.org"), ErrEndpointDenied)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderGCP, "https://example.org.evil.example"), ErrEndpointDenied)

	// Bare host:port and IP entries are exact host+port / exact IP matches.
	upsertCloudSettings(t, st, `{"aws":["cloud.example.com:8443","8.8.8.8"]}`, false, false)
	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com:8443"))
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com"), ErrEndpointDenied)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com:9999"), ErrEndpointDenied)
	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://8.8.8.8"))
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://18.8.8.8"), ErrEndpointDenied)

	// Explicit empty allowlist denies all endpoints for that provider.
	upsertCloudSettings(t, st, `{"aws":[]}`, false, false)
	_, err = b.ResolveEndpoint(ctx, "eng-a", domain.CloudProviderAWS)
	require.ErrorIs(t, err, ErrEndpointDenied)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://sts.amazonaws.com"), ErrEndpointDenied)

	// A wildcard-only explicit allowlist cannot resolve a concrete endpoint.
	upsertCloudSettings(t, st, `{"aws":["*.example.com"]}`, false, false)
	_, err = b.ResolveEndpoint(ctx, "eng-a", domain.CloudProviderAWS)
	require.ErrorIs(t, err, ErrEndpointDenied)

	// Full URL entries require matching scheme, host, and port.
	upsertCloudSettings(t, st, `{"aws":["https://cloud.example.com:8443"]}`, false, false)
	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com:8443"))
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "http://cloud.example.com:8443"), ErrEndpointDenied)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com"), ErrEndpointDenied)
}

func TestEndpointLabCloudDoubleOptInMatrix(t *testing.T) {
	ctx := context.Background()
	const labAllowlist = `{"aws":["http://127.0.0.1:4566","http://169.254.169.254","https://10.0.0.5:4566","http://sts.amazonaws.com"]}`
	labEndpoints := []string{
		"http://127.0.0.1:4566",
		"http://169.254.169.254",
		"https://10.0.0.5:4566",
		"http://sts.amazonaws.com",
	}

	setupAllEnabled := func(t *testing.T) (*store.Store, *Broker) {
		st, b := newEndpointFixture(t)
		upsertCloudSettings(t, st, labAllowlist, true, true)
		upsertPolicy(t, st, "eng-a", "lab-cloud")
		b.AllowInsecureLabEndpoints = true
		return st, b
	}

	t.Run("all gates enabled", func(t *testing.T) {
		_, b := setupAllEnabled(t)
		for _, endpoint := range labEndpoints {
			err := b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint)
			require.NoError(t, err, endpoint)
		}
		resolved, err := b.ResolveEndpoint(ctx, "eng-a", domain.CloudProviderAWS)
		require.NoError(t, err)
		require.Equal(t, "http://127.0.0.1:4566", resolved)
	})

	// Even with all lab gates, userinfo/query/fragment/path traversal remain
	// rejected.
	t.Run("syntax still rejected under lab", func(t *testing.T) {
		_, b := setupAllEnabled(t)
		for _, endpoint := range []string{
			"http://user:pass@127.0.0.1:4566",
			"http://127.0.0.1:4566?x=1",
			"http://127.0.0.1:4566#x",
			"http://127.0.0.1:4566/../admin",
			"http://127.0.0.1:4566/latest",
		} {
			require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint), ErrEndpointDenied, endpoint)
		}
	})

	t.Run("broker flag off", func(t *testing.T) {
		_, b := setupAllEnabled(t)
		b.AllowInsecureLabEndpoints = false
		for _, endpoint := range labEndpoints {
			require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint), ErrEndpointDenied, endpoint)
		}
	})

	t.Run("lab_cloud_enabled off", func(t *testing.T) {
		st, b := setupAllEnabled(t)
		upsertCloudSettings(t, st, labAllowlist, false, true)
		for _, endpoint := range labEndpoints {
			require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint), ErrEndpointDenied, endpoint)
		}
	})

	t.Run("allow_insecure_lab_endpoints off", func(t *testing.T) {
		st, b := setupAllEnabled(t)
		upsertCloudSettings(t, st, labAllowlist, true, false)
		for _, endpoint := range labEndpoints {
			require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint), ErrEndpointDenied, endpoint)
		}
	})

	t.Run("engagement lab-cloud profile missing", func(t *testing.T) {
		st, b := setupAllEnabled(t)
		upsertPolicy(t, st, "eng-a", "lab-isolated")
		for _, endpoint := range labEndpoints {
			require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint), ErrEndpointDenied, endpoint)
		}
	})

	t.Run("engagement policy row missing", func(t *testing.T) {
		st, b := newEndpointFixture(t)
		upsertCloudSettings(t, st, labAllowlist, true, true)
		b.AllowInsecureLabEndpoints = true
		for _, endpoint := range labEndpoints {
			require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, endpoint), ErrEndpointDenied, endpoint)
		}
	})

	t.Run("insecure endpoint must be explicitly allowlisted", func(t *testing.T) {
		st, b := newEndpointFixture(t)
		// Builtin default hosts allow sts.amazonaws.com, but insecure HTTP still
		// requires explicit settings allowlisting.
		upsertCloudSettings(t, st, `{}`, true, true)
		upsertPolicy(t, st, "eng-a", "lab-cloud")
		b.AllowInsecureLabEndpoints = true
		require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "http://sts.amazonaws.com"), ErrEndpointDenied)
		require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "http://169.254.169.254"), ErrEndpointDenied)
		require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://10.0.0.5"), ErrEndpointDenied)
	})

	t.Run("secure endpoint allowed without lab profile", func(t *testing.T) {
		st, b := newEndpointFixture(t)
		upsertCloudSettings(t, st, `{}`, false, false)
		require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://sts.amazonaws.com"))
	})
}

func TestEndpointValidationNoNetworkDial(t *testing.T) {
	ctx := context.Background()
	st, b := newEndpointFixture(t)
	upsertCloudSettings(t, st, `{"aws":["https://cloud.example.com","http://127.0.0.1:4566"]}`, true, true)
	upsertPolicy(t, st, "eng-a", "lab-cloud")
	b.AllowInsecureLabEndpoints = true

	originalTransport := http.DefaultTransport
	originalClient := http.DefaultClient
	noDial := &noDialTransport{}
	http.DefaultTransport = noDial
	http.DefaultClient = &http.Client{Transport: noDial}
	defer func() {
		http.DefaultTransport = originalTransport
		http.DefaultClient = originalClient
	}()

	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://cloud.example.com"))
	require.NoError(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "http://127.0.0.1:4566"))
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://example.invalid"), ErrEndpointDenied)
	_, err := b.ResolveEndpoint(ctx, "eng-a", domain.CloudProviderAWS)
	require.NoError(t, err)
	require.Zero(t, noDial.calls, "endpoint validation must not perform network I/O")
}

func TestValidateEndpointInvalidArguments(t *testing.T) {
	ctx := context.Background()
	_, b := newEndpointFixture(t)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "", domain.CloudProviderAWS, "https://sts.amazonaws.com"), ErrEndpointDenied)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", "oracle", "https://sts.amazonaws.com"), ErrEndpointDenied)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, ""), ErrEndpointDenied)
	require.ErrorIs(t, b.ValidateEndpoint(ctx, "eng-a", domain.CloudProviderAWS, "https://"+string(make([]byte, 2100))), ErrEndpointDenied)
	_, err := b.ResolveEndpoint(ctx, "", domain.CloudProviderAWS)
	require.ErrorIs(t, err, ErrEndpointDenied)
	_, err = b.ResolveEndpoint(ctx, "eng-a", "oracle")
	require.ErrorIs(t, err, ErrEndpointDenied)
}

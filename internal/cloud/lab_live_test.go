package cloud

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
)

// TestCloudLabLiveSmoke is the gated live lab-cloud smoke validating that a
// reachable LocalStack endpoint accepts vault-backed broker materialization
// with the explicit lab cloud_endpoint topology allowlist chain. It is skipped
// with an explicit reason unless PWNIX_LAB_CLOUD_LIVE=1 and
// PWNIX_LAB_CLOUD_ENDPOINT is set.
//
// The test intentionally does NOT claim LocalStack resource cleanup: the
// current cleanup executor supports only an explicit fake/loopback provider
// test client and fails closed for real cloud provider APIs. Tagged cleanup
// attestation is covered by the unit tests with an injected fake provider.
func TestCloudLabLiveSmoke(t *testing.T) {
	if os.Getenv("PWNIX_LAB_CLOUD_LIVE") != "1" {
		t.Skip("reason: PWNIX_LAB_CLOUD_LIVE not set; live lab-cloud LocalStack vault materialization smoke skipped")
	}
	endpoint := strings.TrimSpace(os.Getenv("PWNIX_LAB_CLOUD_ENDPOINT"))
	if endpoint == "" {
		t.Fatal("PWNIX_LAB_CLOUD_LIVE=1 requires PWNIX_LAB_CLOUD_ENDPOINT=http://<localstack-ip>:4566")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(endpoint, "/")+"/_localstack/health", nil)
	require.NoError(t, err)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	require.NoError(t, err, "configured LocalStack endpoint must be reachable")
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "LocalStack health response: %s", string(body))

	allow := `{"aws":["` + endpoint + `"]}`
	f := newCloudFixture(t, true, "", endpoint, allow)
	preview, err := f.broker.ValidateMaterialize(ctx, cloudbroker.MaterializeInput{
		EngagementID: testEngagement, CredentialRef: f.cred.ID, CloudAccountID: testAccountID,
		Provider: domain.CloudProviderAWS, Region: testRegion, Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, endpoint, preview.Scope.Endpoint)
	require.True(t, preview.Scope.ReadOnly)
	require.Equal(t, []string{"cloud_read"}, preview.Scope.AllowedActions)
	mat, err := f.broker.Materialize(ctx, cloudbroker.MaterializeInput{
		EngagementID: testEngagement, RunID: "run-live", InvocationID: "inv-live",
		CredentialRef: f.cred.ID, CloudAccountID: testAccountID,
		Provider: domain.CloudProviderAWS, Region: testRegion, Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, endpoint, mat.Endpoint)
	require.Equal(t, "rt", mat.Env["AWS_PROFILE"])
	require.True(t, mat.ReadOnly)
	require.Contains(t, mat.RedactTokens, testAccessKey)
	require.Contains(t, mat.RedactTokens, testSecretKey)
	mat.Zero()
	var uses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, f.cred.ID).Scan(&uses))
	require.Equal(t, 1, uses)
}

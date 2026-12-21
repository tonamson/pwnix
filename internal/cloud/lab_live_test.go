package cloud

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
)

// TestCloudLabLiveSmoke is the gated live lab-cloud smoke validating
// vault-backed broker materialization against the configured LocalStack
// endpoint plus tagged cleanup attestation. It is skipped with an explicit
// reason unless PWNIX_LAB_CLOUD_LIVE=1 and PWNIX_LAB_CLOUD_ENDPOINT is set.
func TestCloudLabLiveSmoke(t *testing.T) {
	if os.Getenv("PWNIX_LAB_CLOUD_LIVE") != "1" {
		t.Skip("reason: PWNIX_LAB_CLOUD_LIVE not set; live lab-cloud LocalStack vault materialization/cleanup smoke skipped")
	}
	endpoint := strings.TrimSpace(os.Getenv("PWNIX_LAB_CLOUD_ENDPOINT"))
	if endpoint == "" {
		t.Fatal("PWNIX_LAB_CLOUD_LIVE=1 requires PWNIX_LAB_CLOUD_ENDPOINT=http://<localstack-ip>:4566")
	}
	ctx := context.Background()
	allow := `{"aws":["` + endpoint + `"]}`
	f := newCloudFixture(t, true, "", endpoint, allow)
	preview, err := f.broker.ValidateMaterialize(ctx, cloudbroker.MaterializeInput{
		EngagementID: testEngagement, CredentialRef: f.cred.ID, CloudAccountID: testAccountID,
		Provider: domain.CloudProviderAWS, Region: testRegion, Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, endpoint, preview.Scope.Endpoint)
	mat, err := f.broker.Materialize(ctx, cloudbroker.MaterializeInput{
		EngagementID: testEngagement, RunID: "run-live", InvocationID: "inv-live",
		CredentialRef: f.cred.ID, CloudAccountID: testAccountID,
		Provider: domain.CloudProviderAWS, Region: testRegion, Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, endpoint, mat.Endpoint)
	require.Equal(t, "rt", mat.Env["AWS_PROFILE"])
	require.NotContains(t, strings.Join(mat.RedactTokens, " "), "bad")
	mat.Zero()
	var uses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, f.cred.ID).Scan(&uses))
	require.Equal(t, 1, uses)

	// Tagged cleanup attestation against the httptest fake provider (no live
	// provider API is dialed by the Go test; LocalStack reachability is
	// validated by scripts/lab-cloud-smoke.sh).
	f2, state, _, exec := setupCleanupFixture(t, false)
	state.resources["pwnix-lab-smoke"] = ProviderResource{
		ID: "pwnix-lab-smoke", Type: "bucket", Region: testRegion,
		Tags: map[string]string{"rt-engagement": testEngagement},
	}
	action := cleanupActionJSON(f2, "cleanup-live", "run-live")
	artifactID, attJSON, err := exec.Execute(ctx, action)
	require.NoError(t, err)
	require.NotEmpty(t, artifactID)
	var att map[string]any
	require.NoError(t, json.Unmarshal([]byte(attJSON), &att))
	require.Equal(t, "aws", att["provider"])
	require.Equal(t, testAccountID, att["account"])
	require.Equal(t, float64(1), att["deleted"])
	require.Equal(t, float64(0), att["failed"])
	require.Contains(t, att, "verified_at")
	_ = time.Now
}

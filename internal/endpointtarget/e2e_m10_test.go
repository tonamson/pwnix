package endpointtarget_test

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/endpointtarget"
)

func TestM10NoLabInfrastructureEndpoint(t *testing.T) {
	now := time.Now().UTC()
	eng := domain.Engagement{ID: "e", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour)}
	tgt := domain.AssignedPlatformTarget{ID: "t", EngagementID: "e", Platform: "endpoint", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "10.0.0.9:22", AllowedHosts: []string{"10.0.0.9"}, HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		CredentialRef: "cred", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned"}
	require.NoError(t, endpointtarget.ValidateEndpointTarget(tgt, eng))
	bad := tgt
	bad.TargetMode = "lab"
	require.Error(t, endpointtarget.ValidateEndpointTarget(bad, eng))
	bad = tgt
	bad.HostKeyFingerprint = "md5:bad"
	require.Error(t, endpointtarget.ValidateEndpointTarget(bad, eng))
}

func TestM10AssignedSmoke(t *testing.T) {
	if os.Getenv("PWNIX_ASSIGNED_ENDPOINT_LIVE") != "1" {
		t.Skip("truthful skip: PWNIX_ASSIGNED_ENDPOINT_LIVE not set; no operator-assigned Linux host configured")
	}
	t.Fatal("assigned endpoint live smoke requires an operator-assigned host; present-but-unverified env must fail closed")
}

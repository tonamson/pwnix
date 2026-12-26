package identitytools_test

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/identitytarget"
)

func TestM10SecurityNegativesIdentity(t *testing.T) {
	now := time.Now().UTC()
	eng := domain.Engagement{ID: "e", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour)}
	tgt := domain.AssignedPlatformTarget{ID: "t", EngagementID: "e", Platform: "identity", TargetMode: domain.TargetModeAssignedSandbox,
		ProviderKind: "entra", TenantID: "tenant-a", Endpoint: "https://login.assigned.example", AllowedHosts: []string{"login.assigned.example"},
		CredentialRef: "cred", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned"}
	require.NoError(t, identitytarget.ValidateIdentityTarget(tgt, eng))
	for _, mode := range []string{"lab", "production"} {
		bad := tgt
		bad.TargetMode = domain.TargetMode(mode)
		require.Error(t, identitytarget.ValidateIdentityTarget(bad, eng), mode)
	}
	out := tgt
	out.Endpoint = "https://login.other.example"
	require.Error(t, identitytarget.ValidateIdentityTarget(out, eng))
}

func TestM10AssignedSmoke(t *testing.T) {
	if os.Getenv("PWNIX_ASSIGNED_SAAS_LIVE") != "1" {
		t.Skip("truthful skip: PWNIX_ASSIGNED_SAAS_LIVE not set; no operator-assigned identity tenant configured")
	}
	t.Fatal("assigned identity live smoke requires an operator-assigned tenant; present-but-unverified env must fail closed")
}

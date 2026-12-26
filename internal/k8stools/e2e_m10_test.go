package k8stools_test

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/k8starget"
)

func TestM10SecurityNegativesK8s(t *testing.T) {
	now := time.Now().UTC()
	eng := domain.Engagement{ID: "e", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour)}
	tgt := domain.AssignedPlatformTarget{ID: "t", EngagementID: "e", Platform: "kubernetes", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "https://k8s.assigned.example:6443", AllowedHosts: []string{"k8s.assigned.example"},
		ClusterFingerprint: "sha256:x", NamespaceAllowlist: []string{"rt-assigned"}, CredentialRef: "cred", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned"}
	require.NoError(t, k8starget.ValidateKubernetesTarget(tgt, eng))
	bad := tgt
	bad.TargetMode = "lab"
	require.Error(t, k8starget.ValidateKubernetesTarget(bad, eng))
	bad = tgt
	bad.ClusterFingerprint = ""
	require.Error(t, k8starget.ValidateKubernetesTarget(bad, eng))
}

func TestM10AssignedSmoke(t *testing.T) {
	if os.Getenv("PWNIX_ASSIGNED_K8S_LIVE") != "1" {
		t.Skip("truthful skip: PWNIX_ASSIGNED_K8S_LIVE not set; no operator-assigned cluster configured")
	}
	t.Fatal("assigned kubernetes live smoke requires an operator-assigned cluster; present-but-unverified env must fail closed")
}

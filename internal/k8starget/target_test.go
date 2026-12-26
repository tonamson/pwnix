package k8starget_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
	"pwnix/internal/domain"
	"pwnix/internal/k8starget"
)

func m10Engagement() domain.Engagement {
	now := time.Now().UTC()
	return domain.Engagement{
		ID: "eng-m10", Name: "M10", Client: "Assigned", ContractRef: "C-M10", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}
}

func validK8sTarget() domain.AssignedPlatformTarget {
	return domain.AssignedPlatformTarget{
		ID: "k8s-tgt", EngagementID: "eng-m10", Platform: "kubernetes", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "https://k8s.assigned.example:6443", AllowedHosts: []string{"k8s.assigned.example"},
		ClusterFingerprint: "sha256:pinned", NamespaceAllowlist: []string{"rt-assigned"},
		LabelAllowlist: map[string]string{"app": "assigned"}, CredentialRef: "cred-k8s",
		Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned cluster",
	}
}

func TestK8sTargetValidation(t *testing.T) {
	eng := m10Engagement()
	good := validK8sTarget()
	require.NoError(t, k8starget.ValidateKubernetesTarget(good, eng))

	cases := []struct {
		name string
		mut  func(*domain.AssignedPlatformTarget)
	}{
		{"lab mode", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "lab" }},
		{"production mode", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "production" }},
		{"wrong platform", func(t *domain.AssignedPlatformTarget) { t.Platform = "identity" }},
		{"no fingerprint", func(t *domain.AssignedPlatformTarget) { t.ClusterFingerprint = "" }},
		{"no namespaces", func(t *domain.AssignedPlatformTarget) { t.NamespaceAllowlist = nil }},
		{"bad namespace", func(t *domain.AssignedPlatformTarget) { t.NamespaceAllowlist = []string{"../default"} }},
		{"bad label key", func(t *domain.AssignedPlatformTarget) { t.LabelAllowlist = map[string]string{"rt.engagement": "x"} }},
		{"no credential", func(t *domain.AssignedPlatformTarget) { t.CredentialRef = "" }},
		{"no auth note", func(t *domain.AssignedPlatformTarget) { t.AuthorizationNote = "" }},
		{"no assigned by", func(t *domain.AssignedPlatformTarget) { t.AssignedBy = "" }},
		{"http endpoint", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "http://k8s.assigned.example:6443" }},
		{"host not allowed", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://evil.assigned.example:6443" }},
		{"userinfo", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://user:pass@k8s.assigned.example:6443" }},
		{"query", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://k8s.assigned.example:6443?x=1" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.mut(&bad)
			require.Error(t, k8starget.ValidateKubernetesTarget(bad, eng))
		})
	}
	inactive := eng
	inactive.Status = domain.EngagementArchived
	require.Error(t, k8starget.ValidateKubernetesTarget(good, inactive))
}

func TestK8sCapabilitySkips(t *testing.T) {
	want := map[string]bool{
		"kubelet_exposure_unavailable": false, "peirates_action": false,
		"kube_hunter_scan": false, "cdk_action": false, "etcd_unauth_exposure": false,
	}
	for _, skip := range attcoverage.PlatformSkips() {
		if _, ok := want[skip.Name]; ok {
			require.NotEmpty(t, skip.Reason)
			want[skip.Name] = true
		}
	}
	for name, seen := range want {
		require.True(t, seen, "missing k8s skip %s", name)
	}
	require.NotEmpty(t, k8starget.ScenarioIDs())
}

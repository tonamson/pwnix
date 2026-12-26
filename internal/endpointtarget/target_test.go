package endpointtarget_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
	"pwnix/internal/domain"
	"pwnix/internal/endpointtarget"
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

func validTarget() domain.AssignedPlatformTarget {
	return domain.AssignedPlatformTarget{
		ID: "ep-tgt", EngagementID: "eng-m10", Platform: "endpoint", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "10.0.0.9:22", AllowedHosts: []string{"10.0.0.9"}, HostKeyFingerprint: "SHA256:" + strings.Repeat("A", 43) + "=",
		CredentialRef: "cred-ep", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned host",
	}
}

func TestEndpointTarget(t *testing.T) {
	eng := m10Engagement()
	good := validTarget()
	require.NoError(t, endpointtarget.ValidateEndpointTarget(good, eng))
	sshURL := good
	sshURL.Endpoint = "ssh://10.0.0.9:2222"
	require.NoError(t, endpointtarget.ValidateEndpointTarget(sshURL, eng))

	cases := []struct {
		name string
		mut  func(*domain.AssignedPlatformTarget)
	}{
		{"lab", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "lab" }},
		{"production", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "production" }},
		{"wrong platform", func(t *domain.AssignedPlatformTarget) { t.Platform = "kubernetes" }},
		{"no port", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "10.0.0.9" }},
		{"path", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "10.0.0.9:22/x" }},
		{"userinfo", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "ssh://u@10.0.0.9:22" }},
		{"host not allowed", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "10.0.0.10:22" }},
		{"no fingerprint", func(t *domain.AssignedPlatformTarget) { t.HostKeyFingerprint = "" }},
		{"bad fingerprint", func(t *domain.AssignedPlatformTarget) { t.HostKeyFingerprint = "md5:abc" }},
		{"no credential", func(t *domain.AssignedPlatformTarget) { t.CredentialRef = "" }},
		{"no auth note", func(t *domain.AssignedPlatformTarget) { t.AuthorizationNote = "" }},
		{"no assigned by", func(t *domain.AssignedPlatformTarget) { t.AssignedBy = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.mut(&bad)
			require.Error(t, endpointtarget.ValidateEndpointTarget(bad, eng))
		})
	}
	inactive := eng
	inactive.Status = domain.EngagementArchived
	require.Error(t, endpointtarget.ValidateEndpointTarget(good, inactive))

	fp := "SHA256:" + strings.Repeat("A", 43) + "="
	kh, err := endpointtarget.HostKeyKnownHosts("10.0.0.9:2222", fp)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(kh), "[10.0.0.9]:2222 "))
	_, err = endpointtarget.HostKeyKnownHosts("10.0.0.9:22", "bad")
	require.Error(t, err)
	_, err = endpointtarget.HostKeyKnownHosts("not-a-host-port", fp)
	require.Error(t, err)
}

func TestEndpointCommands(t *testing.T) {
	for action, want := range map[string]string{
		"system_info": "uname -a; id; hostname", "users": "getent passwd", "network": "ss -tulpn",
		"linpeas": "bash -s", "lsof": "lsof -nP -i",
	} {
		cmd, ok := endpointtarget.LookupCommand(action)
		require.True(t, ok, action)
		require.Equal(t, want, cmd.Command)
		require.NotEmpty(t, cmd.TechniqueIDs)
	}
	argv, err := endpointtarget.EndpointWrapperArgv("system_info", 0)
	require.NoError(t, err)
	require.Equal(t, []string{"/opt/rt-endpoint/run_endpoint.sh", "--action", "system_info", "--identity", "/work/creds/id_ed25519", "--known-hosts", "/work/input/known_hosts"}, argv)
	argv, err = endpointtarget.EndpointWrapperArgv("pspy", 10)
	require.NoError(t, err)
	require.Equal(t, []string{"/opt/rt-endpoint/run_endpoint.sh", "--action", "pspy", "--identity", "/work/creds/id_ed25519", "--known-hosts", "/work/input/known_hosts", "--duration", "10"}, argv)
	_, err = endpointtarget.EndpointWrapperArgv("pspy", 31)
	require.Error(t, err)
	_, err = endpointtarget.EndpointWrapperArgv("arbitrary", 0)
	require.Error(t, err)

	// Capability skip registered.
	found := false
	for _, skip := range attcoverage.PlatformSkips() {
		if skip.Name == "macos_dynamic" {
			found = true
			require.NotEmpty(t, skip.Reason)
		}
	}
	require.True(t, found)
	require.True(t, errors.Is(err, err))
}

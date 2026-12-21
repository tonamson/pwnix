package cloudtools

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCloudAllowlistProwlerPacuStratusAndResearchHosts(t *testing.T) {
	require.Len(t, ProwlerServices(), ProwlerMaxServices)
	require.NoError(t, ValidateProwlerSelection([]string{"s3", "iam"}, []string{"s3_bucket_public"}))
	require.Error(t, ValidateProwlerSelection([]string{"unknown"}, nil))
	require.Error(t, ValidateProwlerSelection(nil, []string{"--debug"}))

	// Pacu mutations are explicit allowlist entries and cannot be smuggled as
	// raw flags or alternate module spellings.
	for _, action := range PacuMutatingActions() {
		spec, ok := LookupPacuAction(action)
		require.True(t, ok, action)
		require.True(t, spec.Mutating, action)
	}
	for _, action := range PacuReadActions() {
		require.False(t, IsPacuMutating(action), action)
	}
	_, ok := LookupPacuAction("exec")
	require.False(t, ok)
	require.False(t, IsPacuMutating("--exec"))

	// Stratus techniques are pinned to provider mappings.
	for _, id := range StratusTechniqueIDs() {
		tech, ok := LookupStratusTechnique(id)
		require.True(t, ok, id)
		require.Contains(t, tech.Argv, "--cleanup")
		require.NoError(t, ValidateStratusTechniqueProvider(id, tech.Provider))
	}
	require.Error(t, ValidateStratusTechniqueProvider("aws.unknown", "aws"))

	// cloud_enum research host allowlist rejects metadata/private endpoints
	// and non-allowlisted hosts.
	for _, host := range []string{"169.254.169.254", "10.0.0.1", "metadata.google.internal", "evil.example.com", "localhost"} {
		require.False(t, MatchResearchCloudStorageHost(host), host)
	}
	require.True(t, MatchResearchCloudStorageHost("bucket.s3.amazonaws.com"))
	require.True(t, MatchResearchCloudStorageHost("acct.blob.core.windows.net"))
}

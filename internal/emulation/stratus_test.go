package emulation

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudtools"
)

func TestStratusCatalogReusesCuratedAllowlist(t *testing.T) {
	cat := DefaultStratusCatalog()
	require.NotNil(t, cat)
	require.ElementsMatch(t, cloudtools.StratusTechniqueIDs(), cat.TechniqueIDs())
	require.NotEmpty(t, cat.Techniques())
	for _, tech := range cat.Techniques() {
		require.NotEmpty(t, tech.ID)
		require.NotEmpty(t, tech.Provider)
		require.NotEmpty(t, tech.Argv)
		got, ok := cat.Lookup(tech.ID)
		require.True(t, ok)
		require.Equal(t, tech.Provider, got.Provider)
		require.Equal(t, tech.Argv, got.Argv)
		provider, ok := cat.ProviderFor(tech.ID)
		require.True(t, ok)
		require.Equal(t, tech.Provider, provider)
		require.NoError(t, cat.ValidateProvider(tech.ID, tech.Provider))
		other := "azure"
		if tech.Provider == "azure" {
			other = "aws"
		}
		require.Error(t, cat.ValidateProvider(tech.ID, other))
	}
	_, ok := cat.Lookup("aws.fake.technique")
	require.False(t, ok)
	require.Error(t, cat.ValidateProvider("aws.fake.technique", "aws"))
	require.Error(t, cat.ValidateProvider("aws.credential-access.ec2-steal-instance-credentials", "gcp"))
	// Defensive copy: mutating returned slices does not mutate the catalog.
	techs := cat.Techniques()
	techs[0].Argv[0] = "tampered"
	again, ok := cat.Lookup(techs[0].ID)
	require.True(t, ok)
	require.NotEqual(t, "tampered", again.Argv[0])
}

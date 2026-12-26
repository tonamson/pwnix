package playbooks_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
	"pwnix/internal/playbooks"
)

func TestM9APTPlaybooks(t *testing.T) {
	for _, name := range []string{"apt-ad-chain", "apt-phishing-chain", "apt-windows-chain"} {
		spec, err := playbooks.LoadCatalogSpec(name)
		require.NoError(t, err, name)
		require.Equal(t, name, spec.Name)
		require.Equal(t, "apt", spec.Profile)
		require.Equal(t, "any", spec.Environment)
		require.NotEmpty(t, spec.Techniques)
		require.NotEmpty(t, spec.Cleanup)
		require.NotEmpty(t, spec.StopConditions)
		for _, tech := range spec.Techniques {
			require.NotEmpty(t, tech.Cleanup, "%s %s cleanup", name, tech.ID)
			require.NotEmpty(t, tech.Verification, "%s %s verification", name, tech.ID)
			require.NotEmpty(t, tech.ToolAllowlist)
			for _, tool := range tech.ToolAllowlist {
				switch tool {
				case "nmap_scan", "netexec_action", "impacket_action", "winrm_powershell",
					"session_collect", "exfil_stage", "exfil_c2_send", "phishing_simulate":
				default:
					t.Fatalf("%s %s uses unexpected tool %q", name, tech.ID, tool)
				}
			}
		}
	}
	// apt-cloud-chain is intentionally absent; the skip record remains.
	_, err := playbooks.LoadCatalogSpec("apt-cloud-chain")
	require.Error(t, err)
	found := false
	for _, skip := range attcoverage.DocumentedSkips() {
		if skip.Name == "apt_cloud_chain" {
			found = true
		}
	}
	require.True(t, found, "apt_cloud_chain capability skip must remain")

	// The embedded catalog includes all M9 playbooks alongside existing ones.
	specs, err := playbooks.LoadCatalog()
	require.NoError(t, err)
	names := map[string]bool{}
	for _, spec := range specs {
		names[spec.Name] = true
	}
	require.True(t, names["apt-ad-chain"])
	require.True(t, names["apt-phishing-chain"])
	require.True(t, names["apt-windows-chain"])
	require.False(t, names["apt-cloud-chain"])
}

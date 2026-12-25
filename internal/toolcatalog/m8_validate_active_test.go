package toolcatalog

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM8ValidationActiveManifests(t *testing.T) {
	for _, name := range []string{"ffuf", "nuclei", "sqlmap", "dns_axfr", "pcap_analyze"} {
		m, ok := Get(name)
		require.True(t, ok, "missing %s", name)
		require.NoError(t, Validate(m), "manifest %s must validate", name)
	}
	for _, name := range []string{"http_fetch", "poc_runner"} {
		m, ok := Get(name)
		require.True(t, ok)
		require.NoError(t, Validate(m), "legacy core manifest %s must remain valid", name)
	}

	// Missing/invalid mandatory M8 metadata fails validation for every Task 4
	// manifest family.
	base, _ := Get("ffuf")
	mut := func(fn func(*Manifest)) Manifest {
		m := base
		fn(&m)
		return m
	}
	for i, bad := range []Manifest{
		mut(func(m *Manifest) { m.License = "" }),
		mut(func(m *Manifest) { m.LicenseNote = "" }),
		mut(func(m *Manifest) { m.ApprovalClass = "" }),
		mut(func(m *Manifest) { m.ActionClasses = nil }),
		mut(func(m *Manifest) { m.AttackTechniqueIDs = nil }),
		mut(func(m *Manifest) { m.SandboxLimits = nil }),
		mut(func(m *Manifest) { m.ApprovalClass = "not-a-class" }),
	} {
		require.Error(t, Validate(bad), "bad ffuf case %d", i)
	}

	// recon-ext gateway manifest requires gateway protocols.
	axfr, _ := Get("dns_axfr")
	axfr.GatewayProtocols = nil
	require.Error(t, Validate(axfr))

	// pcap_analyze raw input path requires the input_artifact_id schema prop.
	pcap, _ := Get("pcap_analyze")
	pcap.RawInputPath = "/work/input/../capture.pcap"
	require.Error(t, Validate(pcap))

	// ActionPolicyForManifest resolves Task 4 approval classes.
	for name, want := range map[string]string{
		"ffuf": "web_scan", "nuclei": "web_scan",
		"sqlmap": "exploit", "dns_axfr": "scan", "pcap_analyze": "scan",
	} {
		m, ok := Get(name)
		require.True(t, ok)
		args := map[string]any{}
		if name == "sqlmap" || name == "ffuf" || name == "nuclei" || name == "dns_axfr" || name == "pcap_analyze" {
			args = map[string]any{}
		}
		resolved, err := ActionPolicyForManifest(m, args)
		require.NoError(t, err, name)
		require.Equal(t, want, resolved.ApprovalClass, name)
		require.Equal(t, want, resolved.ActionClass, name)
		require.Equal(t, "_default", resolved.ActionKey, name)
		require.True(t, resolved.RequiresApproval, name)
	}
}

package attcoverage_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

func TestM9AttackIDs(t *testing.T) {
	techniques := attcoverage.Techniques()
	require.NotEmpty(t, techniques)
	seen := map[string]bool{}
	statuses := map[string]bool{
		attcoverage.StatusImplemented: true,
		attcoverage.StatusDeferred:    true,
		attcoverage.StatusExcluded:    true,
	}
	for _, tech := range techniques {
		require.NoError(t, attcoverage.ValidateTechniqueID(tech.ID), tech.ID)
		require.False(t, seen[tech.ID], "duplicate technique %s", tech.ID)
		seen[tech.ID] = true
		require.NotEmpty(t, tech.Name, tech.ID)
		require.NotEmpty(t, tech.Tactic, tech.ID)
		require.NotEmpty(t, tech.Workstream, tech.ID)
		require.True(t, statuses[tech.Status], "%s status %q", tech.ID, tech.Status)
		require.NotEmpty(t, tech.Mechanism, tech.ID)
	}

	// Expanded per-ID entries exist for multi-ID matrix rows.
	for _, id := range []string{
		"T1074", "T1074.001", "T1560", "T1560.001", "T1056", "T1056.001",
		"T1052", "T1052.001", "T1562", "T1562.001", "T1070", "T1070.001",
		"T1491", "T1491.001", "T1566", "T1566.001", "T1566.002", "T1566.003",
		"T1078", "T1078.002", "T1078.004", "T1195", "T1195.001", "T1195.002", "T1195.003",
		"T1583", "T1587", "T1588", "T1608", "T1498", "T1499", "T1189", "T1200", "T1199",
	} {
		require.True(t, seen[id], "missing technique %s", id)
	}
	// Per-ID overrides never overclaim.
	byID := map[string]attcoverage.Technique{}
	for _, tech := range techniques {
		byID[tech.ID] = tech
	}
	require.Equal(t, attcoverage.StatusDeferred, byID["T1566.003"].Status)
	require.Equal(t, attcoverage.StatusDeferred, byID["T1078.004"].Status)
	require.Equal(t, attcoverage.StatusExcluded, byID["T1498"].Status)
	require.Equal(t, attcoverage.StatusExcluded, byID["T1499"].Status)
	require.Equal(t, attcoverage.StatusExcluded, byID["T1195.003"].Status)
	require.Equal(t, attcoverage.StatusExcluded, byID["T1189"].Status)
	require.Equal(t, attcoverage.StatusExcluded, byID["T1200"].Status)
	require.Equal(t, attcoverage.StatusExcluded, byID["T1199"].Status)
	require.Equal(t, attcoverage.StatusImplemented, byID["T1005"].Status)

	// Workstream filtering.
	exfil := attcoverage.TechniquesByWorkstream("Exfiltration")
	require.NotEmpty(t, exfil)
	for _, tech := range exfil {
		require.Equal(t, "Exfiltration", tech.Workstream)
	}
	require.Empty(t, attcoverage.TechniquesByWorkstream("nonexistent"))

	// Technique ID validation.
	require.NoError(t, attcoverage.ValidateTechniqueID("T1074.001"))
	require.NoError(t, attcoverage.ValidateTechniqueID("T1005"))
	for _, bad := range []string{"", "T12", "T12345", "t1005", "T1005.01", "T1005.001.002", "X1005"} {
		require.Error(t, attcoverage.ValidateTechniqueID(bad), bad)
	}
}

func TestM9NamesAndCapabilitySkips(t *testing.T) {
	require.Equal(t, "pwnix-tools-exfil:local", attcoverage.ImageExfilTools)
	require.Equal(t, "session_collect", attcoverage.ToolSessionCollect)
	require.Equal(t, "stage_data", attcoverage.ToolStageData)
	require.Equal(t, "gowitness_scan", attcoverage.ToolGowitnessScan)
	require.Equal(t, "exfil_stage", attcoverage.ToolExfilStage)
	require.Equal(t, "exfil_send", attcoverage.ToolExfilSend)
	require.Equal(t, "exfil_c2_send", attcoverage.ToolExfilC2Send)
	require.Equal(t, "defense_impairment", attcoverage.ToolDefenseImpairment)
	require.Equal(t, "impact_simulate", attcoverage.ToolImpactSimulate)
	require.Equal(t, "coverage_validate", attcoverage.ToolCoverageValidate)
	require.Equal(t, "phishing_simulate", attcoverage.ToolPhishingSimulate)
	require.Equal(t, "remote_access_check", attcoverage.ToolRemoteAccessCheck)
	require.Equal(t, "supply_chain_simulate", attcoverage.ToolSupplyChainSim)

	manifests := attcoverage.ManifestNames()
	require.Equal(t, []string{attcoverage.ToolExfilSend}, manifests)
	internals := attcoverage.InternalToolNames()
	expectedInternal := []string{
		"coverage_validate", "defense_impairment", "exfil_c2_send", "exfil_stage",
		"impact_simulate", "phishing_simulate", "remote_access_check", "session_collect",
		"stage_data", "supply_chain_simulate",
	}
	require.Equal(t, expectedInternal, internals)
	require.True(t, sort.StringsAreSorted(internals))
	seen := map[string]bool{}
	for _, name := range append(append([]string{}, internals...), manifests...) {
		require.False(t, seen[name], "duplicate M9 name %s", name)
		seen[name] = true
	}

	// Documented skips are non-empty, unique, and no skipped tool has a manifest.
	skips := attcoverage.DocumentedSkips()
	require.NotEmpty(t, skips)
	skipSeen := map[string]bool{}
	for _, skip := range skips {
		require.NotEmpty(t, skip.Name)
		require.NotEmpty(t, skip.Kind)
		require.NotEmpty(t, skip.Reason)
		require.NotEmpty(t, skip.PlanOrigin)
		require.False(t, skipSeen[skip.Name], "duplicate skip %s", skip.Name)
		skipSeen[skip.Name] = true
		if skip.Kind == "tool" || skip.Kind == "manifest" {
			_, hasManifest := toolcatalog.Get(skip.Name)
			require.False(t, hasManifest, "skipped tool %s must not have a manifest", skip.Name)
		}
	}
	for _, required := range []string{
		"clipboard_capture", "input_capture", "m365_collection", "windows_vm_screenshot",
		"siem_container_profile", "network_dos", "evilginx_proxy", "apt_cloud_chain",
	} {
		require.True(t, skipSeen[required], "missing documented skip %s", required)
	}
	require.Contains(t, strings.Join([]string{attcoverage.ToolExfilSend}, ","), "exfil_send")
	require.True(t, policy.ValidM9Pack(policy.PackExfiltration))
}

func TestCollectionCapabilitySkips(t *testing.T) {
	skips := map[string]attcoverage.CapabilitySkip{}
	for _, skip := range attcoverage.DocumentedSkips() {
		skips[skip.Name] = skip
	}
	browser, ok := skips["browser_screenshot"]
	require.True(t, ok, "browser_screenshot skip record must be documented")
	require.NotEmpty(t, browser.Reason)
	require.Contains(t, browser.Reason, "pwnix-tools-browser")
	require.Equal(t, "M9 Task 3", browser.PlanOrigin)

	// No M9 screenshot manifest, image registration or tool name exists.
	if _, ok := toolcatalog.Get("gowitness_scan"); ok {
		t.Fatal("gowitness_scan must not have a manifest when the browser image is skipped")
	}
	for _, name := range attcoverage.ManifestNames() {
		require.NotEqual(t, "gowitness_scan", name)
	}
	root := attcoverageRepoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "internal", "toolcatalog", "manifests", "gowitness_scan.json")); err == nil {
		t.Fatal("no M9 gowitness_scan manifest file may exist when the browser image is skipped")
	}
	for _, skip := range []string{"clipboard_capture", "input_capture", "m365_collection", "windows_vm_screenshot"} {
		require.Contains(t, skips, skip)
		_, hasManifest := toolcatalog.Get(skip)
		require.False(t, hasManifest, "skipped capability %s must not have a manifest", skip)
	}
}

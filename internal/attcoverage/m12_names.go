package attcoverage

import "sort"

// M12 autonomous APT control-plane tool names. Image/tool manifests are added
// by later M12 tasks; this file only declares the stable internal names so the
// policy/tool catalog foundation can reference them without duplicates.
const (
	ToolImplantDeploy      = "implant_deploy"
	ToolImplantSession     = "implant_session"
	ToolPersistenceManage  = "persistence_manage"
	ToolExfilReal          = "exfil_real"
	ToolStealthApply       = "stealth_apply"
	ToolAutonomousCampaign = "autonomous_campaign"
	ToolVulnResearch       = "vuln_research"
	ToolExploitSynthesize  = "exploit_synthesize"
	ToolPayloadBuild       = "payload_build"
)

// M12InternalToolNames returns the M12 control-plane internal tool names.
func M12InternalToolNames() []string {
	out := []string{
		ToolImplantDeploy, ToolImplantSession, ToolPersistenceManage,
		ToolExfilReal, ToolStealthApply, ToolAutonomousCampaign,
		ToolVulnResearch, ToolExploitSynthesize, ToolPayloadBuild,
	}
	sort.Strings(out)
	return out
}

// M12ManifestNames returns M12 sandbox manifest names. No M12 manifests exist
// at Task 1 foundation; later tasks append verified manifest names only.
func M12ManifestNames() []string { return nil }

// M12DocumentedSkips returns M12 capability skip records. Task 1 introduces no
// new skipped atomic/image because none is required yet; later tasks append
// records only for genuinely unavailable atomics or images.
func M12DocumentedSkips() []CapabilitySkip { return nil }

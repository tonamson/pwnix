// Package attcoverage holds the canonical M9 attack-coverage tool/image names,
// the ATT&CK technique registry and documented capability skips. Pack/class
// constants live in internal/policy/policy_m9.go as the single source.
package attcoverage

import "sort"

const (
	ToolSessionCollect    = "session_collect"
	ToolStageData         = "stage_data"
	ToolGowitnessScan     = "gowitness_scan"
	ToolExfilStage        = "exfil_stage"
	ToolExfilSend         = "exfil_send"
	ToolExfilC2Send       = "exfil_c2_send"
	ToolDefenseImpairment = "defense_impairment"
	ToolImpactSimulate    = "impact_simulate"
	ToolCoverageValidate  = "coverage_validate"
	ToolPhishingSimulate  = "phishing_simulate"
	ToolRemoteAccessCheck = "remote_access_check"
	ToolSupplyChainSim    = "supply_chain_simulate"

	ImageExfilTools = "pwnix-tools-exfil:local"
)

// ManifestNames returns the M9 sandbox manifest tool names, filtered by
// documented skips (currently exfil_send only; gowitness_scan extends the
// existing M6 manifest in place and is not listed here).
func ManifestNames() []string {
	skipped := map[string]bool{}
	for _, skip := range DocumentedSkips() {
		if skip.Kind == "tool" || skip.Kind == "manifest" {
			skipped[skip.Name] = true
		}
	}
	out := make([]string, 0, 1)
	for _, name := range []string{ToolExfilSend} {
		if !skipped[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// InternalToolNames returns the M9 control-plane internal tool names.
func InternalToolNames() []string {
	out := []string{
		ToolSessionCollect,
		ToolStageData,
		ToolExfilStage,
		ToolExfilC2Send,
		ToolDefenseImpairment,
		ToolImpactSimulate,
		ToolCoverageValidate,
		ToolPhishingSimulate,
		ToolRemoteAccessCheck,
		ToolSupplyChainSim,
	}
	sort.Strings(out)
	return out
}

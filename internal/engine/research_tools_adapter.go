package engine

import (
	"pwnix/internal/domain"
	"pwnix/internal/researchtools"
)

// additionalResearchToolGateMeta resolves the declared H6 gate metadata for
// the H3 additional researchtools without duplicating source_* registration.
// The boolean result distinguishes the H3 tools from existing U5 role tools.
func additionalResearchToolGateMeta(name string) (TargetExtractor, GateMode, string, string, bool, bool) {
	switch name {
	case researchtools.ToolResearchPatchSearch,
		researchtools.ToolResearchOASTInteractions,
		researchtools.ToolResearchCandidateReport:
		return nil, GateModeReadonlyLocal, "local", "", true, true
	case researchtools.ToolResearchSourceBuild,
		researchtools.ToolResearchStaticScan,
		researchtools.ToolResearchVariantAnalyze,
		researchtools.ToolResearchFuzzRun,
		researchtools.ToolResearchCrashTriage,
		researchtools.ToolResearchExperimentRun,
		researchtools.ToolResearchOASTSession,
		researchtools.ToolResearchVerifySubmit:
		// Local control-plane actions whose services validate scope/assets and
		// run only in the pinned sandbox/runtime; they declare an explicit
		// no-target extractor, actions cap metric and gated pipeline.
		return NoTargetExtractor(), GateModeGated, "local", domain.CapMetricActions, true, true
	default:
		return nil, "", "", "", false, false
	}
}

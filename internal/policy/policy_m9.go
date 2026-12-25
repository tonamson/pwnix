package policy

// M9 ATT&CK coverage expansion policy constants: packs, tool classes,
// approval classes and campaign action-class strings. Single source of truth
// for M9; internal/attcoverage keeps only tool/image names.

const (
	PackCollection        = "collection"
	PackExfiltration      = "exfiltration"
	PackDefenseImpairment = "defense-impairment"
	PackAttackValidation  = "attack-validation"
	PackImpact            = "impact"
	PackInitialAccess     = "initial-access"
	PackAPTCampaign       = "apt-campaign"
)

const (
	ClassCollection        ToolClass = "collection"
	ClassExfiltration      ToolClass = "exfiltration"
	ClassDefenseImpairment ToolClass = "defense_impairment"
	ClassImpact            ToolClass = "impact"
	ClassInitialAccess     ToolClass = "initial_access"
)

// M9 approval classes. Exfiltration, defense_impairment, impact and
// initial_access are dangerous (always require explicit approval); collection
// is per-invocation only when the tool declares RequiresApproval.
const (
	ApprovalClassCollection        = "collection"
	ApprovalClassExfiltration      = "exfiltration"
	ApprovalClassDefenseImpairment = "defense_impairment"
	ApprovalClassImpact            = "impact"
	ApprovalClassInitialAccess     = "initial_access"
)

// M9 campaign action-class strings used by impact evaluation and coverage.
const (
	CampaignActionClassImpact            = "impact"
	CampaignActionClassImpactDestructive = "impact_destructive"
)

// ValidM9Pack reports whether pack is one of the M9 tool packs.
func ValidM9Pack(pack string) bool {
	switch pack {
	case PackCollection, PackExfiltration, PackDefenseImpairment,
		PackAttackValidation, PackImpact, PackInitialAccess, PackAPTCampaign:
		return true
	}
	return false
}

// M9DefaultStepUpClasses returns the M9 step-up default classes in order
// (appended to the base binding defaults by domain.DefaultStepUpClasses).
func M9DefaultStepUpClasses() []string {
	return []string{
		ApprovalClassExfiltration,
		ApprovalClassDefenseImpairment,
		ApprovalClassImpact,
		ApprovalClassInitialAccess,
	}
}

// M9DangerousApprovalClasses returns the M9 dangerous approval classes
// (collection is not included: it is per-invocation when declared).
func M9DangerousApprovalClasses() []string {
	return []string{
		ApprovalClassExfiltration,
		ApprovalClassDefenseImpairment,
		ApprovalClassImpact,
		ApprovalClassInitialAccess,
	}
}

// M9StepUpActionClasses returns the approval classes that must step up in the
// U1 action-class vocabulary (mirrors domain.DefaultStepUpClasses additions).
func M9StepUpActionClasses() []string { return M9DefaultStepUpClasses() }

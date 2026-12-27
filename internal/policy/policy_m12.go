package policy

import (
	"fmt"
	"strings"

	"pwnix/internal/domain"
)

// M12 autonomous APT pack, tool classes and matching approval classes.
// M12 extends the explicit autonomous_apt capability set; non-M12 behavior is
// unchanged and destructive actions remain two-key gated.
const (
	PackAutonomousAPT = "autonomous_apt"

	ClassPersistence        ToolClass = "persistence"
	ClassStealthEvasion     ToolClass = "stealth_evasion"
	ClassRealExfiltration   ToolClass = "real_exfiltration"
	ClassImplantC2          ToolClass = "implant_c2"
	ClassAutonomousCampaign ToolClass = "autonomous_campaign"
	ClassExploitResearch    ToolClass = "exploit_research"
)

// M12 approval classes. personality: persistence reuses the canonical
// persistence approval class; every other class is additive.
const (
	ApprovalClassPersistence        = "persistence"
	ApprovalClassStealthEvasion     = "stealth_evasion"
	ApprovalClassRealExfiltration   = "real_exfiltration"
	ApprovalClassImplantC2          = "implant_c2"
	ApprovalClassAutonomousCampaign = "autonomous_campaign"
	ApprovalClassExploitResearch    = "exploit_research"
)

func init() {
	// Register M12 approval classes additively so policy.Evaluate and manifest
	// validation accept them without editing the shared class table owner.
	for _, class := range []string{
		ApprovalClassPersistence, ApprovalClassStealthEvasion,
		ApprovalClassRealExfiltration, ApprovalClassImplantC2,
		ApprovalClassAutonomousCampaign, ApprovalClassExploitResearch,
	} {
		if validApprovalClasses == nil {
			validApprovalClasses = approvalClassSet{}
		}
		validApprovalClasses[class] = true
	}
	for _, class := range []string{
		ApprovalClassPersistence, ApprovalClassStealthEvasion,
		ApprovalClassRealExfiltration, ApprovalClassImplantC2,
		ApprovalClassAutonomousCampaign, ApprovalClassExploitResearch,
	} {
		if dangerousApprovalClasses == nil {
			dangerousApprovalClasses = approvalClassSet{}
		}
		dangerousApprovalClasses[class] = true
	}
}

// ValidM12Pack reports whether pack is the M12 autonomous APT pack.
func ValidM12Pack(pack string) bool { return pack == PackAutonomousAPT }

// M12ToolClasses returns the canonical M12 tool classes.
func M12ToolClasses() []ToolClass {
	return []ToolClass{
		ClassPersistence, ClassStealthEvasion, ClassRealExfiltration,
		ClassImplantC2, ClassAutonomousCampaign, ClassExploitResearch,
	}
}

// M12ApprovalClassForClass maps an M12 tool class to its approval class.
func M12ApprovalClassForClass(class ToolClass) (string, bool) {
	switch class {
	case ClassPersistence:
		return ApprovalClassPersistence, true
	case ClassStealthEvasion:
		return ApprovalClassStealthEvasion, true
	case ClassRealExfiltration:
		return ApprovalClassRealExfiltration, true
	case ClassImplantC2:
		return ApprovalClassImplantC2, true
	case ClassAutonomousCampaign:
		return ApprovalClassAutonomousCampaign, true
	case ClassExploitResearch:
		return ApprovalClassExploitResearch, true
	default:
		return "", false
	}
}

// M12ClassRisk returns the fail-closed risk mapping for M12 classes.
func M12ClassRisk(class ToolClass) string {
	switch class {
	case ClassPersistence, ClassStealthEvasion, ClassExploitResearch:
		return "high"
	case ClassRealExfiltration, ClassImplantC2, ClassAutonomousCampaign:
		return "critical"
	default:
		return "critical"
	}
}

// ValidateM12ToolManifest validates the M12 pack/class/approval/risk mapping
// for a tool manifest at the policy boundary.
func ValidateM12ToolManifest(pack string, class ToolClass, approvalClass, risk string, requiresApproval bool) error {
	if !ValidM12Pack(pack) {
		return fmt.Errorf("policy: invalid M12 pack %q", pack)
	}
	wantApproval, ok := M12ApprovalClassForClass(class)
	if !ok {
		return fmt.Errorf("policy: unknown M12 tool class %q", class)
	}
	if strings.TrimSpace(approvalClass) != wantApproval {
		return fmt.Errorf("policy: M12 class %q requires approval class %q", class, wantApproval)
	}
	if !ValidApprovalClass(approvalClass) {
		return fmt.Errorf("policy: M12 approval class %q is not registered", approvalClass)
	}
	if risk != M12ClassRisk(class) {
		return fmt.Errorf("policy: M12 class %q requires risk %q", class, M12ClassRisk(class))
	}
	if !requiresApproval {
		return fmt.Errorf("policy: M12 class %q requires explicit approval", class)
	}
	return nil
}

// M12DefaultStepUpClasses returns the M12 approval classes that must step up.
func M12DefaultStepUpClasses() []string {
	return []string{
		ApprovalClassStealthEvasion, ApprovalClassRealExfiltration,
		ApprovalClassImplantC2, ApprovalClassAutonomousCampaign,
		ApprovalClassExploitResearch,
	}
}

// M12DangerousApprovalClasses returns the M12 dangerous classes.
func M12DangerousApprovalClasses() []string {
	return []string{
		ApprovalClassPersistence, ApprovalClassStealthEvasion,
		ApprovalClassRealExfiltration, ApprovalClassImplantC2,
		ApprovalClassAutonomousCampaign, ApprovalClassExploitResearch,
	}
}

// AutonomousAPTAutoApproval evaluates the M12 profile auto-approval rule for a
// single action class. It never auto-approves destructive actions and fails
// closed for invalid profiles or disallowed classes.
func AutonomousAPTAutoApproval(profile domain.AutonomousAPTProfile, class ToolClass, destructive bool) (bool, string) {
	if err := profile.Validate(); err != nil {
		return false, "profile invalid: " + err.Error()
	}
	_, ok := M12ApprovalClassForClass(class)
	if !ok {
		return false, "unknown M12 tool class"
	}
	profileClass := map[ToolClass]string{
		ClassPersistence:        domain.APTActionClassPersistence,
		ClassStealthEvasion:     domain.APTActionClassStealthEvasion,
		ClassRealExfiltration:   domain.APTActionClassRealExfiltration,
		ClassImplantC2:          domain.APTActionClassImplantC2,
		ClassAutonomousCampaign: domain.APTActionClassAutonomousCampaign,
		ClassExploitResearch:    domain.APTActionClassExploitResearch,
	}[class]
	allowed := false
	for _, c := range profile.AllowedActionClasses {
		if c == profileClass {
			allowed = true
			break
		}
	}
	if !allowed {
		return false, "action class not allowed by autonomous profile"
	}
	if destructive {
		if !profile.Destructive || !profile.TwoKeyRequired {
			return false, "destructive actions require destructive two_key_required profile"
		}
		return false, "destructive actions require explicit two-key approval"
	}
	if !profile.KillSwitch {
		return false, "autonomous profile requires kill_switch"
	}
	return true, "allowed by autonomous profile"
}

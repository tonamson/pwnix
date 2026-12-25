package policy

import (
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// ToolV2Context is the tool-level input to the V2 policy adapter. It carries
// the resolved action policy (from toolcatalog.ActionPolicyForManifest, never
// recomputed here) plus the engagement/policy/target/segment context.
type ToolV2Context struct {
	Tool             string
	Pack             string
	ActionClass      string
	ApprovalClass    string
	Risk             string
	LabProfile       string
	LabOnly          bool
	NetworkMode      string
	RequiresApproval bool
	// PassiveSource names the exact passive-source token an M8 passive tool
	// requires in PassiveSourcesEnabled. Zero value leaves existing behavior
	// unchanged.
	PassiveSource string
	Engagement    domain.Engagement
	Policy        domain.EngagementPolicy
	TargetHost    string
	SegmentID     string
	Caps          domain.Caps
	Now           time.Time
}

// EvaluateToolV2 adapts a resolved tool manifest invocation onto the shared
// U1 policy.EvaluateV2 campaign/step-up evaluator. Explicit deny rules and
// fail-closed engagement/policy validation always win. Step-up is forced for
// the default/configured step-up classes (action class or approval class) and
// for high/critical (or unknown) risk even when a matching auto_allow rule
// exists. Lab-only tools outside an enabled lab profile and tools outside the
// engagement's allowed packs/tools allowlist are denied before execution.
// Legacy policy.Evaluate is left unchanged for manifests without action_classes.
func EvaluateToolV2(ctx ToolV2Context) DecisionV2 {
	class := normalizeToken(ctx.ActionClass)
	approvalClass := normalizeToken(ctx.ApprovalClass)
	if class == "" {
		class = approvalClass
	}
	deny := func(reason string) DecisionV2 {
		return DecisionV2{Decision: DecisionDeny, Reason: reason, Class: class}
	}

	if class != "" && !ValidApprovalClass(class) {
		return deny(fmt.Sprintf("unknown action class %q", ctx.ActionClass))
	}
	if approvalClass != "" && !ValidApprovalClass(approvalClass) {
		return deny(fmt.Sprintf("unknown approval class %q", ctx.ApprovalClass))
	}
	if err := domain.ValidateLabProfiles(ctx.Policy.LabProfiles); err != nil {
		return deny("engagement lab profile policy is invalid")
	}
	if ctx.LabProfile != "" && !domain.ValidLabProfile(ctx.LabProfile) {
		return deny(fmt.Sprintf("unknown lab profile %q", ctx.LabProfile))
	}
	if ctx.LabOnly && strings.TrimSpace(ctx.LabProfile) == "" {
		return deny("lab-only tool requires a resolved lab profile")
	}
	if ctx.LabProfile != "" && !containsString(ctx.Policy.LabProfiles, ctx.LabProfile) {
		return deny(fmt.Sprintf("lab profile %q is not enabled for this engagement", ctx.LabProfile))
	}
	if !toolContextListed(ctx.Policy.AllowedPacksTools, ctx.Tool, ctx.Pack) {
		return deny(fmt.Sprintf("tool %q is outside the engagement allowed packs/tools", ctx.Tool))
	}
	if ctx.PassiveSource != "" && !passiveSourceEnabled(ctx.Policy.PassiveSourcesEnabled, ctx.PassiveSource) {
		return deny(fmt.Sprintf("passive source %q is not enabled for this engagement", ctx.PassiveSource))
	}
	if _, err := EffectiveCaps(ctx.Policy); err != nil {
		return deny("malformed caps policy: " + err.Error())
	}

	decision := EvaluateV2(ActionContext{
		Tool:        ctx.Tool,
		ActionClass: class,
		Risk:        ctx.Risk,
		Engagement:  ctx.Engagement,
		Policy:      ctx.Policy,
		TargetHost:  ctx.TargetHost,
		SegmentID:   ctx.SegmentID,
		Now:         ctx.Now,
	})
	if decision.Decision == DecisionDeny {
		return decision
	}

	stepUpClasses, err := parseStepUpClasses(ctx.Policy.StepUpClassesJSON)
	if err != nil {
		return deny("malformed step-up classes JSON: " + err.Error())
	}
	risk := normalizeToken(ctx.Risk)
	forceStepUp := func(reason string) DecisionV2 {
		return DecisionV2{
			Decision: DecisionStepUp,
			RuleID:   decision.RuleID,
			Reason:   reason,
			Class:    class,
		}
	}
	if ctx.RequiresApproval {
		if decision.Decision != DecisionStepUp {
			return forceStepUp("manifest requires_approval requires explicit approval")
		}
		return decision
	}
	if risk != "low" && risk != "medium" {
		if decision.Decision != DecisionStepUp {
			return forceStepUp(fmt.Sprintf("risk level %q requires step-up approval", ctx.Risk))
		}
		return decision
	}
	if class != "" && stepUpClasses[class] {
		if decision.Decision != DecisionStepUp {
			return forceStepUp(fmt.Sprintf("step-up class %q requires explicit approval", class))
		}
		return decision
	}
	if approvalClass != "" && stepUpClasses[approvalClass] {
		if decision.Decision != DecisionStepUp {
			return forceStepUp(fmt.Sprintf("approval class %q requires explicit approval", approvalClass))
		}
		return decision
	}
	return decision
}

func toolContextListed(allowed []string, tool, pack string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, entry := range allowed {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if e == tool || (pack != "" && e == pack) {
			return true
		}
	}
	return false
}

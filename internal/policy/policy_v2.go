package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"rtresearch/internal/domain"
)

// V2 campaign decisions. DecisionDeny is shared with the legacy DecisionKind
// constants in policy.go ("deny").
const (
	DecisionAutoAllow = "auto_allow"
	DecisionStepUp    = "step_up"
)

// ActionContext is the input to the V2 campaign/step-up policy evaluation.
type ActionContext struct {
	Tool        string
	ActionClass string
	Risk        string
	Engagement  domain.Engagement
	Policy      domain.EngagementPolicy
	TargetHost  string
	SegmentID   string
}

// DecisionV2 is the structured result of EvaluateV2.
type DecisionV2 struct {
	Decision string
	RuleID   string
	Reason   string
	Class    string
}

type campaignRule struct {
	ID          string `json:"id"`
	ActionClass string `json:"action_class"`
	Tool        string `json:"tool"`
	RiskMin     string `json:"risk_min"`
	RiskMax     string `json:"risk_max"`
	Environment string `json:"environment"`
	Decision    string `json:"decision"`
}

var riskRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// EvaluateV2 applies V2 campaign rules and step-up policy.
//
// Precedence is deny > step_up > auto_allow. The engagement must be active
// with a valid profile/environment; unknown approval modes and malformed
// campaign-rule or step-up-class JSON fail closed as deny. Matching explicit
// deny rules always win (including over strict mode and step-up classes).
// After deny rules, strict mode always yields step_up. Step-up classes
// (configured list, or the §3.11 defaults when empty) and matching step_up
// rules yield step_up even when an auto_allow rule also matches. A matching
// auto_allow rule applies before the risk/environment fallback: low risk
// auto_allow; medium risk auto_allow in lab and step_up in production;
// high/critical/unknown risk step_up.
func EvaluateV2(ctx ActionContext) DecisionV2 {
	class := normalizeToken(ctx.ActionClass)
	deny := func(reason string) DecisionV2 {
		return DecisionV2{Decision: DecisionDeny, Reason: reason, Class: class}
	}

	eng := ctx.Engagement
	if eng.Status != domain.EngagementActive {
		return deny("engagement is not active")
	}
	env := eng.Environment.Effective()
	if !env.Valid() {
		return deny(fmt.Sprintf("unknown engagement environment %q", eng.Environment))
	}
	profile := eng.Profile.Effective()
	if !profile.Valid() {
		return deny(fmt.Sprintf("unknown engagement profile %q", eng.Profile))
	}
	mode := ctx.Policy.ApprovalMode
	switch mode {
	case domain.ApprovalModeRiskBased, domain.ApprovalModeStrict:
	default:
		return deny(fmt.Sprintf("unknown approval mode %q", ctx.Policy.ApprovalMode))
	}

	rules, err := parseCampaignRules(ctx.Policy.CampaignRulesJSON)
	if err != nil {
		return deny("malformed campaign rules JSON: " + err.Error())
	}
	stepUpClasses, err := parseStepUpClasses(ctx.Policy.StepUpClassesJSON)
	if err != nil {
		return deny("malformed step-up classes JSON: " + err.Error())
	}

	risk := normalizeToken(ctx.Risk)
	var denyRule, stepRule, allowRule *campaignRule
	for i := range rules {
		r := &rules[i]
		if !campaignRuleMatches(r, ctx, env, risk, class) {
			continue
		}
		switch r.Decision {
		case DecisionDeny:
			if denyRule == nil {
				denyRule = r
			}
		case DecisionStepUp:
			if stepRule == nil {
				stepRule = r
			}
		case DecisionAutoAllow:
			if allowRule == nil {
				allowRule = r
			}
		}
	}
	if denyRule != nil {
		return DecisionV2{
			Decision: DecisionDeny,
			RuleID:   denyRule.ID,
			Reason:   fmt.Sprintf("denied by campaign rule %q", denyRule.ID),
			Class:    class,
		}
	}
	if mode == domain.ApprovalModeStrict {
		ruleID := ""
		if stepRule != nil {
			ruleID = stepRule.ID
		}
		return DecisionV2{
			Decision: DecisionStepUp,
			RuleID:   ruleID,
			Reason:   "strict approval mode requires step-up approval",
			Class:    class,
		}
	}
	if class != "" && stepUpClasses[class] {
		reason := fmt.Sprintf("step-up class %q requires explicit approval", class)
		if stepRule != nil {
			return DecisionV2{
				Decision: DecisionStepUp,
				RuleID:   stepRule.ID,
				Reason:   reason,
				Class:    class,
			}
		}
		return DecisionV2{Decision: DecisionStepUp, Reason: reason, Class: class}
	}
	if stepRule != nil {
		return DecisionV2{
			Decision: DecisionStepUp,
			RuleID:   stepRule.ID,
			Reason:   fmt.Sprintf("step-up required by campaign rule %q", stepRule.ID),
			Class:    class,
		}
	}
	if allowRule != nil {
		return DecisionV2{
			Decision: DecisionAutoAllow,
			RuleID:   allowRule.ID,
			Reason:   fmt.Sprintf("auto-allowed by campaign rule %q", allowRule.ID),
			Class:    class,
		}
	}

	switch risk {
	case "low":
		return DecisionV2{
			Decision: DecisionAutoAllow,
			Reason:   "low-risk action auto-allowed",
			Class:    class,
		}
	case "medium":
		if env == domain.EnvironmentLab {
			return DecisionV2{
				Decision: DecisionAutoAllow,
				Reason:   "medium-risk action auto-allowed in lab environment",
				Class:    class,
			}
		}
		return DecisionV2{
			Decision: DecisionStepUp,
			Reason:   "medium-risk action requires step-up approval in production environment",
			Class:    class,
		}
	default:
		reason := fmt.Sprintf("risk level %q requires step-up approval", ctx.Risk)
		if risk == "high" || risk == "critical" {
			reason = fmt.Sprintf("%s-risk action requires step-up approval", risk)
		}
		return DecisionV2{
			Decision: DecisionStepUp,
			Reason:   reason,
			Class:    class,
		}
	}
}

func parseCampaignRules(raw string) ([]campaignRule, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("campaign rules must be a JSON array")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var rules []campaignRule
	if err := dec.Decode(&rules); err != nil {
		return nil, err
	}
	if err := requireJSONEOF(dec); err != nil {
		return nil, err
	}
	for i := range rules {
		r := &rules[i]
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			return nil, fmt.Errorf("rule %d is missing id", i)
		}
		r.ActionClass = normalizeToken(r.ActionClass)
		r.Tool = strings.TrimSpace(r.Tool)
		r.RiskMin = normalizeToken(r.RiskMin)
		r.RiskMax = normalizeToken(r.RiskMax)
		r.Environment = normalizeToken(r.Environment)
		r.Decision = normalizeToken(r.Decision)
		switch r.Decision {
		case DecisionAutoAllow, DecisionStepUp, DecisionDeny:
		default:
			return nil, fmt.Errorf("rule %q has invalid decision %q", r.ID, r.Decision)
		}
		if r.RiskMin != "" {
			if _, ok := riskRank[r.RiskMin]; !ok {
				return nil, fmt.Errorf("rule %q has invalid risk_min %q", r.ID, r.RiskMin)
			}
		}
		if r.RiskMax != "" {
			if _, ok := riskRank[r.RiskMax]; !ok {
				return nil, fmt.Errorf("rule %q has invalid risk_max %q", r.ID, r.RiskMax)
			}
		}
		if r.RiskMin != "" && r.RiskMax != "" && riskRank[r.RiskMin] > riskRank[r.RiskMax] {
			return nil, fmt.Errorf("rule %q has risk_min greater than risk_max", r.ID)
		}
		if r.Environment != "" {
			env := domain.Environment(r.Environment)
			if env != domain.EnvironmentLab && env != domain.EnvironmentProduction {
				return nil, fmt.Errorf("rule %q has invalid environment %q", r.ID, r.Environment)
			}
		}
	}
	return rules, nil
}

func parseStepUpClasses(raw string) (map[string]bool, error) {
	trimmed := strings.TrimSpace(raw)
	var list []string
	if trimmed == "" {
		list = domain.DefaultStepUpClasses()
	} else {
		if !strings.HasPrefix(trimmed, "[") {
			return nil, fmt.Errorf("step-up classes must be a JSON array")
		}
		dec := json.NewDecoder(strings.NewReader(trimmed))
		if err := dec.Decode(&list); err != nil {
			return nil, err
		}
		if err := requireJSONEOF(dec); err != nil {
			return nil, err
		}
	}
	set := make(map[string]bool, len(list))
	for _, entry := range list {
		class := normalizeToken(entry)
		if class == "" {
			return nil, fmt.Errorf("step-up class must not be empty")
		}
		if !ValidApprovalClass(class) {
			return nil, fmt.Errorf("unknown step-up class %q", entry)
		}
		set[class] = true
	}
	return set, nil
}

func campaignRuleMatches(r *campaignRule, ctx ActionContext, env domain.Environment, risk, class string) bool {
	if r.ActionClass != "" && r.ActionClass != class {
		return false
	}
	if r.Tool != "" && r.Tool != strings.TrimSpace(ctx.Tool) {
		return false
	}
	if r.Environment != "" && r.Environment != string(env) {
		return false
	}
	if r.RiskMin != "" || r.RiskMax != "" {
		rank, ok := riskRank[risk]
		if !ok {
			return false
		}
		if r.RiskMin != "" && rank < riskRank[r.RiskMin] {
			return false
		}
		if r.RiskMax != "" && rank > riskRank[r.RiskMax] {
			return false
		}
	}
	return true
}

func normalizeToken(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func requireJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == io.EOF {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing JSON content")
}

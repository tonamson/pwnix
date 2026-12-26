package impact

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/policy"
)

// ErrImpactPolicyRule is returned when the engagement campaign rules do not
// contain the required step_up rule(s) for the requested impact class.
var ErrImpactPolicyRule = errors.New("impact: campaign rule requirement not met")

type campaignRuleWire struct {
	ID          string `json:"id"`
	ActionClass string `json:"action_class"`
	Decision    string `json:"decision"`
}

// RequireCampaignRule parses the U1 CampaignRulesJSON array and requires at
// least one matching rule for actionClass whose decision is step_up. A
// matching deny rule always denies. Missing/malformed/wrong-decision rules
// deny with ErrImpactPolicyRule.
func RequireCampaignRule(rulesJSON []byte, actionClass string) error {
	actionClass = strings.ToLower(strings.TrimSpace(actionClass))
	if actionClass == "" {
		return fmt.Errorf("%w: action class is required", ErrImpactPolicyRule)
	}
	if len(strings.TrimSpace(string(rulesJSON))) == 0 {
		return fmt.Errorf("%w: campaign rules are required for class %q", ErrImpactPolicyRule, actionClass)
	}
	// Reuse the canonical campaign-rule validator before inspecting rules.
	if err := policy.ValidateCampaignRulesJSON(string(rulesJSON)); err != nil {
		return fmt.Errorf("%w: invalid campaign rules: %v", ErrImpactPolicyRule, err)
	}
	var rules []campaignRuleWire
	if err := json.Unmarshal(rulesJSON, &rules); err != nil {
		return fmt.Errorf("%w: %v", ErrImpactPolicyRule, err)
	}
	stepUp := false
	for _, r := range rules {
		if strings.ToLower(strings.TrimSpace(r.ActionClass)) != actionClass {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Decision)) {
		case policy.DecisionDeny:
			return fmt.Errorf("%w: class %q denied by rule %q", ErrImpactPolicyRule, actionClass, r.ID)
		case policy.DecisionStepUp:
			stepUp = true
		}
	}
	if !stepUp {
		return fmt.Errorf("%w: class %q requires a matching step_up rule", ErrImpactPolicyRule, actionClass)
	}
	return nil
}

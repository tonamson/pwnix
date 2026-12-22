package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// V2 campaign decisions. DecisionDeny is shared with the legacy DecisionKind
// constants in policy.go ("deny").
const (
	DecisionAutoAllow = "auto_allow"
	DecisionStepUp    = "step_up"
)

// ActionContext is the input to the V2 campaign/step-up policy evaluation.
// Now is used to enforce the engagement validity window (Engagement.Authorized);
// a zero Now falls back to the current UTC time.
type ActionContext struct {
	Tool        string
	ActionClass string
	Risk        string
	Engagement  domain.Engagement
	Policy      domain.EngagementPolicy
	TargetHost  string
	SegmentID   string
	Now         time.Time
}

// DecisionV2 is the structured result of EvaluateV2.
type DecisionV2 struct {
	Decision string
	RuleID   string
	Reason   string
	Class    string
}

// campaignRule is the strict §3.7 campaign-rule schema. Unknown/typo fields
// (for example "tool_name") are rejected by DisallowUnknownFields so a
// misconfigured rule fails closed instead of matching every action.
//
// scope_constraint is a string naming an exact target host or segment ID, or
// a CIDR matching an IP target host. constraints is an object with optional
// hosts/cidrs/segments lists; all configured groups must match (AND) and the
// rule never matches when the required target/segment context is absent.
type campaignRule struct {
	ID              string          `json:"id"`
	ActionClass     string          `json:"action_class"`
	Tool            string          `json:"tool"`
	RiskMin         string          `json:"risk_min"`
	RiskMax         string          `json:"risk_max"`
	ScopeConstraint json.RawMessage `json:"scope_constraint"`
	Environment     string          `json:"environment"`
	Decision        string          `json:"decision"`
	Constraints     json.RawMessage `json:"constraints"`

	scope campaignRuleScope
}

type campaignRuleScope struct {
	active bool
	// scope_constraint (single string): either one CIDR or an exact host/segment.
	scopeCIDR   *net.IPNet
	scopeExact  string
	hasHosts    bool
	hosts       []string
	hasCIDRs    bool
	cidrs       []*net.IPNet
	hasSegments bool
	segments    []string
}

var riskRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// EvaluateV2 applies V2 campaign rules and step-up policy.
//
// Precedence is deny > step_up > auto_allow. The engagement must be active and
// within its authorized validity window at ctx.Now (zero Now uses the current
// time) with a valid profile/environment; unknown approval modes and malformed
// campaign-rule or step-up-class JSON fail closed as deny. Matching explicit
// deny rules always win (including over strict mode and step-up classes).
// After deny rules, strict mode always yields step_up. The seven §3.11 default
// step-up classes are a binding floor that configured classes can only extend;
// step-up classes and matching step_up rules yield step_up even when an
// auto_allow rule also matches. A matching auto_allow rule applies before the
// risk/environment fallback: low risk auto_allow; medium risk auto_allow in lab
// and step_up in production; high/critical/unknown risk step_up.
func EvaluateV2(ctx ActionContext) DecisionV2 {
	class := normalizeToken(ctx.ActionClass)
	deny := func(reason string) DecisionV2 {
		return DecisionV2{Decision: DecisionDeny, Reason: reason, Class: class}
	}

	eng := ctx.Engagement
	if eng.Status != domain.EngagementActive {
		return deny("engagement is not active")
	}
	now := ctx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !eng.Authorized(now) {
		return deny("engagement is outside its authorized validity window")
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

// ValidateCampaignRulesJSON validates the strict §3.7 campaign-rule JSON
// schema without evaluating it against an engagement. An empty string is the
// documented default (no rules).
func ValidateCampaignRulesJSON(raw string) error {
	_, err := parseCampaignRules(raw)
	return err
}

// ValidateStepUpClassesJSON validates the strict step-up class JSON array.
// An empty string is the documented default (mandatory classes only).
func ValidateStepUpClassesJSON(raw string) error {
	_, err := parseStepUpClasses(raw)
	return err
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
	dec.DisallowUnknownFields()
	var rules []campaignRule
	if err := dec.Decode(&rules); err != nil {
		return nil, err
	}
	if err := requireJSONEOF(dec); err != nil {
		return nil, err
	}
	seenIDs := make(map[string]bool, len(rules))
	for i := range rules {
		r := &rules[i]
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			return nil, fmt.Errorf("rule %d is missing id", i)
		}
		if seenIDs[r.ID] {
			return nil, fmt.Errorf("duplicate campaign rule id %q", r.ID)
		}
		seenIDs[r.ID] = true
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
		scope, err := parseCampaignRuleScope(r.ScopeConstraint, r.Constraints)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		r.scope = scope
	}
	return rules, nil
}

func parseCampaignRuleScope(scopeRaw, constraintsRaw json.RawMessage) (campaignRuleScope, error) {
	var scope campaignRuleScope

	if raw := bytes.TrimSpace(scopeRaw); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return scope, fmt.Errorf("scope_constraint must be a string: %w", err)
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return scope, fmt.Errorf("scope_constraint must not be empty")
		}
		scope.active = true
		if strings.Contains(value, "/") {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				return scope, fmt.Errorf("invalid scope_constraint CIDR %q: %w", value, err)
			}
			scope.scopeCIDR = network
		} else {
			scope.scopeExact = value
		}
	}

	if raw := bytes.TrimSpace(constraintsRaw); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		if !bytes.HasPrefix(raw, []byte("{")) {
			return scope, fmt.Errorf("constraints must be a JSON object")
		}
		type constraintsWire struct {
			Hosts    *[]string `json:"hosts"`
			CIDRs    *[]string `json:"cidrs"`
			Segments *[]string `json:"segments"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var w constraintsWire
		if err := dec.Decode(&w); err != nil {
			return scope, fmt.Errorf("constraints: %w", err)
		}
		if err := requireJSONEOF(dec); err != nil {
			return scope, fmt.Errorf("constraints: %w", err)
		}
		if w.Hosts == nil && w.CIDRs == nil && w.Segments == nil {
			return scope, fmt.Errorf("constraints must declare hosts, cidrs or segments")
		}
		scope.active = true
		if w.Hosts != nil {
			if len(*w.Hosts) == 0 {
				return scope, fmt.Errorf("constraints.hosts must not be empty")
			}
			scope.hasHosts = true
			for _, host := range *w.Hosts {
				host = strings.TrimSpace(host)
				if host == "" {
					return scope, fmt.Errorf("constraints.hosts must not contain empty values")
				}
				scope.hosts = append(scope.hosts, host)
			}
		}
		if w.CIDRs != nil {
			if len(*w.CIDRs) == 0 {
				return scope, fmt.Errorf("constraints.cidrs must not be empty")
			}
			scope.hasCIDRs = true
			for _, cidr := range *w.CIDRs {
				cidr = strings.TrimSpace(cidr)
				_, network, err := net.ParseCIDR(cidr)
				if err != nil {
					return scope, fmt.Errorf("constraints.cidrs contains invalid CIDR %q: %w", cidr, err)
				}
				scope.cidrs = append(scope.cidrs, network)
			}
		}
		if w.Segments != nil {
			if len(*w.Segments) == 0 {
				return scope, fmt.Errorf("constraints.segments must not be empty")
			}
			scope.hasSegments = true
			for _, segment := range *w.Segments {
				segment = strings.TrimSpace(segment)
				if segment == "" {
					return scope, fmt.Errorf("constraints.segments must not contain empty values")
				}
				scope.segments = append(scope.segments, segment)
			}
		}
	}
	return scope, nil
}

// parseStepUpClasses resolves the configured step-up classes on top of the
// binding §3.11 default floor. An explicitly empty array (or custom subset)
// can add classes but never remove the seven mandatory high-impact classes.
func parseStepUpClasses(raw string) (map[string]bool, error) {
	set := make(map[string]bool)
	for _, class := range DefaultStepUpClasses() {
		set[class] = true
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return set, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("step-up classes must be a JSON array")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var list []string
	if err := dec.Decode(&list); err != nil {
		return nil, err
	}
	if err := requireJSONEOF(dec); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(list))
	for _, entry := range list {
		class := normalizeToken(entry)
		if class == "" {
			return nil, fmt.Errorf("step-up class must not be empty")
		}
		if !ValidApprovalClass(class) {
			if _, knownResearchAction := ResearchActionMetaFor(class); !knownResearchAction {
				return nil, fmt.Errorf("unknown step-up class %q", entry)
			}
		}
		if seen[class] {
			return nil, fmt.Errorf("duplicate step-up class %q", entry)
		}
		seen[class] = true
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
	return campaignScopeMatches(r.scope, ctx)
}

func campaignScopeMatches(scope campaignRuleScope, ctx ActionContext) bool {
	if !scope.active {
		return true
	}
	targetHost := strings.TrimSpace(ctx.TargetHost)
	segmentID := strings.TrimSpace(ctx.SegmentID)

	if scope.scopeCIDR != nil {
		ip := targetHostIP(targetHost)
		if ip == nil || !scope.scopeCIDR.Contains(ip) {
			return false
		}
	}
	if scope.scopeExact != "" {
		if !hostEqual(scope.scopeExact, targetHost) && scope.scopeExact != segmentID {
			return false
		}
	}
	if scope.hasHosts {
		matched := false
		for _, host := range scope.hosts {
			if hostEqual(host, targetHost) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if scope.hasCIDRs {
		ip := targetHostIP(targetHost)
		if ip == nil {
			return false
		}
		matched := false
		for _, network := range scope.cidrs {
			if network.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if scope.hasSegments {
		matched := false
		for _, segment := range scope.segments {
			if segment == segmentID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func targetHostIP(host string) net.IP {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
			return ip
		}
	}
	return nil
}

func hostEqual(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	if strings.EqualFold(a, b) {
		return true
	}
	if h, _, err := net.SplitHostPort(b); err == nil {
		return strings.EqualFold(a, strings.Trim(h, "[]"))
	}
	return false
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

// ResearchActionMeta describes the canonical risk and default step-up class
// mapping for one U5 research action class.
type ResearchActionMeta struct {
	ActionClass        string
	Risk               string
	DefaultStepUpClass string
}

// ResearchActionMetaFor returns the canonical policy metadata for a research
// action class. Unknown actions fail closed with ok=false.
func ResearchActionMetaFor(action string) (ResearchActionMeta, bool) {
	a := normalizeToken(action)
	switch a {
	case "source_ingest":
		return ResearchActionMeta{ActionClass: a, Risk: "low"}, true
	case "source_query":
		return ResearchActionMeta{ActionClass: a, Risk: "low"}, true
	case "source_build":
		return ResearchActionMeta{ActionClass: a, Risk: "medium"}, true
	case "static_scan":
		return ResearchActionMeta{ActionClass: a, Risk: "low"}, true
	case "source_patch_variant":
		return ResearchActionMeta{ActionClass: a, Risk: "low"}, true
	case "fuzz_run":
		return ResearchActionMeta{ActionClass: a, Risk: "medium"}, true
	case "experiment_run":
		return ResearchActionMeta{ActionClass: a, Risk: "medium"}, true
	case "oast_listener":
		return ResearchActionMeta{ActionClass: a, Risk: "high", DefaultStepUpClass: "c2_listener"}, true
	case "live_verification":
		return ResearchActionMeta{ActionClass: a, Risk: "high", DefaultStepUpClass: "live_verification"}, true
	case "poc_replay":
		return ResearchActionMeta{ActionClass: a, Risk: "high"}, true
	default:
		return ResearchActionMeta{}, false
	}
}

// EvaluateResearchAction applies the canonical research action metadata and
// delegates to EvaluateV2 with the same deny > step-up > auto_allow precedence,
// default/configured step-up classes and fail-closed malformed-policy rules.
// Unknown actions are denied. Existing non-research actions are unaffected.
func EvaluateResearchAction(ac ActionContext) DecisionV2 {
	meta, ok := ResearchActionMetaFor(ac.ActionClass)
	if !ok {
		class := normalizeToken(ac.ActionClass)
		return DecisionV2{
			Decision: DecisionDeny,
			Reason:   fmt.Sprintf("unknown research action %q", ac.ActionClass),
			Class:    class,
		}
	}
	ac.ActionClass = meta.ActionClass
	ac.Risk = meta.Risk
	return EvaluateV2(ac)
}

// ExplicitPermitRule reports whether an explicit non-deny campaign rule
// (with a concrete tool or action_class selector and matching environment,
// risk bounds, scope_constraint and constraints) permits the given action in
// the engagement. Any matching deny rule fails closed. This helper evaluates
// exact rule matching including constraints without the default step-up class
// forcing that EvaluateV2 applies.
func ExplicitPermitRule(eng domain.Engagement, pol domain.EngagementPolicy, tool, class, risk, targetHost, segmentID string, now time.Time) (bool, string) {
	if eng.Status != domain.EngagementActive {
		return false, ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !eng.Authorized(now) {
		return false, ""
	}
	if err := domain.ValidateLabProfiles(pol.LabProfiles); err != nil {
		return false, ""
	}
	rules, err := parseCampaignRules(pol.CampaignRulesJSON)
	if err != nil {
		return false, ""
	}
	env := eng.Environment.Effective()
	if !env.Valid() {
		return false, ""
	}
	class = normalizeToken(class)
	risk = normalizeToken(risk)
	ctx := ActionContext{
		Tool: tool, ActionClass: class, Risk: risk, Engagement: eng, Policy: pol,
		TargetHost: targetHost, SegmentID: segmentID, Now: now,
	}
	permitID := ""
	for i := range rules {
		r := &rules[i]
		if r.Tool == "" && r.ActionClass == "" {
			continue
		}
		if !campaignRuleMatches(r, ctx, env, risk, class) {
			continue
		}
		switch normalizeToken(r.Decision) {
		case DecisionDeny:
			return false, r.ID
		case DecisionAutoAllow, DecisionStepUp:
			if permitID == "" {
				permitID = r.ID
			}
		}
	}
	return permitID != "", permitID
}

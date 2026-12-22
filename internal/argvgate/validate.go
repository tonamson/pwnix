package argvgate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

// GateContext carries the engagement/policy/scope/rate context for one
// gated_bash command evaluation.
type GateContext struct {
	Engagement domain.Engagement
	Policy     domain.EngagementPolicy
	ScopeRules []domain.ScopeRule
	RateRules  []domain.RateLimitRule
	Manifest   toolcatalog.Manifest
	Registry   *Registry
	// InputArtifact optionally binds an executor-validated, run-owned input
	// artifact staged read-only at /work/input/<name>. It must exactly match
	// the gated_bash args input_artifact_id/input_name and be referenced by a
	// validated segment path argument.
	InputArtifact *InputArtifact
	Now           time.Time
}

// GateResult is the canonical, approval-bound result of Gate.
type GateResult struct {
	Plan                 Plan
	CanonicalJSON        []byte
	SHA256               string
	Targets              []string
	Risk                 string
	ApprovalClass        string
	RequiresApproval     bool
	EffectiveNetworkMode string
	EffectiveImage       string
	TimeoutSeconds       int
	ScopeCheckJSON       []byte
	Redirects            []SafeRedirect
	OutputParser         string
	GatewayTarget        string
	GatewayPorts         []int
	GatewayProtocols     []string
}

// RunnerArgv returns the fixed no-shell runner argv bound to this plan hash.
func (g GateResult) RunnerArgv() []string {
	return RunnerArgv(g.SHA256)
}

var (
	// ErrDenied is returned when Gate rejects a command or its context.
	ErrDenied = errors.New("argvgate: denied")
	// ErrScopeDenied is returned when a validated target is outside scope.
	ErrScopeDenied = errors.New("argvgate: scope denied")
)

func gateDeny(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrDenied, fmt.Sprintf(format, args...))
}

func allowedByGatePolicy(p domain.EngagementPolicy) bool {
	for _, entry := range p.AllowedPacksTools {
		if strings.TrimSpace(entry) == ToolName {
			return true
		}
	}
	return false
}

func parseIntArg(raw any) (int, error) {
	switch v := raw.(type) {
	case int:
		return v, nil
	case int64:
		if v < math.MinInt32 || v > math.MaxInt32 {
			return 0, errors.New("out of range")
		}
		return int(v), nil
	case json.Number:
		i, err := strconv.ParseInt(v.String(), 10, 64)
		if err != nil || i < math.MinInt32 || i > math.MaxInt32 {
			return 0, errors.New("invalid integer")
		}
		return int(i), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < math.MinInt32 || v > math.MaxInt32 {
			return 0, errors.New("invalid integer")
		}
		return int(v), nil
	default:
		return 0, errors.New("must be an integer")
	}
}

func normalizeNetworkMode(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case NetworkNone, NetworkOffline:
		return NetworkOffline, true
	case NetworkProxy, "local":
		return NetworkProxy, true
	case NetworkGateway:
		return NetworkGateway, true
	default:
		return "", false
	}
}

func effectiveRuleNetworkMode(ruleMode, narrowed string) (string, error) {
	ruleNorm, ok := normalizeNetworkMode(ruleMode)
	if !ok {
		return "", fmt.Errorf("invalid rule network mode")
	}
	if narrowed == "" {
		return ruleNorm, nil
	}
	effNorm, ok := normalizeNetworkMode(narrowed)
	if !ok {
		return "", fmt.Errorf("invalid narrowed network mode")
	}
	if effNorm == ruleNorm || effNorm == NetworkOffline {
		return effNorm, nil
	}
	return "", fmt.Errorf("validated network mode %q exceeds rule mode %q", narrowed, ruleMode)
}

func manifestAllowsEffectiveMode(manifestMode, effective string) bool {
	manifestNorm, ok := normalizeNetworkMode(manifestMode)
	if !ok {
		return false
	}
	switch manifestNorm {
	case NetworkOffline:
		return effective == NetworkOffline
	case NetworkProxy:
		return effective == NetworkOffline || effective == NetworkProxy
	case NetworkGateway:
		return effective == NetworkOffline || effective == NetworkProxy || effective == NetworkGateway
	default:
		return false
	}
}

func networkModeRank(mode string) int {
	switch mode {
	case NetworkGateway:
		return 3
	case NetworkProxy:
		return 2
	default:
		return 1
	}
}

func combineNetworkMode(current, next string) string {
	if networkModeRank(next) > networkModeRank(current) {
		return next
	}
	return current
}

func riskRank(risk string) int {
	switch risk {
	case string(RiskLow):
		return 1
	case string(RiskMedium):
		return 2
	case string(RiskHigh):
		return 3
	case string(RiskCritical):
		return 4
	default:
		return 0
	}
}

func maxRisk(a, b string) string {
	if riskRank(b) > riskRank(a) {
		return b
	}
	return a
}

var approvalClassPriority = map[string]int{
	"destructive":       16,
	"persistence":       15,
	"remote_exec":       14,
	"credential_dump":   13,
	"credential_access": 12,
	"adcs_abuse":        11,
	"kerberos_abuse":    10,
	"ad_graph":          9,
	"cloud_write":       8,
	"c2_listener":       8,
	"l2_poisoning":      8,
	"pivot_tunnel":      8,
	"mobile_dynamic":    7,
	"frida_instrument":  7,
	"mitm_capture":      7,
	"desktop_dynamic":   7,
	"iap_replay":        7,
	"live_promotion":    7,
	"evidence_purge":    7,
	"crypto_transfer":   7,
}

func approvalClassSeverity(class string) int {
	if p, ok := approvalClassPriority[class]; ok {
		return 100 + p
	}
	return 1
}

func combineApprovalClass(current, next string) string {
	if current == "" {
		return next
	}
	if next == "" {
		return current
	}
	cs, ns := approvalClassSeverity(current), approvalClassSeverity(next)
	if ns > cs {
		return next
	}
	if cs > ns {
		return current
	}
	if next < current {
		return next
	}
	return current
}

func canonicalScopeRulesHash(rules []domain.ScopeRule) (string, error) {
	type wire struct {
		Type  string `json:"type"`
		Value string `json:"value"`
		Ports string `json:"ports"`
	}
	items := make([]wire, 0, len(rules))
	for _, r := range rules {
		items = append(items, wire{Type: string(r.Type), Value: r.Value, Ports: r.Ports})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Type != items[j].Type {
			return items[i].Type < items[j].Type
		}
		if items[i].Value != items[j].Value {
			return items[i].Value < items[j].Value
		}
		return items[i].Ports < items[j].Ports
	})
	encoded, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	return SHA256Hex(encoded), nil
}

func canonicalRateRulesHash(rules []domain.RateLimitRule) (string, error) {
	type wire struct {
		Pattern                    string `json:"pattern"`
		RequestsPerMinute          int    `json:"requests_per_minute"`
		Burst                      int    `json:"burst"`
		MaxConcurrent              int    `json:"max_concurrent"`
		DNSQueriesPerMinute        int    `json:"dns_queries_per_minute"`
		MaxRequestsPerRunPerDomain int    `json:"max_requests_per_run_per_domain"`
		Enabled                    bool   `json:"enabled"`
	}
	items := make([]wire, 0, len(rules))
	for _, r := range rules {
		items = append(items, wire{
			Pattern:                    r.Pattern,
			RequestsPerMinute:          r.RequestsPerMinute,
			Burst:                      r.Burst,
			MaxConcurrent:              r.MaxConcurrent,
			DNSQueriesPerMinute:        r.DNSQueriesPerMinute,
			MaxRequestsPerRunPerDomain: r.MaxRequestsPerRunPerDomain,
			Enabled:                    r.Enabled,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Pattern != items[j].Pattern {
			return items[i].Pattern < items[j].Pattern
		}
		return fmt.Sprintf("%+v", items[i]) < fmt.Sprintf("%+v", items[j])
	})
	encoded, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	return SHA256Hex(encoded), nil
}

func canonicalScopeCheckJSON(checks []ScopeCheck) ([]byte, error) {
	if checks == nil {
		checks = []ScopeCheck{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(checks); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func containsPlaceholderSyntax(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "}}")
}

func validateSegmentTargets(rule Rule, argv []string, vc ValidatedCommand) ([]Target, []string, error) {
	var extracted []string
	if rule.ExtractTargets != nil {
		var err error
		extracted, err = rule.ExtractTargets(argv)
		if err != nil {
			return nil, nil, errors.New("target extraction failed")
		}
	}
	a := copyStrings(extracted)
	b := copyStrings(vc.Targets)
	sort.Strings(a)
	sort.Strings(b)
	if len(a) != len(b) {
		return nil, nil, errors.New("target extraction mismatch")
	}
	for i := range a {
		if a[i] != b[i] {
			return nil, nil, errors.New("target extraction mismatch")
		}
	}
	if len(a) == 0 {
		return nil, []string{}, nil
	}
	parsed := make([]Target, 0, len(a))
	raws := make([]string, 0, len(a))
	for _, raw := range a {
		target, err := ParseTarget(raw)
		if err != nil || target.Raw != raw {
			return nil, nil, errors.New("invalid extracted target")
		}
		parsed = append(parsed, target)
		raws = append(raws, target.Raw)
	}
	return parsed, raws, nil
}

func sortedUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func uniqueTargetHosts(targets []string) ([]string, error) {
	seen := map[string]bool{}
	hosts := make([]string, 0, len(targets))
	for _, raw := range targets {
		target, err := ParseTarget(raw)
		if err != nil || target.Host == "" {
			return nil, errors.New("invalid target")
		}
		if !seen[target.Host] {
			seen[target.Host] = true
			hosts = append(hosts, target.Host)
		}
	}
	sort.Strings(hosts)
	return hosts, nil
}

// Gate validates command syntax, closed allowlist rules, env/redirect/pipeline
// policy, target extraction, scope, risk/approval classification, engagement
// policy, and network plan; it returns the canonical approval-bound plan.
func Gate(ctx GateContext, command string, args map[string]any) (GateResult, error) {
	if ctx.Manifest.Name != ToolName {
		return GateResult{}, gateDeny("manifest must be %s", ToolName)
	}
	if err := toolcatalog.Validate(ctx.Manifest); err != nil {
		return GateResult{}, gateDeny("invalid gated_bash manifest")
	}
	if !allowedByGatePolicy(ctx.Policy) {
		return GateResult{}, gateDeny("gated_bash is not allowed by engagement policy")
	}
	if strings.TrimSpace(ctx.Manifest.Image) == "" {
		return GateResult{}, gateDeny("manifest image is required")
	}
	if ctx.Manifest.TimeoutMaxS <= 0 {
		return GateResult{}, gateDeny("manifest timeout_max_s must be positive")
	}
	reg := ctx.Registry
	if reg == nil {
		var err error
		reg, err = DefaultRegistry()
		if err != nil {
			return GateResult{}, gateDeny("default registry is invalid")
		}
	}
	if strings.TrimSpace(command) == "" {
		return GateResult{}, gateDeny("command is required")
	}
	if ContainsSecretBearingValue(command) {
		return GateResult{}, gateDeny("secret-bearing argument rejected")
	}
	timeoutSeconds := ctx.Manifest.TimeoutMaxS
	var (
		argArtifactID string
		argInputName  string
		hasArtifactID bool
		hasInputName  bool
	)
	if args != nil {
		rawCommand, ok := args["command"]
		if !ok {
			return GateResult{}, gateDeny("args command is required")
		}
		argCommand, ok := rawCommand.(string)
		if !ok || argCommand != command {
			return GateResult{}, gateDeny("args command does not match command")
		}
	}
	for key, raw := range args {
		switch key {
		case "command":
			s, ok := raw.(string)
			if !ok || s != command {
				return GateResult{}, gateDeny("args command does not match command")
			}
		case "timeout_s":
			secs, err := parseIntArg(raw)
			if err != nil || secs <= 0 || secs > ctx.Manifest.TimeoutMaxS {
				return GateResult{}, gateDeny("timeout_s is out of range")
			}
			timeoutSeconds = secs
		case "input_artifact_id":
			s, ok := raw.(string)
			if !ok {
				return GateResult{}, gateDeny("input_artifact_id must be a string")
			}
			if err := ValidateInputArtifactID(s); err != nil {
				return GateResult{}, gateDeny("input_artifact_id is invalid")
			}
			argArtifactID = s
			hasArtifactID = true
		case "input_name":
			s, ok := raw.(string)
			if !ok {
				return GateResult{}, gateDeny("input_name must be a string")
			}
			if err := ValidateInputArtifactName(s); err != nil {
				return GateResult{}, gateDeny("input_name is invalid")
			}
			argInputName = s
			hasInputName = true
		default:
			return GateResult{}, gateDeny("unknown gated_bash argument")
		}
	}
	if hasArtifactID != hasInputName {
		return GateResult{}, gateDeny("input_artifact_id and input_name must be provided together")
	}
	if hasArtifactID {
		if ctx.InputArtifact == nil {
			return GateResult{}, gateDeny("input artifact binding is required")
		}
		if ctx.InputArtifact.ID != argArtifactID || ctx.InputArtifact.Name != argInputName {
			return GateResult{}, gateDeny("input artifact binding mismatch")
		}
	} else if ctx.InputArtifact != nil {
		return GateResult{}, gateDeny("input artifact binding requires input_artifact_id and input_name args")
	}
	if ctx.InputArtifact != nil {
		if err := validateInputArtifactBinding(ctx.InputArtifact); err != nil {
			return GateResult{}, gateDeny("input artifact binding is invalid")
		}
	}
	cmd, err := Parse(command, DefaultParseOptions())
	if err != nil {
		return GateResult{}, gateDeny("invalid command: %v", err)
	}

	var inputPathRefs []string
	for _, seg := range cmd.Segments {
		for _, arg := range seg.Argv {
			if arg == "/work/input" || strings.HasPrefix(arg, "/work/input/") ||
				arg == "/work/data" || strings.HasPrefix(arg, "/work/data/") {
				inputPathRefs = append(inputPathRefs, arg)
			}
		}
	}
	if len(inputPathRefs) > 0 {
		if ctx.InputArtifact == nil {
			return GateResult{}, gateDeny("command references staged input without an input artifact")
		}
		expected := "/work/input/" + ctx.InputArtifact.Name
		for _, ref := range inputPathRefs {
			if ref != expected {
				return GateResult{}, gateDeny("command input path does not match the staged input artifact")
			}
		}
	} else if ctx.InputArtifact != nil {
		return GateResult{}, gateDeny("input artifact is not referenced by command")
	}

	now := ctx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	matcher, err := scope.Compile(ctx.ScopeRules)
	if err != nil {
		return GateResult{}, gateDeny("invalid scope rules")
	}
	scopeRulesHash, err := canonicalScopeRulesHash(ctx.ScopeRules)
	if err != nil {
		return GateResult{}, gateDeny("scope rules hash failed")
	}
	rateRulesHash, err := canonicalRateRulesHash(ctx.RateRules)
	if err != nil {
		return GateResult{}, gateDeny("rate rules hash failed")
	}

	var (
		planSegments          []PlanSegment
		scopeChecks           []ScopeCheck
		safeRedirects         []SafeRedirect
		allTargets            []string
		seenRedirectTargets   = map[string]bool{}
		effectiveRisk         = string(RiskLow)
		effectiveApproval     = ""
		requiresApproval      = false
		effectiveNetwork      = NetworkOffline
		effectiveOutputParser = ""
		effectiveLabProfile   = ""
		effectiveLabOnly      = false
		persistenceDetected   bool
		destructiveDetected   bool
		networkTargets        []Target
	)

	if wholeClass := toolcatalog.ClassifyCommand(command); wholeClass == "destructive" {
		destructiveDetected = true
	} else if wholeClass == "persistence" {
		persistenceDetected = true
	}

	for idx, seg := range cmd.Segments {
		name := seg.Argv[0]
		rule, ok := reg.Lookup(name)
		if !ok {
			if ContainsSecretBearingValue(name) || len(name) > 64 {
				return GateResult{}, gateDeny("command is not allowed")
			}
			return GateResult{}, gateDeny("command %q is not allowed", name)
		}
		// v1 gated_bash has no plan-file credential placeholder staging or
		// runner-side secret resolution; fail closed rather than accepting a
		// credential-requiring rule whose secrets would not be staged.
		if rule.RequiresCredential {
			return GateResult{}, gateDeny("%s: credential-requiring rules are not supported", name)
		}
		if len(seg.Argv) > rule.MaxArgs {
			return GateResult{}, gateDeny("%s: too many arguments", name)
		}
		if err := ValidateEnv(seg.Env); err != nil {
			return GateResult{}, gateDeny("%s: environment variable is not allowed", name)
		}
		for _, arg := range seg.Argv {
			if ContainsSecretBearingValue(arg) {
				return GateResult{}, gateDeny("%s: secret-bearing argument rejected", name)
			}
		}
		vc, err := rule.Validate(seg.Argv, seg.Env)
		if err != nil {
			return GateResult{}, gateDeny("%s: %v", name, err)
		}
		if vc.Name != rule.Name {
			return GateResult{}, gateDeny("%s: validator returned wrong rule name", name)
		}
		if len(vc.Argv) != len(seg.Argv) {
			return GateResult{}, gateDeny("%s: validator changed argv", name)
		}
		for i := range vc.Argv {
			if vc.Argv[i] != seg.Argv[i] {
				return GateResult{}, gateDeny("%s: validator changed argv", name)
			}
		}
		targets, targetRaws, err := validateSegmentTargets(rule, seg.Argv, vc)
		if err != nil {
			return GateResult{}, gateDeny("%s: %v", name, err)
		}
		segMode, err := effectiveRuleNetworkMode(rule.NetworkMode, vc.NetworkMode)
		if err != nil {
			return GateResult{}, gateDeny("%s: invalid network mode", name)
		}
		if segMode != NetworkOffline && len(targets) == 0 {
			return GateResult{}, gateDeny("%s: network command requires an explicit target", name)
		}

		// Placeholder / credential gating. Credential-requiring rules are
		// rejected above; placeholders are also rejected for ordinary rules.
		hasPlaceholder := false
		for _, arg := range seg.Argv {
			if containsPlaceholderSyntax(arg) {
				hasPlaceholder = true
				break
			}
		}
		if hasPlaceholder {
			return GateResult{}, gateDeny("%s: credential placeholders require a supported credential rule", name)
		}

		// Redirects.
		if len(seg.Redirects) > 1 {
			return GateResult{}, gateDeny("%s: multiple redirects are not allowed", name)
		}
		segSafeRedirects := make([]SafeRedirect, 0, len(seg.Redirects))
		for _, r := range seg.Redirects {
			safe, err := rule.RedirectAllowed(r)
			if err != nil {
				return GateResult{}, gateDeny("%s: redirect is not allowed", name)
			}
			if safe.Fd != r.Fd || safe.Op != r.Op || safe.Target != r.Target || safe.Fd != 1 {
				return GateResult{}, gateDeny("%s: redirect policy returned an inconsistent redirect", name)
			}
			if _, err := SafeRedirectFor(Redirect{Fd: safe.Fd, Op: safe.Op, Target: safe.Target}); err != nil {
				return GateResult{}, gateDeny("%s: redirect is not allowed", name)
			}
			if seenRedirectTargets[safe.Target] {
				return GateResult{}, gateDeny("%s: duplicate redirect target", name)
			}
			seenRedirectTargets[safe.Target] = true
			segSafeRedirects = append(segSafeRedirects, safe)
			safeRedirects = append(safeRedirects, safe)
		}

		classification := toolcatalog.ClassifyCommand(strings.Join(seg.Argv, " "))
		switch classification {
		case "destructive":
			destructiveDetected = true
		case "persistence":
			persistenceDetected = true
		}

		segRisk := rule.Risk
		segApproval := rule.ApprovalClass
		segRequires := rule.RequiresApproval
		if classification == "persistence" {
			segApproval = "persistence"
			if riskRank(segRisk) < riskRank(string(RiskHigh)) {
				segRisk = string(RiskHigh)
			}
			segRequires = true
		}
		if !policy.ValidApprovalClass(segApproval) {
			return GateResult{}, gateDeny("%s: invalid approval class", name)
		}
		if (riskRank(segRisk) >= riskRank(string(RiskHigh)) || policy.IsDangerousApprovalClass(segApproval)) && !segRequires {
			segRequires = true
		}
		if segRisk == string(RiskCritical) && segApproval == "" {
			return GateResult{}, gateDeny("%s: critical risk requires an approval class", name)
		}
		if rule.LabOnly && rule.LabProfile == "" {
			return GateResult{}, gateDeny("%s: lab-only rule requires a lab profile", name)
		}
		if rule.LabProfile != "" {
			if effectiveLabProfile != "" && effectiveLabProfile != rule.LabProfile {
				return GateResult{}, gateDeny("conflicting lab profiles across segments")
			}
			effectiveLabProfile = rule.LabProfile
		}
		if rule.LabOnly {
			effectiveLabOnly = true
		}
		effectiveRisk = maxRisk(effectiveRisk, segRisk)
		effectiveApproval = combineApprovalClass(effectiveApproval, segApproval)
		if segRequires {
			requiresApproval = true
		}
		effectiveNetwork = combineNetworkMode(effectiveNetwork, segMode)
		if segMode != NetworkOffline {
			networkTargets = append(networkTargets, targets...)
		}
		if effectiveOutputParser == "" {
			effectiveOutputParser = rule.OutputParser
		} else if effectiveOutputParser != rule.OutputParser {
			if strings.TrimSpace(ctx.Manifest.OutputParser) == "" {
				return GateResult{}, gateDeny("conflicting output parsers across segments")
			}
		}

		// Scope check every target before any approval/container decision.
		for _, target := range targets {
			var match scope.MatchResult
			if target.Kind == "url" {
				match = matcher.CheckURL(target.Raw)
			} else {
				match = matcher.CheckHost(target.Host, target.Port)
			}
			record := ScopeCheck{
				Target:          target.Raw,
				Allowed:         match.Allowed,
				MatchedRuleID:   match.MatchedRuleID,
				MatchedRuleKind: match.MatchedRuleKind,
				Reason:          match.Reason,
			}
			scopeChecks = append(scopeChecks, record)
			if !match.Allowed {
				reason := match.Reason
				if strings.TrimSpace(reason) == "" {
					reason = "target is not allowed by scope"
				}
				return GateResult{}, fmt.Errorf("%w: %s", ErrScopeDenied, reason)
			}
		}
		allTargets = append(allTargets, targetRaws...)

		planSegments = append(planSegments, PlanSegment{
			Index:              idx,
			Name:               rule.Name,
			Executable:         rule.Paths[0],
			Argv:               copyStrings(vc.Argv),
			Env:                append([]EnvAssignment{}, seg.Env...),
			Redirects:          segSafeRedirects,
			Targets:            targetRaws,
			NetworkMode:        segMode,
			Risk:               segRisk,
			ApprovalClass:      segApproval,
			RequiresApproval:   segRequires,
			RequiresCredential: rule.RequiresCredential,
			OutputParser:       rule.OutputParser,
			Classification:     classification,
		})
	}
	sawProxy, sawGateway := false, false
	for _, ps := range planSegments {
		switch ps.NetworkMode {
		case NetworkProxy:
			sawProxy = true
		case NetworkGateway:
			sawGateway = true
		}
	}
	if sawProxy && sawGateway {
		return GateResult{}, gateDeny("mixed proxy and gateway network modes are not allowed")
	}
	if destructiveDetected {
		return GateResult{}, gateDeny("destructive command classification is denied")
	}
	if persistenceDetected {
		effectiveApproval = "persistence"
		if riskRank(effectiveRisk) < riskRank(string(RiskHigh)) {
			effectiveRisk = string(RiskHigh)
		}
		requiresApproval = true
		for i := range planSegments {
			if riskRank(planSegments[i].Risk) < riskRank(string(RiskHigh)) {
				planSegments[i].Risk = string(RiskHigh)
			}
			if !policy.IsDangerousApprovalClass(planSegments[i].ApprovalClass) {
				planSegments[i].ApprovalClass = "persistence"
			}
			planSegments[i].RequiresApproval = true
		}
	}
	if riskRank(effectiveRisk) >= riskRank(string(RiskHigh)) || policy.IsDangerousApprovalClass(effectiveApproval) {
		requiresApproval = true
	}
	if effectiveRisk == string(RiskCritical) && effectiveApproval == "" {
		return GateResult{}, gateDeny("critical risk requires an approval class")
	}
	if effectiveApproval == "" || !policy.ValidApprovalClass(effectiveApproval) {
		return GateResult{}, gateDeny("approval class could not be resolved")
	}
	if ctx.Manifest.LabProfile != "" {
		if effectiveLabProfile != "" && effectiveLabProfile != ctx.Manifest.LabProfile {
			return GateResult{}, gateDeny("conflicting lab profiles between rule and manifest")
		}
		effectiveLabProfile = ctx.Manifest.LabProfile
	}
	if ctx.Manifest.LabOnly {
		effectiveLabOnly = true
	}
	if effectiveLabProfile != "" {
		effectiveLabOnly = true
	}
	if effectiveLabOnly && effectiveLabProfile == "" {
		return GateResult{}, gateDeny("lab-only command requires a lab profile")
	}

	// Pipeline pairs and redirect ambiguity.
	for i, op := range cmd.Ops {
		if op != OpPipe {
			continue
		}
		producer := planSegments[i].Name
		consumer := planSegments[i+1].Name
		if !reg.AllowPipeline(producer, consumer) {
			return GateResult{}, gateDeny("pipeline %s | %s is not allowed", producer, consumer)
		}
		if len(planSegments[i].Redirects) > 0 || len(planSegments[i+1].Redirects) > 0 {
			return GateResult{}, gateDeny("redirects in pipelines are not allowed")
		}
	}

	// Manifest network-mode compatibility and effective mode.
	if !manifestAllowsEffectiveMode(ctx.Manifest.NetworkMode, effectiveNetwork) {
		return GateResult{}, gateDeny("network mode %q is not permitted by manifest network mode %q", effectiveNetwork, ctx.Manifest.NetworkMode)
	}
	var gatewayPlan *GatewayPlan
	gatewayTargetHost := ""
	var gatewayPorts []int
	var gatewayProtocols []string
	if effectiveNetwork == NetworkGateway {
		if !ctx.Policy.L3GatewayEnabled {
			return GateResult{}, gateDeny("gateway mode requires L3 gateway to be enabled")
		}
		manifestAllowsTCP := false
		for _, proto := range ctx.Manifest.GatewayProtocols {
			if strings.EqualFold(strings.TrimSpace(proto), "tcp") {
				manifestAllowsTCP = true
				break
			}
		}
		if !manifestAllowsTCP {
			return GateResult{}, gateDeny("gateway mode requires manifest gateway_protocols to include tcp")
		}
		if len(networkTargets) == 0 {
			return GateResult{}, gateDeny("gateway mode requires an explicit target")
		}
		host := ""
		portSet := map[int]bool{}
		for _, target := range networkTargets {
			if target.Host == "" || target.Port < 1 || target.Port > 65535 {
				return GateResult{}, gateDeny("invalid gateway target")
			}
			if host == "" {
				host = target.Host
			} else if host != target.Host {
				return GateResult{}, gateDeny("gateway mode supports a single target host")
			}
			portSet[target.Port] = true
		}
		if host == "" {
			return GateResult{}, gateDeny("gateway mode requires an explicit target")
		}
		for port := range portSet {
			gatewayPorts = append(gatewayPorts, port)
		}
		sort.Ints(gatewayPorts)
		gatewayProtocols = []string{"tcp"}
		gatewayTargetHost = host
		gatewayPlan = &GatewayPlan{
			Target:    host,
			Ports:     append([]int{}, gatewayPorts...),
			Protocols: append([]string{}, gatewayProtocols...),
		}
	}
	if effectiveNetwork == NetworkProxy {
		for _, seg := range planSegments {
			if seg.NetworkMode == NetworkProxy && len(seg.Targets) == 0 {
				return GateResult{}, gateDeny("%s: proxy command requires a target", seg.Name)
			}
		}
	}

	// Engagement policy evaluation with effective metadata.
	outputParser := strings.TrimSpace(ctx.Manifest.OutputParser)
	if outputParser == "" {
		outputParser = effectiveOutputParser
	}
	if outputParser == "" {
		return GateResult{}, gateDeny("output parser could not be resolved")
	}
	meta := policy.ToolMeta{
		Name:             ctx.Manifest.Name,
		Risk:             effectiveRisk,
		Pack:             ctx.Manifest.Pack,
		RequiresApproval: requiresApproval,
		Class:            policy.ToolClass(ctx.Manifest.Class),
		NetworkMode:      effectiveNetwork,
		ApprovalClass:    effectiveApproval,
		ActionKey:        "_default",
		LabProfile:       effectiveLabProfile,
		LabOnly:          effectiveLabOnly,
	}
	targetHosts, err := uniqueTargetHosts(allTargets)
	if err != nil {
		return GateResult{}, gateDeny("invalid policy target")
	}
	if len(targetHosts) == 0 {
		targetHosts = []string{""}
	}
	if len(ctx.Manifest.ActionClasses) > 0 {
		actionClass, ok := ctx.Manifest.ActionClasses["_default"]
		if !ok || strings.TrimSpace(actionClass) == "" {
			return GateResult{}, gateDeny("manifest action_classes has no _default mapping")
		}
	}
	// Legacy policy semantics are always evaluated, and V2 campaign/step-up
	// policy is evaluated for every unique extracted target host. Deterministic
	// combine: deny on any target, step-up if any target requires it, otherwise
	// allow; this prevents multi-target commands from bypassing host-scoped V2
	// rules when only the first target would match.
	decision := policy.Evaluate(ctx.Engagement, ctx.Policy, meta, now)
	switch decision.Kind {
	case policy.DecisionDeny:
		return GateResult{}, gateDeny("policy denied: %s", decision.Reason)
	case policy.DecisionRequireApproval:
		requiresApproval = true
	case policy.DecisionAllow:
		requiresApproval = requiresApproval || meta.RequiresApproval
	default:
		return GateResult{}, gateDeny("unknown policy decision")
	}
	for _, targetHost := range targetHosts {
		v2Decision := policy.EvaluateToolV2(policy.ToolV2Context{
			Tool:             ctx.Manifest.Name,
			Pack:             ctx.Manifest.Pack,
			ActionClass:      effectiveApproval,
			ApprovalClass:    effectiveApproval,
			Risk:             effectiveRisk,
			LabProfile:       effectiveLabProfile,
			LabOnly:          effectiveLabOnly,
			NetworkMode:      effectiveNetwork,
			RequiresApproval: requiresApproval,
			Engagement:       ctx.Engagement,
			Policy:           ctx.Policy,
			TargetHost:       targetHost,
			Now:              now,
		})
		switch v2Decision.Decision {
		case policy.DecisionDeny:
			return GateResult{}, gateDeny("policy denied: %s", v2Decision.Reason)
		case policy.DecisionStepUp:
			requiresApproval = true
		case policy.DecisionAutoAllow:
			requiresApproval = requiresApproval || meta.RequiresApproval
		default:
			return GateResult{}, gateDeny("unknown policy decision")
		}
	}

	scopeCheckJSON, err := canonicalScopeCheckJSON(scopeChecks)
	if err != nil {
		return GateResult{}, gateDeny("scope check encoding failed")
	}
	if scopeChecks == nil {
		scopeChecks = []ScopeCheck{}
	}
	targets := sortedUniqueStrings(allTargets)
	if safeRedirects == nil {
		safeRedirects = []SafeRedirect{}
	}
	if planSegments == nil {
		planSegments = []PlanSegment{}
	}
	var planInputArtifact *InputArtifact
	if ctx.InputArtifact != nil {
		cp := *ctx.InputArtifact
		planInputArtifact = &cp
	}
	plan := Plan{
		SchemaVersion:    PlanSchemaVersion,
		Tool:             ToolName,
		Command:          cmd,
		Segments:         planSegments,
		Targets:          targets,
		NetworkMode:      effectiveNetwork,
		Gateway:          gatewayPlan,
		TimeoutSeconds:   timeoutSeconds,
		Image:            ctx.Manifest.Image,
		Risk:             effectiveRisk,
		ApprovalClass:    effectiveApproval,
		RequiresApproval: requiresApproval,
		Redirects:        safeRedirects,
		ScopeCheck:       scopeChecks,
		ScopeRulesSHA256: scopeRulesHash,
		RateRulesSHA256:  rateRulesHash,
		OutputParser:     outputParser,
		InputArtifact:    planInputArtifact,
		LabProfile:       effectiveLabProfile,
		LabOnly:          effectiveLabOnly,
	}
	canonical, sha, err := CanonicalPlanSHA256(plan)
	if err != nil {
		return GateResult{}, gateDeny("plan canonicalization failed: %v", err)
	}
	return GateResult{
		Plan:                 plan,
		CanonicalJSON:        canonical,
		SHA256:               sha,
		Targets:              targets,
		Risk:                 effectiveRisk,
		ApprovalClass:        effectiveApproval,
		RequiresApproval:     requiresApproval,
		EffectiveNetworkMode: effectiveNetwork,
		EffectiveImage:       ctx.Manifest.Image,
		TimeoutSeconds:       timeoutSeconds,
		ScopeCheckJSON:       scopeCheckJSON,
		Redirects:            safeRedirects,
		OutputParser:         outputParser,
		GatewayTarget:        gatewayTargetHost,
		GatewayPorts:         gatewayPorts,
		GatewayProtocols:     gatewayProtocols,
	}, nil
}

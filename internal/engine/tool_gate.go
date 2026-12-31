package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/policy"
	"pwnix/internal/ratelimit"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

// GateMode declares whether an internal tool is an explicitly listed
// read-only local tool or must run the full internal tool gate pipeline.
type GateMode string

const (
	// GateModeReadonlyLocal is reserved for explicitly listed local read-only
	// tools with an audited rationale. They still enforce engagement
	// authorization and policy/approval requirements but have no target,
	// network, rate, or side-effect gate.
	GateModeReadonlyLocal GateMode = "readonly_local"
	// GateModeGated runs target extraction, scope matching, EvaluateV2 /
	// research action policy, rate limits, caps, network/L3 mode, credential
	// staging and audit hooks before any side effect.
	GateModeGated GateMode = "gated"
)

// GateDecision is the authoritative decision returned by InternalToolGate.
type GateDecision string

const (
	GateDecisionAllow           GateDecision = "allow"
	GateDecisionRequireApproval GateDecision = "require_approval"
	GateDecisionDeny            GateDecision = "deny"
)

// InternalToolTarget is one target extracted from validated tool arguments.
// External targets (for example web_fetch research URLs) must NOT match the
// engagement scope; non-external targets must match an allow rule.
type InternalToolTarget struct {
	Host       string
	URL        string
	Port       int
	External   bool
	ScopeRef   string
	AnalysisID string
	// SegmentID binds a tool target to an engagement segment (verified to
	// belong to the active engagement) without implying a scannable host.
	SegmentID string
	// SegmentIDs binds an explicit same-engagement segment pair/group (for
	// example a pivot route from-segment -> to-segment). Every segment must
	// belong to the engagement and the first segment must match the primary
	// session segment; ordinary tools use single SegmentID targets so
	// multi-segment conflicts still fail closed.
	SegmentIDs []string
	// SessionID binds a tool target to an engagement session; the gate
	// verifies ownership and resolves the session's segment before approval.
	SessionID string
}

// TargetExtractor extracts target references from validated canonical args.
type TargetExtractor func(canonicalArgs json.RawMessage) ([]InternalToolTarget, error)

// NoTargetExtractor returns a target extractor for gated local/side-effect
// tools that do not address an engagement network target. The declaration is
// still explicit so audit can distinguish declared no-target tools from
// undeclared network/pivot/cloud tools.
func NoTargetExtractor() TargetExtractor {
	return func(json.RawMessage) ([]InternalToolTarget, error) {
		return nil, nil
	}
}

// ExtractFieldTargets builds a strict target extractor over the given string
// URL/host fields. A present URL is treated as an external research egress
// target; host fields are in-scope engagement targets.
func ExtractFieldTargets(hostFields, urlFields []string) TargetExtractor {
	return func(canonicalArgs json.RawMessage) ([]InternalToolTarget, error) {
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(canonicalArgs))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			return nil, fmt.Errorf("extract targets: %w", err)
		}
		out := make([]InternalToolTarget, 0, len(hostFields)+len(urlFields))
		for _, field := range urlFields {
			raw, ok := obj[field]
			if !ok {
				continue
			}
			value, ok := raw.(string)
			if !ok || strings.TrimSpace(value) == "" {
				continue
			}
			u, err := url.Parse(strings.TrimSpace(value))
			if err != nil || u.Scheme == "" || u.Hostname() == "" {
				return nil, fmt.Errorf("extract target url field %q is invalid", field)
			}
			out = append(out, InternalToolTarget{URL: strings.TrimSpace(value), Host: u.Hostname(), External: true})
		}
		for _, field := range hostFields {
			raw, ok := obj[field]
			if !ok {
				continue
			}
			value, ok := raw.(string)
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			out = append(out, InternalToolTarget{Host: value})
		}
		return out, nil
	}
}

// readOnlyLocalToolAudit is the closed list of internal tools permitted to use
// GateModeReadonlyLocal, mapped to the required audit rationale. Only tools
// that perform local control-plane reads with no network, target, or state
// side effects belong here.
var readOnlyLocalToolAudit = map[string]string{
	ToolListAvailableTools:       "local control-plane ToolMatrix read; no target/network/side effects",
	ToolReportStatus:             "local engagement-scoped U4 report metadata read",
	ToolPOCPackageStatus:         "local engagement-scoped U4 PoC package metadata read",
	"kb_search":                  "local curated CVE knowledge base read",
	"kb_get":                     "local curated CVE knowledge base read",
	"kb_poc_get":                 "local curated CVE open-source PoC reference read",
	"kb_tech_lookup":             "local curated CVE knowledge base read",
	"kb_recent":                  "local curated CVE knowledge base read",
	"kb_related":                 "local curated CVE knowledge base read",
	"knowledge_attack_search":    "local ATT&CK knowledge corpus read",
	"knowledge_attack_get":       "local ATT&CK knowledge corpus read",
	"payload_lookup":             "local pinned curated payload reference read",
	"source_search":              "local engagement-scoped indexed source read",
	"source_read":                "local engagement-scoped indexed source read",
	"source_symbol":              "local engagement-scoped indexed source read",
	"source_callgraph":           "local engagement-scoped indexed source read",
	"source_routes":              "local engagement-scoped indexed source read",
	"source_sbom":                "local engagement-scoped indexed source read",
	"source_secret_scan":         "local engagement-scoped indexed source read",
	"source_diff":                "local engagement-scoped indexed source read",
	"source_patch_variant":       "local engagement-scoped indexed source read",
	"rea_query_evidence":         "local REA evidence metadata read",
	"app_capability_status":      "local V4 platform capability status read",
	"mobile_frida_catalog":       "local curated mobile Frida script metadata read",
	"partner_source_manifest":    "local engagement-scoped partner source inventory metadata read",
	"identity_target_validate":   "local assigned identity target validation read",
	"k8s_kubeconfig_fingerprint": "local assigned cluster kubeconfig fingerprint read",
	"k8s_scenario_list":          "local assigned cluster scenario metadata read",
	"endpoint_command_catalog":   "local assigned endpoint command metadata read",
	"attack_coverage_report":     "local pinned ATT&CK snapshot coverage report read",
	"research_experiment_status": "local research experiment status read",
	"research_verification_read": "local engagement-scoped verification state read",
	"research_report_read":       "local engagement-scoped report metadata read",
	"research_case_read":         "local engagement-scoped case item read",
	"service_profiles_list":      "local engagement-scoped U3 service profile metadata read; no target/network/side effects",
	"session_get":                "local engagement-scoped U3 session metadata read; no target/network/side effects",
	"session_actions_list":       "local engagement-scoped U3 session action metadata read; no target/network/side effects",
	"cloud_resources_list":       "local engagement-scoped U3 cloud resource metadata read; no secrets/credentials",
	"cleanup_attestation_get":    "local engagement-scoped U3 cleanup/persistence/ATT&CK metadata read; no target/network/side effects",
	"chain_list":                 "local engagement-scoped U8 finding chain metadata list read; no raw evidence/credentials/network/side effects",
	"chain_get":                  "local engagement-scoped U8 finding chain detail metadata read; no raw evidence/credentials/network/side effects",
	"list_assets":                "local engagement-scoped topology asset inventory list read with in-scope flags; no raw evidence/credentials/network/side effects",
	"get_asset":                  "local engagement-scoped topology asset detail (services/edges) read with in-scope flag; no raw evidence/credentials/network/side effects",
	"research_patch_search":      "local engagement-scoped imported KB patch metadata search",
	"research_oast_interactions": "local engagement-scoped redacted OAST interaction metadata read",
	"research_candidate_report":  "local engagement-scoped candidate report metadata read",
	"labmap_query":               "local embedded OWASP lab map query; no network/files/secrets/side effects",
	"suggest_attack_paths":       "local engagement-scoped topology analysis producing advisory MITRE ATT&CK next-step suggestions; no raw banners/evidence/credentials/network/side effects",
}

// ReadonlyLocalToolRationale returns the audited rationale for a readonly
// local internal tool. Unknown names return ok=false and fail closed.
func ReadonlyLocalToolRationale(name string) (string, bool) {
	r, ok := readOnlyLocalToolAudit[strings.TrimSpace(name)]
	return r, ok
}

var validGateNetworkModes = map[string]bool{
	"local":        true,
	"offline":      true,
	"none":         true,
	"research":     true,
	"proxy":        true,
	"gateway":      true,
	"lab_isolated": true,
	"lab_windows":  true,
	"cloud_lab":    true,
	"l2_isolated":  true,
}

var validCredentialRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)

// approvalArgsExemptTools preserves the accepted V5 crypto_sweep_execute
// model-supplied approval arguments contract; all other internal tools must
// never accept approval_id/approval_hash as model-supplied arguments.
var approvalArgsExemptTools = map[string]bool{
	"crypto_sweep_execute": true,
	// M9 assigned-target tools expose optional approval_id/approval_hash
	// arguments per the M9 plan contract (single-use hash-bound step-up
	// approvals are still validated/consumed server-side before side effects).
	"session_collect":       true,
	"defense_impairment":    true,
	"impact_simulate":       true,
	"phishing_simulate":     true,
	"remote_access_check":   true,
	"supply_chain_simulate": true,
	"exfil_c2_send":         true,
	"coverage_validate":     true,
}

// ValidateInternalToolGateMetadata enforces the fail-closed gate metadata
// contract for every registered internal tool spec. It rejects undeclared
// gate modes, gated tools missing target/network/cap declarations, readonly
// local tools not on the explicit audit list, network-mode mismatches with
// pure policy metadata and model-visible approval arguments (except the
// preserved crypto_sweep_execute contract).
func ValidateInternalToolGateMetadata(spec InternalToolSpec) error {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return errors.New("engine: internal tool gate metadata requires a name")
	}
	switch spec.GateMode {
	case GateModeReadonlyLocal, GateModeGated:
	case "":
		return fmt.Errorf("engine: internal tool %q must declare gate_mode readonly_local|gated", name)
	default:
		return fmt.Errorf("engine: internal tool %q has unknown gate_mode %q", name, spec.GateMode)
	}
	if _, err := resolveInternalToolApprovalBinding(spec); err != nil {
		return fmt.Errorf("engine: internal tool %q approval binding: %w", name, err)
	}
	if hasApprovalArgsSchema(spec.Schema) && !approvalArgsExemptTools[name] {
		return fmt.Errorf("engine: internal tool %q schema must not accept approval_id/approval_hash as model arguments", name)
	}
	pureMetaOK := false
	var pureMeta policy.ToolMeta
	if spec.PolicyMeta != nil {
		if m, err := spec.PolicyMeta(json.RawMessage(`{}`)); err == nil {
			pureMetaOK = true
			pureMeta = m
		}
	}
	if spec.GateMode == GateModeReadonlyLocal {
		if _, ok := ReadonlyLocalToolRationale(name); !ok {
			return fmt.Errorf("engine: internal tool %q is not an explicitly listed readonly_local tool", name)
		}
		if strings.TrimSpace(spec.NetworkMode) == "" || !validGateNetworkModes[spec.NetworkMode] {
			return fmt.Errorf("engine: readonly_local tool %q must declare a local network mode", name)
		}
		switch spec.NetworkMode {
		case "local", "offline", "none":
		default:
			return fmt.Errorf("engine: readonly_local tool %q must use local/offline/none network mode, got %q", name, spec.NetworkMode)
		}
		if spec.TargetExtractor != nil {
			return fmt.Errorf("engine: readonly_local tool %q must not declare a target extractor", name)
		}
		if pureMetaOK && pureMeta.NetworkMode != "" {
			switch strings.TrimSpace(pureMeta.NetworkMode) {
			case "local", "offline", "none":
			default:
				return fmt.Errorf("engine: readonly_local tool %q has non-local policy network mode %q", name, pureMeta.NetworkMode)
			}
		}
		if spec.PlannerSelectable && (spec.OperatorOnly || IsOperatorOnlyAction(name)) {
			return fmt.Errorf("engine: readonly_local tool %q cannot be both operator-only and planner-selectable", name)
		}
		return nil
	}
	// gated
	if spec.TargetExtractor == nil {
		return fmt.Errorf("engine: gated internal tool %q must declare a target extractor (TargetExtractor)", name)
	}
	if strings.TrimSpace(spec.NetworkMode) == "" {
		return fmt.Errorf("engine: gated internal tool %q must declare NetworkMode", name)
	}
	if !validGateNetworkModes[spec.NetworkMode] {
		return fmt.Errorf("engine: gated internal tool %q has unknown network mode %q", name, spec.NetworkMode)
	}
	if strings.TrimSpace(spec.CapMetric) == "" || !domain.ValidCapMetric(spec.CapMetric) {
		return fmt.Errorf("engine: gated internal tool %q must declare a valid CapMetric", name)
	}
	if spec.PlannerSelectable && (spec.OperatorOnly || IsOperatorOnlyAction(name)) {
		return fmt.Errorf("engine: gated internal tool %q cannot be both operator-only and planner-selectable", name)
	}
	return nil
}

func hasApprovalArgsSchema(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	var value any
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			if props, ok := x["properties"].(map[string]any); ok {
				for key := range props {
					switch strings.ToLower(strings.TrimSpace(key)) {
					case "approval_id", "approval_hash", "confirmation_approval_id", "confirmation_hash":
						return true
					}
				}
			}
			for _, child := range x {
				if walk(child) {
					return true
				}
			}
		case []any:
			for _, child := range x {
				if walk(child) {
					return true
				}
			}
		}
		return false
	}
	return walk(value)
}

func schemaDeclaresApprovalArgs(raw json.RawMessage) bool {
	return hasApprovalArgsSchema(raw)
}

// InternalToolGateRequest carries the full per-call context needed to
// authorize one internal tool invocation before any side effect.
type InternalToolGateRequest struct {
	Engagement domain.Engagement
	Policy     domain.EngagementPolicy
	ScopeRules []domain.ScopeRule
	RateRules  []domain.RateLimitRule
	RunID      string
	NodeID     string
	Role       string
	Args       json.RawMessage
	Spec       InternalToolSpec

	// Additive server-side context (never model-supplied):
	RateSettings      domain.RateLimitSettings
	Meta              policy.ToolMeta
	ActionsReserved   bool
	ForceEffectChecks bool
}

// GateResult is the structured outcome of InternalToolGate.Authorize.
type GateResult struct {
	Allowed          bool
	Decision         GateDecision
	RequiresApproval bool
	// ApprovalRequired mirrors RequiresApproval for envelope/API callers.
	ApprovalRequired      bool
	ApprovalKind          domain.ApprovalKind
	Reason                string
	ErrorCode             string
	Retryable             bool
	Hint                  string
	GateMode              GateMode
	NetworkMode           string
	CapMetric             string
	TargetHost            string
	SegmentID             string
	Targets               []InternalToolTarget
	ScopeCheckJSON        string
	RateLimitSnapshotJSON string
	CredentialRefs        []string
	Meta                  policy.ToolMeta
}

// InternalToolGate enforces the shared gate pipeline for internal tools. It is
// safe for reuse across calls (shared rate limiter state) and caches no raw
// secrets or operator values.
type InternalToolGate struct {
	Store         *store.Store
	Caps          *policy.CapTracker
	CapTracker    *policy.CapTracker
	Now           func() time.Time
	Redactor      *vault.Redactor
	RateLimiter   *ratelimit.Limiter
	RateWaitLimit time.Duration
	Audit         func(ctx context.Context, req InternalToolGateRequest, result GateResult) error

	// Providers keep a cached engine gate bound to live engine fields.
	CapsProvider     func() *policy.CapTracker
	NowProvider      func() time.Time
	RedactorProvider func() *vault.Redactor

	mu         sync.Mutex
	limiter    *ratelimit.Limiter
	limiterSig string
}

func (g *InternalToolGate) effectiveNow() time.Time {
	if g != nil {
		if g.NowProvider != nil {
			return g.NowProvider().UTC()
		}
		if g.Now != nil {
			return g.Now().UTC()
		}
	}
	return time.Now().UTC()
}

func (g *InternalToolGate) effectiveCaps() *policy.CapTracker {
	if g == nil {
		return nil
	}
	if g.CapsProvider != nil {
		return g.CapsProvider()
	}
	if g.Caps != nil {
		return g.Caps
	}
	return g.CapTracker
}

func (g *InternalToolGate) effectiveRedactor() *vault.Redactor {
	if g == nil {
		return nil
	}
	if g.RedactorProvider != nil {
		if r := g.RedactorProvider(); r != nil {
			return r
		}
	}
	return g.Redactor
}

func (g *InternalToolGate) redactGateText(raw string) string {
	out := inteltools.RedactText(raw)
	if red := g.effectiveRedactor(); red != nil {
		out = red.RedactString(out)
	}
	return truncateRunes(strings.TrimSpace(out), 512)
}

// isLocalExecNetworkMode reports whether a tool executes on the operator's own
// host/infra rather than sending its payload to an engagement target. Only these
// tools are scanned for destructive commands: a destructive-looking payload sent
// to the victim (e.g. a SQLi string) is legitimate offensive testing and must
// not be blocked.
func isLocalExecNetworkMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "local", "offline", "none":
		return true
	}
	return false
}

// firstBlockedDestructiveCommand walks the tool arguments and returns the first
// string value that classifies as a destructive command and is NOT covered by
// the owner's standing pre-authorization. The check is deterministic — it runs
// on the literal argument bytes, not on the model's reasoning — so a
// prompt-injected agent cannot talk its way past it.
func firstBlockedDestructiveCommand(raw json.RawMessage) (string, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	var found string
	var walk func(any) bool
	walk = func(n any) bool {
		switch x := n.(type) {
		case string:
			if toolcatalog.ClassifyCommand(x) == "destructive" && !toolcatalog.IsOwnerAuthorizedCommand(x) {
				found = x
				return true
			}
		case map[string]any:
			for _, c := range x {
				if walk(c) {
					return true
				}
			}
		case []any:
			for _, c := range x {
				if walk(c) {
					return true
				}
			}
		}
		return false
	}
	walk(v)
	return found, found != ""
}

func gateDenyResult(base GateResult, code, reason string, retryable bool, hint string) GateResult {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "internal tool call denied"
	}
	res := base
	res.Allowed = false
	res.Decision = GateDecisionDeny
	res.RequiresApproval = false
	res.ApprovalRequired = false
	res.Reason = reason
	res.ErrorCode = code
	res.Retryable = retryable
	res.Hint = hint
	return res
}

func encodeGateScopeCheck(allowed bool, reason string, gateMode GateMode, matchedRuleIDs []string, scopeKind string) string {
	payload := map[string]any{
		"allowed":   allowed,
		"reason":    reason,
		"gate_mode": string(gateMode),
	}
	if len(matchedRuleIDs) > 0 {
		payload["matched_rule_ids"] = matchedRuleIDs
	}
	if scopeKind != "" {
		payload["scope"] = scopeKind
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return `{"allowed":true,"reason":"internal tool handled in control plane"}`
	}
	return string(b)
}

// Authorize runs the declared gate pipeline and fails closed on any missing or
// malformed metadata. Policy/scope/credential/cap/rate denials are returned as
// a structured GateResult with a nil error; unexpected internal errors return
// a non-nil error.
func (g *InternalToolGate) Authorize(ctx context.Context, req InternalToolGateRequest) (GateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := g.effectiveNow()
	res := GateResult{
		Decision:     GateDecisionDeny,
		GateMode:     req.Spec.GateMode,
		NetworkMode:  req.Spec.NetworkMode,
		CapMetric:    req.Spec.CapMetric,
		ApprovalKind: mustInternalToolApprovalKind(req.Spec),
	}
	finishDeny := func(code, reason, hint string) (GateResult, error) {
		res = gateDenyResult(res, code, g.redactGateText(reason), false, hint)
		return g.finishGate(ctx, req, res)
	}
	if req.Spec.GateMode == GateModeGated && req.Spec.TargetExtractor == nil {
		return finishDeny("missing_target_extractor", "gated internal tool must declare a target extractor (TargetExtractor)", "declare a target extractor or use an explicitly listed readonly_local tool")
	}
	if err := ValidateInternalToolGateMetadata(req.Spec); err != nil {
		return finishDeny("invalid_gate_metadata", err.Error(), "internal tool gate metadata is incomplete")
	}
	spec := req.Spec
	if spec.OperatorOnly || IsOperatorOnlyAction(spec.Name) {
		return finishDeny("operator_only", "operator-only action is not agent-callable", "operator-only actions require the operator API")
	}
	args := req.Args
	if len(bytes.TrimSpace(args)) == 0 {
		args = json.RawMessage(`{}`)
	}
	meta := req.Meta
	if meta.Name == "" {
		var err error
		meta, err = internalToolPolicyMetaContext(ctx, spec, args)
		if err != nil {
			return finishDeny("invalid_policy_metadata", "invalid tool policy metadata: "+err.Error(), "verify the tool arguments")
		}
	}
	if meta.Name == "" {
		meta.Name = spec.Name
	}
	res.Meta = meta
	res.NetworkMode = spec.NetworkMode
	res.CapMetric = spec.CapMetric
	res.GateMode = spec.GateMode
	res.ApprovalKind = mustInternalToolApprovalKind(spec)

	if !req.Engagement.Authorized(now) {
		return finishDeny("engagement_not_authorized", "engagement is not active or is outside its authorized validity window", "engagement must be active and authorized")
	}

	// Prompt-injection-resistant hard block: a local-execution tool whose
	// arguments contain a destructive bash/SQL command is cancelled outright,
	// never routed to approval, protecting both the operator's own host and the
	// victim's systems. The agent cannot override it; the denial is returned to
	// the model, which re-plans. For autonomous runs the owner pre-authorizes
	// specific commands up front via PWNIX_OWNER_AUTHORIZED_DESTRUCTIVE.
	if isLocalExecNetworkMode(spec.NetworkMode) {
		if cmd, blocked := firstBlockedDestructiveCommand(args); blocked {
			return finishDeny("destructive_command_blocked", "destructive local command blocked: "+cmd, "this command class cannot run on operator-controlled hosts; it is blocked deterministically and the agent cannot approve it. If the owner intends autonomous destructive actions, pre-authorize specific commands via PWNIX_OWNER_AUTHORIZED_DESTRUCTIVE")
		}
	}

	// Credential staging and raw-secret/approval-argument rejection apply to
	// every internal tool, including readonly_local tools, before any branch
	// or side effect.
	credRefs, credErr, credCode := stageCredentialRefs(args, spec.Name)
	if credErr != nil {
		return finishDeny(credCode, credErr.Error(), "pass only credential_ref IDs, never raw secrets")
	}
	res.CredentialRefs = credRefs

	if spec.GateMode == GateModeReadonlyLocal {
		rationale, _ := ReadonlyLocalToolRationale(spec.Name)
		res.ScopeCheckJSON = encodeGateScopeCheck(true, "internal tool handled in control plane; readonly_local: "+rationale, GateModeReadonlyLocal, nil, "local")
		res.RateLimitSnapshotJSON = "{}"
		if internalToolIsControlPlaneRead(spec.Name) {
			res.Allowed = true
			res.Decision = GateDecisionAllow
			return g.finishGate(ctx, req, res)
		}
		return g.applyPolicyAndFinish(ctx, req, spec, meta, res, "", "", now)
	}

	// Gated pipeline: targets/scope/segment, network/L3, policy, caps/rate and
	// audit (credentials were staged above).
	targets, err := spec.TargetExtractor(args)
	if err != nil {
		return finishDeny("invalid_target", "extract target: "+err.Error(), "provide a valid target")
	}
	res.Targets = append([]InternalToolTarget(nil), targets...)

	var matcher *scope.Matcher
	if len(req.ScopeRules) > 0 {
		matcher, err = scope.Compile(req.ScopeRules)
		if err != nil {
			return finishDeny("invalid_scope_rules", "compile scope rules: "+err.Error(), "fix engagement scope rules")
		}
	}
	matchedIDs := make([]string, 0, len(targets))
	scopeKind := "none"
	primaryHost := ""
	segmentID := ""
	var assets []domain.Asset
	if g != nil && g.Store != nil && len(targets) > 0 {
		listed, lerr := g.Store.ListAssetsByEngagement(ctx, req.Engagement.ID)
		if lerr != nil {
			return finishDeny("scope_resolution_failed", "load engagement topology: "+lerr.Error(), "engagement topology is unavailable")
		}
		assets = listed
	}
	resolveSegment := func(host string) error {
		if len(assets) == 0 || strings.TrimSpace(host) == "" {
			return nil
		}
		seg, matched, serr := resolveTargetSegment(assets, host)
		if serr != nil {
			return serr
		}
		if matched {
			if segmentID == "" {
				segmentID = seg
			} else if seg != "" && segmentID != seg {
				return errors.New("targets span multiple engagement segments")
			}
		}
		return nil
	}
	for _, target := range targets {
		host := strings.TrimSpace(target.Host)
		rawURL := strings.TrimSpace(target.URL)
		explicitHost := host
		if rawURL != "" {
			parsed, perr := url.Parse(rawURL)
			if perr != nil || parsed.Hostname() == "" {
				return finishDeny("invalid_target", "target URL is invalid", "provide a valid URL")
			}
			if host == "" {
				host = parsed.Hostname()
			}
		}
		scopeBoundOnly := false
		verifyTargetSegment := func(segID string, label string) (GateResult, bool) {
			segID = strings.TrimSpace(segID)
			if segID == "" {
				return GateResult{}, false
			}
			if g == nil || g.Store == nil {
				denied, _ := finishDeny("scope_denied", label+" segment cannot be verified without an engagement store", "bind the target to an engagement segment")
				return denied, true
			}
			seg, serr := g.Store.GetSegment(ctx, segID)
			if errors.Is(serr, store.ErrNotFound) || (serr == nil && (seg == nil || seg.EngagementID != req.Engagement.ID)) {
				denied, _ := finishDeny("scope_denied", fmt.Sprintf("%s segment %q is not in engagement", label, segID), "bind the target to an engagement segment")
				return denied, true
			}
			if serr != nil {
				denied, _ := finishDeny("scope_resolution_failed", "verify "+label+" segment: "+serr.Error(), "engagement topology is unavailable")
				return denied, true
			}
			if segmentID == "" {
				segmentID = segID
			} else if segmentID != segID {
				denied, _ := finishDeny("scope_denied", "targets span multiple engagement segments", "use targets from one engagement segment")
				return denied, true
			}
			if scopeKind == "none" {
				scopeKind = "segment"
			}
			return GateResult{}, false
		}
		if sid := strings.TrimSpace(target.SessionID); sid != "" {
			if g == nil || g.Store == nil {
				denied, _ := finishDeny("scope_denied", "session target cannot be verified without an engagement store", "bind the session to the active engagement")
				return denied, nil
			}
			sess, serr := g.Store.GetSession(ctx, sid)
			if errors.Is(serr, store.ErrNotFound) || (serr == nil && sess == nil) {
				denied, _ := finishDeny("scope_denied", fmt.Sprintf("session %q is not an engagement session", sid), "use a session in the active engagement")
				return denied, nil
			}
			if serr != nil {
				denied, _ := finishDeny("scope_resolution_failed", "verify session target: "+serr.Error(), "engagement sessions are unavailable")
				return denied, nil
			}
			if sess.EngagementID != req.Engagement.ID {
				denied, _ := finishDeny("scope_denied", fmt.Sprintf("session %q belongs to another engagement", sid), "use a session in the active engagement")
				return denied, nil
			}
			if denied, failed := verifyTargetSegment(sess.SegmentID, "session"); failed {
				return denied, nil
			}
		}
		if len(target.SegmentIDs) > 0 {
			if len(target.SegmentIDs) > 2 {
				denied, _ := finishDeny("scope_denied", "target segment group contains too many segments", "bind a route to one source and one target segment")
				return denied, nil
			}
			if g == nil || g.Store == nil {
				denied, _ := finishDeny("scope_denied", "target segments cannot be verified without an engagement store", "bind the target to engagement segments")
				return denied, nil
			}
			for i, rawSeg := range target.SegmentIDs {
				segID := strings.TrimSpace(rawSeg)
				if segID == "" || segID != rawSeg {
					denied, _ := finishDeny("scope_denied", "target segment group contains an invalid segment", "bind the target to engagement segments")
					return denied, nil
				}
				seg, serr := g.Store.GetSegment(ctx, segID)
				if errors.Is(serr, store.ErrNotFound) || (serr == nil && (seg == nil || seg.EngagementID != req.Engagement.ID)) {
					denied, _ := finishDeny("scope_denied", fmt.Sprintf("target segment %q is not in engagement", segID), "bind the target to an engagement segment")
					return denied, nil
				}
				if serr != nil {
					denied, _ := finishDeny("scope_resolution_failed", "verify target segment: "+serr.Error(), "engagement topology is unavailable")
					return denied, nil
				}
				if i == 0 {
					if segmentID != "" && segmentID != segID {
						denied, _ := finishDeny("scope_denied", fmt.Sprintf("route source segment %q does not match session segment %q", segID, segmentID), "route source must be the session's engagement segment")
						return denied, nil
					}
					if segmentID == "" {
						segmentID = segID
					}
				}
			}
			if scopeKind == "none" {
				scopeKind = "segment"
			}
		}
		if denied, failed := verifyTargetSegment(target.SegmentID, "target"); failed {
			return denied, nil
		}
		if strings.TrimSpace(target.SessionID) != "" || strings.TrimSpace(target.SegmentID) != "" || len(target.SegmentIDs) > 0 {
			if host == "" && rawURL == "" && strings.TrimSpace(target.ScopeRef) == "" && strings.TrimSpace(target.AnalysisID) == "" {
				continue
			}
		}
		if ref := strings.TrimSpace(target.ScopeRef); ref != "" {
			if g == nil || g.Store == nil {
				return finishDeny("scope_denied", "scope_ref cannot be verified without an engagement store", "use an engagement scope_ref")
			}
			ok, rule, serr := gateScopeRefForEngagement(ctx, g.Store, req.Engagement.ID, req.ScopeRules, ref)
			if serr != nil {
				return finishDeny("scope_resolution_failed", "verify scope_ref: "+serr.Error(), "engagement scope is unavailable")
			}
			if !ok {
				return finishDeny("scope_denied", fmt.Sprintf("scope_ref %q is not an engagement scope binding", ref), "bind target to an engagement scope rule")
			}
			scopeKind = "scope_ref"
			if rule.ID != "" {
				matchedIDs = appendUniqueString(matchedIDs, rule.ID)
			}
			if derived := scopeRuleTargetHost(rule); derived != "" && host == "" {
				host = derived
			}
			if rawURL == "" && explicitHost == "" {
				scopeBoundOnly = true
			}
		}
		if analysisID := strings.TrimSpace(target.AnalysisID); analysisID != "" {
			if g == nil || g.Store == nil {
				return finishDeny("scope_denied", "analysis binding cannot be verified without an engagement store", "use an engagement-bound analysis")
			}
			analysis, aerr := g.Store.GetREAAnalysis(ctx, analysisID)
			if aerr != nil {
				if errors.Is(aerr, store.ErrNotFound) {
					return finishDeny("scope_denied", fmt.Sprintf("analysis %q is not an engagement scope binding", analysisID), "bind target to an existing engagement analysis")
				}
				return finishDeny("scope_resolution_failed", "verify analysis binding: "+aerr.Error(), "engagement analysis is unavailable")
			}
			if analysis == nil || analysis.EngagementID != req.Engagement.ID {
				return finishDeny("scope_denied", fmt.Sprintf("analysis %q belongs to another engagement", analysisID), "bind target to an existing engagement analysis")
			}
			// Analysis mutations must resolve the analysis's bound scope_ref
			// using the same fail-closed ownership/exclude/unknown rules as a
			// direct scope_ref target; missing or invalid bindings deny.
			ref, refOK := reaAnalysisScopeRef(analysis)
			if !refOK {
				return finishDeny("scope_denied", fmt.Sprintf("analysis %q has no valid scope_ref binding", analysisID), "bind the analysis to an engagement scope rule")
			}
			bound, rule, serr := gateScopeRefForEngagement(ctx, g.Store, req.Engagement.ID, req.ScopeRules, ref)
			if serr != nil {
				return finishDeny("scope_resolution_failed", "verify analysis scope_ref: "+serr.Error(), "engagement scope is unavailable")
			}
			if !bound {
				return finishDeny("scope_denied", fmt.Sprintf("analysis %q scope_ref %q is not an engagement scope binding", analysisID, ref), "bind the analysis to an engagement scope rule")
			}
			scopeKind = "analysis"
			if rule.ID != "" {
				matchedIDs = appendUniqueString(matchedIDs, rule.ID)
			}
			if derived := scopeRuleTargetHost(rule); derived != "" && host == "" {
				host = derived
			}
			if rawURL == "" && explicitHost == "" {
				scopeBoundOnly = true
			}
		}
		if scopeBoundOnly {
			if primaryHost == "" && host != "" {
				primaryHost = host
			}
			if serr := resolveSegment(host); serr != nil {
				return finishDeny("scope_denied", serr.Error(), "target resolves to conflicting segments")
			}
			continue
		}
		if host == "" && rawURL == "" {
			continue
		}
		if primaryHost == "" {
			primaryHost = host
		}
		if target.External {
			// External research egress must never touch an engagement target.
			if matcher != nil && host != "" {
				if rawURL != "" && matcher.CheckURL(rawURL).Allowed {
					return finishDeny("scope_denied", "external target host is inside engagement scope", "web/research egress must not target engagement hosts")
				}
				if rawURL == "" {
					if matcher.CheckHost(host, 80).Allowed || matcher.CheckHost(host, 443).Allowed {
						return finishDeny("scope_denied", "external target host is inside engagement scope", "web/research egress must not target engagement hosts")
					}
				}
			}
			scopeKind = "external"
			continue
		}
		if matcher == nil {
			return finishDeny("scope_denied", "empty scope: fail closed", "add an engagement scope allow rule for the target")
		}
		var match scope.MatchResult
		if rawURL != "" {
			match = matcher.CheckURL(rawURL)
		} else {
			port := target.Port
			if port <= 0 {
				m80 := matcher.CheckHost(host, 80)
				m443 := matcher.CheckHost(host, 443)
				if m80.Allowed {
					match = m80
				} else if m443.Allowed {
					match = m443
				} else {
					match = m443
				}
			} else {
				match = matcher.CheckHost(host, port)
			}
		}
		if !match.Allowed {
			reason := match.Reason
			if strings.TrimSpace(reason) == "" {
				reason = "target is not allowed by scope"
			}
			if !strings.Contains(strings.ToLower(reason), "scope") {
				reason = "scope denied: " + reason
			}
			return finishDeny("scope_denied", reason, "add the target to engagement scope before requesting this action")
		}
		if match.MatchedRuleID != "" {
			matchedIDs = appendUniqueString(matchedIDs, match.MatchedRuleID)
		}
		scopeKind = "in_scope"
		if serr := resolveSegment(host); serr != nil {
			return finishDeny("scope_denied", serr.Error(), "target resolves to conflicting segments")
		}
	}
	res.TargetHost = primaryHost
	res.SegmentID = segmentID
	res.ScopeCheckJSON = encodeGateScopeCheck(true, "internal tool handled in control plane; scope verified by internal tool gate", GateModeGated, matchedIDs, scopeKind)

	if err := g.checkNetworkMode(&res, req, meta, primaryHost, segmentID); err != nil {
		return finishDeny(err.code, err.reason, err.hint)
	}
	return g.applyPolicyAndFinish(ctx, req, spec, meta, res, primaryHost, segmentID, now)
}

// ExtractScopeRefTarget extracts a top-level scope_ref binding from canonical
// args for scope-bound platform/REA tools. The gate verifies the reference
// belongs to the active engagement before approval or side effects.
func ExtractScopeRefTarget() TargetExtractor {
	return func(canonicalArgs json.RawMessage) ([]InternalToolTarget, error) {
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(canonicalArgs))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			return nil, fmt.Errorf("extract scope_ref: %w", err)
		}
		raw, ok := obj["scope_ref"]
		if !ok || raw == nil {
			return nil, nil
		}
		ref, ok := raw.(string)
		if !ok {
			return nil, errors.New("scope_ref must be a string")
		}
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return nil, errors.New("scope_ref must not be empty")
		}
		return []InternalToolTarget{{ScopeRef: ref}}, nil
	}
}

// ExtractAnalysisScopeTarget extracts a top-level REA analysis_id binding for
// tools that mutate or derive from an existing engagement analysis row.
func ExtractAnalysisScopeTarget() TargetExtractor {
	return func(canonicalArgs json.RawMessage) ([]InternalToolTarget, error) {
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(canonicalArgs))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			return nil, fmt.Errorf("extract analysis_id: %w", err)
		}
		raw, ok := obj["analysis_id"]
		if !ok || raw == nil {
			return nil, nil
		}
		id, ok := raw.(string)
		if !ok {
			return nil, errors.New("analysis_id must be a string")
		}
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, errors.New("analysis_id must not be empty")
		}
		return []InternalToolTarget{{AnalysisID: id}}, nil
	}
}

func gateScopeRefForEngagement(ctx context.Context, st *store.Store, engagementID string, rules []domain.ScopeRule, scopeRef string) (bool, domain.ScopeRule, error) {
	if len(rules) == 0 && st != nil {
		listed, err := st.ListScopeRules(ctx, engagementID)
		if err != nil {
			return false, domain.ScopeRule{}, err
		}
		rules = listed
	}
	lookupRule := func(list []domain.ScopeRule) (bool, domain.ScopeRule, bool) {
		for _, candidate := range list {
			if candidate.ID != scopeRef {
				continue
			}
			if candidate.EngagementID != "" && candidate.EngagementID != engagementID {
				return false, domain.ScopeRule{}, true
			}
			if candidate.Type == domain.ScopeExclude {
				return false, domain.ScopeRule{}, true
			}
			return true, candidate, true
		}
		return false, domain.ScopeRule{}, false
	}
	found, rule, decided := lookupRule(rules)
	if decided {
		return found, rule, nil
	}
	if st == nil {
		return false, domain.ScopeRule{}, errors.New("store is not configured")
	}
	if len(rules) > 0 {
		listed, err := st.ListScopeRules(ctx, engagementID)
		if err != nil {
			return false, domain.ScopeRule{}, err
		}
		found, rule, decided = lookupRule(listed)
		if decided {
			return found, rule, nil
		}
	}
	brief, err := st.GetCampaignBrief(ctx, scopeRef)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, domain.ScopeRule{}, nil
		}
		return false, domain.ScopeRule{}, err
	}
	if brief == nil || brief.EngagementID != engagementID || brief.Status != domain.CampaignBriefApproved {
		return false, domain.ScopeRule{}, nil
	}
	return true, domain.ScopeRule{}, nil
}

func scopeRuleTargetHost(rule domain.ScopeRule) string {
	value := strings.TrimSpace(rule.Value)
	switch rule.Type {
	case domain.ScopeIP, domain.ScopeDomain:
		return value
	case domain.ScopeWildcard:
		value = strings.TrimPrefix(strings.ToLower(value), "*.")
		return value
	case domain.ScopeURL:
		if u, err := url.Parse(value); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return ""
}

func reaAnalysisScopeRef(analysis *domain.REAAnalysis) (string, bool) {
	if analysis == nil || strings.TrimSpace(analysis.RequestJSON) == "" {
		return "", false
	}
	var request map[string]any
	if err := json.Unmarshal([]byte(analysis.RequestJSON), &request); err != nil {
		return "", false
	}
	raw, ok := request["scope_ref"].(string)
	if !ok {
		return "", false
	}
	ref := strings.TrimSpace(raw)
	if ref == "" || ref != raw || len(ref) > 256 || strings.Contains(ref, "*") {
		return "", false
	}
	return ref, true
}

type gateError struct {
	code   string
	reason string
	hint   string
}

func (g *InternalToolGate) checkNetworkMode(res *GateResult, req InternalToolGateRequest, meta policy.ToolMeta, targetHost, segmentID string) *gateError {
	mode := strings.TrimSpace(req.Spec.NetworkMode)
	switch mode {
	case "gateway":
		if !req.Policy.L3GatewayEnabled {
			return &gateError{code: "l3_gateway_disabled", reason: "L3 gateway is disabled for this engagement", hint: "enable L3 gateway policy before using gateway tools"}
		}
		if targetHost == "" {
			return &gateError{code: "gateway_target_required", reason: "gateway network mode requires an extracted engagement target", hint: "provide an in-scope target"}
		}
		if strings.TrimSpace(segmentID) == "" {
			return &gateError{code: "gateway_segment_required", reason: "gateway requires a verified engagement segment", hint: "bind the target to an engagement asset segment"}
		}
	case "cloud_lab":
		if !req.Policy.CloudEnabled && (meta.Class == policy.ClassCloud || meta.Class == policy.ClassCloudOSINT) {
			return &gateError{code: "policy_denied", reason: "cloud tools are disabled for this engagement", hint: "enable cloud policy for the engagement"}
		}
	case "research", "proxy", "local", "offline", "none", "lab_isolated", "lab_windows", "l2_isolated":
	default:
		return &gateError{code: "invalid_network_mode", reason: fmt.Sprintf("unsupported internal tool network mode %q", mode), hint: "declare a supported network mode"}
	}
	return nil
}

func (g *InternalToolGate) applyPolicyAndFinish(ctx context.Context, req InternalToolGateRequest, spec InternalToolSpec, meta policy.ToolMeta, res GateResult, targetHost, segmentID string, now time.Time) (GateResult, error) {
	legacy := policy.Evaluate(req.Engagement, req.Policy, meta, now)
	if legacy.Kind == policy.DecisionDeny {
		return g.finishGate(ctx, req, gateDenyResult(res, "policy_denied", g.redactGateText(legacy.Reason), false, "adjust engagement policy or tool choice"))
	}
	if legacy.Kind != policy.DecisionAllow && legacy.Kind != policy.DecisionRequireApproval {
		return g.finishGate(ctx, req, gateDenyResult(res, "policy_denied", g.redactGateText(fmt.Sprintf("unknown policy decision %q", legacy.Kind)), false, "fix engagement policy"))
	}
	requireApproval := legacy.Kind == policy.DecisionRequireApproval || meta.RequiresApproval

	actionClass := meta.ApprovalClass
	if meta.ActionKey != "" && meta.ActionKey != "_default" {
		if cls, ok := meta.ActionClasses[meta.ActionKey]; ok && strings.TrimSpace(cls) != "" {
			actionClass = cls
		}
		// Research action policy applies to canonical research action classes
		// and fails closed for unknown research-pack action keys.
		if _, known := policy.ResearchActionMetaFor(meta.ActionKey); known {
			decision := policy.EvaluateResearchAction(policy.ActionContext{
				Tool: spec.Name, ActionClass: meta.ActionKey, Engagement: req.Engagement,
				Policy: req.Policy, TargetHost: targetHost, SegmentID: segmentID, Now: now,
			})
			switch decision.Decision {
			case policy.DecisionDeny:
				return g.finishGate(ctx, req, gateDenyResult(res, "policy_denied", g.redactGateText(decision.Reason), false, "adjust engagement policy or tool choice"))
			case policy.DecisionStepUp:
				requireApproval = true
			case policy.DecisionAutoAllow:
			default:
				return g.finishGate(ctx, req, gateDenyResult(res, "policy_denied", "unknown policy decision", false, "fix engagement policy"))
			}
		} else if meta.Pack == "research" {
			return g.finishGate(ctx, req, gateDenyResult(res, "policy_denied", fmt.Sprintf("unknown research action %q", meta.ActionKey), false, "use a canonical research action"))
		}
	}
	// EvaluateV2 campaign/step-up enforcement. Keep the documented
	// AutoWebResearch exception for medium-risk web_research tools in the CVE
	// research pack so existing risk_based auto-web behavior is preserved while
	// explicit deny/step-up rules still win.
	if legacy.Kind != policy.DecisionDeny {
		// Only run EvaluateV2 for the non-research path (research action classes
		// already evaluated above with canonical risk metadata).
		if _, known := policy.ResearchActionMetaFor(meta.ActionKey); !known {
			risk := meta.Risk
			if meta.Class == policy.ClassWebResearch && meta.Pack == policy.PackCVEResearch && req.Policy.AutoWebResearch {
				switch strings.ToLower(strings.TrimSpace(risk)) {
				case "medium", "low":
					risk = "low"
				}
			}
			v2 := policy.EvaluateV2(policy.ActionContext{
				Tool: spec.Name, ActionClass: actionClass, Risk: risk, Engagement: req.Engagement,
				Policy: req.Policy, TargetHost: targetHost, SegmentID: segmentID, Now: now,
			})
			switch v2.Decision {
			case policy.DecisionDeny:
				return g.finishGate(ctx, req, gateDenyResult(res, "policy_denied", g.redactGateText(v2.Reason), false, "adjust engagement policy or tool choice"))
			case policy.DecisionStepUp:
				requireApproval = true
			case policy.DecisionAutoAllow:
			default:
				return g.finishGate(ctx, req, gateDenyResult(res, "policy_denied", "unknown policy decision", false, "fix engagement policy"))
			}
		}
	}

	if requireApproval && !req.ForceEffectChecks {
		// An H3 additional-research tool paused for operator approval has
		// performed no side effect yet; release the worker's pending action
		// reservation so the approved resume reserves that single action once
		// instead of charging twice across pending+resume.
		if g != nil && req.ActionsReserved && g.Store != nil {
			if _, _, _, _, _, ok := additionalResearchToolGateMeta(req.Spec.Name); ok {
				_ = g.Store.ReleaseCapCounter(ctx, req.Engagement.ID, req.RunID, domain.CapMetricActions, 1, g.effectiveNow())
			}
		}
		res.Allowed = true
		res.Decision = GateDecisionRequireApproval
		res.RequiresApproval = true
		res.ApprovalRequired = true
		res.Reason = "approval required"
		return g.finishGate(ctx, req, res)
	}

	// Effect checks (caps and rate limits) run before allowing execution or
	// approving resume. Pre-approval policy requests skip them because no side
	// effect is permitted yet (worker actions caps are already reserved).
	// Explicitly listed readonly_local tools have no target/network/side
	// effects and skip rate/cap checks.
	if req.Spec.GateMode != GateModeReadonlyLocal {
		if err := g.checkCaps(ctx, req, res); err != nil {
			return g.finishGate(ctx, req, gateDenyResult(res, err.code, g.redactGateText(err.reason), false, err.hint))
		}
		if err := g.checkRateLimit(ctx, req, &res); err != nil {
			return g.finishGate(ctx, req, gateDenyResult(res, err.code, g.redactGateText(err.reason), err.retryable, err.hint))
		}
	}
	res.Allowed = true
	if requireApproval {
		res.Decision = GateDecisionRequireApproval
		res.RequiresApproval = true
		res.ApprovalRequired = true
		res.Reason = "approval required"
	} else {
		res.Decision = GateDecisionAllow
		res.Reason = legacy.Reason
	}
	return g.finishGate(ctx, req, res)
}

func (g *InternalToolGate) finishGate(ctx context.Context, req InternalToolGateRequest, res GateResult) (GateResult, error) {
	if res.ScopeCheckJSON == "" && res.GateMode == GateModeReadonlyLocal {
		res.ScopeCheckJSON = encodeGateScopeCheck(true, "internal tool handled in control plane; readonly_local", GateModeReadonlyLocal, nil, "local")
	}
	if res.RateLimitSnapshotJSON == "" {
		res.RateLimitSnapshotJSON = "{}"
	}
	if g != nil && g.Audit != nil {
		audit := res
		if err := g.Audit(ctx, req, audit); err != nil {
			failed := gateDenyResult(audit, "audit_failed", g.redactGateText("gate audit failed: "+err.Error()), false, "gate audit hook failed closed")
			return failed, nil
		}
	}
	return res, nil
}

func (g *InternalToolGate) checkCaps(ctx context.Context, req InternalToolGateRequest, res GateResult) *gateError {
	tracker := g.effectiveCaps()
	if tracker == nil {
		return nil
	}
	metric := strings.TrimSpace(req.Spec.CapMetric)
	if metric == "" {
		metric = domain.CapMetricActions
	}
	if req.Spec.CapMetricCheckOnly {
		if err := tracker.IncrementAndCheck(ctx, req.Engagement.ID, req.RunID, metric, 1); err != nil {
			if errors.Is(err, policy.ErrCapExceeded) {
				var capErr *policy.CapExceededError
				if errors.As(err, &capErr) && capErr != nil {
					return &gateError{code: "cap_exceeded", reason: g.redactGateText(capErr.Error()), hint: "increase the engagement cap or wait for the operator"}
				}
				return &gateError{code: "cap_exceeded", reason: "cap exceeded", hint: "increase the engagement cap or wait for the operator"}
			}
			return &gateError{code: "cap_counter_error", reason: g.redactGateText(err.Error()), hint: "cap enforcement is unavailable"}
		}
		if tracker.Store == nil {
			return &gateError{code: "cap_counter_error", reason: "cap counter store is unavailable", hint: "cap enforcement is unavailable"}
		}
		if err := tracker.Store.ReleaseCapCounter(ctx, req.Engagement.ID, req.RunID, metric, 1, g.effectiveNow()); err != nil {
			return &gateError{code: "cap_counter_error", reason: g.redactGateText(err.Error()), hint: "cap enforcement is unavailable"}
		}
		return nil
	}
	if metric == domain.CapMetricActions && req.ActionsReserved {
		if err := tracker.Check(ctx, req.Engagement.ID, req.RunID); err != nil {
			if errors.Is(err, policy.ErrCapExceeded) {
				var capErr *policy.CapExceededError
				if errors.As(err, &capErr) && capErr != nil {
					return &gateError{code: "cap_exceeded", reason: g.redactGateText(capErr.Error()), hint: "increase the engagement cap or wait for the operator"}
				}
				return &gateError{code: "cap_exceeded", reason: "cap exceeded", hint: "increase the engagement cap or wait for the operator"}
			}
			return &gateError{code: "cap_counter_error", reason: g.redactGateText(err.Error()), hint: "cap enforcement is unavailable"}
		}
		return nil
	}
	if err := tracker.IncrementAndCheck(ctx, req.Engagement.ID, req.RunID, metric, 1); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			var capErr *policy.CapExceededError
			if errors.As(err, &capErr) && capErr != nil {
				return &gateError{code: "cap_exceeded", reason: g.redactGateText(capErr.Error()), hint: "increase the engagement cap or wait for the operator"}
			}
			return &gateError{code: "cap_exceeded", reason: "cap exceeded", hint: "increase the engagement cap or wait for the operator"}
		}
		return &gateError{code: "cap_counter_error", reason: g.redactGateText(err.Error()), hint: "cap enforcement is unavailable"}
	}
	return nil
}

type gateRateError struct {
	code      string
	reason    string
	hint      string
	retryable bool
}

func (g *InternalToolGate) hasRateLimits(req InternalToolGateRequest) bool {
	if len(req.RateRules) > 0 {
		return true
	}
	s := req.RateSettings
	if s.DefaultRequestsPerMinute > 0 || s.DefaultBurst > 0 || s.DefaultMaxConcurrent > 0 ||
		s.DefaultDNSQueriesPerMinute > 0 || s.DefaultMaxRequestsPerRunPerDomain > 0 {
		return true
	}
	return req.Policy.MaxRatePerMin > 0
}

func rateSettingsFromGateRequest(req InternalToolGateRequest) ratelimit.Settings {
	s := req.RateSettings
	out := ratelimit.Settings{
		DefaultRequestsPerMinute:          s.DefaultRequestsPerMinute,
		DefaultBurst:                      s.DefaultBurst,
		DefaultMaxConcurrent:              s.DefaultMaxConcurrent,
		DefaultDNSQueriesPerMinute:        s.DefaultDNSQueriesPerMinute,
		DefaultMaxRequestsPerRunPerDomain: s.DefaultMaxRequestsPerRunPerDomain,
	}
	if out.DefaultRequestsPerMinute <= 0 && req.Policy.MaxRatePerMin > 0 {
		out.DefaultRequestsPerMinute = req.Policy.MaxRatePerMin
	}
	if out.DefaultBurst <= 0 && out.DefaultRequestsPerMinute > 0 {
		out.DefaultBurst = out.DefaultRequestsPerMinute
	}
	if out.DefaultMaxConcurrent <= 0 {
		out.DefaultMaxConcurrent = 1
	}
	return out
}

func rateRulesFromGateRequest(rules []domain.RateLimitRule) []ratelimit.Rule {
	out := make([]ratelimit.Rule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, ratelimit.Rule{
			Pattern:                    rule.Pattern,
			RequestsPerMinute:          rule.RequestsPerMinute,
			Burst:                      rule.Burst,
			MaxConcurrent:              rule.MaxConcurrent,
			DNSQueriesPerMinute:        rule.DNSQueriesPerMinute,
			MaxRequestsPerRunPerDomain: rule.MaxRequestsPerRunPerDomain,
			Enabled:                    rule.Enabled,
		})
	}
	return out
}

func (g *InternalToolGate) effectiveLimiter(req InternalToolGateRequest) *ratelimit.Limiter {
	if g == nil {
		return nil
	}
	if g.RateLimiter != nil {
		return g.RateLimiter
	}
	settings := rateSettingsFromGateRequest(req)
	rules := rateRulesFromGateRequest(req.RateRules)
	sigBytes, _ := json.Marshal(struct {
		S ratelimit.Settings
		R []ratelimit.Rule
	}{S: settings, R: rules})
	sig := string(sigBytes)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.limiter == nil || g.limiterSig != sig {
		g.limiter = ratelimit.New(settings, rules, g.effectiveNow)
		g.limiterSig = sig
	}
	return g.limiter
}

func (g *InternalToolGate) checkRateLimit(ctx context.Context, req InternalToolGateRequest, res *GateResult) *gateRateError {
	if !g.hasRateLimits(req) {
		res.RateLimitSnapshotJSON = "{}"
		return nil
	}
	limiter := g.effectiveLimiter(req)
	if limiter == nil {
		// Fail closed when a nil gate has rate limits configured.
		res.RateLimitSnapshotJSON = `{"allowed":false,"reason":"rate_limit_error"}`
		return &gateRateError{code: "rate_limit_error", reason: "rate limiter unavailable", hint: "rate limit enforcement is unavailable", retryable: true}
	}
	host := strings.TrimSpace(res.TargetHost)
	explicitTarget := host != ""
	for _, target := range res.Targets {
		if strings.TrimSpace(target.URL) != "" || strings.TrimSpace(target.Host) != "" ||
			strings.TrimSpace(target.ScopeRef) != "" || strings.TrimSpace(target.AnalysisID) != "" {
			explicitTarget = true
		}
		if target.URL != "" {
			if u, err := url.Parse(target.URL); err == nil && u.Hostname() != "" {
				host = u.Hostname()
				break
			}
		}
		if target.Host != "" {
			host = target.Host
			break
		}
	}
	// Host rate limits apply to engagement/external network targets or when
	// explicit rate rules were configured. Targetless control-plane/cached
	// research tools (for example cached CVE intel) keep their existing
	// upstream quota behavior instead of consuming the host limiter bucket.
	if len(req.RateRules) == 0 && !explicitTarget {
		res.RateLimitSnapshotJSON = "{}"
		return nil
	}
	if host == "" {
		host = "internal"
	}
	wait := g.RateWaitLimit
	if wait <= 0 {
		wait = 25 * time.Millisecond
	}
	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	release, err := limiter.Acquire(waitCtx, host, req.RunID)
	if err != nil {
		var limitErr *ratelimit.LimitError
		switch {
		case errors.As(err, &limitErr):
			if limitErr.Reason == ratelimit.ReasonQuotaExceeded {
				res.RateLimitSnapshotJSON = `{"allowed":false,"reason":"quota_exceeded"}`
				return &gateRateError{code: "quota_exceeded", reason: "rate limit: quota_exceeded", hint: "per-run domain quota exhausted", retryable: false}
			}
			res.RateLimitSnapshotJSON = `{"allowed":false,"reason":"rate_limited","retry_after_seconds":` + fmt.Sprintf("%d", int(limitErr.RetryAfter/time.Second)) + `}`
			return &gateRateError{code: "rate_limited", reason: limitErr.Error(), hint: "retry after the rate limit refills", retryable: true}
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
			res.RateLimitSnapshotJSON = `{"allowed":false,"reason":"rate_limited"}`
			return &gateRateError{code: "rate_limited", reason: "rate limit: rate_limited", hint: "retry after the rate limit refills", retryable: true}
		default:
			res.RateLimitSnapshotJSON = `{"allowed":false,"reason":"rate_limit_error"}`
			return &gateRateError{code: "rate_limit_error", reason: "rate limit check failed", hint: "rate limit enforcement is unavailable", retryable: true}
		}
	}
	release()
	key, _, _, _ := limiter.EffectiveRule(host)
	b, _ := json.Marshal(map[string]any{"allowed": true, "bucket": key})
	res.RateLimitSnapshotJSON = string(b)
	return nil
}

func stageCredentialRefs(args json.RawMessage, toolName string) ([]string, error, string) {
	var value any
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid args JSON"), "invalid_args"
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("args must be a JSON object"), "invalid_args"
	}
	var refs []string
	var badRef error
	var rawErr error
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				lk := strings.ToLower(strings.TrimSpace(k))
				switch {
				case lk == "credential_ref" || lk == "key_credential_ref" || lk == "cert_password_credential_ref" || lk == "password_ref":
					s, ok := child.(string)
					if !ok || strings.TrimSpace(s) == "" || !validCredentialRefPattern.MatchString(strings.TrimSpace(s)) || strings.ContainsAny(s, " \t\r\n") {
						if badRef == nil {
							badRef = fmt.Errorf("credential ref field %q must be a bounded reference ID", k)
						}
						continue
					}
					refs = appendUniqueString(refs, strings.TrimSpace(s))
				case lk == "approval_id" || lk == "approval_hash" || lk == "confirmation_approval_id" || lk == "confirmation_hash":
					// Approval credentials are server-held only; a model
					// cannot supply them as arguments. The existing accepted
					// V5 crypto_sweep_execute contract keeps its explicit
					// two-key approval arguments untouched.
					if approvalArgsExemptTools[toolName] {
						continue
					}
					if rawErr == nil {
						rawErr = fmt.Errorf("approval credentials are server-held and must not be supplied as tool arguments")
					}
				case isRawSecretKey(lk):
					if rawErr == nil {
						rawErr = fmt.Errorf("raw secret argument %q is not allowed; use credential_ref", k)
					}
				default:
					walk(child)
				}
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(obj)
	if rawErr != nil {
		return nil, rawErr, "raw_secret_argument"
	}
	if badRef != nil {
		return nil, badRef, "invalid_credential_ref"
	}
	return refs, nil, ""
}

func isRawSecretKey(lk string) bool {
	switch lk {
	case "password", "passwd", "secret", "token", "api_key", "apikey", "private_key",
		"secret_key", "access_key", "seed", "seed_phrase", "mnemonic", "authorization",
		"cookie", "credentials", "bearer", "auth_token", "session_token", "client_secret":
		return true
	}
	for _, marker := range []string{"password", "passwd", "secret", "private_key", "api_key", "apikey", "access_key"} {
		if strings.Contains(lk, marker) {
			switch {
			case strings.HasSuffix(lk, "_ref"), strings.HasSuffix(lk, "_id"), strings.HasSuffix(lk, "_hash"),
				strings.HasSuffix(lk, "_name"), strings.HasSuffix(lk, "_hint"), strings.HasSuffix(lk, "_kind"),
				strings.HasSuffix(lk, "_type"), strings.HasSuffix(lk, "_status"), strings.HasSuffix(lk, "_set"),
				strings.HasSuffix(lk, "_masked"), strings.HasSuffix(lk, "_count"):
				return false
			}
			return true
		}
	}
	return false
}

func gateScopeRefBelongsToEngagement(ctx context.Context, st *store.Store, engagementID, scopeRef string) (bool, error) {
	if st == nil {
		return false, errors.New("store is not configured")
	}
	rules, err := st.ListScopeRules(ctx, engagementID)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		if rule.ID == scopeRef {
			return true, nil
		}
	}
	brief, err := st.GetCampaignBrief(ctx, scopeRef)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return brief.EngagementID == engagementID && brief.Status == domain.CampaignBriefApproved, nil
}

// --- built-in gate metadata resolution ------------------------------------

func builtinIntelToolGateMeta(name string) (TargetExtractor, GateMode, string, string, bool) {
	switch name {
	case inteltools.ToolWebFetch:
		return ExtractFieldTargets(nil, []string{"url"}), GateModeGated, "research", domain.CapMetricActions, true
	default:
		return NoTargetExtractor(), GateModeGated, "research", domain.CapMetricActions, true
	}
}

func builtinReadonlyToolGateMeta() (GateMode, string, string, string, bool) {
	return GateModeReadonlyLocal, "local", "", "", true
}

func builtinResearchToolGateMeta(name string) (TargetExtractor, GateMode, string, string, bool) {
	if extractor, mode, networkMode, capMetric, plannerSelectable, ok := additionalResearchToolGateMeta(name); ok {
		return extractor, mode, networkMode, capMetric, plannerSelectable
	}
	if name == researchtoolsToolExperimentRecord || name == researchtoolsToolHarnessWrite {
		return NoTargetExtractor(), GateModeGated, "local", domain.CapMetricActions, true
	}
	return nil, GateModeReadonlyLocal, "local", "", true
}

const (
	researchtoolsToolExperimentRecord = "research_experiment_record"
	researchtoolsToolHarnessWrite     = "research_harness_write"
)

// engineToolGates memoizes one gate runtime per Engine so rate-limiter buckets
// and other gate state survive across calls without modifying Engine.
var engineToolGates sync.Map // *Engine -> *InternalToolGate

func (e *Engine) internalToolGate() *InternalToolGate {
	if e == nil {
		return &InternalToolGate{}
	}
	if existing, ok := engineToolGates.Load(e); ok {
		if gate, ok := existing.(*InternalToolGate); ok && gate != nil {
			return gate
		}
	}
	gate := &InternalToolGate{
		Store: e.Store,
		CapsProvider: func() *policy.CapTracker {
			return e.effectiveCapTracker()
		},
		NowProvider: func() time.Time {
			return e.now()
		},
		RedactorProvider: func() *vault.Redactor {
			return e.effectiveRedactor()
		},
	}
	if e.Store != nil {
		gate.Now = func() time.Time { return e.now() }
	}
	actual, _ := engineToolGates.LoadOrStore(e, gate)
	if chosen, ok := actual.(*InternalToolGate); ok && chosen != nil {
		return chosen
	}
	return gate
}

// gateRedactText is used by protocol error classification outside the gate.
func gateRedactText(red *vault.Redactor, raw string) string {
	out := intel.RedactSecrets(raw, nil)
	if red != nil {
		out = red.RedactString(out)
	}
	return out
}

type expectedInternalApprovalHashKey struct{}

type expectedInternalApprovalHash struct {
	Hash      string
	Canonical bool
}

func withExpectedInternalApprovalHash(ctx context.Context, hash string, canonical bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, expectedInternalApprovalHashKey{}, expectedInternalApprovalHash{Hash: hash, Canonical: canonical})
}

func expectedInternalApprovalHashFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(expectedInternalApprovalHashKey{}).(expectedInternalApprovalHash)
	if !ok {
		return "", false
	}
	return v.Hash, v.Canonical
}

package policy

import (
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// ToolClass identifies how a tool interacts with the target and external
// sources. It drives risk-based auto-approval decisions.
type ToolClass string

const (
	ClassInternal      ToolClass = "internal"
	ClassPassive       ToolClass = "passive"
	ClassActive        ToolClass = "active"
	ClassWebResearch   ToolClass = "web_research"
	ClassIntel         ToolClass = "intel"
	ClassKB            ToolClass = "kb"
	ClassAPT           ToolClass = "apt"
	ClassCloud         ToolClass = "cloud"
	ClassCloudOSINT    ToolClass = "cloud_osint"
	ClassPhase3        ToolClass = "phase3"
	ClassWindowsNative ToolClass = "windows_native"
	ClassIntrusive     ToolClass = "intrusive"
	// V5 crypto impact proof classes (additive): crypto_discovery is read-only
	// low/medium; crypto_transfer is critical and always requires step-up.
	ClassCryptoDiscovery ToolClass = "crypto_discovery"
	ClassCryptoTransfer  ToolClass = "crypto_transfer"
)

// V5 crypto approval classes. crypto_transfer is dangerous and a default
// step-up class; crypto_discovery is read-only and never dangerous.
const (
	ApprovalClassCryptoDiscovery = "crypto_discovery"
	ApprovalClassCryptoTransfer  = "crypto_transfer"
)

// PackCVEResearch is the pack name for the built-in CVE/web research tool
// pack. Low-risk intel tools in this pack are auto-allowed under risk_based
// policy, and medium-risk web_research tools in this pack are auto-allowed
// when the engagement enables AutoWebResearch; strict mode still requires
// approval for every tool.
const PackCVEResearch = "cve-research"

// PackCVEKnowledgeBase is the pack name for the local CVE Knowledge Base
// tools (kb_*). They are local-only, low risk, class kb, and auto-allowed
// under risk_based policy; strict mode still requires approval.
const PackCVEKnowledgeBase = "cve-kb"

// M8 recon packs. web-mvp is shared with the core M1-M5 web manifests; M8
// canonical manifests in web-mvp carry the strict license/approval metadata
// while the legacy http_fetch/poc_runner manifests remain unchanged.
const (
	PackWebMVP   = "web-mvp"
	PackReconExt = "recon-ext"
)

// M6 tool packs. New-pack manifests carry mandatory license/approval metadata
// and use the per-action policy resolution in toolcatalog.
const (
	PackAPTInternal = "apt-internal"
	PackWebPhase2   = "web-phase2"
	PackCuratedData = "curated-data"
	PackCloud       = "cloud"
	PackPhase3      = "phase3"
	PackMobile      = "mobile"
	PackDesktop     = "desktop"
	PackV4Platform  = "v4-platform"
	PackGameIAP     = "game_iap"
	// PackCrypto is the V5 crypto impact proof pack.
	PackCrypto = "crypto"
)

type approvalClassSet map[string]bool

var validApprovalClasses = approvalClassSet{
	"recon":             true,
	"auth_check":        true,
	"credential_access": true,
	"credential_dump":   true,
	"remote_exec":       true,
	"adcs_abuse":        true,
	"kerberos_abuse":    true,
	"ad_graph":          true,
	"scan":              true,
	"web_scan":          true,
	"exploit":           true,
	"cloud_read":        true,
	"cloud_write":       true,
	"c2_listener":       true,
	"persistence":       true,
	"destructive":       true,
	"l2_poisoning":      true,
	"pivot_tunnel":      true,
	"research":          true,
	"kb":                true,
	// V4 platform approval classes (additive; see V4 addendum section 15).
	"rea_static":       true,
	"mobile_dynamic":   true,
	"frida_instrument": true,
	"mitm_capture":     true,
	"desktop_dynamic":  true,
	"iap_replay":       true,
	"live_promotion":   true,
	"evidence_purge":   true,
	// U5 research live verification step-up class (additive; defaults to
	// step-up for high-risk live_verification actions via EvaluateV2 fallback
	// and can be configured in step-up classes).
	"live_verification": true,
	// V5 crypto approval classes (additive).
	ApprovalClassCryptoDiscovery: true,
	ApprovalClassCryptoTransfer:  true,
	// M9 attack coverage approval classes (additive): collection is
	// per-invocation; exfiltration/defense_impairment/impact/initial_access are
	// dangerous and always require explicit approval.
	ApprovalClassCollection:        true,
	ApprovalClassExfiltration:      true,
	ApprovalClassDefenseImpairment: true,
	ApprovalClassImpact:            true,
	ApprovalClassInitialAccess:     true,
	// M10 platform expansion approval classes (additive).
	ApprovalClassMobileStatic:     true,
	ApprovalClassIdentityCloud:    true,
	ApprovalClassKubernetesAccess: true,
	ApprovalClassEndpointAccess:   true,
	// M11 partner/anonymized egress approval classes (additive).
	ApprovalClassPartnerOperation: true,
	ApprovalClassPartnerAction:    true,
	ApprovalClassAnonymity:        true,
}

// dangerousApprovalClasses always require explicit per-invocation approval
// and escalate effective risk to at least high.
var dangerousApprovalClasses = approvalClassSet{
	"credential_access": true,
	"credential_dump":   true,
	"remote_exec":       true,
	"adcs_abuse":        true,
	"kerberos_abuse":    true,
	"ad_graph":          true,
	"cloud_write":       true,
	"c2_listener":       true,
	"persistence":       true,
	"destructive":       true,
	"l2_poisoning":      true,
	"pivot_tunnel":      true,
	// V4 dynamic/live approval classes always require explicit approval.
	"mobile_dynamic":   true,
	"frida_instrument": true,
	"mitm_capture":     true,
	"desktop_dynamic":  true,
	"iap_replay":       true,
	"live_promotion":   true,
	"evidence_purge":   true,
	// V5 crypto transfer always requires explicit step-up approval.
	ApprovalClassCryptoTransfer: true,
	// M9 dangerous approval classes (collection is intentionally excluded:
	// per-invocation approval only when declared by the tool).
	ApprovalClassExfiltration:      true,
	ApprovalClassDefenseImpairment: true,
	ApprovalClassImpact:            true,
	ApprovalClassInitialAccess:     true,
	// M10 platform expansion approval classes (additive; mobile_dynamic is
	// already present above as a V4 dangerous class; mobile_static is medium
	// + requires_approval, not dangerous).
	ApprovalClassIdentityCloud:    true,
	ApprovalClassKubernetesAccess: true,
	ApprovalClassEndpointAccess:   true,
	// M11 dangerous classes (partner_operation stays non-dangerous).
	ApprovalClassPartnerAction: true,
	ApprovalClassAnonymity:     true,
}

// ValidApprovalClass reports whether name is one of the allowlisted manifest
// approval classes.
func ValidApprovalClass(name string) bool {
	return validApprovalClasses[name]
}

// IsDangerousApprovalClass reports whether class requires approval regardless
// of risk/mode and escalates effective risk to at least high.
func IsDangerousApprovalClass(class string) bool {
	return dangerousApprovalClasses[class]
}

// AutoApproveEligible reports whether a tool that would otherwise require owner
// approval may be auto-approved under an engagement's AutoApproveLowRisk policy.
// It fails closed: only low-risk tools with no dangerous approval class qualify.
// Dangerous approval classes, crypto transfer, and APT tooling always require
// explicit owner approval regardless of the flag. This is the single source of
// truth for the auto-approve safety gate; callers must also confirm the
// engagement has AutoApproveLowRisk enabled before acting on the result.
func AutoApproveEligible(tool ToolMeta) bool {
	if strings.ToLower(strings.TrimSpace(tool.Risk)) != "low" {
		return false
	}
	if tool.Class == ClassAPT || tool.Class == ClassCryptoTransfer {
		return false
	}
	if strings.TrimSpace(tool.ApprovalClass) == ApprovalClassCryptoTransfer {
		return false
	}
	if IsDangerousApprovalClass(strings.TrimSpace(tool.ApprovalClass)) {
		return false
	}
	return true
}

// AutoApproveHTTPFetchEligible reports whether an invocation may be auto-approved
// under an engagement's AutoApproveHTTPFetch "trusted lab" flag. Unlike
// AutoApproveEligible it does not require low risk (http_fetch is medium), but it
// is restricted to the single read-only http_fetch tool and still fails closed on
// any dangerous approval class, APT or crypto-transfer tooling. Callers must also
// confirm the engagement has AutoApproveHTTPFetch enabled before acting on it.
func AutoApproveHTTPFetchEligible(tool ToolMeta) bool {
	if strings.TrimSpace(tool.Name) != "http_fetch" {
		return false
	}
	if tool.Class == ClassAPT || tool.Class == ClassCryptoTransfer {
		return false
	}
	if strings.TrimSpace(tool.ApprovalClass) == ApprovalClassCryptoTransfer {
		return false
	}
	if IsDangerousApprovalClass(strings.TrimSpace(tool.ApprovalClass)) {
		return false
	}
	return true
}

// labAutoApproveTools is the curated set of active recon/exploit sandbox tools a
// trusted-lab engagement (AutoApproveHTTPFetch) auto-approves alongside
// http_fetch, so autonomous lab runs can actually enumerate and exploit the
// in-scope target instead of stalling every scanner call on owner approval.
// Scope stays enforced independently by the sandbox proxy (in-scope targets
// only); this lifts the per-call approval pause, nothing else. Membership is by
// exact tool name, not by risk/class, so widening it is a deliberate edit here.
// ponytail: curated allowlist, not a risk tier — add a name when the lab needs it.
// http_request is the agent's write-capable HTTP tool (arbitrary method/body),
// the sibling of read-only http_fetch; without it, exploitation steps (POST login
// bypass, IDOR writes) pause for per-call approval and autonomous lab runs stall.
var labAutoApproveTools = map[string]bool{
	"http_request": true,
	"httpx":        true,
	"katana":       true,
	"gau":          true,
	"ffuf":         true,
	"nuclei":       true,
	"sqlmap":       true,
	"nikto_scan":   true,
	"nmap_scan":    true,
}

// AutoApproveLabToolEligible reports whether a sandbox tool invocation may be
// auto-approved under an engagement's AutoApproveHTTPFetch "trusted lab" flag as
// part of the curated active recon/exploit toolset (see labAutoApproveTools).
// Like AutoApproveHTTPFetchEligible it fails closed on crypto-transfer tooling
// and any dangerous approval class; it allows the apt-class nmap_scan by name
// because the lab owner opted the whole engagement into trusted-lab auto-approve.
// Callers must still confirm the engagement enabled the trusted-lab flag.
func AutoApproveLabToolEligible(tool ToolMeta) bool {
	if !labAutoApproveTools[strings.TrimSpace(tool.Name)] {
		return false
	}
	if tool.Class == ClassCryptoTransfer {
		return false
	}
	if strings.TrimSpace(tool.ApprovalClass) == ApprovalClassCryptoTransfer {
		return false
	}
	if IsDangerousApprovalClass(strings.TrimSpace(tool.ApprovalClass)) {
		return false
	}
	return true
}

var validRisks = map[string]bool{
	"low":      true,
	"medium":   true,
	"high":     true,
	"critical": true,
}

// ToolMeta is the policy-relevant metadata of a tool invocation.
type ToolMeta struct {
	Name             string
	Risk             string
	Pack             string
	RequiresApproval bool
	Class            ToolClass
	NetworkMode      string
	ApprovalClass    string
	ActionKey        string
	ActionClasses    map[string]string
	LabProfile       string
	LabOnly          bool
	// PassiveSource names the exact passive-source token an M8 passive tool
	// requires in PassiveSourcesEnabled (the sandbox tool name such as
	// subfinder/gau/dnsx, or "osint:<provider>" for OSINT lookups). When set,
	// a missing token denies the tool in both risk_based and strict modes.
	PassiveSource string
}

// DecisionKind is the outcome of a policy evaluation. It is an alias for
// string so the V2 DecisionV2.Decision string field and the shared decision
// constants compare without type conversions while keeping legacy callers
// source-compatible.
type DecisionKind = string

const (
	DecisionAllow           DecisionKind = "allow"
	DecisionRequireApproval DecisionKind = "require_approval"
	DecisionDeny            DecisionKind = "deny"
)

// Decision is the structured result of Evaluate.
type Decision struct {
	Kind   DecisionKind
	Reason string
}

// Evaluate applies the engagement authorization window, allowlist, approval
// mode and risk policy to a tool invocation.
//
// Rules, in order:
//   - deny when the engagement is not active or now is outside its validity
//     window;
//   - deny when AllowedPacksTools is non-empty and neither the tool name nor
//     its pack is listed (denial always wins over approval requirements);
//   - deny when the approval mode is unknown;
//   - deny when the risk level is unknown (fail closed in both modes);
//   - critical risk, class apt and dangerous approval classes always require
//     approval regardless of mode;
//   - "strict" mode requires approval for every remaining tool;
//   - "risk_based" mode: high risk requires approval; medium risk requires
//     approval except medium-risk web_research tools in the cve-research pack
//     when AutoWebResearch is true; low risk behavior is unchanged (internal/kb
//     allowed, passive allowed only with PassiveSourcesEnabled, web_research
//     allowed only with AutoWebResearch, active requires approval, intel
//     allowed in cve-research pack else requires approval, unknown classes
//     denied);
//   - RequiresApproval upgrades an allow to require_approval, but never
//     overrides a denial.
func Evaluate(engagement domain.Engagement, p domain.EngagementPolicy, tool ToolMeta, now time.Time) Decision {
	if !engagement.Authorized(now) {
		return Decision{Kind: DecisionDeny, Reason: "engagement is not active or is outside its authorized validity window"}
	}
	if !listed(p.AllowedPacksTools, tool) {
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("tool %q is not in allowed packs/tools for this engagement", displayName(tool))}
	}
	mode := p.ApprovalMode
	switch mode {
	case domain.ApprovalModeStrict, domain.ApprovalModeRiskBased:
	default:
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("unknown approval mode %q", p.ApprovalMode)}
	}
	risk := strings.ToLower(strings.TrimSpace(tool.Risk))
	if !validRisks[risk] {
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("unknown risk level %q", tool.Risk)}
	}

	// M7 opt-in gates fail closed before any approval requirement.
	if err := domain.ValidateLabProfiles(p.LabProfiles); err != nil {
		return Decision{Kind: DecisionDeny, Reason: "engagement lab profile policy is invalid"}
	}
	if tool.Class == ClassCloud || tool.Class == ClassCloudOSINT || tool.Pack == PackCloud {
		if !p.CloudEnabled {
			return Decision{Kind: DecisionDeny, Reason: "cloud tools are disabled for this engagement"}
		}
	}
	if tool.Class == ClassPhase3 || tool.Class == ClassWindowsNative || tool.Pack == PackPhase3 {
		if !p.Phase3Enabled {
			return Decision{Kind: DecisionDeny, Reason: "phase3 tools are disabled for this engagement"}
		}
	}
	if tool.LabProfile != "" && !domain.ValidLabProfile(tool.LabProfile) {
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("unknown lab profile %q", tool.LabProfile)}
	}
	if tool.LabOnly && tool.LabProfile == "" {
		return Decision{Kind: DecisionDeny, Reason: "lab-only tool requires a resolved lab profile"}
	}
	if tool.LabProfile != "" && !containsString(p.LabProfiles, tool.LabProfile) {
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("lab profile %q is not enabled for this engagement", tool.LabProfile)}
	}
	if tool.ApprovalClass != "" && !ValidApprovalClass(tool.ApprovalClass) {
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("unknown approval class %q", tool.ApprovalClass)}
	}
	if risk == "critical" && strings.TrimSpace(tool.ApprovalClass) == "" {
		return Decision{Kind: DecisionDeny, Reason: "critical-risk tool requires a known approval class"}
	}

	// M8 passive-source tokens are enforced in both risk_based and strict
	// modes: a tool that declares an exact PassiveSource must have that token
	// listed (case-insensitive) in PassiveSourcesEnabled, otherwise it is
	// denied before any strict-mode step-up. Existing passive tools with an
	// empty PassiveSource keep the len(PassiveSourcesEnabled) > 0 behavior.
	if tool.PassiveSource != "" && !passiveSourceEnabled(p.PassiveSourcesEnabled, tool.PassiveSource) {
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("passive source %q is not enabled for this engagement", tool.PassiveSource)}
	}
	if tool.Class == ClassCryptoTransfer || tool.ApprovalClass == ApprovalClassCryptoTransfer {
		return Decision{Kind: DecisionRequireApproval, Reason: "crypto transfer requires explicit step-up approval"}
	}
	if risk == "critical" {
		return Decision{Kind: DecisionRequireApproval, Reason: "critical-risk tools require approval"}
	}
	if tool.Class == ClassAPT {
		return Decision{Kind: DecisionRequireApproval, Reason: "apt tools require approval"}
	}
	if IsDangerousApprovalClass(tool.ApprovalClass) {
		return Decision{Kind: DecisionRequireApproval, Reason: fmt.Sprintf("approval class %q requires approval", tool.ApprovalClass)}
	}

	var d Decision
	switch mode {
	case domain.ApprovalModeStrict:
		d = Decision{Kind: DecisionRequireApproval, Reason: "strict approval mode requires approval for every tool"}
	default:
		d = evaluateRiskBased(p, tool, risk)
	}

	if d.Kind == DecisionAllow && tool.RequiresApproval {
		return Decision{Kind: DecisionRequireApproval, Reason: "tool requires explicit approval"}
	}
	return d
}

func evaluateRiskBased(p domain.EngagementPolicy, tool ToolMeta, risk string) Decision {
	switch risk {
	case "high":
		return Decision{Kind: DecisionRequireApproval, Reason: fmt.Sprintf("%s-risk tools require approval under risk_based policy", risk)}
	case "medium":
		if tool.Class == ClassWebResearch && tool.Pack == PackCVEResearch && p.AutoWebResearch {
			return Decision{Kind: DecisionAllow, Reason: "medium-risk web_research tool allowed: auto web research is enabled"}
		}
		return Decision{Kind: DecisionRequireApproval, Reason: fmt.Sprintf("%s-risk tools require approval under risk_based policy", risk)}
	case "low":
		switch tool.Class {
		case ClassInternal, ClassKB, ClassCryptoDiscovery:
			return Decision{Kind: DecisionAllow, Reason: fmt.Sprintf("low-risk %s tool allowed under risk_based policy", tool.Class)}
		case ClassPassive:
			if len(p.PassiveSourcesEnabled) > 0 {
				return Decision{Kind: DecisionAllow, Reason: "low-risk passive tool allowed with passive sources enabled"}
			}
			return Decision{Kind: DecisionDeny, Reason: "low-risk passive tool denied: passive sources are disabled"}
		case ClassWebResearch:
			if p.AutoWebResearch {
				return Decision{Kind: DecisionAllow, Reason: "low-risk web_research tool allowed: auto web research is enabled"}
			}
			return Decision{Kind: DecisionRequireApproval, Reason: "low-risk web_research tool requires approval: auto web research is disabled"}
		case ClassActive:
			return Decision{Kind: DecisionRequireApproval, Reason: "active tools require approval under risk_based policy"}
		case ClassIntel:
			if tool.Pack == PackCVEResearch {
				return Decision{Kind: DecisionAllow, Reason: "low-risk intel tool allowed under risk_based policy: CVE research pack"}
			}
			return Decision{Kind: DecisionRequireApproval, Reason: "intel tools require approval under risk_based policy"}
		case ClassAPT:
			return Decision{Kind: DecisionRequireApproval, Reason: "apt tools require approval"}
		case ClassCloud, ClassCloudOSINT, ClassPhase3, ClassWindowsNative, ClassIntrusive,
			ClassCryptoTransfer, ClassExfiltration, ClassDefenseImpairment,
			ClassImpact, ClassInitialAccess:
			return Decision{Kind: DecisionRequireApproval, Reason: fmt.Sprintf("%s tools require approval under risk_based policy", tool.Class)}
		case ClassCollection:
			return Decision{Kind: DecisionAllow, Reason: "low-risk collection tool allowed under risk_based policy"}
		default:
			return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("tool class %q is not permitted under risk_based policy", tool.Class)}
		}
	default:
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("unknown risk level %q", tool.Risk)}
	}
}

func listed(allowed []string, tool ToolMeta) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, entry := range allowed {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if e == tool.Name {
			return true
		}
		if tool.Pack != "" && e == tool.Pack {
			return true
		}
	}
	return false
}

// passiveSourceEnabled reports whether the exact passive-source token is
// present (case-insensitive) in the engagement's PassiveSourcesEnabled list.
func passiveSourceEnabled(enabled []string, source string) bool {
	source = strings.TrimSpace(source)
	if source == "" {
		return false
	}
	for _, entry := range enabled {
		if strings.EqualFold(strings.TrimSpace(entry), source) {
			return true
		}
	}
	return false
}

func displayName(tool ToolMeta) string {
	if tool.Name != "" {
		return tool.Name
	}
	return tool.Pack
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

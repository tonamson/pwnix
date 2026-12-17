package policy

import (
	"fmt"
	"strings"
	"time"

	"rtresearch/internal/domain"
)

// ToolClass identifies how a tool interacts with the target and external
// sources. It drives risk-based auto-approval decisions.
type ToolClass string

const (
	ClassInternal    ToolClass = "internal"
	ClassPassive     ToolClass = "passive"
	ClassActive      ToolClass = "active"
	ClassWebResearch ToolClass = "web_research"
	ClassIntel       ToolClass = "intel"
	ClassKB          ToolClass = "kb"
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

// ToolMeta is the policy-relevant metadata of a tool invocation.
type ToolMeta struct {
	Name             string
	Risk             string
	Pack             string
	RequiresApproval bool
	Class            ToolClass
	NetworkMode      string
}

// DecisionKind is the outcome of a policy evaluation.
type DecisionKind string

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
//   - "strict" mode requires approval for every tool (including unknown risk);
//   - "risk_based" mode: high and medium risk require approval (except
//     medium-risk web_research tools in the cve-research pack, which are
//     allowed when AutoWebResearch is true); low risk is allowed for
//     internal/kb tools, allowed for passive tools only when
//     PassiveSourcesEnabled is non-empty, allowed for low-risk intel tools in
//     the cve-research pack (otherwise intel requires approval), allowed for
//     web_research tools only when AutoWebResearch is true (otherwise
//     approval), and requires approval for active/intel tools or unknown
//     classes; unknown risk levels are denied;
//   - an unknown/empty approval mode is denied (fail closed);
//   - RequiresApproval upgrades an allow to require_approval, but never
//     overrides a denial.
func Evaluate(engagement domain.Engagement, p domain.EngagementPolicy, tool ToolMeta, now time.Time) Decision {
	if !engagement.Authorized(now) {
		return Decision{Kind: DecisionDeny, Reason: "engagement is not active or is outside its authorized validity window"}
	}
	if !listed(p.AllowedPacksTools, tool) {
		return Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("tool %q is not in allowed packs/tools for this engagement", displayName(tool))}
	}

	var d Decision
	switch p.ApprovalMode {
	case domain.ApprovalModeStrict:
		d = Decision{Kind: DecisionRequireApproval, Reason: "strict approval mode requires approval for every tool"}
	case domain.ApprovalModeRiskBased:
		d = evaluateRiskBased(p, tool)
	default:
		d = Decision{Kind: DecisionDeny, Reason: fmt.Sprintf("unknown approval mode %q", p.ApprovalMode)}
	}

	if d.Kind == DecisionAllow && tool.RequiresApproval {
		return Decision{Kind: DecisionRequireApproval, Reason: "tool requires explicit approval"}
	}
	return d
}

func evaluateRiskBased(p domain.EngagementPolicy, tool ToolMeta) Decision {
	risk := strings.ToLower(strings.TrimSpace(tool.Risk))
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
		case ClassInternal, ClassKB:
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

func displayName(tool ToolMeta) string {
	if tool.Name != "" {
		return tool.Name
	}
	return tool.Pack
}

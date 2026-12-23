package engine

import (
	"context"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
)

// FormatRoleToolGuidance projects a role-filtered ToolMatrix into the compact,
// bounded, secret-free agent tool-choice guidance (static rules + sorted
// role-visible tool list). Operator-only entries are omitted by the agents
// formatter and never disclosed.
func FormatRoleToolGuidance(entries []ToolMatrixEntry, role string) string {
	projected := make([]agents.ToolGuidanceEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.OperatorOnly {
			continue
		}
		projected = append(projected, agents.ToolGuidanceEntry{
			Name:              entry.Name,
			Source:            entry.Source,
			Description:       entry.Description,
			Risk:              entry.Risk,
			ApprovalClass:     entry.ApprovalClass,
			RequiresApproval:  entry.RequiresApproval,
			Available:         entry.Available,
			UnavailableReason: inteltools.RedactText(entry.UnavailableReason),
			OperatorOnly:      entry.OperatorOnly,
			PlannerSelectable: entry.PlannerSelectable,
		})
	}
	return agents.BuildRoleToolGuidance(role, projected)
}

// roleToolGuidanceFor builds the per-role guidance directly from the H1
// ToolMatrix using the engagement policy and availability probe. Matrix build
// failures fall back to static role rules (safe fixed harness text) so a
// guidance failure never widens tool authority or injects raw error text.
func (e *Engine) roleToolGuidanceFor(ctx context.Context, engagementID, role string) string {
	if e == nil || e.Store == nil {
		return agents.StaticToolGuidance(role)
	}
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return agents.StaticToolGuidance(role)
	}
	pol, err := e.loadPolicy(ctx, engagementID)
	if err != nil {
		return agents.StaticToolGuidance(role)
	}
	entries, err := BuildToolMatrixContext(ctx, e.Store, eng, pol, role, e.now(), e.toolMatrixImageProbe())
	if err != nil {
		return agents.StaticToolGuidance(role)
	}
	return FormatRoleToolGuidance(entries, role)
}

// assistantToolGuidance builds the site-wide assistant guidance from the
// assistant ToolMatrix source without requiring an engagement.
func (e *Engine) assistantToolGuidance(ctx context.Context) string {
	entries, err := BuildToolMatrixContext(ctx, nil, nil, domain.EngagementPolicy{}, agents.RoleAssistant, e.now(), nil)
	if err != nil {
		return agents.StaticToolGuidance(agents.RoleAssistant)
	}
	return FormatRoleToolGuidance(entries, agents.RoleAssistant)
}

// plannerToolMatrixSummaryFor builds the bounded planner prompt-context
// summary from the full H1 ToolMatrix. FormatToolMatrixSummary includes only
// planner-selectable non-operator-only entries, so planner context never
// discloses hidden/operator-only tools and never receives tool dispatch specs.
func (e *Engine) plannerToolMatrixSummaryFor(ctx context.Context, engagementID string) string {
	if e == nil || e.Store == nil {
		return ""
	}
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return ""
	}
	pol, err := e.loadPolicy(ctx, engagementID)
	if err != nil {
		return ""
	}
	entries, err := BuildToolMatrixContext(ctx, e.Store, eng, pol, "", e.now(), e.toolMatrixImageProbe())
	if err != nil {
		return ""
	}
	return FormatToolMatrixSummary(entries)
}

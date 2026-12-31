package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/domain"

	"github.com/google/uuid"
)

// Auto-replan for exploitation depth (B+C of the orchestration fix).
//
// Two root causes kept specialist agents (exploit/exploit_dev/verifier/
// poc_verifier) idle: (1) once every worker node finished the run completed at
// recon/analyst depth with no trigger to plan the exploit->verify chain, and
// (2) the planner was handed CaseDigest:"" and a findings-free supervisor
// digest, so even a replan could not target the discovered findings.
//
// findingsCaseDigest fixes (2) for every planner call. maybeAutoReplanForDepth
// fixes (1): when all worker nodes are terminal but candidate/unverified
// findings remain, it injects one planner node (seeded via the digest) instead
// of letting the run converge, so the planner escalates each finding toward
// RCE/max impact and verifies it. The run is not "done" while a target still
// has unexploited/unverified findings and the budget is not spent.
//
// ponytail: fixed replan cap + the existing stall watchdog and maxRunNodesTotal
// cap bound the loop; no separate loop detector.
const maxDepthReplans = 3

// depthReplanTitle marks planner nodes this mechanism injects, so they can be
// counted against maxDepthReplans without a new column.
const depthReplanTitle = "Depth escalation replan"

const maxDigestFindings = 15

// pendingFindings returns the run's findings that are not yet verified or
// rejected (candidate/unverified) — the work that still needs exploit
// escalation and independent verification.
func (e *Engine) pendingFindings(ctx context.Context, runID string) ([]domain.Finding, error) {
	findings, err := e.Store.ListFindingsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("engine: list findings for depth replan: %w", err)
	}
	pending := make([]domain.Finding, 0, len(findings))
	for _, f := range findings {
		switch f.Status {
		case domain.FindingStatusCandidate, domain.FindingStatusUnverified:
			pending = append(pending, f)
		}
	}
	return pending, nil
}

// findingsCaseDigest builds a bounded planner-facing digest of the candidate/
// unverified findings on the target. Empty when there is nothing pending, so
// the initial plan (no findings yet) is unaffected.
func (e *Engine) findingsCaseDigest(ctx context.Context, runID string) string {
	pending, err := e.pendingFindings(ctx, runID)
	if err != nil || len(pending) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Candidate/unverified findings already discovered on this target. Each still needs exploit escalation (chain toward RCE / maximum impact, in scope and safe) and independent verification before the run is complete:\n")
	for i, f := range pending {
		if i >= maxDigestFindings {
			fmt.Fprintf(&b, "- (+%d more)\n", len(pending)-maxDigestFindings)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s — status: %s\n", f.Severity, truncateRunes(f.Title, 160), f.Status)
	}
	return strings.TrimSpace(b.String())
}

// maybeAutoReplanForDepth injects one planner node when the run has terminal
// worker nodes but candidate/unverified findings remain and the depth-replan
// budget is not spent. Returns true when a plan node was created (the scheduler
// loop then runs it instead of converging to a report).
func (e *Engine) maybeAutoReplanForDepth(ctx context.Context, run *domain.Run, nodes []domain.Node) (bool, error) {
	// A compiled playbook run is deterministic and auditable: the LLM planner
	// must never run for it. Depth/breadth replan injects a planner node, so it
	// is disabled for compiled playbook runs — otherwise it would let an LLM
	// expand a fixed playbook. Invariant pinned by playbook_e2e_test.go and
	// playbook_run_test.go ("planner must not run for a compiled playbook").
	for i := range nodes {
		if nodes[i].Type != domain.NodePlan {
			continue
		}
		if _, compiled, derr := decodeCompiledPlanInput(&nodes[i]); derr == nil && compiled {
			return false, nil
		}
	}

	pending, err := e.pendingFindings(ctx, run.ID)
	if err != nil {
		return false, err
	}
	// Re-plan for depth (pending candidate/unverified findings) OR for breadth (a
	// surface discovered after the current plan that no node has explored yet).
	breadth := false
	if len(pending) == 0 {
		breadth, err = e.hasUnexploredSurface(ctx, run, nodes)
		if err != nil {
			return false, err
		}
		if !breadth {
			return false, nil
		}
	}

	injected := 0
	var lastNodeTime time.Time
	for i := range nodes {
		n := nodes[i]
		if n.Type == domain.NodePlan && n.Title == depthReplanTitle {
			injected++
		}
		if n.CreatedAt.After(lastNodeTime) {
			lastNodeTime = n.CreatedAt
		}
	}
	if injected >= maxDepthReplans {
		// Budget spent: let the run converge to a report with what it has.
		_ = e.appendEvent(ctx, &run.ID, "", "depth_replan_exhausted", domain.EventActorSystem, "", map[string]any{
			"run_id":           run.ID,
			"pending_findings": len(pending),
			"max_replans":      maxDepthReplans,
		})
		return false, nil
	}

	createdAt := e.now()
	if !lastNodeTime.IsZero() && !createdAt.After(lastNodeTime) {
		createdAt = lastNodeTime.Add(time.Nanosecond)
	}
	node := domain.Node{
		ID:         uuid.NewString(),
		RunID:      run.ID,
		Type:       domain.NodePlan,
		AgentRole:  agents.RolePlanner,
		Status:     domain.NodeReady,
		Title:      depthReplanTitle,
		InputJSON:  "{}",
		OutputJSON: "{}",
		CreatedAt:  createdAt,
		UpdatedAt:  createdAt,
	}
	if err := e.Store.CreateNode(ctx, node); err != nil {
		return false, fmt.Errorf("engine: create depth replan node: %w", err)
	}
	_ = e.appendEvent(ctx, &run.ID, node.ID, "depth_replan_injected", domain.EventActorSystem, "", map[string]any{
		"run_id":             run.ID,
		"pending_findings":   len(pending),
		"unexplored_surface": breadth,
		"replan_index":       injected + 1,
	})
	return true, nil
}

// hasUnexploredSurface reports whether a surface (asset) was discovered after
// the run's current plan, so the plan never had a chance to target it. The
// bound is the newest plan node's time: once a re-plan injects a fresh plan
// node, earlier surfaces no longer count, and maxDepthReplans caps the loop.
func (e *Engine) hasUnexploredSurface(ctx context.Context, run *domain.Run, nodes []domain.Node) (bool, error) {
	assets, err := e.Store.ListAssetsByEngagement(ctx, run.EngagementID)
	if err != nil {
		return false, err
	}
	if len(assets) == 0 {
		return false, nil
	}
	var lastPlan time.Time
	for i := range nodes {
		if nodes[i].Type == domain.NodePlan && nodes[i].CreatedAt.After(lastPlan) {
			lastPlan = nodes[i].CreatedAt
		}
	}
	for i := range assets {
		if assets[i].CreatedAt.After(lastPlan) {
			return true, nil
		}
	}
	return false, nil
}

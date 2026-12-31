package engine

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
)

var pocTargetURLPattern = regexp.MustCompile(`https?://[^\s/"']+`)

func isLoopbackURL(u string) bool {
	return strings.Contains(u, "127.0.0.1") || strings.Contains(u, "localhost") || strings.Contains(u, "[::1]")
}

// trustedLabReplayTarget returns the in-scope base URL a PoC replay should hit
// (substituted for {{PWNIX_POC_TARGET}}). It prefers the reachable target named
// in the run goal, falling back to the first non-loopback URL scope rule. A
// loopback target is skipped because the sandbox cannot reach the host loopback.
func (e *Engine) trustedLabReplayTarget(ctx context.Context, run *domain.Run) string {
	if m := pocTargetURLPattern.FindString(run.Goal); m != "" && !isLoopbackURL(m) {
		return strings.TrimRight(m, "/")
	}
	rules, err := e.Store.ListScopeRules(ctx, run.EngagementID)
	if err != nil {
		return ""
	}
	for _, r := range rules {
		v := strings.TrimSpace(r.Value)
		if (strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")) && !isLoopbackURL(v) {
			return strings.TrimRight(v, "/")
		}
	}
	return ""
}

// enqueueTrustedLabPOCReplays runs only for an engagement with the trusted-lab
// auto-approve policy set. For each newly created http PoC it packages the PoC,
// requests+auto-approves an in_scope_target poc_replay approval, and enqueues
// the replay job. A passing replay then promotes the candidate finding to
// verified via verify.Service (AllowTargetVerification). It is best-effort: a
// failure for one PoC is audited and never fails the worker node. Scoped to the
// poc_replay kind only, gated on the trusted-lab flag, every decision audited.
func (e *Engine) enqueueTrustedLabPOCReplays(ctx context.Context, run *domain.Run, node *domain.Node, pocs []domain.POC) {
	if e == nil || run == nil || node == nil || len(pocs) == 0 || e.POCs == nil {
		return
	}
	// Live-target PoC auto-replay runs exploit scripts against the in-scope
	// target with no human in the loop. Restrict it to lab environments; a
	// real/production target never has exploit PoCs auto-run against it.
	if eng, egErr := e.Store.GetEngagement(ctx, run.EngagementID); egErr != nil || eng == nil || eng.Environment != domain.EnvironmentLab {
		return
	}
	pol, err := e.Store.GetEngagementPolicy(ctx, run.EngagementID)
	if err != nil || pol == nil || !pol.AutoApproveHTTPFetch {
		return
	}
	svc := e.effectiveApprovals()
	if svc == nil {
		return
	}
	target := e.trustedLabReplayTarget(ctx, run)
	if target == "" {
		return
	}
	for i := range pocs {
		p := pocs[i]
		if p.Language != domain.POCLanguageHTTP {
			// Only http PoCs replay against the live target with curl; script
			// PoCs would need an offline lab replica.
			continue
		}
		if err := e.enqueueOneTrustedLabReplay(ctx, run, node, p, target, svc); err != nil {
			_ = e.appendEvent(ctx, &run.ID, node.ID, "trusted_lab_replay_skipped", domain.EventActorSystem, "", map[string]any{
				"finding_id": p.FindingID,
				"poc_id":     p.ID,
				"reason":     truncateRunes(err.Error(), 200),
			})
		}
	}
}

func (e *Engine) enqueueOneTrustedLabReplay(ctx context.Context, run *domain.Run, node *domain.Node, p domain.POC, target string, svc *approval.Service) error {
	if _, _, _, err := e.POCs.BuildStorePackage(ctx, poc.BuildInput{
		EngagementID: run.EngagementID, RunID: run.ID, FindingID: p.FindingID, POCID: p.ID,
	}); err != nil {
		return fmt.Errorf("build package: %w", err)
	}
	req := poc.ReplayApprovalRequest{
		EngagementID: run.EngagementID, RunID: run.ID, NodeID: node.ID,
		FindingID: p.FindingID, POCID: p.ID,
		Mode: domain.POCRunModeInScopeTarget, Interpreter: "curl", TargetRef: target,
	}
	appr, err := e.POCs.RequestReplayApproval(ctx, req)
	if err != nil {
		return fmt.Errorf("request approval: %w", err)
	}
	if _, err := svc.Decide(ctx, appr.ID, domain.ApprovalApproved, "auto-approved by engagement policy: trusted-lab poc_replay (in_scope_target)"); err != nil {
		return fmt.Errorf("approve: %w", err)
	}
	payload, hash, err := e.POCs.ResolveReplayPayload(ctx, req)
	if err != nil {
		return fmt.Errorf("resolve payload: %w", err)
	}
	if _, err := e.EnqueuePOCReplay(ctx, poc.POCReplayPayload{
		EngagementID: payload.EngagementID, RunID: payload.RunID, NodeID: node.ID,
		FindingID: payload.FindingID, POCID: payload.POCID, PackageID: payload.PackageID,
		Mode: payload.Mode, Interpreter: payload.Interpreter, Args: payload.Args,
		TargetRef: payload.TargetRef, TimeoutSeconds: payload.TimeoutSeconds,
		ApprovalID: appr.ID, ApprovalHash: hash, ReplayRequestID: uuid.NewString(),
	}); err != nil {
		return fmt.Errorf("enqueue: %w", err)
	}
	return nil
}

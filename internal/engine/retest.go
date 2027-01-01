package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/poc"
)

// Retest re-runs an existing PoC for a finding against the in-scope target to
// check whether a reported issue is still exploitable ("retest" / "is it fixed
// yet?"). It reuses the same package → approval → replay machinery as the
// trusted-lab auto-replay path. http PoCs retest against the live in-scope
// target (curl); script PoCs retest offline in the lab_replica sandbox. Replay is an active
// action against the target, so it always goes through an approval: a lab
// engagement with the auto-approve policy approves and enqueues immediately; a
// real/production target leaves the approval pending for the operator and does
// NOT enqueue until they approve.
var (
	// ErrRetestNoPOC means the finding has no PoC at all to replay.
	ErrRetestNoPOC = errors.New("engine: finding has no PoC to retest")
	// ErrRetestPOCNotHTTP means the finding has PoC(s) but none is an http PoC;
	// only http PoCs retest against a live target.
	ErrRetestPOCNotHTTP = errors.New("engine: finding PoC is not an http PoC; only http PoCs retest against a live target")
	// ErrRetestNoTarget means no in-scope live target could be resolved.
	ErrRetestNoTarget = errors.New("engine: no in-scope target resolved for retest")
)

// RetestResult reports the outcome of requesting a retest.
type RetestResult struct {
	// ReplayRequestID is set only when the replay was enqueued (lab auto-approve).
	ReplayRequestID string
	// ApprovalID is the replay approval; always set on success.
	ApprovalID string
	// Pending is true when the engagement is a real/production target: the
	// approval was created but is waiting for operator decision, nothing enqueued.
	Pending bool
}

// RetestFinding requests a retest of the finding's http PoC. See the package
// var comment for behavior.
func (e *Engine) RetestFinding(ctx context.Context, findingID string) (RetestResult, error) {
	if e == nil || e.POCs == nil {
		return RetestResult{}, errors.New("engine: poc service is not configured")
	}
	fnd, err := e.Store.GetFinding(ctx, findingID)
	if err != nil {
		return RetestResult{}, err
	}
	pocs, err := e.Store.ListPOCsByFinding(ctx, findingID)
	if err != nil {
		return RetestResult{}, err
	}
	chosen := newestPOC(pocs)
	if chosen == nil {
		return RetestResult{}, ErrRetestNoPOC
	}
	run, err := e.Store.GetRun(ctx, fnd.RunID)
	if err != nil {
		return RetestResult{}, err
	}
	// http PoCs replay against the in-scope live target with curl; every other
	// (script) PoC replays offline in the lab_replica sandbox (no target, the
	// interpreter is resolved from the package language).
	req := poc.ReplayApprovalRequest{
		EngagementID: run.EngagementID, RunID: run.ID,
		FindingID: chosen.FindingID, POCID: chosen.ID,
		Retest: true,
	}
	if chosen.Language == domain.POCLanguageHTTP {
		target := e.trustedLabReplayTarget(ctx, run)
		if target == "" {
			return RetestResult{}, ErrRetestNoTarget
		}
		req.Mode, req.Interpreter, req.TargetRef = domain.POCRunModeInScopeTarget, "curl", target
	} else {
		req.Mode = domain.POCRunModeLabReplica
	}
	if _, _, _, err := e.POCs.BuildStorePackage(ctx, poc.BuildInput{
		EngagementID: run.EngagementID, RunID: run.ID, FindingID: chosen.FindingID, POCID: chosen.ID,
	}); err != nil {
		return RetestResult{}, fmt.Errorf("retest build package: %w", err)
	}
	appr, err := e.POCs.RequestReplayApproval(ctx, req)
	if err != nil {
		return RetestResult{}, fmt.Errorf("retest request approval: %w", err)
	}
	res := RetestResult{ApprovalID: appr.ID}

	// Only a lab engagement with the explicit auto-approve policy approves and
	// enqueues without a human. Anything else is a real target: leave pending.
	eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		return RetestResult{}, err
	}
	pol, _ := e.Store.GetEngagementPolicy(ctx, run.EngagementID)
	autoApprove := eng != nil && eng.Environment == domain.EnvironmentLab && pol != nil && pol.AutoApproveHTTPFetch
	if !autoApprove {
		res.Pending = true
		_ = e.appendEvent(ctx, &run.ID, "", "retest_requested", domain.EventActorSystem, "", map[string]any{
			"finding_id": chosen.FindingID, "poc_id": chosen.ID, "approval_id": appr.ID, "pending": true,
		})
		return res, nil
	}
	svc := e.effectiveApprovals()
	if svc == nil {
		return RetestResult{}, errors.New("engine: approvals service is not configured")
	}
	if _, err := svc.Decide(ctx, appr.ID, domain.ApprovalApproved, "auto-approved by engagement policy: lab retest poc_replay ("+string(req.Mode)+")"); err != nil {
		return RetestResult{}, fmt.Errorf("retest approve: %w", err)
	}
	payload, hash, err := e.POCs.ResolveReplayPayload(ctx, req)
	if err != nil {
		return RetestResult{}, fmt.Errorf("retest resolve payload: %w", err)
	}
	replayReqID := uuid.NewString()
	if _, err := e.EnqueuePOCReplay(ctx, poc.POCReplayPayload{
		EngagementID: payload.EngagementID, RunID: payload.RunID,
		FindingID: payload.FindingID, POCID: payload.POCID, PackageID: payload.PackageID,
		Mode: payload.Mode, Interpreter: payload.Interpreter, Args: payload.Args,
		TargetRef: payload.TargetRef, TimeoutSeconds: payload.TimeoutSeconds,
		ApprovalID: appr.ID, ApprovalHash: hash, ReplayRequestID: replayReqID,
		Retest: true,
	}); err != nil {
		return RetestResult{}, fmt.Errorf("retest enqueue: %w", err)
	}
	res.ReplayRequestID = replayReqID
	_ = e.appendEvent(ctx, &run.ID, "", "retest_requested", domain.EventActorSystem, "", map[string]any{
		"finding_id": chosen.FindingID, "poc_id": chosen.ID, "approval_id": appr.ID, "replay_request_id": replayReqID, "pending": false,
	})
	return res, nil
}

// newestPOC returns the most recently created PoC of any language, or nil if
// the list is empty.
func newestPOC(pocs []domain.POC) *domain.POC {
	var chosen *domain.POC
	for i := range pocs {
		if chosen == nil || pocs[i].CreatedAt.After(chosen.CreatedAt) {
			chosen = &pocs[i]
		}
	}
	return chosen
}

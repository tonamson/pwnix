package researchtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/store"
	"pwnix/internal/toolctx"
)

// ErrVerifyReplayUnavailable reports that the PoC replay service or its
// sandbox runner is not wired. No approval/cap/run state is mutated.
var ErrVerifyReplayUnavailable = errors.New("researchtools: poc replay runner is not configured")

// VerifyReplayPlan is the server-resolved, hash-pinned replay binding for
// research_verify_submit. It is computed from validated artifacts and package
// rows (never model-supplied approval identifiers).
type VerifyReplayPlan struct {
	Finding   domain.Finding
	POC       domain.POC
	PackageID string
	Request   poc.ReplayRequest
	Payload   poc.ReplayApprovalPayload
	Hash      string
}

// ResolveVerifyReplayPlan resolves one engagement-scoped finding/PoC/package
// replay binding and validates package/manifest/check/hash integrity through
// poc.Service. It performs no approval request, cap consumption, replay or
// state mutation.
func ResolveVerifyReplayPlan(ctx context.Context, svc *poc.Service, engagementID, runID, findingID, pocArtifactID string, labReplay bool) (*VerifyReplayPlan, error) {
	return resolveVerifyReplayPlan(ctx, svc, engagementID, runID, findingID, pocArtifactID, labReplay, false)
}

// ResolveVerifyReplayApprovalPlan builds the same exact approval binding for
// the engine approval bridge even if a finding has since transitioned to
// verified, so a consumed/stale approval is rejected by the bridge as consumed
// rather than failing payload resolution. Execution still uses
// ResolveVerifyReplayPlan (which rejects non-verifiable statuses).
func ResolveVerifyReplayApprovalPlan(ctx context.Context, svc *poc.Service, engagementID, runID, findingID, pocArtifactID string, labReplay bool) (*VerifyReplayPlan, error) {
	return resolveVerifyReplayPlan(ctx, svc, engagementID, runID, findingID, pocArtifactID, labReplay, true)
}

func resolveVerifyReplayPlan(ctx context.Context, svc *poc.Service, engagementID, runID, findingID, pocArtifactID string, labReplay, allowVerified bool) (*VerifyReplayPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if svc == nil || svc.Store == nil || svc.Artifacts == nil || svc.Redactor == nil || svc.Verify == nil || svc.Approvals == nil {
		return nil, ErrVerifyReplayUnavailable
	}
	engID := strings.TrimSpace(engagementID)
	findingID = strings.TrimSpace(findingID)
	runID = strings.TrimSpace(runID)
	pocArtifactID = strings.TrimSpace(pocArtifactID)
	if engID == "" || findingID == "" || pocArtifactID == "" {
		return nil, fmt.Errorf("%w: engagement_id, finding_id and poc_artifact_id are required", ErrScopeDenied)
	}
	st := svc.Store
	finding, err := st.GetFinding(ctx, findingID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: finding not found", ErrScopeDenied)
		}
		return nil, err
	}
	if finding == nil || finding.EngagementID != engID {
		return nil, fmt.Errorf("%w: finding outside engagement", ErrScopeDenied)
	}
	switch finding.Status {
	case domain.FindingStatusCandidate, domain.FindingStatusUnverified:
	case domain.FindingStatusVerified:
		if !allowVerified {
			return nil, fmt.Errorf("%w: finding status %q is not verifiable", ErrScopeDenied, finding.Status)
		}
	default:
		return nil, fmt.Errorf("%w: finding status %q is not verifiable", ErrScopeDenied, finding.Status)
	}
	if runID == "" {
		runID = strings.TrimSpace(finding.RunID)
	}
	if runID == "" {
		return nil, fmt.Errorf("%w: run_id is required", ErrScopeDenied)
	}
	if run, rerr := st.GetRun(ctx, runID); rerr != nil {
		if errors.Is(rerr, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: run not found", ErrScopeDenied)
		}
		return nil, rerr
	} else if run == nil || run.EngagementID != engID {
		return nil, fmt.Errorf("%w: run outside engagement", ErrScopeDenied)
	}
	if _, err := st.GetArtifact(ctx, pocArtifactID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: poc artifact not found", ErrScopeDenied)
		}
		return nil, err
	}
	// Resolve the PoC from either its script artifact or a stored package
	// artifact bound to the same finding. When the package artifact itself was
	// named, bind the latest/selected package row exactly.
	pocs, err := st.ListPOCsByFinding(ctx, finding.ID)
	if err != nil {
		return nil, err
	}
	var selected *domain.POC
	packageID := ""
	for i := range pocs {
		if pocs[i].ScriptArtifactID == pocArtifactID {
			p := pocs[i]
			selected = &p
			break
		}
	}
	if selected == nil {
		pkgs, perr := st.ListPOCPackagesByFinding(ctx, finding.ID)
		if perr != nil {
			return nil, perr
		}
		sort.SliceStable(pkgs, func(i, j int) bool {
			if !pkgs[i].CreatedAt.Equal(pkgs[j].CreatedAt) {
				return pkgs[i].CreatedAt.After(pkgs[j].CreatedAt)
			}
			return pkgs[i].ID > pkgs[j].ID
		})
		for _, pkg := range pkgs {
			if pkg.PackageArtifactID != pocArtifactID {
				continue
			}
			p, gerr := st.GetPOC(ctx, pkg.POCID)
			if gerr == nil && p != nil && p.FindingID == finding.ID {
				selected = p
				packageID = pkg.ID
				break
			}
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("%w: poc_artifact_id does not match a PoC for the finding", ErrScopeDenied)
	}
	mode := domain.POCRunModeInScopeTarget
	targetRef := ""
	if labReplay {
		mode = domain.POCRunModeLabReplica
	} else {
		if svc.Scope == nil {
			return nil, ErrVerifyReplayUnavailable
		}
		targetRef = resolveVerifyToolTargetRef(ctx, st, *finding)
		if targetRef == "" {
			return nil, fmt.Errorf("%w: in_scope_target replay requires an engagement-scoped target", ErrScopeDenied)
		}
	}
	payload, hash, err := svc.ResolveReplayPayload(ctx, poc.ReplayApprovalRequest{
		EngagementID: engID, RunID: runID, FindingID: finding.ID,
		POCID: selected.ID, PackageID: packageID, Mode: mode, TargetRef: targetRef,
	})
	if err != nil {
		return nil, err
	}
	if payload.PackageID == "" || payload.PackageArtifactID == "" || payload.ManifestSHA256 == "" {
		return nil, errors.New("researchtools: resolved replay package is incomplete")
	}
	req := poc.ReplayRequest{
		EngagementID: engID, RunID: runID, FindingID: finding.ID,
		POCID: selected.ID, PackageID: payload.PackageID, Mode: mode,
		Interpreter: payload.Interpreter, Args: append([]string(nil), payload.Args...),
		TargetRef: payload.TargetRef, Timeout: time.Duration(payload.TimeoutSeconds) * time.Second,
	}
	return &VerifyReplayPlan{
		Finding: *finding, POC: *selected, PackageID: payload.PackageID,
		Request: req, Payload: payload, Hash: hash,
	}, nil
}

func decodeFindingMetadata(raw string) map[string]any {
	out := map[string]any{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return out
	}
	_ = json.Unmarshal([]byte(trimmed), &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func metadataString(meta map[string]any, keys ...string) string {
	for _, key := range keys {
		if raw, ok := meta[key]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func resolveVerifyToolTargetRef(ctx context.Context, st *store.Store, finding domain.Finding) string {
	meta := decodeFindingMetadata(finding.MetadataJSON)
	if t := metadataString(meta, "target_ref", "target_url", "live_target_ref", "live_target", "target_uri", "target", "url", "endpoint", "poc_target", "affected_url"); t != "" {
		if u, err := url.Parse(t); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
			return t
		}
	}
	if st == nil {
		return ""
	}
	rules, err := st.ListScopeRules(ctx, finding.EngagementID)
	if err != nil {
		return ""
	}
	for _, rule := range rules {
		if rule.Type == domain.ScopeURL {
			val := strings.TrimSpace(rule.Value)
			if strings.HasPrefix(strings.ToLower(val), "http://") || strings.HasPrefix(strings.ToLower(val), "https://") {
				return val
			}
		}
	}
	for _, rule := range rules {
		val := strings.TrimSpace(rule.Value)
		if val == "" || rule.Type == domain.ScopeExclude || rule.Type == domain.ScopePort || rule.Type == domain.ScopeCIDR {
			continue
		}
		switch rule.Type {
		case domain.ScopeDomain, domain.ScopeWildcard, domain.ScopeIP:
			val = strings.TrimPrefix(val, "*.")
			return "https://" + val + "/"
		}
	}
	return ""
}

func approvalPayloadMatches(payload poc.ReplayApprovalPayload, expectedHash string) bool {
	hash, err := poc.ReplayApprovalHash(payload)
	return err == nil && hash == expectedHash
}

// resolveVerifySubmitApproval returns the approved, unconsumed, exact-binding
// poc_replay approval the replay will consume once. Engine-dispatched calls
// require the server-held poc_replay bridge grant; direct executor callers may
// only reuse an already-approved unconsumed exact-binding approval from the
// store (never fabricate one).
func (d *Default) resolveVerifySubmitApproval(ctx context.Context, st *store.Store, plan *VerifyReplayPlan, engID, runID, nodeID string) (string, string, error) {
	if plan == nil {
		return "", "", errors.New("researchtools: replay plan is required")
	}
	now := d.nowTime()
	if exec, ok := toolctx.EngineExecutionFrom(ctx); ok {
		grant, gok := toolctx.PocReplayApprovalFor(ctx, runID, nodeID)
		if !gok || exec.Approval == nil {
			return "", "", fmt.Errorf("researchtools: server-held poc_replay approval grant is required")
		}
		apr, err := st.GetApproval(ctx, grant.ApprovalID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "", "", fmt.Errorf("researchtools: approved poc_replay approval not found")
			}
			return "", "", err
		}
		if apr == nil || apr.ApprovalKind != domain.ApprovalKindPocReplay || apr.Status != domain.ApprovalApproved {
			return "", "", fmt.Errorf("researchtools: poc_replay approval is not approved")
		}
		if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
			return "", "", fmt.Errorf("researchtools: poc_replay approval was already consumed")
		}
		if !apr.ExpiresAt.IsZero() && !apr.ExpiresAt.After(now) {
			return "", "", fmt.Errorf("researchtools: poc_replay approval expired")
		}
		if apr.EngagementID != "" && apr.EngagementID != engID {
			return "", "", fmt.Errorf("researchtools: poc_replay approval engagement mismatch")
		}
		if apr.RunID != runID {
			return "", "", fmt.Errorf("researchtools: poc_replay approval run mismatch")
		}
		if strings.TrimSpace(nodeID) != "" && strings.TrimSpace(apr.NodeID) != strings.TrimSpace(nodeID) {
			return "", "", fmt.Errorf("researchtools: poc_replay approval node mismatch")
		}
		if apr.InvocationHash != plan.Hash || grant.ApprovalHash != plan.Hash {
			return "", "", fmt.Errorf("researchtools: poc_replay approval hash mismatch")
		}
		var stored poc.ReplayApprovalPayload
		if err := json.Unmarshal([]byte(apr.ProposedActionJSON), &stored); err != nil ||
			!approvalPayloadMatches(stored, plan.Hash) {
			return "", "", fmt.Errorf("researchtools: poc_replay approval payload mismatch")
		}
		return apr.ID, apr.InvocationHash, nil
	}
	// Direct executor path: reuse only an already-approved unconsumed exact
	// binding; never create or assume approval.
	runIDs := []string{runID}
	if fr := strings.TrimSpace(plan.Finding.RunID); fr != "" && fr != runID {
		runIDs = append(runIDs, fr)
	}
	for _, rid := range runIDs {
		approvals, err := st.ListApprovalsByRun(ctx, rid)
		if err != nil {
			return "", "", err
		}
		sort.SliceStable(approvals, func(i, j int) bool {
			if !approvals[i].RequestedAt.Equal(approvals[j].RequestedAt) {
				return approvals[i].RequestedAt.Before(approvals[j].RequestedAt)
			}
			return approvals[i].ID < approvals[j].ID
		})
		for i := range approvals {
			apr := approvals[i]
			if apr.ApprovalKind != domain.ApprovalKindPocReplay || apr.Status != domain.ApprovalApproved {
				continue
			}
			if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
				continue
			}
			if !apr.ExpiresAt.IsZero() && !apr.ExpiresAt.After(now) {
				continue
			}
			if apr.EngagementID != "" && apr.EngagementID != engID {
				continue
			}
			if apr.RunID != rid || apr.InvocationHash != plan.Hash {
				continue
			}
			var stored poc.ReplayApprovalPayload
			if err := json.Unmarshal([]byte(apr.ProposedActionJSON), &stored); err != nil ||
				!approvalPayloadMatches(stored, plan.Hash) {
				continue
			}
			return apr.ID, apr.InvocationHash, nil
		}
	}
	return "", "", fmt.Errorf("researchtools: approved poc_replay approval is required before replay")
}

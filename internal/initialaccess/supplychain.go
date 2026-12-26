package initialaccess

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// SupplyChainRequest is one assigned package-registry simulation request.
type SupplyChainRequest struct {
	EngagementID       string
	RunID              string
	NodeID             string
	TargetID           string
	RegistryServiceRef string
	PackageRef         string
	VersionRef         string
	Action             string
	ApprovalID         string
	ApprovalHash       string
}

// SupplyChainResult is the bounded outcome of a supply-chain simulation.
type SupplyChainResult struct {
	Status          string
	SHA256          string
	CleanupVerified bool
	ApprovalID      string
}

// ExecuteSupplyChain runs resolve/download/verify against the assigned
// package-registry service only. There is no publish endpoint and no contact
// with real npm/PyPI/GitHub.
func (s *Service) ExecuteSupplyChain(ctx context.Context, req SupplyChainRequest) (SupplyChainResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Approvals == nil || s.Targets == nil {
		return SupplyChainResult{}, errors.New("initialaccess: service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.RegistryServiceRef = strings.TrimSpace(req.RegistryServiceRef)
	req.PackageRef = strings.TrimSpace(req.PackageRef)
	req.VersionRef = strings.TrimSpace(req.VersionRef)
	req.Action = strings.TrimSpace(req.Action)
	for field, value := range map[string]string{
		"engagement_id": req.EngagementID, "run_id": req.RunID, "target_id": req.TargetID,
		"registry_service_ref": req.RegistryServiceRef,
	} {
		if err := validateID(field, value); err != nil {
			return SupplyChainResult{}, err
		}
	}
	if req.NodeID != "" {
		if err := validateID("node_id", req.NodeID); err != nil {
			return SupplyChainResult{}, err
		}
	}
	switch req.Action {
	case "resolve", "download", "verify":
	default:
		return SupplyChainResult{}, fmt.Errorf("initialaccess: unsupported supply-chain action %q", req.Action)
	}

	resolved, err := s.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return SupplyChainResult{}, err
	}
	if err := RequireAssignedTarget(resolved); err != nil {
		return SupplyChainResult{}, err
	}
	pkg, err := ValidatePackage(resolved.Target, req.RegistryServiceRef, req.PackageRef, req.VersionRef)
	if err != nil {
		return SupplyChainResult{}, err
	}
	_, ep, err := s.Targets.Service(ctx, resolved, req.RegistryServiceRef)
	if err != nil {
		return SupplyChainResult{}, err
	}

	payload := approvalPayload{
		ApprovalClass: "initial_access", EngagementID: req.EngagementID, TargetID: req.TargetID,
		Action: "supply_chain_simulate",
		Params: map[string]any{
			"registry_service_ref": req.RegistryServiceRef, "package_ref": req.PackageRef,
			"version_ref": req.VersionRef, "package_name": pkg.Name, "action": req.Action,
		},
	}
	hash, err := approvalHashFor(payload)
	if err != nil {
		return SupplyChainResult{}, err
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		created, err := s.requestApproval(ctx, req.EngagementID, req.RunID, req.NodeID, req.TargetID,
			"supply_chain_simulate: assigned package-registry simulation (resolve/download/verify only)", payload, hash)
		if err != nil {
			return SupplyChainResult{}, fmt.Errorf("initialaccess: create approval: %w", err)
		}
		return SupplyChainResult{}, &StepUpRequiredError{ApprovalID: created.ID, ApprovalHash: hash, Approval: created}
	}
	consumed, err := s.validateAndConsume(ctx, req.EngagementID, req.RunID, "supply_chain_simulate", approvalID, req.ApprovalHash, hash)
	if err != nil {
		return SupplyChainResult{}, err
	}
	if s.Packages == nil {
		return SupplyChainResult{}, fmt.Errorf("%w: package transport is not configured", ErrPackageRegistryUnavailable)
	}
	var pkgRes PackageResult
	switch req.Action {
	case "resolve":
		pkgRes, err = s.Packages.Resolve(ctx, ep, pkg)
	case "download":
		pkgRes, err = s.Packages.Download(ctx, ep, pkg)
	case "verify":
		pkgRes, err = s.Packages.Verify(ctx, ep, pkg)
	}
	if err != nil {
		return SupplyChainResult{}, err
	}
	result := SupplyChainResult{Status: pkgRes.Status, SHA256: pkgRes.SHA256, ApprovalID: consumed.ID}
	if req.Action == "download" || req.Action == "verify" {
		if err := s.Packages.Cleanup(ctx, ep, pkg); err != nil {
			return SupplyChainResult{}, fmt.Errorf("%w: %v", ErrCleanupFailed, err)
		}
		result.CleanupVerified = true
	}
	if err := s.appendEvent(ctx, req.EngagementID, req.RunID, req.NodeID, "initial_access_supply_chain", map[string]any{
		"target_id": req.TargetID, "registry_service_ref": req.RegistryServiceRef,
		"package_ref": req.PackageRef, "version_ref": req.VersionRef,
		"package_name": pkg.Name, "action": req.Action, "status": result.Status,
		"cleanup_verified": result.CleanupVerified, "approval_id": consumed.ID,
	}); err != nil {
		return SupplyChainResult{}, err
	}
	return result, nil
}

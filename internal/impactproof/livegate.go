package impactproof

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Live mainnet gate sentinels (errors.Is-compatible).
var (
	ErrLiveGateDenied              = errors.New("impactproof: crypto_live_gate_denied")
	ErrMainnetDisabled             = errors.New("impactproof: crypto_mainnet_disabled")
	ErrLabProofRequired            = errors.New("impactproof: crypto_lab_proof_required")
	ErrDryRunRequired              = errors.New("impactproof: crypto_dry_run_required")
	ErrIndependentVerifierRequired = errors.New("impactproof: independent_verifier_required")
)

type liveGateResult struct {
	LabProofRunID      string
	DestinationAddress string
}

func tokenClassSet(pc *proofContext) map[string]bool {
	out := map[string]bool{}
	add := func(kind AssetKind, decimals int) {
		if strings.TrimSpace(string(kind)) == "" {
			return
		}
		out[string(kind)+":"+fmt.Sprintf("%d", decimals)] = true
	}
	for _, a := range pc.doc.Intent.Assets {
		add(a.AssetKind, a.Decimals)
	}
	for _, item := range pc.doc.Items {
		add(item.AssetKind, item.Decimals)
	}
	for _, tok := range pc.doc.Snapshot.Tokens {
		add(tok.AssetKind, tok.Decimals)
	}
	return out
}

// tokenClassMatch accepts either an identical TokenScopeHash or a live asset
// class set that is a subset of the verified lab asset classes (no widening or
// new token classes).
func tokenClassMatch(labPC, livePC *proofContext) bool {
	if labPC.doc.Intent.TokenScopeHash != "" &&
		labPC.doc.Intent.TokenScopeHash == livePC.doc.Intent.TokenScopeHash {
		return true
	}
	labClasses := tokenClassSet(labPC)
	liveClasses := tokenClassSet(livePC)
	if len(labClasses) == 0 || len(liveClasses) == 0 {
		return false
	}
	for class := range liveClasses {
		if !labClasses[class] {
			return false
		}
	}
	return true
}

func (s *Service) resolveVerifiedLabProof(ctx context.Context, pc *proofContext) (*domain.CryptoProofRun, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	proof := pc.proof
	var candidates []*domain.CryptoProofRun
	if strings.TrimSpace(proof.LabProofRunID) != "" {
		p, gerr := st.GetCryptoProofRun(ctx, proof.LabProofRunID)
		if gerr != nil {
			if errors.Is(gerr, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: %w: referenced lab proof run not found", ErrLiveGateDenied, ErrLabProofRequired)
			}
			return nil, gerr
		}
		candidates = append(candidates, p)
	} else {
		runs, lerr := st.ListCryptoProofRuns(ctx, proof.EngagementID)
		if lerr != nil {
			return nil, lerr
		}
		for i := range runs {
			cand := runs[i]
			if cand.ID == proof.ID {
				continue
			}
			if cand.Chain != proof.Chain || cand.Status != domain.ProofVerified {
				continue
			}
			if cand.Network != domain.NetworkLabLocal && cand.Network != domain.NetworkTestnet {
				continue
			}
			candidates = append(candidates, &cand)
		}
	}
	liveFinding, liveCap, err := s.loadProofFinding(ctx, proof)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrLiveGateDenied, err, err)
	}
	lastReason := ""
	for _, cand := range candidates {
		if cand.EngagementID != proof.EngagementID || cand.Chain != proof.Chain ||
			(cand.Network != domain.NetworkLabLocal && cand.Network != domain.NetworkTestnet) ||
			cand.Status != domain.ProofVerified {
			lastReason = "lab proof is not a verified lab/testnet proof on the same chain"
			continue
		}
		switch cand.VerifierStatus {
		case VerificationModeIndependentRPC:
		case VerificationModeSharedNode:
			if cand.Network != domain.NetworkLabLocal {
				lastReason = "shared_node verification is only permitted for lab_local"
				continue
			}
		default:
			lastReason = "lab proof verifier mode is missing or decode_only"
			continue
		}
		labFinding, labCap, ferr := s.loadProofFinding(ctx, cand)
		if ferr != nil {
			lastReason = "lab proof finding/evidence linkage is invalid"
			continue
		}
		if labFinding.KeyFingerprint != liveFinding.KeyFingerprint ||
			labFinding.RawSHA256 != liveFinding.RawSHA256 ||
			labCap.PlaintextSHA256 != liveCap.PlaintextSHA256 {
			lastReason = "lab proof key fingerprint/evidence does not match live proof key"
			continue
		}
		if !addressEqual(Chain(proof.Chain), labFinding.Address, liveFinding.Address) {
			lastReason = "lab proof address does not match live proof address"
			continue
		}
		if strings.TrimSpace(cand.WalletAddress) != "" &&
			!addressEqual(Chain(proof.Chain), cand.WalletAddress, labFinding.Address) {
			lastReason = "lab proof wallet address does not match lab finding"
			continue
		}
		labPC, lerr := s.loadProofContext(ctx, cand.ID)
		if lerr != nil {
			lastReason = "lab proof plan/intent hashes are inconsistent"
			continue
		}
		if !tokenClassMatch(labPC, pc) {
			lastReason = "lab proof token class does not cover live tokens (widening rejected)"
			continue
		}
		return cand, nil
	}
	if lastReason != "" {
		return nil, fmt.Errorf("%w: %w: %s", ErrLiveGateDenied, ErrLabProofRequired, lastReason)
	}
	return nil, fmt.Errorf("%w: %w: a verified lab/testnet proof for the same chain, key and token class is required", ErrLiveGateDenied, ErrLabProofRequired)
}

func (s *Service) validateLiveVerifier(ctx context.Context, pc *proofContext) error {
	if s == nil || s.Executor == nil {
		return fmt.Errorf("%w: %w: adapter/verifier is not configured", ErrLiveGateDenied, ErrIndependentVerifierRequired)
	}
	adapter := s.Executor.Adapters[Chain(pc.proof.Chain)]
	if adapter == nil {
		return fmt.Errorf("%w: %w: chain adapter is not configured", ErrLiveGateDenied, ErrIndependentVerifierRequired)
	}
	tv, ok := adapter.(TransactionVerifier)
	if !ok {
		return fmt.Errorf("%w: %w: adapter does not implement an independent transaction verifier", ErrLiveGateDenied, ErrIndependentVerifierRequired)
	}
	ctxAdapter := WithAdapterContext(ctx, AdapterContext{
		EngagementID: pc.proof.EngagementID, Chain: Chain(pc.proof.Chain), Network: Network(pc.proof.Network),
	})
	mode := tv.VerifierMode(ctxAdapter, Network(pc.proof.Network))
	if mode != VerificationModeIndependentRPC {
		return fmt.Errorf("%w: %w: independent_verifier_required (mode=%s)", ErrLiveGateDenied, ErrIndependentVerifierRequired, sanitizeReason(mode))
	}
	if strings.TrimSpace(pc.proof.VerifierStatus) != "" && pc.proof.VerifierStatus != VerificationModeIndependentRPC {
		return fmt.Errorf("%w: %w: proof verifier_status %q is not independent_rpc", ErrLiveGateDenied, ErrIndependentVerifierRequired, sanitizeReason(pc.proof.VerifierStatus))
	}
	transfers, err := s.Store.ListCryptoTransfersByProofRun(ctx, pc.proof.ID)
	if err != nil {
		return err
	}
	for _, t := range transfers {
		evs, lerr := s.Store.ListCryptoTxEvidence(ctx, t.ID)
		if lerr != nil {
			return lerr
		}
		for _, ev := range evs {
			if ev.VerificationMode != domain.VerifyIndependentRPC {
				return fmt.Errorf("%w: %w: live tx evidence verification_mode %q is not independent_rpc", ErrLiveGateDenied, ErrIndependentVerifierRequired, ev.VerificationMode)
			}
		}
	}
	return nil
}

func validateRPCReference(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return errors.New("empty rpc reference")
	}
	if err := validateRPCRef("rpc_reference", ref); err != nil {
		return err
	}
	lower := strings.ToLower(ref)
	if strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		return errors.New("rpc reference must be a vault reference, not a URL")
	}
	return nil
}

func (s *Service) validateLiveRPCEndpoints(ctx context.Context, pc *proofContext) error {
	if err := validateRPCReference(pc.doc.Snapshot.RPCRef); err != nil {
		return fmt.Errorf("%w: %w: mainnet plan snapshot rpc_ref must be a non-empty vault reference", ErrLiveGateDenied, ErrVerifierRequired)
	}
	endpoints, err := s.Store.ListCryptoRPCEndpoints(ctx, pc.proof.EngagementID)
	if err != nil {
		return err
	}
	execRef, verifierRef := "", ""
	for _, ep := range endpoints {
		if ep.Chain != pc.proof.Chain || ep.Network != domain.NetworkMainnet || !ep.Enabled {
			continue
		}
		switch ep.Kind {
		case domain.RPCEndpointExecution:
			execRef = strings.TrimSpace(ep.URLRef)
		case domain.RPCEndpointVerifier:
			verifierRef = strings.TrimSpace(ep.URLRef)
		default:
			continue
		}
	}
	if execRef == "" {
		return fmt.Errorf("%w: operator-configured mainnet execution RPC reference is required", ErrLiveGateDenied)
	}
	if err := validateRPCReference(execRef); err != nil {
		return fmt.Errorf("%w: mainnet execution RPC reference is invalid (no public/blank RPC refs)", ErrLiveGateDenied)
	}
	if verifierRef == "" {
		return fmt.Errorf("%w: %w: operator-configured distinct mainnet verifier RPC reference is required", ErrLiveGateDenied, ErrVerifierRequired)
	}
	if err := validateRPCReference(verifierRef); err != nil {
		return fmt.Errorf("%w: %w: mainnet verifier RPC reference is invalid", ErrLiveGateDenied, ErrVerifierRequired)
	}
	if strings.EqualFold(execRef, verifierRef) {
		return fmt.Errorf("%w: %w: execution and verifier RPC references must be distinct", ErrLiveGateDenied, ErrIndependentVerifierRequired)
	}
	return nil
}

func (s *Service) validateLivePreview(ctx context.Context, pc *proofContext) error {
	transfers, err := s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
	if err != nil {
		return err
	}
	tr := findDryRunTransfer(transfers, pc.plan.ID)
	if tr == nil {
		return fmt.Errorf("%w: %w: a successful sign-only dry-run preview for the plan is required before live mainnet finalization", ErrLiveGateDenied, ErrDryRunRequired)
	}
	item, ok := planItemForAsset(pc.doc.Items, AssetKind(tr.AssetKind), tr.AssetID)
	if !ok || !item.Transferable {
		return fmt.Errorf("%w: %w: preview transfer is not a transferable plan item", ErrLiveGateDenied, ErrDryRunRequired)
	}
	if err := transferMatchesItem(pc.plan, item, *tr); err != nil {
		return fmt.Errorf("%w: %w: %v", ErrLiveGateDenied, ErrDryRunRequired, err)
	}
	if s.Executor == nil || s.Executor.Evidence == nil {
		return fmt.Errorf("%w: %w: evidence service is required to validate preview", ErrLiveGateDenied, ErrDryRunRequired)
	}
	adapter := s.Executor.Adapters[Chain(pc.plan.Chain)]
	if adapter == nil {
		return fmt.Errorf("%w: %w: chain adapter is not configured", ErrLiveGateDenied, ErrDryRunRequired)
	}
	signed, err := s.Executor.reconstructSignedTransaction(ctx, pc.plan, pc.doc, adapter, *tr)
	if err != nil {
		return fmt.Errorf("%w: %w: preview signed payload is invalid: %v", ErrLiveGateDenied, ErrDryRunRequired, err)
	}
	if signed.IntentHash != pc.plan.IntentHash || sha256RefBytes(signed.Raw) != tr.SignedTxSHA256 {
		return fmt.Errorf("%w: %w: preview signed payload does not match approved intent", ErrLiveGateDenied, ErrDryRunRequired)
	}
	if err := s.RequireEvidenceExemption(ctx, tr.EvidenceID, domain.EvidenceScopeVerifier); err != nil {
		return fmt.Errorf("%w: %w: preview evidence exemption check failed", ErrLiveGateDenied, err)
	}
	return nil
}

func (s *Service) checkLiveGateInternal(ctx context.Context, pc *proofContext, requirePreview bool) (liveGateResult, error) {
	var zero liveGateResult
	if pc.proof.Network != domain.NetworkMainnet {
		return zero, nil
	}
	now := s.nowUTC()
	if err := s.validatePreconditions(ctx, pc, now); err != nil {
		if errors.Is(err, ErrMainnetDisabled) {
			return zero, fmt.Errorf("%w: %w", ErrLiveGateDenied, err)
		}
		return zero, err
	}
	if pc.cfg == nil || !pc.cfg.MainnetEnabled {
		return zero, fmt.Errorf("%w: %w: mainnet is disabled by default", ErrLiveGateDenied, ErrMainnetDisabled)
	}
	if err := policy.CheckCryptoMainnetCaps(pc.caps, string(pc.proof.Chain)); err != nil {
		if errors.Is(err, policy.ErrCryptoMainnetDisabled) {
			return zero, fmt.Errorf("%w: %w: %v", ErrLiveGateDenied, ErrMainnetDisabled, err)
		}
		return zero, fmt.Errorf("%w: %v", ErrLiveGateDenied, err)
	}
	// Destination/scope/from/finding/caps were rechecked in validatePreconditions.
	labProof, err := s.resolveVerifiedLabProof(ctx, pc)
	if err != nil {
		return zero, err
	}
	if err := s.validateLiveVerifier(ctx, pc); err != nil {
		return zero, err
	}
	if err := s.validateLiveRPCEndpoints(ctx, pc); err != nil {
		return zero, err
	}
	if requirePreview {
		if err := s.validateLivePreview(ctx, pc); err != nil {
			return zero, err
		}
	}
	return liveGateResult{
		LabProofRunID:      labProof.ID,
		DestinationAddress: pc.doc.Intent.ToAddress,
	}, nil
}

// CheckLiveGate validates every live mainnet precondition: explicit mainnet
// enablement with positive operator caps, registered destination matching the
// intent, verified lab/testnet proof for the same chain/key/token class,
// independent verifier mode, distinct non-blank vault RPC references, dry-run
// preview, authorized engagement/scope and caps. It never consumes approvals
// or auto-promotes a lab proof.
func (s *Service) CheckLiveGate(ctx context.Context, proofID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireStore(); err != nil {
		return err
	}
	pc, err := s.loadProofContext(ctx, proofID)
	if err != nil {
		return err
	}
	if pc.proof.Network != domain.NetworkMainnet {
		return nil
	}
	res, err := s.checkLiveGateInternal(ctx, pc, true)
	if err != nil {
		return err
	}
	if res.LabProofRunID != "" && (pc.proof.LabProofRunID != res.LabProofRunID ||
		(pc.proof.DestinationAddress == "" && res.DestinationAddress != "")) {
		proof, gerr := s.Store.GetCryptoProofRun(ctx, pc.proof.ID)
		if gerr != nil {
			return gerr
		}
		proof.LabProofRunID = res.LabProofRunID
		if proof.DestinationAddress == "" {
			proof.DestinationAddress = res.DestinationAddress
		}
		proof.UpdatedAt = s.nowUTC()
		if uerr := mapStoreConflict(s.Store.UpdateCryptoProofRun(ctx, *proof)); uerr != nil {
			return uerr
		}
	}
	return nil
}

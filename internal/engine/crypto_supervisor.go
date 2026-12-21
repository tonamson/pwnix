package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
)

// V5 Supervisor crypto orchestration tools. They persist a proposed proof
// request or return a safe summary only. Approval/execution/destination/
// settings/waiver remain operator-authenticated API actions and are not
// implemented here.

type cryptoProofProposalSummary struct {
	ProofID      string `json:"proof_id"`
	EngagementID string `json:"engagement_id"`
	Status       string `json:"status"`
	Kind         string `json:"kind"`
	Chain        string `json:"chain"`
	Network      string `json:"network"`
	Proposed     bool   `json:"proposed"`
	Execution    bool   `json:"execution"`
	DryRun       bool   `json:"dry_run"`
}

type cryptoProofStatusSummary struct {
	ProofID          string `json:"proof_id"`
	EngagementID     string `json:"engagement_id"`
	Status           string `json:"status"`
	Kind             string `json:"kind"`
	Chain            string `json:"chain"`
	Network          string `json:"network"`
	IntentHash       string `json:"intent_hash"`
	PlanHash         string `json:"plan_hash"`
	VerifierStatus   string `json:"verifier_status"`
	SkipReason       string `json:"skip_reason"`
	TransferCount    int    `json:"transfer_count"`
	BroadcastCount   int    `json:"broadcast_count"`
	ConfirmedCount   int    `json:"confirmed_count"`
	FindingCount     int    `json:"finding_count"`
	EvidenceRefCount int    `json:"evidence_ref_count"`
}

func (t *supervisorTools) RequestCryptoProof(ctx context.Context, args agents.CryptoProofRequestArgs) (string, error) {
	if t == nil || t.engine == nil || t.engine.Store == nil {
		return "", errors.New("engine: store is not configured")
	}
	eng, err := t.authorizeEngagement(ctx, agents.ToolRequestCryptoProof, args.EngagementID)
	if err != nil {
		return "", err
	}
	kind := domain.ProofKind(strings.ToLower(strings.TrimSpace(args.Kind)))
	if kind == "" {
		kind = domain.ProofKeyDiscovery
	}
	if !kind.Valid() {
		return "", errors.New("engine: request_crypto_proof: kind is invalid")
	}
	chain := domain.Chain(strings.ToLower(strings.TrimSpace(args.Chain)))
	if !chain.Valid() {
		return "", errors.New("engine: request_crypto_proof: chain is invalid")
	}
	network := domain.Network(strings.ToLower(strings.TrimSpace(args.Network)))
	if network == "" {
		network = domain.NetworkLabLocal
	}
	if network == domain.NetworkMainnet {
		return "", t.deny(ctx, nil, agents.ToolRequestCryptoProof, "mainnet requires operator API confirmation")
	}
	if network != domain.NetworkLabLocal && network != domain.NetworkTestnet {
		return "", errors.New("engine: request_crypto_proof: network is invalid")
	}
	sourceKind := domain.KeySourceKind(strings.ToLower(strings.TrimSpace(args.SourceKind)))
	if !sourceKind.Valid() {
		return "", errors.New("engine: request_crypto_proof: source_kind is invalid")
	}
	sourceRef := strings.TrimSpace(args.SourceRef)
	if len(sourceRef) > 512 || !utf8.ValidString(sourceRef) {
		return "", errors.New("engine: request_crypto_proof: source_ref is invalid")
	}
	for _, r := range sourceRef {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("engine: request_crypto_proof: source_ref is invalid")
		}
	}
	keyFindingID := strings.TrimSpace(args.KeyFindingID)
	walletAddress := ""
	if keyFindingID != "" {
		finding, ferr := t.engine.Store.GetCryptoWalletFinding(ctx, keyFindingID)
		if ferr != nil {
			if errors.Is(ferr, store.ErrNotFound) {
				return "", fmt.Errorf("engine: request_crypto_proof: key_finding_id not found")
			}
			return "", ferr
		}
		if finding.EngagementID != eng.ID {
			return "", t.deny(ctx, nil, agents.ToolRequestCryptoProof, "key_finding_id does not belong to this engagement")
		}
		walletAddress = finding.Address
	}
	destinationID := strings.TrimSpace(args.DestinationID)
	destinationAddress := ""
	if destinationID != "" {
		dest, derr := t.engine.Store.GetCryptoDestination(ctx, destinationID)
		if derr != nil {
			if errors.Is(derr, store.ErrNotFound) {
				return "", fmt.Errorf("engine: request_crypto_proof: destination_id not found")
			}
			return "", derr
		}
		if dest.EngagementID != eng.ID || !dest.RevokedAt.IsZero() {
			return "", t.deny(ctx, nil, agents.ToolRequestCryptoProof, "destination_id is not an active destination for this engagement")
		}
		if dest.Chain != chain {
			return "", t.deny(ctx, nil, agents.ToolRequestCryptoProof, "destination chain does not match proof chain")
		}
		destinationAddress = dest.Address
	}
	now := t.engine.now()
	resultJSON := `{"proposed_by":"supervisor","execution":false}`
	if args.DryRun {
		resultJSON = `{"proposed_by":"supervisor","execution":false,"dry_run":true}`
	}
	proof := domain.CryptoProofRun{
		ID: "proof_" + uuid.NewString(), EngagementID: eng.ID,
		Kind: kind, Status: domain.ProofRequested, Chain: chain, Network: network,
		SourceKind: sourceKind, SourceRef: sourceRef, KeyFindingID: keyFindingID,
		WalletAddress: walletAddress, DestinationID: destinationID,
		DestinationAddress: destinationAddress,
		CapabilityJSON:     "{}", CapsJSON: "{}", ResultJSON: resultJSON,
		EvidenceRefsJSON: "[]", CreatedBy: "supervisor",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := proof.Validate(); err != nil {
		return "", fmt.Errorf("engine: request_crypto_proof: invalid proposal")
	}
	if err := t.engine.Store.CreateCryptoProofRun(ctx, proof); err != nil {
		return "", fmt.Errorf("engine: request_crypto_proof: persist proposal: %w", err)
	}
	if err := t.engine.appendEvent(ctx, nil, "", "crypto_proof_requested", domain.EventActorSupervisor, t.threadID, map[string]any{
		"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
		"chain": string(proof.Chain), "network": string(proof.Network),
		"kind": string(proof.Kind), "source_kind": string(proof.SourceKind),
		"proposed": true, "execution": false, "dry_run": args.DryRun,
	}); err != nil {
		return "", err
	}
	out, err := json.Marshal(cryptoProofProposalSummary{
		ProofID: proof.ID, EngagementID: proof.EngagementID, Status: string(proof.Status),
		Kind: string(proof.Kind), Chain: string(proof.Chain), Network: string(proof.Network),
		Proposed: true, Execution: false, DryRun: args.DryRun,
	})
	if err != nil {
		return "", fmt.Errorf("engine: request_crypto_proof: encode summary: %w", err)
	}
	return string(out), nil
}

func (t *supervisorTools) CryptoProofStatus(ctx context.Context, engagementID, proofID string) (string, error) {
	if t == nil || t.engine == nil || t.engine.Store == nil {
		return "", errors.New("engine: store is not configured")
	}
	if _, err := t.authorizeEngagement(ctx, agents.ToolCryptoProofStatus, engagementID); err != nil {
		return "", err
	}
	proofID = strings.TrimSpace(proofID)
	if proofID == "" {
		return "", errors.New("engine: crypto_proof_status: proof_id is required")
	}
	proof, err := t.engine.Store.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", errors.New("engine: crypto_proof_status: proof not found")
		}
		return "", err
	}
	if proof.EngagementID != strings.TrimSpace(engagementID) {
		return "", t.deny(ctx, nil, agents.ToolCryptoProofStatus, "proof does not belong to this engagement")
	}
	transfers, err := t.engine.Store.ListCryptoTransfersByProofRun(ctx, proof.ID)
	if err != nil {
		return "", err
	}
	broadcast, confirmed := 0, 0
	for _, tr := range transfers {
		switch tr.Status {
		case domain.TransferBroadcast:
			broadcast++
		case domain.TransferConfirmed:
			confirmed++
		}
	}
	findings, err := t.engine.Store.ListCryptoWalletFindings(ctx, proof.EngagementID)
	if err != nil {
		return "", err
	}
	findingCount := 0
	for _, f := range findings {
		if f.ProofRunID == proof.ID || (proof.KeyFindingID != "" && f.ID == proof.KeyFindingID) {
			findingCount++
		}
	}
	evidenceRefs := parseProofEvidenceRefs(proof.EvidenceRefsJSON)
	skipReason := ""
	if strings.TrimSpace(proof.SkipReason) != "" {
		skipReason = t.engine.cryptoRedactText(proof.SkipReason)
	}
	verifierStatus := ""
	if strings.TrimSpace(proof.VerifierStatus) != "" {
		verifierStatus = impactproof.SafeMetricLabel(proof.VerifierStatus)
	}
	out, err := json.Marshal(cryptoProofStatusSummary{
		ProofID: proof.ID, EngagementID: proof.EngagementID,
		Status: string(proof.Status), Kind: string(proof.Kind),
		Chain: string(proof.Chain), Network: string(proof.Network),
		IntentHash: proof.IntentHash, PlanHash: proof.PlanHash,
		VerifierStatus: verifierStatus, SkipReason: skipReason,
		TransferCount: len(transfers), BroadcastCount: broadcast, ConfirmedCount: confirmed,
		FindingCount: findingCount, EvidenceRefCount: len(evidenceRefs),
	})
	if err != nil {
		return "", fmt.Errorf("engine: crypto_proof_status: encode summary: %w", err)
	}
	return string(out), nil
}

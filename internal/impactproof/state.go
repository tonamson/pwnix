package impactproof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// planDocument is the canonical JSON document persisted in
// crypto_sweep_plans.plan_json. It binds the canonical intent, ordered items,
// dry-run marker and the source snapshot used for before balances so signing
// and verification can recompute hashes and reject tampering.
type planDocument struct {
	Intent   TransferIntent `json:"intent"`
	Items    []PlanItem     `json:"items"`
	DryRun   bool           `json:"dry_run"`
	Snapshot WalletSnapshot `json:"snapshot"`
}

func (e *Executor) nowUTC() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Executor) persistPlan(ctx context.Context, req PlanRequest, proof *domain.CryptoProofRun, plan SweepPlan, intent TransferIntent, tokenScopeHash string, now time.Time) error {
	doc := planDocument{
		Intent:   intent,
		Items:    append([]PlanItem(nil), plan.Items...),
		DryRun:   req.DryRun,
		Snapshot: req.Snapshot,
	}
	planJSON, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("impactproof: encode plan document: %w", err)
	}
	tokenScopeObj := map[string]any{
		"token_scope_hash": tokenScopeHash,
		"allowlist":        append([]string(nil), req.TokenAllowlist...),
		"tokens":           snapshotTokenKeys(req.Snapshot),
		"skipped":          req.Snapshot.Skipped,
		"rpc_ref":          req.Snapshot.RPCRef,
		"block_height":     req.Snapshot.BlockHeight,
	}
	tokenScopeJSON, err := json.Marshal(tokenScopeObj)
	if err != nil {
		return fmt.Errorf("impactproof: encode token scope: %w", err)
	}
	discovered := req.Snapshot.Tokens
	if discovered == nil {
		discovered = []TokenBalance{}
	}
	discoveredTokensJSON, err := json.Marshal(discovered)
	if err != nil {
		return fmt.Errorf("impactproof: encode discovered tokens: %w", err)
	}
	feePolicyJSON, err := json.Marshal(plan.FeePolicy)
	if err != nil {
		return fmt.Errorf("impactproof: encode fee policy: %w", err)
	}
	gasPolicyObj := map[string]any{
		"chain":                 string(plan.Chain),
		"network":               string(plan.Network),
		"native_reserve_atomic": intent.NativeReserveAtomic,
		"max_transfers":         DefaultMaxTransfersPerPlan,
		"dry_run":               req.DryRun,
	}
	gasPolicyJSON, err := json.Marshal(gasPolicyObj)
	if err != nil {
		return fmt.Errorf("impactproof: encode gas policy: %w", err)
	}
	status := domain.SweepDraft
	if req.DryRun {
		status = domain.SweepPreviewed
	}
	domainPlan := domain.CryptoSweepPlan{
		ID:                   plan.ID,
		ProofRunID:           plan.ProofRunID,
		EngagementID:         req.EngagementID,
		Chain:                domain.Chain(plan.Chain),
		Network:              domain.Network(plan.Network),
		FromAddress:          plan.FromAddress,
		DestinationAddress:   plan.ToAddress,
		TokenScopeJSON:       string(tokenScopeJSON),
		DiscoveredTokensJSON: string(discoveredTokensJSON),
		FeePolicyJSON:        string(feePolicyJSON),
		GasPolicyJSON:        string(gasPolicyJSON),
		PlanJSON:             string(planJSON),
		IntentHash:           plan.IntentHash,
		PlanHash:             plan.PlanHash,
		Status:               status,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := e.Store.CreateCryptoSweepPlan(ctx, domainPlan); err != nil {
		return mapStoreConflict(err)
	}
	for i, item := range plan.Items {
		domainItem := domain.CryptoSweepPlanItem{
			ID:                  fmt.Sprintf("item_%03d_%s", i, uuid.NewString()),
			PlanID:              plan.ID,
			AssetKind:           domain.CryptoAssetKind(item.AssetKind),
			AssetID:             item.AssetID,
			Symbol:              item.Symbol,
			Decimals:            item.Decimals,
			AmountAtomic:        item.AmountAtomic,
			BalanceBeforeAtomic: item.BalanceBeforeAtomic,
			Transferable:        item.Transferable,
			SkipReason:          item.SkipReason,
			CreatedAt:           now,
		}
		if err := e.Store.AddCryptoSweepPlanItem(ctx, domainItem); err != nil {
			return mapStoreConflict(err)
		}
	}
	if proof != nil {
		updated := *proof
		updated.IntentHash = plan.IntentHash
		updated.PlanHash = plan.PlanHash
		switch proof.Status {
		case domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned, domain.ProofPreviewed:
			updated.Status = domain.ProofPlanned
		}
		updated.UpdatedAt = now
		if err := e.Store.UpdateCryptoProofRun(ctx, updated); err != nil {
			return mapStoreConflict(err)
		}
	}
	return nil
}

func snapshotTokenKeys(snapshot WalletSnapshot) []string {
	out := make([]string, 0, len(snapshot.Tokens))
	for _, token := range snapshot.Tokens {
		out = append(out, string(token.AssetKind)+":"+normalizeAssetIDForKey(token.AssetKind, token.AssetID))
	}
	return out
}

func planDocumentFromSweepPlan(plan SweepPlan, snapshot WalletSnapshot, intent TransferIntent) planDocument {
	return planDocument{Intent: intent, Items: append([]PlanItem(nil), plan.Items...), DryRun: plan.DryRun, Snapshot: snapshot}
}

func sweepPlanFromDomain(p domain.CryptoSweepPlan, doc planDocument) SweepPlan {
	return SweepPlan{
		ID:          p.ID,
		ProofRunID:  p.ProofRunID,
		Chain:       Chain(p.Chain),
		Network:     Network(p.Network),
		FromAddress: p.FromAddress,
		ToAddress:   p.DestinationAddress,
		Items:       append([]PlanItem(nil), doc.Items...),
		IntentHash:  p.IntentHash,
		PlanHash:    p.PlanHash,
		FeePolicy:   doc.Intent.FeePolicy,
		DryRun:      doc.DryRun,
	}
}

// loadPlanDocument loads a persisted plan, its items and canonical document
// and recomputes the intent and plan hashes fail-closed.
func (e *Executor) loadPlanDocument(ctx context.Context, planID string) (*domain.CryptoSweepPlan, planDocument, []domain.CryptoSweepPlanItem, SweepPlan, error) {
	var zeroDoc planDocument
	var zeroSweep SweepPlan
	if e == nil || e.Store == nil {
		return nil, zeroDoc, nil, zeroSweep, errors.New("impactproof: executor store is not configured")
	}
	plan, err := e.Store.GetCryptoSweepPlan(ctx, planID)
	if err != nil {
		return nil, zeroDoc, nil, zeroSweep, err
	}
	var doc planDocument
	if err := json.Unmarshal([]byte(plan.PlanJSON), &doc); err != nil {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: plan document is malformed", ErrIntentMismatch)
	}
	items, err := e.Store.ListCryptoSweepPlanItems(ctx, plan.ID)
	if err != nil {
		return nil, zeroDoc, nil, zeroSweep, err
	}
	if len(items) != len(doc.Items) {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: persisted plan items do not match plan document", ErrIntentMismatch)
	}
	for i := range items {
		dbItem := planItemFromDomain(items[i])
		if !planItemsEqual(dbItem, doc.Items[i]) {
			return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: persisted plan item %d does not match plan document", ErrIntentMismatch, i)
		}
	}
	if doc.Intent.EngagementID != plan.EngagementID || doc.Intent.ProofRunID != plan.ProofRunID ||
		doc.Intent.Chain != Chain(plan.Chain) || doc.Intent.Network != Network(plan.Network) ||
		!addressEqual(Chain(plan.Chain), doc.Intent.FromAddress, plan.FromAddress) ||
		!addressEqual(Chain(plan.Chain), doc.Intent.ToAddress, plan.DestinationAddress) {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: plan metadata does not match canonical intent", ErrIntentMismatch)
	}
	if doc.Intent.CreatedAt.IsZero() || doc.Snapshot.Validate() != nil {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: plan document snapshot/intent is invalid", ErrIntentMismatch)
	}
	intentHash, err := IntentHash(doc.Intent)
	if err != nil {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: %v", ErrIntentMismatch, err)
	}
	if intentHash != plan.IntentHash {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: intent hash does not match persisted plan", ErrIntentMismatch)
	}
	sweepPlan := sweepPlanFromDomain(*plan, doc)
	planHash, err := ComputePlanHash(sweepPlan)
	if err != nil {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: %v", ErrIntentMismatch, err)
	}
	if planHash != plan.PlanHash {
		return nil, zeroDoc, nil, zeroSweep, fmt.Errorf("%w: plan hash does not match persisted plan", ErrIntentMismatch)
	}
	return plan, doc, items, sweepPlan, nil
}

func planItemFromDomain(i domain.CryptoSweepPlanItem) PlanItem {
	return PlanItem{
		AssetKind:           AssetKind(i.AssetKind),
		AssetID:             i.AssetID,
		Symbol:              i.Symbol,
		Decimals:            i.Decimals,
		AmountAtomic:        i.AmountAtomic,
		BalanceBeforeAtomic: i.BalanceBeforeAtomic,
		Transferable:        i.Transferable,
		SkipReason:          i.SkipReason,
	}
}

func planItemsEqual(a, b PlanItem) bool {
	return a.AssetKind == b.AssetKind && a.AssetID == b.AssetID && a.Symbol == b.Symbol &&
		a.Decimals == b.Decimals && a.AmountAtomic == b.AmountAtomic &&
		a.BalanceBeforeAtomic == b.BalanceBeforeAtomic && a.Transferable == b.Transferable &&
		a.SkipReason == b.SkipReason
}

func (e *Executor) appendCryptoEvent(ctx context.Context, kind, engagementID, proofRunID string, payload map[string]any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("impactproof: encode event payload: %w", err)
	}
	actor := "crypto_executor"
	if e != nil && strings.TrimSpace(e.Actor) != "" {
		actor = e.Actor
	}
	var runPtr *string
	if strings.TrimSpace(proofRunID) != "" {
		r := proofRunID
		runPtr = &r
	}
	ev := domain.Event{
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		ActorID:     actor,
		PayloadJSON: string(data),
		RunID:       runPtr,
		Ts:          e.nowUTC(),
	}
	if _, err := e.Store.AppendEvent(ctx, ev); err != nil {
		return fmt.Errorf("impactproof: append %s event: %w", kind, err)
	}
	_ = engagementID
	return nil
}

func (e *Executor) updatePlanStatus(ctx context.Context, plan *domain.CryptoSweepPlan, now time.Time) error {
	if plan == nil {
		return nil
	}
	transfers, err := e.Store.ListCryptoTransfersByPlan(ctx, plan.ID)
	if err != nil {
		return err
	}
	if len(transfers) == 0 {
		return nil
	}
	var confirmed, broadcast, signed, failed, reverted int
	for _, t := range transfers {
		switch t.Status {
		case domain.TransferConfirmed:
			confirmed++
		case domain.TransferBroadcast:
			broadcast++
		case domain.TransferSigned:
			signed++
		case domain.TransferFailed:
			failed++
		case domain.TransferReverted:
			reverted++
		}
	}
	next := plan.Status
	skipReason := plan.SkipReason
	switch {
	case failed > 0 || reverted > 0:
		if confirmed > 0 || broadcast > 0 || signed > 0 {
			next = domain.SweepPartial
		} else {
			next = domain.SweepFailed
		}
		if reverted > 0 {
			skipReason = "reverted"
		} else {
			skipReason = "broadcast_failed"
		}
	case broadcast > 0 && signed == 0:
		next = domain.SweepBroadcast
		skipReason = ""
	case broadcast > 0 && signed > 0:
		next = domain.SweepBroadcast
		skipReason = ""
	case signed > 0:
		next = domain.SweepSigned
		skipReason = ""
	case confirmed > 0:
		next = domain.SweepConfirmed
		skipReason = ""
	}
	if next == plan.Status && skipReason == plan.SkipReason {
		return nil
	}
	plan.Status = next
	plan.SkipReason = skipReason
	plan.UpdatedAt = now
	return mapStoreConflict(e.Store.UpdateCryptoSweepPlan(ctx, *plan))
}

func (e *Executor) updateProofRun(ctx context.Context, proofID string, mutate func(*domain.CryptoProofRun) error, now time.Time) error {
	proof, err := e.Store.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		return err
	}
	if err := mutate(proof); err != nil {
		return err
	}
	proof.UpdatedAt = now
	return mapStoreConflict(e.Store.UpdateCryptoProofRun(ctx, *proof))
}

func mapStoreConflict(err error) error {
	if err == nil {
		return nil
	}
	if !errors.Is(err, store.ErrConflict) {
		return err
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "nonce") || strings.Contains(msg, "idx_crypto_asset_transfers_nonce"):
		return fmt.Errorf("%w: %v", ErrNonceConflict, err)
	case strings.Contains(msg, "tx_hash") || strings.Contains(msg, "idx_crypto_asset_transfers_tx"):
		return fmt.Errorf("%w: %v", ErrTxConflict, err)
	case strings.Contains(msg, "idempotency"):
		return fmt.Errorf("%w: %v", ErrTxConflict, err)
	default:
		return err
	}
}

func activeTransferFeeTotal(transfers []domain.CryptoAssetTransfer, excludeID, extraFee string) (string, error) {
	total := new(big.Int)
	for _, t := range transfers {
		if t.ID == excludeID {
			continue
		}
		switch t.Status {
		case domain.TransferSigned, domain.TransferBroadcast, domain.TransferConfirmed:
		default:
			continue
		}
		if strings.TrimSpace(t.FeeAmountAtomic) == "" {
			continue
		}
		n, err := parseAtomicBig("transfer fee_amount_atomic", t.FeeAmountAtomic, true)
		if err != nil {
			return "", err
		}
		total.Add(total, n)
	}
	if strings.TrimSpace(extraFee) != "" {
		n, err := parseAtomicBig("signed fee_atomic", extraFee, true)
		if err != nil {
			return "", err
		}
		total.Add(total, n)
	}
	return total.String(), nil
}

func newTransferID() string {
	return "tr_" + uuid.NewString()
}

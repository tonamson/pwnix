package impactproof

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/store"
)

// Executor orchestrates intent-bound sweep planning, deterministic signing,
// broadcast/idempotency and independent verification. Required fields are
// Store, Adapters, Evidence and Now; optional additive knobs tune bounded
// receipt polling and event actors. It never stores raw key material or calls
// arbitrary chain functions.
type Executor struct {
	Store    *store.Store
	Adapters map[Chain]ChainAdapter
	Evidence *evidence.Service
	Now      func() time.Time

	// Additive Task 7 knobs (zero values select safe defaults).
	Actor                 string
	RequiredConfirmations int
	ReceiptPollAttempts   int
	ReceiptPollInterval   time.Duration
}

func sha256RefBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (e *Executor) requireEvidence() error {
	if e == nil || e.Evidence == nil {
		return errors.New("impactproof: evidence service is not configured")
	}
	return nil
}

func feeAssetForChain(chain Chain) string {
	switch chain {
	case ChainEVM:
		return "eth"
	case ChainSolana:
		return "sol"
	case ChainBitcoin:
		return "btc"
	default:
		return "native"
	}
}

func (e *Executor) captureSignedTx(ctx context.Context, plan *domain.CryptoSweepPlan, doc planDocument, item PlanItem, transferID string, attempt int, signed SignedTransaction, dryRun bool, now time.Time) (domain.EvidenceCapture, error) {
	var zero domain.EvidenceCapture
	if err := e.requireEvidence(); err != nil {
		return zero, err
	}
	prov := map[string]any{
		"plan_id":          plan.ID,
		"proof_run_id":     plan.ProofRunID,
		"transfer_id":      transferID,
		"attempt":          attempt,
		"intent_hash":      plan.IntentHash,
		"plan_hash":        plan.PlanHash,
		"chain":            string(plan.Chain),
		"network":          string(plan.Network),
		"asset_kind":       string(item.AssetKind),
		"asset_id":         item.AssetID,
		"destination":      plan.DestinationAddress,
		"amount_atomic":    item.AmountAtomic,
		"fee_atomic":       signed.FeeAtomic,
		"dry_run":          dryRun,
		"signed_tx_sha256": sha256RefBytes(signed.Raw),
		"local_tx_hash":    signed.Hash,
	}
	provJSON, err := json.Marshal(prov)
	if err != nil {
		return zero, fmt.Errorf("impactproof: encode signed tx provenance: %w", err)
	}
	sourceRef := fmt.Sprintf("%s/%s/attempt-%d", plan.ID, transferID, attempt)
	cap, err := e.Evidence.Capture(ctx, evidence.CaptureRequest{
		EngagementID:           plan.EngagementID,
		Class:                  domain.SecretClassTargetEvidence,
		Kind:                   domain.EvidenceKindTxProof,
		Format:                 "raw_tx",
		Chain:                  string(plan.Chain),
		Address:                plan.FromAddress,
		Source:                 "cryptoproof.signer",
		SourceRef:              sourceRef,
		Data:                   signed.Raw,
		ProvenanceJSON:         provJSON,
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "crypto_executor",
	})
	if err != nil {
		return zero, fmt.Errorf("impactproof: capture signed transaction evidence: %w", err)
	}
	return cap, nil
}

func (e *Executor) appendCaptureCustody(ctx context.Context, cap domain.EvidenceCapture, action domain.EvidenceCustodyAction, metadata map[string]any, now time.Time) error {
	if cap.ID == "" {
		return errors.New("impactproof: custody capture id is required")
	}
	metaJSON := "{}"
	if len(metadata) > 0 {
		data, err := json.Marshal(metadata)
		if err != nil {
			return fmt.Errorf("impactproof: encode custody metadata: %w", err)
		}
		metaJSON = string(data)
	}
	return e.Store.AppendEvidenceCustodyEntry(ctx, domain.EvidenceCustodyEntry{
		EngagementID:   cap.EngagementID,
		CaptureID:      cap.ID,
		Action:         action,
		Actor:          "crypto_executor",
		ArtifactID:     cap.ArtifactID,
		ArtifactSHA256: cap.CiphertextSHA256,
		MetadataJSON:   metaJSON,
		CreatedAt:      now,
	})
}

func (e *Executor) markTransferFailed(ctx context.Context, transfer *domain.CryptoAssetTransfer, reason string, now time.Time) error {
	if transfer == nil {
		return nil
	}
	transfer.Status = domain.TransferFailed
	transfer.TxHash = ""
	transfer.SkipReason = sanitizeReason(reason)
	transfer.UpdatedAt = now
	return mapStoreConflict(e.Store.UpdateCryptoTransfer(ctx, *transfer))
}

func sanitizeReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "failed"
	}
	if len(reason) > 256 {
		reason = reason[:256]
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return "failed"
		}
	}
	return reason
}

func skipReasonForConflict(err error) string {
	switch {
	case errors.Is(err, ErrNonceConflict):
		return "nonce_conflict"
	case errors.Is(err, ErrTxConflict):
		return "tx_conflict"
	case errors.Is(err, ErrFeeCapExceeded):
		return "fee_cap_exceeded"
	default:
		return "sign_failed"
	}
}

func (e *Executor) findTransferByIdempotencyKey(ctx context.Context, key string) (*domain.CryptoAssetTransfer, bool, error) {
	t, err := e.Store.GetCryptoTransferByIdempotencyKey(ctx, key)
	if err == nil {
		return t, true, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	return nil, false, err
}

func validateDecodedForItem(plan *domain.CryptoSweepPlan, doc planDocument, item PlanItem, signed SignedTransaction, decoded DecodedTransaction) error {
	chain := Chain(plan.Chain)
	if decoded.Chain != chain {
		return fmt.Errorf("%w: decoded tx chain %s does not match plan chain %s", ErrIntentMismatch, decoded.Chain, chain)
	}
	if !addressEqual(chain, decoded.From, plan.FromAddress) {
		return fmt.Errorf("%w: decoded tx source does not match plan source", ErrIntentMismatch)
	}
	if !addressEqual(chain, decoded.Destination, plan.DestinationAddress) {
		return fmt.Errorf("%w: decoded tx destination does not match approved destination", ErrIntentMismatch)
	}
	assetMatches := decoded.AssetKind == item.AssetKind && assetEqual(chain, item.AssetKind, decoded.AssetID, item.AssetID)
	if !assetMatches && chain == ChainBitcoin && item.AssetKind == AssetBTCUTXO && item.AssetID == "" && strings.HasPrefix(decoded.AssetID, "batch:") {
		// Single-batch Bitcoin plan items use an empty asset_id; the decoder
		// returns the deterministic input-outpoint fingerprint so batched
		// multi-tx plans can match exact batch asset_id values.
		assetMatches = true
	}
	if !assetMatches {
		return fmt.Errorf("%w: decoded tx asset does not match plan item", ErrIntentMismatch)
	}
	if decoded.AmountAtomic != item.AmountAtomic {
		return fmt.Errorf("%w: decoded tx amount does not match plan item amount", ErrIntentMismatch)
	}
	if !hashEqual(chain, decoded.Hash, signed.Hash) {
		return fmt.Errorf("%w: decoded tx hash does not match signed hash", ErrIntentMismatch)
	}
	if signed.NonceOrBlockhash != "" && decoded.NonceOrBlockhash != signed.NonceOrBlockhash {
		return fmt.Errorf("%w: decoded tx nonce/blockhash does not match signed payload", ErrIntentMismatch)
	}
	if decoded.FeeAtomic != "" && decoded.FeeAtomic != signed.FeeAtomic {
		return fmt.Errorf("%w: decoded tx fee does not match signed fee", ErrIntentMismatch)
	}
	switch decoded.Method {
	case "native_transfer", "erc20_transfer", "spl_transfer_checked", "native_sol_transfer", "utxo_spend":
	default:
		return fmt.Errorf("%w: decoded method %q is not an allowed transfer", ErrArbitraryCall, decoded.Method)
	}
	return nil
}

func hashEqual(chain Chain, a, b string) bool {
	if chain == ChainEVM || chain == ChainBitcoin {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func (e *Executor) reconstructSignedTransaction(ctx context.Context, plan *domain.CryptoSweepPlan, doc planDocument, adapter ChainAdapter, transfer domain.CryptoAssetTransfer) (SignedTransaction, error) {
	var zero SignedTransaction
	if plan == nil {
		return zero, fmt.Errorf("%w: plan is required", ErrIntentMismatch)
	}
	ctx = verifyAdapterContext(ctx, plan.EngagementID, Chain(plan.Chain), Network(plan.Network))
	if strings.TrimSpace(transfer.EvidenceID) == "" {
		return zero, fmt.Errorf("%w: transfer %s has no signed evidence capture", ErrIntentMismatch, transfer.ID)
	}
	if err := e.requireEvidence(); err != nil {
		return zero, err
	}
	raw, err := e.Evidence.OpenRaw(ctx, transfer.EvidenceID, evidence.Actor{Kind: "operator", ID: "crypto_executor"}, evidence.PurposeVerifier)
	if err != nil {
		return zero, fmt.Errorf("impactproof: open signed transaction evidence: %w", err)
	}
	if sha256RefBytes(raw) != transfer.SignedTxSHA256 {
		return zero, fmt.Errorf("%w: stored signed tx hash mismatch", ErrIntentMismatch)
	}
	hash := transfer.TxHash
	if strings.TrimSpace(hash) == "" {
		tv, ok := adapter.(TransactionVerifier)
		if !ok {
			return zero, fmt.Errorf("%w: adapter cannot decode raw transaction", ErrVerifierRequired)
		}
		decoded, err := tv.DecodeRawTransaction(ctx, Network(plan.Network), raw)
		if err != nil {
			return zero, fmt.Errorf("%w: %v", ErrIntentMismatch, err)
		}
		item, found := planItemForAsset(doc.Items, AssetKind(transfer.AssetKind), transfer.AssetID)
		if !found {
			return zero, fmt.Errorf("%w: transfer asset not found in plan", ErrIntentMismatch)
		}
		signed := SignedTransaction{
			Raw:              append([]byte(nil), raw...),
			Hash:             decoded.Hash,
			NonceOrBlockhash: transfer.NonceOrBlockhash,
			FeeAtomic:        transfer.FeeAmountAtomic,
			IntentHash:       plan.IntentHash,
		}
		if err := validateDecodedForItem(plan, doc, item, signed, decoded); err != nil {
			return zero, err
		}
		return signed, nil
	}
	return SignedTransaction{
		Raw:              append([]byte(nil), raw...),
		Hash:             hash,
		NonceOrBlockhash: transfer.NonceOrBlockhash,
		FeeAtomic:        transfer.FeeAmountAtomic,
		IntentHash:       plan.IntentHash,
	}, nil
}

func planItemForAsset(items []PlanItem, kind AssetKind, assetID string) (PlanItem, bool) {
	for _, item := range items {
		if item.AssetKind == kind && item.AssetID == assetID {
			return item, true
		}
	}
	return PlanItem{}, false
}

func transferMatchesItem(plan *domain.CryptoSweepPlan, item PlanItem, t domain.CryptoAssetTransfer) error {
	chain := Chain(plan.Chain)
	if t.PlanID != plan.ID && t.EngagementID != plan.EngagementID {
		return fmt.Errorf("%w: existing idempotent transfer belongs to another engagement", ErrIntentMismatch)
	}
	if t.Chain != domain.Chain(chain) || t.Network != domain.Network(plan.Network) {
		return fmt.Errorf("%w: existing transfer chain/network mismatch", ErrIntentMismatch)
	}
	if !addressEqual(chain, t.FromAddress, plan.FromAddress) || !addressEqual(chain, t.ToAddress, plan.DestinationAddress) {
		return fmt.Errorf("%w: existing transfer destination does not match plan", ErrIntentMismatch)
	}
	if AssetKind(t.AssetKind) != item.AssetKind || !assetEqual(chain, item.AssetKind, t.AssetID, item.AssetID) {
		return fmt.Errorf("%w: existing transfer asset mismatch", ErrIntentMismatch)
	}
	if t.AmountAtomic != item.AmountAtomic {
		return fmt.Errorf("%w: existing transfer amount mismatch", ErrIntentMismatch)
	}
	return nil
}

// Sign deterministically signs the next pending transferable item in plan
// order, persists the signed raw transaction as sealed target evidence, and
// records the transfer attempt. Duplicate calls return the existing signed
// transaction idempotently; failed/expired/dry-run-mismatched attempts create
// a new attempt with the same intent. KeyMaterial is zeroed best-effort before
// return and never included in errors/events/evidence metadata.
func (e *Executor) Sign(ctx context.Context, planID string, material KeyMaterial, dryRun bool) (SignedTransaction, error) {
	var zero SignedTransaction
	if e == nil || e.Store == nil {
		return zero, errors.New("impactproof: executor store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := e.requireEvidence(); err != nil {
		return zero, err
	}
	defer material.Zero()

	plan, doc, _, sweepPlan, err := e.loadPlanDocument(ctx, planID)
	if err != nil {
		return zero, err
	}
	adapter := e.Adapters[Chain(plan.Chain)]
	if adapter == nil {
		return zero, fmt.Errorf("%w: %s", ErrChainUnsupported, plan.Chain)
	}
	if doc.DryRun && !dryRun {
		return zero, fmt.Errorf("%w: plan %s is dry_run", ErrDryRun, plan.ID)
	}
	now := e.nowUTC()
	transfersByPlan, err := e.Store.ListCryptoTransfersByPlan(ctx, plan.ID)
	if err != nil {
		return zero, err
	}

	var selected *PlanItem
	var existing *domain.CryptoAssetTransfer
	for idx := range doc.Items {
		item := doc.Items[idx]
		if !item.Transferable {
			continue
		}
		key := IdempotencyKey(plan.ProofRunID, plan.IntentHash, item.AssetID)
		t, found, err := e.findTransferByIdempotencyKey(ctx, key)
		if err != nil {
			return zero, err
		}
		if found {
			if err := transferMatchesItem(plan, item, *t); err != nil {
				return zero, err
			}
			if t.PlanID != plan.ID {
				switch t.Status {
				case domain.TransferSigned, domain.TransferBroadcast, domain.TransferConfirmed:
					if (t.SkipReason == "dry_run") != dryRun {
						return zero, fmt.Errorf("%w: existing idempotent transfer dry_run mismatch", ErrTxConflict)
					}
					return e.reconstructSignedTransaction(ctx, plan, doc, adapter, *t)
				default:
					return zero, fmt.Errorf("%w: existing idempotent transfer is not signed", ErrTxConflict)
				}
			}
			switch t.Status {
			case domain.TransferConfirmed, domain.TransferBroadcast:
				continue
			case domain.TransferSkipped:
				continue
			case domain.TransferReverted:
				return zero, fmt.Errorf("%w: transfer for %s reverted", ErrTxConflict, item.AssetID)
			case domain.TransferSigned:
				existingDry := t.SkipReason == "dry_run"
				if existingDry == dryRun {
					return e.reconstructSignedTransaction(ctx, plan, doc, adapter, *t)
				}
				selected = &item
				existing = t
			case domain.TransferFailed:
				selected = &item
				existing = t
			case domain.TransferPlanned:
				selected = &item
				existing = t
			default:
				selected = &item
				existing = t
			}
		} else {
			selected = &item
		}
		break
	}
	if selected == nil {
		// All transferable items are already broadcast/confirmed/skipped.
		// Return the last persisted transfer signed payload idempotently when
		// available, otherwise fail closed.
		for i := len(transfersByPlan) - 1; i >= 0; i-- {
			t := transfersByPlan[i]
			if t.Status == domain.TransferSigned || t.Status == domain.TransferBroadcast || t.Status == domain.TransferConfirmed {
				return e.reconstructSignedTransaction(ctx, plan, doc, adapter, t)
			}
		}
		return zero, fmt.Errorf("%w: plan has no transferable assets", ErrIntentMismatch)
	}
	item := *selected
	key := IdempotencyKey(plan.ProofRunID, plan.IntentHash, item.AssetID)

	var transfer domain.CryptoAssetTransfer
	attempt := 1
	if existing != nil {
		transfer = *existing
		attempt = transfer.Attempt + 1
		if attempt < 1 {
			attempt = 1
		}
		transfer.Status = domain.TransferPlanned
		transfer.TxHash = ""
		transfer.BlockNumber = 0
		transfer.Confirmations = 0
		transfer.FeeAmountAtomic = "0"
		transfer.NonceOrBlockhash = ""
		transfer.RawSignedArtifactID = ""
		transfer.SignedTxSHA256 = ""
		transfer.SkipReason = ""
		transfer.UpdatedAt = now
		if err := e.Store.UpdateCryptoTransfer(ctx, transfer); err != nil {
			return zero, mapStoreConflict(err)
		}
	} else {
		assetIDs := []string{}
		if item.AssetID != "" {
			assetIDs = append(assetIDs, item.AssetID)
		}
		assetIDsJSON, _ := json.Marshal(assetIDs)
		transfer = domain.CryptoAssetTransfer{
			ID:              newTransferID(),
			PlanID:          plan.ID,
			ProofRunID:      plan.ProofRunID,
			EngagementID:    plan.EngagementID,
			Chain:           domain.Chain(plan.Chain),
			Network:         domain.Network(plan.Network),
			FromAddress:     plan.FromAddress,
			ToAddress:       plan.DestinationAddress,
			AssetKind:       domain.CryptoAssetKind(item.AssetKind),
			AssetID:         item.AssetID,
			AssetIDsJSON:    string(assetIDsJSON),
			AmountAtomic:    item.AmountAtomic,
			Decimals:        item.Decimals,
			FeeAmountAtomic: "0",
			FeeAsset:        feeAssetForChain(Chain(plan.Chain)),
			Status:          domain.TransferPlanned,
			IdempotencyKey:  key,
			Attempt:         1,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if err := e.Store.ReserveCryptoTransfer(ctx, transfer); err != nil {
			if errors.Is(err, store.ErrConflict) {
				if t2, found, gerr := e.findTransferByIdempotencyKey(ctx, key); gerr == nil && found {
					if t2.Status == domain.TransferSigned || t2.Status == domain.TransferBroadcast || t2.Status == domain.TransferConfirmed {
						if (t2.SkipReason == "dry_run") != dryRun {
							return zero, fmt.Errorf("%w: idempotent transfer dry_run mismatch", ErrTxConflict)
						}
						return e.reconstructSignedTransaction(ctx, plan, doc, adapter, *t2)
					}
				}
			}
			return zero, mapStoreConflict(err)
		}
	}

	singlePlan := sweepPlan
	singlePlan.Items = []PlanItem{item}
	singlePlan.DryRun = dryRun
	singlePlan.FeePolicy = doc.Intent.FeePolicy
	singlePlan.IntentHash = plan.IntentHash
	singlePlan.PlanHash = plan.PlanHash
	ctxAdapter := WithAdapterContext(ctx, AdapterContext{
		EngagementID: plan.EngagementID,
		Chain:        Chain(plan.Chain),
		Network:      Network(plan.Network),
	})
	signed, err := adapter.Sign(ctxAdapter, singlePlan, material)
	if err != nil {
		_ = e.markTransferFailed(ctx, &transfer, skipReasonForConflict(err), now)
		return zero, err
	}
	failSign := func(cause error, reason string) (SignedTransaction, error) {
		_ = e.markTransferFailed(ctx, &transfer, reason, now)
		return zero, cause
	}
	if len(signed.Raw) == 0 || strings.TrimSpace(signed.Hash) == "" {
		return failSign(fmt.Errorf("%w: adapter returned empty signed transaction", ErrIntentMismatch), "sign_failed")
	}
	if signed.IntentHash != plan.IntentHash {
		return failSign(fmt.Errorf("%w: signed intent hash does not match plan", ErrIntentMismatch), "intent_mismatch")
	}
	if err := validateAtomic("signed fee_atomic", signed.FeeAtomic, true); err != nil {
		return failSign(err, "sign_failed")
	}
	if Chain(plan.Chain) != ChainBitcoin && strings.TrimSpace(signed.NonceOrBlockhash) == "" {
		return failSign(fmt.Errorf("%w: signed nonce_or_blockhash is required", ErrIntentMismatch), "intent_mismatch")
	}
	if tv, ok := adapter.(TransactionVerifier); ok {
		decoded, derr := tv.DecodeRawTransaction(ctxAdapter, Network(plan.Network), signed.Raw)
		if derr != nil {
			return failSign(fmt.Errorf("%w: %v", ErrIntentMismatch, derr), "intent_mismatch")
		}
		if verr := validateDecodedForItem(plan, doc, item, signed, decoded); verr != nil {
			return failSign(verr, "intent_mismatch")
		}
	}
	totalFee, err := activeTransferFeeTotal(transfersByPlan, transfer.ID, signed.FeeAtomic)
	if err != nil {
		return failSign(err, "fee_cap_exceeded")
	}
	if err := CheckFeeTotalCaps(doc.Intent.FeePolicy, totalFee, doc.Snapshot.NativeAtomic); err != nil {
		return failSign(err, "fee_cap_exceeded")
	}
	cap, err := e.captureSignedTx(ctx, plan, doc, item, transfer.ID, attempt, signed, dryRun, now)
	if err != nil {
		return failSign(err, "evidence_capture_failed")
	}
	transfer.Status = domain.TransferSigned
	// Never persist the locally computed tx hash in TxHash; it becomes a chain
	// transaction hash only after a successful broadcast response or lookup.
	transfer.TxHash = ""
	transfer.RawSignedArtifactID = cap.ArtifactID
	transfer.SignedTxSHA256 = sha256RefBytes(signed.Raw)
	transfer.NonceOrBlockhash = signed.NonceOrBlockhash
	transfer.FeeAmountAtomic = signed.FeeAtomic
	transfer.Attempt = attempt
	transfer.SkipReason = ""
	if dryRun {
		transfer.SkipReason = "dry_run"
	}
	transfer.EvidenceID = cap.ID
	transfer.BlockNumber = 0
	transfer.Confirmations = 0
	transfer.UpdatedAt = now
	if err := e.Store.UpdateCryptoTransfer(ctx, transfer); err != nil {
		mapped := mapStoreConflict(err)
		if errors.Is(mapped, ErrNonceConflict) || errors.Is(mapped, ErrTxConflict) {
			_ = e.markTransferFailed(ctx, &transfer, skipReasonForConflict(mapped), now)
		}
		return zero, mapped
	}
	if err := e.appendCaptureCustody(ctx, cap, domain.EvidenceCustodySigned, map[string]any{
		"plan_id":       plan.ID,
		"transfer_id":   transfer.ID,
		"attempt":       attempt,
		"intent_hash":   plan.IntentHash,
		"plan_hash":     plan.PlanHash,
		"signed_tx_sha": transfer.SignedTxSHA256,
		"local_tx_hash": signed.Hash,
		"dry_run":       dryRun,
	}, now); err != nil {
		return zero, err
	}
	if err := e.updatePlanStatus(ctx, plan, now); err != nil {
		return zero, err
	}
	if err := e.appendCryptoEvent(ctx, "crypto_sweep_signed", plan.EngagementID, plan.ProofRunID, map[string]any{
		"plan_id":            plan.ID,
		"transfer_id":        transfer.ID,
		"attempt":            attempt,
		"asset_kind":         string(item.AssetKind),
		"asset_id":           item.AssetID,
		"amount_atomic":      item.AmountAtomic,
		"fee_atomic":         signed.FeeAtomic,
		"intent_hash":        plan.IntentHash,
		"plan_hash":          plan.PlanHash,
		"signed_tx_sha":      transfer.SignedTxSHA256,
		"local_tx_hash":      signed.Hash,
		"capture_id":         cap.ID,
		"artifact_id":        cap.ArtifactID,
		"dry_run":            dryRun,
		"nonce_or_blockhash": signed.NonceOrBlockhash,
	}); err != nil {
		return zero, err
	}
	return signed, nil
}

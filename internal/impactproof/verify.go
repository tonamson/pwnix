package impactproof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/store"
)

type transferVerifyOutcome struct {
	Verified   bool
	Status     string
	Reason     string
	EvidenceID string
}

func (e *Executor) requiredConfirmations() int {
	if e != nil && e.RequiredConfirmations > 0 {
		return e.RequiredConfirmations
	}
	return 1
}

func (e *Executor) receiptAttempts() int {
	if e != nil && e.ReceiptPollAttempts > 0 {
		return e.ReceiptPollAttempts
	}
	return 3
}

func (e *Executor) receiptInterval() time.Duration {
	if e != nil && e.ReceiptPollInterval > 0 {
		return e.ReceiptPollInterval
	}
	return 10 * time.Millisecond
}

func allTransferFees(transfers []domain.CryptoAssetTransfer) (string, error) {
	total := new(big.Int)
	for _, t := range transfers {
		if t.FeeAmountAtomic == "" {
			continue
		}
		n, err := parseAtomicBig("transfer fee_amount_atomic", t.FeeAmountAtomic, true)
		if err != nil {
			return "", err
		}
		total.Add(total, n)
	}
	return total.String(), nil
}

func findBalanceObservation(balances []BalanceObservation, chain Chain, address string, kind AssetKind, assetID string) (BalanceObservation, bool) {
	for _, b := range balances {
		if !addressEqual(chain, b.Address, address) {
			continue
		}
		if b.AssetKind != kind {
			continue
		}
		if !(chain == ChainBitcoin && kind == AssetBTCUTXO) && !assetEqual(chain, kind, b.AssetID, assetID) {
			// Bitcoin has only the aggregate UTXO balance per address; batch
			// plan items carry an input-set fingerprint asset_id but after
			// balances are reported for the btc_utxo asset kind.
			continue
		}
		return b, true
	}
	return BalanceObservation{}, false
}

func snapshotHasZeroSweepableAssets(snapshot WalletSnapshot) bool {
	if strings.TrimSpace(snapshot.NativeAtomic) != "0" {
		return false
	}
	for _, tok := range snapshot.Tokens {
		if strings.TrimSpace(tok.BalanceAtomic) != "0" {
			return false
		}
	}
	return true
}

// captureZeroBalanceEvidence retains an encrypted wallet_balance proof capture
// with valid provenance/custody when verification observes zero sweepable
// assets. It never fabricates non-zero balances or tx evidence.
func (e *Executor) captureZeroBalanceEvidence(ctx context.Context, plan *domain.CryptoSweepPlan, doc planDocument, proof *domain.CryptoProofRun, mode, reason string, now time.Time) (string, error) {
	if err := e.requireEvidence(); err != nil {
		return "", err
	}
	summary := map[string]any{
		"verified":            true,
		"zero_balance":        true,
		"no_sweepable_assets": true,
		"chain":               string(plan.Chain),
		"network":             string(plan.Network),
		"address":             doc.Snapshot.Address,
		"native_atomic":       doc.Snapshot.NativeAtomic,
		"tokens":              doc.Snapshot.Tokens,
		"skipped":             doc.Snapshot.Skipped,
		"block_height":        doc.Snapshot.BlockHeight,
		"captured_at":         doc.Snapshot.CapturedAt.UTC().Format(time.RFC3339Nano),
		"raw_response_sha256": doc.Snapshot.RawResponseSHA256,
		"rpc_ref":             doc.Snapshot.RPCRef,
		"mode":                mode,
		"reason":              sanitizeReason(reason),
		"intent_hash":         plan.IntentHash,
		"plan_hash":           plan.PlanHash,
		"ethereum_timestamp":  now.UTC().Format(time.RFC3339Nano),
	}
	data, err := json.Marshal(summary)
	if err != nil {
		return "", fmt.Errorf("impactproof: encode zero-balance evidence: %w", err)
	}
	prov, err := json.Marshal(map[string]any{
		"plan_id":      plan.ID,
		"proof_run_id": plan.ProofRunID,
		"reason":       sanitizeReason(reason),
		"mode":         mode,
		"intent_hash":  plan.IntentHash,
		"plan_hash":    plan.PlanHash,
		"zero_balance": true,
	})
	if err != nil {
		return "", err
	}
	address := doc.Snapshot.Address
	if strings.TrimSpace(address) == "" {
		address = plan.FromAddress
	}
	runID := proof.RunID
	nodeID := proof.NodeID
	cap, err := e.Evidence.Capture(ctx, evidence.CaptureRequest{
		EngagementID:           plan.EngagementID,
		RunID:                  runID,
		NodeID:                 nodeID,
		Class:                  domain.SecretClassTargetEvidence,
		Kind:                   domain.EvidenceKindWalletBalance,
		Format:                 "json",
		Chain:                  string(plan.Chain),
		Address:                address,
		Source:                 "cryptoproof.verifier",
		SourceRef:              plan.ID + "/zero_balance",
		Data:                   data,
		ProvenanceJSON:         prov,
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "crypto_verifier",
	})
	if err != nil {
		return "", fmt.Errorf("impactproof: capture zero-balance evidence: %w", err)
	}
	if err := e.Store.UpdateEvidenceCustody(ctx, cap.ID, domain.CustodyVerified); err != nil {
		return "", fmt.Errorf("impactproof: mark zero-balance evidence custody verified: %w", err)
	}
	if err := e.appendCaptureCustody(ctx, cap, domain.EvidenceCustodyRetained, map[string]any{
		"plan_id":      plan.ID,
		"proof_run_id": plan.ProofRunID,
		"reason":       sanitizeReason(reason),
		"mode":         mode,
		"zero_balance": true,
		"evidence_id":  cap.ID,
		"intent_hash":  plan.IntentHash,
		"plan_hash":    plan.PlanHash,
	}, now); err != nil {
		return "", err
	}
	return cap.ID, nil
}

func (e *Executor) captureVerifyFailure(ctx context.Context, plan *domain.CryptoSweepPlan, proof *domain.CryptoProofRun, transferID, txHash, reason string, details map[string]any, now time.Time) (string, error) {
	if err := e.requireEvidence(); err != nil {
		return "", err
	}
	summary := map[string]any{
		"verified":    false,
		"reason":      sanitizeReason(reason),
		"transfer_id": transferID,
		"tx_hash":     txHash,
		"intent_hash": plan.IntentHash,
		"plan_hash":   plan.PlanHash,
	}
	for k, v := range details {
		summary[k] = v
	}
	data, err := json.Marshal(summary)
	if err != nil {
		return "", fmt.Errorf("impactproof: encode verify failure evidence: %w", err)
	}
	prov, err := json.Marshal(map[string]any{
		"plan_id":      plan.ID,
		"proof_run_id": plan.ProofRunID,
		"transfer_id":  transferID,
		"tx_hash":      txHash,
		"reason":       sanitizeReason(reason),
		"intent_hash":  plan.IntentHash,
		"plan_hash":    plan.PlanHash,
	})
	if err != nil {
		return "", err
	}
	cap, err := e.Evidence.Capture(ctx, evidence.CaptureRequest{
		EngagementID:           plan.EngagementID,
		Class:                  domain.SecretClassTargetEvidence,
		Kind:                   domain.EvidenceKindTxProof,
		Format:                 "json",
		Chain:                  string(plan.Chain),
		Address:                plan.FromAddress,
		Source:                 "cryptoproof.verifier",
		SourceRef:              plan.ID + "/" + transferID + "/failed",
		Data:                   data,
		ProvenanceJSON:         prov,
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "crypto_verifier",
	})
	if err != nil {
		return "", fmt.Errorf("impactproof: capture verifier failure evidence: %w", err)
	}
	return cap.ID, nil
}

// verifyAdapterContext enriches ctx with non-secret engagement/chain/network
// routing context from the proof, plan or verifier request. Adapter endpoint
// provider resolution and per-engagement mainnet enablement depend on this
// context; callers that only pass a bare job context still resolve configured
// endpoints.
func verifyAdapterContext(ctx context.Context, engagementID string, chain Chain, network Network) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	ac, _ := AdapterContextFromContext(ctx)
	if trimmed := strings.TrimSpace(engagementID); trimmed != "" {
		ac.EngagementID = trimmed
	}
	if chain != "" {
		ac.Chain = chain
	}
	if network != "" {
		ac.Network = network
	}
	if strings.TrimSpace(ac.EngagementID) == "" && ac.Chain == "" && ac.Network == "" {
		return ctx
	}
	return WithAdapterContext(ctx, ac)
}

func (e *Executor) fetchVerifierCheck(ctx context.Context, tv TransactionVerifier, req VerifyTransactionRequest) (OnChainVerification, error) {
	ctx = verifyAdapterContext(ctx, req.EngagementID, req.Chain, req.Network)
	attempts := e.receiptAttempts()
	interval := e.receiptInterval()
	required := e.requiredConfirmations()
	var last OnChainVerification
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return OnChainVerification{}, ctx.Err()
			case <-timer.C:
			}
		}
		res, err := tv.VerifyTransaction(ctx, req)
		last, lastErr = res, err
		if err != nil {
			if errors.Is(err, ErrReceiptNotFound) {
				continue
			}
			return OnChainVerification{}, err
		}
		if res.Receipt.Status == "success" && res.Receipt.Confirmations < required {
			continue
		}
		return res, nil
	}
	return last, lastErr
}

func (e *Executor) verifyTransfer(ctx context.Context, plan *domain.CryptoSweepPlan, doc planDocument, proof *domain.CryptoProofRun, adapter ChainAdapter, tv TransactionVerifier, mode string, item PlanItem, tr *domain.CryptoAssetTransfer, allTransfers []domain.CryptoAssetTransfer, now time.Time) (transferVerifyOutcome, error) {
	chain := Chain(plan.Chain)
	ctx = verifyAdapterContext(ctx, plan.EngagementID, chain, Network(plan.Network))
	fail := func(reason string, details map[string]any) (transferVerifyOutcome, error) {
		evID, err := e.captureVerifyFailure(ctx, plan, proof, tr.ID, tr.TxHash, reason, details, now)
		if err != nil {
			return transferVerifyOutcome{}, err
		}
		return transferVerifyOutcome{Verified: false, Status: "failed", Reason: reason, EvidenceID: evID}, nil
	}
	if err := transferMatchesItem(plan, item, *tr); err != nil {
		return fail("intent_mismatch", map[string]any{"error": err.Error()})
	}
	if tr.Status == domain.TransferReverted {
		return fail("receipt_reverted", nil)
	}
	if tr.Status != domain.TransferBroadcast && tr.Status != domain.TransferConfirmed {
		return fail("not_broadcast", map[string]any{"status": string(tr.Status)})
	}
	if strings.TrimSpace(tr.TxHash) == "" {
		return fail("missing_tx_hash", nil)
	}
	if strings.TrimSpace(tr.EvidenceID) == "" {
		return fail("missing_signed_evidence", nil)
	}
	raw, err := e.Evidence.OpenRaw(ctx, tr.EvidenceID, evidence.Actor{Kind: "operator", ID: "crypto_verifier"}, evidence.PurposeVerifier)
	if err != nil {
		return fail("signed_evidence_unreadable", nil)
	}
	if sha256RefBytes(raw) != tr.SignedTxSHA256 {
		return fail("signed_tx_hash_mismatch", nil)
	}
	cap, err := e.Store.GetEvidenceCapture(ctx, tr.EvidenceID)
	if err != nil {
		return fail("signed_evidence_missing", nil)
	}
	if cap.ArtifactID != tr.RawSignedArtifactID || cap.PlaintextSHA256 != tr.SignedTxSHA256 ||
		!cap.RawReadable || !cap.PurgedAt.IsZero() {
		return fail("evidence_hash_mismatch", nil)
	}
	if err := e.Store.VerifyEvidenceCustodyChain(ctx, tr.EvidenceID); err != nil {
		return fail("custody_chain_invalid", nil)
	}
	decoded, err := tv.DecodeRawTransaction(ctx, Network(plan.Network), raw)
	if err != nil {
		return fail("decode_mismatch: "+sanitizeReason(err.Error()), nil)
	}
	if !hashEqual(chain, decoded.Hash, tr.TxHash) {
		return fail("tx_hash_mismatch", nil)
	}
	signedCheck := SignedTransaction{
		Raw:              raw,
		Hash:             tr.TxHash,
		NonceOrBlockhash: tr.NonceOrBlockhash,
		FeeAtomic:        tr.FeeAmountAtomic,
		IntentHash:       plan.IntentHash,
	}
	if item.AmountAtomic != tr.AmountAtomic {
		return fail("intent_mismatch", nil)
	}
	if err := validateDecodedForItem(plan, doc, item, signedCheck, decoded); err != nil {
		return fail("decode_mismatch: "+sanitizeReason(err.Error()), nil)
	}
	totalFee, err := allTransferFees(allTransfers)
	if err != nil {
		return fail("fee_cap_exceeded", nil)
	}
	if err := CheckFeeTotalCaps(doc.Intent.FeePolicy, totalFee, doc.Snapshot.NativeAtomic); err != nil {
		return fail("fee_cap_exceeded", nil)
	}
	req := VerifyTransactionRequest{
		EngagementID: plan.EngagementID,
		Chain:        chain,
		Network:      Network(plan.Network),
		FromAddress:  plan.FromAddress,
		ToAddress:    plan.DestinationAddress,
		AssetKind:    item.AssetKind,
		AssetID:      item.AssetID,
		AmountAtomic: item.AmountAtomic,
		TxHash:       tr.TxHash,
		Raw:          raw,
	}
	onChain, err := e.fetchVerifierCheck(ctx, tv, req)
	if err != nil {
		if errors.Is(err, ErrReceiptNotFound) {
			evID, capErr := e.captureVerifyFailure(ctx, plan, proof, tr.ID, tr.TxHash, "unconfirmed", map[string]any{"mode": mode}, now)
			if capErr != nil {
				return transferVerifyOutcome{}, capErr
			}
			return transferVerifyOutcome{Verified: false, Status: "broadcast", Reason: "unconfirmed", EvidenceID: evID}, nil
		}
		return fail("verifier_rpc_error: "+sanitizeReason(err.Error()), nil)
	}
	if err := onChain.Receipt.Validate(); err != nil {
		return fail("receipt_invalid: "+sanitizeReason(err.Error()), nil)
	}
	if !hashEqual(chain, string(onChain.Receipt.TxHash), tr.TxHash) {
		return fail("receipt_tx_hash_mismatch", nil)
	}
	if onChain.Receipt.Status == "success" && onChain.Receipt.Confirmations < e.requiredConfirmations() {
		evID, capErr := e.captureVerifyFailure(ctx, plan, proof, tr.ID, tr.TxHash, "unconfirmed", map[string]any{"mode": mode, "confirmations": onChain.Receipt.Confirmations}, now)
		if capErr != nil {
			return transferVerifyOutcome{}, capErr
		}
		return transferVerifyOutcome{Verified: false, Status: "broadcast", Reason: "unconfirmed", EvidenceID: evID}, nil
	}
	if mode == VerificationModeIndependentRPC {
		execReceipt, err := adapter.Receipt(ctx, TxHash(tr.TxHash))
		if err != nil {
			return fail("executor_receipt_unavailable", nil)
		}
		if err := execReceipt.Validate(); err != nil {
			return fail("executor_receipt_invalid", nil)
		}
		if !hashEqual(chain, string(execReceipt.TxHash), string(onChain.Receipt.TxHash)) ||
			execReceipt.BlockNumber != onChain.Receipt.BlockNumber ||
			execReceipt.BlockHash != onChain.Receipt.BlockHash ||
			execReceipt.Status != onChain.Receipt.Status ||
			(execReceipt.FeeAtomic != "" && onChain.Receipt.FeeAtomic != "" && execReceipt.FeeAtomic != onChain.Receipt.FeeAtomic) {
			return fail("verifier_executor_disagreement", nil)
		}
	}
	if onChain.Receipt.Status == "reverted" {
		updated := *tr
		updated.Status = domain.TransferReverted
		updated.BlockNumber = onChain.Receipt.BlockNumber
		updated.Confirmations = int64(onChain.Receipt.Confirmations)
		updated.UpdatedAt = now
		if err := mapStoreConflict(e.Store.UpdateCryptoTransfer(ctx, updated)); err != nil {
			return transferVerifyOutcome{}, err
		}
		evID, capErr := e.captureVerifyFailure(ctx, plan, proof, tr.ID, tr.TxHash, "receipt_reverted", map[string]any{"mode": mode}, now)
		if capErr != nil {
			return transferVerifyOutcome{}, capErr
		}
		return transferVerifyOutcome{Verified: false, Status: "reverted", Reason: "receipt_reverted", EvidenceID: evID}, nil
	}
	sourceObs, ok := findBalanceObservation(onChain.AfterBalances, chain, plan.FromAddress, item.AssetKind, item.AssetID)
	if !ok {
		return fail("missing_after_balance", nil)
	}
	destObs, ok := findBalanceObservation(onChain.AfterBalances, chain, plan.DestinationAddress, item.AssetKind, item.AssetID)
	if !ok {
		return fail("missing_after_balance", nil)
	}
	before, err := parseAtomicBig("plan balance_before_atomic", item.BalanceBeforeAtomic, true)
	if err != nil {
		return fail("balance_mismatch", nil)
	}
	amount, err := parseAtomicBig("plan amount_atomic", item.AmountAtomic, true)
	if err != nil {
		return fail("balance_mismatch", nil)
	}
	sourceAfter, err := parseAtomicBig("after source balance", sourceObs.BalanceAtomic, true)
	if err != nil {
		return fail("balance_mismatch", nil)
	}
	destAfter, err := parseAtomicBig("after destination balance", destObs.BalanceAtomic, true)
	if err != nil {
		return fail("balance_mismatch", nil)
	}
	maxSourceAfter := new(big.Int).Sub(before, amount)
	if maxSourceAfter.Sign() < 0 || sourceAfter.Cmp(maxSourceAfter) > 0 {
		return fail("source_balance_mismatch", nil)
	}
	if item.AssetKind != AssetNative && amount.Cmp(before) == 0 && sourceAfter.Sign() != 0 {
		return fail("source_balance_not_zero", nil)
	}
	if destAfter.Cmp(amount) < 0 {
		return fail("destination_balance_mismatch", nil)
	}
	receiptJSON, err := json.Marshal(onChain.Receipt)
	if err != nil {
		return transferVerifyOutcome{}, fmt.Errorf("impactproof: encode receipt evidence: %w", err)
	}
	beforeBalances := []map[string]any{{
		"address":               plan.FromAddress,
		"asset_kind":            string(item.AssetKind),
		"asset_id":              item.AssetID,
		"balance_before_atomic": item.BalanceBeforeAtomic,
	}}
	beforeJSON, _ := json.Marshal(beforeBalances)
	afterJSON, _ := json.Marshal(onChain.AfterBalances)
	rawSHA := onChain.RawResponseSHA256
	if !sha256RefPattern.MatchString(rawSHA) {
		rawSHA = sha256RefBytes(append(append([]byte(nil), receiptJSON...), afterJSON...))
	}
	summary := map[string]any{
		"verified":            true,
		"transfer_id":         tr.ID,
		"tx_hash":             tr.TxHash,
		"block_number":        onChain.Receipt.BlockNumber,
		"block_hash":          onChain.Receipt.BlockHash,
		"confirmations":       onChain.Receipt.Confirmations,
		"status":              onChain.Receipt.Status,
		"fee_atomic":          onChain.Receipt.FeeAtomic,
		"mode":                mode,
		"decoded":             decoded,
		"receipt":             onChain.Receipt,
		"before_balances":     beforeBalances,
		"after_balances":      onChain.AfterBalances,
		"raw_response_sha256": rawSHA,
		"signed_tx_sha256":    tr.SignedTxSHA256,
		"intent_hash":         plan.IntentHash,
		"plan_hash":           plan.PlanHash,
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return transferVerifyOutcome{}, fmt.Errorf("impactproof: encode verification summary: %w", err)
	}
	provJSON, err := json.Marshal(map[string]any{
		"plan_id":      plan.ID,
		"proof_run_id": plan.ProofRunID,
		"transfer_id":  tr.ID,
		"tx_hash":      tr.TxHash,
		"mode":         mode,
		"intent_hash":  plan.IntentHash,
		"plan_hash":    plan.PlanHash,
	})
	if err != nil {
		return transferVerifyOutcome{}, err
	}
	evidenceID := ""
	existing, lerr := e.Store.ListCryptoTxEvidence(ctx, tr.ID)
	if lerr == nil {
		for _, row := range existing {
			if row.TxHash == tr.TxHash {
				evidenceID = row.EvidenceID
				break
			}
		}
	}
	if evidenceID == "" {
		cap, cerr := e.Evidence.Capture(ctx, evidence.CaptureRequest{
			EngagementID:           plan.EngagementID,
			Class:                  domain.SecretClassTargetEvidence,
			Kind:                   domain.EvidenceKindTxProof,
			Format:                 "json",
			Chain:                  string(plan.Chain),
			Address:                plan.FromAddress,
			Source:                 "cryptoproof.verifier",
			SourceRef:              plan.ID + "/" + tr.ID + "/verified",
			Data:                   summaryJSON,
			ProvenanceJSON:         provJSON,
			RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
			CapturedBy:             "crypto_verifier",
		})
		if cerr != nil {
			return transferVerifyOutcome{}, fmt.Errorf("impactproof: capture tx verification evidence: %w", cerr)
		}
		txEvidence := domain.CryptoTxEvidence{
			TransferID:         tr.ID,
			ProofRunID:         plan.ProofRunID,
			Chain:              domain.Chain(plan.Chain),
			Network:            domain.Network(plan.Network),
			TxHash:             tr.TxHash,
			BlockNumber:        onChain.Receipt.BlockNumber,
			BlockHash:          onChain.Receipt.BlockHash,
			Confirmations:      int64(onChain.Receipt.Confirmations),
			ReceiptJSON:        string(receiptJSON),
			BeforeBalancesJSON: string(beforeJSON),
			AfterBalancesJSON:  string(afterJSON),
			RawResponseSHA256:  rawSHA,
			VerificationMode:   domain.TxVerificationMode(mode),
			VerifierActor:      "crypto_verifier",
			VerifiedAt:         now,
			EvidenceID:         cap.ID,
			CreatedAt:          now,
		}
		if cerr := e.Store.CreateCryptoTxEvidence(ctx, txEvidence); cerr != nil {
			if errors.Is(cerr, store.ErrConflict) {
				rows, _ := e.Store.ListCryptoTxEvidence(ctx, tr.ID)
				for _, row := range rows {
					if row.TxHash == tr.TxHash && row.EvidenceID != "" {
						evidenceID = row.EvidenceID
						break
					}
				}
			}
			if evidenceID == "" {
				return transferVerifyOutcome{}, mapStoreConflict(cerr)
			}
		} else {
			evidenceID = cap.ID
		}
	}
	updated := *tr
	updated.Status = domain.TransferConfirmed
	updated.BlockNumber = onChain.Receipt.BlockNumber
	updated.Confirmations = int64(onChain.Receipt.Confirmations)
	updated.UpdatedAt = now
	if err := mapStoreConflict(e.Store.UpdateCryptoTransfer(ctx, updated)); err != nil {
		return transferVerifyOutcome{}, err
	}
	if signedCap, cerr := e.Store.GetEvidenceCapture(ctx, tr.EvidenceID); cerr == nil {
		if err := e.appendCaptureCustody(ctx, *signedCap, domain.EvidenceCustodyTransferred, map[string]any{
			"plan_id":       plan.ID,
			"transfer_id":   tr.ID,
			"tx_hash":       tr.TxHash,
			"block_number":  onChain.Receipt.BlockNumber,
			"confirmations": onChain.Receipt.Confirmations,
			"mode":          mode,
			"intent_hash":   plan.IntentHash,
			"plan_hash":     plan.PlanHash,
			"evidence_id":   evidenceID,
		}, now); err != nil {
			return transferVerifyOutcome{}, err
		}
	}
	return transferVerifyOutcome{Verified: true, Status: "confirmed", EvidenceID: evidenceID}, nil
}

func resultSummaryJSON(result VerificationResult, extra map[string]any) string {
	m := map[string]any{
		"verified": result.Verified,
		"status":   result.Status,
		"mode":     result.Mode,
		"reason":   result.Reason,
	}
	for k, v := range extra {
		m[k] = v
	}
	data, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(data)
}

func (e *Executor) updateProofOutcome(ctx context.Context, proof *domain.CryptoProofRun, status domain.CryptoProofStatus, mode, skipReason string, result VerificationResult, evidenceIDs []string, extra map[string]any, now time.Time) error {
	if evidenceIDs == nil {
		evidenceIDs = []string{}
	}
	refsJSON, _ := json.Marshal(evidenceIDs)
	updated := *proof
	updated.Status = status
	if mode != "" {
		updated.VerifierStatus = mode
	}
	if strings.TrimSpace(skipReason) == "" {
		updated.SkipReason = ""
	} else {
		updated.SkipReason = sanitizeReason(skipReason)
	}
	updated.ResultJSON = resultSummaryJSON(result, extra)
	updated.EvidenceRefsJSON = string(refsJSON)
	updated.UpdatedAt = now
	if err := mapStoreConflict(e.Store.UpdateCryptoProofRun(ctx, updated)); err != nil {
		return err
	}
	*proof = updated
	return nil
}

// Verify independently verifies every transferable item of the proof's latest
// sweep plan: it decodes the signed raw transaction, recomputes hashes, checks
// from/to/asset/amount/fee against the canonical intent/plan, fetches the
// receipt and after balances through the verifier RPC, compares executor vs
// verifier views, writes crypto_tx_evidence + a domain.Evidence record, and
// updates transfer/proof status. A verifier/executor disagreement or decode
// mismatch fails the proof with retained evidence and never marks Verified.
func (e *Executor) Verify(ctx context.Context, proofID string) (VerificationResult, error) {
	var zero VerificationResult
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
	proof, err := e.Store.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		return zero, err
	}
	result := VerificationResult{ProofRunID: proofID, Verified: false}
	now := e.nowUTC()
	plans, err := e.Store.ListCryptoSweepPlansByProofRun(ctx, proofID)
	if err != nil {
		return zero, err
	}
	if len(plans) == 0 {
		result.Status = "failed"
		result.Reason = "no_plan"
		_ = e.updateProofOutcome(ctx, proof, domain.ProofFailed, "", "no_plan", result, nil, nil, now)
		return result, nil
	}
	planRow := plans[len(plans)-1]
	for i := len(plans) - 1; i >= 0; i-- {
		trs, terr := e.Store.ListCryptoTransfersByPlan(ctx, plans[i].ID)
		if terr != nil {
			return zero, terr
		}
		if len(trs) > 0 {
			planRow = plans[i]
			break
		}
	}
	plan, doc, _, _, err := e.loadPlanDocument(ctx, planRow.ID)
	if err != nil {
		result.Status = "failed"
		result.Reason = "intent_mismatch"
		_ = e.updateProofOutcome(ctx, proof, domain.ProofFailed, "", "intent_mismatch", result, nil, nil, now)
		_ = e.appendCryptoEvent(ctx, "crypto_sweep_failed", proof.EngagementID, proof.ID, map[string]any{
			"plan_id": planRow.ID, "reason": "intent_mismatch", "intent_hash": planRow.IntentHash,
		})
		return result, nil
	}
	adapter := e.Adapters[Chain(plan.Chain)]
	if adapter == nil {
		return zero, fmt.Errorf("%w: %s", ErrChainUnsupported, plan.Chain)
	}
	tv, ok := adapter.(TransactionVerifier)
	if !ok {
		result.Status = "blocked"
		result.Mode = VerificationModeDecodeOnly
		result.Reason = "verifier_unavailable"
		_ = e.updateProofOutcome(ctx, proof, domain.ProofBlocked, result.Mode, result.Reason, result, nil, nil, now)
		return result, nil
	}
	ctxAdapter := verifyAdapterContext(ctx, plan.EngagementID, Chain(plan.Chain), Network(plan.Network))
	mode := tv.VerifierMode(ctxAdapter, Network(plan.Network))
	result.Mode = mode
	if Network(plan.Network) == NetworkMainnet && mode != VerificationModeIndependentRPC {
		result.Status = "blocked"
		result.Reason = "blocked:independent_verifier_required"
		if err := e.updateProofOutcome(ctx, proof, domain.ProofBlocked, mode, result.Reason, result, nil, nil, now); err != nil {
			return zero, err
		}
		_ = e.appendCryptoEvent(ctx, "crypto_sweep_failed", proof.EngagementID, proof.ID, map[string]any{
			"plan_id": plan.ID, "reason": result.Reason, "mode": mode,
		})
		return result, nil
	}
	if mode == VerificationModeDecodeOnly {
		result.Status = "blocked"
		result.Reason = "verifier_required"
		if err := e.updateProofOutcome(ctx, proof, domain.ProofBlocked, mode, result.Reason, result, nil, nil, now); err != nil {
			return zero, err
		}
		return result, nil
	}
	transferable := 0
	for _, item := range doc.Items {
		if item.Transferable {
			transferable++
		}
	}
	if transferable == 0 {
		result.Status = "skipped"
		result.Reason = "no_sweepable_assets"
		zeroBalance := snapshotHasZeroSweepableAssets(doc.Snapshot)
		evidenceIDs := []string{}
		extra := map[string]any{"zero_balance": zeroBalance}
		if zeroBalance {
			capID, cerr := e.captureZeroBalanceEvidence(ctx, plan, doc, proof, mode, result.Reason, now)
			if cerr != nil {
				return zero, cerr
			}
			evidenceIDs = append(evidenceIDs, capID)
			extra["evidence_ids"] = evidenceIDs
		}
		if err := e.updateProofOutcome(ctx, proof, domain.ProofSkipped, mode, result.Reason, result, evidenceIDs, extra, now); err != nil {
			return zero, err
		}
		return result, nil
	}
	transfers, err := e.Store.ListCryptoTransfersByPlan(ctx, plan.ID)
	if err != nil {
		return zero, err
	}
	allVerified := true
	anyUnconfirmed := false
	failureReason := ""
	failureStatus := ""
	lastTransferID := ""
	evidenceIDs := []string{}
	txHashes := []string{}
	for _, item := range doc.Items {
		if !item.Transferable {
			continue
		}
		key := IdempotencyKey(plan.ProofRunID, plan.IntentHash, item.AssetID)
		var tr *domain.CryptoAssetTransfer
		for i := range transfers {
			if transfers[i].IdempotencyKey == key {
				tr = &transfers[i]
				break
			}
		}
		if tr == nil {
			allVerified = false
			if failureReason == "" {
				failureReason = "missing_transfer"
				failureStatus = "failed"
			}
			continue
		}
		lastTransferID = tr.ID
		outcome, err := e.verifyTransfer(ctxAdapter, plan, doc, proof, adapter, tv, mode, item, tr, transfers, now)
		if err != nil {
			return zero, err
		}
		if outcome.EvidenceID != "" {
			evidenceIDs = append(evidenceIDs, outcome.EvidenceID)
		}
		if tr.TxHash != "" {
			txHashes = append(txHashes, tr.TxHash)
		}
		if !outcome.Verified {
			allVerified = false
			if outcome.Status == "broadcast" {
				anyUnconfirmed = true
			}
			if failureReason == "" {
				failureReason = outcome.Reason
				failureStatus = outcome.Status
			}
		}
	}
	result.TransferID = lastTransferID
	result.Reason = failureReason
	if allVerified && transferable > 0 {
		result.Verified = true
		result.Status = "verified"
		result.Reason = ""
		extra := map[string]any{
			"transfer_count": transferable,
			"tx_hashes":      txHashes,
			"evidence_ids":   evidenceIDs,
		}
		if err := e.updateProofOutcome(ctx, proof, domain.ProofVerified, mode, "", result, evidenceIDs, extra, now); err != nil {
			return zero, err
		}
		_ = e.appendCryptoEvent(ctx, "crypto_sweep_verified", proof.EngagementID, proof.ID, map[string]any{
			"plan_id":        plan.ID,
			"transfer_count": transferable,
			"tx_hashes":      txHashes,
			"evidence_ids":   evidenceIDs,
			"intent_hash":    plan.IntentHash,
			"plan_hash":      plan.PlanHash,
			"mode":           mode,
		})
		return result, nil
	}
	if anyUnconfirmed && failureStatus == "broadcast" {
		result.Status = "broadcast"
		extra := map[string]any{"evidence_ids": evidenceIDs, "tx_hashes": txHashes}
		if err := e.updateProofOutcome(ctx, proof, domain.ProofBroadcast, mode, failureReason, result, evidenceIDs, extra, now); err != nil {
			return zero, err
		}
		_ = e.appendCryptoEvent(ctx, "crypto_sweep_failed", proof.EngagementID, proof.ID, map[string]any{
			"plan_id": plan.ID, "reason": failureReason, "mode": mode, "evidence_ids": evidenceIDs,
		})
		return result, nil
	}
	result.Status = failureStatus
	if result.Status == "" {
		result.Status = "failed"
	}
	if result.Status == "broadcast" {
		result.Status = "failed"
	}
	extra := map[string]any{"evidence_ids": evidenceIDs, "tx_hashes": txHashes}
	if err := e.updateProofOutcome(ctx, proof, domain.ProofFailed, mode, failureReason, result, evidenceIDs, extra, now); err != nil {
		return zero, err
	}
	_ = e.appendCryptoEvent(ctx, "crypto_sweep_failed", proof.EngagementID, proof.ID, map[string]any{
		"plan_id": plan.ID, "reason": failureReason, "mode": mode, "evidence_ids": evidenceIDs,
	})
	return result, nil
}

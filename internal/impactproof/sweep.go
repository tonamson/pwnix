package impactproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const intentDomainSeparator = "rt-crypto-intent-v1\n"

var intNumberPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// canonicalJSON encodes a value deterministically: object keys sorted
// lexicographically, no insignificant whitespace, and floats rejected.
func canonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("impactproof: canonical json encode: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("impactproof: canonical json decode: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalJSON(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		var sb bytes.Buffer
		enc := json.NewEncoder(&sb)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return fmt.Errorf("impactproof: canonical json string: %w", err)
		}
		buf.Write(bytes.TrimRight(sb.Bytes(), "\n"))
	case json.Number:
		s := v.String()
		if !intNumberPattern.MatchString(s) || s == "-0" {
			return fmt.Errorf("impactproof: canonical json rejects non-integer number %q", s)
		}
		buf.WriteString(s)
	case float64, float32:
		return errors.New("impactproof: canonical json rejects floating point numbers")
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, v[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("impactproof: canonical json unsupported type %T", value)
	}
	return nil
}

// CanonicalIntentJSON returns the canonical JSON bytes of a validated intent.
func CanonicalIntentJSON(intent TransferIntent) ([]byte, error) {
	if err := intent.Validate(); err != nil {
		return nil, err
	}
	return canonicalJSON(intent)
}

// IntentHash computes sha256("rt-crypto-intent-v1\n" + canonical_json(intent)).
func IntentHash(intent TransferIntent) (string, error) {
	canonical, err := CanonicalIntentJSON(intent)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(intentDomainSeparator))
	h.Write(canonical)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeIntentHash is an explicit alias for IntentHash.
func ComputeIntentHash(intent TransferIntent) (string, error) {
	return IntentHash(intent)
}

type planHashInput struct {
	IntentHash  string     `json:"intent_hash"`
	Chain       Chain      `json:"chain"`
	Network     Network    `json:"network"`
	FromAddress string     `json:"from_address"`
	ToAddress   string     `json:"to_address"`
	DryRun      bool       `json:"dry_run"`
	FeePolicy   FeePolicy  `json:"fee_policy"`
	Items       []PlanItem `json:"items"`
}

// ComputePlanHash returns deterministic sha256 over the plan items, order,
// intent hash and effective fee plan. Transient nonce/blockhash values are
// bound per signed transfer, not in the plan hash (approvals bind the intent).
func ComputePlanHash(plan SweepPlan) (string, error) {
	if err := plan.Chain.Validate(); err != nil {
		return "", err
	}
	if err := plan.Network.Validate(); err != nil {
		return "", err
	}
	if !sha256RefPattern.MatchString(plan.IntentHash) {
		return "", fmt.Errorf("impactproof: plan intent_hash must be sha256:<64 lowercase hex>")
	}
	if strings.TrimSpace(plan.FromAddress) == "" || strings.TrimSpace(plan.ToAddress) == "" {
		return "", fmt.Errorf("impactproof: plan from/to addresses are required")
	}
	input := planHashInput{
		IntentHash:  plan.IntentHash,
		Chain:       plan.Chain,
		Network:     plan.Network,
		FromAddress: plan.FromAddress,
		ToAddress:   plan.ToAddress,
		DryRun:      plan.DryRun,
		FeePolicy:   plan.FeePolicy,
		Items:       plan.Items,
	}
	canonical, err := canonicalJSON(input)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// PlanHash is an explicit package-level alias for ComputePlanHash.
func PlanHash(plan SweepPlan) (string, error) {
	return ComputePlanHash(plan)
}

// IdempotencyKey computes sha256(proof_run_id + "\n" + intent_hash + "\n" +
// asset_id) as a sha256:<hex> reference.
func IdempotencyKey(proofRunID, intentHash, assetID string) string {
	h := sha256.New()
	h.Write([]byte(proofRunID))
	h.Write([]byte{'\n'})
	h.Write([]byte(intentHash))
	h.Write([]byte{'\n'})
	h.Write([]byte(assetID))
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

type tokenScopeDocument struct {
	Allowlist []string         `json:"allowlist"`
	Skipped   []CapabilitySkip `json:"skipped"`
	Tokens    []string         `json:"tokens"`
}

// TokenScopeHash hashes the complete token enumeration scope (sorted
// allowlist, discovered token asset IDs and snapshot skips) so approvals bind
// the scope and any truncated/incomplete enumeration is visible.
func TokenScopeHash(snapshot WalletSnapshot, allowlist []string) (string, error) {
	tokens := make([]string, 0, len(snapshot.Tokens))
	seenTokens := map[string]bool{}
	for _, tok := range snapshot.Tokens {
		if err := tok.Validate(); err != nil {
			return "", err
		}
		key := string(tok.AssetKind) + ":" + normalizeAssetIDForKey(tok.AssetKind, tok.AssetID)
		if !seenTokens[key] {
			seenTokens[key] = true
			tokens = append(tokens, key)
		}
	}
	sort.Strings(tokens)
	allow := append([]string(nil), allowlist...)
	for i := range allow {
		allow[i] = strings.TrimSpace(allow[i])
	}
	sort.Strings(allow)
	skips := append([]CapabilitySkip(nil), snapshot.Skipped...)
	sort.Slice(skips, func(i, j int) bool {
		if skips[i].Capability != skips[j].Capability {
			return skips[i].Capability < skips[j].Capability
		}
		return skips[i].Reason < skips[j].Reason
	})
	doc := tokenScopeDocument{Allowlist: allow, Skipped: skips, Tokens: tokens}
	canonical, err := canonicalJSON(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func normalizeAssetIDForKey(kind AssetKind, id string) string {
	switch kind {
	case AssetERC20:
		return strings.ToLower(strings.TrimSpace(id))
	default:
		return strings.TrimSpace(id)
	}
}

// SortPlanItems returns a deterministic copy ordered token-first with native
// last (spec §8.6: EVM native sweep last when token gas depends on native;
// Solana closes token accounts then sweeps SOL). Non-native items sort by
// asset kind, case-insensitive asset id and skip reason.
func SortPlanItems(items []PlanItem) []PlanItem {
	out := append([]PlanItem(nil), items...)
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := out[i], out[j]
		ni := ai.AssetKind == AssetNative
		nj := aj.AssetKind == AssetNative
		if ni != nj {
			return !ni
		}
		if ai.AssetKind != aj.AssetKind {
			return ai.AssetKind < aj.AssetKind
		}
		li := strings.ToLower(ai.AssetID)
		lj := strings.ToLower(aj.AssetID)
		if li != lj {
			return li < lj
		}
		if ai.AssetID != aj.AssetID {
			return ai.AssetID < aj.AssetID
		}
		return ai.SkipReason < aj.SkipReason
	})
	return out
}

func addressEqual(chain Chain, a, b string) bool {
	if chain == ChainEVM {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func assetEqual(chain Chain, kind AssetKind, a, b string) bool {
	if chain == ChainEVM && kind == AssetERC20 {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func validatePlanRequest(ctx context.Context, req PlanRequest, adapter ChainAdapter) error {
	if strings.TrimSpace(req.EngagementID) == "" {
		return fmt.Errorf("impactproof: plan engagement_id is required")
	}
	if strings.TrimSpace(req.ProofRunID) == "" {
		return fmt.Errorf("impactproof: plan proof_run_id is required")
	}
	if err := req.Chain.Validate(); err != nil {
		return err
	}
	if err := req.Network.Validate(); err != nil {
		return err
	}
	if adapter == nil {
		return fmt.Errorf("%w: %s", ErrChainUnsupported, req.Chain)
	}
	if adapter.Chain() != req.Chain {
		return fmt.Errorf("%w: adapter chain %s cannot plan %s", ErrChainUnsupported, adapter.Chain(), req.Chain)
	}
	if strings.TrimSpace(req.From) == "" || strings.TrimSpace(req.To) == "" {
		return fmt.Errorf("impactproof: plan from and to addresses are required")
	}
	validateAddress := func(address string) error {
		if nv, ok := adapter.(NetworkAddressValidator); ok {
			return nv.ValidateAddressForNetwork(ctx, req.Network, address)
		}
		return adapter.ValidateAddress(address)
	}
	if err := validateAddress(req.From); err != nil {
		return err
	}
	if err := validateAddress(req.To); err != nil {
		return err
	}
	if addressEqual(req.Chain, req.From, req.To) {
		return fmt.Errorf("%w: destination must differ from source address", ErrIntentMismatch)
	}
	if err := req.Snapshot.Validate(); err != nil {
		return err
	}
	if req.Snapshot.Chain != req.Chain || req.Snapshot.Network != req.Network {
		return fmt.Errorf("impactproof: snapshot chain/network does not match plan request")
	}
	if !addressEqual(req.Chain, req.Snapshot.Address, req.From) {
		return fmt.Errorf("impactproof: snapshot address does not match plan source")
	}
	if len(req.TokenAllowlist) > 1024 {
		return fmt.Errorf("impactproof: token allowlist exceeds maximum length")
	}
	for _, tok := range req.TokenAllowlist {
		if strings.TrimSpace(tok) == "" || len(tok) > 256 {
			return fmt.Errorf("impactproof: token allowlist entries must be non-empty and <= 256 bytes")
		}
	}
	return nil
}

func invalidPlanItemsReason(items []PlanItem, snapshot WalletSnapshot) error {
	seen := map[string]bool{}
	transferable := 0
	for i, item := range items {
		if err := item.AssetKind.Validate(); err != nil {
			return fmt.Errorf("impactproof: plan item %d: %w", i, err)
		}
		if strings.TrimSpace(item.AssetID) == "" && item.AssetKind != AssetNative && item.AssetKind != AssetBTCUTXO {
			return fmt.Errorf("impactproof: plan item %d requires asset_id", i)
		}
		if err := validateAtomic("plan item amount_atomic", item.AmountAtomic, true); err != nil {
			return fmt.Errorf("impactproof: plan item %d: %w", i, err)
		}
		if err := validateAtomic("plan item balance_before_atomic", item.BalanceBeforeAtomic, true); err != nil {
			return fmt.Errorf("impactproof: plan item %d: %w", i, err)
		}
		if err := validateDecimals("plan item decimals", item.Decimals); err != nil {
			return fmt.Errorf("impactproof: plan item %d: %w", i, err)
		}
		key := string(item.AssetKind) + "\x00" + normalizeAssetIDForKey(item.AssetKind, item.AssetID)
		if seen[key] {
			return fmt.Errorf("impactproof: plan contains duplicate asset item %s %s", item.AssetKind, item.AssetID)
		}
		seen[key] = true
		if item.Transferable {
			transferable++
			if item.AmountAtomic == "0" {
				return fmt.Errorf("impactproof: transferable plan item %s %s has zero amount", item.AssetKind, item.AssetID)
			}
			// A chain cannot transfer an asset kind that does not belong to it.
			switch snapshot.Chain {
			case ChainEVM:
				if item.AssetKind != AssetERC20 && item.AssetKind != AssetNative {
					return fmt.Errorf("impactproof: unsupported asset kind %s on evm", item.AssetKind)
				}
			case ChainSolana:
				if item.AssetKind != AssetSPL && item.AssetKind != AssetNative {
					return fmt.Errorf("impactproof: unsupported asset kind %s on solana", item.AssetKind)
				}
			case ChainBitcoin:
				if item.AssetKind != AssetBTCUTXO && item.AssetKind != AssetNative {
					return fmt.Errorf("impactproof: unsupported asset kind %s on bitcoin", item.AssetKind)
				}
			}
		} else if strings.TrimSpace(item.SkipReason) == "" {
			return fmt.Errorf("impactproof: non-transferable plan item %s %s requires skip_reason", item.AssetKind, item.AssetID)
		}
	}
	if transferable > DefaultMaxTransfersPerPlan {
		return fmt.Errorf("impactproof: plan has %d transferable items, exceeding max transfers %d", transferable, DefaultMaxTransfersPerPlan)
	}
	return nil
}

func validateReturnedFeePolicy(requested, returned FeePolicy) (FeePolicy, error) {
	normReturned, err := NormalizeFeePolicy(returned)
	if err != nil {
		return FeePolicy{}, err
	}
	if normReturned.MaxFeeAtomic != requested.MaxFeeAtomic ||
		normReturned.MaxPriorityFeeAtomic != requested.MaxPriorityFeeAtomic ||
		normReturned.MaxTotalFeeAtomic != requested.MaxTotalFeeAtomic ||
		normReturned.MaxFeePercent != requested.MaxFeePercent ||
		normReturned.MaxSatPerVbyte != requested.MaxSatPerVbyte {
		return FeePolicy{}, fmt.Errorf("impactproof: adapter changed fee policy caps")
	}
	normRequested, err := NormalizeFeePolicy(requested)
	if err != nil {
		return FeePolicy{}, err
	}
	if strings.TrimSpace(normReturned.ReserveAtomic) == "" {
		normReturned.ReserveAtomic = normRequested.ReserveAtomic
	}
	return normReturned, nil
}

// Plan validates the request and snapshot, delegates chain-specific item
// planning (fee estimation, simulation, rent/UTXO selection) to the adapter,
// canonicalizes ordering and hashes, and persists the plan/items. No approval
// is created or consumed and no transaction is signed.
func (e *Executor) Plan(ctx context.Context, req PlanRequest) (SweepPlan, error) {
	var zero SweepPlan
	if e == nil || e.Store == nil {
		return zero, errors.New("impactproof: executor store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	adapter := e.Adapters[req.Chain]
	ctxWithAdapter := WithAdapterContext(ctx, AdapterContext{EngagementID: req.EngagementID, Chain: req.Chain, Network: req.Network})
	if err := validatePlanRequest(ctxWithAdapter, req, adapter); err != nil {
		return zero, err
	}
	if _, err := e.Store.GetEngagement(ctx, req.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("impactproof: engagement %q not found", req.EngagementID)
		}
		return zero, err
	}
	proof, err := e.Store.GetCryptoProofRun(ctx, req.ProofRunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("impactproof: proof run %q not found", req.ProofRunID)
		}
		return zero, err
	}
	if proof.EngagementID != req.EngagementID {
		return zero, fmt.Errorf("%w: proof run does not belong to engagement", ErrIntentMismatch)
	}
	if proof.Chain != domain.Chain(req.Chain) || proof.Network != domain.Network(req.Network) {
		return zero, fmt.Errorf("%w: proof run chain/network does not match plan", ErrIntentMismatch)
	}
	policy, err := NormalizeFeePolicy(req.FeePolicy)
	if err != nil {
		return zero, err
	}
	reserve := EffectiveNativeReserve(req.Chain, req.Network, policy)
	if reserve != "" {
		policy.ReserveAtomic = reserve
	}
	tokenScopeHash, err := TokenScopeHash(req.Snapshot, req.TokenAllowlist)
	if err != nil {
		return zero, err
	}
	now := e.nowUTC()
	planID := "plan_" + uuid.NewString()
	prelim := TransferIntent{
		EngagementID:        req.EngagementID,
		ProofRunID:          req.ProofRunID,
		Chain:               req.Chain,
		Network:             req.Network,
		FromAddress:         req.From,
		ToAddress:           req.To,
		Assets:              []AssetAmount{},
		NativeReserveAtomic: reserve,
		FeePolicy:           policy,
		TokenScopeHash:      tokenScopeHash,
		CreatedAt:           now,
	}
	adapterPlan, err := adapter.PlanSweep(ctxWithAdapter, SweepRequest{
		PlanID:       planID,
		Intent:       prelim,
		Snapshot:     req.Snapshot,
		Destination:  req.To,
		FeePolicy:    policy,
		MaxTransfers: DefaultMaxTransfersPerPlan,
		DryRun:       req.DryRun,
	})
	if err != nil {
		return zero, err
	}
	if adapterPlan.Chain != req.Chain || adapterPlan.Network != req.Network {
		return zero, fmt.Errorf("impactproof: adapter plan chain/network mismatch")
	}
	if !addressEqual(req.Chain, adapterPlan.FromAddress, req.From) {
		return zero, fmt.Errorf("%w: adapter plan source address mismatch", ErrIntentMismatch)
	}
	if !addressEqual(req.Chain, adapterPlan.ToAddress, req.To) {
		return zero, fmt.Errorf("%w: adapter plan destination address mismatch", ErrIntentMismatch)
	}
	effectivePolicy, err := validateReturnedFeePolicy(policy, adapterPlan.FeePolicy)
	if err != nil {
		return zero, err
	}
	items := SortPlanItems(adapterPlan.Items)
	if err := invalidPlanItemsReason(items, req.Snapshot); err != nil {
		return zero, err
	}
	assets := make([]AssetAmount, 0, len(items))
	for _, item := range items {
		if !item.Transferable {
			continue
		}
		assets = append(assets, AssetAmount{
			AssetKind:    item.AssetKind,
			AssetID:      item.AssetID,
			AmountAtomic: item.AmountAtomic,
			Decimals:     item.Decimals,
		})
	}
	finalReserve := effectivePolicy.ReserveAtomic
	if finalReserve == "" {
		finalReserve = reserve
	}
	intent := TransferIntent{
		EngagementID:        req.EngagementID,
		ProofRunID:          req.ProofRunID,
		Chain:               req.Chain,
		Network:             req.Network,
		FromAddress:         adapterPlan.FromAddress,
		ToAddress:           adapterPlan.ToAddress,
		Assets:              assets,
		NativeReserveAtomic: finalReserve,
		FeePolicy:           effectivePolicy,
		TokenScopeHash:      tokenScopeHash,
		CreatedAt:           now,
	}
	intentHash, err := IntentHash(intent)
	if err != nil {
		return zero, err
	}
	finalPlan := SweepPlan{
		ID:          planID,
		ProofRunID:  req.ProofRunID,
		Chain:       req.Chain,
		Network:     req.Network,
		FromAddress: adapterPlan.FromAddress,
		ToAddress:   adapterPlan.ToAddress,
		Items:       items,
		IntentHash:  intentHash,
		FeePolicy:   effectivePolicy,
		DryRun:      req.DryRun,
	}
	planHash, err := ComputePlanHash(finalPlan)
	if err != nil {
		return zero, err
	}
	finalPlan.PlanHash = planHash
	if err := e.persistPlan(ctx, req, proof, finalPlan, intent, tokenScopeHash, now); err != nil {
		return zero, err
	}
	transferableCount := 0
	for _, item := range finalPlan.Items {
		if item.Transferable {
			transferableCount++
		}
	}
	if err := e.appendCryptoEvent(ctx, "crypto_sweep_planned", req.EngagementID, req.ProofRunID, map[string]any{
		"plan_id":        finalPlan.ID,
		"chain":          string(finalPlan.Chain),
		"network":        string(finalPlan.Network),
		"intent_hash":    finalPlan.IntentHash,
		"plan_hash":      finalPlan.PlanHash,
		"item_count":     len(finalPlan.Items),
		"transfer_count": transferableCount,
	}); err != nil {
		return zero, err
	}
	return finalPlan, nil
}

func transferStateFromTransfer(t domain.CryptoAssetTransfer) TransferState {
	return TransferState{
		TransferID:          t.ID,
		Status:              string(t.Status),
		TxHash:              t.TxHash,
		RawSignedArtifactID: t.RawSignedArtifactID,
		Confirmations:       int(t.Confirmations),
		SkipReason:          t.SkipReason,
	}
}

func findTransferItem(doc planDocument, t domain.CryptoAssetTransfer) (PlanItem, bool) {
	return planItemForAsset(doc.Items, AssetKind(t.AssetKind), t.AssetID)
}

// Broadcast submits a previously signed raw transaction. The same raw bytes
// are idempotent (no second tx); changed bytes or a duplicate nonce fail with
// ErrTxConflict/ErrNonceConflict; dry-run payloads always fail with ErrDryRun.
// The tx hash is persisted only from a successful broadcast response or chain
// lookup, never from local signing alone.
func (e *Executor) Broadcast(ctx context.Context, planID string, signed SignedTransaction) (TransferState, error) {
	var zero TransferState
	if e == nil || e.Store == nil {
		return zero, errors.New("impactproof: executor store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	plan, doc, _, _, err := e.loadPlanDocument(ctx, planID)
	if err != nil {
		return zero, err
	}
	adapter := e.Adapters[Chain(plan.Chain)]
	if adapter == nil {
		return zero, fmt.Errorf("%w: %s", ErrChainUnsupported, plan.Chain)
	}
	if doc.DryRun {
		return zero, fmt.Errorf("%w: plan %s is dry_run and cannot broadcast", ErrDryRun, plan.ID)
	}
	if len(signed.Raw) == 0 {
		return zero, fmt.Errorf("%w: signed raw transaction is required", ErrIntentMismatch)
	}
	if signed.IntentHash != plan.IntentHash {
		return zero, fmt.Errorf("%w: signed intent hash does not match plan", ErrIntentMismatch)
	}
	if err := validateAtomic("signed fee_atomic", signed.FeeAtomic, true); err != nil {
		return zero, err
	}
	transfers, err := e.Store.ListCryptoTransfersByProofRun(ctx, plan.ProofRunID)
	if err != nil {
		return zero, err
	}
	rawHash := sha256RefBytes(signed.Raw)
	var target *domain.CryptoAssetTransfer
	for i := range transfers {
		t := &transfers[i]
		if t.PlanID == plan.ID && t.SignedTxSHA256 == rawHash {
			target = t
			break
		}
	}
	if target == nil {
		// A different raw payload was presented. Detect changed-bytes
		// double-spend against the reserved nonce/blockhash or active transfer
		// for this plan.
		for i := range transfers {
			t := transfers[i]
			if t.PlanID != plan.ID {
				continue
			}
			if t.Status == domain.TransferSigned || t.Status == domain.TransferBroadcast || t.Status == domain.TransferConfirmed {
				if signed.NonceOrBlockhash == "" || t.NonceOrBlockhash == signed.NonceOrBlockhash {
					return zero, fmt.Errorf("%w: signed bytes differ from reserved transfer %s", ErrTxConflict, t.ID)
				}
			}
		}
		if signed.NonceOrBlockhash != "" {
			for i := range transfers {
				t := transfers[i]
				if t.PlanID == plan.ID {
					continue
				}
				if (t.Status == domain.TransferSigned || t.Status == domain.TransferBroadcast || t.Status == domain.TransferConfirmed) &&
					t.NonceOrBlockhash == signed.NonceOrBlockhash && t.Chain == domain.Chain(plan.Chain) &&
					t.Network == domain.Network(plan.Network) &&
					addressEqual(Chain(plan.Chain), t.FromAddress, plan.FromAddress) {
					return zero, fmt.Errorf("%w: nonce/blockhash already reserved", ErrNonceConflict)
				}
			}
		}
		// Idempotent duplicate plan with the same signed bytes/content hash.
		for i := range transfers {
			t := &transfers[i]
			if t.SignedTxSHA256 == rawHash && t.ProofRunID == plan.ProofRunID {
				if t.SkipReason == "dry_run" {
					return zero, fmt.Errorf("%w: dry-run payload cannot broadcast", ErrDryRun)
				}
				if t.Status == domain.TransferBroadcast || t.Status == domain.TransferConfirmed {
					return transferStateFromTransfer(*t), nil
				}
				if t.Status == domain.TransferSigned {
					target = t
					break
				}
			}
		}
		if target == nil {
			return zero, fmt.Errorf("%w: signed payload does not match a reserved transfer", ErrTxConflict)
		}
	}
	item, found := findTransferItem(doc, *target)
	if !found || !item.Transferable {
		return zero, fmt.Errorf("%w: transfer asset not found in plan", ErrIntentMismatch)
	}
	if err := transferMatchesItem(plan, item, *target); err != nil {
		return zero, err
	}
	if target.SkipReason == "dry_run" {
		return zero, fmt.Errorf("%w: dry-run signed payload cannot broadcast", ErrDryRun)
	}
	switch target.Status {
	case domain.TransferBroadcast, domain.TransferConfirmed:
		return transferStateFromTransfer(*target), nil
	case domain.TransferSigned:
		// proceed
	case domain.TransferFailed:
		if target.SkipReason == "blockhash_expired" {
			return zero, fmt.Errorf("%w: blockhash expired; re-sign same intent", ErrBlockhashExpired)
		}
		return zero, fmt.Errorf("%w: transfer %s is not in a broadcastable state", ErrTxConflict, target.ID)
	default:
		return zero, fmt.Errorf("%w: transfer %s is not signed", ErrTxConflict, target.ID)
	}
	if signed.Hash == "" {
		return zero, fmt.Errorf("%w: signed tx hash is required", ErrIntentMismatch)
	}
	ctxAdapter := WithAdapterContext(ctx, AdapterContext{
		EngagementID: plan.EngagementID,
		Chain:        Chain(plan.Chain),
		Network:      Network(plan.Network),
	})
	if tv, ok := adapter.(TransactionVerifier); ok {
		decoded, derr := tv.DecodeRawTransaction(ctxAdapter, Network(plan.Network), signed.Raw)
		if derr != nil {
			return zero, fmt.Errorf("%w: %v", ErrIntentMismatch, derr)
		}
		check := signed
		check.NonceOrBlockhash = target.NonceOrBlockhash
		check.FeeAtomic = target.FeeAmountAtomic
		if verr := validateDecodedForItem(plan, doc, item, check, decoded); verr != nil {
			return zero, fmt.Errorf("%w: %v", ErrTxConflict, verr)
		}
	}
	if signed.FeeAtomic != target.FeeAmountAtomic {
		return zero, fmt.Errorf("%w: signed fee does not match reserved transfer", ErrIntentMismatch)
	}
	totalFee, err := activeTransferFeeTotal(transfers, target.ID, target.FeeAmountAtomic)
	if err != nil {
		return zero, err
	}
	if err := CheckFeeTotalCaps(doc.Intent.FeePolicy, totalFee, doc.Snapshot.NativeAtomic); err != nil {
		_ = e.markTransferFailed(ctx, target, skipReasonForConflict(err), e.nowUTC())
		return zero, err
	}
	now := e.nowUTC()
	payload := SignedTransaction{
		Raw:              append([]byte(nil), signed.Raw...),
		Hash:             signed.Hash,
		NonceOrBlockhash: target.NonceOrBlockhash,
		FeeAtomic:        target.FeeAmountAtomic,
		IntentHash:       plan.IntentHash,
	}
	txHash, err := adapter.Broadcast(ctxAdapter, payload)
	if err != nil {
		if errors.Is(err, ErrBlockhashExpired) {
			_ = e.markTransferFailed(ctx, target, "blockhash_expired", now)
			_ = e.updatePlanStatus(ctx, plan, now)
			_ = e.appendCryptoEvent(ctx, "crypto_sweep_failed", plan.EngagementID, plan.ProofRunID, map[string]any{
				"plan_id": plan.ID, "transfer_id": target.ID, "reason": "blockhash_expired",
				"intent_hash": plan.IntentHash, "plan_hash": plan.PlanHash,
			})
			return zero, fmt.Errorf("%w: %v", ErrBlockhashExpired, err)
		}
		if errors.Is(err, ErrDryRun) {
			return zero, fmt.Errorf("%w: %v", ErrDryRun, err)
		}
		if errors.Is(err, ErrNonceConflict) || errors.Is(err, ErrTxConflict) {
			_ = e.markTransferFailed(ctx, target, skipReasonForConflict(err), now)
			_ = e.updatePlanStatus(ctx, plan, now)
			_ = e.appendCryptoEvent(ctx, "crypto_sweep_failed", plan.EngagementID, plan.ProofRunID, map[string]any{
				"plan_id": plan.ID, "transfer_id": target.ID, "reason": skipReasonForConflict(err),
				"intent_hash": plan.IntentHash, "plan_hash": plan.PlanHash,
			})
			return zero, err
		}
		// Uncertain transport/broadcast failure: keep status signed and no tx
		// hash so the caller can retry the exact same raw bytes.
		_ = e.appendCryptoEvent(ctx, "crypto_sweep_failed", plan.EngagementID, plan.ProofRunID, map[string]any{
			"plan_id": plan.ID, "transfer_id": target.ID, "reason": "broadcast_uncertain",
			"intent_hash": plan.IntentHash, "plan_hash": plan.PlanHash,
		})
		return zero, err
	}
	txHashStr := string(txHash)
	if strings.TrimSpace(txHashStr) == "" {
		return zero, fmt.Errorf("%w: broadcast returned empty tx hash", ErrTxConflict)
	}
	if tv, ok := adapter.(TransactionVerifier); ok {
		decoded, derr := tv.DecodeRawTransaction(ctxAdapter, Network(plan.Network), signed.Raw)
		if derr != nil {
			return zero, fmt.Errorf("%w: %v", ErrIntentMismatch, derr)
		}
		if !hashEqual(Chain(plan.Chain), decoded.Hash, txHashStr) {
			return zero, fmt.Errorf("%w: broadcast tx hash does not match signed raw transaction", ErrTxConflict)
		}
		if !hashEqual(Chain(plan.Chain), decoded.Hash, signed.Hash) {
			return zero, fmt.Errorf("%w: signed tx hash does not match signed raw transaction", ErrTxConflict)
		}
	}
	if !hashEqual(Chain(plan.Chain), signed.Hash, txHashStr) {
		return zero, fmt.Errorf("%w: broadcast tx hash does not match signed hash", ErrTxConflict)
	}
	broadcastNonce := target.NonceOrBlockhash
	target.Status = domain.TransferBroadcast
	target.TxHash = txHashStr
	target.SkipReason = ""
	target.BlockNumber = 0
	target.Confirmations = 0
	if Chain(plan.Chain) == ChainSolana {
		// The Task 2 partial unique nonce index is global across chains. A
		// Solana multi-transfer sweep legitimately signs several transactions
		// with the same recent blockhash; keep the blockhash while signed and
		// release the index slot on broadcast (raw tx/evidence retain it).
		target.NonceOrBlockhash = ""
	}
	target.UpdatedAt = now
	if err := e.Store.UpdateCryptoTransfer(ctx, *target); err != nil {
		mapped := mapStoreConflict(err)
		if errors.Is(mapped, ErrTxConflict) {
			_ = e.markTransferFailed(ctx, target, "tx_conflict", now)
		}
		return zero, mapped
	}
	if cap, cerr := e.Store.GetEvidenceCapture(ctx, target.EvidenceID); cerr == nil {
		if err := e.appendCaptureCustody(ctx, *cap, domain.EvidenceCustodyBroadcast, map[string]any{
			"plan_id":            plan.ID,
			"transfer_id":        target.ID,
			"tx_hash":            txHashStr,
			"intent_hash":        plan.IntentHash,
			"plan_hash":          plan.PlanHash,
			"signed_tx_sha":      target.SignedTxSHA256,
			"fee_atomic":         target.FeeAmountAtomic,
			"nonce_or_blockhash": broadcastNonce,
		}, now); err != nil {
			return zero, err
		}
	}
	if err := e.updatePlanStatus(ctx, plan, now); err != nil {
		return zero, err
	}
	if Network(plan.Network) != NetworkMainnet {
		_ = e.updateProofRun(ctx, plan.ProofRunID, func(p *domain.CryptoProofRun) error {
			if p.Status != domain.ProofVerified && p.Status != domain.ProofFailed && p.Status != domain.ProofBlocked {
				p.Status = domain.ProofBroadcast
			}
			return nil
		}, now)
	}
	if err := e.appendCryptoEvent(ctx, "crypto_sweep_broadcast", plan.EngagementID, plan.ProofRunID, map[string]any{
		"plan_id":       plan.ID,
		"transfer_id":   target.ID,
		"tx_hash":       txHashStr,
		"intent_hash":   plan.IntentHash,
		"plan_hash":     plan.PlanHash,
		"signed_tx_sha": target.SignedTxSHA256,
		"artifact_id":   target.RawSignedArtifactID,
		"fee_atomic":    target.FeeAmountAtomic,
	}); err != nil {
		return zero, err
	}
	return transferStateFromTransfer(*target), nil
}

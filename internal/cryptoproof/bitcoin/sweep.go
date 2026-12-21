package bitcoin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	maxBitcoinInputsPerTx = 200
	bitcoinDustP2PKH      = int64(546)
	bitcoinDustP2WPKH     = int64(294)
	rbfDisabledMinSeq     = uint32(0xfffffffe)
)

type btcUTXO struct {
	TxID       string
	Vout       uint32
	AmountSats int64
}

func btcProviderContext(ctx context.Context) context.Context {
	if cryptoproof.EngagementIDFromContext(ctx) == "" {
		if ac, ok := impactproof.AdapterContextFromContext(ctx); ok && ac.EngagementID != "" {
			return cryptoproof.WithEngagementID(ctx, ac.EngagementID)
		}
	}
	return ctx
}

// btcRequestContext enriches ctx with request routing context when a direct
// caller did not attach an engagement ID. Existing explicit context values
// win.
func btcRequestContext(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if cryptoproof.EngagementIDFromContext(ctx) != "" {
		return ctx
	}
	ac, _ := impactproof.AdapterContextFromContext(ctx)
	if strings.TrimSpace(ac.EngagementID) != "" {
		return ctx
	}
	id := strings.TrimSpace(engagementID)
	if id == "" {
		return ctx
	}
	ac.EngagementID = id
	if ac.Chain == "" {
		ac.Chain = chain
	}
	if ac.Network == "" {
		ac.Network = network
	}
	return impactproof.WithAdapterContext(ctx, ac)
}

func (a *Adapter) openSweepRPC(ctx context.Context, network impactproof.Network, kind cryptoproof.EndpointKind) (cryptoproof.JSONRPC, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	pctx := btcProviderContext(ctx)
	if kind == cryptoproof.EndpointVerifier {
		if a.cfg.VerifierRPCClient != nil {
			return a.cfg.VerifierRPCClient, func() {}, nil
		}
		if a.cfg.VerifierEndpointProvider != nil {
			factory := &cryptoproof.Factory{Endpoints: a.cfg.VerifierEndpointProvider, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now, BasicAuth: a.cfg.BasicAuth}
			rpc, err := factory.Client(pctx, impactproof.ChainBitcoin, network, cryptoproof.EndpointVerifier)
			if err != nil {
				return nil, nil, err
			}
			return rpc, func() { _ = rpc.Close() }, nil
		}
		if strings.TrimSpace(a.cfg.VerifierRPC) != "" {
			provider := cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{URL: a.cfg.VerifierRPC, ExpectedChain: a.cfg.ExpectedChain, Ref: "verifier-config"}}
			factory := &cryptoproof.Factory{Endpoints: provider, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now, BasicAuth: a.cfg.BasicAuth}
			rpc, err := factory.Client(pctx, impactproof.ChainBitcoin, network, cryptoproof.EndpointVerifier)
			if err != nil {
				return nil, nil, err
			}
			return rpc, func() { _ = rpc.Close() }, nil
		}
		if network != impactproof.NetworkLabLocal {
			return nil, nil, fmt.Errorf("%w: independent verifier RPC not configured", impactproof.ErrVerifierRequired)
		}
		kind = cryptoproof.EndpointExecution
	}
	if a.cfg.RPCClient != nil {
		return a.cfg.RPCClient, func() {}, nil
	}
	endpoints := a.endpoints
	if endpoints == nil && strings.TrimSpace(a.cfg.RPC) != "" {
		endpoints = cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{URL: a.cfg.RPC, ExpectedChain: a.cfg.ExpectedChain, Ref: "config"}}
	}
	factory := &cryptoproof.Factory{Endpoints: endpoints, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now, BasicAuth: a.cfg.BasicAuth}
	rpc, err := factory.Client(pctx, impactproof.ChainBitcoin, network, cryptoproof.EndpointExecution)
	if err != nil {
		return nil, nil, err
	}
	return rpc, func() { _ = rpc.Close() }, nil
}

func (a *Adapter) verifierMode(ctx context.Context, network impactproof.Network) string {
	if a == nil {
		return impactproof.VerificationModeDecodeOnly
	}
	if a.cfg.VerifierRPCClient != nil {
		return impactproof.VerificationModeIndependentRPC
	}
	if a.cfg.VerifierEndpointProvider != nil {
		pctx := btcProviderContext(ctx)
		vep, verr := a.cfg.VerifierEndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainBitcoin, network, cryptoproof.EndpointVerifier)
		if verr != nil || strings.TrimSpace(vep.URL) == "" {
			if network == impactproof.NetworkLabLocal {
				return impactproof.VerificationModeSharedNode
			}
			return impactproof.VerificationModeDecodeOnly
		}
		if a.cfg.EndpointProvider != nil {
			if eep, eerr := a.cfg.EndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainBitcoin, network, cryptoproof.EndpointExecution); eerr == nil &&
				strings.EqualFold(strings.TrimSpace(eep.URL), strings.TrimSpace(vep.URL)) {
				if network == impactproof.NetworkLabLocal {
					return impactproof.VerificationModeSharedNode
				}
				return impactproof.VerificationModeDecodeOnly
			}
		}
		return impactproof.VerificationModeIndependentRPC
	}
	if strings.TrimSpace(a.cfg.VerifierRPC) != "" {
		execURL := strings.TrimSpace(a.cfg.RPC)
		if execURL == "" && a.cfg.EndpointProvider != nil {
			pctx := btcProviderContext(ctx)
			if ep, err := a.cfg.EndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainBitcoin, network, cryptoproof.EndpointExecution); err == nil {
				execURL = strings.TrimSpace(ep.URL)
			}
		}
		if execURL != "" && strings.EqualFold(execURL, strings.TrimSpace(a.cfg.VerifierRPC)) {
			if network == impactproof.NetworkLabLocal {
				return impactproof.VerificationModeSharedNode
			}
			return impactproof.VerificationModeDecodeOnly
		}
		return impactproof.VerificationModeIndependentRPC
	}
	if network == impactproof.NetworkLabLocal {
		return impactproof.VerificationModeSharedNode
	}
	return impactproof.VerificationModeDecodeOnly
}

func (a *Adapter) VerifierMode(ctx context.Context, network impactproof.Network) string {
	return a.verifierMode(ctx, network)
}

func (a *Adapter) verifyBtcChain(ctx context.Context, rpc cryptoproof.JSONRPC, network impactproof.Network) error {
	expected, err := a.expectedChainForNetwork(ctx, btcEngagementIDFromContext(ctx), network)
	if err != nil {
		return err
	}
	var info struct {
		Chain string `json:"chain"`
	}
	if err := rpc.Call(ctx, "getblockchaininfo", nil, &info); err != nil {
		return fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	actual := normalizeBitcoinChain(info.Chain)
	if actual == "" || actual != expected {
		return fmt.Errorf("bitcoin: rpc chain %q does not match expected chain %q", info.Chain, expected)
	}
	return nil
}

func (a *Adapter) listUTXOs(ctx context.Context, rpc cryptoproof.JSONRPC, address string) ([]btcUTXO, error) {
	var raw json.RawMessage
	if err := rpc.Call(ctx, "listunspent", []any{1, 9999999, []string{address}}, &raw); err != nil {
		return nil, err
	}
	var entries []struct {
		TxID      string    `json:"txid"`
		Vout      uint32    `json:"vout"`
		Amount    btcAmount `json:"amount"`
		Spendable *bool     `json:"spendable"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("bitcoin: malformed listunspent response")
	}
	out := make([]btcUTXO, 0, len(entries))
	for _, e := range entries {
		if e.Spendable != nil && !*e.Spendable {
			continue
		}
		if strings.TrimSpace(e.TxID) == "" || e.Amount.sats == nil || !e.Amount.sats.IsInt64() || e.Amount.sats.Sign() <= 0 {
			return nil, fmt.Errorf("bitcoin: invalid listunspent entry")
		}
		out = append(out, btcUTXO{TxID: strings.ToLower(strings.TrimSpace(e.TxID)), Vout: e.Vout, AmountSats: e.Amount.sats.Int64()})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TxID != out[j].TxID {
			return out[i].TxID < out[j].TxID
		}
		return out[i].Vout < out[j].Vout
	})
	return out, nil
}

func parseSatPerVB(s string) (*big.Rat, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return nil, fmt.Errorf("bitcoin: invalid fee rate")
	}
	rat, ok := new(big.Rat).SetString(s)
	if !ok || rat.Sign() < 0 {
		return nil, fmt.Errorf("bitcoin: invalid fee rate")
	}
	return rat, nil
}

func feeSatsForVsize(rate *big.Rat, vsize int64) (*big.Int, error) {
	if rate == nil || rate.Sign() < 0 || vsize <= 0 {
		return nil, fmt.Errorf("bitcoin: invalid fee computation input")
	}
	num := new(big.Int).Mul(rate.Num(), big.NewInt(vsize))
	q, rem := new(big.Int).QuoRem(num, rate.Denom(), new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return q, nil
}

func estimateBitcoinVsize(numInputs int, segwitInput bool, outScriptLen int) int64 {
	if numInputs <= 0 {
		return 0
	}
	base := int64(4 + 4 + 1 + 1) // version, locktime, input/output varint counts
	if segwitInput {
		base += int64(numInputs) * 41
	} else {
		base += int64(numInputs) * 148
	}
	base += int64(8 + 1 + outScriptLen)
	if segwitInput {
		weight := base*4 + 2 + int64(numInputs)*108
		return (weight + 3) / 4
	}
	return base
}

func bitcoinDustThreshold(addr btcutil.Address) int64 {
	switch addr.(type) {
	case *btcutil.AddressWitnessPubKeyHash:
		return bitcoinDustP2WPKH
	default:
		return bitcoinDustP2PKH
	}
}

func (a *Adapter) resolveFeeRate(ctx context.Context, rpc cryptoproof.JSONRPC, snapshot impactproof.WalletSnapshot, policy impactproof.FeePolicy) (*big.Rat, error) {
	rateStr := strings.TrimSpace(snapshot.FeeRateSatPerVB)
	if rateStr == "" {
		rateStr = strings.TrimSpace(a.cfg.FeeRateSatPerVB)
	}
	if rateStr == "" {
		var feeResult struct {
			Feerate json.RawMessage `json:"feerate"`
		}
		if err := rpc.Call(ctx, "estimatesmartfee", []any{2}, &feeResult); err != nil {
			return nil, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
		}
		if len(bytes.TrimSpace(feeResult.Feerate)) == 0 || bytes.Equal(bytes.TrimSpace(feeResult.Feerate), []byte("null")) {
			return nil, fmt.Errorf("%w: bitcoin fee estimate unavailable", impactproof.ErrInspectionIncomplete)
		}
		parsed, err := parseFeeRate(feeResult.Feerate)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
		}
		rateStr = parsed
	}
	rate, err := parseSatPerVB(rateStr)
	if err != nil {
		return nil, err
	}
	norm, err := impactproof.NormalizeFeePolicy(policy)
	if err != nil {
		return nil, err
	}
	capRat := big.NewRat(int64(norm.MaxSatPerVbyte), 1)
	if rate.Cmp(capRat) > 0 {
		return nil, fmt.Errorf("%w: fee rate %s sat/vB exceeds max_sat_per_vbyte %d", impactproof.ErrFeeCapExceeded, rateStr, norm.MaxSatPerVbyte)
	}
	return rate, nil
}

// btcBatchFingerprint derives a deterministic asset_id from the exact sorted
// input outpoint set of a batch. DecodeRawTransaction can recompute the same
// fingerprint from the signed transaction without any plan/RPC context, so
// batched (>200 UTXO) plans validate consistently at sign, broadcast and
// verify time.
func btcBatchFingerprint(batch []btcUTXO) string {
	sorted := append([]btcUTXO(nil), batch...)
	sort.Slice(sorted, func(i, j int) bool {
		if !strings.EqualFold(sorted[i].TxID, sorted[j].TxID) {
			return strings.ToLower(sorted[i].TxID) < strings.ToLower(sorted[j].TxID)
		}
		return sorted[i].Vout < sorted[j].Vout
	})
	h := sha256.New()
	for _, u := range sorted {
		_, _ = h.Write([]byte(strings.ToLower(u.TxID)))
		_, _ = h.Write([]byte{':'})
		_, _ = h.Write([]byte(strconv.FormatUint(uint64(u.Vout), 10)))
		_, _ = h.Write([]byte{'\n'})
	}
	return "batch:" + hex.EncodeToString(h.Sum(nil))
}

func btcBatchAssetID(batch []btcUTXO, totalBatches int) string {
	if totalBatches <= 1 {
		return ""
	}
	return btcBatchFingerprint(batch)
}

func splitBTCBatches(utxos []btcUTXO) [][]btcUTXO {
	if len(utxos) == 0 {
		return nil
	}
	var batches [][]btcUTXO
	for start := 0; start < len(utxos); start += maxBitcoinInputsPerTx {
		end := start + maxBitcoinInputsPerTx
		if end > len(utxos) {
			end = len(utxos)
		}
		batches = append(batches, utxos[start:end])
	}
	return batches
}

func selectBTCBatch(batches [][]btcUTXO, assetID string) ([]btcUTXO, error) {
	if len(batches) == 0 {
		return nil, fmt.Errorf("%w: no UTXOs available", impactproof.ErrIntentMismatch)
	}
	if assetID == "" {
		if len(batches) != 1 {
			return nil, fmt.Errorf("%w: batched bitcoin plan requires batch asset id", impactproof.ErrIntentMismatch)
		}
		return batches[0], nil
	}
	if !strings.HasPrefix(assetID, "batch:") {
		return nil, fmt.Errorf("%w: invalid bitcoin batch asset id", impactproof.ErrIntentMismatch)
	}
	for _, batch := range batches {
		if btcBatchFingerprint(batch) == assetID {
			return batch, nil
		}
	}
	return nil, fmt.Errorf("%w: bitcoin batch asset id does not match available UTXOs", impactproof.ErrIntentMismatch)
}

func btcBatchFingerprintForTx(tx *wire.MsgTx) string {
	inputs := make([]btcUTXO, 0, len(tx.TxIn))
	for _, in := range tx.TxIn {
		inputs = append(inputs, btcUTXO{TxID: in.PreviousOutPoint.Hash.String(), Vout: in.PreviousOutPoint.Index})
	}
	return btcBatchFingerprint(inputs)
}

// PlanSweep deterministically sorts UTXOs by txid/vout, spends all supported
// UTXOs to the destination (bounded batches only when input count exceeds one
// tx bound), applies the feerate cap/total fee caps and rejects dust. There is
// no change output, no RBF, no CPFP, no inscriptions/Runes/BRC-20 and no
// coinjoin; Bitcoin has no simulation, so fee/script constraints are validated
// locally.
func (a *Adapter) PlanSweep(ctx context.Context, req impactproof.SweepRequest) (impactproof.SweepPlan, error) {
	var zero impactproof.SweepPlan
	if a == nil {
		return zero, errors.New("bitcoin: adapter is not configured")
	}
	ctx = btcRequestContext(ctx, req.Intent.EngagementID, req.Intent.Chain, req.Intent.Network)
	if req.Intent.Chain != impactproof.ChainBitcoin || req.Snapshot.Chain != impactproof.ChainBitcoin {
		return zero, fmt.Errorf("bitcoin: cannot plan sweep for chain %q/%q", req.Intent.Chain, req.Snapshot.Chain)
	}
	if err := req.Snapshot.Validate(); err != nil {
		return zero, err
	}
	if err := req.Intent.Network.Validate(); err != nil {
		return zero, err
	}
	if req.Snapshot.Network != req.Intent.Network {
		return zero, fmt.Errorf("bitcoin: snapshot network does not match intent network")
	}
	params, err := paramsForNetwork(req.Intent.Network)
	if err != nil {
		return zero, err
	}
	if err := validateBitcoinAddress(req.Snapshot.Address, params); err != nil {
		return zero, err
	}
	if err := validateBitcoinAddress(req.Destination, params); err != nil {
		return zero, err
	}
	if req.Intent.ToAddress != req.Destination {
		return zero, fmt.Errorf("%w: request destination does not match intent", impactproof.ErrIntentMismatch)
	}
	if _, err := a.expectedChainForNetwork(ctx, btcEngagementIDFromContext(ctx), req.Intent.Network); err != nil {
		return zero, err
	}
	policy, err := impactproof.NormalizeFeePolicy(req.FeePolicy)
	if err != nil {
		return zero, err
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, req.Intent.Network, cryptoproof.EndpointExecution)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	if err := a.verifyBtcChain(ctx, rpc, req.Intent.Network); err != nil {
		return zero, err
	}
	destAddr, err := btcutil.DecodeAddress(req.Destination, params)
	if err != nil || destAddr == nil || !destAddr.IsForNet(params) {
		return zero, fmt.Errorf("bitcoin: invalid destination address")
	}
	destScript, err := txscript.PayToAddrScript(destAddr)
	if err != nil {
		return zero, fmt.Errorf("bitcoin: build destination script failed")
	}
	utxos, err := a.listUTXOs(ctx, rpc, req.Snapshot.Address)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	if len(utxos) == 0 {
		return impactproof.SweepPlan{
			ID: req.PlanID, ProofRunID: req.Intent.ProofRunID, Chain: impactproof.ChainBitcoin, Network: req.Intent.Network,
			FromAddress: req.Snapshot.Address, ToAddress: req.Destination,
			Items: []impactproof.PlanItem{{
				AssetKind: impactproof.AssetBTCUTXO, AssetID: "", Symbol: cryptoproof.NativeSymbol(impactproof.ChainBitcoin), Decimals: 8,
				AmountAtomic: "0", BalanceBeforeAtomic: "0", Transferable: false, SkipReason: cryptoproof.ReasonZeroBalance,
			}},
			FeePolicy: policy, DryRun: req.DryRun,
		}, nil
	}
	rate, err := a.resolveFeeRate(ctx, rpc, req.Snapshot, policy)
	if err != nil {
		return zero, err
	}
	// Determine source address type for input vsize estimation.
	srcAddr, serr := btcutil.DecodeAddress(req.Snapshot.Address, params)
	if serr != nil {
		return zero, fmt.Errorf("bitcoin: invalid source address")
	}
	_, sourceSegwit := srcAddr.(*btcutil.AddressWitnessPubKeyHash)
	dust := bitcoinDustThreshold(destAddr)
	batches := splitBTCBatches(utxos)
	items := make([]impactproof.PlanItem, 0, len(batches))
	totalAll := new(big.Int)
	feeAll := new(big.Int)
	for _, batch := range batches {
		batchTotal := int64(0)
		for _, u := range batch {
			batchTotal += u.AmountSats
		}
		totalBig := big.NewInt(batchTotal)
		totalAll.Add(totalAll, totalBig)
		vsize := estimateBitcoinVsize(len(batch), sourceSegwit, len(destScript))
		feeBig, ferr := feeSatsForVsize(rate, vsize)
		if ferr != nil {
			return zero, ferr
		}
		assetID := btcBatchAssetID(batch, len(batches))
		if !feeBig.IsInt64() {
			return zero, fmt.Errorf("%w: bitcoin fee overflows", impactproof.ErrFeeCapExceeded)
		}
		fee := feeBig.Int64()
		amount := batchTotal - fee
		item := impactproof.PlanItem{
			AssetKind: impactproof.AssetBTCUTXO, AssetID: assetID, Symbol: cryptoproof.NativeSymbol(impactproof.ChainBitcoin), Decimals: 8,
			BalanceBeforeAtomic: strconv.FormatInt(batchTotal, 10),
			AmountAtomic:        "0",
			Transferable:        false,
		}
		if amount <= 0 {
			item.SkipReason = cryptoproof.ReasonInsufficientFunds
		} else if amount <= dust {
			item.SkipReason = cryptoproof.ReasonDust
		} else {
			item.AmountAtomic = strconv.FormatInt(amount, 10)
			item.Transferable = true
			feeAll.Add(feeAll, feeBig)
		}
		items = append(items, item)
	}
	if err := impactproof.CheckFeeTotalCaps(policy, feeAll.String(), totalAll.String()); err != nil {
		return zero, err
	}
	items = impactproof.SortPlanItems(items)
	plan := impactproof.SweepPlan{
		ID: req.PlanID, ProofRunID: req.Intent.ProofRunID, Chain: impactproof.ChainBitcoin, Network: req.Intent.Network,
		FromAddress: req.Snapshot.Address, ToAddress: req.Destination, Items: items, FeePolicy: policy, DryRun: req.DryRun,
	}
	if err := cryptoproof.FinalizePlanHashes(req, &plan, policy); err != nil {
		return zero, err
	}
	return plan, nil
}

func firstTransferableBTCItem(plan impactproof.SweepPlan) (impactproof.PlanItem, error) {
	for _, item := range plan.Items {
		if item.Transferable {
			return item, nil
		}
	}
	return impactproof.PlanItem{}, fmt.Errorf("bitcoin: plan has no transferable item")
}

func parseBitcoinInt64Atomic(field, value string) (int64, error) {
	if _, err := cryptoproof.ParseAtomic(field, value, true); err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bitcoin: %s is out of int64 range", field)
	}
	return n, nil
}

// Sign deterministically signs (RFC6979 ECDSA via btcsuite txscript) a single
// UTXO-spend transaction to the destination with no change output and RBF
// disabled. The WIF key is decoded in memory only and never persisted.
func (a *Adapter) Sign(ctx context.Context, plan impactproof.SweepPlan, material impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	var zero impactproof.SignedTransaction
	if a == nil {
		return zero, errors.New("bitcoin: adapter is not configured")
	}
	if plan.Chain != impactproof.ChainBitcoin {
		return zero, fmt.Errorf("bitcoin: cannot sign chain %q", plan.Chain)
	}
	if err := plan.Network.Validate(); err != nil {
		return zero, err
	}
	item, err := firstTransferableBTCItem(plan)
	if err != nil {
		return zero, err
	}
	if item.AssetKind != impactproof.AssetBTCUTXO {
		return zero, fmt.Errorf("%w: unsupported bitcoin asset kind %s", impactproof.ErrArbitraryCall, item.AssetKind)
	}
	if err := cryptoproof.ValidatePlanItemAmounts(item); err != nil {
		return zero, err
	}
	wantWitness := false
	switch material.Format {
	case "bitcoin_wif", "bitcoin_wif_p2pkh":
	case "bitcoin_wif_p2wpkh":
		wantWitness = true
	default:
		return zero, fmt.Errorf("bitcoin: unsupported key format %q", material.Format)
	}
	rawWIF := strings.TrimSpace(string(material.Bytes))
	if rawWIF == "" || strings.ContainsAny(rawWIF, " \t\r\n") {
		return zero, fmt.Errorf("bitcoin: WIF key material is malformed")
	}
	wif, err := btcutil.DecodeWIF(rawWIF)
	if err != nil || wif == nil || wif.PrivKey == nil {
		return zero, fmt.Errorf("bitcoin: invalid WIF private key")
	}
	params, err := paramsForNetwork(plan.Network)
	if err != nil {
		return zero, err
	}
	if !wif.IsForNet(params) {
		return zero, fmt.Errorf("bitcoin: WIF network prefix does not match configured network")
	}
	hash160 := btcutil.Hash160(wif.SerializePubKey())
	var fromAddr btcutil.Address
	if wantWitness {
		fromAddr, err = btcutil.NewAddressWitnessPubKeyHash(hash160, params)
	} else {
		fromAddr, err = btcutil.NewAddressPubKeyHash(hash160, params)
	}
	if err != nil {
		return zero, fmt.Errorf("bitcoin: derive source address failed")
	}
	if fromAddr.EncodeAddress() != plan.FromAddress {
		return zero, fmt.Errorf("%w: key does not match plan source address", impactproof.ErrIntentMismatch)
	}
	if err := validateBitcoinAddress(plan.ToAddress, params); err != nil {
		return zero, err
	}
	destDecoded, err := btcutil.DecodeAddress(plan.ToAddress, params)
	if err != nil {
		return zero, err
	}
	destScript, err := txscript.PayToAddrScript(destDecoded)
	if err != nil {
		return zero, fmt.Errorf("bitcoin: build destination script failed")
	}
	fromScript, err := txscript.PayToAddrScript(fromAddr)
	if err != nil {
		return zero, fmt.Errorf("bitcoin: build source script failed")
	}
	ctxAdapter := impactproof.WithAdapterContext(ctx, impactproof.AdapterContext{
		EngagementID: btcEngagementIDFromContext(ctx),
		Chain:        impactproof.ChainBitcoin,
		Network:      plan.Network,
	})
	rpc, closeRPC, err := a.openSweepRPC(ctxAdapter, plan.Network, cryptoproof.EndpointExecution)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	if err := a.verifyBtcChain(ctxAdapter, rpc, plan.Network); err != nil {
		return zero, err
	}
	utxos, err := a.listUTXOs(ctxAdapter, rpc, plan.FromAddress)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	batches := splitBTCBatches(utxos)
	batch, err := selectBTCBatch(batches, item.AssetID)
	if err != nil {
		return zero, err
	}
	batchTotal := int64(0)
	for _, u := range batch {
		batchTotal += u.AmountSats
	}
	amount, err := parseBitcoinInt64Atomic("bitcoin amount_atomic", item.AmountAtomic)
	if err != nil {
		return zero, err
	}
	fee := batchTotal - amount
	if fee <= 0 || amount <= 0 || amount > batchTotal {
		return zero, fmt.Errorf("%w: invalid bitcoin amount/fee split", impactproof.ErrIntentMismatch)
	}
	if amount <= bitcoinDustThreshold(destDecoded) {
		return zero, fmt.Errorf("%w: bitcoin output is dust", impactproof.ErrIntentMismatch)
	}
	policy, err := impactproof.NormalizeFeePolicy(plan.FeePolicy)
	if err != nil {
		return zero, err
	}
	if err := impactproof.CheckFeeLimit("total fee", strconv.FormatInt(fee, 10), policy.MaxTotalFeeAtomic); err != nil {
		return zero, err
	}
	if err := impactproof.CheckFeeTotalCaps(policy, strconv.FormatInt(fee, 10), strconv.FormatInt(batchTotal, 10)); err != nil {
		return zero, err
	}
	tx := wire.NewMsgTx(2)
	prevOuts := make(map[wire.OutPoint]*wire.TxOut, len(batch))
	for _, u := range batch {
		h, herr := chainhash.NewHashFromStr(u.TxID)
		if herr != nil {
			return zero, fmt.Errorf("bitcoin: invalid UTXO txid")
		}
		outPoint := wire.NewOutPoint(h, u.Vout)
		txIn := wire.NewTxIn(outPoint, nil, nil)
		txIn.Sequence = wire.MaxTxInSequenceNum
		tx.AddTxIn(txIn)
		prevOuts[*outPoint] = wire.NewTxOut(u.AmountSats, fromScript)
	}
	tx.AddTxOut(wire.NewTxOut(amount, destScript))
	fetcher := txscript.NewMultiPrevOutFetcher(prevOuts)
	if wantWitness {
		sigHashes := txscript.NewTxSigHashes(tx, fetcher)
		for i, txIn := range tx.TxIn {
			out := prevOuts[txIn.PreviousOutPoint]
			witness, werr := txscript.WitnessSignature(tx, sigHashes, i, out.Value, fromScript, txscript.SigHashAll, wif.PrivKey, wif.CompressPubKey)
			if werr != nil {
				return zero, fmt.Errorf("bitcoin: sign witness input failed")
			}
			txIn.Witness = witness
		}
	} else {
		for i, txIn := range tx.TxIn {
			sigScript, serr := txscript.SignatureScript(tx, i, fromScript, txscript.SigHashAll, wif.PrivKey, wif.CompressPubKey)
			if serr != nil {
				return zero, fmt.Errorf("bitcoin: sign input failed")
			}
			txIn.SignatureScript = sigScript
		}
	}
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return zero, fmt.Errorf("bitcoin: serialize transaction failed")
	}
	baseSize := tx.SerializeSizeStripped()
	totalSize := tx.SerializeSize()
	vsize := int64((baseSize*3 + totalSize + 3) / 4)
	if vsize <= 0 || fee > int64(policy.MaxSatPerVbyte)*vsize {
		return zero, fmt.Errorf("%w: bitcoin fee %d exceeds max_sat_per_vbyte %d for vsize %d", impactproof.ErrFeeCapExceeded, fee, policy.MaxSatPerVbyte, vsize)
	}
	signed := impactproof.SignedTransaction{
		Raw:              buf.Bytes(),
		Hash:             tx.TxHash().String(),
		NonceOrBlockhash: "",
		FeeAtomic:        strconv.FormatInt(fee, 10),
		IntentHash:       plan.IntentHash,
	}
	if err := cryptoproof.ValidateSignedPayload(signed, plan.IntentHash); err != nil {
		return zero, err
	}
	return signed, nil
}

func deriveBitcoinInputAddress(txIn *wire.TxIn, params *chaincfg.Params) (string, error) {
	if len(txIn.Witness) >= 2 {
		pubkey := txIn.Witness[len(txIn.Witness)-1]
		if len(pubkey) != 33 && len(pubkey) != 65 {
			return "", fmt.Errorf("bitcoin: unsupported witness pubkey length")
		}
		addr, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(pubkey), params)
		if err != nil {
			return "", err
		}
		return addr.EncodeAddress(), nil
	}
	scriptSig := txIn.SignatureScript
	if len(scriptSig) < 3 {
		return "", fmt.Errorf("bitcoin: unsupported input script")
	}
	sigLen := int(scriptSig[0])
	if sigLen <= 0 || sigLen > 75 || 1+sigLen >= len(scriptSig) {
		return "", fmt.Errorf("bitcoin: malformed P2PKH scriptSig")
	}
	pubIdx := 1 + sigLen
	pubLen := int(scriptSig[pubIdx])
	pubIdx++
	if (pubLen != 33 && pubLen != 65) || pubIdx+pubLen > len(scriptSig) {
		return "", fmt.Errorf("bitcoin: malformed P2PKH pubkey push")
	}
	pubkey := scriptSig[pubIdx : pubIdx+pubLen]
	addr, err := btcutil.NewAddressPubKeyHash(btcutil.Hash160(pubkey), params)
	if err != nil {
		return "", err
	}
	return addr.EncodeAddress(), nil
}

// DecodeRawTransaction independently deserializes a Bitcoin transaction and
// enforces a single destination output, no change/extra output, RBF-disabled
// sequences and matching input pubkey addresses. Only a UTXO spend to the
// destination is permitted.
func (a *Adapter) DecodeRawTransaction(ctx context.Context, network impactproof.Network, raw []byte) (impactproof.DecodedTransaction, error) {
	var zero impactproof.DecodedTransaction
	if a == nil {
		return zero, errors.New("bitcoin: adapter is not configured")
	}
	if len(raw) == 0 {
		return zero, fmt.Errorf("bitcoin: raw transaction is empty")
	}
	params, err := paramsForNetwork(network)
	if err != nil {
		return zero, err
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		return zero, fmt.Errorf("bitcoin: invalid signed transaction encoding")
	}
	if len(tx.TxIn) == 0 || len(tx.TxOut) != 1 {
		return zero, fmt.Errorf("%w: bitcoin sweep must have inputs and exactly one destination output", impactproof.ErrArbitraryCall)
	}
	if len(tx.TxIn) > maxBitcoinInputsPerTx {
		return zero, fmt.Errorf("%w: bitcoin transaction exceeds %d input bound", impactproof.ErrArbitraryCall, maxBitcoinInputsPerTx)
	}
	for _, txIn := range tx.TxIn {
		if txIn.Sequence < rbfDisabledMinSeq {
			return zero, fmt.Errorf("%w: RBF-signalling inputs are not permitted", impactproof.ErrArbitraryCall)
		}
	}
	out := tx.TxOut[0]
	if out.Value <= 0 {
		return zero, fmt.Errorf("%w: bitcoin output value must be positive", impactproof.ErrArbitraryCall)
	}
	_, addrs, _, err := txscript.ExtractPkScriptAddrs(out.PkScript, params)
	if err != nil || len(addrs) != 1 {
		return zero, fmt.Errorf("%w: unsupported destination script", impactproof.ErrArbitraryCall)
	}
	dest := addrs[0].EncodeAddress()
	from := ""
	for _, txIn := range tx.TxIn {
		addr, derr := deriveBitcoinInputAddress(txIn, params)
		if derr != nil {
			return zero, derr
		}
		if from == "" {
			from = addr
		} else if from != addr {
			return zero, fmt.Errorf("%w: mixed input addresses are not permitted", impactproof.ErrArbitraryCall)
		}
	}
	return impactproof.DecodedTransaction{
		Chain:        impactproof.ChainBitcoin,
		Hash:         tx.TxHash().String(),
		From:         from,
		To:           dest,
		Destination:  dest,
		AssetKind:    impactproof.AssetBTCUTXO,
		AssetID:      btcBatchFingerprintForTx(&tx),
		AmountAtomic: strconv.FormatInt(out.Value, 10),
		FeeAtomic:    "",
		Method:       "utxo_spend",
	}, nil
}

// Broadcast submits the raw transaction via sendrawtransaction and resolves
// the txid from the response or a chain lookup (dropped response retry-safe).
func (a *Adapter) Broadcast(ctx context.Context, signed impactproof.SignedTransaction) (impactproof.TxHash, error) {
	if a == nil {
		return "", errors.New("bitcoin: adapter is not configured")
	}
	if len(signed.Raw) == 0 {
		return "", fmt.Errorf("bitcoin: signed raw transaction is empty")
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(signed.Raw)); err != nil {
		return "", fmt.Errorf("bitcoin: invalid signed transaction encoding")
	}
	localTxID := tx.TxHash().String()
	if signed.Hash != "" && !strings.EqualFold(signed.Hash, localTxID) {
		return "", fmt.Errorf("%w: signed txid does not match raw transaction", impactproof.ErrTxConflict)
	}
	network := impactproof.NetworkLabLocal
	if ac, ok := impactproof.AdapterContextFromContext(ctx); ok && ac.Network.Valid() {
		network = ac.Network
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, network, cryptoproof.EndpointExecution)
	if err != nil {
		return "", err
	}
	defer closeRPC()
	if err := a.verifyBtcChain(ctx, rpc, network); err != nil {
		return "", err
	}
	hexRaw := hex.EncodeToString(signed.Raw)
	send := func(c context.Context) (string, error) {
		var out string
		if err := rpc.Call(c, "sendrawtransaction", []any{hexRaw}, &out); err != nil {
			return "", err
		}
		return out, nil
	}
	lookup := func(c context.Context) (string, bool, error) {
		var raw json.RawMessage
		if err := rpc.Call(c, "getrawtransaction", []any{localTxID, false}, &raw); err != nil {
			return "", false, err
		}
		var hexTx string
		if err := json.Unmarshal(raw, &hexTx); err != nil || strings.TrimSpace(hexTx) == "" {
			return "", false, nil
		}
		rawBytes, derr := hex.DecodeString(hexTx)
		if derr != nil {
			return "", false, nil
		}
		var decoded wire.MsgTx
		if derr := decoded.Deserialize(bytes.NewReader(rawBytes)); derr != nil {
			return "", false, nil
		}
		if !strings.EqualFold(decoded.TxHash().String(), localTxID) {
			return "", false, nil
		}
		return localTxID, true, nil
	}
	txid, err := cryptoproof.BroadcastWithLookup(ctx, localTxID, true, send, lookup)
	if err != nil {
		var rpcErr *cryptoproof.RPCError
		if errors.As(err, &rpcErr) {
			msg := strings.ToLower(rpcErr.Message)
			if strings.Contains(msg, "already in blockchain") || strings.Contains(msg, "already known") || strings.Contains(msg, "txn-already-known") {
				return "", fmt.Errorf("%w: %v", impactproof.ErrTxConflict, err)
			}
		}
		return "", err
	}
	return impactproof.TxHash(txid), nil
}

func fetchBitcoinReceiptRaw(ctx context.Context, rpc cryptoproof.JSONRPC, txid string) (impactproof.TxReceipt, []byte, error) {
	var zero impactproof.TxReceipt
	var raw json.RawMessage
	if err := rpc.Call(ctx, "getrawtransaction", []any{txid, true}, &raw); err != nil {
		var rpcErr *cryptoproof.RPCError
		if errors.As(err, &rpcErr) && (rpcErr.Code == -5 || strings.Contains(strings.ToLower(rpcErr.Message), "no such mempool") ||
			strings.Contains(strings.ToLower(rpcErr.Message), "not found")) {
			return zero, nil, fmt.Errorf("%w: bitcoin transaction not found", impactproof.ErrReceiptNotFound)
		}
		return zero, nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return zero, nil, fmt.Errorf("%w: bitcoin transaction not found", impactproof.ErrReceiptNotFound)
	}
	var obj struct {
		TxID          string     `json:"txid"`
		Hex           string     `json:"hex"`
		BlockHash     string     `json:"blockhash"`
		Confirmations *int       `json:"confirmations"`
		Height        *int64     `json:"height"`
		Fee           *btcAmount `json:"fee"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return zero, nil, fmt.Errorf("bitcoin: malformed getrawtransaction response")
	}
	if !strings.EqualFold(obj.TxID, txid) || strings.TrimSpace(obj.Hex) == "" {
		return zero, nil, fmt.Errorf("bitcoin: receipt is missing txid/hex")
	}
	rawTx, err := hex.DecodeString(obj.Hex)
	if err != nil {
		return zero, nil, fmt.Errorf("bitcoin: receipt transaction hex is invalid")
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(rawTx)); err != nil {
		return zero, nil, fmt.Errorf("bitcoin: receipt transaction is invalid")
	}
	if !strings.EqualFold(tx.TxHash().String(), txid) {
		return zero, nil, fmt.Errorf("bitcoin: receipt txid does not match transaction")
	}
	// Mempool/unconfirmed transactions returned by getrawtransaction(txid,true)
	// have no blockhash/confirmations; they are not receipts yet. Return
	// ErrReceiptNotFound so verification keeps status broadcast rather than
	// turning an unconfirmed tx into a hard verifier RPC error.
	if strings.TrimSpace(obj.BlockHash) == "" || obj.Confirmations == nil || *obj.Confirmations <= 0 {
		return zero, nil, fmt.Errorf("%w: bitcoin transaction is unconfirmed", impactproof.ErrReceiptNotFound)
	}
	height := int64(0)
	if obj.Height != nil {
		height = *obj.Height
	} else {
		var header json.RawMessage
		if err := rpc.Call(ctx, "getblockheader", []any{obj.BlockHash}, &header); err != nil {
			return zero, nil, err
		}
		var h struct {
			Height *int64 `json:"height"`
		}
		if err := json.Unmarshal(header, &h); err != nil || h.Height == nil {
			return zero, nil, fmt.Errorf("bitcoin: block height unavailable")
		}
		height = *h.Height
	}
	if height <= 0 {
		return zero, nil, fmt.Errorf("bitcoin: receipt block height is invalid")
	}
	feeAtomic := ""
	if obj.Fee != nil && obj.Fee.sats != nil {
		if !obj.Fee.sats.IsInt64() || obj.Fee.sats.Sign() < 0 {
			return zero, nil, fmt.Errorf("bitcoin: receipt fee is invalid")
		}
		feeAtomic = strconv.FormatInt(obj.Fee.sats.Int64(), 10)
	}
	receipt := impactproof.TxReceipt{
		TxHash:            impactproof.TxHash(strings.ToLower(obj.TxID)),
		BlockNumber:       height,
		BlockHash:         obj.BlockHash,
		Confirmations:     *obj.Confirmations,
		Status:            "success",
		FeeAtomic:         feeAtomic,
		RawResponseSHA256: cryptoproof.SHA256Ref(raw),
	}
	if err := cryptoproof.ValidateReceipt(receipt); err != nil {
		return zero, nil, err
	}
	return receipt, raw, nil
}

// Receipt fetches and validates a Bitcoin transaction receipt from the
// execution RPC.
func (a *Adapter) Receipt(ctx context.Context, hash impactproof.TxHash) (impactproof.TxReceipt, error) {
	if a == nil {
		return impactproof.TxReceipt{}, errors.New("bitcoin: adapter is not configured")
	}
	if strings.TrimSpace(string(hash)) == "" {
		return impactproof.TxReceipt{}, fmt.Errorf("bitcoin: txid is required")
	}
	network := impactproof.NetworkLabLocal
	if ac, ok := impactproof.AdapterContextFromContext(ctx); ok && ac.Network.Valid() {
		network = ac.Network
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, network, cryptoproof.EndpointExecution)
	if err != nil {
		return impactproof.TxReceipt{}, err
	}
	defer closeRPC()
	if err := a.verifyBtcChain(ctx, rpc, network); err != nil {
		return impactproof.TxReceipt{}, err
	}
	receipt, _, err := fetchBitcoinReceiptRaw(ctx, rpc, string(hash))
	if err != nil {
		return impactproof.TxReceipt{}, err
	}
	return receipt, nil
}

func listUnspentTotal(ctx context.Context, rpc cryptoproof.JSONRPC, address string) (string, []byte, error) {
	var raw json.RawMessage
	if err := rpc.Call(ctx, "listunspent", []any{1, 9999999, []string{address}}, &raw); err != nil {
		return "", nil, err
	}
	var entries []struct {
		Amount btcAmount `json:"amount"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return "", nil, fmt.Errorf("bitcoin: malformed listunspent response")
	}
	total := new(big.Int)
	for _, e := range entries {
		if e.Amount.sats == nil || e.Amount.sats.Sign() < 0 {
			return "", nil, fmt.Errorf("bitcoin: invalid listunspent amount")
		}
		total.Add(total, e.Amount.sats)
	}
	return total.String(), raw, nil
}

// scantxoutsetTotal scans the node UTXO set for one address without requiring
// the address to belong to the wallet. RPC errors mean the fallback is
// unavailable (caller may use a confirmed tx-output lower bound); transport
// errors are returned.
func scantxoutsetTotal(ctx context.Context, rpc cryptoproof.JSONRPC, address string) (string, []byte, bool, error) {
	var raw json.RawMessage
	if err := rpc.Call(ctx, "scantxoutset", []any{"start", []string{"addr(" + address + ")"}}, &raw); err != nil {
		var rpcErr *cryptoproof.RPCError
		if errors.As(err, &rpcErr) {
			return "", nil, false, nil
		}
		return "", nil, false, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", nil, false, nil
	}
	var result struct {
		Success  bool `json:"success"`
		Unspents []struct {
			Amount btcAmount `json:"amount"`
		} `json:"unspents"`
		TotalAmount *btcAmount `json:"total_amount"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", nil, false, fmt.Errorf("bitcoin: malformed scantxoutset response")
	}
	if !result.Success {
		return "", raw, false, nil
	}
	total := new(big.Int)
	if result.TotalAmount != nil && result.TotalAmount.sats != nil {
		total.Set(result.TotalAmount.sats)
	} else {
		for _, u := range result.Unspents {
			if u.Amount.sats == nil || u.Amount.sats.Sign() < 0 {
				return "", nil, false, fmt.Errorf("bitcoin: invalid scantxoutset amount")
			}
			total.Add(total, u.Amount.sats)
		}
	}
	if total.Sign() < 0 {
		return "", nil, false, fmt.Errorf("bitcoin: invalid scantxoutset total")
	}
	return total.String(), raw, true, nil
}

// confirmedTxOutputTotal returns the sum of confirmed transaction outputs
// paying address, used only as a truthful lower-bound fallback for external
// destination addresses when listunspent/scantxoutset cannot report them.
func confirmedTxOutputTotal(receiptRaw []byte, address string, params *chaincfg.Params) (string, []byte, error) {
	var obj struct {
		Hex string `json:"hex"`
	}
	if err := json.Unmarshal(receiptRaw, &obj); err != nil || strings.TrimSpace(obj.Hex) == "" {
		return "", nil, fmt.Errorf("bitcoin: confirmed receipt transaction hex is unavailable")
	}
	rawTx, err := hex.DecodeString(obj.Hex)
	if err != nil {
		return "", nil, fmt.Errorf("bitcoin: confirmed receipt transaction hex is invalid")
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(rawTx)); err != nil {
		return "", nil, fmt.Errorf("bitcoin: confirmed receipt transaction is invalid")
	}
	total := int64(0)
	for _, out := range tx.TxOut {
		_, addrs, _, err := txscript.ExtractPkScriptAddrs(out.PkScript, params)
		if err != nil || len(addrs) != 1 {
			continue
		}
		if addrs[0].EncodeAddress() == address && out.Value > 0 {
			total += out.Value
		}
	}
	return strconv.FormatInt(total, 10), rawTx, nil
}

func bitcoinBalanceAfter(ctx context.Context, rpc cryptoproof.JSONRPC, network impactproof.Network, address string, isDestination bool, receiptRaw []byte) (string, []byte, error) {
	listTotal, listRaw, err := listUnspentTotal(ctx, rpc, address)
	if err != nil {
		return "", nil, err
	}
	if listTotal != "0" {
		return listTotal, listRaw, nil
	}
	scanTotal, scanRaw, ok, err := scantxoutsetTotal(ctx, rpc, address)
	if err != nil {
		return "", nil, err
	}
	if ok {
		combined := append(append([]byte(nil), listRaw...), scanRaw...)
		return scanTotal, combined, nil
	}
	if isDestination {
		params, err := paramsForNetwork(network)
		if err != nil {
			return "", nil, err
		}
		outTotal, outRaw, err := confirmedTxOutputTotal(receiptRaw, address, params)
		if err != nil {
			return "", nil, err
		}
		combined := append(append([]byte(nil), listRaw...), outRaw...)
		return outTotal, combined, nil
	}
	return "0", listRaw, nil
}

// VerifyTransaction fetches the transaction receipt and source/destination
// UTXO totals (satoshis) through the verifier RPC (or shared lab node).
func (a *Adapter) VerifyTransaction(ctx context.Context, req impactproof.VerifyTransactionRequest) (impactproof.OnChainVerification, error) {
	var zero impactproof.OnChainVerification
	if a == nil {
		return zero, errors.New("bitcoin: adapter is not configured")
	}
	if req.Chain != impactproof.ChainBitcoin {
		return zero, fmt.Errorf("bitcoin: cannot verify chain %q", req.Chain)
	}
	ctx = btcRequestContext(ctx, req.EngagementID, req.Chain, req.Network)
	mode := a.verifierMode(ctx, req.Network)
	if mode == impactproof.VerificationModeDecodeOnly {
		return zero, fmt.Errorf("%w: verifier RPC not configured", impactproof.ErrVerifierRequired)
	}
	kind := cryptoproof.EndpointVerifier
	if mode == impactproof.VerificationModeSharedNode {
		kind = cryptoproof.EndpointExecution
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, req.Network, kind)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	if err := a.verifyBtcChain(ctx, rpc, req.Network); err != nil {
		return zero, err
	}
	receipt, receiptRaw, err := fetchBitcoinReceiptRaw(ctx, rpc, req.TxHash)
	if err != nil {
		return zero, err
	}
	digestParts := append([]byte(nil), receiptRaw...)
	after := make([]impactproof.BalanceObservation, 0, 2)
	for _, target := range []struct {
		address       string
		isDestination bool
	}{
		{address: req.FromAddress, isDestination: false},
		{address: req.ToAddress, isDestination: true},
	} {
		total, raw, lerr := bitcoinBalanceAfter(ctx, rpc, req.Network, target.address, target.isDestination, receiptRaw)
		if lerr != nil {
			return zero, lerr
		}
		after = append(after, impactproof.BalanceObservation{
			Address: target.address, AssetKind: impactproof.AssetBTCUTXO, AssetID: "", BalanceAtomic: total,
		})
		digestParts = append(digestParts, raw...)
	}
	return impactproof.OnChainVerification{
		Receipt:           receipt,
		AfterBalances:     after,
		RawResponseSHA256: cryptoproof.SHA256Ref(digestParts),
	}, nil
}

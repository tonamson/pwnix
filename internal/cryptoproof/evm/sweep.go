package evm

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

const (
	selTransfer          = "a9059cbb"
	erc20TransferDataLen = 68
)

type evmFeePlan struct {
	isType2  bool
	priority *big.Int
	perGas   *big.Int
	baseFee  *big.Int
}

func evmProviderContext(ctx context.Context) context.Context {
	if cryptoproof.EngagementIDFromContext(ctx) == "" {
		if ac, ok := impactproof.AdapterContextFromContext(ctx); ok && ac.EngagementID != "" {
			return cryptoproof.WithEngagementID(ctx, ac.EngagementID)
		}
	}
	return ctx
}

// evmRequestContext enriches ctx with request routing context when a direct
// caller did not attach an engagement ID. Existing explicit context values
// win.
func evmRequestContext(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network) context.Context {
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
	pctx := evmProviderContext(ctx)
	if kind == cryptoproof.EndpointVerifier {
		if a.cfg.VerifierRPCClient != nil {
			return a.cfg.VerifierRPCClient, func() {}, nil
		}
		if a.cfg.VerifierEndpointProvider != nil {
			factory := &cryptoproof.Factory{Endpoints: a.cfg.VerifierEndpointProvider, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
			rpc, err := factory.Client(pctx, impactproof.ChainEVM, network, cryptoproof.EndpointVerifier)
			if err != nil {
				return nil, nil, err
			}
			return rpc, func() { _ = rpc.Close() }, nil
		}
		if strings.TrimSpace(a.cfg.VerifierRPC) != "" {
			provider := cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{URL: a.cfg.VerifierRPC, Ref: "verifier-config"}}
			factory := &cryptoproof.Factory{Endpoints: provider, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
			rpc, err := factory.Client(pctx, impactproof.ChainEVM, network, cryptoproof.EndpointVerifier)
			if err != nil {
				return nil, nil, err
			}
			return rpc, func() { _ = rpc.Close() }, nil
		}
		if network != impactproof.NetworkLabLocal {
			return nil, nil, fmt.Errorf("%w: independent verifier RPC not configured", impactproof.ErrVerifierRequired)
		}
		// Lab-local shared node fallback is labelled shared_node by VerifierMode.
		kind = cryptoproof.EndpointExecution
	}
	if a.cfg.RPCClient != nil {
		return a.cfg.RPCClient, func() {}, nil
	}
	endpoints := a.endpoints
	if endpoints == nil && strings.TrimSpace(a.cfg.RPC) != "" {
		chainID := ""
		if a.cfg.ChainID > 0 {
			chainID = strconv.FormatInt(a.cfg.ChainID, 10)
		}
		endpoints = cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{URL: a.cfg.RPC, ChainID: chainID, Ref: "config"}}
	}
	factory := &cryptoproof.Factory{Endpoints: endpoints, HTTPClient: a.cfg.HTTPClient, Now: a.cfg.Now}
	rpc, err := factory.Client(pctx, impactproof.ChainEVM, network, cryptoproof.EndpointExecution)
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
		pctx := evmProviderContext(ctx)
		vep, verr := a.cfg.VerifierEndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainEVM, network, cryptoproof.EndpointVerifier)
		if verr != nil || strings.TrimSpace(vep.URL) == "" {
			if network == impactproof.NetworkLabLocal {
				return impactproof.VerificationModeSharedNode
			}
			return impactproof.VerificationModeDecodeOnly
		}
		if a.cfg.EndpointProvider != nil {
			if eep, eerr := a.cfg.EndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainEVM, network, cryptoproof.EndpointExecution); eerr == nil &&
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
			pctx := evmProviderContext(ctx)
			if ep, err := a.cfg.EndpointProvider.Resolve(pctx, cryptoproof.EngagementIDFromContext(pctx), impactproof.ChainEVM, network, cryptoproof.EndpointExecution); err == nil {
				execURL = strings.TrimSpace(ep.URL)
			}
		}
		if execURL != "" && strings.EqualFold(execURL, strings.TrimSpace(a.cfg.VerifierRPC)) {
			if network == impactproof.NetworkLabLocal {
				return impactproof.VerificationModeSharedNode
			}
			return impactproof.VerificationModeDecodeOnly
		}
		if execURL == "" && a.cfg.RPCClient != nil {
			return impactproof.VerificationModeIndependentRPC
		}
		return impactproof.VerificationModeIndependentRPC
	}
	if network == impactproof.NetworkLabLocal {
		return impactproof.VerificationModeSharedNode
	}
	return impactproof.VerificationModeDecodeOnly
}

// VerifierMode reports the truthful verifier mode for this adapter.
func (a *Adapter) VerifierMode(ctx context.Context, network impactproof.Network) string {
	return a.verifierMode(ctx, network)
}

func padUint256(n *big.Int) string {
	return hex.EncodeToString(common.LeftPadBytes(n.Bytes(), 32))
}

func encodeERC20Transfer(dest string, amount *big.Int) ([]byte, error) {
	normalized, err := normalizeAddress(dest)
	if err != nil {
		return nil, err
	}
	addrBytes, err := hex.DecodeString(strings.TrimPrefix(normalized, "0x"))
	if err != nil {
		return nil, err
	}
	data := make([]byte, 0, erc20TransferDataLen)
	data = append(data, 0xa9, 0x05, 0x9c, 0xbb)
	data = append(data, common.LeftPadBytes(addrBytes, 32)...)
	data = append(data, common.LeftPadBytes(amount.Bytes(), 32)...)
	return data, nil
}

func (a *Adapter) verifyChainID(ctx context.Context, rpc cryptoproof.JSONRPC, network impactproof.Network) (int64, error) {
	expected, err := a.expectedChainIDFor(ctx, evmEngagementIDFromContext(ctx), network)
	if err != nil {
		return 0, err
	}
	var chainIDHex string
	if err := rpc.Call(ctx, "eth_chainId", nil, &chainIDHex); err != nil {
		return 0, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	actual, err := parseHexQuantityInt64(chainIDHex)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	if actual != expected {
		return 0, fmt.Errorf("evm: rpc chain id %d does not match expected chain id %d", actual, expected)
	}
	return expected, nil
}

func fetchEVMFeePlan(ctx context.Context, rpc cryptoproof.JSONRPC, policy impactproof.FeePolicy) (evmFeePlan, error) {
	norm, err := impactproof.NormalizeFeePolicy(policy)
	if err != nil {
		return evmFeePlan{}, err
	}
	var block struct {
		BaseFeePerGas *string `json:"baseFeePerGas"`
	}
	if err := rpc.Call(ctx, "eth_getBlockByNumber", []any{"latest", false}, &block); err != nil {
		return evmFeePlan{}, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	var baseFee *big.Int
	if block.BaseFeePerGas != nil && strings.TrimSpace(*block.BaseFeePerGas) != "" {
		baseFee, err = parseHexQuantityBig(*block.BaseFeePerGas)
		if err != nil {
			return evmFeePlan{}, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
		}
	}
	var priorityHex string
	priorityErr := rpc.Call(ctx, "eth_maxPriorityFeePerGas", nil, &priorityHex)
	type2Supported := baseFee != nil && priorityErr == nil
	if baseFee != nil && priorityErr != nil {
		var rpcErr *cryptoproof.RPCError
		if !errors.As(priorityErr, &rpcErr) {
			return evmFeePlan{}, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, priorityErr)
		}
		msg := strings.ToLower(rpcErr.Message)
		if rpcErr.Code != -32601 && !strings.Contains(msg, "not found") && !strings.Contains(msg, "not supported") && !strings.Contains(msg, "does not exist") {
			return evmFeePlan{}, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, priorityErr)
		}
		type2Supported = false
	}
	if type2Supported {
		priority, perr := parseHexQuantityBig(priorityHex)
		if perr != nil {
			return evmFeePlan{}, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, perr)
		}
		if err := impactproof.CheckFeeLimit("max_priority_fee_per_gas", priority.String(), norm.MaxPriorityFeeAtomic); err != nil {
			return evmFeePlan{}, err
		}
		perGas := new(big.Int).Add(baseFee, priority)
		if err := impactproof.CheckFeeLimit("max_fee_per_gas", perGas.String(), norm.MaxFeeAtomic); err != nil {
			return evmFeePlan{}, err
		}
		return evmFeePlan{isType2: true, priority: priority, perGas: perGas, baseFee: baseFee}, nil
	}
	var gasPriceHex string
	if err := rpc.Call(ctx, "eth_gasPrice", nil, &gasPriceHex); err != nil {
		return evmFeePlan{}, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	gasPrice, err := parseHexQuantityBig(gasPriceHex)
	if err != nil {
		return evmFeePlan{}, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	if err := impactproof.CheckFeeLimit("gas_price", gasPrice.String(), norm.MaxFeeAtomic); err != nil {
		return evmFeePlan{}, err
	}
	return evmFeePlan{isType2: false, priority: big.NewInt(0), perGas: gasPrice}, nil
}

func evmEstimateGas(ctx context.Context, rpc cryptoproof.JSONRPC, call map[string]any) (uint64, error) {
	var gasHex string
	if err := rpc.Call(ctx, "eth_estimateGas", []any{call}, &gasHex); err != nil {
		return 0, err
	}
	gasBig, err := parseHexQuantityBig(gasHex)
	if err != nil || !gasBig.IsUint64() || gasBig.Sign() <= 0 {
		return 0, fmt.Errorf("evm: invalid estimate gas response")
	}
	return gasBig.Uint64(), nil
}

func evmSimulateCall(ctx context.Context, rpc cryptoproof.JSONRPC, call map[string]any) error {
	var out string
	if err := rpc.Call(ctx, "eth_call", []any{call, "latest"}, &out); err != nil {
		return err
	}
	return nil
}

// PlanSweep produces a deterministic EVM sweep plan: token transfers first
// (sorted), native balance minus reserve/fees last. ERC20 transfers are
// simulated via eth_call; reverts become truthful per-token skips. No approve,
// transferFrom, multicall, proxy, swap or arbitrary calldata is built.
func (a *Adapter) PlanSweep(ctx context.Context, req impactproof.SweepRequest) (impactproof.SweepPlan, error) {
	var zero impactproof.SweepPlan
	if a == nil {
		return zero, errors.New("evm: adapter is not configured")
	}
	ctx = evmRequestContext(ctx, req.Intent.EngagementID, req.Intent.Chain, req.Intent.Network)
	if req.Intent.Chain != impactproof.ChainEVM || req.Snapshot.Chain != impactproof.ChainEVM {
		return zero, fmt.Errorf("evm: cannot plan sweep for chain %q/%q", req.Intent.Chain, req.Snapshot.Chain)
	}
	if err := req.Snapshot.Validate(); err != nil {
		return zero, err
	}
	if err := req.Intent.Network.Validate(); err != nil {
		return zero, err
	}
	if req.Snapshot.Network != req.Intent.Network {
		return zero, fmt.Errorf("evm: snapshot network does not match intent network")
	}
	from, err := normalizeAddress(req.Snapshot.Address)
	if err != nil {
		return zero, err
	}
	destination, err := normalizeAddress(req.Destination)
	if err != nil {
		return zero, err
	}
	if !strings.EqualFold(req.Intent.ToAddress, destination) {
		return zero, fmt.Errorf("%w: request destination does not match intent", impactproof.ErrIntentMismatch)
	}
	policy, err := impactproof.NormalizeFeePolicy(req.FeePolicy)
	if err != nil {
		return zero, err
	}
	if policy.ReserveAtomic == "" {
		policy.ReserveAtomic = impactproof.EffectiveNativeReserve(impactproof.ChainEVM, req.Intent.Network, policy)
	}
	rpc, closeRPC, err := a.openSweepRPC(ctx, req.Intent.Network, cryptoproof.EndpointExecution)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	if _, err := a.verifyChainID(ctx, rpc, req.Intent.Network); err != nil {
		return zero, err
	}
	fees, err := fetchEVMFeePlan(ctx, rpc, policy)
	if err != nil {
		return zero, err
	}
	nativeBalance, err := cryptoproof.ParseAtomic("snapshot native_atomic", req.Snapshot.NativeAtomic, true)
	if err != nil {
		return zero, err
	}
	reserveBig, err := cryptoproof.ParseAtomic("fee policy reserve_atomic", policy.ReserveAtomic, true)
	if err != nil {
		return zero, err
	}

	type tokenPlan struct {
		item impactproof.PlanItem
		fee  *big.Int
	}
	plannedTokens := make([]tokenPlan, 0)
	items := make([]impactproof.PlanItem, 0)
	for _, tok := range cryptoproof.CandidateTokens(req.Snapshot) {
		if tok.AssetKind != impactproof.AssetERC20 {
			items = append(items, impactproof.PlanItem{
				AssetKind: tok.AssetKind, AssetID: tok.AssetID, Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: "0", Transferable: false,
				SkipReason: cryptoproof.ReasonUnsupportedTokenStandard,
			})
			continue
		}
		tokenAddr, nerr := normalizeAddress(tok.AssetID)
		if nerr != nil {
			items = append(items, impactproof.PlanItem{
				AssetKind: impactproof.AssetERC20, AssetID: tok.AssetID, Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: "0", Transferable: false,
				SkipReason: cryptoproof.ReasonInvalidTokenAddress,
			})
			continue
		}
		balance, berr := cryptoproof.ParseAtomic("token balance", tok.BalanceAtomic, true)
		if berr != nil {
			return zero, berr
		}
		if balance.Sign() == 0 {
			items = append(items, impactproof.PlanItem{
				AssetKind: impactproof.AssetERC20, AssetID: tokenAddr, Symbol: tok.Symbol, Decimals: tok.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: "0", Transferable: false,
				SkipReason: cryptoproof.ReasonZeroBalance,
			})
			continue
		}
		data, derr := encodeERC20Transfer(destination, balance)
		if derr != nil {
			return zero, derr
		}
		call := map[string]any{"from": from, "to": tokenAddr, "data": "0x" + hex.EncodeToString(data)}
		if serr := evmSimulateCall(ctx, rpc, call); serr != nil {
			if cryptoproof.IsExecutionReverted(serr) {
				items = append(items, impactproof.PlanItem{
					AssetKind: impactproof.AssetERC20, AssetID: tokenAddr, Symbol: tok.Symbol, Decimals: tok.Decimals,
					AmountAtomic: "0", BalanceBeforeAtomic: balance.String(), Transferable: false,
					SkipReason: cryptoproof.ReasonTransferSimulationFailed,
				})
				continue
			}
			return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, serr)
		}
		gas, gerr := evmEstimateGas(ctx, rpc, map[string]any{"from": from, "to": tokenAddr, "data": "0x" + hex.EncodeToString(data)})
		if gerr != nil {
			if cryptoproof.IsExecutionReverted(gerr) {
				items = append(items, impactproof.PlanItem{
					AssetKind: impactproof.AssetERC20, AssetID: tokenAddr, Symbol: tok.Symbol, Decimals: tok.Decimals,
					AmountAtomic: "0", BalanceBeforeAtomic: balance.String(), Transferable: false,
					SkipReason: cryptoproof.ReasonTransferSimulationFailed,
				})
				continue
			}
			return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, gerr)
		}
		fee := new(big.Int).Mul(new(big.Int).SetUint64(gas), fees.perGas)
		if err := impactproof.CheckFeeLimit("transfer fee", fee.String(), policy.MaxTotalFeeAtomic); err != nil {
			return zero, err
		}
		item := impactproof.PlanItem{
			AssetKind: impactproof.AssetERC20, AssetID: tokenAddr, Symbol: tok.Symbol, Decimals: tok.Decimals,
			AmountAtomic: balance.String(), BalanceBeforeAtomic: balance.String(), Transferable: true,
		}
		plannedTokens = append(plannedTokens, tokenPlan{item: item, fee: fee})
	}
	items = append(items, cryptoproof.SyntheticSkipItems(impactproof.ChainEVM, req.Snapshot)...)

	// Ensure native balance can pay the reserve plus token gas fees; skip
	// overflow tokens in deterministic order with insufficient_gas.
	keptTokens := make([]tokenPlan, 0, len(plannedTokens))
	tokenFees := new(big.Int)
	for _, tp := range plannedTokens {
		nextFees := new(big.Int).Add(tokenFees, tp.fee)
		required := new(big.Int).Add(reserveBig, nextFees)
		if nativeBalance.Cmp(required) < 0 {
			items = append(items, impactproof.PlanItem{
				AssetKind: tp.item.AssetKind, AssetID: tp.item.AssetID, Symbol: tp.item.Symbol, Decimals: tp.item.Decimals,
				AmountAtomic: "0", BalanceBeforeAtomic: tp.item.BalanceBeforeAtomic, Transferable: false,
				SkipReason: cryptoproof.ReasonInsufficientGas,
			})
			continue
		}
		keptTokens = append(keptTokens, tp)
		tokenFees = nextFees
	}
	for _, tp := range keptTokens {
		items = append(items, tp.item)
	}

	nativeSymbol := cryptoproof.NativeSymbol(impactproof.ChainEVM)
	totalFees := new(big.Int).Set(tokenFees)
	nativeSkipReason := ""
	nativeAmount := "0"
	nativeTransferable := false
	provisionalAmount := new(big.Int).Sub(nativeBalance, reserveBig)
	provisionalAmount.Sub(provisionalAmount, tokenFees)
	if nativeBalance.Sign() == 0 {
		nativeSkipReason = cryptoproof.ReasonZeroBalance
	} else if provisionalAmount.Sign() <= 0 {
		nativeSkipReason = cryptoproof.ReasonInsufficientGas
	} else {
		// Estimate native transfer gas with a value-independent call.
		gas, gerr := evmEstimateGas(ctx, rpc, map[string]any{"from": from, "to": destination, "value": "0x0"})
		if gerr != nil {
			if cryptoproof.IsExecutionReverted(gerr) {
				nativeSkipReason = cryptoproof.ReasonTransferSimulationFailed
			} else {
				return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, gerr)
			}
		} else {
			nativeFee := new(big.Int).Mul(new(big.Int).SetUint64(gas), fees.perGas)
			need := new(big.Int).Add(reserveBig, new(big.Int).Add(tokenFees, nativeFee))
			if nativeBalance.Cmp(need) <= 0 {
				nativeSkipReason = cryptoproof.ReasonInsufficientGas
			} else {
				amount := new(big.Int).Sub(nativeBalance, need)
				if err := evmSimulateCall(ctx, rpc, map[string]any{
					"from": from, "to": destination, "value": "0x" + amount.Text(16),
				}); err != nil {
					if cryptoproof.IsExecutionReverted(err) {
						nativeSkipReason = cryptoproof.ReasonTransferSimulationFailed
					} else {
						return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
					}
				} else {
					nativeAmount = amount.String()
					nativeTransferable = true
					totalFees.Add(totalFees, nativeFee)
				}
			}
		}
	}
	totalFeeStr := totalFees.String()
	if err := impactproof.CheckFeeTotalCaps(policy, totalFeeStr, req.Snapshot.NativeAtomic); err != nil {
		return zero, err
	}
	nativeItem := impactproof.PlanItem{
		AssetKind: impactproof.AssetNative, AssetID: "", Symbol: nativeSymbol, Decimals: 18,
		AmountAtomic: nativeAmount, BalanceBeforeAtomic: nativeBalance.String(),
		Transferable: nativeTransferable,
	}
	if !nativeTransferable {
		if nativeSkipReason == "" {
			nativeSkipReason = cryptoproof.ReasonInsufficientGas
		}
		nativeItem.SkipReason = nativeSkipReason
		nativeItem.AmountAtomic = "0"
	}
	items = append(items, nativeItem)
	items = impactproof.SortPlanItems(items)
	plan := impactproof.SweepPlan{
		ID:          req.PlanID,
		ProofRunID:  req.Intent.ProofRunID,
		Chain:       impactproof.ChainEVM,
		Network:     req.Intent.Network,
		FromAddress: from,
		ToAddress:   destination,
		Items:       items,
		FeePolicy:   policy,
		DryRun:      req.DryRun,
	}
	if err := cryptoproof.FinalizePlanHashes(req, &plan, policy); err != nil {
		return zero, err
	}
	return plan, nil
}

func firstTransferableItem(plan impactproof.SweepPlan) (impactproof.PlanItem, error) {
	for _, item := range plan.Items {
		if item.Transferable {
			return item, nil
		}
	}
	return impactproof.PlanItem{}, fmt.Errorf("evm: plan has no transferable item")
}

// Sign deterministically signs (RFC6979 via go-ethereum) the first
// transferable item in plan order. It supports only native transfers and
// ERC20 transfer(destination, amount); it never creates approvals or arbitrary
// calldata. The caller-supplied key material is never persisted.
func (a *Adapter) Sign(ctx context.Context, plan impactproof.SweepPlan, material impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	var zero impactproof.SignedTransaction
	if a == nil {
		return zero, errors.New("evm: adapter is not configured")
	}
	if plan.Chain != impactproof.ChainEVM {
		return zero, fmt.Errorf("evm: cannot sign chain %q", plan.Chain)
	}
	if err := plan.Network.Validate(); err != nil {
		return zero, err
	}
	item, err := firstTransferableItem(plan)
	if err != nil {
		return zero, err
	}
	if err := cryptoproof.ValidatePlanItemAmounts(item); err != nil {
		return zero, err
	}
	if material.Format != keyFormatEVM {
		return zero, fmt.Errorf("evm: unsupported key format %q", material.Format)
	}
	keyBytes, err := parseEVMPrivateKey(material.Bytes)
	if err != nil {
		return zero, err
	}
	defer wipe(keyBytes)
	priv, err := gethcrypto.ToECDSA(keyBytes)
	if err != nil {
		return zero, fmt.Errorf("evm: invalid private key")
	}
	fromAddr := gethcrypto.PubkeyToAddress(priv.PublicKey).Hex()
	planFrom, err := normalizeAddress(plan.FromAddress)
	if err != nil {
		return zero, err
	}
	if !strings.EqualFold(fromAddr, planFrom) {
		return zero, fmt.Errorf("%w: key does not match plan source address", impactproof.ErrIntentMismatch)
	}
	destination, err := normalizeAddress(plan.ToAddress)
	if err != nil {
		return zero, err
	}
	policy, err := impactproof.NormalizeFeePolicy(plan.FeePolicy)
	if err != nil {
		return zero, err
	}
	ctxAdapter := impactproof.WithAdapterContext(ctx, impactproof.AdapterContext{
		EngagementID: evmEngagementIDFromContext(ctx),
		Chain:        impactproof.ChainEVM,
		Network:      plan.Network,
	})
	rpc, closeRPC, err := a.openSweepRPC(ctxAdapter, plan.Network, cryptoproof.EndpointExecution)
	if err != nil {
		return zero, err
	}
	defer closeRPC()
	chainID, err := a.verifyChainID(ctxAdapter, rpc, plan.Network)
	if err != nil {
		return zero, err
	}
	fees, err := fetchEVMFeePlan(ctxAdapter, rpc, policy)
	if err != nil {
		return zero, err
	}
	var nonceHex string
	if err := rpc.Call(ctxAdapter, "eth_getTransactionCount", []any{planFrom, "pending"}, &nonceHex); err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrInspectionIncomplete, err)
	}
	nonceBig, err := parseHexQuantityBig(nonceHex)
	if err != nil || !nonceBig.IsUint64() {
		return zero, fmt.Errorf("evm: invalid pending nonce")
	}
	nonce := nonceBig.Uint64()

	var toAddr common.Address
	var value *big.Int
	var data []byte
	switch item.AssetKind {
	case impactproof.AssetNative:
		toAddr = common.HexToAddress(destination)
		value, err = cryptoproof.ParseAtomic("native amount", item.AmountAtomic, true)
		if err != nil {
			return zero, err
		}
		data = nil
	case impactproof.AssetERC20:
		tokenAddr, terr := normalizeAddress(item.AssetID)
		if terr != nil {
			return zero, terr
		}
		toAddr = common.HexToAddress(tokenAddr)
		value = big.NewInt(0)
		amount, aerr := cryptoproof.ParseAtomic("erc20 amount", item.AmountAtomic, true)
		if aerr != nil {
			return zero, aerr
		}
		data, err = encodeERC20Transfer(destination, amount)
		if err != nil {
			return zero, err
		}
	default:
		return zero, fmt.Errorf("%w: unsupported evm asset kind %s", impactproof.ErrArbitraryCall, item.AssetKind)
	}
	call := map[string]any{"from": planFrom, "to": toAddr.Hex(), "value": "0x" + value.Text(16)}
	if len(data) > 0 {
		call["data"] = "0x" + hex.EncodeToString(data)
	}
	gas, err := evmEstimateGas(ctxAdapter, rpc, call)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", impactproof.ErrSimulationFailed, err)
	}
	fee := new(big.Int).Mul(new(big.Int).SetUint64(gas), fees.perGas)
	if err := impactproof.CheckFeeLimit("total fee", fee.String(), policy.MaxTotalFeeAtomic); err != nil {
		return zero, err
	}
	var tx *types.Transaction
	chainIDBig := big.NewInt(chainID)
	if fees.isType2 {
		tx = types.NewTx(&types.DynamicFeeTx{
			ChainID:   chainIDBig,
			Nonce:     nonce,
			GasTipCap: new(big.Int).Set(fees.priority),
			GasFeeCap: new(big.Int).Set(fees.perGas),
			Gas:       gas,
			To:        &toAddr,
			Value:     value,
			Data:      data,
		})
	} else {
		tx = types.NewTx(&types.LegacyTx{
			Nonce:    nonce,
			GasPrice: new(big.Int).Set(fees.perGas),
			Gas:      gas,
			To:       &toAddr,
			Value:    value,
			Data:     data,
		})
	}
	signedTx, err := types.SignTx(tx, types.LatestSignerForChainID(chainIDBig), priv)
	if err != nil {
		return zero, fmt.Errorf("evm: sign transaction failed")
	}
	raw, err := signedTx.MarshalBinary()
	if err != nil {
		return zero, fmt.Errorf("evm: encode signed transaction failed")
	}
	signed := impactproof.SignedTransaction{
		Raw:              raw,
		Hash:             strings.ToLower(signedTx.Hash().Hex()),
		NonceOrBlockhash: strconv.FormatUint(nonce, 10),
		FeeAtomic:        fee.String(),
		IntentHash:       plan.IntentHash,
	}
	if err := cryptoproof.ValidateSignedPayload(signed, plan.IntentHash); err != nil {
		return zero, err
	}
	return signed, nil
}

// DecodeRawTransaction independently decodes an RLP EVM signed transaction
// and rejects contract creation, arbitrary calldata or non-transfer calls.
func (a *Adapter) DecodeRawTransaction(ctx context.Context, network impactproof.Network, raw []byte) (impactproof.DecodedTransaction, error) {
	var zero impactproof.DecodedTransaction
	if a == nil {
		return zero, errors.New("evm: adapter is not configured")
	}
	if len(raw) == 0 {
		return zero, fmt.Errorf("evm: raw transaction is empty")
	}
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(raw); err != nil {
		return zero, fmt.Errorf("evm: invalid signed transaction encoding")
	}
	expectedChainID, err := a.expectedChainIDFor(ctx, evmEngagementIDFromContext(ctx), network)
	if err != nil {
		return zero, err
	}
	if tx.ChainId() == nil || tx.ChainId().Cmp(big.NewInt(expectedChainID)) != 0 {
		return zero, fmt.Errorf("evm: signed tx chain id does not match configured network")
	}
	signer := types.LatestSignerForChainID(tx.ChainId())
	from, err := types.Sender(signer, tx)
	if err != nil {
		return zero, fmt.Errorf("evm: invalid transaction signature")
	}
	if tx.To() == nil {
		return zero, fmt.Errorf("%w: contract creation is not permitted", impactproof.ErrArbitraryCall)
	}
	feeCap := tx.GasPrice()
	if tx.Type() == types.DynamicFeeTxType {
		feeCap = tx.GasFeeCap()
	}
	if feeCap == nil {
		feeCap = big.NewInt(0)
	}
	fee := new(big.Int).Mul(new(big.Int).SetUint64(tx.Gas()), feeCap)
	base := impactproof.DecodedTransaction{
		Chain:            impactproof.ChainEVM,
		Hash:             strings.ToLower(tx.Hash().Hex()),
		From:             from.Hex(),
		To:               tx.To().Hex(),
		FeeAtomic:        fee.String(),
		NonceOrBlockhash: strconv.FormatUint(tx.Nonce(), 10),
	}
	value := tx.Value()
	if value == nil {
		value = big.NewInt(0)
	}
	data := tx.Data()
	if len(data) == 0 {
		if value.Sign() <= 0 {
			return zero, fmt.Errorf("%w: native transfer value must be positive", impactproof.ErrArbitraryCall)
		}
		base.AssetKind = impactproof.AssetNative
		base.AssetID = ""
		base.Destination = tx.To().Hex()
		base.AmountAtomic = value.String()
		base.Method = "native_transfer"
		return base, nil
	}
	if len(data) != erc20TransferDataLen || hex.EncodeToString(data[:4]) != selTransfer {
		return zero, fmt.Errorf("%w: only ERC20 transfer(address,uint256) calldata is permitted", impactproof.ErrArbitraryCall)
	}
	if value.Sign() != 0 {
		return zero, fmt.Errorf("%w: ERC20 transfer must not send native value", impactproof.ErrArbitraryCall)
	}
	if strings.TrimSpace(tx.To().Hex()) == "" {
		return zero, fmt.Errorf("%w: ERC20 token contract is required", impactproof.ErrArbitraryCall)
	}
	for _, b := range data[4:16] {
		if b != 0 {
			return zero, fmt.Errorf("%w: invalid ERC20 recipient padding", impactproof.ErrArbitraryCall)
		}
	}
	recipient := common.BytesToAddress(data[16:36])
	if recipient == (common.Address{}) {
		return zero, fmt.Errorf("%w: ERC20 recipient is zero address", impactproof.ErrArbitraryCall)
	}
	amount := new(big.Int).SetBytes(data[36:68])
	if amount.Sign() <= 0 {
		return zero, fmt.Errorf("%w: ERC20 transfer amount must be positive", impactproof.ErrArbitraryCall)
	}
	base.AssetKind = impactproof.AssetERC20
	base.AssetID = tx.To().Hex()
	base.Destination = recipient.Hex()
	base.AmountAtomic = amount.String()
	base.Method = "erc20_transfer"
	return base, nil
}

// Broadcast sends the raw signed transaction and resolves the tx hash from the
// response or a chain lookup (dropped response retry-safe). It never returns a
// locally computed hash that is absent from the node.
func (a *Adapter) Broadcast(ctx context.Context, signed impactproof.SignedTransaction) (impactproof.TxHash, error) {
	if a == nil {
		return "", errors.New("evm: adapter is not configured")
	}
	if len(signed.Raw) == 0 {
		return "", fmt.Errorf("evm: signed raw transaction is empty")
	}
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(signed.Raw); err != nil {
		return "", fmt.Errorf("evm: invalid signed transaction encoding")
	}
	localHash := strings.ToLower(tx.Hash().Hex())
	if signed.Hash != "" && !strings.EqualFold(signed.Hash, localHash) {
		return "", fmt.Errorf("%w: signed hash does not match raw transaction", impactproof.ErrTxConflict)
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
	if _, err := a.verifyChainID(ctx, rpc, network); err != nil {
		return "", err
	}
	send := func(c context.Context) (string, error) {
		var out string
		if err := rpc.Call(c, "eth_sendRawTransaction", []any{"0x" + hex.EncodeToString(signed.Raw)}, &out); err != nil {
			return "", err
		}
		return out, nil
	}
	lookup := func(c context.Context) (string, bool, error) {
		var raw json.RawMessage
		if err := rpc.Call(c, "eth_getTransactionByHash", []any{localHash}, &raw); err != nil {
			return "", false, err
		}
		if len(strings.TrimSpace(string(raw))) == 0 || strings.TrimSpace(string(raw)) == "null" {
			return "", false, nil
		}
		var obj struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			return "", false, nil
		}
		if obj.Hash == "" || !strings.EqualFold(obj.Hash, localHash) {
			return "", false, nil
		}
		return obj.Hash, true, nil
	}
	txHash, err := cryptoproof.BroadcastWithLookup(ctx, localHash, true, send, lookup)
	if err != nil {
		var rpcErr *cryptoproof.RPCError
		if errors.As(err, &rpcErr) {
			msg := strings.ToLower(rpcErr.Message)
			if strings.Contains(msg, "nonce too low") || strings.Contains(msg, "nonce") {
				return "", fmt.Errorf("%w: %v", impactproof.ErrNonceConflict, err)
			}
			if strings.Contains(msg, "already known") || strings.Contains(msg, "replacement") {
				return "", fmt.Errorf("%w: %v", impactproof.ErrTxConflict, err)
			}
		}
		return "", err
	}
	return impactproof.TxHash(txHash), nil
}

type evmReceiptResponse struct {
	TransactionHash   string  `json:"transactionHash"`
	BlockNumber       *string `json:"blockNumber"`
	BlockHash         string  `json:"blockHash"`
	Status            string  `json:"status"`
	GasUsed           *string `json:"gasUsed"`
	EffectiveGasPrice *string `json:"effectiveGasPrice"`
	GasPrice          *string `json:"gasPrice"`
}

func fetchEVMReceiptRaw(ctx context.Context, rpc cryptoproof.JSONRPC, hash string) (impactproof.TxReceipt, []byte, error) {
	var zero impactproof.TxReceipt
	var raw json.RawMessage
	if err := rpc.Call(ctx, "eth_getTransactionReceipt", []any{hash}, &raw); err != nil {
		return zero, nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return zero, nil, fmt.Errorf("%w: evm receipt not found", impactproof.ErrReceiptNotFound)
	}
	var resp evmReceiptResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return zero, nil, fmt.Errorf("evm: malformed receipt response")
	}
	if resp.TransactionHash == "" || !strings.EqualFold(resp.TransactionHash, hash) {
		return zero, nil, fmt.Errorf("evm: receipt transaction hash mismatch")
	}
	if resp.BlockNumber == nil || strings.TrimSpace(*resp.BlockNumber) == "" {
		return zero, nil, fmt.Errorf("evm: receipt missing block number")
	}
	blockNumber, err := parseHexQuantityInt64(*resp.BlockNumber)
	if err != nil || blockNumber <= 0 {
		return zero, nil, fmt.Errorf("evm: receipt block number is invalid")
	}
	if strings.TrimSpace(resp.BlockHash) == "" || strings.EqualFold(resp.BlockHash, "0x") {
		return zero, nil, fmt.Errorf("evm: receipt missing block hash")
	}
	status, err := cryptoproof.NormalizeReceiptStatus(resp.Status)
	if err != nil {
		return zero, nil, fmt.Errorf("evm: receipt missing status")
	}
	if resp.GasUsed == nil || *resp.GasUsed == "" {
		return zero, nil, fmt.Errorf("evm: receipt missing gas used")
	}
	gasUsed, err := parseHexQuantityBig(*resp.GasUsed)
	if err != nil || gasUsed.Sign() <= 0 {
		return zero, nil, fmt.Errorf("evm: receipt gas used is invalid")
	}
	priceStr := ""
	if resp.EffectiveGasPrice != nil && strings.TrimSpace(*resp.EffectiveGasPrice) != "" {
		priceStr = *resp.EffectiveGasPrice
	} else if resp.GasPrice != nil && strings.TrimSpace(*resp.GasPrice) != "" {
		priceStr = *resp.GasPrice
	}
	feeAtomic := "0"
	if priceStr != "" {
		price, perr := parseHexQuantityBig(priceStr)
		if perr != nil {
			return zero, nil, fmt.Errorf("evm: receipt gas price is invalid")
		}
		feeAtomic = new(big.Int).Mul(gasUsed, price).String()
	}
	if status == "success" && feeAtomic == "0" && priceStr == "" {
		return zero, nil, fmt.Errorf("evm: receipt missing fee data")
	}
	var blockHex string
	if err := rpc.Call(ctx, "eth_blockNumber", nil, &blockHex); err != nil {
		return zero, nil, err
	}
	latest, err := parseHexQuantityInt64(blockHex)
	if err != nil {
		return zero, nil, err
	}
	confirmations := int64(0)
	if latest >= blockNumber {
		confirmations = latest - blockNumber + 1
	}
	if confirmations <= 0 {
		return zero, nil, fmt.Errorf("%w: evm receipt has no confirmations yet", impactproof.ErrReceiptNotFound)
	}
	receipt := impactproof.TxReceipt{
		TxHash:            impactproof.TxHash(strings.ToLower(resp.TransactionHash)),
		BlockNumber:       blockNumber,
		BlockHash:         resp.BlockHash,
		Confirmations:     int(confirmations),
		Status:            status,
		FeeAtomic:         feeAtomic,
		RawResponseSHA256: cryptoproof.SHA256Ref(raw),
	}
	if err := cryptoproof.ValidateReceipt(receipt); err != nil {
		return zero, nil, err
	}
	return receipt, raw, nil
}

// Receipt fetches and validates an EVM receipt from the execution RPC.
func (a *Adapter) Receipt(ctx context.Context, hash impactproof.TxHash) (impactproof.TxReceipt, error) {
	if a == nil {
		return impactproof.TxReceipt{}, errors.New("evm: adapter is not configured")
	}
	if strings.TrimSpace(string(hash)) == "" {
		return impactproof.TxReceipt{}, fmt.Errorf("evm: tx hash is required")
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
	if _, err := a.verifyChainID(ctx, rpc, network); err != nil {
		return impactproof.TxReceipt{}, err
	}
	receipt, _, err := fetchEVMReceiptRaw(ctx, rpc, string(hash))
	if err != nil {
		return impactproof.TxReceipt{}, err
	}
	return receipt, nil
}

func fetchEVMBalanceCall(ctx context.Context, rpc cryptoproof.JSONRPC, tokenAddr, wallet string) (string, []byte, error) {
	var raw string
	data := "0x" + selBalanceOf + padAddress(wallet)
	if err := rpc.Call(ctx, "eth_call", []any{
		map[string]any{"to": tokenAddr, "data": data}, "latest",
	}, &raw); err != nil {
		return "", nil, err
	}
	balance, err := decodeUint256Hex(raw)
	if err != nil {
		return "", nil, err
	}
	rawBytes, _ := json.Marshal(raw)
	return balance.String(), rawBytes, nil
}

// VerifyTransaction fetches the receipt and source/destination balances via
// the independent verifier RPC (or the shared lab node when mode is
// shared_node) and returns them with a response digest.
func (a *Adapter) VerifyTransaction(ctx context.Context, req impactproof.VerifyTransactionRequest) (impactproof.OnChainVerification, error) {
	var zero impactproof.OnChainVerification
	if a == nil {
		return zero, errors.New("evm: adapter is not configured")
	}
	if req.Chain != impactproof.ChainEVM {
		return zero, fmt.Errorf("evm: cannot verify chain %q", req.Chain)
	}
	ctx = evmRequestContext(ctx, req.EngagementID, req.Chain, req.Network)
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
	if _, err := a.verifyChainID(ctx, rpc, req.Network); err != nil {
		return zero, err
	}
	receipt, receiptRaw, err := fetchEVMReceiptRaw(ctx, rpc, req.TxHash)
	if err != nil {
		return zero, err
	}
	from, err := normalizeAddress(req.FromAddress)
	if err != nil {
		return zero, err
	}
	to, err := normalizeAddress(req.ToAddress)
	if err != nil {
		return zero, err
	}
	after := make([]impactproof.BalanceObservation, 0, 2)
	digestParts := append([]byte(nil), receiptRaw...)
	switch req.AssetKind {
	case impactproof.AssetNative:
		for _, addr := range []string{from, to} {
			var balHex string
			if err := rpc.Call(ctx, "eth_getBalance", []any{addr, "latest"}, &balHex); err != nil {
				return zero, err
			}
			bal, err := parseHexQuantityBig(balHex)
			if err != nil {
				return zero, err
			}
			after = append(after, impactproof.BalanceObservation{
				Address: addr, AssetKind: impactproof.AssetNative, AssetID: "", BalanceAtomic: bal.String(),
			})
			digestParts = append(digestParts, []byte(balHex)...)
		}
	case impactproof.AssetERC20:
		tokenAddr, err := normalizeAddress(req.AssetID)
		if err != nil {
			return zero, err
		}
		for _, addr := range []string{from, to} {
			bal, rawBal, err := fetchEVMBalanceCall(ctx, rpc, tokenAddr, addr)
			if err != nil {
				return zero, err
			}
			after = append(after, impactproof.BalanceObservation{
				Address: addr, AssetKind: impactproof.AssetERC20, AssetID: tokenAddr, BalanceAtomic: bal,
			})
			digestParts = append(digestParts, rawBal...)
		}
	default:
		return zero, fmt.Errorf("%w: unsupported asset kind %s", impactproof.ErrArbitraryCall, req.AssetKind)
	}
	return impactproof.OnChainVerification{
		Receipt:           receipt,
		AfterBalances:     after,
		RawResponseSHA256: cryptoproof.SHA256Ref(digestParts),
	}, nil
}

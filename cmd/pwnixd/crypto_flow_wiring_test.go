package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type flowEVMState struct {
	mu           sync.Mutex
	chainID      int64
	blockNumber  int64
	baseFee      *big.Int
	priorityFee  *big.Int
	gasPrice     *big.Int
	native       map[string]*big.Int
	nonces       map[string]uint64
	receipts     map[string]map[string]any
	txs          map[string]map[string]any
	sendRawCalls int
	calls        int
}

func newFlowEVMState(chainID int64) *flowEVMState {
	return &flowEVMState{
		chainID: chainID, blockNumber: 100,
		baseFee: big.NewInt(1_000_000_000), priorityFee: big.NewInt(0), gasPrice: big.NewInt(1_000_000_000),
		native: map[string]*big.Int{}, nonces: map[string]uint64{},
		receipts: map[string]map[string]any{}, txs: map[string]map[string]any{},
	}
}

func (s *flowEVMState) setNative(addr, wei string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := new(big.Int).SetString(wei, 10)
	if !ok {
		panic("bad wei")
	}
	s.native[strings.ToLower(addr)] = n
}

func (s *flowEVMState) sendRawCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendRawCalls
}

func (s *flowEVMState) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func flowHexQuantity64(v int64) string { return "0x" + strconv.FormatInt(v, 16) }

func flowHexQuantityBig(n *big.Int) string {
	if n == nil || n.Sign() <= 0 {
		return "0x0"
	}
	return "0x" + n.Text(16)
}

func flowCloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func flowApplyTx(s *flowEVMState, tx *types.Transaction) (string, string) {
	if tx.ChainId() == nil || tx.ChainId().Int64() != s.chainID {
		return "", "invalid chain id"
	}
	signer := types.LatestSignerForChainID(tx.ChainId())
	from, err := types.Sender(signer, tx)
	if err != nil {
		return "", "invalid sender"
	}
	fromLower := strings.ToLower(from.Hex())
	if expected := s.nonces[fromLower]; tx.Nonce() != expected {
		if tx.Nonce() < expected {
			return "", "nonce too low"
		}
		return "", "nonce too high"
	}
	localHash := strings.ToLower(tx.Hash().Hex())
	if _, exists := s.receipts[localHash]; exists {
		return "", "already known"
	}
	feeCap := tx.GasPrice()
	if tx.Type() == types.DynamicFeeTxType {
		feeCap = tx.GasFeeCap()
	}
	gasFee := new(big.Int).Mul(new(big.Int).SetUint64(tx.Gas()), feeCap)
	nativeBal := s.native[fromLower]
	if nativeBal == nil {
		nativeBal = big.NewInt(0)
	}
	value := tx.Value()
	if value == nil {
		value = big.NewInt(0)
	}
	if nativeBal.Cmp(new(big.Int).Add(gasFee, value)) < 0 {
		return "", "insufficient funds"
	}
	to := tx.To()
	if to == nil {
		return "", "contract creation not supported"
	}
	if len(tx.Data()) != 0 {
		return "", "unsupported calldata"
	}
	if value.Sign() <= 0 {
		return "", "zero native transfer"
	}
	toLower := strings.ToLower(to.Hex())
	if _, ok := s.native[toLower]; !ok {
		s.native[toLower] = big.NewInt(0)
	}
	s.native[toLower] = new(big.Int).Add(s.native[toLower], value)
	s.native[fromLower] = new(big.Int).Sub(nativeBal, new(big.Int).Add(gasFee, value))
	s.nonces[fromLower] = tx.Nonce() + 1
	s.blockNumber++
	blockHash := "0x" + hex.EncodeToString(flowSHA256Bytes("evm-block:"+strconv.FormatInt(s.blockNumber, 10)+":"+localHash))
	receipt := map[string]any{
		"transactionHash":   localHash,
		"blockNumber":       flowHexQuantity64(s.blockNumber),
		"blockHash":         blockHash,
		"status":            "0x1",
		"gasUsed":           flowHexQuantity64(int64(tx.Gas())),
		"effectiveGasPrice": flowHexQuantityBig(feeCap),
		"logs":              []any{},
	}
	txObj := map[string]any{
		"hash":        localHash,
		"blockNumber": flowHexQuantity64(s.blockNumber),
		"blockHash":   blockHash,
		"from":        from.Hex(),
		"to":          to.Hex(),
		"nonce":       flowHexQuantity64(int64(tx.Nonce())),
		"value":       flowHexQuantityBig(value),
		"gas":         flowHexQuantity64(int64(tx.Gas())),
		"gasPrice":    flowHexQuantityBig(feeCap),
		"input":       "0x",
	}
	s.receipts[localHash] = receipt
	s.txs[localHash] = txObj
	return localHash, ""
}

func flowSHA256Bytes(in string) []byte {
	sum := sha256.Sum256([]byte(in))
	return sum[:]
}

// newFlowEVMServer routes JSON-RPC by longest path prefix so one TLS test
// server/client can serve both lab and mainnet chain states.
func newFlowEVMServer(t *testing.T, routes map[string]*flowEVMState, useTLS bool) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var state *flowEVMState
		bestLen := -1
		for prefix, candidate := range routes {
			if prefix == "" || strings.HasPrefix(r.URL.Path, prefix) {
				if len(prefix) > bestLen {
					state = candidate
					bestLen = len(prefix)
				}
			}
		}
		if state == nil {
			http.Error(w, "no route", http.StatusNotFound)
			return
		}
		var req struct {
			JSONRPC string            `json:"jsonrpc"`
			ID      json.RawMessage   `json:"id"`
			Method  string            `json:"method"`
			Params  []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		writeResult := func(result any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		}
		writeError := func(code int, msg string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": code, "message": msg}})
		}
		state.mu.Lock()
		state.calls++
		state.mu.Unlock()
		switch req.Method {
		case "eth_chainId":
			state.mu.Lock()
			cid := state.chainID
			state.mu.Unlock()
			writeResult(flowHexQuantity64(cid))
		case "eth_blockNumber":
			state.mu.Lock()
			bn := state.blockNumber
			state.mu.Unlock()
			writeResult(flowHexQuantity64(bn))
		case "eth_getBalance":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			state.mu.Lock()
			bal := state.native[strings.ToLower(addr)]
			if bal == nil {
				bal = big.NewInt(0)
			} else {
				bal = new(big.Int).Set(bal)
			}
			state.mu.Unlock()
			writeResult(flowHexQuantityBig(bal))
		case "eth_getBlockByNumber":
			state.mu.Lock()
			res := map[string]any{"number": flowHexQuantity64(state.blockNumber)}
			if state.baseFee != nil {
				res["baseFeePerGas"] = flowHexQuantityBig(state.baseFee)
			}
			state.mu.Unlock()
			writeResult(res)
		case "eth_maxPriorityFeePerGas":
			state.mu.Lock()
			p := new(big.Int).Set(state.priorityFee)
			state.mu.Unlock()
			writeResult(flowHexQuantityBig(p))
		case "eth_gasPrice":
			state.mu.Lock()
			gp := new(big.Int).Set(state.gasPrice)
			state.mu.Unlock()
			writeResult(flowHexQuantityBig(gp))
		case "eth_getTransactionCount":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			state.mu.Lock()
			nonce := state.nonces[strings.ToLower(addr)]
			state.mu.Unlock()
			writeResult(flowHexQuantity64(int64(nonce)))
		case "eth_estimateGas":
			writeResult(flowHexQuantity64(21000))
		case "eth_call":
			writeResult("0x")
		case "eth_sendRawTransaction":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			raw, _ := hex.DecodeString(strings.TrimPrefix(rawHex, "0x"))
			tx := new(types.Transaction)
			if err := tx.UnmarshalBinary(raw); err != nil {
				writeError(-32000, "invalid transaction")
				return
			}
			state.mu.Lock()
			state.sendRawCalls++
			hash, rpcErr := flowApplyTx(state, tx)
			state.mu.Unlock()
			if rpcErr != "" {
				writeError(-32000, rpcErr)
				return
			}
			writeResult(hash)
		case "eth_getTransactionByHash":
			var hash string
			_ = json.Unmarshal(req.Params[0], &hash)
			state.mu.Lock()
			txObj, ok := state.txs[strings.ToLower(hash)]
			var copyObj map[string]any
			if ok {
				copyObj = flowCloneMap(txObj)
			}
			state.mu.Unlock()
			if !ok {
				writeResult(nil)
				return
			}
			writeResult(copyObj)
		case "eth_getTransactionReceipt":
			var hash string
			_ = json.Unmarshal(req.Params[0], &hash)
			state.mu.Lock()
			rec, ok := state.receipts[strings.ToLower(hash)]
			var cp map[string]any
			if ok {
				cp = flowCloneMap(rec)
			}
			state.mu.Unlock()
			if !ok {
				writeResult(nil)
				return
			}
			writeResult(cp)
		default:
			writeError(-32601, "method not found")
		}
	})
	var srv *httptest.Server
	if useTLS {
		srv = httptest.NewTLSServer(handler)
	} else {
		srv = httptest.NewServer(handler)
	}
	t.Cleanup(srv.Close)
	return srv
}

type flowEnv struct {
	t          *testing.T
	ctx        context.Context
	dir        string
	st         *store.Store
	sealer     *secrets.Sealer
	redactor   *vault.Redactor
	vault      *vault.Service
	ev         *evidence.Service
	approvals  *approval.Service
	svc        *impactproof.Service
	eng        domain.Engagement
	now        time.Time
	nowFn      func() time.Time
	keyFormat  string
	rawKey     []byte
	from       string
	to         string
	destID     string
	findingSeq int
}

func newFlowEnv(t *testing.T) *flowEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x51}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	ev, err := buildCryptoEvidenceService(ctx, st, artStore, sealer, verifySvc, redactor, nowFn)
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}

	eng := domain.Engagement{
		ID: "eng-flow", Name: "Crypto flow wiring", Client: "owner",
		ContractRef: "CTR-FLOW", AuthorizedBy: "owner",
		Status: domain.EngagementActive, Environment: domain.EnvironmentLab,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-flow", EngagementID: eng.ID, Type: domain.ScopeDomain,
		Value: "target.example", Note: "owner authorized scope", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: eng.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{policy.PackCrypto},
		CapsJSON:          "{}", UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, domain.CryptoProofConfig{
		EngagementID: eng.ID, FingerprintSalt: bytes.Repeat([]byte{0x52}, 32),
		DefaultNetwork: domain.NetworkLabLocal, MainnetEnabled: false,
		TokenAllowlistJSON: "[]", CapsJSON: "{}", UpdatedBy: "operator", UpdatedAt: now,
	}))

	keySum := sha256.Sum256([]byte("pwnix-v5-flow-evm-key"))
	priv, err := gethcrypto.ToECDSA(keySum[:])
	require.NoError(t, err)
	from := gethcrypto.PubkeyToAddress(priv.PublicKey).Hex()
	destSum := sha256.Sum256([]byte("pwnix-v5-flow-evm-dest"))
	destPriv, err := gethcrypto.ToECDSA(destSum[:])
	require.NoError(t, err)
	to := gethcrypto.PubkeyToAddress(destPriv.PublicKey).Hex()
	destID := "dst_" + eng.ID + "_evm_custody"
	require.NoError(t, st.CreateCryptoDestination(ctx, domain.CryptoDestination{
		ID: destID, EngagementID: eng.ID, Chain: domain.ChainEVM,
		Address: to, Label: "custody", RegisteredBy: "operator", CreatedAt: now,
	}))
	approvals := &approval.Service{Store: st, Now: nowFn}
	return &flowEnv{
		t: t, ctx: ctx, dir: dir, st: st, sealer: sealer, redactor: redactor,
		vault: vaultSvc, ev: ev, approvals: approvals, eng: eng, now: now, nowFn: nowFn,
		keyFormat: "evm_private_key", rawKey: append([]byte(nil), keySum[:]...),
		from: from, to: to, destID: destID,
	}
}

func (e *flowEnv) wire(httpClient *http.Client) {
	e.t.Helper()
	adapters := buildCryptoAdaptersWithHTTPClient(config.Config{DataDir: e.dir}, e.st, e.vault, e.nowFn, httpClient)
	require.NotNil(e.t, adapters[impactproof.ChainEVM])
	e.svc = buildCryptoImpactService(e.st, e.ev, e.approvals, adapters, e.nowFn)
}

func (e *flowEnv) seedEndpoint(suffix, network, kind, expected, rawURL string) {
	e.t.Helper()
	seedCryptoWiringEndpoint(e.t, e.ctx, e.st, e.vault, e.now, e.eng.ID, suffix, "evm", network, kind, expected, rawURL)
}

func (e *flowEnv) keyMaterial() impactproof.KeyMaterial {
	return impactproof.KeyMaterial{Format: e.keyFormat, Bytes: append([]byte(nil), e.rawKey...)}
}

func (e *flowEnv) seedFinding(proofID string, chain domain.Chain, format domain.KeyFormat, address string, raw []byte) domain.CryptoWalletFinding {
	e.t.Helper()
	e.findingSeq++
	rawCopy := append([]byte(nil), raw...)
	sum := sha256.Sum256(rawCopy)
	rawSHA := "sha256:" + hex.EncodeToString(sum[:])
	fp := hex.EncodeToString(sum[:])
	sourceRef := fmt.Sprintf("https://target.example/findings/%s/key-%d", proofID, e.findingSeq)
	cap, err := e.ev.Capture(e.ctx, evidence.CaptureRequest{
		EngagementID: e.eng.ID, RunID: proofID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(format),
		Chain: string(chain), Address: address, Source: "flow.config", SourceRef: sourceRef,
		Data: rawCopy, ProvenanceJSON: json.RawMessage(`{"test":"v5-flow"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "operator", KeyFingerprint: fp,
	})
	require.NoError(e.t, err)
	finding := domain.CryptoWalletFinding{
		ID: fmt.Sprintf("find_%s_%d", proofID, e.findingSeq), EngagementID: e.eng.ID,
		ProofRunID: proofID, EvidenceID: cap.ID, SourceKind: domain.SourceLab,
		SourceRef: sourceRef, Format: format, Chain: chain, Address: address,
		KeyFingerprint: fp, RawSHA256: rawSHA, MaskedPreview: cap.MaskedPreview,
		Confidence: 1, Validated: true, ProvenanceJSON: `{"test":"v5-flow"}`, CreatedAt: e.now,
	}
	require.NoError(e.t, finding.Validate())
	require.NoError(e.t, e.st.UpsertCryptoWalletFinding(e.ctx, finding))
	loaded, err := e.st.GetCryptoWalletFinding(e.ctx, finding.ID)
	require.NoError(e.t, err)
	return *loaded
}

func (e *flowEnv) createProof(id string, chain impactproof.Chain, network impactproof.Network, kind domain.ProofKind, destID, destAddr, findingID, wallet string) domain.CryptoProofRun {
	e.t.Helper()
	run := domain.CryptoProofRun{
		ID: id, EngagementID: e.eng.ID, Kind: kind, Status: domain.ProofRequested,
		Chain: domain.Chain(chain), Network: domain.Network(network),
		SourceKind: domain.SourceLab, SourceRef: "lab-1",
		KeyFindingID: findingID, WalletAddress: wallet,
		DestinationID: destID, DestinationAddress: destAddr,
		CreatedBy: "operator", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateCryptoProofRun(e.ctx, run))
	return run
}

func (e *flowEnv) snapshot(chain impactproof.Chain, network impactproof.Network, addr, native, rpcRef string) impactproof.WalletSnapshot {
	sum := sha256.Sum256([]byte("snapshot-" + addr + string(network)))
	return impactproof.WalletSnapshot{
		Chain: chain, Network: network, Address: addr, NativeAtomic: native,
		BlockHeight: "100", CapturedAt: e.now,
		RawResponseSHA256: "sha256:" + hex.EncodeToString(sum[:]),
		RPCRef:            rpcRef, RentExemptReserveAtomic: "2039280",
	}
}

func flowFeePolicy() impactproof.FeePolicy {
	return impactproof.FeePolicy{
		MaxFeeAtomic:         "100000000000",
		MaxPriorityFeeAtomic: "10000000000",
		MaxTotalFeeAtomic:    "100000000000000000",
		MaxFeePercent:        10,
	}
}

func (e *flowEnv) enableMainnet() {
	e.t.Helper()
	cfg, err := e.st.GetCryptoProofConfig(e.ctx, e.eng.ID)
	require.NoError(e.t, err)
	cfg.MainnetEnabled = true
	cfg.CapsJSON = fmt.Sprintf(`{"amount_caps":{"mainnet":{"evm":%q}},"fee_caps":{"evm":{"mainnet":{"max_fee_atomic":"100000000000","max_priority_fee_atomic":"10000000000","max_total_fee_atomic":"100000000000000000"}}}}`, "5000000000000000000")
	cfg.UpdatedAt = e.now
	require.NoError(e.t, e.st.UpsertCryptoProofConfig(e.ctx, *cfg))
}

func TestCryptoWiringEVMTestnetExecutorVerifyAndReconstructBareContext(t *testing.T) {
	env := newFlowEnv(t)
	state := newFlowEVMState(11155111)
	state.setNative(env.from, "1000000000000000000")
	state.setNative(env.to, "0")
	srv := newFlowEVMServer(t, map[string]*flowEVMState{"": state}, true)
	env.seedEndpoint("evm_flow_testnet_exec", "testnet", "execution", "11155111", srv.URL+"/exec")
	env.seedEndpoint("evm_flow_testnet_verify", "testnet", "verifier", "11155111", srv.URL+"/verify")
	env.wire(srv.Client())

	proofID := "proof_flow_testnet"
	finding := env.seedFinding(proofID, domain.ChainEVM, domain.KeyFormatEVMPrivateKey, env.from, env.rawKey)
	proof := env.createProof(proofID, impactproof.ChainEVM, impactproof.NetworkTestnet,
		domain.ProofLiveSweep, env.destID, env.to, finding.ID, env.from)
	snap := env.snapshot(impactproof.ChainEVM, impactproof.NetworkTestnet, env.from, "1000000000000000000", "vault:testnet-exec")
	plan, err := env.svc.Executor.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkTestnet, From: env.from, To: env.to,
		Snapshot: snap, FeePolicy: flowFeePolicy(),
	})
	require.NoError(t, err)
	signed, err := env.svc.Executor.Sign(env.ctx, plan.ID, env.keyMaterial(), false)
	require.NoError(t, err)
	require.Equal(t, 0, state.sendRawCount())

	// Idempotent re-sign reconstructs the sealed testnet payload using a bare
	// context; expected_chain_id must resolve from the engagement endpoint.
	reconstructed, err := env.svc.Executor.Sign(context.Background(), plan.ID, env.keyMaterial(), false)
	require.NoError(t, err)
	require.Equal(t, signed.Hash, reconstructed.Hash)
	require.Equal(t, signed.IntentHash, reconstructed.IntentHash)

	out, err := env.svc.Executor.Broadcast(env.ctx, plan.ID, signed)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, out.Status)
	require.Equal(t, 1, state.sendRawCount())

	// Executor.Verify with a bare job/engine context must resolve both the
	// execution and independent verifier endpoints from the plan engagement.
	res, err := env.svc.Executor.Verify(context.Background(), proofID)
	require.NoError(t, err)
	require.True(t, res.Verified, res.Reason)
	require.Equal(t, "verified", res.Status)
	require.Equal(t, impactproof.VerificationModeIndependentRPC, res.Mode)

	transfers, err := env.st.ListCryptoTransfersByPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	tr := transfers[0]
	tv, ok := env.adapters()[impactproof.ChainEVM].(impactproof.TransactionVerifier)
	require.True(t, ok)
	verifyReq := impactproof.VerifyTransactionRequest{
		EngagementID: env.eng.ID, Chain: impactproof.ChainEVM, Network: impactproof.NetworkTestnet,
		FromAddress: tr.FromAddress, ToAddress: tr.ToAddress,
		AssetKind: impactproof.AssetKind(tr.AssetKind), AssetID: tr.AssetID,
		AmountAtomic: tr.AmountAtomic, TxHash: tr.TxHash,
	}
	beforeCalls := state.callCount()
	onChain, err := tv.VerifyTransaction(context.Background(), verifyReq)
	require.NoError(t, err)
	require.Equal(t, "success", onChain.Receipt.Status)
	require.Equal(t, tr.TxHash, string(onChain.Receipt.TxHash))
	require.Greater(t, state.callCount(), beforeCalls)

	// A direct adapter caller with an engagement that has no configured
	// endpoint fails closed before dialing any RPC.
	missingEng := seedCryptoWiringEngagement(t, env.ctx, env.st, env.now, "flow-unconfigured")
	missingReq := verifyReq
	missingReq.EngagementID = missingEng.ID
	beforeCalls = state.callCount()
	_, err = tv.VerifyTransaction(context.Background(), missingReq)
	require.Error(t, err)
	require.Equal(t, beforeCalls, state.callCount())

	// Executor.Verify also fails closed after endpoints are disabled, without
	// issuing verifier/execution RPC calls.
	eps, err := env.st.ListCryptoRPCEndpoints(env.ctx, env.eng.ID)
	require.NoError(t, err)
	require.NotEmpty(t, eps)
	for _, ep := range eps {
		ep.Enabled = false
		require.NoError(t, env.st.UpdateCryptoRPCEndpoint(env.ctx, ep))
	}
	beforeCalls = state.callCount()
	blocked, err := env.svc.Executor.Verify(context.Background(), proofID)
	require.NoError(t, err)
	require.False(t, blocked.Verified)
	require.Equal(t, "blocked", blocked.Status)
	require.Equal(t, beforeCalls, state.callCount())
}

func (e *flowEnv) adapters() map[impactproof.Chain]impactproof.ChainAdapter {
	return e.svc.Executor.Adapters
}

func TestCryptoWiringEVMMainnetDryRunGateAndFinalizeBareContext(t *testing.T) {
	env := newFlowEnv(t)
	labState := newFlowEVMState(31337)
	labState.setNative(env.from, "1000000000000000000")
	labState.setNative(env.to, "0")
	mainState := newFlowEVMState(1)
	mainState.setNative(env.from, "1000000000000000000")
	mainState.setNative(env.to, "0")
	srv := newFlowEVMServer(t, map[string]*flowEVMState{
		"/lab": labState, "/main": mainState,
	}, true)
	env.seedEndpoint("evm_flow_lab_exec", "lab_local", "execution", "31337", srv.URL+"/lab/exec")
	env.seedEndpoint("evm_flow_lab_verify", "lab_local", "verifier", "31337", srv.URL+"/lab/verify")
	env.seedEndpoint("evm_flow_main_exec", "mainnet", "execution", "1", srv.URL+"/main/exec")
	env.seedEndpoint("evm_flow_main_verify", "mainnet", "verifier", "1", srv.URL+"/main/verify")
	// Build production adapters before mainnet is enabled in DB; enablement is
	// resolved dynamically per request from the engagement config.
	env.wire(srv.Client())

	labProofID := "proof_flow_lab"
	labFinding := env.seedFinding(labProofID, domain.ChainEVM, domain.KeyFormatEVMPrivateKey, env.from, env.rawKey)
	labProof := env.createProof(labProofID, impactproof.ChainEVM, impactproof.NetworkLabLocal,
		domain.ProofLabSweep, env.destID, env.to, labFinding.ID, env.from)
	labSnap := env.snapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, env.from, "1000000000000000000", "vault:lab-exec")
	_, err := env.svc.Executor.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: labProof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: env.from, To: env.to,
		Snapshot: labSnap, FeePolicy: flowFeePolicy(),
	})
	require.NoError(t, err)
	loadedLab, err := env.st.GetCryptoProofRun(env.ctx, labProof.ID)
	require.NoError(t, err)
	loadedLab.Status = domain.ProofVerified
	loadedLab.VerifierStatus = impactproof.VerificationModeIndependentRPC
	loadedLab.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *loadedLab))

	env.enableMainnet()

	liveProofID := "proof_flow_live"
	liveFinding := env.seedFinding(liveProofID, domain.ChainEVM, domain.KeyFormatEVMPrivateKey, env.from, env.rawKey)
	liveProof := env.createProof(liveProofID, impactproof.ChainEVM, impactproof.NetworkMainnet,
		domain.ProofLiveSweep, env.destID, env.to, liveFinding.ID, env.from)
	liveSnap := env.snapshot(impactproof.ChainEVM, impactproof.NetworkMainnet, env.from, "1000000000000000000", "vault:exec-mainnet")
	_, err = env.svc.Executor.Plan(env.ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: liveProof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkMainnet, From: env.from, To: env.to,
		Snapshot: liveSnap, FeePolicy: flowFeePolicy(),
	})
	require.NoError(t, err)

	// Sign-only preview uses production key/evidence wiring and never
	// broadcasts.
	preview, err := env.svc.Preview(env.ctx, liveProofID)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferSigned, preview.Status)
	require.Equal(t, "dry_run", preview.SkipReason)
	require.Equal(t, 0, mainState.sendRawCount())

	// Bare context live gate reconstructs and decodes the dry-run payload via
	// the engagement mainnet endpoint expected chain id.
	require.NoError(t, env.svc.CheckLiveGate(context.Background(), liveProofID))

	loadedLive, err := env.st.GetCryptoProofRun(env.ctx, liveProofID)
	require.NoError(t, err)
	req, err := env.svc.RequestApprovals(env.ctx, loadedLive.ID, impactproof.ApprovalBinding{
		IntentHash: loadedLive.IntentHash, PlanHash: loadedLive.PlanHash,
	})
	require.NoError(t, err)
	impact, err := env.approvals.Decide(env.ctx, req.ImpactApprovalID, domain.ApprovalApproved, "owner approved")
	require.NoError(t, err)
	tool, err := env.approvals.Decide(env.ctx, req.ToolApprovalID, domain.ApprovalApproved, "owner approved")
	require.NoError(t, err)
	approved, err := env.svc.FinalizeApproval(context.Background(), liveProofID, impactproof.ApprovalBinding{
		ImpactApprovalID: impact.ID, ImpactHash: impact.InvocationHash,
		ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash,
		IntentHash: loadedLive.IntentHash, PlanHash: loadedLive.PlanHash, Mainnet: true,
	})
	require.NoError(t, err)
	require.Equal(t, domain.ProofApproved, approved.Status)
	require.NotEmpty(t, approved.LabProofRunID)
	require.Equal(t, 0, mainState.sendRawCount())
}

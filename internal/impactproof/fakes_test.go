package impactproof_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	solanago "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/programs/associated-token-account"
	"github.com/gagliardetto/solana-go/programs/system"
	solanatoken "github.com/gagliardetto/solana-go/programs/token"
	"github.com/mr-tron/base58"
	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const testSPLTokenProgramID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

var testNow = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

type testEnv struct {
	t         *testing.T
	ctx       context.Context
	st        *store.Store
	sealer    *secrets.Sealer
	redactor  *vault.Redactor
	artifacts *artifacts.Store
	verifySvc *verify.Service
	ev        *evidence.Service
	nowFn     func() time.Time
	eng       domain.Engagement
	proofSeq  int
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x73}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	nowFn := func() time.Time { return testNow }
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = artStore
	registry.Sealer = sealer
	registry.Now = nowFn
	ev := &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: nowFn,
	}
	eng := domain.Engagement{
		ID: "eng-1", Name: "V5 Task 7 sweep", Client: "owner",
		AuthorizedBy: "owner", Status: domain.EngagementDraft,
		CreatedAt: testNow, UpdatedAt: testNow,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	return &testEnv{
		t: t, ctx: ctx, st: st, sealer: sealer, redactor: redactor,
		artifacts: artStore, verifySvc: verifySvc, ev: ev, nowFn: nowFn, eng: eng,
	}
}

func (e *testEnv) seedProof(id string, chain impactproof.Chain, network impactproof.Network) domain.CryptoProofRun {
	e.t.Helper()
	if id == "" {
		e.proofSeq++
		id = fmt.Sprintf("proof-%d", e.proofSeq)
	}
	run := domain.CryptoProofRun{
		ID: id, EngagementID: e.eng.ID, Kind: domain.ProofLabSweep,
		Status: domain.ProofRequested, Chain: domain.Chain(chain), Network: domain.Network(network),
		SourceKind: domain.SourceLab, SourceRef: "lab-1", CreatedBy: "operator",
		CreatedAt: testNow, UpdatedAt: testNow,
	}
	require.NoError(e.t, e.st.CreateCryptoProofRun(e.ctx, run))
	return run
}

func (e *testEnv) executor(adapters map[impactproof.Chain]impactproof.ChainAdapter) *impactproof.Executor {
	return &impactproof.Executor{
		Store: e.st, Adapters: adapters, Evidence: e.ev, Now: e.nowFn,
		ReceiptPollAttempts: 1, ReceiptPollInterval: time.Millisecond,
	}
}

func sha256Ref(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validWalletSnapshot(chain impactproof.Chain, network impactproof.Network, addr, native string, tokens []impactproof.TokenBalance, skipped []impactproof.CapabilitySkip) impactproof.WalletSnapshot {
	return impactproof.WalletSnapshot{
		Chain: chain, Network: network, Address: addr, NativeAtomic: native,
		Tokens: tokens, Skipped: skipped, BlockHeight: "100",
		CapturedAt: testNow, RawResponseSHA256: sha256Ref([]byte("snapshot-" + addr)),
		RPCRef: "lab", RentExemptReserveAtomic: "2039280",
	}
}

// ---------- EVM test key + fake chain ----------

func evmKeyMaterial(t *testing.T) (impactproof.KeyMaterial, string) {
	t.Helper()
	sum := sha256.Sum256([]byte("pwnix-v5-t7-evm-test-key"))
	priv, err := gethcrypto.ToECDSA(sum[:])
	require.NoError(t, err)
	mat := impactproof.KeyMaterial{Format: "evm_private_key", Bytes: append([]byte(nil), sum[:]...)}
	return mat, gethcrypto.PubkeyToAddress(priv.PublicKey).Hex()
}

func evmKeyForLabel(t *testing.T, label string) (impactproof.KeyMaterial, string) {
	t.Helper()
	sum := sha256.Sum256([]byte(label))
	priv, err := gethcrypto.ToECDSA(sum[:])
	require.NoError(t, err)
	mat := impactproof.KeyMaterial{Format: "evm_private_key", Bytes: append([]byte(nil), sum[:]...)}
	return mat, gethcrypto.PubkeyToAddress(priv.PublicKey).Hex()
}

type fakeEVMToken struct {
	Decimals int
	Symbol   string
	Revert   bool
	Balances map[string]*big.Int // lowercase address -> balance
}

type fakeEVMState struct {
	mu                        sync.Mutex
	chainID                   int64
	blockNumber               int64
	baseFee                   *big.Int
	priorityFee               *big.Int
	gasPrice                  *big.Int
	legacyOnly                bool
	native                    map[string]*big.Int
	tokens                    map[string]*fakeEVMToken
	nonces                    map[string]uint64
	receipts                  map[string]map[string]any
	txs                       map[string]map[string]any
	sendRawCalls              int
	sendRawResponseOverride   string
	dropNextBroadcastResponse bool
}

func newFakeEVMState() *fakeEVMState {
	return &fakeEVMState{
		chainID: 31337, blockNumber: 100,
		baseFee: big.NewInt(1_000_000_000), priorityFee: big.NewInt(0), gasPrice: big.NewInt(1_000_000_000),
		native: map[string]*big.Int{}, tokens: map[string]*fakeEVMToken{},
		nonces: map[string]uint64{}, receipts: map[string]map[string]any{}, txs: map[string]map[string]any{},
	}
}

func (s *fakeEVMState) setNative(addr, wei string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := new(big.Int).SetString(wei, 10)
	if !ok {
		panic("bad wei")
	}
	s.native[strings.ToLower(addr)] = n
}

func (s *fakeEVMState) nativeOf(addr string) *big.Int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.native[strings.ToLower(addr)]; ok {
		return new(big.Int).Set(n)
	}
	return big.NewInt(0)
}

func (s *fakeEVMState) addToken(tokenAddr string, decimals int, symbol string, balances map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := &fakeEVMToken{Decimals: decimals, Symbol: symbol, Balances: map[string]*big.Int{}}
	for addr, bal := range balances {
		n, ok := new(big.Int).SetString(bal, 10)
		if !ok {
			panic("bad token balance")
		}
		tok.Balances[strings.ToLower(addr)] = n
	}
	s.tokens[strings.ToLower(common.HexToAddress(tokenAddr).Hex())] = tok
}

func (s *fakeEVMState) tokenBalanceOf(tokenAddr, owner string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.tokens[strings.ToLower(common.HexToAddress(tokenAddr).Hex())]
	if !ok {
		return "0"
	}
	if n, ok := tok.Balances[strings.ToLower(owner)]; ok {
		return n.String()
	}
	return "0"
}

func (s *fakeEVMState) setTokenRevert(tokenAddr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok, ok := s.tokens[strings.ToLower(common.HexToAddress(tokenAddr).Hex())]; ok {
		tok.Revert = true
	}
}

func (s *fakeEVMState) sendRawCallsCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendRawCalls
}

type fakeEVMShareOpts struct {
	receiptMutator func(map[string]any)
}

func hexQuantityBig(n *big.Int) string {
	if n == nil || n.Sign() <= 0 {
		return "0x0"
	}
	return "0x" + n.Text(16)
}

func hexQuantity64(n int64) string {
	if n <= 0 {
		return "0x0"
	}
	return "0x" + strconv.FormatInt(n, 16)
}

func parseFakeHexBig(s string) *big.Int {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if s == "" {
		return big.NewInt(0)
	}
	n, _ := new(big.Int).SetString(s, 16)
	return n
}

func pad32Hex(n *big.Int) string {
	if n == nil {
		n = big.NewInt(0)
	}
	return "0x" + hex.EncodeToString(common.LeftPadBytes(n.Bytes(), 32))
}

func newFakeEVMServer(t *testing.T, state *fakeEVMState, opts fakeEVMShareOpts) *httptest.Server {
	return newFakeEVMServerWithTLS(t, state, opts, false)
}

func newFakeEVMServerWithTLS(t *testing.T, state *fakeEVMState, opts fakeEVMShareOpts, useTLS bool) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		abort := false
		switch req.Method {
		case "eth_chainId":
			state.mu.Lock()
			cid := state.chainID
			state.mu.Unlock()
			writeResult(hexQuantity64(cid))
		case "eth_blockNumber":
			state.mu.Lock()
			bn := state.blockNumber
			state.mu.Unlock()
			writeResult(hexQuantity64(bn))
		case "eth_getBalance":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			writeResult(hexQuantityBig(state.nativeOf(addr)))
		case "eth_getBlockByNumber":
			state.mu.Lock()
			res := map[string]any{"number": hexQuantity64(state.blockNumber)}
			if !state.legacyOnly && state.baseFee != nil {
				res["baseFeePerGas"] = hexQuantityBig(state.baseFee)
			}
			state.mu.Unlock()
			writeResult(res)
		case "eth_maxPriorityFeePerGas":
			state.mu.Lock()
			if state.legacyOnly {
				state.mu.Unlock()
				writeError(-32601, "method not found")
				return
			}
			p := new(big.Int).Set(state.priorityFee)
			state.mu.Unlock()
			writeResult(hexQuantityBig(p))
		case "eth_gasPrice":
			state.mu.Lock()
			gp := new(big.Int).Set(state.gasPrice)
			state.mu.Unlock()
			writeResult(hexQuantityBig(gp))
		case "eth_getTransactionCount":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			state.mu.Lock()
			nonce := state.nonces[strings.ToLower(addr)]
			state.mu.Unlock()
			writeResult(hexQuantity64(int64(nonce)))
		case "eth_estimateGas":
			var call struct {
				To    string `json:"to"`
				Data  string `json:"data"`
				Input string `json:"input"`
			}
			_ = json.Unmarshal(req.Params[0], &call)
			data := call.Data
			if data == "" {
				data = call.Input
			}
			state.mu.Lock()
			tok, isTok := state.tokens[strings.ToLower(call.To)]
			revert := isTok && tok.Revert
			state.mu.Unlock()
			if len(strings.TrimPrefix(data, "0x")) >= 8 && strings.HasPrefix(strings.ToLower(strings.TrimPrefix(data, "0x")), "a9059cbb") {
				if isTok && revert {
					writeError(3, "execution reverted")
					return
				}
				writeResult(hexQuantity64(65000))
				return
			}
			writeResult(hexQuantity64(21000))
		case "eth_call":
			var call struct {
				To    string `json:"to"`
				Data  string `json:"data"`
				Input string `json:"input"`
			}
			_ = json.Unmarshal(req.Params[0], &call)
			data := call.Data
			if data == "" {
				data = call.Input
			}
			rawData := strings.TrimPrefix(strings.TrimPrefix(data, "0x"), "0X")
			state.mu.Lock()
			if len(rawData) >= 72 && rawData[:8] == "70a08231" {
				tok, ok := state.tokens[strings.ToLower(call.To)]
				if !ok {
					state.mu.Unlock()
					writeError(3, "execution reverted")
					return
				}
				owner := "0x" + rawData[len(rawData)-40:]
				var bal *big.Int
				if n, ok := tok.Balances[strings.ToLower(owner)]; ok {
					bal = new(big.Int).Set(n)
				}
				if bal == nil {
					bal = big.NewInt(0)
				}
				state.mu.Unlock()
				writeResult(pad32Hex(bal))
				return
			}
			if len(rawData) >= 8 && rawData[:8] == "a9059cbb" {
				tok, ok := state.tokens[strings.ToLower(call.To)]
				if !ok || tok.Revert {
					state.mu.Unlock()
					writeError(3, "execution reverted")
					return
				}
				state.mu.Unlock()
				writeResult(pad32Hex(big.NewInt(1)))
				return
			}
			state.mu.Unlock()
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
			if state.sendRawResponseOverride != "" {
				override := strings.ToLower(state.sendRawResponseOverride)
				state.mu.Unlock()
				writeResult(override)
				return
			}
			drop := state.dropNextBroadcastResponse
			if drop {
				state.dropNextBroadcastResponse = false
			}
			hash, rpcErr := state.applyEVMTxLocked(tx)
			state.mu.Unlock()
			if rpcErr != "" {
				writeError(-32000, rpcErr)
				return
			}
			if drop {
				abort = true
			} else {
				writeResult(hash)
			}
		case "eth_getTransactionByHash":
			var hash string
			_ = json.Unmarshal(req.Params[0], &hash)
			state.mu.Lock()
			txObj, ok := state.txs[strings.ToLower(hash)]
			var copyObj map[string]any
			if ok {
				copyObj = cloneMap(txObj)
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
				cp = cloneMap(rec)
			}
			state.mu.Unlock()
			if !ok {
				writeResult(nil)
				return
			}
			if opts.receiptMutator != nil {
				opts.receiptMutator(cp)
			}
			writeResult(cp)
		default:
			writeError(-32601, "method not found")
		}
		if abort {
			panic(http.ErrAbortHandler)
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

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (s *fakeEVMState) applyEVMTxLocked(tx *types.Transaction) (string, string) {
	if tx.ChainId() == nil || tx.ChainId().Int64() != s.chainID {
		return "", "invalid chain id"
	}
	signer := types.LatestSignerForChainID(tx.ChainId())
	from, err := types.Sender(signer, tx)
	if err != nil {
		return "", "invalid sender"
	}
	fromLower := strings.ToLower(from.Hex())
	expectedNonce := s.nonces[fromLower]
	if tx.Nonce() < expectedNonce {
		return "", "nonce too low"
	}
	if tx.Nonce() > expectedNonce {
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
		return "", "insufficient funds for gas * price + value"
	}
	to := tx.To()
	if to == nil {
		return "", "contract creation not supported"
	}
	data := tx.Data()
	if len(data) == 0 {
		if value.Sign() <= 0 {
			return "", "zero native transfer"
		}
		toLower := strings.ToLower(to.Hex())
		if _, ok := s.native[toLower]; !ok {
			s.native[toLower] = big.NewInt(0)
		}
		s.native[toLower] = new(big.Int).Add(s.native[toLower], value)
	} else if len(data) == 68 && hex.EncodeToString(data[:4]) == "a9059cbb" {
		tok, ok := s.tokens[strings.ToLower(to.Hex())]
		if !ok || tok.Revert {
			return "", "execution reverted"
		}
		recipient := common.BytesToAddress(data[16:36])
		amount := new(big.Int).SetBytes(data[36:68])
		bal := tok.Balances[fromLower]
		if bal == nil || bal.Cmp(amount) < 0 {
			return "", "execution reverted: insufficient token balance"
		}
		tok.Balances[fromLower] = new(big.Int).Sub(bal, amount)
		recLower := strings.ToLower(recipient.Hex())
		if tok.Balances[recLower] == nil {
			tok.Balances[recLower] = big.NewInt(0)
		}
		tok.Balances[recLower] = new(big.Int).Add(tok.Balances[recLower], amount)
	} else {
		return "", "unsupported calldata"
	}
	s.native[fromLower] = new(big.Int).Sub(nativeBal, new(big.Int).Add(gasFee, value))
	s.nonces[fromLower] = tx.Nonce() + 1
	s.blockNumber++
	blockHash := "0x" + hex.EncodeToString(sha256Bytes("evm-block:"+strconv.FormatInt(s.blockNumber, 10)+":"+localHash))
	receipt := map[string]any{
		"transactionHash":   localHash,
		"blockNumber":       hexQuantity64(s.blockNumber),
		"blockHash":         blockHash,
		"status":            "0x1",
		"gasUsed":           hexQuantity64(int64(tx.Gas())),
		"effectiveGasPrice": hexQuantityBig(feeCap),
		"logs":              []any{},
	}
	txObj := map[string]any{
		"hash":        localHash,
		"blockNumber": hexQuantity64(s.blockNumber),
		"blockHash":   blockHash,
		"from":        from.Hex(),
		"to":          to.Hex(),
		"nonce":       hexQuantity64(int64(tx.Nonce())),
		"value":       hexQuantityBig(value),
		"gas":         hexQuantity64(int64(tx.Gas())),
		"gasPrice":    hexQuantityBig(feeCap),
		"input":       "0x" + hex.EncodeToString(data),
	}
	s.receipts[localHash] = receipt
	s.txs[localHash] = txObj
	return localHash, ""
}

func sha256Bytes(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// ---------- Solana test helpers + fake chain ----------

func solanaKeyForLabel(t *testing.T, label string) (impactproof.KeyMaterial, string) {
	t.Helper()
	seed := sha256.Sum256([]byte(label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	keypair := make([]byte, 64)
	copy(keypair, priv)
	arr, _ := json.Marshal(keypairInts(keypair))
	mat := impactproof.KeyMaterial{Format: "solana_keypair", Bytes: arr}
	return mat, solanago.PublicKeyFromBytes(keypair[32:]).String()
}

func keypairInts(b []byte) []int {
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return out
}

func buildSolanaSignedTxForLabel(t *testing.T, label, blockhash string, ixs []solanago.Instruction) ([]byte, solanago.PublicKey, error) {
	t.Helper()
	mat, fromStr := solanaKeyForLabel(t, label)
	var arr []int
	if err := json.Unmarshal(mat.Bytes, &arr); err != nil || len(arr) != 64 {
		t.Fatalf("invalid test keypair material")
	}
	keypair := make([]byte, 64)
	for i, v := range arr {
		keypair[i] = byte(v)
	}
	priv := solanago.PrivateKey(keypair)
	fromPub := solanago.MustPublicKeyFromBase58(fromStr)
	tx, err := solanago.NewTransaction(ixs, solanago.MustHashFromBase58(blockhash), solanago.TransactionPayer(fromPub))
	if err != nil {
		return nil, solanago.PublicKey{}, err
	}
	if _, err := tx.Sign(func(k solanago.PublicKey) *solanago.PrivateKey {
		if k.Equals(fromPub) {
			return &priv
		}
		return nil
	}); err != nil {
		return nil, solanago.PublicKey{}, err
	}
	raw, err := tx.MarshalBinary()
	return raw, fromPub, err
}

func solAddressFromLabel(label string) string {
	sum := sha256.Sum256([]byte(label))
	return solanago.PublicKeyFromBytes(sum[:]).String()
}

func solBlockhashFromLabel(label string) string {
	sum := sha256.Sum256([]byte(label))
	return base58.Encode(sum[:])
}

type fakeSolTokenAccount struct {
	Pubkey   string
	Mint     string
	Owner    string
	Amount   uint64
	Decimals int
	State    string
	Lamports uint64
	Program  string
}

type fakeSolTxRecord struct {
	Signature string
	Slot      uint64
	Blockhash string
	Fee       uint64
}

type fakeSolanaState struct {
	mu                        sync.Mutex
	genesis                   string
	slot                      uint64
	blockHeight               uint64
	slotGap                   uint64
	sol                       map[string]uint64
	tokens                    map[string]*fakeSolTokenAccount
	mints                     map[string]int
	latestBlockhash           string
	expiredBlockhashes        map[string]bool
	blockHashes               map[uint64]string
	blockHeights              map[uint64]uint64
	txs                       map[string]*fakeSolTxRecord
	simulateFailMint          string
	receiptMetaNil            bool
	dropNextBroadcastResponse bool
	sendCalls                 int
}

func newFakeSolanaState() *fakeSolanaState {
	return &fakeSolanaState{
		genesis: "test-genesis", slot: 100, blockHeight: 100,
		sol: map[string]uint64{}, tokens: map[string]*fakeSolTokenAccount{}, mints: map[string]int{},
		latestBlockhash: solBlockhashFromLabel("bh1"), expiredBlockhashes: map[string]bool{},
		blockHashes: map[uint64]string{}, blockHeights: map[uint64]uint64{}, txs: map[string]*fakeSolTxRecord{},
	}
}

func (s *fakeSolanaState) hasTokenAccount(pubkey string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tokens[pubkey]
	return ok
}

func (s *fakeSolanaState) setSOL(owner string, lamports uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sol[owner] = lamports
}

func (s *fakeSolanaState) setMint(mint string, decimals int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mints[mint] = decimals
}

func (s *fakeSolanaState) addTokenAccount(pubkey, mint, owner string, amount uint64, decimals int, lamports uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mints[mint] = decimals
	s.tokens[pubkey] = &fakeSolTokenAccount{
		Pubkey: pubkey, Mint: mint, Owner: owner, Amount: amount,
		Decimals: decimals, State: "initialized", Lamports: lamports, Program: testSPLTokenProgramID,
	}
}

func (s *fakeSolanaState) solOf(owner string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sol[owner]
}

func (s *fakeSolanaState) tokenAmount(pubkey string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acc, ok := s.tokens[pubkey]; ok {
		return acc.Amount
	}
	return 0
}

func (s *fakeSolanaState) sendCallsCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendCalls
}

func newFakeSolanaServer(t *testing.T, state *fakeSolanaState, receiptMutator func(map[string]any)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		abort := false
		switch req.Method {
		case "getGenesisHash":
			writeResult(state.genesis)
		case "getSlot":
			state.mu.Lock()
			slot := state.slot
			state.mu.Unlock()
			writeResult(slot)
		case "getBlockHeight":
			state.mu.Lock()
			bh := state.blockHeight
			state.mu.Unlock()
			writeResult(bh)
		case "getMinimumBalanceForRentExemption":
			var size uint64
			_ = json.Unmarshal(req.Params[0], &size)
			if size == 0 {
				writeResult(uint64(890880))
			} else {
				writeResult(uint64(2039280))
			}
		case "getLatestBlockhash":
			state.mu.Lock()
			bh := state.latestBlockhash
			slot := state.slot
			state.mu.Unlock()
			writeResult(map[string]any{"context": map[string]any{"slot": slot}, "value": map[string]any{"blockhash": bh, "lastValidBlockHeight": slot + 100}})
		case "getBalance":
			var owner string
			_ = json.Unmarshal(req.Params[0], &owner)
			state.mu.Lock()
			bal := state.sol[owner]
			slot := state.slot
			state.mu.Unlock()
			writeResult(map[string]any{"context": map[string]any{"slot": slot}, "value": bal})
		case "getAccountInfo":
			var pubkey string
			_ = json.Unmarshal(req.Params[0], &pubkey)
			state.mu.Lock()
			slot := state.slot
			if dec, ok := state.mints[pubkey]; ok {
				state.mu.Unlock()
				writeResult(map[string]any{"context": map[string]any{"slot": slot}, "value": map[string]any{
					"data":       map[string]any{"program": "spl-token", "parsed": map[string]any{"type": "mint", "info": map[string]any{"decimals": dec}}, "space": 82},
					"executable": false, "lamports": 1461600, "owner": testSPLTokenProgramID, "space": 82,
				}})
				return
			}
			if acc, ok := state.tokens[pubkey]; ok {
				accCopy := *acc
				state.mu.Unlock()
				writeResult(map[string]any{"context": map[string]any{"slot": slot}, "value": map[string]any{
					"data": map[string]any{"program": "spl-token", "parsed": map[string]any{"type": "account", "info": map[string]any{
						"mint": accCopy.Mint, "owner": accCopy.Owner, "state": accCopy.State,
						"tokenAmount": map[string]any{"amount": strconv.FormatUint(accCopy.Amount, 10), "decimals": accCopy.Decimals},
					}}, "space": 165},
					"executable": false, "lamports": accCopy.Lamports, "owner": testSPLTokenProgramID, "space": 165,
				}})
				return
			}
			state.mu.Unlock()
			writeResult(map[string]any{"context": map[string]any{"slot": slot}, "value": nil})
		case "getTokenAccountsByOwner":
			var owner string
			_ = json.Unmarshal(req.Params[0], &owner)
			var filter map[string]any
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &filter)
			}
			state.mu.Lock()
			slot := state.slot
			keys := make([]string, 0, len(state.tokens))
			for k := range state.tokens {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			value := make([]map[string]any, 0)
			for _, k := range keys {
				acc := state.tokens[k]
				if acc.Owner != owner {
					continue
				}
				if mintFilter, ok := filter["mint"].(string); ok && mintFilter != "" && acc.Mint != mintFilter {
					continue
				}
				if progFilter, ok := filter["programId"].(string); ok && progFilter != "" && progFilter != acc.Program {
					continue
				}
				value = append(value, map[string]any{
					"pubkey": k,
					"account": map[string]any{
						"data": map[string]any{
							"program": "spl-token",
							"parsed": map[string]any{"type": "account", "info": map[string]any{
								"mint": acc.Mint, "owner": acc.Owner, "state": acc.State,
								"tokenAmount": map[string]any{"amount": strconv.FormatUint(acc.Amount, 10), "decimals": acc.Decimals},
							}},
							"space": 165,
						},
						"executable": false, "lamports": acc.Lamports, "owner": acc.Program, "space": 165,
					},
				})
			}
			state.mu.Unlock()
			writeResult(map[string]any{"context": map[string]any{"slot": slot}, "value": value})
		case "simulateTransaction":
			var b64 string
			_ = json.Unmarshal(req.Params[0], &b64)
			raw, _ := base64.StdEncoding.DecodeString(b64)
			tx, err := solanago.TransactionFromBytes(raw)
			if err != nil {
				writeError(-32000, "invalid transaction")
				return
			}
			state.mu.Lock()
			failMint := state.simulateFailMint
			state.mu.Unlock()
			simErr := any(nil)
			if failMint != "" {
				for _, ix := range tx.Message.Instructions {
					data := []byte(ix.Data)
					if len(data) > 0 && data[0] == 12 && len(ix.Accounts) >= 2 {
						mintIdx := ix.Accounts[1]
						if int(mintIdx) < len(tx.Message.AccountKeys) && tx.Message.AccountKeys[mintIdx].String() == failMint {
							simErr = map[string]any{"InstructionError": []any{0, "Custom"}}
						}
					}
				}
			}
			writeResult(map[string]any{"context": map[string]any{"slot": state.slot}, "value": map[string]any{"err": simErr, "logs": []string{}}})
		case "sendTransaction":
			var b64 string
			_ = json.Unmarshal(req.Params[0], &b64)
			raw, _ := base64.StdEncoding.DecodeString(b64)
			tx, err := solanago.TransactionFromBytes(raw)
			if err != nil || len(tx.Signatures) == 0 {
				writeError(-32000, "invalid transaction")
				return
			}
			if err := tx.VerifySignatures(); err != nil {
				writeError(-32000, "invalid signature")
				return
			}
			state.mu.Lock()
			state.sendCalls++
			blockhash := tx.Message.RecentBlockhash.String()
			if state.expiredBlockhashes[blockhash] || blockhash != state.latestBlockhash {
				state.mu.Unlock()
				writeError(-32002, "Transaction simulation failed: Blockhash not found")
				return
			}
			sig, applyErr := state.applySolTxLocked(tx, b64)
			drop := state.dropNextBroadcastResponse
			if drop {
				state.dropNextBroadcastResponse = false
			}
			state.mu.Unlock()
			if applyErr != "" {
				writeError(-32000, applyErr)
				return
			}
			if drop {
				abort = true
			} else {
				writeResult(sig)
			}
		case "getTransaction":
			var sig string
			_ = json.Unmarshal(req.Params[0], &sig)
			state.mu.Lock()
			rec, ok := state.txs[sig]
			unconfirmed := state.receiptMetaNil
			var out map[string]any
			if ok {
				if unconfirmed {
					out = map[string]any{
						"slot":        rec.Slot,
						"meta":        nil,
						"transaction": map[string]any{"signatures": []string{rec.Signature}},
					}
				} else {
					out = map[string]any{
						"slot":        rec.Slot,
						"meta":        map[string]any{"err": nil, "fee": rec.Fee},
						"transaction": map[string]any{"signatures": []string{rec.Signature}},
					}
				}
			}
			state.mu.Unlock()
			if !ok {
				writeResult(nil)
				return
			}
			if receiptMutator != nil {
				receiptMutator(out)
			}
			writeResult(out)
		case "getBlock":
			var slot uint64
			_ = json.Unmarshal(req.Params[0], &slot)
			state.mu.Lock()
			bh, ok := state.blockHashes[slot]
			h := state.blockHeights[slot]
			state.mu.Unlock()
			if !ok {
				writeResult(nil)
				return
			}
			writeResult(map[string]any{"blockhash": bh, "blockHeight": h})
		default:
			writeError(-32601, "method not found")
		}
		if abort {
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (s *fakeSolanaState) applySolTxLocked(tx *solanago.Transaction, b64 string) (string, string) {
	sig := tx.Signatures[0].String()
	blockhash := tx.Message.RecentBlockhash.String()
	if len(tx.Message.AccountKeys) == 0 {
		return "", "no account keys"
	}
	feePayer := tx.Message.AccountKeys[0].String()
	fee := uint64(len(tx.Signatures)) * 5000
	if s.sol[feePayer] < fee {
		return "", "insufficient funds for fee"
	}
	s.sol[feePayer] -= fee
	ataProg := solanago.MustPublicKeyFromBase58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
	for _, ix := range tx.Message.Instructions {
		prog, err := tx.ResolveProgramIDIndex(ix.ProgramIDIndex)
		if err != nil {
			return "", "bad program id"
		}
		acct := func(i uint16) (string, bool) {
			if int(i) >= len(tx.Message.AccountKeys) {
				return "", false
			}
			return tx.Message.AccountKeys[i].String(), true
		}
		data := []byte(ix.Data)
		switch prog {
		case solanago.SystemProgramID:
			if len(data) != 12 || binary.LittleEndian.Uint32(data[:4]) != 2 || len(ix.Accounts) != 2 {
				return "", "unsupported system instruction"
			}
			from, _ := acct(ix.Accounts[0])
			to, _ := acct(ix.Accounts[1])
			amount := binary.LittleEndian.Uint64(data[4:12])
			if s.sol[from] < amount {
				return "", "insufficient lamports"
			}
			s.sol[from] -= amount
			s.sol[to] += amount
		case solanago.TokenProgramID:
			if len(data) == 0 {
				return "", "empty token instruction"
			}
			switch data[0] {
			case 12:
				if len(data) != 10 || len(ix.Accounts) != 4 {
					return "", "malformed transfer checked"
				}
				src, _ := acct(ix.Accounts[0])
				mint, _ := acct(ix.Accounts[1])
				dst, _ := acct(ix.Accounts[2])
				owner, _ := acct(ix.Accounts[3])
				amount := binary.LittleEndian.Uint64(data[1:9])
				srcAcc, ok := s.tokens[src]
				if !ok || srcAcc.Owner != owner || srcAcc.Mint != mint || srcAcc.Amount < amount {
					return "", "token transfer failed"
				}
				dstAcc, ok := s.tokens[dst]
				if !ok {
					return "", "destination token account missing"
				}
				srcAcc.Amount -= amount
				dstAcc.Amount += amount
			case 9:
				if len(data) != 1 || len(ix.Accounts) != 3 {
					return "", "malformed close account"
				}
				account, _ := acct(ix.Accounts[0])
				dest, _ := acct(ix.Accounts[1])
				owner, _ := acct(ix.Accounts[2])
				acc, ok := s.tokens[account]
				if !ok || acc.Owner != owner {
					return "", "close account failed"
				}
				if acc.Amount != 0 {
					return "", "cannot close non-zero token account"
				}
				s.sol[dest] += acc.Lamports
				delete(s.tokens, account)
			default:
				return "", "unsupported token instruction"
			}
		case ataProg:
			if (len(data) != 0 && !(len(data) == 1 && data[0] == 0)) || len(ix.Accounts) < 6 {
				return "", "malformed ATA create"
			}
			payer, _ := acct(ix.Accounts[0])
			ata, _ := acct(ix.Accounts[1])
			wallet, _ := acct(ix.Accounts[2])
			mint, _ := acct(ix.Accounts[3])
			rent := uint64(2039280)
			if s.sol[payer] < rent {
				return "", "insufficient rent"
			}
			s.sol[payer] -= rent
			s.tokens[ata] = &fakeSolTokenAccount{
				Pubkey: ata, Mint: mint, Owner: wallet, Amount: 0,
				Decimals: s.mints[mint], State: "initialized", Lamports: rent, Program: testSPLTokenProgramID,
			}
		default:
			return "", "unsupported program"
		}
	}
	s.slot++
	s.slot += s.slotGap
	s.blockHeight++
	s.blockHashes[s.slot] = blockhash
	s.blockHeights[s.slot] = s.blockHeight
	s.txs[sig] = &fakeSolTxRecord{Signature: sig, Slot: s.slot, Blockhash: blockhash, Fee: fee}
	_ = b64
	return sig, ""
}

// ---------- Bitcoin test helpers + fake chain ----------

type btcTestFixture struct {
	WIF      string
	Address  string
	P2WPKH   string
	DestWIF  string
	DestAddr string
}

func newBTCTestFixture(t *testing.T) btcTestFixture {
	t.Helper()
	mk := func(label string) (*btcec.PrivateKey, string, string) {
		seed := sha256.Sum256([]byte(label))
		priv, _ := btcec.PrivKeyFromBytes(seed[:])
		hash160 := btcutil.Hash160(priv.PubKey().SerializeCompressed())
		wif, err := btcutil.NewWIF(priv, &chaincfg.RegressionNetParams, true)
		require.NoError(t, err)
		addr, err := btcutil.NewAddressPubKeyHash(hash160, &chaincfg.RegressionNetParams)
		require.NoError(t, err)
		p2w, err := btcutil.NewAddressWitnessPubKeyHash(hash160, &chaincfg.RegressionNetParams)
		require.NoError(t, err)
		return priv, wif.String(), addr.EncodeAddress() + "|" + p2w.EncodeAddress()
	}
	_, wif, addrs := mk("pwnix-v5-t7-btc-source")
	parts := strings.Split(addrs, "|")
	_, destWIF, destAddrs := mk("pwnix-v5-t7-btc-dest")
	destParts := strings.Split(destAddrs, "|")
	return btcTestFixture{WIF: wif, Address: parts[0], P2WPKH: parts[1], DestWIF: destWIF, DestAddr: destParts[0]}
}

func btcKeyMaterial(wif string) impactproof.KeyMaterial {
	return impactproof.KeyMaterial{Format: "bitcoin_wif", Bytes: []byte(wif)}
}

type fakeBTCUTXOEntry struct {
	TxID       string
	Vout       uint32
	Address    string
	AmountSats int64
}

type fakeBTCTxRecord struct {
	TxID          string
	RawHex        string
	BlockHash     string
	Height        int64
	Confirmations int
	FeeSats       int64
}

type fakeBitcoinState struct {
	mu                        sync.Mutex
	chain                     string
	blockCount                int64
	utxos                     map[string]fakeBTCUTXOEntry // key txid:vout
	txs                       map[string]fakeBTCTxRecord
	nextBlockheights          map[string]int64
	walletAddresses           map[string]bool
	scantxoutsetZero          map[string]bool
	unconfirmed               map[string]bool
	disableScantxoutset       bool
	txindexDisabled           bool
	sendCalls                 int
	dropNextBroadcastResponse bool
	feeResult                 json.RawMessage
	feeError                  bool
}

func newFakeBitcoinState() *fakeBitcoinState {
	return &fakeBitcoinState{
		chain: "regtest", blockCount: 200,
		utxos: map[string]fakeBTCUTXOEntry{}, txs: map[string]fakeBTCTxRecord{},
		nextBlockheights: map[string]int64{}, walletAddresses: map[string]bool{},
		scantxoutsetZero: map[string]bool{}, unconfirmed: map[string]bool{},
		feeResult: json.RawMessage(`{"feerate":0.00001000,"blocks":2}`),
	}
}

func (s *fakeBitcoinState) addWalletAddress(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.walletAddresses[address] = true
}

func (s *fakeBitcoinState) markUnconfirmed(txid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unconfirmed[strings.ToLower(txid)] = true
}

func (s *fakeBitcoinState) addUTXO(txid string, vout uint32, address string, sats int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := fmt.Sprintf("%s:%d", strings.ToLower(txid), vout)
	s.utxos[key] = fakeBTCUTXOEntry{TxID: strings.ToLower(txid), Vout: vout, Address: address, AmountSats: sats}
}

func (s *fakeBitcoinState) utxoCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.utxos)
}

func formatBTCAmountJSON(sats int64) json.RawMessage {
	whole := sats / 100_000_000
	frac := sats % 100_000_000
	if frac < 0 {
		frac = -frac
	}
	fracStr := fmt.Sprintf("%08d", frac)
	fracStr = strings.TrimRight(fracStr, "0")
	if fracStr == "" {
		return json.RawMessage(strconv.FormatInt(whole, 10))
	}
	return json.RawMessage(fmt.Sprintf("%d.%s", whole, fracStr))
}

func newFakeBitcoinServer(t *testing.T, state *fakeBitcoinState, receiptMutator func(map[string]any)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		writeRaw := func(result string) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, string(req.ID), result)
		}
		writeResult := func(result any) {
			data, _ := json.Marshal(result)
			writeRaw(string(data))
		}
		writeError := func(code int, msg string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": code, "message": msg}})
		}
		abort := false
		switch req.Method {
		case "getblockchaininfo":
			state.mu.Lock()
			info := map[string]any{"chain": state.chain, "blocks": state.blockCount}
			state.mu.Unlock()
			writeResult(info)
		case "getblockcount":
			state.mu.Lock()
			bc := state.blockCount
			state.mu.Unlock()
			writeResult(bc)
		case "estimatesmartfee":
			state.mu.Lock()
			ferr := state.feeError
			fr := append(json.RawMessage(nil), state.feeResult...)
			state.mu.Unlock()
			if ferr {
				writeError(-8, "Insufficient data or no feerate found")
				return
			}
			writeRaw(string(fr))
		case "listunspent":
			var addresses []string
			if len(req.Params) > 2 {
				_ = json.Unmarshal(req.Params[2], &addresses)
			}
			want := map[string]bool{}
			for _, a := range addresses {
				want[a] = true
			}
			state.mu.Lock()
			keys := make([]string, 0, len(state.utxos))
			for k := range state.utxos {
				keys = append(keys, k)
			}
			// Return deterministic but adversarially unsorted order (reverse) to
			// exercise adapter txid/vout sorting.
			sort.Sort(sort.Reverse(sort.StringSlice(keys)))
			entries := make([]map[string]any, 0)
			for _, k := range keys {
				u := state.utxos[k]
				if len(want) > 0 && !want[u.Address] {
					continue
				}
				if len(state.walletAddresses) > 0 && !state.walletAddresses[u.Address] {
					continue
				}
				entries = append(entries, map[string]any{
					"txid": u.TxID, "vout": u.Vout, "amount": formatBTCAmountJSON(u.AmountSats), "spendable": true,
				})
			}
			state.mu.Unlock()
			writeResult(entries)
		case "scantxoutset":
			state.mu.Lock()
			disabled := state.disableScantxoutset
			state.mu.Unlock()
			if disabled {
				writeError(-32601, "scantxoutset is disabled")
				return
			}
			var descriptors []string
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &descriptors)
			}
			wantAddr := map[string]bool{}
			for _, d := range descriptors {
				d = strings.TrimSpace(d)
				if strings.HasPrefix(d, "addr(") && strings.HasSuffix(d, ")") {
					wantAddr[strings.TrimSuffix(strings.TrimPrefix(d, "addr("), ")")] = true
				}
			}
			state.mu.Lock()
			keys := make([]string, 0, len(state.utxos))
			for k := range state.utxos {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			unspents := make([]map[string]any, 0)
			totalSats := int64(0)
			for _, k := range keys {
				u := state.utxos[k]
				if !wantAddr[u.Address] || state.scantxoutsetZero[u.Address] {
					continue
				}
				unspents = append(unspents, map[string]any{
					"txid": u.TxID, "vout": u.Vout, "amount": formatBTCAmountJSON(u.AmountSats),
				})
				totalSats += u.AmountSats
			}
			state.mu.Unlock()
			writeResult(map[string]any{
				"success": true, "unspents": unspents, "total_amount": formatBTCAmountJSON(totalSats),
			})
		case "sendrawtransaction":
			var hexRaw string
			_ = json.Unmarshal(req.Params[0], &hexRaw)
			raw, _ := hex.DecodeString(hexRaw)
			var tx wire.MsgTx
			if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
				writeError(-22, "TX decode failed")
				return
			}
			state.mu.Lock()
			state.sendCalls++
			drop := state.dropNextBroadcastResponse
			if drop {
				state.dropNextBroadcastResponse = false
			}
			txid, applyErr := state.applyBTCTxLocked(&tx, hexRaw)
			state.mu.Unlock()
			if applyErr != "" {
				writeError(-26, applyErr)
				return
			}
			if drop {
				abort = true
			} else {
				writeResult(txid)
			}
		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			verbose := true
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &verbose)
			}
			state.mu.Lock()
			rec, ok := state.txs[strings.ToLower(txid)]
			unconfirmed := state.unconfirmed[strings.ToLower(txid)]
			txindexDisabled := state.txindexDisabled
			state.mu.Unlock()
			if !ok {
				writeError(-5, "No such mempool or blockchain transaction")
				return
			}
			if !verbose {
				writeResult(rec.RawHex)
				return
			}
			if unconfirmed {
				writeResult(map[string]any{"txid": rec.TxID, "hex": rec.RawHex})
				return
			}
			if txindexDisabled && rec.Confirmations > 0 {
				writeError(-5, "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
				return
			}
			obj := map[string]any{
				"txid": rec.TxID, "hex": rec.RawHex, "blockhash": rec.BlockHash,
				"confirmations": rec.Confirmations, "height": rec.Height,
				"fee": formatBTCAmountJSON(rec.FeeSats),
			}
			if receiptMutator != nil {
				receiptMutator(obj)
			}
			writeResult(obj)
		case "getblockheader":
			var hash string
			_ = json.Unmarshal(req.Params[0], &hash)
			state.mu.Lock()
			var found *fakeBTCTxRecord
			for _, rec := range state.txs {
				if rec.BlockHash == hash {
					cp := rec
					found = &cp
					break
				}
			}
			state.mu.Unlock()
			if found == nil {
				writeError(-5, "Block not found")
				return
			}
			writeResult(map[string]any{"height": found.Height, "blockhash": hash})
		default:
			writeError(-32601, "method not found")
		}
		if abort {
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (s *fakeBitcoinState) applyBTCTxLocked(tx *wire.MsgTx, hexRaw string) (string, string) {
	txid := tx.TxHash().String()
	if _, exists := s.txs[txid]; exists {
		return "", "Transaction already in block chain"
	}
	if len(tx.TxOut) != 1 {
		return "", "fake expects exactly one output"
	}
	var inSum int64
	for _, in := range tx.TxIn {
		key := fmt.Sprintf("%s:%d", in.PreviousOutPoint.Hash.String(), in.PreviousOutPoint.Index)
		u, ok := s.utxos[key]
		if !ok {
			return "", "Missing inputs"
		}
		inSum += u.AmountSats
		delete(s.utxos, key)
	}
	_, addrs, _, err := txscript.ExtractPkScriptAddrs(tx.TxOut[0].PkScript, &chaincfg.RegressionNetParams)
	if err != nil || len(addrs) != 1 {
		return "", "unsupported output script"
	}
	dest := addrs[0].EncodeAddress()
	outSats := tx.TxOut[0].Value
	fee := inSum - outSats
	if fee < 0 {
		return "", "negative fee"
	}
	s.blockCount++
	height := s.blockCount
	blockHash := hex.EncodeToString(sha256Bytes("btc-block:" + txid + ":" + strconv.FormatInt(height, 10)))
	s.utxos[fmt.Sprintf("%s:0", txid)] = fakeBTCUTXOEntry{TxID: txid, Vout: 0, Address: dest, AmountSats: outSats}
	s.txs[txid] = fakeBTCTxRecord{
		TxID: txid, RawHex: hexRaw, BlockHash: blockHash, Height: height,
		Confirmations: 1, FeeSats: fee,
	}
	return txid, ""
}

func (s *fakeBitcoinState) sendCallsCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendCalls
}

var _ = context.Background
var _ = base58.Encode
var _ = wire.NewMsgTx
var _ = chainhash.Hash{}
var _ = solanatoken.TransferChecked{}
var _ = associatedtokenaccount.Create{}
var _ = system.Transfer{}

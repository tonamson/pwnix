package cryptotools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	testFromAddress = "0x1111111111111111111111111111111111111111"
	testDestAddress = "0x2222222222222222222222222222222222222222"
)

type toolTestEnv struct {
	t       *testing.T
	ctx     context.Context
	dir     string
	st      *store.Store
	sealer  *secrets.Sealer
	redact  *vault.Redactor
	art     *artifacts.Store
	verify  *verify.Service
	ev      *evidence.Service
	now     time.Time
	nowFn   func() time.Time
	eng     domain.Engagement
	config  domain.CryptoProofConfig
	cfgSalt []byte
}

func newToolTestEnv(t *testing.T) *toolTestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "t9.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x54}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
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
		ID: "eng-v5-t9", Name: "V5 Task 9 tools", Client: "owner",
		ContractRef: "contract-v5-t9", AuthorizedBy: "owner",
		Status:    domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-v5-t9", EngagementID: eng.ID, Type: domain.ScopeDomain,
		Value: "target.example", Note: "owner authorized scope", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: eng.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{policy.PackCrypto},
		CapsJSON:          "{}", UpdatedAt: now,
	}))
	salt := bytes.Repeat([]byte{0x42}, 32)
	cfg := domain.CryptoProofConfig{
		EngagementID:       eng.ID,
		FingerprintSalt:    salt,
		DefaultNetwork:     domain.NetworkLabLocal,
		MainnetEnabled:     false,
		TokenAllowlistJSON: "[]",
		CapsJSON:           "{}",
		UpdatedBy:          "operator",
		UpdatedAt:          now,
	}
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, cfg))
	return &toolTestEnv{
		t: t, ctx: ctx, dir: dir, st: st, sealer: sealer, redact: redactor,
		art: artStore, verify: verifySvc, ev: ev, now: now, nowFn: nowFn,
		eng: eng, config: cfg, cfgSalt: salt,
	}
}

func (e *toolTestEnv) seedProof(id string, chain impactproof.Chain, network impactproof.Network, wallet string) domain.CryptoProofRun {
	e.t.Helper()
	return e.seedProofFull(id, chain, network, wallet, "", "", "")
}

func (e *toolTestEnv) seedProofFull(id string, chain impactproof.Chain, network impactproof.Network, wallet, findingID, destID, destAddr string) domain.CryptoProofRun {
	e.t.Helper()
	kind := domain.ProofLabSweep
	if network == impactproof.NetworkMainnet {
		kind = domain.ProofLiveSweep
	}
	run := domain.CryptoProofRun{
		ID: id, EngagementID: e.eng.ID, Kind: kind,
		Status: domain.ProofRequested, Chain: domain.Chain(chain), Network: domain.Network(network),
		SourceKind: domain.SourceLab, SourceRef: "lab-1", WalletAddress: wallet,
		KeyFindingID: findingID, DestinationID: destID, DestinationAddress: destAddr,
		CreatedBy: "operator", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateCryptoProofRun(e.ctx, run))
	return run
}

func (e *toolTestEnv) enableMainnetCaps() {
	e.t.Helper()
	cfg, err := e.st.GetCryptoProofConfig(e.ctx, e.eng.ID)
	require.NoError(e.t, err)
	cfg.MainnetEnabled = true
	cfg.CapsJSON = `{"amount_caps":{"mainnet":{"evm":"5000000000000000000"}},"fee_caps":{"evm":{"mainnet":{"max_fee_atomic":"100000000000","max_priority_fee_atomic":"10000000000","max_total_fee_atomic":"100000000000000000"}}}}`
	cfg.UpdatedAt = e.now
	require.NoError(e.t, e.st.UpsertCryptoProofConfig(e.ctx, *cfg))
}

func (e *toolTestEnv) seedMainnetRPCs() {
	e.t.Helper()
	for _, ep := range []domain.CryptoRPCEndpoint{
		{ID: "rpc_v5_t9_exec", EngagementID: e.eng.ID, Chain: domain.ChainEVM, Network: domain.NetworkMainnet,
			Kind: domain.RPCEndpointExecution, URLRef: "vault:exec-mainnet", ExpectedChainID: "1", Enabled: true, CreatedAt: e.now, UpdatedAt: e.now},
		{ID: "rpc_v5_t9_verify", EngagementID: e.eng.ID, Chain: domain.ChainEVM, Network: domain.NetworkMainnet,
			Kind: domain.RPCEndpointVerifier, URLRef: "vault:verify-mainnet", ExpectedChainID: "1", Enabled: true, CreatedAt: e.now, UpdatedAt: e.now},
	} {
		require.NoError(e.t, e.st.CreateCryptoRPCEndpoint(e.ctx, ep))
	}
}

func (e *toolTestEnv) newPositiveExecutor(adapter *fakeChainAdapter, keyRaw []byte) (*Executor, *impactproof.Service, *approval.Service, *impactproof.Executor) {
	e.t.Helper()
	approvals := &approval.Service{Store: e.st, Now: e.nowFn}
	sweep := &impactproof.Executor{
		Store: e.st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
		Evidence: e.ev, Now: e.nowFn, ReceiptPollAttempts: 1, ReceiptPollInterval: time.Millisecond,
	}
	rawCopy := append([]byte(nil), keyRaw...)
	impact := &impactproof.Service{
		Store: e.st, Executor: sweep, Approvals: approvals, Evidence: e.ev,
		Now: e.nowFn, Actor: "operator",
		KeyProvider: func(context.Context, domain.CryptoProofRun, impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
			return impactproof.KeyMaterial{Format: "evm_private_key", Bytes: append([]byte(nil), rawCopy...)}, nil
		},
	}
	ex := &Executor{
		Store: e.st, Evidence: e.ev, Sweep: sweep, Impact: impact, Approvals: approvals,
		Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
		Now:      e.nowFn,
	}
	return ex, impact, approvals, sweep
}

func (e *toolTestEnv) planWithHandler(ex *Executor, proofID, destID string) domain.CryptoProofRun {
	e.t.Helper()
	res, err := ex.Execute(e.ctx, engine.InternalToolRequest{
		EngagementID: e.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepPlan,
		CanonicalArgs: `{"proof_id":"` + proofID + `","destination_id":"` + destID + `"}`,
	})
	require.NoError(e.t, err)
	out := decodeOutput(e.t, res)
	require.Equal(e.t, "ok", out["status"])
	proof, err := e.st.GetCryptoProofRun(e.ctx, proofID)
	require.NoError(e.t, err)
	plans, err := e.st.ListCryptoSweepPlansByProofRun(e.ctx, proofID)
	require.NoError(e.t, err)
	require.Len(e.t, plans, 1)
	return *proof
}

func executeHandlerArgs(proof domain.CryptoProofRun, planID string) map[string]any {
	return map[string]any{
		"proof_id": proof.ID, "plan_id": planID, "intent_hash": proof.IntentHash,
	}
}

func (e *toolTestEnv) planIDForProof(proofID string) string {
	e.t.Helper()
	plans, err := e.st.ListCryptoSweepPlansByProofRun(e.ctx, proofID)
	require.NoError(e.t, err)
	require.NotEmpty(e.t, plans)
	return plans[len(plans)-1].ID
}

func (e *toolTestEnv) seedFinding(proofID, address string, raw []byte, chain domain.Chain) domain.CryptoWalletFinding {
	e.t.Helper()
	rawCopy := append([]byte(nil), raw...)
	sum := sha256.Sum256(rawCopy)
	rawSHA := "sha256:" + hex.EncodeToString(sum[:])
	fp := hex.EncodeToString(sum[:])[:32]
	sourceRef := fmt.Sprintf("https://target.example/findings/%s/key", proofID)
	cap, err := e.ev.Capture(e.ctx, evidence.CaptureRequest{
		EngagementID: e.eng.ID, RunID: proofID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(domain.KeyFormatEVMPrivateKey),
		Chain: string(chain), Address: address, Source: "test.config", SourceRef: sourceRef,
		Data: rawCopy, ProvenanceJSON: json.RawMessage(`{"test":"v5-t9"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "operator", KeyFingerprint: fp,
	})
	require.NoError(e.t, err)
	finding := domain.CryptoWalletFinding{
		ID: "find_" + proofID, EngagementID: e.eng.ID,
		ProofRunID: proofID, EvidenceID: cap.ID, SourceKind: domain.SourceLab,
		SourceRef: sourceRef, Format: domain.KeyFormatEVMPrivateKey, Chain: chain,
		Address: address, KeyFingerprint: fp, RawSHA256: rawSHA,
		MaskedPreview: cap.MaskedPreview, Confidence: 1, Validated: true,
		ProvenanceJSON: `{"test":"v5-t9"}`, CreatedAt: e.now,
	}
	require.NoError(e.t, finding.Validate())
	require.NoError(e.t, e.st.UpsertCryptoWalletFinding(e.ctx, finding))
	loaded, err := e.st.GetCryptoWalletFinding(e.ctx, finding.ID)
	require.NoError(e.t, err)
	return *loaded
}

const testLabSpecJSON = `{"kind":"source_build","source_artifact_id":"art-1","service_name":"fixture","port":8080}`

func (e *toolTestEnv) seedLabRecord(id, engagementID, status, runID string, isolated bool) domain.CampaignLab {
	e.t.Helper()
	return e.seedLabRecordWith(id, engagementID, status, "", testLabSpecJSON, map[string]any{
		"internal_network": isolated,
		"external_egress":  !isolated,
		"environment":      "lab",
		"network":          "pwnix-crypto-lab-" + id,
		"labels":           map[string]any{"lab.isolation": "internal"},
		"run_id":           runID,
	})
}

func (e *toolTestEnv) seedLabRecordWith(id, engagementID, status, planID, specJSON string, refs map[string]any) domain.CampaignLab {
	e.t.Helper()
	refsJSON, err := json.Marshal(refs)
	require.NoError(e.t, err)
	lab := domain.CampaignLab{
		ID: id, EngagementID: engagementID, PlanID: planID, Status: domain.LabStatus(status),
		SpecJSON:            specJSON,
		CredentialsRefsJSON: "[]", RuntimeRefsJSON: string(refsJSON), EvidenceRefsJSON: "[]",
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateCampaignLab(e.ctx, lab))
	return lab
}

func (e *toolTestEnv) seedDestination(id string, chain impactproof.Chain, addr string) domain.CryptoDestination {
	e.t.Helper()
	dst := domain.CryptoDestination{
		ID: id, EngagementID: e.eng.ID, Chain: domain.Chain(chain),
		Address: addr, Label: "custody", RegisteredBy: "operator", CreatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateCryptoDestination(e.ctx, dst))
	return dst
}

func testSHA(counter byte) string {
	return "sha256:" + strings.Repeat(string([]byte{'a' + (counter % 26)}), 64)
}

func validSnapshot(chain impactproof.Chain, network impactproof.Network, addr, native string) impactproof.WalletSnapshot {
	return impactproof.WalletSnapshot{
		Chain: chain, Network: network, Address: addr, NativeAtomic: native,
		Tokens: []impactproof.TokenBalance{}, Skipped: []impactproof.CapabilitySkip{},
		BlockHeight: "100", CapturedAt: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
		RawResponseSHA256: testSHA(0), RPCRef: "lab",
	}
}

type fakeKeyScanSource struct {
	data  []byte
	calls int
	err   error
	req   KeyScanSourceRequest
}

func (f *fakeKeyScanSource) Resolve(_ context.Context, req KeyScanSourceRequest) ([]byte, error) {
	f.calls++
	f.req = req
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte(nil), f.data...), nil
}

type fakeInspector struct {
	chain        impactproof.Chain
	snapshot     impactproof.WalletSnapshot
	caps         []impactproof.Capability
	inspectCalls int
	inspectErr   error
	inspectReq   impactproof.InspectRequest
}

func (f *fakeInspector) Chain() impactproof.Chain {
	if f.chain != "" {
		return f.chain
	}
	return impactproof.ChainEVM
}

func (f *fakeInspector) Networks() []impactproof.Network {
	return []impactproof.Network{impactproof.NetworkLabLocal, impactproof.NetworkTestnet, impactproof.NetworkMainnet}
}

func (f *fakeInspector) ValidateAddress(address string) error {
	if strings.TrimSpace(address) == "" || len(address) > 256 || strings.ContainsAny(address, " \t\r\n") {
		return errors.New("fake adapter: invalid address")
	}
	return nil
}

func (f *fakeInspector) DeriveAddress(impactproof.KeyMaterial) (string, error) {
	return "", errors.New("fake adapter: derive not implemented")
}

func (f *fakeInspector) Inspect(_ context.Context, req impactproof.InspectRequest) (impactproof.WalletSnapshot, error) {
	f.inspectCalls++
	f.inspectReq = req
	if f.inspectErr != nil {
		return impactproof.WalletSnapshot{}, f.inspectErr
	}
	snap := f.snapshot
	if snap.Chain == "" {
		snap.Chain = req.Chain
	}
	if snap.Network == "" {
		snap.Network = req.Network
	}
	if snap.Address == "" {
		snap.Address = req.Address
	}
	return snap, nil
}

func (f *fakeInspector) Capabilities() []impactproof.Capability {
	if f.caps == nil {
		return []impactproof.Capability{{Name: "rpc", Status: "available"}}
	}
	return append([]impactproof.Capability(nil), f.caps...)
}

type fakeChainAdapter struct {
	*fakeInspector
	planCalls      int
	signCalls      int
	broadcastCalls int
	receiptCalls   int
	planErr        error
	broadcastErr   error
	signErr        error
	signSeq        int
	verifierMode   string
	signedByHash   map[string]impactproof.DecodedTransaction
	planSweepFn    func(context.Context, impactproof.SweepRequest) (impactproof.SweepPlan, error)
}

func (f *fakeChainAdapter) PlanSweep(ctx context.Context, req impactproof.SweepRequest) (impactproof.SweepPlan, error) {
	f.planCalls++
	if f.planErr != nil {
		return impactproof.SweepPlan{}, f.planErr
	}
	if f.planSweepFn != nil {
		return f.planSweepFn(ctx, req)
	}
	amount := req.Snapshot.NativeAtomic
	if amount == "" || amount == "0" {
		amount = "1"
	}
	decimals := 18
	symbol := "ETH"
	if req.Intent.Chain == impactproof.ChainSolana {
		decimals = 9
		symbol = "SOL"
	} else if req.Intent.Chain == impactproof.ChainBitcoin {
		decimals = 8
		symbol = "BTC"
	}
	items := []impactproof.PlanItem{{
		AssetKind: impactproof.AssetNative, AssetID: "", Symbol: symbol, Decimals: decimals,
		AmountAtomic: amount, BalanceBeforeAtomic: req.Snapshot.NativeAtomic,
		Transferable: true,
	}}
	return impactproof.SweepPlan{
		ID: req.PlanID, ProofRunID: req.Intent.ProofRunID,
		Chain: req.Intent.Chain, Network: req.Intent.Network,
		FromAddress: req.Intent.FromAddress, ToAddress: req.Destination,
		Items: items, FeePolicy: req.FeePolicy, DryRun: req.DryRun,
	}, nil
}

func fakeTxHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "0x" + hex.EncodeToString(sum[:])
}

func (f *fakeChainAdapter) Sign(_ context.Context, plan impactproof.SweepPlan, _ impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	f.signCalls++
	if f.signErr != nil {
		return impactproof.SignedTransaction{}, f.signErr
	}
	var item impactproof.PlanItem
	for _, it := range plan.Items {
		if it.Transferable {
			item = it
			break
		}
	}
	if item.AssetKind == "" {
		return impactproof.SignedTransaction{}, errors.New("fake adapter: no transferable item")
	}
	f.signSeq++
	fee := "1000"
	nonce := fmt.Sprintf("%d", f.signSeq)
	raw := []byte(fmt.Sprintf("fake-signed-tx|%s|%s|%s|%s|%s|%s|%s|%s|%s", plan.IntentHash, plan.FromAddress, plan.ToAddress, item.AssetKind, item.AssetID, item.AmountAtomic, fee, nonce, string(plan.Network)))
	hash := fakeTxHash(raw)
	decoded := impactproof.DecodedTransaction{
		Chain: plan.Chain, Hash: hash, From: plan.FromAddress, To: plan.ToAddress,
		Destination: plan.ToAddress, AssetKind: item.AssetKind, AssetID: item.AssetID,
		AmountAtomic: item.AmountAtomic, FeeAtomic: fee, NonceOrBlockhash: nonce,
		Method: "native_transfer",
	}
	if f.signedByHash == nil {
		f.signedByHash = map[string]impactproof.DecodedTransaction{}
	}
	f.signedByHash[hash] = decoded
	return impactproof.SignedTransaction{
		Raw: raw, Hash: hash, NonceOrBlockhash: nonce, FeeAtomic: fee, IntentHash: plan.IntentHash,
	}, nil
}

func (f *fakeChainAdapter) Broadcast(_ context.Context, signed impactproof.SignedTransaction) (impactproof.TxHash, error) {
	f.broadcastCalls++
	if f.broadcastErr != nil {
		return "", f.broadcastErr
	}
	if len(signed.Raw) == 0 {
		return "", impactproof.ErrTxConflict
	}
	return impactproof.TxHash(fakeTxHash(signed.Raw)), nil
}

func (f *fakeChainAdapter) Receipt(_ context.Context, hash impactproof.TxHash) (impactproof.TxReceipt, error) {
	f.receiptCalls++
	return impactproof.TxReceipt{
		TxHash: hash, BlockNumber: 1, BlockHash: "0xblock", Confirmations: 1,
		Status: "success", FeeAtomic: "1000", RawResponseSHA256: testSHA(1),
	}, nil
}

func (f *fakeChainAdapter) DecodeRawTransaction(_ context.Context, _ impactproof.Network, raw []byte) (impactproof.DecodedTransaction, error) {
	hash := fakeTxHash(raw)
	decoded, ok := f.signedByHash[hash]
	if !ok {
		return impactproof.DecodedTransaction{}, errors.New("fake adapter: unknown raw transaction")
	}
	return decoded, nil
}

func (f *fakeChainAdapter) VerifyTransaction(_ context.Context, req impactproof.VerifyTransactionRequest) (impactproof.OnChainVerification, error) {
	return impactproof.OnChainVerification{
		Receipt: impactproof.TxReceipt{
			TxHash: impactproof.TxHash(req.TxHash), BlockNumber: 1, BlockHash: "0xblock",
			Confirmations: 1, Status: "success", FeeAtomic: "1000", RawResponseSHA256: testSHA(1),
		},
		AfterBalances:     []impactproof.BalanceObservation{},
		RawResponseSHA256: testSHA(1),
	}, nil
}

func (f *fakeChainAdapter) VerifierMode(_ context.Context, _ impactproof.Network) string {
	if f.verifierMode != "" {
		return f.verifierMode
	}
	return impactproof.VerificationModeIndependentRPC
}

func decodeOutput(t *testing.T, res engine.InternalToolResult) map[string]any {
	t.Helper()
	require.NotEmpty(t, res.Output)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	return out
}

func mapsField(t *testing.T, out map[string]any, key string) []map[string]any {
	t.Helper()
	raw, ok := out[key].([]any)
	require.True(t, ok, "field %s must be an array: %v", key, out[key])
	items := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]any)
		require.True(t, ok)
		items = append(items, m)
	}
	return items
}

func (e *toolTestEnv) plannedFixture() (*Executor, *fakeChainAdapter, domain.CryptoProofRun, domain.CryptoSweepPlan) {
	e.t.Helper()
	proof := e.seedProof("proof-v5-t9-plan", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress)
	e.seedDestination("dst-v5-t9", impactproof.ChainEVM, testDestAddress)
	adapter := &fakeChainAdapter{fakeInspector: &fakeInspector{
		chain:    impactproof.ChainEVM,
		snapshot: validSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, "1000"),
		caps: []impactproof.Capability{
			{Name: "rpc", Status: "available"},
			{Name: "token_enum", Status: "available"},
			{Name: "signer", Status: "unavailable", Reason: "not_implemented_in_inspection_adapter"},
		},
	}}
	sweep := &impactproof.Executor{Store: e.st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter}, Evidence: e.ev, Now: e.nowFn}
	impact := &impactproof.Service{Store: e.st, Executor: sweep, Evidence: e.ev, Now: e.nowFn, Actor: "operator"}
	ex := &Executor{Store: e.st, Evidence: e.ev, Sweep: sweep, Impact: impact, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter}, Now: e.nowFn}
	args := `{"proof_id":"` + proof.ID + `","destination_id":"dst-v5-t9"}`
	res, err := ex.Execute(e.ctx, engine.InternalToolRequest{
		EngagementID: e.eng.ID, RunID: "run-v5-t9", NodeID: "node-v5-t9",
		Role: agents.RoleExploit, ToolName: ToolSweepPlan, CanonicalArgs: args,
	})
	require.NoError(e.t, err)
	out := decodeOutput(e.t, res)
	require.Equal(e.t, "ok", out["status"])
	plans, err := e.st.ListCryptoSweepPlansByProofRun(e.ctx, proof.ID)
	require.NoError(e.t, err)
	require.Len(e.t, plans, 1)
	loadedProof, err := e.st.GetCryptoProofRun(e.ctx, proof.ID)
	require.NoError(e.t, err)
	return ex, adapter, *loadedProof, plans[0]
}

func TestLabReplayOnlyLabContext(t *testing.T) {
	env := newToolTestEnv(t)
	source := &fakeKeyScanSource{data: []byte("EVM_PRIVATE_KEY=" + testEVMPrivateKeySentinel + "\n")}
	scanner := &cryptoproof.Scanner{Evidence: env.ev, Now: env.nowFn}
	ex := &Executor{Store: env.st, Evidence: env.ev, Scanner: scanner, KeyScanSource: source, Now: env.nowFn}

	args := `{"engagement_id":"` + env.eng.ID + `","run_id":"run-lab-1","source":"config","path":"config/key.env"}`
	_, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_context_required")
	require.Zero(t, source.calls, "lab_replay without lab context must not scan")

	// A bare marker without a verified lab record must fail closed (no
	// marker-only bypass).
	markerOnly := WithLabContext(env.ctx, "lab-v5-t9")
	_, err = ex.Execute(markerOnly, engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: " lab_replay ", ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_context_required")
	require.Zero(t, source.calls)

	// Mismatched run, stopped status, non-isolated record, foreign engagement
	// and wrong role all fail closed.
	env.seedLabRecord("lab-wrong-run", env.eng.ID, string(domain.LabReady), "run-other", true)
	_, err = ex.Execute(WithLabContext(env.ctx, "lab-wrong-run"), engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_context_required")

	env.seedLabRecord("lab-stopped", env.eng.ID, string(domain.LabStopped), "run-lab-1", true)
	_, err = ex.Execute(WithLabContext(env.ctx, "lab-stopped"), engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)

	env.seedLabRecord("lab-open", env.eng.ID, string(domain.LabReady), "run-lab-1", false)
	_, err = ex.Execute(WithLabContext(env.ctx, "lab-open"), engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)

	foreignEng := domain.Engagement{
		ID: "eng-other", Name: "Foreign", Client: "owner", ContractRef: "contract-other",
		AuthorizedBy: "owner", Status: domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateEngagement(env.ctx, foreignEng))
	env.seedLabRecord("lab-foreign", "eng-other", string(domain.LabReady), "run-lab-1", true)
	_, err = ex.Execute(WithLabContext(env.ctx, "lab-foreign"), engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)

	// Verified stored lab record (status ready/running/verified, engagement/run
	// match, internal isolation) allows lab_replay even for a padded role.
	env.seedLabRecord("lab-v5-t9", env.eng.ID, string(domain.LabReady), "run-lab-1", true)
	labCtx := WithLabContext(env.ctx, "lab-v5-t9")
	require.NoError(t, EnsureRegistered())
	spec, ok := engine.LookupInternalTool(ToolKeyScan)
	require.True(t, ok)
	canonical, err := spec.Validate(json.RawMessage(args))
	require.NoError(t, err)
	res, err := ex.Execute(labCtx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: " lab_replay ", ToolName: ToolKeyScan, CanonicalArgs: string(canonical),
	})
	require.NoError(t, err)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	require.Equal(t, 1, source.calls)
	outFindings := mapsField(t, out, "findings")
	require.Len(t, outFindings, 1)
	captures := mapsField(t, out, "captures")
	require.NotEmpty(t, captures)
	captureID := captures[0]["id"].(string)
	capRow, err := env.st.GetEvidenceCapture(env.ctx, captureID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassLabSeed, capRow.Class)
	require.Equal(t, "lab-v5-t9", capRow.LabID)
	require.NotContains(t, res.Output, testEVMPrivateKeySentinel)

	// Authoritative request run_id wins: a request for run A cannot borrow the
	// verified lab run B by putting run B in args.run_id.
	callsBefore := source.calls
	_, err = ex.Execute(labCtx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-authoritative-A", Role: agents.RoleLabReplay,
		ToolName: ToolKeyScan, CanonicalArgs: string(canonical),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_context_required")
	require.Equal(t, callsBefore, source.calls)
	// Missing authoritative request run_id is rejected even when args carries
	// the lab's run id.
	_, err = ex.Execute(labCtx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleLabReplay,
		ToolName: ToolKeyScan, CanonicalArgs: string(canonical),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_context_required")
	require.Equal(t, callsBefore, source.calls)
	// Padded request run_id is normalized and matches args/record.
	res, err = ex.Execute(labCtx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: " run-lab-1 ", Role: agents.RoleLabReplay,
		ToolName: ToolKeyScan, CanonicalArgs: string(canonical),
	})
	require.NoError(t, err)
	require.Equal(t, "ok", decodeOutput(t, res)["status"])

	// Injected LabVerifier is a real verification hook and is called with the
	// normalized lab/engagement/run tuple; false result fails closed.
	verifierCalled := false
	verEx := &Executor{Store: env.st, Evidence: env.ev, Scanner: scanner, KeyScanSource: source, Now: env.nowFn,
		LabVerifier: LabVerifierFunc(func(_ context.Context, labID, engagementID, runID string) error {
			verifierCalled = true
			if labID == "lab-hook" && engagementID == env.eng.ID && runID == "run-lab-1" {
				return nil
			}
			return errors.New("rejected")
		})}
	source.calls = 0
	res, err = verEx.Execute(WithLabContext(env.ctx, "lab-hook"), engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: string(canonical),
	})
	require.NoError(t, err)
	require.True(t, verifierCalled)
	require.Equal(t, 1, source.calls)
	_, err = verEx.Execute(WithLabContext(env.ctx, "lab-rejected"), engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: string(canonical),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_context_required")

	// Non-specialist roles can scan target evidence without a lab context.
	sourceTarget := &fakeKeyScanSource{data: []byte("EVM_PRIVATE_KEY=" + testEVMPrivateKeySentinel + "\n")}
	exTarget := &Executor{Store: env.st, Evidence: env.ev, Scanner: scanner, KeyScanSource: sourceTarget, Now: env.nowFn}
	res, err = exTarget.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleVerifier, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	require.NotContains(t, res.Output, testEVMPrivateKeySentinel)
}

func TestStoredLabContextStrictValidation(t *testing.T) {
	env := newToolTestEnv(t)
	source := &fakeKeyScanSource{data: []byte("EVM_PRIVATE_KEY=" + testEVMPrivateKeySentinel + "\n")}
	scanner := &cryptoproof.Scanner{Evidence: env.ev, Now: env.nowFn}
	ex := &Executor{Store: env.st, Evidence: env.ev, Scanner: scanner, KeyScanSource: source, Now: env.nowFn}
	args := `{"engagement_id":"` + env.eng.ID + `","run_id":"run-lab-1","source":"config"}`
	tryLab := func(id string) error {
		_, err := ex.Execute(WithLabContext(env.ctx, id), engine.InternalToolRequest{
			EngagementID: env.eng.ID, RunID: "run-lab-1", Role: agents.RoleLabReplay,
			ToolName: ToolKeyScan, CanonicalArgs: args,
		})
		return err
	}
	baseRefs := func() map[string]any {
		return map[string]any{
			"internal_network": true,
			"external_egress":  false,
			"environment":      "lab",
			"network":          "pwnix-crypto-lab-ok",
			"labels":           map[string]any{"lab.isolation": "internal"},
			"run_id":           "run-lab-1",
		}
	}

	// Public/default/host/bridge/nat/egress/external network names (including
	// prefix/suffix variants) are rejected even with internal flags.
	for _, network := range []string{
		"public", "default", "host", "bridge", "my-public-net",
		"host-net", "bridge-net", "default-net", "nat-net", "egress-net", "external-net",
		"-malformed", "bad space",
	} {
		refs := baseRefs()
		refs["network"] = network
		id := "lab-net-" + strings.NewReplacer(" ", "-").Replace(network)
		env.seedLabRecordWith(id, env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
		err := tryLab(id)
		require.Error(t, err, network)
		require.Contains(t, err.Error(), "lab_context_required")
	}

	// Missing/non-map/missing-key/wrong isolation labels fail closed.
	refs := baseRefs()
	delete(refs, "labels")
	env.seedLabRecordWith("lab-no-labels", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-no-labels"), "lab_context_required")

	refs = baseRefs()
	refs["labels"] = "internal"
	env.seedLabRecordWith("lab-bad-labels", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-bad-labels"), "lab_context_required")

	refs = baseRefs()
	refs["labels"] = map[string]any{"other": "internal"}
	env.seedLabRecordWith("lab-missing-iso", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-missing-iso"), "lab_context_required")

	refs = baseRefs()
	refs["labels"] = map[string]any{"lab.isolation": "public"}
	env.seedLabRecordWith("lab-wrong-iso", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-wrong-iso"), "lab_context_required")

	refs = baseRefs()
	refs["labels"] = map[string]any{"lab.isolation": true}
	env.seedLabRecordWith("lab-bool-iso", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-bool-iso"), "lab_context_required")

	// Missing/non-string/wrong environment is rejected.
	refs = baseRefs()
	delete(refs, "environment")
	env.seedLabRecordWith("lab-no-env", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-no-env"), "lab_context_required")

	refs = baseRefs()
	refs["environment"] = "production"
	env.seedLabRecordWith("lab-prod-env", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-prod-env"), "lab_context_required")

	refs = baseRefs()
	refs["environment"] = true
	env.seedLabRecordWith("lab-bool-env", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-bool-env"), "lab_context_required")

	// Invalid or incomplete lab specs are rejected.
	env.seedLabRecordWith("lab-bad-spec", env.eng.ID, string(domain.LabReady), "",
		`{"kind":"source_build"}`, baseRefs())
	require.ErrorContains(t, tryLab("lab-bad-spec"), "lab_context_required")

	env.seedLabRecordWith("lab-unknown-spec", env.eng.ID, string(domain.LabReady), "",
		`{"foo":"bar"}`, baseRefs())
	require.ErrorContains(t, tryLab("lab-unknown-spec"), "lab_context_required")

	// refs.run_id and plan.RunID must agree when both exist.
	plan := domain.CampaignPlan{
		ID: "plan-lab-conflict", EngagementID: env.eng.ID, Iteration: 1, RunID: "run-plan-2",
		Kind: domain.CampaignPlanInitial, Status: domain.CampaignPlanApproved,
		PlanJSON: `{}`, ReasonJSON: `{}`, ContentHash: testSHA(0),
		ApprovedBy: "owner", ApprovedAt: env.now, CreatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCampaignPlan(env.ctx, plan))
	refs = baseRefs()
	env.seedLabRecordWith("lab-run-conflict", env.eng.ID, string(domain.LabReady), plan.ID, testLabSpecJSON, refs)
	require.ErrorContains(t, tryLab("lab-run-conflict"), "lab_context_required")

	// A valid isolated record still passes.
	env.seedLabRecordWith("lab-valid-strict", env.eng.ID, string(domain.LabReady), "", testLabSpecJSON, baseRefs())
	require.NoError(t, tryLab("lab-valid-strict"))
}

func TestEngagementBindingAndNilStoreFailClosed(t *testing.T) {
	env := newToolTestEnv(t)
	source := &fakeKeyScanSource{data: []byte("EVM_PRIVATE_KEY=" + testEVMPrivateKeySentinel + "\n")}
	scanner := &cryptoproof.Scanner{Evidence: env.ev, Now: env.nowFn}
	ex := &Executor{Store: env.st, Evidence: env.ev, Scanner: scanner, KeyScanSource: source, Now: env.nowFn}
	args := `{"engagement_id":"` + env.eng.ID + `","source":"config"}`
	_, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: "eng-other", Role: agents.RoleExploit, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match")
	require.Zero(t, source.calls)

	// Whitespace-only role is invalid; padded valid role is normalized once.
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: "   ", ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "role is required")
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: " exploit ", ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.NoError(t, err)
	require.Equal(t, "ok", decodeOutput(t, res)["status"])
	require.Equal(t, 1, source.calls)

	// Cross-engagement capability probe is rejected before any capability write.
	probeEx := &Executor{Store: env.st, Now: env.nowFn}
	probeArgs := `{"engagement_id":"` + env.eng.ID + `","chain":"evm","network":"lab_local"}`
	_, err = probeEx.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: "eng-other", Role: agents.RoleRecon, ToolName: ToolCapabilityProbe, CanonicalArgs: probeArgs,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match")
	caps, err := env.st.ListCryptoCapabilities(env.ctx, env.eng.ID)
	require.NoError(t, err)
	require.Empty(t, caps)

	// Nil store fails closed for scan and probe (no auth bypass / skip path).
	noStore := &Executor{Evidence: env.ev, Scanner: scanner, KeyScanSource: source, Now: env.nowFn}
	_, err = noStore.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "store is not configured")
	require.Equal(t, 1, source.calls)

	noStoreProbe := &Executor{Now: env.nowFn}
	_, err = noStoreProbe.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleRecon, ToolName: ToolCapabilityProbe, CanonicalArgs: probeArgs,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "store is not configured")
}

func TestKeyScanHandlerLocalFixture(t *testing.T) {
	env := newToolTestEnv(t)
	rawKeyLine := []byte("# local fixture\nEVM_PRIVATE_KEY=" + testEVMPrivateKeySentinel + "\n")
	source := &fakeKeyScanSource{data: rawKeyLine}
	scanner := &cryptoproof.Scanner{Evidence: env.ev, Now: env.nowFn}
	ex := &Executor{Store: env.st, Evidence: env.ev, Scanner: scanner, KeyScanSource: source, Now: env.nowFn}
	args := `{"engagement_id":"` + env.eng.ID + `","source":"config","path":"config/key.env","kind_hint":"evm_private_key"}`
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, RunID: "run-1", NodeID: "node-1",
		Role: agents.RoleExploit, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	require.Equal(t, env.eng.ID, source.req.EngagementID)
	require.Equal(t, "run-1", source.req.RunID)
	findings := mapsField(t, out, "findings")
	require.Len(t, findings, 1)
	require.Equal(t, "evm_private_key", findings[0]["format"])
	require.NotContains(t, res.Output, testEVMPrivateKeySentinel)
	captures := mapsField(t, out, "captures")
	require.NotEmpty(t, captures)
	capRow, err := env.st.GetEvidenceCapture(env.ctx, captures[0]["id"].(string))
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, capRow.Class)
	require.Equal(t, "config/key.env", source.req.Path)

	// Missing key source provider returns an exact capability skip, not a fake scan.
	noProvider := &Executor{Store: env.st, Evidence: env.ev, Now: env.nowFn}
	res, err = noProvider.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	require.Equal(t, "capability_unavailable", out["status"])
	require.Equal(t, "capability_unavailable:scanner_unavailable", out["reason"])
}

func TestWalletInspectHandlerFakeAdapter(t *testing.T) {
	env := newToolTestEnv(t)
	proof := env.seedProof("proof-v5-t9-inspect", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress)
	insp := &fakeInspector{
		chain:    impactproof.ChainEVM,
		snapshot: validSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, "123456789"),
	}
	ex := &Executor{Store: env.st, Evidence: env.ev, Inspectors: map[impactproof.Chain]impactproof.Inspector{impactproof.ChainEVM: insp}, Now: env.nowFn}
	args := `{"proof_id":"` + proof.ID + `"}`
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleVerifier, ToolName: ToolWalletInspect, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	snapshot, ok := out["snapshot"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "123456789", snapshot["native_atomic"])
	require.Equal(t, testFromAddress, snapshot["address"])
	require.Equal(t, 1, insp.inspectCalls)
	require.Equal(t, env.eng.ID, insp.inspectReq.EngagementID)
	require.Equal(t, testFromAddress, insp.inspectReq.Address)
	evs, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "crypto_wallet_inspected", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, evs)

	// Missing adapter/provider yields exact capability skip, no fake snapshot.
	noAdapter := &Executor{Store: env.st, Evidence: env.ev, Now: env.nowFn}
	res, err = noAdapter.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleVerifier, ToolName: ToolWalletInspect, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	require.Equal(t, "capability_unavailable", out["status"])
	require.Equal(t, "capability_unavailable:rpc_not_configured", out["reason"])
}

func TestSweepPlanHandlerLocalFake(t *testing.T) {
	env := newToolTestEnv(t)
	proof := env.seedProof("proof-v5-t9-plan-handler", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress)
	env.seedDestination("dst-v5-t9-plan", impactproof.ChainEVM, testDestAddress)
	adapter := &fakeChainAdapter{fakeInspector: &fakeInspector{
		chain:    impactproof.ChainEVM,
		snapshot: validSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, "5000"),
	}}
	sweep := &impactproof.Executor{Store: env.st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter}, Evidence: env.ev, Now: env.nowFn}
	ex := &Executor{Store: env.st, Evidence: env.ev, Sweep: sweep, Now: env.nowFn}
	args := `{"proof_id":"` + proof.ID + `","destination_id":"dst-v5-t9-plan","token_allowlist":[]}`
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepPlan, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	require.Equal(t, 1, adapter.inspectCalls)
	require.Equal(t, 1, adapter.planCalls)
	require.True(t, strings.HasPrefix(out["intent_hash"].(string), "sha256:"))
	require.True(t, strings.HasPrefix(out["plan_hash"].(string), "sha256:"))
	loadedProof, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, out["intent_hash"], loadedProof.IntentHash)
	require.Equal(t, out["plan_hash"], loadedProof.PlanHash)
	require.Equal(t, "dst-v5-t9-plan", loadedProof.DestinationID)
	require.Equal(t, testDestAddress, loadedProof.DestinationAddress)
	require.Equal(t, testFromAddress, loadedProof.WalletAddress)
	plans, err := env.st.ListCryptoSweepPlansByProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Len(t, plans, 1)
	require.NotContains(t, res.Output, testEVMPrivateKeySentinel)

	// Unregistered destination fails closed and does not plan.
	badArgs := `{"proof_id":"` + proof.ID + `","destination_id":"dst-does-not-exist"}`
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepPlan, CanonicalArgs: badArgs,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrDestinationNotRegistered)

	// Missing adapter returns capability skip and persists no plan.
	unavailable := &Executor{Store: env.st, Evidence: env.ev, Now: env.nowFn}
	proof2 := env.seedProof("proof-v5-t9-plan-skip", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress)
	args2 := `{"proof_id":"` + proof2.ID + `","destination_id":"dst-v5-t9-plan"}`
	res, err = unavailable.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepPlan, CanonicalArgs: args2,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	require.Equal(t, "capability_unavailable", out["status"])
	require.Equal(t, "capability_unavailable:rpc_not_configured", out["reason"])
	plans, err = env.st.ListCryptoSweepPlansByProofRun(env.ctx, proof2.ID)
	require.NoError(t, err)
	require.Empty(t, plans)
}

func TestSweepVerifyHandlerLocalFake(t *testing.T) {
	env := newToolTestEnv(t)
	proof := env.seedProof("proof-v5-t9-verify", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress)
	adapter := &fakeChainAdapter{fakeInspector: &fakeInspector{chain: impactproof.ChainEVM}}
	sweep := &impactproof.Executor{Store: env.st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter}, Evidence: env.ev, Now: env.nowFn}
	ex := &Executor{Store: env.st, Evidence: env.ev, Sweep: sweep, Now: env.nowFn}
	args := `{"proof_id":"` + proof.ID + `"}`
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleVerifier, ToolName: ToolSweepVerify, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	verification, ok := out["verification"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, false, verification["verified"])
	require.Equal(t, "failed", verification["status"])
	require.Equal(t, "no_plan", verification["reason"])
	require.Equal(t, 0, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)

	// Unknown transfer id for the proof is rejected before verification.
	badArgs := `{"proof_id":"` + proof.ID + `","transfer_id":"missing-transfer"}`
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleVerifier, ToolName: ToolSweepVerify, CanonicalArgs: badArgs,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrIntentMismatch)

	// Missing verifier service returns an exact capability skip.
	noVerifier := &Executor{Store: env.st, Evidence: env.ev, Now: env.nowFn}
	res, err = noVerifier.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleVerifier, ToolName: ToolSweepVerify, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	require.Equal(t, "capability_unavailable", out["status"])
	require.Equal(t, "capability_unavailable:verifier_unavailable", out["reason"])
}

func TestExecuteRequiresApprovalAndIntentHash(t *testing.T) {
	env := newToolTestEnv(t)
	ex, adapter, proof, plan := env.plannedFixture()
	require.NoError(t, EnsureRegistered())
	spec, ok := engine.LookupInternalTool(ToolSweepExecute)
	require.True(t, ok)

	valid := map[string]any{
		"proof_id":      proof.ID,
		"plan_id":       plan.ID,
		"intent_hash":   proof.IntentHash,
		"approval_id":   "appr-v5-t9-missing",
		"approval_hash": strings.Repeat("a", 64),
		"dry_run":       false,
	}
	raw, err := json.Marshal(valid)
	require.NoError(t, err)
	canonical, err := spec.Validate(raw)
	require.NoError(t, err)

	// Wrong intent hash is rejected before any approval consume or chain call.
	wrongIntent := map[string]any{}
	for k, v := range valid {
		wrongIntent[k] = v
	}
	wrongIntent["intent_hash"] = "sha256:" + strings.Repeat("f", 64)
	wrongRaw, _ := json.Marshal(wrongIntent)
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(wrongRaw),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrIntentMismatch)
	require.Equal(t, 0, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)

	// Missing approval record fails closed with a tool-approval requirement.
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(canonical),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, impactproof.ErrToolApprovalRequired)
	require.Equal(t, 0, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)

	// A pending approval is not usable; an approved approval with a wrong
	// presented hash is rejected without consuming or broadcasting.
	approvals := &approval.Service{Store: env.st, Now: env.nowFn}
	ap, err := approvals.Request(env.ctx, approval.RequestInput{
		EngagementID: env.eng.ID, ApprovalKind: domain.ApprovalKindToolInvocation,
		InvocationHash: strings.Repeat("c", 64), ExpiresAt: env.now.Add(15 * time.Minute),
	})
	require.NoError(t, err)
	pendingArgs := `{"proof_id":"` + proof.ID + `","plan_id":"` + plan.ID + `","intent_hash":"` + proof.IntentHash + `","approval_id":"` + ap.ID + `","approval_hash":"` + ap.InvocationHash + `"}`
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: pendingArgs,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)

	approved, err := approvals.Decide(env.ctx, ap.ID, domain.ApprovalApproved, "owner approved")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, approved.Status)
	badHashArgs := `{"proof_id":"` + proof.ID + `","plan_id":"` + plan.ID + `","intent_hash":"` + proof.IntentHash + `","approval_id":"` + ap.ID + `","approval_hash":"` + strings.Repeat("d", 64) + `"}`
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: badHashArgs,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	require.Equal(t, 0, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)

	// Only exploit may invoke execute; verifier/lab_replay are denied.
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleVerifier, ToolName: ToolSweepExecute, CanonicalArgs: string(canonical),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not allowed for role")
}

func TestUnavailableImageReturnsCapabilitySkip(t *testing.T) {
	env := newToolTestEnv(t)
	ex, adapter, proof, plan := env.plannedFixture()
	ex.ImageStatus = func(context.Context, impactproof.Chain) (bool, string) {
		return false, "anvil_image_unavailable"
	}
	args := `{"proof_id":"` + proof.ID + `","plan_id":"` + plan.ID + `","intent_hash":"` + proof.IntentHash + `","approval_id":"appr-v5-t9","approval_hash":"` + strings.Repeat("a", 64) + `"}`
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out := decodeOutput(t, res)
	require.Equal(t, "capability_unavailable", out["status"])
	require.Equal(t, "capability_unavailable:anvil_image_unavailable", out["reason"])
	require.Equal(t, 0, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)
	transfers, err := env.st.ListCryptoTransfersByProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Empty(t, transfers, "unavailable image must not create or fake a transfer")
	loaded, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.ProofApproved, loaded.Status)

	// Inspect stays available through the Go adapter without an image, while
	// the capability probe reports the exact missing-image skip.
	probeEx := *ex
	probeEx.ImageStatus = func(context.Context, impactproof.Chain) (bool, string) {
		return false, "anvil_image_unavailable"
	}
	probeRes, err := probeEx.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleRecon, ToolName: ToolCapabilityProbe,
		CanonicalArgs: `{"engagement_id":"` + env.eng.ID + `","chain":"evm","network":"lab_local"}`,
	})
	require.NoError(t, err)
	probeOut := decodeOutput(t, probeRes)
	skipped := mapsField(t, probeOut, "skipped")
	found := false
	for _, skip := range skipped {
		if skip["capability"] == "anvil" && skip["reason"] == "capability_unavailable:anvil_image_unavailable" {
			found = true
		}
	}
	require.True(t, found, "probe must report exact unavailable image skip: %v", probeOut)
}

func TestCryptoCapabilityProbe(t *testing.T) {
	env := newToolTestEnv(t)
	adapter := &fakeChainAdapter{fakeInspector: &fakeInspector{
		chain: impactproof.ChainEVM,
		caps: []impactproof.Capability{
			{Name: "rpc", Status: "available"},
			{Name: "token_enum", Status: "available"},
			{Name: "signer", Status: "unavailable", Reason: "not_implemented_in_inspection_adapter"},
		},
	}}
	ex := &Executor{
		Store: env.st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
		Now: env.nowFn, ImageStatus: func(context.Context, impactproof.Chain) (bool, string) { return true, "" },
	}
	args := `{"engagement_id":"` + env.eng.ID + `","chain":"evm","network":"lab_local"}`
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleRecon, ToolName: ToolCapabilityProbe, CanonicalArgs: args,
	})
	require.NoError(t, err)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	require.Equal(t, "lab_local", out["network"])
	caps := mapsField(t, out, "capabilities")
	gotCaps := map[string]map[string]any{}
	for _, c := range caps {
		gotCaps[c["name"].(string)] = c
	}
	require.Equal(t, "available", gotCaps["rpc"]["status"])
	require.Equal(t, "available", gotCaps["token_enum"]["status"])
	require.Equal(t, "unavailable", gotCaps["signer"]["status"])
	require.Equal(t, "available", gotCaps["anvil"]["status"])
	require.Equal(t, "skipped", gotCaps["hardhat"]["status"])
	require.Equal(t, "capability_unavailable:hardhat_image_unavailable", gotCaps["hardhat"]["reason"])
	require.Equal(t, "unavailable", gotCaps["frida"]["status"])
	require.Equal(t, "capability_unavailable:frida_unavailable", gotCaps["frida"]["reason"])
	require.Equal(t, "available", gotCaps["keystore_decrypt"]["status"])
	require.Equal(t, "skipped", gotCaps["wallet_dat_parser"]["status"])
	require.Equal(t, "available", gotCaps["independent_rpc"]["status"])
	require.Equal(t, "skipped", gotCaps["token2022"]["status"])
	for _, name := range RegistryCapabilities() {
		require.Contains(t, gotCaps, name, "probe must record full §14 registry capability %s", name)
	}
	skipped := mapsField(t, out, "skipped")
	hardhatSkip := false
	for _, s := range skipped {
		if s["capability"] == "hardhat" && s["reason"] == "capability_unavailable:hardhat_image_unavailable" {
			hardhatSkip = true
		}
	}
	require.True(t, hardhatSkip)

	persisted, err := env.st.ListCryptoCapabilities(env.ctx, env.eng.ID, "evm", "lab_local")
	require.NoError(t, err)
	require.NotEmpty(t, persisted)
	names := map[string]domain.CapabilityStatus{}
	for _, c := range persisted {
		names[c.Capability] = c.Status
	}
	require.Equal(t, domain.CapabilityAvailable, names["anvil"])
	require.Equal(t, domain.CapabilitySkipped, names["hardhat"])
	for _, name := range RegistryCapabilities() {
		_, ok := names[name]
		require.True(t, ok, "persisted capability missing %s", name)
	}
	skipEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "crypto_capability_skip", Limit: 500})
	require.NoError(t, err)
	require.NotEmpty(t, skipEvents)
	foundHardhatEvent := false
	for _, ev := range skipEvents {
		require.NotContains(t, ev.PayloadJSON, testEVMPrivateKeySentinel)
		require.NotContains(t, ev.PayloadJSON, testFromAddress)
		if strings.Contains(ev.PayloadJSON, `"capability":"hardhat"`) &&
			strings.Contains(ev.PayloadJSON, "capability_unavailable:hardhat_image_unavailable") {
			foundHardhatEvent = true
		}
	}
	require.True(t, foundHardhatEvent, "skip event missing for hardhat")

	// Solana token2022 capability is mapped into the canonical registry name.
	solAdapter := &fakeChainAdapter{fakeInspector: &fakeInspector{
		chain: impactproof.ChainSolana,
		caps: []impactproof.Capability{
			{Name: "rpc", Status: "available"},
			{Name: "solana_token2022", Status: "skipped", Reason: "skipped:token2022_unsupported"},
		},
	}}
	solEx := &Executor{Store: env.st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainSolana: solAdapter}, Now: env.nowFn}
	res, err = solEx.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleRecon, ToolName: ToolCapabilityProbe,
		CanonicalArgs: `{"engagement_id":"` + env.eng.ID + `","chain":"solana","network":"lab_local"}`,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	solCaps := map[string]map[string]any{}
	for _, c := range mapsField(t, out, "capabilities") {
		solCaps[c["name"].(string)] = c
	}
	require.Equal(t, "skipped", solCaps["token2022"]["status"])
	require.Equal(t, "skipped:token2022_unsupported", solCaps["token2022"]["reason"])
	require.NotContains(t, solCaps, "solana_token2022")

	// Missing adapter reports rpc_not_configured, never a fake available RPC.
	noAdapter := &Executor{Store: env.st, Now: env.nowFn}
	res, err = noAdapter.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleRecon, ToolName: ToolCapabilityProbe,
		CanonicalArgs: `{"engagement_id":"` + env.eng.ID + `","chain":"solana","network":"lab_local"}`,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	caps = mapsField(t, out, "capabilities")
	solRPC := false
	for _, c := range caps {
		if c["chain"] == "solana" && c["name"] == "rpc" && c["status"] == "unavailable" && c["reason"] == "capability_unavailable:rpc_not_configured" {
			solRPC = true
		}
	}
	require.True(t, solRPC, "missing adapter must report capability_unavailable:rpc_not_configured: %v", out)

	// Mainnet remains disabled by default and is reported as such.
	res, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleRecon, ToolName: ToolCapabilityProbe,
		CanonicalArgs: `{"engagement_id":"` + env.eng.ID + `","chain":"evm","network":"mainnet"}`,
	})
	require.NoError(t, err)
	out = decodeOutput(t, res)
	caps = mapsField(t, out, "capabilities")
	mainnetDisabled := false
	for _, c := range caps {
		if c["name"] == "mainnet" && c["status"] == "unavailable" && c["reason"] == "capability_unavailable:mainnet_disabled" {
			mainnetDisabled = true
		}
	}
	require.True(t, mainnetDisabled)

	// Input and role validation fail closed.
	spec, ok := engine.LookupInternalTool(ToolCapabilityProbe)
	require.True(t, ok)
	_, err = spec.Validate(json.RawMessage(`{"engagement_id":"` + env.eng.ID + `","chain":"cosmos"}`))
	require.Error(t, err)
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleSupervisor, ToolName: ToolCapabilityProbe,
		CanonicalArgs: `{"engagement_id":"` + env.eng.ID + `"}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not allowed for role")
}

func TestSweepExecuteHandlerSuccessConsumesApprovalAndIsIdempotent(t *testing.T) {
	env := newToolTestEnv(t)
	rawSum := sha256.Sum256([]byte("pwnix-v5-t9-positive-lab-key"))
	rawKey := rawSum[:]
	finding := env.seedFinding("proof-lab-pos", testFromAddress, rawKey, domain.ChainEVM)
	dest := env.seedDestination("dst-lab-pos", impactproof.ChainEVM, testDestAddress)
	env.seedProofFull("proof-lab-pos", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, finding.ID, dest.ID, dest.Address)
	snap := validSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, "1000000000000000000")
	snap.RPCRef = "vault:lab-exec"
	adapter := &fakeChainAdapter{fakeInspector: &fakeInspector{chain: impactproof.ChainEVM, snapshot: snap}}
	adapter.verifierMode = impactproof.VerificationModeSharedNode
	ex, impact, approvals, _ := env.newPositiveExecutor(adapter, rawKey)
	proof := env.planWithHandler(ex, "proof-lab-pos", dest.ID)
	planID := env.planIDForProof(proof.ID)

	req, err := impact.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{
		IntentHash: proof.IntentHash, PlanHash: proof.PlanHash,
	})
	require.NoError(t, err)
	require.NotEmpty(t, req.ToolApprovalID)
	require.NotEmpty(t, req.ToolHash)
	require.Empty(t, req.ImpactApprovalID)
	_, err = approvals.Decide(env.ctx, req.ToolApprovalID, domain.ApprovalApproved, "owner approved")
	require.NoError(t, err)

	args := executeHandlerArgs(proof, planID)
	args["approval_id"] = req.ToolApprovalID
	args["approval_hash"] = req.ToolHash
	rawArgs, err := json.Marshal(args)
	require.NoError(t, err)
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(rawArgs),
	})
	require.NoError(t, err, "tool output: %s", res.Output)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	transfer, ok := out["transfer"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "broadcast", transfer["status"])
	txHash, _ := transfer["tx_hash"].(string)
	require.NotEmpty(t, txHash)
	require.Equal(t, 1, adapter.broadcastCalls)
	require.Equal(t, 1, adapter.signCalls)
	require.NotContains(t, res.Output, hex.EncodeToString(rawKey))

	apRow, err := env.st.GetApproval(env.ctx, req.ToolApprovalID)
	require.NoError(t, err)
	require.False(t, apRow.ConsumedAt.IsZero(), "tool approval must be consumed by execute")
	require.NotEmpty(t, apRow.ConsumedRef)
	loaded, err := env.st.GetCryptoProofRun(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofBroadcast, loaded.Status)
	require.Contains(t, loaded.ResultJSON, req.ToolApprovalID)

	// Idempotent repeat returns the same broadcast state without a second send.
	res2, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(rawArgs),
	})
	require.NoError(t, err)
	out2 := decodeOutput(t, res2)
	transfer2, ok := out2["transfer"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, txHash, transfer2["tx_hash"])
	require.Equal(t, 1, adapter.broadcastCalls, "repeat execute must not broadcast again")

	// The consumed approval is single-use and rejected on another proof intent.
	env.seedProofFull("proof-lab-pos2", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, finding.ID, dest.ID, dest.Address)
	proof2 := env.planWithHandler(ex, "proof-lab-pos2", dest.ID)
	args2 := executeHandlerArgs(proof2, env.planIDForProof(proof2.ID))
	args2["approval_id"] = req.ToolApprovalID
	args2["approval_hash"] = req.ToolHash
	rawArgs2, err := json.Marshal(args2)
	require.NoError(t, err)
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(rawArgs2),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)
	require.Equal(t, 1, adapter.broadcastCalls)
}

func TestSweepExecuteHandlerMainnetTwoKeyBinding(t *testing.T) {
	env := newToolTestEnv(t)
	rawSum := sha256.Sum256([]byte("pwnix-v5-t9-positive-live-key"))
	rawKey := rawSum[:]
	env.enableMainnetCaps()
	env.seedMainnetRPCs()

	labFinding := env.seedFinding("proof-lab-gate", testFromAddress, rawKey, domain.ChainEVM)
	dest := env.seedDestination("dst-live-gate", impactproof.ChainEVM, testDestAddress)
	labSnap := validSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, "1000000000000000000")
	labAdapter := &fakeChainAdapter{fakeInspector: &fakeInspector{chain: impactproof.ChainEVM, snapshot: labSnap}}
	labAdapter.verifierMode = impactproof.VerificationModeIndependentRPC
	labEx, _, _, _ := env.newPositiveExecutor(labAdapter, rawKey)
	env.seedProofFull("proof-lab-gate", impactproof.ChainEVM, impactproof.NetworkLabLocal, testFromAddress, labFinding.ID, dest.ID, dest.Address)
	labProof := env.planWithHandler(labEx, "proof-lab-gate", dest.ID)
	labProof.Status = domain.ProofVerified
	labProof.VerifierStatus = impactproof.VerificationModeIndependentRPC
	labProof.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, labProof))

	liveFinding := env.seedFinding("proof-live-gate", testFromAddress, rawKey, domain.ChainEVM)
	env.seedProofFull("proof-live-gate", impactproof.ChainEVM, impactproof.NetworkMainnet, testFromAddress, liveFinding.ID, dest.ID, dest.Address)
	liveSnap := validSnapshot(impactproof.ChainEVM, impactproof.NetworkMainnet, testFromAddress, "1000000000000000000")
	liveSnap.RPCRef = "vault:exec-mainnet"
	mainAdapter := &fakeChainAdapter{fakeInspector: &fakeInspector{chain: impactproof.ChainEVM, snapshot: liveSnap}}
	mainAdapter.verifierMode = impactproof.VerificationModeIndependentRPC
	ex, impact, approvals, _ := env.newPositiveExecutor(mainAdapter, rawKey)
	liveProof := env.planWithHandler(ex, "proof-live-gate", dest.ID)
	planID := env.planIDForProof(liveProof.ID)

	// Dry-run preview is required before mainnet approvals can be finalized.
	preview, err := impact.Preview(env.ctx, liveProof.ID)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferSigned, preview.Status)
	require.Equal(t, "dry_run", preview.SkipReason)
	require.Equal(t, 0, mainAdapter.broadcastCalls)

	req, err := impact.RequestApprovals(env.ctx, liveProof.ID, impactproof.ApprovalBinding{
		IntentHash: liveProof.IntentHash, PlanHash: liveProof.PlanHash,
	})
	require.NoError(t, err)
	require.NotEmpty(t, req.ImpactApprovalID)
	require.NotEmpty(t, req.ToolApprovalID)
	require.NotEqual(t, req.ImpactApprovalID, req.ToolApprovalID)
	_, err = approvals.Decide(env.ctx, req.ImpactApprovalID, domain.ApprovalApproved, "owner impact confirmation")
	require.NoError(t, err)
	_, err = approvals.Decide(env.ctx, req.ToolApprovalID, domain.ApprovalApproved, "owner tool approval")
	require.NoError(t, err)

	args := executeHandlerArgs(liveProof, planID)
	args["approval_id"] = req.ToolApprovalID
	args["approval_hash"] = req.ToolHash
	raw, err := json.Marshal(args)
	require.NoError(t, err)
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(raw),
	})
	require.ErrorIs(t, err, impactproof.ErrImpactConfirmationRequired)
	require.Equal(t, 0, mainAdapter.broadcastCalls)

	// Reusing the tool approval as confirmation fails distinct-approval binding.
	argsDup := map[string]any{}
	for k, v := range args {
		argsDup[k] = v
	}
	argsDup["confirmation_approval_id"] = req.ToolApprovalID
	argsDup["confirmation_hash"] = req.ToolHash
	rawDup, _ := json.Marshal(argsDup)
	_, err = ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(rawDup),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)
	require.Equal(t, 0, mainAdapter.broadcastCalls)

	args["confirmation_approval_id"] = req.ImpactApprovalID
	args["confirmation_hash"] = req.ImpactHash
	raw, err = json.Marshal(args)
	require.NoError(t, err)
	res, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(raw),
	})
	require.NoError(t, err, "tool output: %s", res.Output)
	out := decodeOutput(t, res)
	require.Equal(t, "ok", out["status"])
	transfer, ok := out["transfer"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "broadcast", transfer["status"])
	txHash, _ := transfer["tx_hash"].(string)
	require.NotEmpty(t, txHash)
	require.Equal(t, 1, mainAdapter.broadcastCalls)
	require.Equal(t, 0, labAdapter.broadcastCalls)
	for _, id := range []string{req.ImpactApprovalID, req.ToolApprovalID} {
		ap, gerr := env.st.GetApproval(env.ctx, id)
		require.NoError(t, gerr)
		require.False(t, ap.ConsumedAt.IsZero(), "approval %s must be consumed", id)
	}
	loaded, err := env.st.GetCryptoProofRun(env.ctx, liveProof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofBroadcast, loaded.Status)
	require.Contains(t, loaded.ResultJSON, req.ImpactApprovalID)
	require.Contains(t, loaded.ResultJSON, req.ToolApprovalID)

	// Idempotent repeat on live returns the same state without re-broadcast.
	res2, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolSweepExecute, CanonicalArgs: string(raw),
	})
	require.NoError(t, err)
	transfer2, ok := decodeOutput(t, res2)["transfer"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, txHash, transfer2["tx_hash"])
	require.Equal(t, 1, mainAdapter.broadcastCalls)
	require.NotContains(t, res.Output, hex.EncodeToString(rawKey))
}

// TestKeyScanErrorNeverLeaksSecrets guards provider errors and validation
// failures against raw key material leakage.
func TestKeyScanErrorNeverLeaksSecrets(t *testing.T) {
	env := newToolTestEnv(t)
	scanner := &cryptoproof.Scanner{Evidence: env.ev, Now: env.nowFn}
	source := &fakeKeyScanSource{err: errors.New("provider failed for " + testEVMPrivateKeySentinel)}
	ex := &Executor{Store: env.st, Evidence: env.ev, Scanner: scanner, KeyScanSource: source, Now: env.nowFn}
	args := `{"engagement_id":"` + env.eng.ID + `","source":"config"}`
	_, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleExploit, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), testEVMPrivateKeySentinel)
}

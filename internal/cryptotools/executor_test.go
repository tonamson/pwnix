package cryptotools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	run := domain.CryptoProofRun{
		ID: id, EngagementID: e.eng.ID, Kind: domain.ProofLabSweep,
		Status: domain.ProofRequested, Chain: domain.Chain(chain), Network: domain.Network(network),
		SourceKind: domain.SourceLab, SourceRef: "lab-1", WalletAddress: wallet,
		CreatedBy: "operator", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateCryptoProofRun(e.ctx, run))
	return run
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

func (f *fakeChainAdapter) Sign(context.Context, impactproof.SweepPlan, impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	f.signCalls++
	return impactproof.SignedTransaction{}, errors.New("fake adapter: sign must not be called")
}

func (f *fakeChainAdapter) Broadcast(context.Context, impactproof.SignedTransaction) (impactproof.TxHash, error) {
	f.broadcastCalls++
	return "", errors.New("fake adapter: broadcast must not be called")
}

func (f *fakeChainAdapter) Receipt(context.Context, impactproof.TxHash) (impactproof.TxReceipt, error) {
	f.receiptCalls++
	return impactproof.TxReceipt{}, errors.New("fake adapter: receipt must not be called")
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

	args := `{"engagement_id":"` + env.eng.ID + `","source":"config","path":"config/key.env"}`
	_, err := ex.Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: args,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_context_required")
	require.Zero(t, source.calls, "lab_replay without lab context must not scan")

	findings, err := env.st.ListCryptoWalletFindings(env.ctx, env.eng.ID)
	require.NoError(t, err)
	require.Empty(t, findings)

	labCtx := WithLabContext(env.ctx, "lab-v5-t9")
	require.NoError(t, EnsureRegistered())
	spec, ok := engine.LookupInternalTool(ToolKeyScan)
	require.True(t, ok)
	canonical, err := spec.Validate(json.RawMessage(args))
	require.NoError(t, err)
	res, err := ex.Execute(labCtx, engine.InternalToolRequest{
		EngagementID: env.eng.ID, Role: agents.RoleLabReplay, ToolName: ToolKeyScan, CanonicalArgs: string(canonical),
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

package impactproof_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type approvalEnv struct {
	t         *testing.T
	ctx       context.Context
	dir       string
	st        *store.Store
	sealer    *secrets.Sealer
	redactor  *vault.Redactor
	artifacts *artifacts.Store
	verifySvc *verify.Service
	ev        *evidence.Service
	approvals *approval.Service
	svc       *impactproof.Service
	eng       domain.Engagement
	now       time.Time
	nowFn     func() time.Time

	keyMat   impactproof.KeyMaterial
	rawKey   []byte
	from     string
	to       string
	destID   string
	proofSeq int
	findSeq  int
}

func defaultCryptoFeePolicy() impactproof.FeePolicy {
	return impactproof.FeePolicy{
		MaxFeeAtomic:         "100000000000",
		MaxPriorityFeeAtomic: "10000000000",
		MaxTotalFeeAtomic:    "100000000000000000",
		MaxFeePercent:        10,
	}
}

func newApprovalEnv(t *testing.T) *approvalEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "approval.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x61}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	env := &approvalEnv{t: t, ctx: ctx, dir: dir, st: st, sealer: sealer, redactor: redactor}
	env.now = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	env.nowFn = func() time.Time { return env.now }
	env.artifacts = &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: env.nowFn}
	env.verifySvc = &verify.Service{Store: st, Now: env.nowFn}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = env.artifacts
	registry.Sealer = sealer
	registry.Now = env.nowFn
	env.ev = &evidence.Service{
		Store: st, Artifacts: env.artifacts, Sealer: sealer, Verify: env.verifySvc,
		Redactor: redactor, Registry: registry, Now: env.nowFn,
	}
	eng := domain.Engagement{
		ID: "eng-v5-t8", Name: "V5 Task 8 approvals", Client: "owner",
		ContractRef: "contract-v5-t8", AuthorizedBy: "owner",
		Status:    domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	env.eng = eng
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-v5-t8", EngagementID: eng.ID, Type: domain.ScopeDomain,
		Value: "target.example", Note: "owner authorized scope", CreatedAt: env.now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: eng.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{policy.PackCrypto},
		CapsJSON:          "{}", UpdatedAt: env.now,
	}))
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, domain.CryptoProofConfig{
		EngagementID:       eng.ID,
		FingerprintSalt:    bytes.Repeat([]byte{0x42}, 32),
		DefaultNetwork:     domain.NetworkLabLocal,
		MainnetEnabled:     false,
		TokenAllowlistJSON: "[]",
		CapsJSON:           "{}",
		UpdatedBy:          "operator",
		UpdatedAt:          env.now,
	}))
	env.keyMat, env.from = evmKeyForLabel(t, "pwnix-v5-t8-evm-key-A")
	env.rawKey = append([]byte(nil), env.keyMat.Bytes...)
	_, env.to = evmKeyForLabel(t, "pwnix-v5-t8-evm-dest")
	env.destID = "dst_" + eng.ID + "_evm_custody"
	require.NoError(t, st.CreateCryptoDestination(ctx, domain.CryptoDestination{
		ID: env.destID, EngagementID: eng.ID, Chain: domain.ChainEVM,
		Address: env.to, Label: "custody", RegisteredBy: "operator", CreatedAt: env.now,
	}))
	env.approvals = &approval.Service{Store: st, Now: env.nowFn}
	env.svc = &impactproof.Service{
		Store: st, Approvals: env.approvals, Evidence: env.ev,
		Now: env.nowFn, Actor: "operator",
		KeyProvider: func(ctx context.Context, proof domain.CryptoProofRun, plan impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
			return impactproof.KeyMaterial{Format: env.keyMat.Format, Bytes: append([]byte(nil), env.keyMat.Bytes...)}, nil
		},
	}
	return env
}

func (e *approvalEnv) executor(adapters map[impactproof.Chain]impactproof.ChainAdapter) *impactproof.Executor {
	return &impactproof.Executor{
		Store: e.st, Adapters: adapters, Evidence: e.ev, Now: e.nowFn,
		ReceiptPollAttempts: 1, ReceiptPollInterval: time.Millisecond,
	}
}

func (e *approvalEnv) seedFinding(proofID, address string, raw []byte, chain domain.Chain) domain.CryptoWalletFinding {
	e.t.Helper()
	e.findSeq++
	rawCopy := append([]byte(nil), raw...)
	rawSHA := sha256Ref(rawCopy)
	fp := strings.TrimPrefix(rawSHA, "sha256:")
	sourceRef := fmt.Sprintf("https://target.example/findings/%s/key-%d", proofID, e.findSeq)
	cap, err := e.ev.Capture(e.ctx, evidence.CaptureRequest{
		EngagementID: e.eng.ID, RunID: proofID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(domain.KeyFormatEVMPrivateKey),
		Chain: string(chain), Address: address, Source: "test.config", SourceRef: sourceRef,
		Data: rawCopy, ProvenanceJSON: json.RawMessage(`{"test":"v5-t8"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "operator", KeyFingerprint: fp,
	})
	require.NoError(e.t, err)
	finding := domain.CryptoWalletFinding{
		ID: fmt.Sprintf("find_%s_%d", proofID, e.findSeq), EngagementID: e.eng.ID,
		ProofRunID: proofID, EvidenceID: cap.ID, SourceKind: domain.SourceLab,
		SourceRef: sourceRef, Format: domain.KeyFormatEVMPrivateKey, Chain: chain,
		Address: address, KeyFingerprint: fp, RawSHA256: rawSHA,
		MaskedPreview: cap.MaskedPreview, Confidence: 1, Validated: true,
		ProvenanceJSON: `{"test":"v5-t8"}`, CreatedAt: e.now,
	}
	require.NoError(e.t, finding.Validate())
	require.NoError(e.t, e.st.UpsertCryptoWalletFinding(e.ctx, finding))
	loaded, err := e.st.GetCryptoWalletFinding(e.ctx, finding.ID)
	require.NoError(e.t, err)
	return *loaded
}

func (e *approvalEnv) createProof(id string, chain impactproof.Chain, network impactproof.Network, kind domain.ProofKind, destID, destAddr, findingID, wallet string) domain.CryptoProofRun {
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

func (e *approvalEnv) newLabAdapter(state *fakeEVMState) *evm.Adapter {
	e.t.Helper()
	srv := newFakeEVMServer(e.t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, Now: e.nowFn})
	require.NoError(e.t, err)
	return adapter
}

type labSetup struct {
	proof   domain.CryptoProofRun
	plan    impactproof.SweepPlan
	adapter *evm.Adapter
	state   *fakeEVMState
	finding domain.CryptoWalletFinding
}

func (e *approvalEnv) seedLabProof() *labSetup {
	e.t.Helper()
	e.proofSeq++
	proofID := fmt.Sprintf("proof_lab_%d", e.proofSeq)
	finding := e.seedFinding(proofID, e.from, e.rawKey, domain.ChainEVM)
	proof := e.createProof(proofID, impactproof.ChainEVM, impactproof.NetworkLabLocal,
		domain.ProofLabSweep, e.destID, e.to, finding.ID, e.from)
	state := newFakeEVMState()
	state.setNative(e.from, "1000000000000000000")
	adapter := e.newLabAdapter(state)
	ex := e.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	e.svc.Executor = ex
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, e.from, "1000000000000000000", nil, nil)
	snap.RPCRef = "vault:lab-exec"
	plan, err := ex.Plan(e.ctx, impactproof.PlanRequest{
		EngagementID: e.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: e.from, To: e.to, Snapshot: snap,
		FeePolicy: defaultCryptoFeePolicy(),
	})
	require.NoError(e.t, err)
	loaded, err := e.st.GetCryptoProofRun(e.ctx, proof.ID)
	require.NoError(e.t, err)
	return &labSetup{proof: *loaded, plan: plan, adapter: adapter, state: state, finding: finding}
}

func (e *approvalEnv) markLabVerified(lab *labSetup) domain.CryptoProofRun {
	e.t.Helper()
	p, err := e.st.GetCryptoProofRun(e.ctx, lab.proof.ID)
	require.NoError(e.t, err)
	p.Status = domain.ProofVerified
	p.VerifierStatus = impactproof.VerificationModeIndependentRPC
	p.UpdatedAt = e.now
	require.NoError(e.t, e.st.UpdateCryptoProofRun(e.ctx, *p))
	return *p
}

type liveSetup struct {
	labProof    domain.CryptoProofRun
	liveProof   domain.CryptoProofRun
	livePlan    impactproof.SweepPlan
	labPlan     domain.CryptoSweepPlan
	mainAdapter *evm.Adapter
	mainState   *fakeEVMState
	mainSrv     *httptest.Server
	finding     domain.CryptoWalletFinding
}

func (e *approvalEnv) seedMainnetRPC() {
	e.t.Helper()
	ts := e.now
	for _, ep := range []domain.CryptoRPCEndpoint{
		{ID: "rpc_v5_t8_exec", EngagementID: e.eng.ID, Chain: domain.ChainEVM, Network: domain.NetworkMainnet,
			Kind: domain.RPCEndpointExecution, URLRef: "vault:exec-mainnet", ExpectedChainID: "1", Enabled: true, CreatedAt: ts, UpdatedAt: ts},
		{ID: "rpc_v5_t8_verify", EngagementID: e.eng.ID, Chain: domain.ChainEVM, Network: domain.NetworkMainnet,
			Kind: domain.RPCEndpointVerifier, URLRef: "vault:verify-mainnet", ExpectedChainID: "1", Enabled: true, CreatedAt: ts, UpdatedAt: ts},
	} {
		if err := e.st.CreateCryptoRPCEndpoint(e.ctx, ep); err != nil {
			if existing, lerr := e.st.GetCryptoRPCEndpoint(e.ctx, ep.ID); lerr == nil && existing.EngagementID == ep.EngagementID {
				continue
			}
			require.NoError(e.t, err)
		}
	}
}

func (e *approvalEnv) enableMainnetCaps(amountCap string) {
	e.t.Helper()
	cfg, err := e.st.GetCryptoProofConfig(e.ctx, e.eng.ID)
	require.NoError(e.t, err)
	if amountCap == "" {
		amountCap = "5000000000000000000" // 5 ETH
	}
	cfg.MainnetEnabled = true
	cfg.CapsJSON = fmt.Sprintf(`{"amount_caps":{"mainnet":{"evm":%q}},"fee_caps":{"evm":{"mainnet":{"max_fee_atomic":"100000000000","max_priority_fee_atomic":"10000000000","max_total_fee_atomic":"100000000000000000"}}}}`, amountCap)
	cfg.UpdatedAt = e.now
	require.NoError(e.t, e.st.UpsertCryptoProofConfig(e.ctx, *cfg))
}

func (e *approvalEnv) seedLiveProof(t *testing.T) *liveSetup {
	t.Helper()
	labProofs, err := e.st.ListCryptoProofRuns(e.ctx, e.eng.ID)
	require.NoError(t, err)
	var lab domain.CryptoProofRun
	for _, p := range labProofs {
		if p.Network == domain.NetworkLabLocal && p.Status == domain.ProofVerified {
			lab = p
			break
		}
	}
	if lab.ID == "" {
		seeded := e.seedLabProof()
		lab = e.markLabVerified(seeded)
	}
	require.NotEmpty(t, lab.ID, "lab proof must be seeded and verified")
	labPlans, err := e.st.ListCryptoSweepPlansByProofRun(e.ctx, lab.ID)
	require.NoError(t, err)
	require.NotEmpty(t, labPlans)

	e.seedMainnetRPC()
	e.enableMainnetCaps("")

	e.proofSeq++
	proofID := fmt.Sprintf("proof_live_%d", e.proofSeq)
	finding := e.seedFinding(proofID, e.from, e.rawKey, domain.ChainEVM)
	liveProof := e.createProof(proofID, impactproof.ChainEVM, impactproof.NetworkMainnet,
		domain.ProofLiveSweep, e.destID, e.to, finding.ID, e.from)

	mainState := newFakeEVMState()
	mainState.chainID = 1
	mainState.setNative(e.from, "1000000000000000000")
	mainSrv := newFakeEVMServerWithTLS(t, mainState, fakeEVMShareOpts{}, true)
	execURL := mainSrv.URL + "/exec"
	verifyURL := mainSrv.URL + "/verify"
	mainAdapter, err := evm.New(evm.Config{
		RPC: execURL, VerifierRPC: verifyURL, ChainID: 1, MainnetEnabled: true,
		HTTPClient: mainSrv.Client(), Now: e.nowFn,
	})
	require.NoError(t, err)
	ex := e.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: mainAdapter})
	e.svc.Executor = ex
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkMainnet, e.from, "1000000000000000000", nil, nil)
	snap.RPCRef = "vault:exec-mainnet"
	livePlan, err := ex.Plan(e.ctx, impactproof.PlanRequest{
		EngagementID: e.eng.ID, ProofRunID: liveProof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkMainnet, From: e.from, To: e.to, Snapshot: snap,
		FeePolicy: defaultCryptoFeePolicy(),
	})
	require.NoError(t, err)
	// Preview/sign-only before approvals finalization; no broadcast.
	_, err = e.svc.Preview(e.ctx, liveProof.ID)
	require.NoError(t, err)
	require.Equal(t, 0, mainState.sendRawCallsCount(), "preview must never broadcast")
	loadedLive, err := e.st.GetCryptoProofRun(e.ctx, liveProof.ID)
	require.NoError(t, err)
	return &liveSetup{
		labProof: lab, liveProof: *loadedLive, livePlan: livePlan,
		labPlan: labPlans[len(labPlans)-1], mainAdapter: mainAdapter,
		mainState: mainState, mainSrv: mainSrv, finding: finding,
	}
}

func (e *approvalEnv) requestApprovals(t *testing.T, proof domain.CryptoProofRun, binding impactproof.ApprovalBinding) impactproof.ApprovalRequestResult {
	t.Helper()
	if binding.IntentHash == "" {
		binding.IntentHash = proof.IntentHash
	}
	if binding.PlanHash == "" {
		binding.PlanHash = proof.PlanHash
	}
	res, err := e.svc.RequestApprovals(e.ctx, proof.ID, binding)
	require.NoError(t, err)
	return res
}

func (e *approvalEnv) approve(t *testing.T, id string) *domain.Approval {
	t.Helper()
	a, err := e.approvals.Decide(e.ctx, id, domain.ApprovalApproved, "owner approved")
	require.NoError(t, err)
	return a
}

func (e *approvalEnv) setPolicy(t *testing.T, p domain.EngagementPolicy) {
	t.Helper()
	p.EngagementID = e.eng.ID
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = e.now
	}
	require.NoError(t, e.st.UpsertEngagementPolicy(e.ctx, p))
}

func (e *approvalEnv) allowCryptoPolicy() domain.EngagementPolicy {
	return domain.EngagementPolicy{
		ApprovalMode:      domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{policy.PackCrypto},
		CapsJSON:          "{}",
	}
}

func (e *approvalEnv) setCapsJSON(t *testing.T, raw string) {
	t.Helper()
	cfg, err := e.st.GetCryptoProofConfig(e.ctx, e.eng.ID)
	require.NoError(t, err)
	cfg.CapsJSON = raw
	cfg.UpdatedAt = e.now
	require.NoError(t, e.st.UpsertCryptoProofConfig(e.ctx, *cfg))
}

func (e *approvalEnv) deleteScopeRule(t *testing.T, id string) {
	t.Helper()
	require.NoError(t, e.st.DeleteScopeRule(e.ctx, id))
}

func (e *approvalEnv) setFindingEvidenceScope(t *testing.T, lab *labSetup, sourceRef, findingProv, captureProv string) {
	t.Helper()
	_, err := e.st.DB().ExecContext(e.ctx,
		`UPDATE crypto_wallet_findings SET source_ref=?, provenance_json=? WHERE id=?`,
		sourceRef, findingProv, lab.finding.ID)
	require.NoError(t, err)
	_, err = e.st.DB().ExecContext(e.ctx,
		`UPDATE target_evidence SET source_ref=?, provenance_json=? WHERE id=?`,
		sourceRef, captureProv, lab.finding.EvidenceID)
	require.NoError(t, err)
}

func (e *approvalEnv) setProofSourceRef(t *testing.T, proofID, sourceRef string) {
	t.Helper()
	proof, err := e.st.GetCryptoProofRun(e.ctx, proofID)
	require.NoError(t, err)
	proof.SourceRef = sourceRef
	proof.UpdatedAt = e.now
	require.NoError(t, e.st.UpdateCryptoProofRun(e.ctx, *proof))
}

func requireEventKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	evs, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: kind, Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, evs, "expected event kind %s", kind)
	return evs
}

func TestLabOnlyNeedsToolApprovalButLiveNeedsTwoKeys(t *testing.T) {
	env := newApprovalEnv(t)
	lab := env.seedLabProof()
	// Missing tool approval fails closed.
	_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
	require.ErrorIs(t, err, impactproof.ErrToolApprovalRequired)

	req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
	require.True(t, req.Pending)
	require.NotEmpty(t, req.ToolApprovalID)
	require.NotEmpty(t, req.ToolHash)
	require.Empty(t, req.ImpactApprovalID, "lab/testnet never requests impact_confirmation")
	tool := env.approve(t, req.ToolApprovalID)
	require.Equal(t, domain.ApprovalKindToolInvocation, tool.ApprovalKind)

	approved, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
		ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
	})
	require.NoError(t, err)
	require.Equal(t, domain.ProofApproved, approved.Status)
	require.NotEmpty(t, approved.ApprovedBy)
	requireEventKind(t, env.st, "crypto_sweep_approved")

	// Live mainnet with only the tool approval requires impact_confirmation
	// before any consume or broadcast.
	live := env.seedLiveProof(t)
	_, err = env.svc.FinalizeApproval(env.ctx, live.liveProof.ID, impactproof.ApprovalBinding{
		ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash, IntentHash: live.liveProof.IntentHash,
	})
	require.ErrorIs(t, err, impactproof.ErrImpactConfirmationRequired)
	require.Equal(t, 0, live.mainState.sendRawCallsCount())
}

type failSecondConsumer struct {
	inner impactproof.ApprovalConsumer
	calls int
}

func (f *failSecondConsumer) Consume(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error) {
	f.calls++
	if f.calls == 2 {
		return nil, errors.New("injected second consume failure")
	}
	return f.inner.Consume(ctx, id, approvalHash, actorKind, ref)
}

func TestTwoKeyPartialConsumeFailsClosedNoBroadcast(t *testing.T) {
	env := newApprovalEnv(t)
	live := env.seedLiveProof(t)
	binding := impactproof.ApprovalBinding{IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash}
	req := env.requestApprovals(t, live.liveProof, binding)
	require.NotEmpty(t, req.ImpactApprovalID)
	require.NotEmpty(t, req.ToolApprovalID)
	require.NotEqual(t, req.ImpactApprovalID, req.ToolApprovalID)
	impact := env.approve(t, req.ImpactApprovalID)
	tool := env.approve(t, req.ToolApprovalID)
	require.Equal(t, domain.ApprovalKindImpactConfirmation, impact.ApprovalKind)

	svcCopy := *env.svc
	fake := &failSecondConsumer{inner: env.approvals}
	svcCopy.ApprovalConsumer = fake
	_, err := svcCopy.FinalizeApproval(env.ctx, live.liveProof.ID, impactproof.ApprovalBinding{
		ImpactApprovalID: impact.ID, ImpactHash: impact.InvocationHash,
		ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash,
		IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash, Mainnet: true,
	})
	require.Error(t, err)
	require.Equal(t, 2, fake.calls)
	require.Equal(t, 0, live.mainState.sendRawCallsCount(), "partial two-key consume must never broadcast")
	evs := requireEventKind(t, env.st, "crypto_two_key_partial")
	require.Contains(t, evs[0].PayloadJSON, impact.ID)
	require.Contains(t, evs[0].PayloadJSON, tool.ID)
	require.NotContains(t, evs[0].PayloadJSON, string(env.rawKey))
	blocked, gerr := env.st.GetCryptoProofRun(env.ctx, live.liveProof.ID)
	require.NoError(t, gerr)
	require.Equal(t, domain.ProofBlocked, blocked.Status)
	// Impact was consumed first; tool remains unconsumed; retry/finalize or
	// execute fails closed and never broadcasts.
	impactLoaded, gerr := env.st.GetApproval(env.ctx, impact.ID)
	require.NoError(t, gerr)
	require.False(t, impactLoaded.ConsumedAt.IsZero())
	toolLoaded, gerr := env.st.GetApproval(env.ctx, tool.ID)
	require.NoError(t, gerr)
	require.True(t, toolLoaded.ConsumedAt.IsZero())
	_, err = env.svc.Execute(env.ctx, live.liveProof.ID, false)
	require.Error(t, err)
	require.Equal(t, 0, live.mainState.sendRawCallsCount())
}

func TestApprovalTamperReplayExpiry(t *testing.T) {
	t.Run("pending approval rejected without consume", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrApprovalInvalid)
		_, err = env.svc.Execute(env.ctx, lab.proof.ID, false)
		require.Error(t, err)
		require.Equal(t, 0, lab.state.sendRawCallsCount())
	})

	t.Run("tampered payload and wrong presented hash rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		// Wrong binding hash.
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: strings.Repeat("0", 64), IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrApprovalMismatch)
		// Tamper stored proposed action JSON.
		_, err = env.st.DB().ExecContext(env.ctx, `UPDATE approvals SET proposed_action_json=? WHERE id=?`,
			`{"tampered":true}`, req.ToolApprovalID)
		require.NoError(t, err)
		_, err = env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrApprovalMismatch)
		// Wrong intent/plan binding hash.
		_, err = env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: "sha256:" + strings.Repeat("a", 64),
		})
		require.ErrorIs(t, err, impactproof.ErrApprovalMismatch)
		_, err = env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
			PlanHash: "sha256:" + strings.Repeat("b", 64),
		})
		require.ErrorIs(t, err, impactproof.ErrApprovalMismatch)
		require.Equal(t, 0, lab.state.sendRawCallsCount())
	})

	t.Run("wrong approval kind rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		wrong, err := env.approvals.Request(env.ctx, approval.RequestInput{
			EngagementID: env.eng.ID, ApprovalKind: domain.ApprovalKindImpactConfirmation,
			InvocationHash: "not-the-tool-hash", ExpiresAt: env.now.Add(15 * time.Minute),
		})
		require.NoError(t, err)
		env.approve(t, wrong.ID)
		_, err = env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: wrong.ID, ToolHash: wrong.InvocationHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrApprovalInvalid)
		require.ErrorIs(t, err, impactproof.ErrApprovalMismatch)
	})

	t.Run("expired approval rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.True(t, req.ExpiresAt.Equal(env.now.Add(15*time.Minute)), "default transfer approval ttl is 15m")
		env.approve(t, req.ToolApprovalID)
		env.now = env.now.Add(16 * time.Minute)
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrApprovalExpired)
		require.Equal(t, 0, lab.state.sendRawCallsCount())
	})

	t.Run("approval ttl cannot exceed 60m", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.svc.ApprovalTTL = 61 * time.Minute
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.Error(t, err)
	})

	t.Run("consumed approval replay rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		binding := impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		}
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, binding)
		require.NoError(t, err)
		// Simulate a stale proof row/request replay back at planned state.
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.Status = domain.ProofPlanned
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		_, err = env.svc.FinalizeApproval(env.ctx, lab.proof.ID, binding)
		require.ErrorIs(t, err, impactproof.ErrApprovalConsumed)
		require.Equal(t, 0, lab.state.sendRawCallsCount())
	})
}

func TestCapsAmountFeeTimeScope(t *testing.T) {
	t.Run("amount cap exceeded before request", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		cfg, err := env.st.GetCryptoProofConfig(env.ctx, env.eng.ID)
		require.NoError(t, err)
		cfg.CapsJSON = `{"amount_caps":{"lab_local":{"evm":"1"}}}`
		cfg.UpdatedAt = env.now
		require.NoError(t, env.st.UpsertCryptoProofConfig(env.ctx, *cfg))
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})

	t.Run("fee cap exceeded before request", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		cfg, err := env.st.GetCryptoProofConfig(env.ctx, env.eng.ID)
		require.NoError(t, err)
		cfg.CapsJSON = `{"fee_caps":{"evm":{"lab_local":{"max_fee_atomic":"1"}}}}`
		cfg.UpdatedAt = env.now
		require.NoError(t, env.st.UpsertCryptoProofConfig(env.ctx, *cfg))
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})

	t.Run("time cap exceeded before request", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		cfg, err := env.st.GetCryptoProofConfig(env.ctx, env.eng.ID)
		require.NoError(t, err)
		cfg.CapsJSON = `{"max_run_minutes":1}`
		cfg.UpdatedAt = env.now
		require.NoError(t, env.st.UpsertCryptoProofConfig(env.ctx, *cfg))
		env.now = env.now.Add(2 * time.Minute)
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})

	t.Run("scope removal blocks request", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		require.NoError(t, env.st.DeleteScopeRule(env.ctx, "scope-v5-t8"))
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("token allowlist change blocks request", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		cfg, err := env.st.GetCryptoProofConfig(env.ctx, env.eng.ID)
		require.NoError(t, err)
		cfg.TokenAllowlistJSON = `["0x0000000000000000000000000000000000000001"]`
		cfg.UpdatedAt = env.now
		require.NoError(t, env.st.UpsertCryptoProofConfig(env.ctx, *cfg))
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})

	t.Run("cap change after approval invalidates finalize before consume", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		env.setCapsJSON(t, `{"amount_caps":{"lab_local":{"evm":"1"}}}`)
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
		still, gerr := env.st.GetApproval(env.ctx, req.ToolApprovalID)
		require.NoError(t, gerr)
		require.True(t, still.ConsumedAt.IsZero(), "cap change must fail before consume")
		require.Equal(t, 0, lab.state.sendRawCallsCount())
	})

	t.Run("cap change after finalize blocks execute", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.NoError(t, err)
		env.setCapsJSON(t, `{"amount_caps":{"lab_local":{"evm":"1"}}}`)
		_, err = env.svc.Execute(env.ctx, lab.proof.ID, false)
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
		require.Equal(t, 0, lab.state.sendRawCallsCount())
		requireEventKind(t, env.st, "crypto_sweep_blocked")
	})
}

func TestPolicyEvaluationForCryptoApprovals(t *testing.T) {
	t.Run("allowed crypto policy works", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
	})

	t.Run("removed crypto pack blocks request", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setPolicy(t, domain.EngagementPolicy{
			ApprovalMode: domain.ApprovalModeRiskBased, AllowedPacksTools: []string{"web-mvp"},
			CapsJSON: "{}",
		})
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrPolicyDenied)
	})

	t.Run("deny crypto_transfer campaign rule blocks request", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		p := env.allowCryptoPolicy()
		p.CampaignRulesJSON = `[{"id":"deny-crypto","action_class":"crypto_transfer","decision":"deny"}]`
		env.setPolicy(t, p)
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrPolicyDenied)
	})

	t.Run("invalid or missing policy blocks request", func(t *testing.T) {
		for name, mutate := range map[string]func(*domain.EngagementPolicy){
			"invalid approval mode":     func(p *domain.EngagementPolicy) { p.ApprovalMode = "bogus" },
			"malformed campaign rules":  func(p *domain.EngagementPolicy) { p.CampaignRulesJSON = `{` },
			"malformed step-up classes": func(p *domain.EngagementPolicy) { p.StepUpClassesJSON = `["unknown_class"]` },
			"malformed caps":            func(p *domain.EngagementPolicy) { p.CapsJSON = `{` },
		} {
			t.Run(name, func(t *testing.T) {
				env := newApprovalEnv(t)
				lab := env.seedLabProof()
				p := env.allowCryptoPolicy()
				mutate(&p)
				env.setPolicy(t, p)
				_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
				require.ErrorIs(t, err, impactproof.ErrPolicyDenied)
			})
		}
		t.Run("missing policy", func(t *testing.T) {
			env := newApprovalEnv(t)
			lab := env.seedLabProof()
			_, err := env.st.DB().ExecContext(env.ctx, `DELETE FROM engagement_policies WHERE engagement_id=?`, env.eng.ID)
			require.NoError(t, err)
			_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
			require.ErrorIs(t, err, impactproof.ErrPolicyDenied)
		})
	})

	t.Run("policy change invalidates approval before consume", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		p := env.allowCryptoPolicy()
		p.CampaignRulesJSON = `[{"id":"deny-crypto","action_class":"crypto_transfer","decision":"deny"}]`
		env.setPolicy(t, p)
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrPolicyDenied)
		still, gerr := env.st.GetApproval(env.ctx, req.ToolApprovalID)
		require.NoError(t, gerr)
		require.True(t, still.ConsumedAt.IsZero(), "policy change must fail before consume")
		require.Equal(t, 0, lab.state.sendRawCallsCount())
	})

	t.Run("policy change blocks execute", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.NoError(t, err)
		env.setPolicy(t, domain.EngagementPolicy{
			ApprovalMode: domain.ApprovalModeRiskBased, AllowedPacksTools: []string{"web-mvp"},
			CapsJSON: "{}",
		})
		_, err = env.svc.Execute(env.ctx, lab.proof.ID, false)
		require.ErrorIs(t, err, impactproof.ErrPolicyDenied)
		require.Equal(t, 0, lab.state.sendRawCallsCount())
		requireEventKind(t, env.st, "crypto_sweep_blocked")
	})

	t.Run("policy change blocks live gate", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		env.setPolicy(t, domain.EngagementPolicy{
			ApprovalMode: domain.ApprovalModeRiskBased, AllowedPacksTools: []string{"web-mvp"},
			CapsJSON: "{}",
		})
		err := env.svc.CheckLiveGate(env.ctx, live.liveProof.ID)
		require.ErrorIs(t, err, impactproof.ErrPolicyDenied)
		require.Equal(t, 0, live.mainState.sendRawCallsCount())
	})
}

func TestScopeBindsProofTargetAndUsesMatcher(t *testing.T) {
	t.Run("matching allow rule passes", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
	})

	t.Run("unrelated allow rule denied", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.deleteScopeRule(t, "scope-v5-t8")
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-other", EngagementID: env.eng.ID, Type: domain.ScopeDomain,
			Value: "other.example", CreatedAt: env.now,
		}))
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("empty rules fail closed", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.deleteScopeRule(t, "scope-v5-t8")
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("injected matcher allows bound proof target without stored rules", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.deleteScopeRule(t, "scope-v5-t8")
		matcher, err := scope.Compile([]domain.ScopeRule{{
			ID: "injected-allow", EngagementID: env.eng.ID, Type: domain.ScopeDomain, Value: "target.example",
		}})
		require.NoError(t, err)
		env.svc.Scope = matcher
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
	})

	t.Run("injected matcher denying bound target fails", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.deleteScopeRule(t, "scope-v5-t8")
		matcher, err := scope.Compile([]domain.ScopeRule{{
			ID: "injected-deny", EngagementID: env.eng.ID, Type: domain.ScopeDomain, Value: "other.example",
		}})
		require.NoError(t, err)
		env.svc.Scope = matcher
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("out-of-scope finding with in-scope proof source rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setFindingEvidenceScope(t, lab,
			"https://evil.example/finding", `{"url":"https://evil.example/finding"}`, `{"url":"https://evil.example/finding"}`)
		env.setProofSourceRef(t, lab.proof.ID, "https://target.example/in-scope")
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("conflicting in-scope provenance hosts rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-other", EngagementID: env.eng.ID, Type: domain.ScopeDomain,
			Value: "other.example", CreatedAt: env.now,
		}))
		env.setFindingEvidenceScope(t, lab,
			lab.finding.SourceRef, `{"url":"https://other.example/claim"}`, `{"test":"v5-t8"}`)
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("consistent in-scope finding and provenance pass", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setFindingEvidenceScope(t, lab,
			"https://target.example/finding",
			`{"url":"https://target.example/claim","target":"target.example"}`,
			`{"url":"https://target.example/evidence"}`)
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
	})

	t.Run("explicit port 8443 does not match port 443 rule", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.deleteScopeRule(t, "scope-v5-t8")
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-443", EngagementID: env.eng.ID, Type: domain.ScopeDomain,
			Value: "target.example", Ports: "443", CreatedAt: env.now,
		}))
		env.setFindingEvidenceScope(t, lab,
			"https://target.example:8443/finding", `{}`, `{}`)
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("explicit host:port 8443 does not match port 443 rule", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.deleteScopeRule(t, "scope-v5-t8")
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-443", EngagementID: env.eng.ID, Type: domain.ScopeDomain,
			Value: "target.example", Ports: "443", CreatedAt: env.now,
		}))
		env.setFindingEvidenceScope(t, lab, "target.example:8443", `{}`, `{}`)
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("no-port host matches default https/http ports", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.deleteScopeRule(t, "scope-v5-t8")
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-443", EngagementID: env.eng.ID, Type: domain.ScopeDomain,
			Value: "target.example", Ports: "443", CreatedAt: env.now,
		}))
		env.setFindingEvidenceScope(t, lab, "target.example", `{}`, `{}`)
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
	})

	t.Run("scanner/lab artifact finding passes with authorized engagement scope", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setFindingEvidenceScope(t, lab,
			"app_artifact:res/config.json",
			`{"source":"app_artifact","path":"res/config.json","artifact_id":"art-1"}`,
			`{"source":"app_artifact","path":"res/config.json","artifact_id":"art-1"}`)
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
	})

	t.Run("injected matcher denying engagement scope fails for artifact proof", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setFindingEvidenceScope(t, lab,
			"app_artifact:res/config.json",
			`{"source":"app_artifact","path":"res/config.json"}`, `{}`)
		matcher, err := scope.Compile([]domain.ScopeRule{{
			ID: "injected-deny", EngagementID: env.eng.ID, Type: domain.ScopeDomain, Value: "other.example",
		}})
		require.NoError(t, err)
		env.svc.Scope = matcher
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("injected matcher allowing engagement scope passes artifact proof", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setFindingEvidenceScope(t, lab,
			"app_artifact:res/config.json",
			`{"source":"app_artifact","path":"res/config.json"}`, `{}`)
		matcher, err := scope.Compile([]domain.ScopeRule{{
			ID: "injected-allow", EngagementID: env.eng.ID, Type: domain.ScopeDomain, Value: "target.example",
		}})
		require.NoError(t, err)
		env.svc.Scope = matcher
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
	})

	t.Run("proof source ref cannot introduce network target for artifact proof", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setFindingEvidenceScope(t, lab,
			"app_artifact:res/config.json",
			`{"source":"app_artifact","path":"res/config.json"}`, `{}`)
		env.setProofSourceRef(t, lab.proof.ID, "https://target.example/injected")
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	t.Run("out-of-scope network candidate rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setFindingEvidenceScope(t, lab,
			"app_artifact:res/config.json",
			`{"url":"https://evil.example/exfil"}`, `{}`)
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrScopeDenied)
	})

	for _, ref := range []string{"evil.example/path", "evil.example?x", "evil.example#x"} {
		t.Run("scheme-less host source ref rejected "+ref, func(t *testing.T) {
			env := newApprovalEnv(t)
			lab := env.seedLabProof()
			env.setFindingEvidenceScope(t, lab, ref, `{}`, `{}`)
			_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
			require.ErrorIs(t, err, impactproof.ErrScopeDenied)
		})
	}

	for _, ref := range []string{"app_artifact:res/config.json", "artifact:config.json", "source:path/res/config.json", "res/config.json", "config.json"} {
		t.Run("legitimate artifact ref authorized "+ref, func(t *testing.T) {
			env := newApprovalEnv(t)
			lab := env.seedLabProof()
			env.setFindingEvidenceScope(t, lab, ref, `{"source":"app_artifact","path":"res/config.json"}`, `{}`)
			res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
			require.NotEmpty(t, res.ToolApprovalID)
		})
	}
}

func TestCryptoCapsAccountingAndInvalidation(t *testing.T) {
	t.Run("plans per day counted across proof runs", func(t *testing.T) {
		env := newApprovalEnv(t)
		env.seedLabProof()
		second := env.seedLabProof()
		env.setCapsJSON(t, `{"max_plans_per_day":1}`)
		_, err := env.svc.RequestApprovals(env.ctx, second.proof.ID, impactproof.ApprovalBinding{IntentHash: second.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})

	t.Run("plans per day cap change invalidates approval", func(t *testing.T) {
		env := newApprovalEnv(t)
		first := env.seedLabProof()
		req := env.requestApprovals(t, first.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		env.seedLabProof()
		env.setCapsJSON(t, `{"max_plans_per_day":1}`)
		_, err := env.svc.FinalizeApproval(env.ctx, first.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: first.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
		still, gerr := env.st.GetApproval(env.ctx, req.ToolApprovalID)
		require.NoError(t, gerr)
		require.True(t, still.ConsumedAt.IsZero())
		require.Equal(t, 0, first.state.sendRawCallsCount())
	})

	t.Run("unrelated unlinked capture excluded from caps", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		unrelated, err := env.ev.Capture(env.ctx, evidence.CaptureRequest{
			EngagementID: env.eng.ID, Class: domain.SecretClassTargetEvidence,
			Kind: domain.EvidenceKindTxProof, Format: "json",
			Source: "unrelated.config", SourceRef: "https://other.example/unrelated-capture",
			Data: bytes.Repeat([]byte("U"), 256), ProvenanceJSON: json.RawMessage(`{}`),
			CapturedBy: "operator",
		})
		require.NoError(t, err)
		require.Equal(t, int64(256), unrelated.SizeBytes)
		// Linked finding capture is 32 bytes; the 256-byte unlinked capture with
		// empty RunID must not trip the per-proof capture/run caps.
		env.setCapsJSON(t, `{"max_capture_bytes":64,"max_run_evidence_bytes":64}`)
		res := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		require.NotEmpty(t, res.ToolApprovalID)
		// Lowering the cap below the linked capture size still blocks.
		env.setCapsJSON(t, `{"max_capture_bytes":16}`)
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})

	t.Run("max capture bytes cap enforced and invalidates approval", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		env.setCapsJSON(t, `{"max_capture_bytes":1}`)
		_, err := env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
		still, gerr := env.st.GetApproval(env.ctx, req.ToolApprovalID)
		require.NoError(t, gerr)
		require.True(t, still.ConsumedAt.IsZero())
	})

	t.Run("max run evidence bytes enforced", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		env.setCapsJSON(t, `{"max_run_evidence_bytes":1}`)
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})

	t.Run("rpc calls per run enforced and invalidates approval", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		req := env.requestApprovals(t, lab.proof, impactproof.ApprovalBinding{})
		env.approve(t, req.ToolApprovalID)
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.CapabilityJSON = `{"rpc_calls":7}`
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		env.setCapsJSON(t, `{"max_rpc_calls_per_run":5}`)
		_, err = env.svc.FinalizeApproval(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{
			ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash, IntentHash: lab.proof.IntentHash,
		})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
		still, gerr := env.st.GetApproval(env.ctx, req.ToolApprovalID)
		require.NoError(t, gerr)
		require.True(t, still.ConsumedAt.IsZero())
	})

	t.Run("chains per run enforced from run proof runs", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.RunID = "run-multi-chain"
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		require.NoError(t, env.st.CreateCryptoProofRun(env.ctx, domain.CryptoProofRun{
			ID: "proof_other_chain", EngagementID: env.eng.ID, RunID: "run-multi-chain",
			Kind: domain.ProofLabSweep, Status: domain.ProofRequested,
			Chain: domain.ChainSolana, Network: domain.NetworkLabLocal,
			SourceKind: domain.SourceLab, SourceRef: "lab-sol", CreatedBy: "operator",
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
		env.setCapsJSON(t, `{"max_chains":1}`)
		_, err = env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrCapsExceeded)
	})
}

func TestNoThirdPartyWallet(t *testing.T) {
	t.Run("unregistered destination rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.DestinationID = "dst_unregistered_third_party"
		proof.DestinationAddress = ""
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrDestinationNotRegistered)
		require.ErrorIs(t, err, impactproof.ErrThirdPartyWallet)
	})

	t.Run("destination from another engagement rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		otherEng := domain.Engagement{
			ID: "other-eng", Name: "other", Client: "owner", ContractRef: "c",
			AuthorizedBy: "owner", Status: domain.EngagementActive,
			ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
			CreatedAt: env.now, UpdatedAt: env.now,
		}
		require.NoError(t, env.st.CreateEngagement(env.ctx, otherEng))
		require.NoError(t, env.st.CreateCryptoDestination(env.ctx, domain.CryptoDestination{
			ID: "dst_other", EngagementID: otherEng.ID, Chain: domain.ChainEVM,
			Address: e2eOtherAddress(t), Label: "other", RegisteredBy: "operator", CreatedAt: env.now,
		}))
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.DestinationID = "dst_other"
		proof.DestinationAddress = ""
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrDestinationNotRegistered)
		require.ErrorIs(t, err, impactproof.ErrThirdPartyWallet)
	})

	t.Run("registered destination mismatch rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		_, otherAddr := evmKeyForLabel(t, "pwnix-v5-t8-third-party")
		require.NoError(t, env.st.CreateCryptoDestination(env.ctx, domain.CryptoDestination{
			ID: "dst_other_addr", EngagementID: env.eng.ID, Chain: domain.ChainEVM,
			Address: otherAddr, Label: "other", RegisteredBy: "operator", CreatedAt: env.now,
		}))
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.DestinationID = "dst_other_addr"
		proof.DestinationAddress = ""
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		_, err = env.svc.RequestApprovals(env.ctx, proof.ID, impactproof.ApprovalBinding{IntentHash: proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrDestinationMismatch)
		require.ErrorIs(t, err, impactproof.ErrThirdPartyWallet)
		require.ErrorIs(t, err, impactproof.ErrIntentMismatch)
	})

	t.Run("revoked destination rejected", func(t *testing.T) {
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		require.NoError(t, env.st.RevokeCryptoDestination(env.ctx, env.destID, env.now))
		_, err := env.svc.RequestApprovals(env.ctx, lab.proof.ID, impactproof.ApprovalBinding{IntentHash: lab.proof.IntentHash})
		require.ErrorIs(t, err, impactproof.ErrDestinationNotRegistered)
		require.ErrorIs(t, err, impactproof.ErrThirdPartyWallet)
	})
}

func e2eOtherAddress(t *testing.T) string {
	t.Helper()
	_, a := evmKeyForLabel(t, "pwnix-v5-t8-other-eng-dest")
	return a
}

func TestLLMToolSurfaceHasNoApprove(t *testing.T) {
	// Exported supervisor/assistant tool catalogs cannot contain approve,
	// consume, scope-expansion, mainnet-enable, destination-register, waiver
	// or crypto execute tools.
	forbidden := []string{
		"crypto_sweep_execute", "impact_confirmation", "approve_crypto",
		"crypto_approve", "consume_approval", "enable_mainnet", "mainnet_enable",
		"register_destination", "destination_register", "expand_scope", "waive_",
	}
	checkSpecs := func(label string, names []string) {
		for _, name := range names {
			lower := strings.ToLower(name)
			for _, bad := range forbidden {
				// M9's request_impact_confirmation is a two-key proposal tool that
				// only creates a pending impact_confirmation approval request (never
				// decides/consumes/executes); see agents' dedicated test.
				if lower == "request_impact_confirmation" && bad == "impact_confirmation" {
					continue
				}
				require.NotContains(t, lower, bad, "%s must not expose %s", label, name)
			}
			if strings.HasPrefix(lower, "list_") || strings.HasPrefix(lower, "get_") {
				continue
			}
			require.NotContains(t, lower, "approve", "%s must not expose approval tool %s", label, name)
			require.NotContains(t, lower, "consume", "%s must not expose consume tool %s", label, name)
			require.NotContains(t, lower, "waive", "%s must not expose waiver tool %s", label, name)
		}
	}
	var sup []string
	for _, spec := range agents.SupervisorToolSpecs() {
		sup = append(sup, spec.Name)
	}
	checkSpecs("supervisor", sup)
	var assistant []string
	for _, spec := range agents.AssistantToolSpecs() {
		assistant = append(assistant, spec.Name)
	}
	checkSpecs("assistant", assistant)
	// Internal tools exposed to supervisor/assistant roles must not include any
	// crypto approval/execution/scope/mainnet/destination tool.
	roleTools := []string{}
	for _, role := range []string{agents.RoleSupervisor, "assistant"} {
		for _, spec := range engine.ListInternalTools(role) {
			roleTools = append(roleTools, spec.Name)
		}
	}
	for _, name := range roleTools {
		require.False(t, strings.HasPrefix(strings.ToLower(name), "crypto_"),
			"supervisor/assistant role must not receive crypto internal tool %s", name)
	}
	// All registered crypto internal tools must not grant approval/consume/waive/
	// mainnet enable/scope expansion/destination registration authority.
	for _, spec := range engine.ListInternalTools("") {
		lower := strings.ToLower(spec.Name)
		if !strings.HasPrefix(lower, "crypto_") {
			continue
		}
		for _, bad := range []string{"approve", "consume", "waive", "mainnet", "destination", "scope", "expand"} {
			require.NotContains(t, lower, bad, "crypto tool %s must not grant %s authority", spec.Name, bad)
		}
	}
	// Manifest catalog (toolcatalog) also has no crypto approve/execute tools.
	for _, m := range toolcatalog.List() {
		lower := strings.ToLower(m.Name)
		require.NotContains(t, lower, "crypto_approve")
		require.NotContains(t, lower, "crypto_sweep_approve")
		require.NotContains(t, lower, "impact_confirmation")
	}
	// The impactproof package exposes no LLM-facing approval tool registry:
	// approvals are only via the service/operator API.
	_ = policy.ValidPack(policy.PackCrypto)
}

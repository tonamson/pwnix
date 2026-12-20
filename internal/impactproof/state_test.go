package impactproof_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
)

type evmTestSetup struct {
	env     *testEnv
	state   *fakeEVMState
	adapter *evm.Adapter
	execSrv *httptest.Server
	from    string
	to      string
	ex      *impactproof.Executor
	proof   domain.CryptoProofRun
	snap    impactproof.WalletSnapshot
}

func newEVMNativeSetup(t *testing.T, native string) *evmTestSetup {
	t.Helper()
	env := newTestEnv(t)
	proof := env.seedProof("proof-1", impactproof.ChainEVM, impactproof.NetworkLabLocal)
	_, from := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, to := freshEVMKey(t, "pwnix-v5-t7-evm-dest")
	state := newFakeEVMState()
	state.setNative(from, native)
	execSrv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	adapter, err := evm.New(evm.Config{RPC: execSrv.URL, ChainID: 31337, Now: env.nowFn})
	require.NoError(t, err)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, from, native, nil, nil)
	return &evmTestSetup{env: env, state: state, adapter: adapter, execSrv: execSrv, from: from, to: to, ex: ex, proof: proof, snap: snap}
}

func (s *evmTestSetup) planRequest(proofID string, snapshot impactproof.WalletSnapshot) impactproof.PlanRequest {
	return impactproof.PlanRequest{
		EngagementID: s.env.eng.ID, ProofRunID: proofID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: s.from, To: s.to, Snapshot: snapshot,
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	}
}

func fixedIntent() impactproof.TransferIntent {
	return impactproof.TransferIntent{
		EngagementID: "eng-1", ProofRunID: "proof-1",
		Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		FromAddress: "0xfrom", ToAddress: "0xto",
		Assets: []impactproof.AssetAmount{
			{AssetKind: impactproof.AssetERC20, AssetID: "0x0000000000000000000000000000000000000001", AmountAtomic: "500", Decimals: 6},
			{AssetKind: impactproof.AssetNative, AssetID: "", AmountAtomic: "1000", Decimals: 18},
		},
		NativeReserveAtomic: "0",
		FeePolicy:           impactproof.FeePolicy{MaxTotalFeeAtomic: "100", MaxFeePercent: 10, MaxSatPerVbyte: 50},
		TokenScopeHash:      "sha256:" + strings.Repeat("a", 64),
		CreatedAt:           time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
	}
}

func TestIntentHashAndIdempotencyDeterminism(t *testing.T) {
	intent := fixedIntent()
	hash1, err := impactproof.ComputeIntentHash(intent)
	require.NoError(t, err)
	hash2, err := impactproof.IntentHash(intent)
	require.NoError(t, err)
	require.Equal(t, hash1, hash2)
	require.True(t, strings.HasPrefix(hash1, "sha256:"))
	// Domain separator exact formula: sha256("rt-crypto-intent-v1\n" + canonical_json).
	canonical, err := impactproof.CanonicalIntentJSON(intent)
	require.NoError(t, err)
	sum := sha256.Sum256(append([]byte("rt-crypto-intent-v1\n"), canonical...))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), hash1)

	mutated := intent
	mutated.ToAddress = "0xother"
	hashMut, err := impactproof.IntentHash(mutated)
	require.NoError(t, err)
	require.NotEqual(t, hash1, hashMut)

	bad := intent
	bad.Assets = append([]impactproof.AssetAmount(nil), intent.Assets...)
	bad.Assets[0].AmountAtomic = "-1"
	_, err = impactproof.IntentHash(bad)
	require.Error(t, err)
	bad.Assets[0].AmountAtomic = "0.5"
	_, err = impactproof.IntentHash(bad)
	require.Error(t, err)
	bad = intent
	bad.CreatedAt = time.Date(2026, 12, 21, 10, 0, 0, 0, time.FixedZone("x", 3600))
	_, err = impactproof.IntentHash(bad)
	require.Error(t, err, "non-UTC created_at rejected")
	bad = intent
	bad.FeePolicy.MaxFeePercent = -1
	_, err = impactproof.IntentHash(bad)
	require.Error(t, err)

	// Idempotency key exact formula per asset.
	idemNative := impactproof.IdempotencyKey("proof-1", hash1, "")
	expected := sha256.Sum256([]byte("proof-1\n" + hash1 + "\n"))
	require.Equal(t, "sha256:"+hex.EncodeToString(expected[:]), idemNative)
	idemToken := impactproof.IdempotencyKey("proof-1", hash1, "0x0000000000000000000000000000000000000001")
	require.NotEqual(t, idemNative, idemToken)

	// Plan hash deterministic and order-sensitive.
	planA := impactproof.SweepPlan{
		ID: "plan-a", ProofRunID: "proof-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
		FromAddress: "0xfrom", ToAddress: "0xto", IntentHash: hash1,
		FeePolicy: intent.FeePolicy,
		Items: []impactproof.PlanItem{
			{AssetKind: impactproof.AssetERC20, AssetID: "0x0000000000000000000000000000000000000001", Decimals: 6, AmountAtomic: "500", BalanceBeforeAtomic: "500", Transferable: true},
			{AssetKind: impactproof.AssetNative, AssetID: "", Decimals: 18, AmountAtomic: "1000", BalanceBeforeAtomic: "1100", Transferable: true},
		},
	}
	pHash1, err := impactproof.ComputePlanHash(planA)
	require.NoError(t, err)
	planB := planA
	planB.ID = "plan-b"
	pHash2, err := impactproof.ComputePlanHash(planB)
	require.NoError(t, err)
	require.Equal(t, pHash1, pHash2, "plan id is not part of plan hash")
	reordered := planA
	reordered.Items = []impactproof.PlanItem{planA.Items[1], planA.Items[0]}
	pHash3, err := impactproof.ComputePlanHash(reordered)
	require.NoError(t, err)
	require.NotEqual(t, pHash1, pHash3, "item order is bound into plan hash")
	badPlan := planA
	badPlan.IntentHash = "sha256:bad"
	_, err = impactproof.ComputePlanHash(badPlan)
	require.Error(t, err)

	// Token scope hash deterministic and order-independent for token lists.
	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, "0xfrom", "10",
		[]impactproof.TokenBalance{
			{AssetKind: impactproof.AssetERC20, AssetID: "0xBB", Decimals: 6, BalanceAtomic: "1"},
			{AssetKind: impactproof.AssetERC20, AssetID: "0xaa", Decimals: 6, BalanceAtomic: "1"},
		}, nil)
	scope1, err := impactproof.TokenScopeHash(snap, []string{"0xBB", "0xaa"})
	require.NoError(t, err)
	snap.Tokens = []impactproof.TokenBalance{snap.Tokens[1], snap.Tokens[0]}
	scope2, err := impactproof.TokenScopeHash(snap, []string{"0xaa", "0xBB"})
	require.NoError(t, err)
	require.Equal(t, scope1, scope2)

	// Sorted item order puts tokens first and native last.
	sorted := impactproof.SortPlanItems([]impactproof.PlanItem{planA.Items[1], planA.Items[0]})
	require.Equal(t, impactproof.AssetERC20, sorted[0].AssetKind)
	require.Equal(t, impactproof.AssetNative, sorted[1].AssetKind)
	require.True(t, big.NewInt(1).Sign() > 0)
}

func TestPlanPersistenceTamperFailsClosed(t *testing.T) {
	setup := newEVMNativeSetup(t, "1000000000000000000")
	plan, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
	require.NoError(t, err)
	persisted, err := setup.env.st.GetCryptoSweepPlan(setup.env.ctx, plan.ID)
	require.NoError(t, err)
	persisted.PlanHash = "sha256:" + strings.Repeat("e", 64)
	require.NoError(t, setup.env.st.UpdateCryptoSweepPlan(setup.env.ctx, *persisted))
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, err = setup.ex.Sign(setup.env.ctx, plan.ID, km, false)
	require.ErrorIs(t, err, impactproof.ErrIntentMismatch)
}

func TestIdempotencyDuplicateSignAndReserveConflict(t *testing.T) {
	setup := newEVMNativeSetup(t, "1000000000000000000")
	plan, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
	require.NoError(t, err)
	km1, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed1, err := setup.ex.Sign(setup.env.ctx, plan.ID, km1, false)
	require.NoError(t, err)
	capturesBefore, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
	require.NoError(t, err)
	km2, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed2, err := setup.ex.Sign(setup.env.ctx, plan.ID, km2, false)
	require.NoError(t, err)
	require.Equal(t, signed1.Raw, signed2.Raw)
	require.Equal(t, signed1.Hash, signed2.Hash)
	require.Equal(t, signed1.IntentHash, signed2.IntentHash)
	capturesAfter, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
	require.NoError(t, err)
	require.Len(t, capturesAfter, len(capturesBefore), "idempotent Sign creates no new evidence attempt")
	transfers, err := setup.env.st.ListCryptoTransfersByProofRun(setup.env.ctx, setup.proof.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	expectedIdem := impactproof.IdempotencyKey(plan.ProofRunID, plan.IntentHash, "")
	require.Equal(t, expectedIdem, transfers[0].IdempotencyKey)
	found, err := setup.env.st.GetCryptoTransferByIdempotencyKey(setup.env.ctx, expectedIdem)
	require.NoError(t, err)
	require.Equal(t, transfers[0].ID, found.ID)

	// Same proof/intent/asset in a re-created plan resolves to the existing
	// idempotent transfer instead of reserving a second tx.
	planDup, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
	require.NoError(t, err)
	require.NotEqual(t, plan.ID, planDup.ID)
	require.Equal(t, plan.IntentHash, planDup.IntentHash)
	km3, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signedDup, err := setup.ex.Sign(setup.env.ctx, planDup.ID, km3, false)
	require.NoError(t, err)
	require.Equal(t, signed1.Raw, signedDup.Raw)
	require.Equal(t, signed1.Hash, signedDup.Hash)
	transfersAfter, err := setup.env.st.ListCryptoTransfersByProofRun(setup.env.ctx, setup.proof.ID)
	require.NoError(t, err)
	require.Len(t, transfersAfter, 1)
	capturesAfterDup, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
	require.NoError(t, err)
	require.Len(t, capturesAfterDup, len(capturesBefore))
}

func TestNoKeyMaterialLeakageInEventsAndEvidence(t *testing.T) {
	setup := newEVMNativeSetup(t, "1000000000000000000")
	plan, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
	require.NoError(t, err)
	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	keyHex := hex.EncodeToString(km.Bytes)
	keyRaw := string(km.Bytes)
	signed, err := setup.ex.Sign(setup.env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	require.False(t, bytes.Contains(signed.Raw, []byte(keyRaw)), "signed raw tx must not embed private key bytes")
	_, err = setup.ex.Broadcast(setup.env.ctx, plan.ID, signed)
	require.NoError(t, err)

	events, err := setup.env.st.ListEvents(setup.env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, strings.ToLower(ev.PayloadJSON), strings.ToLower(keyHex))
		require.NotContains(t, ev.PayloadJSON, keyRaw)
	}
	captures, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
	require.NoError(t, err)
	require.NotEmpty(t, captures)
	for _, cap := range captures {
		require.NotContains(t, strings.ToLower(cap.ProvenanceJSON), strings.ToLower(keyHex))
		require.NotContains(t, strings.ToLower(cap.MaskedPreview), strings.ToLower(keyHex))
		require.NotContains(t, cap.SourceRef, keyHex)
	}
	transfers, err := setup.env.st.ListCryptoTransfersByPlan(setup.env.ctx, plan.ID)
	require.NoError(t, err)
	for _, tr := range transfers {
		require.NotContains(t, strings.ToLower(tr.FeeAsset+tr.SkipReason+tr.TxHash+tr.SignedTxSHA256), strings.ToLower(keyHex))
	}
	// Result/error paths must not echo key material.
	badPlanID := "missing-plan"
	km2, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	_, err = setup.ex.Sign(setup.env.ctx, badPlanID, km2, false)
	require.Error(t, err)
	require.NotContains(t, err.Error(), keyHex)
}

func TestPlanStatusAndProofStatusProgression(t *testing.T) {
	setup := newEVMNativeSetup(t, "1000000000000000000")
	plan, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
	require.NoError(t, err)
	persisted, _ := setup.env.st.GetCryptoSweepPlan(setup.env.ctx, plan.ID)
	require.Equal(t, domain.SweepDraft, persisted.Status)
	proof, _ := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
	require.Equal(t, domain.ProofPlanned, proof.Status)
	require.Equal(t, plan.IntentHash, proof.IntentHash)

	km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
	signed, err := setup.ex.Sign(setup.env.ctx, plan.ID, km, false)
	require.NoError(t, err)
	persisted, _ = setup.env.st.GetCryptoSweepPlan(setup.env.ctx, plan.ID)
	require.Equal(t, domain.SweepSigned, persisted.Status)

	out, err := setup.ex.Broadcast(setup.env.ctx, plan.ID, signed)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, out.Status)
	persisted, _ = setup.env.st.GetCryptoSweepPlan(setup.env.ctx, plan.ID)
	require.Equal(t, domain.SweepBroadcast, persisted.Status)
	proof, _ = setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
	require.Equal(t, domain.ProofBroadcast, proof.Status)

	// Tampering the stored transfer amount fails Verify closed with retained
	// failure evidence.
	tr, err := setup.env.st.GetCryptoTransfer(setup.env.ctx, out.TransferID)
	require.NoError(t, err)
	tr.AmountAtomic = "123"
	require.NoError(t, setup.env.st.UpdateCryptoTransfer(setup.env.ctx, *tr))
	res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
	require.NoError(t, err)
	require.False(t, res.Verified)
	require.Equal(t, "failed", res.Status)
	proof, _ = setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
	require.Equal(t, domain.ProofFailed, proof.Status)
}

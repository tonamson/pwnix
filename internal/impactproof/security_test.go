package impactproof_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/notify"
)

func TestNoFakeEvidenceOrTransaction(t *testing.T) {
	t.Run("tampered signed hash fails and writes no tx evidence", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", nil)
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		tr, err := setup.env.st.GetCryptoTransfer(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		tr.SignedTxSHA256 = "sha256:" + strings.Repeat("0", 64)
		require.NoError(t, setup.env.st.UpdateCryptoTransfer(setup.env.ctx, *tr))
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
		proof, err := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.Equal(t, domain.ProofFailed, proof.Status)
		txEvidence, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		require.Empty(t, txEvidence, "hash mismatch must never write verified tx evidence")
		captures, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(captures), 2, "failure evidence must be retained")
	})

	t.Run("receipt mismatch fails closed with retained evidence", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", func(rec map[string]any) {
			rec["blockHash"] = "0x" + strings.Repeat("d", 64)
		})
		_, _, out := runNativeEVMPlanSignBroadcast(t, setup)
		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
		require.Contains(t, res.Reason, "verifier_executor_disagreement")
		proof, err := setup.env.st.GetCryptoProofRun(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.Equal(t, domain.ProofFailed, proof.Status)
		txEvidence, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, out.TransferID)
		require.NoError(t, err)
		require.Empty(t, txEvidence)
		captures, err := setup.env.st.ListEvidenceCaptures(setup.env.ctx, setup.env.eng.ID)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(captures), 2)
	})

	t.Run("no tx hash is persisted without a successful broadcast", func(t *testing.T) {
		setup, _ := newEVMIndependentSetup(t, "1000000000000000000", nil)
		plan, err := setup.ex.Plan(setup.env.ctx, setup.planRequest(setup.proof.ID, setup.snap))
		require.NoError(t, err)
		km, _ := freshEVMKey(t, "pwnix-v5-t7-evm-test-key")
		signed, err := setup.ex.Sign(setup.env.ctx, plan.ID, km, false)
		require.NoError(t, err)
		tr := setup.env.getOnlyTransfer(t, plan)
		require.Equal(t, domain.TransferSigned, tr.Status)
		require.Empty(t, tr.TxHash, "local hash must never be persisted before broadcast")
		require.Equal(t, 0, setup.state.sendRawCallsCount())

		res, err := setup.ex.Verify(setup.env.ctx, setup.proof.ID)
		require.NoError(t, err)
		require.False(t, res.Verified)
		require.Equal(t, "failed", res.Status)
		require.Equal(t, "not_broadcast", res.Reason)
		txEvidence, err := setup.env.st.ListCryptoTxEvidence(setup.env.ctx, tr.ID)
		require.NoError(t, err)
		require.Empty(t, txEvidence)

		// A broadcast response whose hash disagrees with the signed payload must
		// not be stored as a transaction.
		setup.state.mu.Lock()
		setup.state.sendRawResponseOverride = "0x" + strings.Repeat("f", 64)
		setup.state.mu.Unlock()
		_, err = setup.ex.Broadcast(setup.env.ctx, plan.ID, signed)
		require.Error(t, err)
		require.Contains(t, err.Error(), "mismatched tx hash")
		after, err := setup.env.st.GetCryptoTransfer(setup.env.ctx, tr.ID)
		require.NoError(t, err)
		require.NotEqual(t, domain.TransferBroadcast, after.Status)
		require.Empty(t, after.TxHash)
		require.Equal(t, 1, setup.state.sendRawCallsCount())
	})
}

func TestTwoKeyReplayTamperDoubleSpend(t *testing.T) {
	t.Run("tampered approval fails before consume and broadcast", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		binding := impactproof.ApprovalBinding{IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash}
		req := env.requestApprovals(t, live.liveProof, binding)
		impact := env.approve(t, req.ImpactApprovalID)
		tool := env.approve(t, req.ToolApprovalID)
		require.NotEqual(t, impact.ID, tool.ID)

		tampered := impactproof.ApprovalBinding{
			ImpactApprovalID: impact.ID, ImpactHash: impact.InvocationHash,
			ToolApprovalID: tool.ID, ToolHash: "sha256:" + strings.Repeat("f", 64),
			IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash, Mainnet: true,
		}
		_, err := env.svc.FinalizeApproval(env.ctx, live.liveProof.ID, tampered)
		require.ErrorIs(t, err, impactproof.ErrApprovalMismatch)
		require.Equal(t, 0, live.mainState.sendRawCallsCount())
		for _, id := range []string{impact.ID, tool.ID} {
			a, gerr := env.st.GetApproval(env.ctx, id)
			require.NoError(t, gerr)
			require.True(t, a.ConsumedAt.IsZero(), "tampered finalize must not consume approval %s", id)
		}

		// Tampering the stored approval payload is also rejected before consume.
		_, err = env.st.DB().ExecContext(env.ctx, `UPDATE approvals SET proposed_action_json=? WHERE id=?`,
			`{"tampered":true}`, tool.ID)
		require.NoError(t, err)
		good := impactproof.ApprovalBinding{
			ImpactApprovalID: impact.ID, ImpactHash: impact.InvocationHash,
			ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash,
			IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash, Mainnet: true,
		}
		_, err = env.svc.FinalizeApproval(env.ctx, live.liveProof.ID, good)
		require.ErrorIs(t, err, impactproof.ErrApprovalMismatch)
		require.Equal(t, 0, live.mainState.sendRawCallsCount())
		for _, id := range []string{impact.ID, tool.ID} {
			a, gerr := env.st.GetApproval(env.ctx, id)
			require.NoError(t, gerr)
			require.True(t, a.ConsumedAt.IsZero())
		}
	})

	t.Run("consumed two-key approvals cannot replay and changed bytes cannot double spend", func(t *testing.T) {
		env := newApprovalEnv(t)
		live := env.seedLiveProof(t)
		binding := impactproof.ApprovalBinding{IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash}
		req := env.requestApprovals(t, live.liveProof, binding)
		impact := env.approve(t, req.ImpactApprovalID)
		tool := env.approve(t, req.ToolApprovalID)
		finalBinding := impactproof.ApprovalBinding{
			ImpactApprovalID: impact.ID, ImpactHash: impact.InvocationHash,
			ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash,
			IntentHash: live.liveProof.IntentHash, PlanHash: live.liveProof.PlanHash, Mainnet: true,
		}
		approved, err := env.svc.FinalizeApproval(env.ctx, live.liveProof.ID, finalBinding)
		require.NoError(t, err)
		require.Equal(t, domain.ProofApproved, approved.Status)
		require.Equal(t, 0, live.mainState.sendRawCallsCount())
		for _, id := range []string{impact.ID, tool.ID} {
			a, gerr := env.st.GetApproval(env.ctx, id)
			require.NoError(t, gerr)
			require.False(t, a.ConsumedAt.IsZero())
		}

		// Approval replay is rejected without a second consume/broadcast.
		_, err = env.svc.FinalizeApproval(env.ctx, live.liveProof.ID, finalBinding)
		require.Error(t, err)
		for _, a := range []struct {
			id   string
			hash string
		}{{impact.ID, impact.InvocationHash}, {tool.ID, tool.InvocationHash}} {
			_, cerr := env.approvals.Consume(env.ctx, a.id, a.hash, "operator", "replay")
			require.Error(t, cerr, "consumed approval %s must reject replay", a.id)
		}
		require.Equal(t, 0, live.mainState.sendRawCallsCount())

		state, err := env.svc.Execute(env.ctx, live.liveProof.ID, false)
		require.NoError(t, err)
		require.Equal(t, impactproof.TransferBroadcast, state.Status)
		require.NotEmpty(t, state.TxHash)
		require.Equal(t, 1, live.mainState.sendRawCallsCount())

		replay, err := env.svc.Execute(env.ctx, live.liveProof.ID, false)
		require.NoError(t, err)
		require.Equal(t, state.TransferID, replay.TransferID)
		require.Equal(t, state.TxHash, replay.TxHash)
		require.Equal(t, 1, live.mainState.sendRawCallsCount(), "replay execute must not broadcast again")

		tr, err := env.st.GetCryptoTransfer(env.ctx, state.TransferID)
		require.NoError(t, err)
		require.Equal(t, domain.TransferBroadcast, tr.Status)
		raw, err := env.ev.OpenRaw(env.ctx, tr.EvidenceID,
			evidence.Actor{Kind: "operator", ID: "crypto_executor"}, evidence.PurposeVerifier)
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		changedRaw := append([]byte(nil), raw...)
		changedRaw[0] ^= 0xff
		changed := impactproof.SignedTransaction{
			Raw: changedRaw, Hash: tr.TxHash, NonceOrBlockhash: tr.NonceOrBlockhash,
			FeeAtomic: tr.FeeAmountAtomic, IntentHash: live.liveProof.IntentHash,
		}
		_, err = env.svc.Executor.Broadcast(env.ctx, live.livePlan.ID, changed)
		require.ErrorIs(t, err, impactproof.ErrTxConflict)
		require.Equal(t, 1, live.mainState.sendRawCallsCount(), "double-spend attempt must not broadcast")
		persisted, err := env.st.GetCryptoTransfer(env.ctx, state.TransferID)
		require.NoError(t, err)
		require.Equal(t, domain.TransferBroadcast, persisted.Status)
		require.Equal(t, state.TxHash, persisted.TxHash)
	})
}

func TestTelegramNoRawTargetEvidence(t *testing.T) {
	env := newApprovalEnv(t)
	ctx := context.Background()
	rawKey := "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	rawSeed := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	rawFlag := "flag{v5_t14_telegram_raw_target_sentinel}"
	rawWallet := "0x4c0883a69102937d6231471b5dbb6204fe512961"

	capture := func(kind domain.EvidenceKind, format, raw, sourceRef string) domain.EvidenceCapture {
		t.Helper()
		cap, err := env.ev.Capture(ctx, evidence.CaptureRequest{
			EngagementID: env.eng.ID, RunID: "run-telegram-1",
			Class: domain.SecretClassTargetEvidence, Kind: kind, Format: format,
			Chain: string(domain.ChainEVM), Address: rawWallet,
			Source: "partner:honeypot", SourceRef: sourceRef,
			Data: []byte(raw), ProvenanceJSON: json.RawMessage(`{"partner":"honeypot"}`),
			RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
			CapturedBy:             "operator",
		})
		require.NoError(t, err)
		return cap
	}
	keyCap := capture(domain.EvidenceKindPrivateKey, string(domain.KeyFormatEVMPrivateKey), rawKey, "partner:honeypot/key-1")
	seedCap := capture(domain.EvidenceKindMnemonic, string(domain.KeyFormatBIP39Mnemonic), rawSeed, "partner:honeypot/seed-1")
	flagCap := capture(domain.EvidenceKindFlag, string(domain.KeyFormatCTFFlag), rawFlag, "partner:honeypot/flag-1")

	proof := domain.CryptoProofRun{
		ID: "proof-telegram-raw", EngagementID: env.eng.ID, Kind: domain.ProofLabSweep,
		Status: domain.ProofRequested, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		SourceKind: domain.SourcePartnerFlag, SourceRef: "partner:honeypot/flag-1",
		CreatedBy: "operator", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCryptoProofRun(ctx, proof))

	var mu sync.Mutex
	var sentTexts []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ChatID == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		sentTexts = append(sentTexts, body.Text)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	t.Cleanup(ts.Close)
	sender := notify.NewTelegramSender("123456:V5T14TELEGRAMTOKEN", "chat-v5-t14", ts.Client())
	sender.BaseURL = ts.URL
	notifySvc := &campaign.NotifyService{
		Store: env.st, Redactor: env.redactor, Sender: sender, Now: env.nowFn,
	}
	sink := &campaign.CryptoTriggerSink{Notifier: notifySvc, Registry: env.ev.Registry}
	milestones := &impactproof.MilestoneSink{Sink: sink, Store: env.st, Now: env.nowFn}

	ev := impactproof.TriggerEvent{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Phase: "lab",
		Milestone:  impactproof.MilestoneWalletKeyFound,
		CaptureIDs: []string{keyCap.ID, seedCap.ID, flagCap.ID},
		Hashes:     []string{"sha256:" + strings.Repeat("a", 64)},
		Chain:      "evm", Network: "lab_local",
		MaskedSummary: "key=" + rawKey + " seed=" + rawSeed + " flag=" + rawFlag +
			" wallet=" + rawWallet + " preview=0x4c08…2318",
	}
	require.NoError(t, milestones.Emit(ctx, ev))

	mu.Lock()
	texts := append([]string(nil), sentTexts...)
	mu.Unlock()
	require.Len(t, texts, 1)
	message := texts[0]
	require.Contains(t, message, "kind: chain_milestone")
	require.Contains(t, message, "milestone: wallet_key_found")
	require.NotContains(t, message, rawKey)
	require.NotContains(t, message, rawSeed)
	require.NotContains(t, message, rawFlag)
	require.NotContains(t, message, rawWallet)
	require.NotContains(t, message, "4c0883a69102937d")
	require.NotContains(t, message, "abandon abandon")

	triggers, err := env.st.ListCampaignTriggersByEngagement(ctx, env.eng.ID)
	require.NoError(t, err)
	require.Len(t, triggers, 1)
	require.NotContains(t, triggers[0].PayloadRedactedJSON, rawKey)
	require.NotContains(t, triggers[0].PayloadRedactedJSON, rawSeed)
	require.NotContains(t, triggers[0].PayloadRedactedJSON, rawFlag)
	require.NotContains(t, triggers[0].PayloadRedactedJSON, rawWallet)
	require.NotContains(t, triggers[0].NotifyError, rawKey)
	require.NotContains(t, triggers[0].NotifyError, rawSeed)
	require.NotContains(t, triggers[0].NotifyError, rawFlag)
	require.Contains(t, triggers[0].PayloadRedactedJSON, keyCap.ID)
	require.Contains(t, triggers[0].PayloadRedactedJSON, "wallet_key_found")

	events, err := env.st.ListEvents(ctx, nil, 0, 500)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, e := range events {
		require.NotContains(t, e.PayloadJSON, rawKey)
		require.NotContains(t, e.PayloadJSON, rawSeed)
		require.NotContains(t, e.PayloadJSON, rawFlag)
		require.NotContains(t, e.PayloadJSON, rawWallet)
	}
}

func TestUnsupportedChainSkipHonesty(t *testing.T) {
	ctx := context.Background()
	env := newApprovalEnv(t)
	proof := domain.CryptoProofRun{
		ID: "proof-unsupported-sol", EngagementID: env.eng.ID, Kind: domain.ProofLabSweep,
		Status: domain.ProofRequested, Chain: domain.ChainSolana, Network: domain.NetworkLabLocal,
		SourceKind: domain.SourceLab, SourceRef: "lab-sol", CreatedBy: "operator",
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCryptoProofRun(ctx, proof))
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{})

	_, err := ex.Plan(ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID,
		Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal,
		From: "unsupported-from", To: "unsupported-to",
		FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10},
	})
	require.ErrorIs(t, err, impactproof.ErrChainUnsupported)

	plans, err := env.st.ListCryptoSweepPlansByProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.Empty(t, plans, "unsupported chain must not create a fake plan")
	transfers, err := env.st.ListCryptoTransfersByProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.Empty(t, transfers, "unsupported chain must not create a fake transfer")
	loaded, err := env.st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofRequested, loaded.Status)
	require.NotEqual(t, domain.ProofVerified, loaded.Status)
	require.NotContains(t, loaded.ResultJSON, "tx_hash")

	// Capability and skip-reason records are truthful and fixed-vocabulary.
	cap := domain.CryptoCapability{
		ID: "cap-v5-t14-sol", EngagementID: env.eng.ID, Chain: domain.ChainSolana,
		Network: domain.NetworkLabLocal, Capability: "chain", Status: domain.CapabilityUnavailable,
		Reason: "capability_unavailable:chain_unsupported", DetailJSON: "{}", CheckedAt: env.now,
	}
	require.NoError(t, cap.Validate())
	require.NoError(t, env.st.UpsertCryptoCapability(ctx, cap))
	caps, err := env.st.ListCryptoCapabilities(ctx, env.eng.ID, "solana", "lab_local")
	require.NoError(t, err)
	require.Len(t, caps, 1)
	require.Equal(t, domain.CapabilityUnavailable, caps[0].Status)
	require.Equal(t, "capability_unavailable:chain_unsupported", caps[0].Reason)

	enum, detail, ok := impactproof.NormalizeSkipReason("capability_unavailable:chain_unsupported")
	require.True(t, ok)
	require.Equal(t, string(domain.SkipCapabilityUnavailable), enum)
	require.Equal(t, "capability_unavailable:chain_unsupported", detail)
	_, detail, ok = impactproof.NormalizeSkipReason("skipped:chain_unsupported")
	require.True(t, ok)
	require.Equal(t, "skipped:chain_unsupported", detail)
	_, _, ok = impactproof.NormalizeSkipReason("fake success with raw key 0x4c0883a69102937d6231471b5dbb6204fe512961")
	require.False(t, ok, "free-form fake success text must be rejected")
}

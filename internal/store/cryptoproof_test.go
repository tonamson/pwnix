package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestCryptoStoreUniquenessAndIdempotency(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	eng := seedEngagement(t, st)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	hashA := "sha256:" + strings.Repeat("a", 64)
	hashB := "sha256:" + strings.Repeat("b", 64)
	hashC := "sha256:" + strings.Repeat("c", 64)
	hashD := "sha256:" + strings.Repeat("d", 64)

	cap := domain.EvidenceCapture{
		ID: "cap-1", EngagementID: eng.ID,
		Class: domain.SecretClassTargetEvidence, OriginClass: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "config", ArtifactID: "art-1",
		PlaintextSHA256: hashA, CiphertextSHA256: hashB,
		SizeBytes: 1, MaskedPreview: "0x…", RawReadable: true, CapturedAt: now,
	}
	require.NoError(t, st.CreateEvidenceCapture(ctx, cap))
	err := st.CreateEvidenceCapture(ctx, cap)
	require.ErrorIs(t, err, ErrConflict)

	// Omitted/generic_secret formats on key material fail closed in the store
	// (no silent generic_secret default).
	noFormatKey := domain.EvidenceCapture{
		ID: "cap-no-format", EngagementID: eng.ID,
		Class: domain.SecretClassTargetEvidence, OriginClass: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Source: "config",
		PlaintextSHA256: hashA, CiphertextSHA256: hashB,
		SizeBytes: 1, RawReadable: true, CapturedAt: now,
	}
	require.Error(t, st.CreateEvidenceCapture(ctx, noFormatKey), "omitted key format must be rejected")
	noFormatKey.ID = "cap-generic-key"
	noFormatKey.Format = string(domain.KeyFormatGenericSecret)
	require.Error(t, st.CreateEvidenceCapture(ctx, noFormatKey), "key material must not accept generic_secret")

	// Config: 32-byte salt CHECK and upsert semantics.
	cfg := domain.CryptoProofConfig{
		EngagementID: eng.ID, FingerprintSalt: []byte(strings.Repeat("s", 32)),
		DefaultNetwork: domain.NetworkLabLocal, MainnetEnabled: false,
		TokenAllowlistJSON: "[]", CapsJSON: "{}", UpdatedBy: "operator", UpdatedAt: now,
	}
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, cfg))
	gotCfg, err := st.GetCryptoProofConfig(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, cfg.FingerprintSalt, gotCfg.FingerprintSalt)
	require.Equal(t, domain.NetworkLabLocal, gotCfg.DefaultNetwork)
	require.False(t, gotCfg.MainnetEnabled)
	cfg.FingerprintSalt = []byte(strings.Repeat("s", 31))
	require.Error(t, st.UpsertCryptoProofConfig(ctx, cfg))
	cfg.FingerprintSalt = []byte(strings.Repeat("t", 32))
	cfg.CapsJSON = `{"max_transfers":10}`
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, cfg))
	gotCfg, err = st.GetCryptoProofConfig(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, []byte(strings.Repeat("t", 32)), gotCfg.FingerprintSalt)
	require.Equal(t, `{"max_transfers":10}`, gotCfg.CapsJSON)
	_, err = st.GetCryptoProofConfig(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// RPC endpoints: unique (engagement,chain,network,kind) and CRUD.
	ep := domain.CryptoRPCEndpoint{
		ID: "rpc-1", EngagementID: eng.ID, Chain: domain.ChainEVM,
		Network: domain.NetworkLabLocal, Kind: domain.RPCEndpointExecution,
		URLRef: "vault://rpc/lab", Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCryptoRPCEndpoint(ctx, ep))
	err = st.CreateCryptoRPCEndpoint(ctx, ep)
	require.ErrorIs(t, err, ErrConflict)
	dup := ep
	dup.ID = "rpc-dup"
	require.ErrorIs(t, st.CreateCryptoRPCEndpoint(ctx, dup), ErrConflict)
	eps, err := st.ListCryptoRPCEndpoints(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, eps, 1)
	ep.URLRef = "vault://rpc/lab-updated"
	require.NoError(t, st.UpdateCryptoRPCEndpoint(ctx, ep))
	gotEP, err := st.GetCryptoRPCEndpoint(ctx, ep.ID)
	require.NoError(t, err)
	require.Equal(t, "vault://rpc/lab-updated", gotEP.URLRef)
	require.NoError(t, st.DeleteCryptoRPCEndpoint(ctx, ep.ID))
	_, err = st.GetCryptoRPCEndpoint(ctx, ep.ID)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteCryptoRPCEndpoint(ctx, ep.ID), ErrNotFound)

	// Destinations: unique active (engagement,chain,address), revoke frees slot.
	dest := domain.CryptoDestination{
		ID: "dst-1", EngagementID: eng.ID, Chain: domain.ChainEVM,
		Address: "0xdestination", Label: "custody", RegisteredBy: "operator", CreatedAt: now,
	}
	require.NoError(t, st.CreateCryptoDestination(ctx, dest))
	destDup := dest
	destDup.ID = "dst-dup"
	require.ErrorIs(t, st.CreateCryptoDestination(ctx, destDup), ErrConflict)
	require.NoError(t, st.RevokeCryptoDestination(ctx, dest.ID, now.Add(time.Minute)))
	require.ErrorIs(t, st.RevokeCryptoDestination(ctx, dest.ID, now.Add(time.Minute)), ErrConflict)
	require.ErrorIs(t, st.RevokeCryptoDestination(ctx, "missing", now), ErrNotFound)
	dest2 := dest
	dest2.ID = "dst-2"
	require.NoError(t, st.CreateCryptoDestination(ctx, dest2))
	dests, err := st.ListCryptoDestinations(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, dests, 2)

	// Proof runs CRUD and defaults.
	run := domain.CryptoProofRun{
		ID: "proof-1", EngagementID: eng.ID, Kind: domain.ProofKeyDiscovery,
		Status: domain.ProofRequested, Chain: domain.ChainEVM,
		Network: domain.NetworkLabLocal, SourceKind: domain.SourceAppArtifact,
		SourceRef: "art-1", CreatedBy: "operator", CreatedAt: now,
	}
	require.NoError(t, st.CreateCryptoProofRun(ctx, run))
	require.ErrorIs(t, st.CreateCryptoProofRun(ctx, run), ErrConflict)
	gotRun, err := st.GetCryptoProofRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofRequested, gotRun.Status)
	require.Equal(t, "{}", gotRun.CapabilityJSON)
	require.Equal(t, "[]", gotRun.EvidenceRefsJSON)
	gotRun.Status = domain.ProofPlanned
	gotRun.IntentHash = hashC
	gotRun.PlanHash = hashD
	require.NoError(t, st.UpdateCryptoProofRun(ctx, *gotRun))
	gotRun2, err := st.GetCryptoProofRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofPlanned, gotRun2.Status)
	runs, err := st.ListCryptoProofRuns(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	missingRun := gotRun
	missingRun.ID = "missing"
	require.ErrorIs(t, st.UpdateCryptoProofRun(ctx, *missingRun), ErrNotFound)
	mainnetRun := run
	mainnetRun.ID = "proof-mainnet"
	mainnetRun.Network = domain.NetworkMainnet
	mainnetRun.Status = domain.ProofApproved
	require.Error(t, st.CreateCryptoProofRun(ctx, mainnetRun), "mainnet approved requires destination, lab proof and approvals")

	// Wallet findings upsert by (engagement,key_fingerprint,source_ref).
	finding := domain.CryptoWalletFinding{
		ID: "find-1", EngagementID: eng.ID, ProofRunID: run.ID,
		EvidenceID: cap.ID, SourceKind: domain.SourceConfig, SourceRef: "config",
		ArtifactID: "art-1", Path: "config/app.json", Line: 3,
		Format: domain.KeyFormatEVMPrivateKey, Chain: domain.ChainEVM,
		Address: "0xabc", KeyFingerprint: strings.Repeat("a", 32),
		RawSHA256: hashA, MaskedPreview: "0x…", Confidence: 0.9,
		Validated: true, ProvenanceJSON: `{"source":"config"}`, CreatedAt: now,
	}
	require.NoError(t, st.UpsertCryptoWalletFinding(ctx, finding))
	updatedFinding := finding
	updatedFinding.ID = "find-2"
	updatedFinding.MaskedPreview = "0xupdated…"
	updatedFinding.Confidence = 0.95
	require.NoError(t, st.UpsertCryptoWalletFinding(ctx, updatedFinding))
	findings, err := st.ListCryptoWalletFindings(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	require.Equal(t, finding.ID, findings[0].ID, "upsert preserves canonical finding id")
	require.Equal(t, "0xupdated…", findings[0].MaskedPreview)
	require.Equal(t, cap.ID, findings[0].EvidenceID)
	gotFinding, err := st.GetCryptoWalletFinding(ctx, finding.ID)
	require.NoError(t, err)
	require.Equal(t, "0xupdated…", gotFinding.MaskedPreview)
	_, err = st.GetCryptoWalletFinding(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Sweep plan uniqueness and update; items unique per plan/asset.
	plan := domain.CryptoSweepPlan{
		ID: "plan-1", ProofRunID: "proof-1", EngagementID: eng.ID,
		Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		FromAddress: "0xfrom", DestinationAddress: "0xto",
		Status: domain.SweepDraft, IntentHash: hashC, PlanHash: hashD,
	}
	require.NoError(t, st.CreateCryptoSweepPlan(ctx, plan))
	require.ErrorIs(t, st.CreateCryptoSweepPlan(ctx, plan), ErrConflict)
	gotPlan, err := st.GetCryptoSweepPlan(ctx, plan.ID)
	require.NoError(t, err)
	require.Equal(t, "{}", gotPlan.TokenScopeJSON)
	require.Equal(t, "[]", gotPlan.DiscoveredTokensJSON)
	gotPlan.Status = domain.SweepPreviewed
	require.NoError(t, st.UpdateCryptoSweepPlan(ctx, *gotPlan))
	gotPlan2, err := st.GetCryptoSweepPlan(ctx, plan.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SweepPreviewed, gotPlan2.Status)
	missingPlan := gotPlan
	missingPlan.ID = "missing"
	require.ErrorIs(t, st.UpdateCryptoSweepPlan(ctx, *missingPlan), ErrNotFound)

	item := domain.CryptoSweepPlanItem{
		ID: "item-1", PlanID: plan.ID, AssetKind: domain.AssetNative,
		Symbol: "ETH", Decimals: 18, AmountAtomic: "1000",
		BalanceBeforeAtomic: "1000", Transferable: true,
	}
	require.NoError(t, st.AddCryptoSweepPlanItem(ctx, item))
	dupItem := item
	dupItem.ID = "item-2"
	require.ErrorIs(t, st.AddCryptoSweepPlanItem(ctx, dupItem), ErrConflict)
	items, err := st.ListCryptoSweepPlanItems(ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, items, 1)

	// Transfers: duplicate idempotency/nonce/tx-hash conflicts, atomic reserve.
	tr := domain.CryptoAssetTransfer{
		ID: "tx-1", PlanID: plan.ID, Chain: domain.ChainEVM,
		Network: domain.NetworkLabLocal, FromAddress: "0xfrom", ToAddress: "0xto",
		AssetKind: domain.AssetNative, AmountAtomic: "1000",
		IdempotencyKey: "idem-1", Status: domain.TransferPlanned,
	}
	require.NoError(t, st.ReserveCryptoTransfer(ctx, tr))
	err = st.ReserveCryptoTransfer(ctx, tr)
	require.ErrorIs(t, err, ErrConflict)
	dupIdem := tr
	dupIdem.ID = "tx-dup-idem"
	require.ErrorIs(t, st.ReserveCryptoTransfer(ctx, dupIdem), ErrConflict)
	gotTR, err := st.GetCryptoTransfer(ctx, tr.ID)
	require.NoError(t, err)
	require.Equal(t, eng.ID, gotTR.EngagementID, "engagement derived from plan")
	require.Equal(t, "proof-1", gotTR.ProofRunID, "proof run derived from plan")
	require.Equal(t, 1, gotTR.Attempt)
	require.Equal(t, "0", gotTR.FeeAmountAtomic)
	require.Equal(t, "[]", gotTR.AssetIDsJSON)
	trs, err := st.ListCryptoTransfersByPlan(ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, trs, 1)

	trSigned := tr
	trSigned.ID = "tx-signed-1"
	trSigned.IdempotencyKey = "idem-signed-1"
	trSigned.Status = domain.TransferSigned
	trSigned.NonceOrBlockhash = "7"
	trSigned.TxHash = "0xsigned1"
	trSigned.SignedTxSHA256 = hashA
	require.NoError(t, st.ReserveCryptoTransfer(ctx, trSigned))
	nonceConflict := trSigned
	nonceConflict.ID = "tx-signed-2"
	nonceConflict.IdempotencyKey = "idem-signed-2"
	nonceConflict.TxHash = "0xsigned2"
	require.ErrorIs(t, st.ReserveCryptoTransfer(ctx, nonceConflict), ErrConflict, "active nonce uniqueness")
	txConflict := trSigned
	txConflict.ID = "tx-signed-3"
	txConflict.IdempotencyKey = "idem-signed-3"
	txConflict.NonceOrBlockhash = "9"
	require.ErrorIs(t, st.ReserveCryptoTransfer(ctx, txConflict), ErrConflict, "tx hash uniqueness")

	mismatch := tr
	mismatch.ID = "tx-mismatch"
	mismatch.IdempotencyKey = "idem-mismatch"
	mismatch.ToAddress = "0xother"
	require.ErrorIs(t, st.ReserveCryptoTransfer(ctx, mismatch), ErrConflict)
	missingParent := tr
	missingParent.ID = "tx-missing-plan"
	missingParent.PlanID = "missing"
	missingParent.IdempotencyKey = "idem-missing"
	require.ErrorIs(t, st.ReserveCryptoTransfer(ctx, missingParent), ErrNotFound)

	gotTR.Status = domain.TransferBroadcast
	gotTR.TxHash = "0xbroadcast"
	gotTR.BlockNumber = 12
	gotTR.Confirmations = 1
	require.NoError(t, st.UpdateCryptoTransfer(ctx, *gotTR))
	gotTR2, err := st.GetCryptoTransfer(ctx, gotTR.ID)
	require.NoError(t, err)
	require.Equal(t, domain.TransferBroadcast, gotTR2.Status)
	require.Equal(t, "0xbroadcast", gotTR2.TxHash)
	missingTR := gotTR
	missingTR.ID = "missing"
	require.ErrorIs(t, st.UpdateCryptoTransfer(ctx, *missingTR), ErrNotFound)

	// Tx evidence unique (chain,network,tx_hash) and list by transfer.
	txe := domain.CryptoTxEvidence{
		ID: "txe-1", TransferID: tr.ID, ProofRunID: run.ID,
		Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		TxHash: "0xbroadcast", BlockNumber: 12, BlockHash: "0xblock",
		Confirmations: 1, ReceiptJSON: `{"status":"0x1"}`,
		BeforeBalancesJSON: "[]", AfterBalancesJSON: "[]",
		RawResponseSHA256: hashB, VerificationMode: domain.VerifySharedNode,
		VerifierActor: "verifier", VerifiedAt: now, CreatedAt: now,
	}
	require.NoError(t, st.CreateCryptoTxEvidence(ctx, txe))
	dupTx := txe
	dupTx.ID = "txe-2"
	require.ErrorIs(t, st.CreateCryptoTxEvidence(ctx, dupTx), ErrConflict)
	gotTx, err := st.GetCryptoTxEvidence(ctx, txe.ID)
	require.NoError(t, err)
	require.Equal(t, domain.VerifySharedNode, gotTx.VerificationMode)
	require.Equal(t, 1, len([]domain.CryptoTxEvidence{*gotTx}))
	txList, err := st.ListCryptoTxEvidence(ctx, tr.ID)
	require.NoError(t, err)
	require.Len(t, txList, 1)
	_, err = st.GetCryptoTxEvidence(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Capability upsert/list.
	capab := domain.CryptoCapability{
		ID: "ccap-1", EngagementID: eng.ID, Chain: domain.ChainEVM,
		Network: domain.NetworkLabLocal, Capability: "rpc",
		Status: domain.CapabilityAvailable, Reason: "ok", DetailJSON: "{}", CheckedAt: now,
	}
	require.NoError(t, st.UpsertCryptoCapability(ctx, capab))
	capab2 := capab
	capab2.ID = "ccap-2"
	capab2.Status = domain.CapabilityUnavailable
	capab2.Reason = "rpc_not_configured"
	require.NoError(t, st.UpsertCryptoCapability(ctx, capab2))
	caps, err := st.ListCryptoCapabilities(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, caps, 1)
	require.Equal(t, domain.CapabilityUnavailable, caps[0].Status)
	require.Equal(t, "rpc_not_configured", caps[0].Reason)
	require.Equal(t, "ccap-1", caps[0].ID)
	capSol := domain.CryptoCapability{
		ID: "ccap-sol", EngagementID: eng.ID, Chain: domain.ChainSolana,
		Network: domain.NetworkLabLocal, Capability: "signer",
		Status: domain.CapabilitySkipped, Reason: "capability_unavailable", CheckedAt: now,
	}
	require.NoError(t, st.UpsertCryptoCapability(ctx, capSol))
	filtered, err := st.ListCryptoCapabilities(ctx, eng.ID, "solana", "lab_local")
	require.NoError(t, err)
	require.Len(t, filtered, 1)
	require.Equal(t, "signer", filtered[0].Capability)
}

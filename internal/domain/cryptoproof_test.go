package domain

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCryptoProofDomainAndMainnetDefaults(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	r := CryptoProofRun{
		ID: "proof-1", EngagementID: "eng-1", Kind: ProofKeyDiscovery,
		Status: ProofRequested, Chain: ChainEVM, Network: NetworkLabLocal,
		SourceKind: SourceAppArtifact, SourceRef: "art-1",
		CreatedBy: "operator", CreatedAt: now,
	}
	require.NoError(t, r.Validate())

	r.Network = NetworkMainnet
	r.Status = ProofApproved
	err := r.Validate()
	require.Error(t, err, "live mainnet requires destination, lab proof and approvals")
	require.Contains(t, err.Error(), "live mainnet requires destination, lab proof and approvals")

	// Populate every mainnet gate: destination, lab proof, approvals, hashes
	// and (for verified) independent verifier mode.
	r.DestinationID = "dst-1"
	r.DestinationAddress = "0xdestination"
	r.LabProofRunID = "proof-lab-1"
	r.ApprovedBy = "operator-a"
	r.IntentHash = "sha256:" + strings.Repeat("c", 64)
	r.PlanHash = "sha256:" + strings.Repeat("d", 64)
	require.NoError(t, r.Validate())

	r.Status = ProofVerified
	require.Error(t, r.Validate(), "live mainnet verified requires independent_rpc verifier")
	r.VerifierStatus = string(VerifyIndependentRPC)
	require.NoError(t, r.Validate())

	tr := CryptoAssetTransfer{
		ID: "tx-1", PlanID: "plan-1", Chain: ChainEVM, Network: NetworkLabLocal,
		FromAddress: "0xfrom", ToAddress: "0xto", AssetKind: AssetNative,
		AmountAtomic: "1000", IdempotencyKey: "idem-1", Status: TransferPlanned,
	}
	require.NoError(t, tr.Validate())
	tr.AmountAtomic = "-1"
	require.Error(t, tr.Validate())
	tr.AmountAtomic = "1.5"
	require.Error(t, tr.Validate())
	tr.AmountAtomic = strings.Repeat("9", 78)
	require.Error(t, tr.Validate(), "atomic overflow beyond uint256 is rejected")
	tr.AmountAtomic = "1000"
	tr.FeeAmountAtomic = "-5"
	require.Error(t, tr.Validate())
	tr.FeeAmountAtomic = strings.Repeat("9", 78)
	require.Error(t, tr.Validate(), "fee overflow beyond uint256 is rejected")
	tr.FeeAmountAtomic = "12"
	tr.Chain = Chain("cosmos")
	require.Error(t, tr.Validate())
	tr.Chain = ChainEVM
	tr.Status = TransferConfirmed
	tr.TxHash = "0xabc"
	tr.BlockNumber = 10
	tr.Confirmations = 2
	require.NoError(t, tr.Validate())
}

func TestCryptoProofEnumsAndStructValidation(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, c := range []Chain{ChainEVM, ChainSolana, ChainBitcoin} {
		require.True(t, c.Valid())
	}
	require.False(t, Chain("cosmos").Valid())
	for _, n := range []Network{NetworkLabLocal, NetworkTestnet, NetworkMainnet} {
		require.True(t, n.Valid())
	}
	require.False(t, Network("devnet").Valid())
	for _, a := range []CryptoAssetKind{AssetNative, AssetERC20, AssetSPL, AssetBTCUTXO} {
		require.True(t, a.Valid())
	}
	require.False(t, CryptoAssetKind("erc721").Valid())
	for _, s := range []CryptoProofStatus{
		ProofRequested, ProofDiscovering, ProofPlanned, ProofPreviewed,
		ProofApprovalPending, ProofApproved, ProofExecuting, ProofBroadcast,
		ProofVerified, ProofFailed, ProofBlocked, ProofSkipped, ProofWaived,
	} {
		require.True(t, s.Valid())
	}
	require.False(t, CryptoProofStatus("bogus").Valid())
	for _, k := range []ProofKind{ProofKeyDiscovery, ProofWalletInspection, ProofLabSweep, ProofLiveSweep} {
		require.True(t, k.Valid())
	}
	for _, f := range []KeyFormat{
		KeyFormatEVMPrivateKey, KeyFormatEVMKeystore, KeyFormatBIP39Mnemonic,
		KeyFormatBIP32XPRV, KeyFormatBitcoinWIF, KeyFormatSolanaKeypair,
		KeyFormatBitcoinWalletDat, KeyFormatCTFFlag, KeyFormatProductFlag,
		KeyFormatGenericSecret,
	} {
		require.True(t, f.Valid())
	}
	require.False(t, KeyFormat("bogus").Valid())
	for _, s := range []KeySourceKind{
		SourceAppArtifact, SourceSourceArchive, SourceLog, SourceConfig,
		SourceDBDump, SourceEnv, SourceMemory, SourcePartnerFlag, SourceLab,
	} {
		require.True(t, s.Valid())
	}
	for _, s := range []SweepPlanStatus{
		SweepDraft, SweepPreviewed, SweepApproved, SweepSigned, SweepBroadcast,
		SweepConfirmed, SweepPartial, SweepFailed, SweepSkipped,
	} {
		require.True(t, s.Valid())
	}
	for _, s := range []AssetTransferStatus{
		TransferPlanned, TransferSigned, TransferBroadcast, TransferConfirmed,
		TransferFailed, TransferSkipped, TransferReverted,
	} {
		require.True(t, s.Valid())
	}
	for _, m := range []TxVerificationMode{VerifyIndependentRPC, VerifySharedNode, VerifyDecodeOnly} {
		require.True(t, m.Valid())
	}
	require.False(t, TxVerificationMode("bogus").Valid())

	cfg := CryptoProofConfig{
		EngagementID: "eng-1", FingerprintSalt: make([]byte, 32),
		DefaultNetwork: NetworkLabLocal, TokenAllowlistJSON: "[]",
		CapsJSON: "{}", UpdatedBy: "operator", UpdatedAt: now,
	}
	require.NoError(t, cfg.Validate())
	cfg.FingerprintSalt = make([]byte, 31)
	require.Error(t, cfg.Validate())
	cfg.FingerprintSalt = make([]byte, 32)
	cfg.TokenAllowlistJSON = "{}"
	require.Error(t, cfg.Validate())
	cfg.TokenAllowlistJSON = "[]"
	cfg.DefaultNetwork = "devnet"
	require.Error(t, cfg.Validate())

	ep := CryptoRPCEndpoint{
		ID: "rpc-1", EngagementID: "eng-1", Chain: ChainEVM,
		Network: NetworkLabLocal, Kind: RPCEndpointExecution,
		URLRef: "vault://rpc/lab-evm", Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, ep.Validate())
	ep.Kind = "other"
	require.Error(t, ep.Validate())
	ep.Kind = RPCEndpointVerifier
	ep.URLRef = ""
	require.Error(t, ep.Validate())

	dest := CryptoDestination{
		ID: "dst-1", EngagementID: "eng-1", Chain: ChainSolana,
		Address: "SoLWaLLeT111", Label: "custody", RegisteredBy: "op-1", CreatedAt: now,
	}
	require.NoError(t, dest.Validate())
	dest.Address = ""
	require.Error(t, dest.Validate())

	finding := CryptoWalletFinding{
		ID: "find-1", EngagementID: "eng-1", SourceKind: SourceConfig,
		SourceRef: "config.json", Format: KeyFormatEVMPrivateKey,
		Chain: ChainEVM, Address: "0xabc",
		KeyFingerprint: strings.Repeat("a", 32),
		RawSHA256:      "sha256:" + strings.Repeat("b", 64),
		MaskedPreview:  "0x4c08…2318", Confidence: 0.9, Validated: true,
		CreatedAt: now,
	}
	require.NoError(t, finding.Validate())
	finding.Confidence = 1.5
	require.Error(t, finding.Validate())
	finding.Confidence = 0.9
	finding.RawSHA256 = "bogus"
	require.Error(t, finding.Validate())
	finding.RawSHA256 = "sha256:" + strings.Repeat("b", 64)
	finding.KeyFingerprint = "not-hex"
	require.Error(t, finding.Validate())

	plan := CryptoSweepPlan{
		ID: "plan-1", ProofRunID: "proof-1", EngagementID: "eng-1",
		Chain: ChainEVM, Network: NetworkLabLocal,
		FromAddress: "0xfrom", DestinationAddress: "0xto",
		IntentHash: "sha256:" + strings.Repeat("c", 64),
		PlanHash:   "sha256:" + strings.Repeat("d", 64),
		Status:     SweepDraft, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, plan.Validate())
	plan.IntentHash = "sha256:bad"
	require.Error(t, plan.Validate())
	plan.IntentHash = "sha256:" + strings.Repeat("c", 64)
	plan.Status = "bogus"
	require.Error(t, plan.Validate())

	item := CryptoSweepPlanItem{
		ID: "item-1", PlanID: "plan-1", AssetKind: AssetERC20,
		AssetID: "0xtoken", Symbol: "TST", Decimals: 6,
		AmountAtomic: "1000", BalanceBeforeAtomic: "1000",
		Transferable: true, CreatedAt: now,
	}
	require.NoError(t, item.Validate())
	item.AmountAtomic = "-1"
	require.Error(t, item.Validate())
	item.AmountAtomic = "1000"
	item.Decimals = 37
	require.Error(t, item.Validate())

	txe := CryptoTxEvidence{
		ID: "txe-1", TransferID: "tx-1", Chain: ChainEVM, Network: NetworkLabLocal,
		TxHash: "0xabc", BlockNumber: 10, Confirmations: 1, ReceiptJSON: `{"status":"0x1"}`,
		BeforeBalancesJSON: "[]", AfterBalancesJSON: "[]",
		VerificationMode: VerifySharedNode, VerifierActor: "verifier", CreatedAt: now,
	}
	require.NoError(t, txe.Validate())
	txe.VerificationMode = "bogus"
	require.Error(t, txe.Validate())
	txe.VerificationMode = VerifySharedNode
	txe.TxHash = ""
	require.Error(t, txe.Validate())

	// Tx-evidence verification modes are network-gated: mainnet requires
	// independent_rpc; shared_node is lab_local only; decode_only is never
	// accepted for live mainnet.
	txeMainnet := txe
	txeMainnet.ID = "txe-mainnet"
	txeMainnet.TxHash = "0xmainnet"
	txeMainnet.Network = NetworkMainnet
	txeMainnet.VerificationMode = VerifySharedNode
	require.Error(t, txeMainnet.Validate(), "mainnet rejects shared_node")
	txeMainnet.VerificationMode = VerifyDecodeOnly
	require.Error(t, txeMainnet.Validate(), "mainnet rejects decode_only")
	txeMainnet.VerificationMode = VerifyIndependentRPC
	require.NoError(t, txeMainnet.Validate())
	txeTestnet := txeMainnet
	txeTestnet.Network = NetworkTestnet
	txeTestnet.VerificationMode = VerifySharedNode
	require.Error(t, txeTestnet.Validate(), "shared_node is lab_local only")
	txeTestnet.VerificationMode = VerifyIndependentRPC
	require.NoError(t, txeTestnet.Validate())

	cap := CryptoCapability{
		ID: "ccap-1", EngagementID: "eng-1", Chain: ChainEVM,
		Network: NetworkLabLocal, Capability: "rpc",
		Status: CapabilityAvailable, DetailJSON: "{}", CheckedAt: now,
	}
	require.NoError(t, cap.Validate())
	cap.Status = CapabilityLicenseGated
	require.Error(t, cap.Validate(), "crypto capability only accepts available|unavailable|skipped")
	cap.Status = CapabilitySkipped
	cap.Capability = ""
	require.Error(t, cap.Validate())
}

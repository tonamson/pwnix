package cryptoimpact_test

import (
	"strings"
	"testing"
	"time"

	"pwnix/internal/cryptoimpact"
	"pwnix/internal/impactproof"
)

func TestV5VocabularyAliasesAreCanonical(t *testing.T) {
	if cryptoimpact.ChainEVM != impactproof.ChainEVM || cryptoimpact.ChainSolana != impactproof.ChainSolana || cryptoimpact.ChainBitcoin != impactproof.ChainBitcoin {
		t.Fatalf("chain aliases drifted from canonical impactproof values")
	}
	chains := cryptoimpact.SupportedChains()
	if len(chains) != 3 {
		t.Fatalf("expected 3 supported chains, got %d", len(chains))
	}
	for _, chain := range chains {
		if !chain.Valid() {
			t.Fatalf("supported chain %q invalid", chain)
		}
	}
	networks := cryptoimpact.SupportedNetworks()
	if len(networks) != 3 {
		t.Fatalf("expected 3 supported networks, got %d", len(networks))
	}
	if cryptoimpact.DefaultNetwork() != cryptoimpact.NetworkLabLocal {
		t.Fatalf("default network must be lab_local, got %q", cryptoimpact.DefaultNetwork())
	}
	if cryptoimpact.MainnetEnabledByDefault() {
		t.Fatalf("mainnet must never be enabled by default")
	}
	var _ cryptoimpact.RPCFactory
	var _ cryptoimpact.EndpointProvider
	var _ cryptoimpact.ChainAdapter
}

func TestValidateChainNetworkAndPlanRequest(t *testing.T) {
	if err := cryptoimpact.ValidateChainNetwork(cryptoimpact.ChainEVM, cryptoimpact.NetworkLabLocal); err != nil {
		t.Fatalf("valid chain/network rejected: %v", err)
	}
	if err := cryptoimpact.ValidateChainNetwork(cryptoimpact.Chain("doge"), cryptoimpact.NetworkLabLocal); err == nil {
		t.Fatalf("unsupported chain accepted")
	}
	if err := cryptoimpact.ValidateChainNetwork(cryptoimpact.ChainEVM, cryptoimpact.Network("production")); err == nil {
		t.Fatalf("unsupported network accepted")
	}
	snap := cryptoimpact.WalletSnapshot{
		Chain: cryptoimpact.ChainEVM, Network: cryptoimpact.NetworkLabLocal, Address: "0xabc",
		NativeAtomic: "100", BlockHeight: "1", CapturedAt: time.Now().UTC(),
		RawResponseSHA256: "sha256:" + strings.Repeat("a", 64),
		Tokens: []cryptoimpact.TokenBalance{{
			AssetKind: cryptoimpact.AssetERC20, AssetID: "0xtoken", Symbol: "LAB", Decimals: 18, BalanceAtomic: "50",
		}},
		RPCRef: "rpc-lab-evm",
	}
	req := cryptoimpact.PlanRequest{
		EngagementID: "eng-1", ProofRunID: "proof-1",
		Chain: cryptoimpact.ChainEVM, Network: cryptoimpact.NetworkLabLocal,
		From: "0xabc", To: "0xdef", Snapshot: snap, DryRun: true,
	}
	if err := cryptoimpact.ValidatePlanRequest(req); err != nil {
		t.Fatalf("valid plan request rejected: %v", err)
	}
	req.Snapshot.Chain = cryptoimpact.ChainSolana
	if err := cryptoimpact.ValidatePlanRequest(req); err == nil {
		t.Fatalf("mismatched snapshot chain accepted")
	}
}

func TestCapabilityHonestyAndSkipVocabulary(t *testing.T) {
	rows, err := cryptoimpact.ValidateCapabilities([]cryptoimpact.Capability{
		{Name: "rpc", Status: "available"},
		{Name: "evm_token", Status: "skipped", Reason: "skipped:token2022_unsupported"},
	})
	if err != nil {
		t.Fatalf("valid capabilities rejected: %v", err)
	}
	if len(rows) != 2 || rows[0].Name != "evm_token" || rows[1].Name != "rpc" {
		t.Fatalf("capabilities not sorted/kept: %#v", rows)
	}
	if _, err := cryptoimpact.ValidateCapabilities([]cryptoimpact.Capability{{Name: "rpc", Status: "unavailable"}}); err == nil {
		t.Fatalf("unavailable capability without reason accepted")
	}
	if _, err := cryptoimpact.ValidateCapabilities([]cryptoimpact.Capability{{Name: "rpc", Status: "fake"}}); err == nil {
		t.Fatalf("unknown capability status accepted")
	}
	enum, detail, ok := cryptoimpact.ValidateSkipReason("capability_unavailable:rpc_not_configured")
	if !ok || enum != "capability_unavailable" || detail != "capability_unavailable:rpc_not_configured" {
		t.Fatalf("canonical skip rejected: %q %q %v", enum, detail, ok)
	}
	if _, _, ok := cryptoimpact.ValidateSkipReason("free form fake skip"); ok {
		t.Fatalf("free-form skip reason accepted")
	}
}

func TestInspectRequestValidation(t *testing.T) {
	req := cryptoimpact.InspectRequest{
		EngagementID: "eng-1", Address: "0xabc", Chain: cryptoimpact.ChainEVM,
		Network: cryptoimpact.NetworkLabLocal, MaxCalls: 4,
	}
	if err := cryptoimpact.ValidateInspectRequest(req); err != nil {
		t.Fatalf("valid inspect request rejected: %v", err)
	}
	req.MaxCalls = -1
	if err := cryptoimpact.ValidateInspectRequest(req); err == nil {
		t.Fatalf("negative max_calls accepted")
	}
	req.MaxCalls = 1
	req.RPCRef = "https://public-rpc.example"
	if err := cryptoimpact.ValidateInspectRequest(req); err == nil {
		t.Fatalf("URL RPC ref accepted")
	}
}

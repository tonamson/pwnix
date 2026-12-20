package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"

	"pwnix/internal/dind"
	"pwnix/internal/impactproof"
)

const bitcoinLabWalletName = "lab"

// BitcoinSpec returns the lab_local bitcoind regtest spec with utxoCount
// mature coinbase UTXOs for the generated fixture WIF/address.
func BitcoinSpec(utxoCount int) LabSpec {
	if utxoCount < 0 {
		utxoCount = 0
	}
	spec := LabSpec{
		Kind:         KindBitcoinRegtest,
		Chain:        impactproof.ChainBitcoin,
		Network:      impactproof.NetworkLabLocal,
		UTXOCount:    utxoCount,
		WalletKeyRef: "lab:bitcoin:wallet",
		Ports:        []int{18443},
		Timeout:      2 * time.Minute,
		ImageRefs: []ImageRef{
			{Name: "bitcoin", Ref: BitcoinLabImageRef, DigestPinned: true},
			fixtureImageRef(),
		},
	}
	spec.ImagesPinned = spec.ImagesArePinned()
	return spec
}

func generateBitcoinFixtureMaterial(spec LabSpec) (fixtureMaterial, error) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		return fixtureMaterial{}, fmt.Errorf("lab: generate Bitcoin regtest key: %w", err)
	}
	wif, err := btcutil.NewWIF(priv, &chaincfg.RegressionNetParams, true)
	if err != nil {
		return fixtureMaterial{}, fmt.Errorf("lab: encode regtest WIF: %w", err)
	}
	pubCompressed := priv.PubKey().SerializeCompressed()
	addr, err := btcutil.NewAddressPubKeyHash(btcutil.Hash160(pubCompressed), &chaincfg.RegressionNetParams)
	if err != nil {
		return fixtureMaterial{}, fmt.Errorf("lab: derive regtest address: %w", err)
	}
	address := addr.EncodeAddress()
	utxoCount := spec.UTXOCount
	if utxoCount <= 0 {
		utxoCount = 1
	}
	utxos := make([]fixtureUTXOJSON, 0, utxoCount)
	var debug strings.Builder
	fmt.Fprintf(&debug, "[fixture] chain=bitcoin network=%s\n", impactproof.NetworkLabLocal)
	fmt.Fprintf(&debug, "[fixture] wallet address=%s bitcoin_wif=%s\n", address, wif.String())
	for i := 0; i < utxoCount; i++ {
		utxos = append(utxos, fixtureUTXOJSON{
			Address:       address,
			AmountSats:    5_000_000_000,
			Confirmations: 101 + i,
		})
		fmt.Fprintf(&debug, "[fixture] utxo[%d] address=%s amount_sats=5000000000 confirmations=%d\n", i, address, 101+i)
	}
	cfg, err := encodeFixtureConfig(impactproof.ChainBitcoin, fixtureWalletJSON{
		WIF:     wif.String(),
		Address: address,
	}, nil, utxos)
	if err != nil {
		return fixtureMaterial{}, err
	}
	return fixtureMaterial{
		chain:           impactproof.ChainBitcoin,
		configJSON:      cfg,
		debugLog:        []byte(debug.String()),
		walletAddress:   address,
		walletKeyFormat: "bitcoin_wif",
		walletKeyBytes:  []byte(wif.String()),
		utxoCount:       utxoCount,
	}, nil
}

func newBitcoinRPCSecret() (string, string, error) {
	secret, err := randomHexBytes(16)
	if err != nil {
		return "", "", err
	}
	return "lab", secret, nil
}

func bitcoinContainerSpec(networkName, staticIP string, rpcUser, rpcPass string, labels map[string]string) dind.ContainerSpec {
	pids := int64(128)
	return dind.ContainerSpec{
		Image:      BitcoinLabImageRef,
		Entrypoint: []string{"bitcoind"},
		Cmd: []string{
			"-regtest",
			"-datadir=/tmp",
			"-rpcbind=0.0.0.0",
			"-rpcport=18443",
			"-rpcallowip=0.0.0.0/0",
			"-rpcuser=" + rpcUser,
			"-rpcpassword=" + rpcPass,
			"-fallbackfee=0.0002",
			"-txindex=1",
			"-server=1",
			"-listen=0",
			"-printtoconsole=1",
		},
		Env:             []string{"HOME=/tmp"},
		User:            "65532:65532",
		WorkingDir:      "/tmp",
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=512m"},
		Memory:          512 << 20,
		NanoCPUs:        500_000_000,
		PidsLimit:       &pids,
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{"no-new-privileges"},
		NetworkMode:     networkName,
		NetworkStaticIP: staticIP,
		Labels:          labels,
		AutoRemove:      false,
	}
}

func provisionBitcoinState(ctx context.Context, client *http.Client, rpcURL, rpcUser, rpcPass string, mat fixtureMaterial) error {
	rpc := &labRPCClient{url: rpcURL, user: rpcUser, pass: rpcPass, httpClient: client}
	var chainInfo struct {
		Chain string `json:"chain"`
	}
	if err := rpc.Call(ctx, "getblockchaininfo", nil, &chainInfo); err != nil {
		return fmt.Errorf("getblockchaininfo: %w", err)
	}
	if chainInfo.Chain != "regtest" {
		return fmt.Errorf("unexpected bitcoind chain %q", chainInfo.Chain)
	}
	if err := rpc.Call(ctx, "createwallet", []any{bitcoinLabWalletName, true}, nil); err != nil {
		return fmt.Errorf("create watch-only lab wallet: %w", err)
	}
	target := strings.TrimSpace(mat.walletAddress)
	if target == "" {
		return fmt.Errorf("fixture has no Bitcoin target address")
	}
	var descInfo struct {
		Descriptor string `json:"descriptor"`
	}
	if err := rpc.Call(ctx, "getdescriptorinfo", []any{"addr(" + target + ")"}, &descInfo); err != nil {
		return fmt.Errorf("getdescriptorinfo: %w", err)
	}
	if strings.TrimSpace(descInfo.Descriptor) == "" {
		return fmt.Errorf("empty target address descriptor")
	}
	var importResult []struct {
		Success bool `json:"success"`
		Error   *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := rpc.Call(ctx, "importdescriptors", []any{[]map[string]any{{
		"desc":      descInfo.Descriptor,
		"timestamp": "now",
	}}}, &importResult); err != nil {
		return fmt.Errorf("importdescriptors: %w", err)
	}
	if len(importResult) != 1 || !importResult[0].Success {
		return fmt.Errorf("importdescriptors failed for target address")
	}
	blocks := mat.utxoCount + 100
	if blocks < 101 {
		blocks = 101
	}
	var blockHashes []string
	if err := rpc.Call(ctx, "generatetoaddress", []any{blocks, target}, &blockHashes); err != nil {
		return fmt.Errorf("generatetoaddress: %w", err)
	}
	if len(blockHashes) != blocks {
		return fmt.Errorf("generatetoaddress returned %d blocks, expected %d", len(blockHashes), blocks)
	}
	var utxos []json.RawMessage
	if err := rpc.Call(ctx, "listunspent", []any{1, 9999999, []string{target}}, &utxos); err != nil {
		return fmt.Errorf("listunspent: %w", err)
	}
	if len(utxos) != mat.utxoCount {
		return fmt.Errorf("listunspent returned %d mature UTXOs, expected %d", len(utxos), mat.utxoCount)
	}
	return nil
}

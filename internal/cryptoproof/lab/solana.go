package lab

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gagliardetto/solana-go"
	associatedtokenaccount "github.com/gagliardetto/solana-go/programs/associated-token-account"
	"github.com/gagliardetto/solana-go/programs/system"

	"pwnix/internal/dind"
	"pwnix/internal/impactproof"
)

// SolanaSpec returns the lab_local solana-test-validator spec with mintCount
// SPL mints plus native SOL.
func SolanaSpec(mintCount int) LabSpec {
	if mintCount < 0 {
		mintCount = 0
	}
	tokens := make([]TokenSpec, 0, mintCount)
	for i := 0; i < mintCount; i++ {
		tokens = append(tokens, TokenSpec{
			AssetKind:    impactproof.AssetSPL,
			Symbol:       fmt.Sprintf("LAB%d", i),
			Decimals:     6,
			AmountAtomic: fmt.Sprintf("%d000000", i+1),
		})
	}
	spec := LabSpec{
		Kind:         KindSolanaValidator,
		Chain:        impactproof.ChainSolana,
		Network:      impactproof.NetworkLabLocal,
		Tokens:       tokens,
		WalletKeyRef: "lab:solana:wallet",
		Ports:        []int{8899},
		Timeout:      5 * time.Minute,
		ImageRefs: []ImageRef{
			{Name: "solana", Ref: SolanaLabImageRef, DigestPinned: true},
			fixtureImageRef(),
		},
	}
	spec.ImagesPinned = spec.ImagesArePinned()
	return spec
}

func generateSolanaFixtureMaterial(spec LabSpec) (fixtureMaterial, error) {
	priv, err := solana.NewRandomPrivateKey()
	if err != nil {
		return fixtureMaterial{}, fmt.Errorf("lab: generate Solana test keypair: %w", err)
	}
	pub := priv.PublicKey()
	keypairBytes := []byte(priv)
	keypairInts := make([]int, len(keypairBytes))
	for i, b := range keypairBytes {
		keypairInts[i] = int(b)
	}
	keypairJSON, err := json.Marshal(keypairInts)
	if err != nil {
		return fixtureMaterial{}, err
	}
	var debug strings.Builder
	fmt.Fprintf(&debug, "[fixture] chain=solana network=%s\n", impactproof.NetworkLabLocal)
	fmt.Fprintf(&debug, "[fixture] wallet address=%s keypair=%s\n", pub.String(), string(keypairJSON))

	configTokens := make([]fixtureTokenJSON, 0, len(spec.Tokens))
	matTokens := make([]materialToken, 0, len(spec.Tokens))
	for i, tok := range spec.Tokens {
		mintPriv, err := solana.NewRandomPrivateKey()
		if err != nil {
			return fixtureMaterial{}, fmt.Errorf("lab: generate Solana mint keypair: %w", err)
		}
		mintPub := mintPriv.PublicKey().String()
		decimals := tok.Decimals
		if decimals < 0 || decimals > 18 {
			decimals = 6
		}
		symbol := strings.TrimSpace(tok.Symbol)
		if symbol == "" {
			symbol = fmt.Sprintf("LAB%d", i)
		}
		amount := strings.TrimSpace(tok.AmountAtomic)
		if amount == "" {
			amount = fmt.Sprintf("%d000000", i+1)
		}
		configTokens = append(configTokens, fixtureTokenJSON{
			AssetKind:    string(impactproof.AssetSPL),
			Address:      mintPub,
			Symbol:       symbol,
			Decimals:     decimals,
			AmountAtomic: amount,
		})
		matTokens = append(matTokens, materialToken{
			AssetKind:    impactproof.AssetSPL,
			Address:      mintPub,
			Symbol:       symbol,
			Decimals:     decimals,
			AmountAtomic: amount,
			KeyMaterial:  append([]byte(nil), []byte(mintPriv)...),
		})
		fmt.Fprintf(&debug, "[fixture] mint[%d] address=%s symbol=%s decimals=%d amount_atomic=%s\n", i, mintPub, symbol, decimals, amount)
	}
	cfg, err := encodeFixtureConfig(impactproof.ChainSolana, fixtureWalletJSON{
		Address: pub.String(),
		Keypair: keypairInts,
	}, configTokens, nil)
	if err != nil {
		return fixtureMaterial{}, err
	}
	return fixtureMaterial{
		chain:           impactproof.ChainSolana,
		configJSON:      cfg,
		debugLog:        []byte(debug.String()),
		walletAddress:   pub.String(),
		walletKeyFormat: "solana_keypair",
		walletKeyBytes:  append([]byte(nil), keypairBytes...),
		tokens:          matTokens,
	}, nil
}

func solanaContainerSpec(networkName, staticIP string, labels map[string]string) dind.ContainerSpec {
	pids := int64(256)
	return dind.ContainerSpec{
		Image:           SolanaLabImageRef,
		Entrypoint:      []string{"solana-test-validator"},
		Cmd:             []string{"--reset", "--ledger", "/tmp/ledger", "--rpc-port", "8899", "--faucet-port", "9900", "--bind-address", "0.0.0.0"},
		Env:             []string{"HOME=/tmp"},
		User:            "65532:65532",
		WorkingDir:      "/tmp",
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=1g"},
		Memory:          1 << 30,
		NanoCPUs:        1_000_000_000,
		PidsLimit:       &pids,
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{"no-new-privileges"},
		NetworkMode:     networkName,
		NetworkStaticIP: staticIP,
		Labels:          labels,
		AutoRemove:      false,
	}
}

func provisionSolanaState(ctx context.Context, client *http.Client, rpcURL string, mat fixtureMaterial) (string, error) {
	rpc := &labRPCClient{url: rpcURL, httpClient: client}
	var genesis string
	if err := rpc.Call(ctx, "getGenesisHash", nil, &genesis); err != nil {
		return "", fmt.Errorf("solana genesis hash: %w", err)
	}
	if strings.TrimSpace(genesis) == "" {
		return "", fmt.Errorf("solana returned empty genesis hash")
	}
	payer := solana.PrivateKey(append([]byte(nil), mat.walletKeyBytes...))
	if err := payer.Validate(); err != nil {
		return "", fmt.Errorf("invalid lab Solana keypair")
	}
	payerPub := payer.PublicKey()

	const airdropLamports = uint64(500_000_000) // 0.5 SOL lab faucet
	var airdropSig string
	if err := rpc.Call(ctx, "requestAirdrop", []any{payerPub.String(), airdropLamports}, &airdropSig); err != nil {
		return "", fmt.Errorf("solana requestAirdrop: %w", err)
	}
	if err := waitSolanaSignature(ctx, rpc, airdropSig); err != nil {
		return "", fmt.Errorf("solana airdrop %s: %w", airdropSignatureLabel(airdropSig), err)
	}
	var airdropBalance struct {
		Value uint64 `json:"value"`
	}
	if err := rpc.Call(ctx, "getBalance", []any{payerPub.String(), map[string]any{"commitment": "confirmed"}}, &airdropBalance); err != nil {
		return "", fmt.Errorf("solana airdrop balance check: %w", err)
	}
	if airdropBalance.Value == 0 {
		return "", fmt.Errorf("solana airdrop did not fund the generated wallet")
	}

	for i, tok := range mat.tokens {
		mint := solana.PrivateKey(append([]byte(nil), tok.KeyMaterial...))
		if err := mint.Validate(); err != nil {
			return "", fmt.Errorf("invalid lab Solana mint key %d", i)
		}
		mintPub := mint.PublicKey()
		if mintPub.String() != tok.Address {
			return "", fmt.Errorf("lab Solana mint %d address mismatch", i)
		}
		var rent uint64
		if err := rpc.Call(ctx, "getMinimumBalanceForRentExemption", []any{uint64(82)}, &rent); err != nil {
			return "", fmt.Errorf("solana mint rent: %w", err)
		}
		createAccountIx := system.NewCreateAccountInstruction(rent, 82, solana.TokenProgramID, payerPub, mintPub).Build()
		initMintIx := initializeMint2Instruction(uint8(tok.Decimals), payerPub, mintPub)
		ata, _, err := solana.FindAssociatedTokenAddress(payerPub, mintPub)
		if err != nil {
			return "", fmt.Errorf("solana associated token address: %w", err)
		}
		createAtaIx := associatedtokenaccount.NewCreateInstruction(payerPub, payerPub, mintPub).Build()
		amount, err := strconv.ParseUint(strings.TrimSpace(tok.AmountAtomic), 10, 64)
		if err != nil || amount == 0 {
			return "", fmt.Errorf("lab Solana token %d amount is invalid", i)
		}
		mintToIx := mintToInstruction(amount, mintPub, ata, payerPub)

		var blockhashResult struct {
			Value struct {
				Blockhash string `json:"blockhash"`
			} `json:"value"`
		}
		if err := rpc.Call(ctx, "getLatestBlockhash", []any{map[string]any{"commitment": "confirmed"}}, &blockhashResult); err != nil {
			return "", fmt.Errorf("solana latest blockhash: %w", err)
		}
		recentHash, err := solana.HashFromBase58(blockhashResult.Value.Blockhash)
		if err != nil {
			return "", fmt.Errorf("solana latest blockhash decode: %w", err)
		}
		tx, err := solana.NewTransaction(
			[]solana.Instruction{createAccountIx, initMintIx, createAtaIx, mintToIx},
			recentHash,
			solana.TransactionPayer(payerPub),
		)
		if err != nil {
			return "", fmt.Errorf("solana build mint tx: %w", err)
		}
		if _, err := tx.Sign(func(key solana.PublicKey) *solana.PrivateKey {
			switch {
			case key.Equals(payerPub):
				return &payer
			case key.Equals(mintPub):
				return &mint
			default:
				return nil
			}
		}); err != nil {
			return "", fmt.Errorf("solana sign mint tx: %w", err)
		}
		rawTx, err := tx.MarshalBinary()
		if err != nil {
			return "", fmt.Errorf("solana encode mint tx: %w", err)
		}
		var sig string
		if err := rpc.Call(ctx, "sendTransaction", []any{
			base64.StdEncoding.EncodeToString(rawTx),
			map[string]any{"encoding": "base64", "preflightCommitment": "confirmed"},
		}, &sig); err != nil {
			return "", fmt.Errorf("solana send mint tx: %w", err)
		}
		if err := waitSolanaSignature(ctx, rpc, sig); err != nil {
			return "", fmt.Errorf("solana mint tx %d confirmation: %w", i, err)
		}
	}
	if err := waitSolanaStateVisible(ctx, rpc, payerPub, len(mat.tokens)); err != nil {
		return "", err
	}
	return genesis, nil
}

func airdropSignatureLabel(sig string) string {
	if len(sig) > 16 {
		return sig[:16]
	}
	return sig
}

func waitSolanaSignature(ctx context.Context, rpc *labRPCClient, sig string) error {
	if strings.TrimSpace(sig) == "" {
		return fmt.Errorf("empty transaction signature")
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := rpc.callRaw(ctx, "getSignatureStatuses", []any{
			[]string{sig},
			map[string]any{"searchTransactionHistory": true},
		})
		if err == nil {
			var result struct {
				Value []*struct {
					Slot               uint64          `json:"slot"`
					Confirmations      *uint64         `json:"confirmations"`
					Err                json.RawMessage `json:"err"`
					ConfirmationStatus string          `json:"confirmationStatus"`
				} `json:"value"`
			}
			if json.Unmarshal(raw, &result) == nil && len(result.Value) > 0 && result.Value[0] != nil {
				st := result.Value[0]
				errText := strings.TrimSpace(string(st.Err))
				if errText != "" && errText != "null" {
					return fmt.Errorf("transaction failed on chain")
				}
				if st.ConfirmationStatus == "confirmed" || st.ConfirmationStatus == "finalized" ||
					(st.Confirmations != nil && *st.Confirmations > 0) {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for Solana confirmation")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// initializeMint2Instruction builds the SPL Token InitializeMint2 instruction
// (tag 20) directly with the root solana-go package, avoiding the extra
// solana-go/rpc transitive dependency brought by programs/token.
func initializeMint2Instruction(decimals uint8, mintAuthority, mint solana.PublicKey) solana.Instruction {
	data := make([]byte, 0, 1+1+32+4)
	data = append(data, 20, decimals)
	data = append(data, mintAuthority[:]...)
	data = append(data, 0, 0, 0, 0) // COption<Pubkey>: None freeze authority
	return solana.NewInstruction(
		solana.TokenProgramID,
		solana.AccountMetaSlice{solana.Meta(mint).WRITE()},
		data,
	)
}

// mintToInstruction builds the SPL Token MintTo instruction (tag 7).
func mintToInstruction(amount uint64, mint, destination, authority solana.PublicKey) solana.Instruction {
	data := make([]byte, 0, 1+8)
	data = append(data, 7)
	var amt [8]byte
	binary.LittleEndian.PutUint64(amt[:], amount)
	data = append(data, amt[:]...)
	return solana.NewInstruction(
		solana.TokenProgramID,
		solana.AccountMetaSlice{
			solana.Meta(mint).WRITE(),
			solana.Meta(destination).WRITE(),
			solana.Meta(authority).SIGNER(),
		},
		data,
	)
}

// waitSolanaStateVisible waits until the validator's default-commitment RPC
// view (the same view Task 5 Solana inspection uses) exposes the airdropped
// SOL, a non-zero slot and all expected SPL token accounts.
func waitSolanaStateVisible(ctx context.Context, rpc *labRPCClient, owner solana.PublicKey, expectedTokens int) error {
	deadline := time.Now().Add(45 * time.Second)
	lastReason := "no finalized state yet"
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var slot uint64
		slotErr := rpc.Call(ctx, "getSlot", nil, &slot)
		var balance struct {
			Value uint64 `json:"value"`
		}
		balanceErr := rpc.Call(ctx, "getBalance", []any{owner.String()}, &balance)
		var tokenAccounts struct {
			Value []json.RawMessage `json:"value"`
		}
		tokenErr := rpc.Call(ctx, "getTokenAccountsByOwner", []any{
			owner.String(),
			map[string]any{"programId": solana.TokenProgramID.String()},
			map[string]any{"encoding": "jsonParsed"},
		}, &tokenAccounts)
		if slotErr == nil && balanceErr == nil && tokenErr == nil && slot > 0 && balance.Value > 0 && len(tokenAccounts.Value) == expectedTokens {
			return nil
		}
		switch {
		case slotErr != nil:
			lastReason = "slot query failed"
		case balanceErr != nil:
			lastReason = "balance query failed"
		case tokenErr != nil:
			lastReason = "token query failed"
		default:
			lastReason = fmt.Sprintf("slot=%d balance=%d token_accounts=%d expected=%d", slot, balance.Value, len(tokenAccounts.Value), expectedTokens)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for finalized Solana lab state (%s)", lastReason)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

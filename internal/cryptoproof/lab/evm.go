package lab

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	"pwnix/internal/dind"
	"pwnix/internal/impactproof"
)

// labTokenCreationBytecode is the compiled creation bytecode of
// internal/cryptoproof/lab/testdata/LabToken.sol (Foundry v1.4.1, solc
// 0.8.26). Constructor signature: (string name, string symbol, uint8 decimals,
// uint256 initialSupply).
const labTokenCreationBytecodeHex = "0x608060405234801561000f575f80fd5b5060405161152538038061152583398181016040528101906100319190610317565b835f908161003f91906105b7565b50826001908161004f91906105b7565b508160025f6101000a81548160ff021916908360ff1602179055503360045f6101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055508060055f3373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f2081905550806003819055503373ffffffffffffffffffffffffffffffffffffffff165f73ffffffffffffffffffffffffffffffffffffffff167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef836040516101509190610695565b60405180910390a3505050506106ae565b5f604051905090565b5f80fd5b5f80fd5b5f80fd5b5f80fd5b5f601f19601f8301169050919050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52604160045260245ffd5b6101c08261017a565b810181811067ffffffffffffffff821117156101df576101de61018a565b5b80604052505050565b5f6101f1610161565b90506101fd82826101b7565b919050565b5f67ffffffffffffffff82111561021c5761021b61018a565b5b6102258261017a565b9050602081019050919050565b8281835e5f83830152505050565b5f61025261024d84610202565b6101e8565b90508281526020810184848401111561026e5761026d610176565b5b610279848285610232565b509392505050565b5f82601f83011261029557610294610172565b5b81516102a5848260208601610240565b91505092915050565b5f60ff82169050919050565b6102c3816102ae565b81146102cd575f80fd5b50565b5f815190506102de816102ba565b92915050565b5f819050919050565b6102f6816102e4565b8114610300575f80fd5b50565b5f81519050610311816102ed565b92915050565b5f805f806080858703121561032f5761032e61016a565b5b5f85015167ffffffffffffffff81111561034c5761034b61016e565b5b61035887828801610281565b945050602085015167ffffffffffffffff8111156103795761037861016e565b5b61038587828801610281565b9350506040610396878288016102d0565b92505060606103a787828801610303565b91505092959194509250565b5f81519050919050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52602260045260245ffd5b5f600282049050600182168061040157607f821691505b602082108103610414576104136103bd565b5b50919050565b5f819050815f5260205f209050919050565b5f6020601f8301049050919050565b5f82821b905092915050565b5f600883026104767fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8261043b565b610480868361043b565b95508019841693508086168417925050509392505050565b5f819050919050565b5f6104bb6104b66104b1846102e4565b610498565b6102e4565b9050919050565b5f819050919050565b6104d4836104a1565b6104e86104e0826104c2565b848454610447565b825550505050565b5f90565b6104fc6104f0565b6105078184846104cb565b505050565b5b8181101561052a5761051f5f826104f4565b60018101905061050d565b5050565b601f82111561056f576105408161041a565b6105498461042c565b81016020851015610558578190505b61056c6105648561042c565b83018261050c565b50505b505050565b5f82821c905092915050565b5f61058f5f1984600802610574565b1980831691505092915050565b5f6105a78383610580565b9150826002028217905092915050565b6105c0826103b3565b67ffffffffffffffff8111156105d9576105d861018a565b5b6105e382546103ea565b6105ee82828561052e565b5f60209050601f83116001811461061f575f841561060d578287015190505b610617858261059c565b86555061067e565b601f19841661062d8661041a565b5f5b828110156106545784890151825560018201915060208501945060208101905061062f565b86831015610671578489015161066d601f891682610580565b8355505b6001600288020188555050505b505050505050565b61068f816102e4565b82525050565b5f6020820190506106a85f830184610686565b92915050565b610e6a806106bb5f395ff3fe608060405234801561000f575f80fd5b506004361061009c575f3560e01c806370a082311161006457806370a082311461015a5780638da5cb5b1461018a57806395d89b41146101a8578063a9059cbb146101c6578063dd62ed3e146101f65761009c565b806306fdde03146100a0578063095ea7b3146100be57806318160ddd146100ee57806323b872dd1461010c578063313ce5671461013c575b5f80fd5b6100a8610226565b6040516100b59190610a15565b60405180910390f35b6100d860048036038101906100d39190610ac6565b6102b1565b6040516100e59190610b1e565b60405180910390f35b6100f661039e565b6040516101039190610b46565b60405180910390f35b61012660048036038101906101219190610b5f565b6103a4565b6040516101339190610b1e565b60405180910390f35b610144610684565b6040516101519190610bca565b60405180910390f35b610174600480360381019061016f9190610be3565b610696565b6040516101819190610b46565b60405180910390f35b6101926106dc565b60405161019f9190610c1d565b60405180910390f35b6101b0610701565b6040516101bd9190610a15565b60405180910390f35b6101e060048036038101906101db9190610ac6565b61078d565b6040516101ed9190610b1e565b60405180910390f35b610210600480360381019061020b9190610c36565b610923565b60405161021d9190610b46565b60405180910390f35b5f805461023290610ca1565b80601f016020809104026020016040519081016040528092919081815260200182805461025e90610ca1565b80156102a95780601f10610280576101008083540402835291602001916102a9565b820191905f5260205f20905b81548152906001019060200180831161028c57829003601f168201915b505050505081565b5f8160065f3373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8573ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f20819055508273ffffffffffffffffffffffffffffffffffffffff163373ffffffffffffffffffffffffffffffffffffffff167f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b9258460405161038c9190610b46565b60405180910390a36001905092915050565b60035481565b5f8160065f8673ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f3373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f20541015610460576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161045790610d1b565b60405180910390fd5b8160055f8673ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205410156104e0576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016104d790610d83565b60405180910390fd5b8160065f8673ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f3373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8282546105679190610dce565b925050819055508160055f8673ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8282546105ba9190610dce565b925050819055508160055f8573ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f82825461060d9190610e01565b925050819055508273ffffffffffffffffffffffffffffffffffffffff168473ffffffffffffffffffffffffffffffffffffffff167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef846040516106719190610b46565b60405180910390a3600190509392505050565b60025f9054906101000a900460ff1681565b5f60055f8373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f20549050919050565b60045f9054906101000a900473ffffffffffffffffffffffffffffffffffffffff1681565b6001805461070e90610ca1565b80601f016020809104026020016040519081016040528092919081815260200182805461073a90610ca1565b80156107855780601f1061075c57610100808354040283529160200191610785565b820191905f5260205f20905b81548152906001019060200180831161076857829003601f168201915b505050505081565b5f8160055f3373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f2054101561080e576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161080590610d83565b60405180910390fd5b8160055f3373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f82825461085a9190610dce565b925050819055508160055f8573ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8282546108ad9190610e01565b925050819055508273ffffffffffffffffffffffffffffffffffffffff163373ffffffffffffffffffffffffffffffffffffffff167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef846040516109119190610b46565b60405180910390a36001905092915050565b5f60065f8473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f2054905092915050565b5f81519050919050565b5f82825260208201905092915050565b8281835e5f83830152505050565b5f601f19601f8301169050919050565b5f6109e7826109a5565b6109f181856109af565b9350610a018185602086016109bf565b610a0a816109cd565b840191505092915050565b5f6020820190508181035f830152610a2d81846109dd565b905092915050565b5f80fd5b5f73ffffffffffffffffffffffffffffffffffffffff82169050919050565b5f610a6282610a39565b9050919050565b610a7281610a58565b8114610a7c575f80fd5b50565b5f81359050610a8d81610a69565b92915050565b5f819050919050565b610aa581610a93565b8114610aaf575f80fd5b50565b5f81359050610ac081610a9c565b92915050565b5f8060408385031215610adc57610adb610a35565b5b5f610ae985828601610a7f565b9250506020610afa85828601610ab2565b9150509250929050565b5f8115159050919050565b610b1881610b04565b82525050565b5f602082019050610b315f830184610b0f565b92915050565b610b4081610a93565b82525050565b5f602082019050610b595f830184610b37565b92915050565b5f805f60608486031215610b7657610b75610a35565b5b5f610b8386828701610a7f565b9350506020610b9486828701610a7f565b9250506040610ba586828701610ab2565b9150509250925092565b5f60ff82169050919050565b610bc481610baf565b82525050565b5f602082019050610bdd5f830184610bbb565b92915050565b5f60208284031215610bf857610bf7610a35565b5b5f610c0584828501610a7f565b91505092915050565b610c1781610a58565b82525050565b5f602082019050610c305f830184610c0e565b92915050565b5f8060408385031215610c4c57610c4b610a35565b5b5f610c5985828601610a7f565b9250506020610c6a85828601610a7f565b9150509250929050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52602260045260245ffd5b5f6002820490506001821680610cb857607f821691505b602082108103610ccb57610cca610c74565b5b50919050565b7f616c6c6f77616e636500000000000000000000000000000000000000000000005f82015250565b5f610d056009836109af565b9150610d1082610cd1565b602082019050919050565b5f6020820190508181035f830152610d3281610cf9565b9050919050565b7f62616c616e6365000000000000000000000000000000000000000000000000005f82015250565b5f610d6d6007836109af565b9150610d7882610d39565b602082019050919050565b5f6020820190508181035f830152610d9a81610d61565b9050919050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601160045260245ffd5b5f610dd882610a93565b9150610de383610a93565b9250828203905081811115610dfb57610dfa610da1565b5b92915050565b5f610e0b82610a93565b9150610e1683610a93565b9250828201905080821115610e2e57610e2d610da1565b5b9291505056fea264697066735822122058880720641cfd74f68e7e87dc3d7f6d3b88018315a4bd8dbecb44bb86524a6264736f6c634300081a0033"

// EVMSpec returns the lab_local Anvil EVM spec with tokenCount ERC20 tokens.
func EVMSpec(tokenCount int) LabSpec {
	if tokenCount < 0 {
		tokenCount = 0
	}
	decimalsPattern := []int{18, 6, 8}
	tokens := make([]TokenSpec, 0, tokenCount)
	for i := 0; i < tokenCount; i++ {
		decimals := decimalsPattern[i%len(decimalsPattern)]
		tokens = append(tokens, TokenSpec{
			AssetKind:    impactproof.AssetERC20,
			Symbol:       fmt.Sprintf("LAB%d", i),
			Decimals:     decimals,
			AmountAtomic: "1000" + strings.Repeat("0", decimals),
		})
	}
	spec := LabSpec{
		Kind:         KindEVMAnvil,
		Chain:        impactproof.ChainEVM,
		Network:      impactproof.NetworkLabLocal,
		Tokens:       tokens,
		WalletKeyRef: "lab:evm:wallet",
		Ports:        []int{8545},
		Timeout:      3 * time.Minute,
		ImageRefs: []ImageRef{
			{Name: "evm", Ref: EVMLabImageRef, DigestPinned: true},
			fixtureImageRef(),
		},
	}
	spec.ImagesPinned = spec.ImagesArePinned()
	return spec
}

func generateEVMFixtureMaterial(spec LabSpec) (fixtureMaterial, error) {
	key, err := gethcrypto.GenerateKey()
	if err != nil {
		return fixtureMaterial{}, fmt.Errorf("lab: generate EVM test key: %w", err)
	}
	rawKey := gethcrypto.FromECDSA(key)
	addr := gethcrypto.PubkeyToAddress(key.PublicKey)
	keyHex := "0x" + hex.EncodeToString(rawKey)

	configTokens := make([]fixtureTokenJSON, 0, len(spec.Tokens))
	matTokens := make([]materialToken, 0, len(spec.Tokens))
	var debug strings.Builder
	fmt.Fprintf(&debug, "[fixture] chain=evm network=%s\n", impactproof.NetworkLabLocal)
	fmt.Fprintf(&debug, "[fixture] wallet address=%s private_key=%s\n", addr.Hex(), keyHex)
	for i, tok := range spec.Tokens {
		decimals := tok.Decimals
		if decimals < 0 || decimals > 36 {
			decimals = 18
		}
		symbol := strings.TrimSpace(tok.Symbol)
		if symbol == "" {
			symbol = fmt.Sprintf("LAB%d", i)
		}
		amount := strings.TrimSpace(tok.AmountAtomic)
		if amount == "" {
			amount = "1000" + strings.Repeat("0", decimals)
		}
		contractAddr := gethcrypto.CreateAddress(addr, uint64(i))
		configTokens = append(configTokens, fixtureTokenJSON{
			AssetKind:    string(impactproof.AssetERC20),
			Address:      contractAddr.Hex(),
			Symbol:       symbol,
			Decimals:     decimals,
			SupplyAtomic: amount,
		})
		matTokens = append(matTokens, materialToken{
			AssetKind:    impactproof.AssetERC20,
			Address:      contractAddr.Hex(),
			Symbol:       symbol,
			Decimals:     decimals,
			AmountAtomic: amount,
		})
		fmt.Fprintf(&debug, "[fixture] token[%d] address=%s symbol=%s decimals=%d supply_atomic=%s\n", i, contractAddr.Hex(), symbol, decimals, amount)
	}
	cfg, err := encodeFixtureConfig(impactproof.ChainEVM, fixtureWalletJSON{
		PrivateKey: keyHex,
		Address:    addr.Hex(),
	}, configTokens, nil)
	if err != nil {
		return fixtureMaterial{}, err
	}
	return fixtureMaterial{
		chain:           impactproof.ChainEVM,
		configJSON:      cfg,
		debugLog:        []byte(debug.String()),
		walletAddress:   addr.Hex(),
		walletKeyFormat: "evm_private_key",
		walletKeyBytes:  append([]byte(nil), rawKey...),
		tokens:          matTokens,
	}, nil
}

func evmContainerSpec(networkName, staticIP string, labels map[string]string) dind.ContainerSpec {
	pids := int64(128)
	return dind.ContainerSpec{
		Image:           EVMLabImageRef,
		Entrypoint:      []string{"anvil"},
		Cmd:             []string{"--host", "0.0.0.0", "--port", "8545", "--chain-id", "31337"},
		Env:             []string{"HOME=/tmp"},
		User:            "65532:65532",
		WorkingDir:      "/tmp",
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=128m"},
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

func packLabTokenConstructor(name, symbol string, decimals int, supply *big.Int) ([]byte, error) {
	stringType, err := abi.NewType("string", "string", nil)
	if err != nil {
		return nil, err
	}
	uint8Type, err := abi.NewType("uint8", "uint8", nil)
	if err != nil {
		return nil, err
	}
	uint256Type, err := abi.NewType("uint256", "uint256", nil)
	if err != nil {
		return nil, err
	}
	args := abi.Arguments{{Type: stringType}, {Type: stringType}, {Type: uint8Type}, {Type: uint256Type}}
	return args.Pack(name, symbol, uint8(decimals), supply)
}

func provisionEVMState(ctx context.Context, client *http.Client, rpcURL string, mat fixtureMaterial) error {
	key, err := gethcrypto.ToECDSA(mat.walletKeyBytes)
	if err != nil {
		return fmt.Errorf("parse lab EVM key: %w", err)
	}
	addr := gethcrypto.PubkeyToAddress(key.PublicKey)
	rpc := &labRPCClient{url: rpcURL, httpClient: client}

	// Fund the generated test wallet natively via the local Anvil admin RPC.
	balance := new(big.Int).Mul(big.NewInt(100), new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))
	setBalanceParams := []any{addr.Hex(), "0x" + balance.Text(16)}
	if err := rpc.Call(ctx, "anvil_setBalance", setBalanceParams, nil); err != nil {
		if err2 := rpc.Call(ctx, "hardhat_setBalance", setBalanceParams, nil); err2 != nil {
			return fmt.Errorf("fund lab wallet: %w", err)
		}
	}

	creationBytecode, err := hex.DecodeString(strings.TrimPrefix(labTokenCreationBytecodeHex, "0x"))
	if err != nil {
		return fmt.Errorf("decode lab token bytecode: %w", err)
	}
	chainID := big.NewInt(31337)
	signer := types.LatestSignerForChainID(chainID)
	for i, tok := range mat.tokens {
		supply, ok := new(big.Int).SetString(strings.TrimSpace(tok.AmountAtomic), 10)
		if !ok || supply.Sign() < 0 {
			return fmt.Errorf("lab token %d has invalid supply", i)
		}
		packedArgs, err := packLabTokenConstructor("LabToken "+tok.Symbol, tok.Symbol, tok.Decimals, supply)
		if err != nil {
			return fmt.Errorf("encode lab token constructor: %w", err)
		}
		data := append(append([]byte(nil), creationBytecode...), packedArgs...)
		tx := types.NewTx(&types.LegacyTx{
			Nonce:    uint64(i),
			GasPrice: big.NewInt(10_000_000_000),
			Gas:      3_000_000,
			Value:    big.NewInt(0),
			Data:     data,
		})
		signed, err := types.SignTx(tx, signer, key)
		if err != nil {
			return fmt.Errorf("sign lab token deployment: %w", err)
		}
		rawTx, err := signed.MarshalBinary()
		if err != nil {
			return fmt.Errorf("encode lab token deployment tx: %w", err)
		}
		var txHash string
		if err := rpc.Call(ctx, "eth_sendRawTransaction", []any{"0x" + hex.EncodeToString(rawTx)}, &txHash); err != nil {
			return fmt.Errorf("broadcast lab token deployment: %w", err)
		}
		if err := waitEVMTxReceipt(ctx, rpc, txHash, tok.Address); err != nil {
			return err
		}
	}
	return nil
}

func waitEVMTxReceipt(ctx context.Context, rpc *labRPCClient, txHash, expectedContract string) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := rpc.callRaw(ctx, "eth_getTransactionReceipt", []any{txHash})
		if err != nil {
			return fmt.Errorf("lab EVM receipt query: %w", err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed != "" && trimmed != "null" {
			var receipt struct {
				Status          string `json:"status"`
				ContractAddress string `json:"contractAddress"`
				BlockNumber     string `json:"blockNumber"`
			}
			if err := json.Unmarshal(raw, &receipt); err != nil {
				return fmt.Errorf("decode lab EVM receipt: %w", err)
			}
			if strings.ToLower(receipt.Status) != "0x1" {
				return fmt.Errorf("lab token deployment reverted (status %q)", receipt.Status)
			}
			if expectedContract != "" && !strings.EqualFold(receipt.ContractAddress, expectedContract) {
				return fmt.Errorf("lab token deployed at unexpected address")
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for lab EVM receipt")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

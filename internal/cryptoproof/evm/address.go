package evm

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	"pwnix/internal/impactproof"
)

// ValidateAddress accepts a 20-byte 0x-prefixed hex address. EIP-55 mixed
// case must match the checksum; all-lowercase and all-uppercase addresses are
// accepted as non-checksummed forms. The zero address is rejected.
func (a *Adapter) ValidateAddress(address string) error {
	return ValidateAddress(address)
}

// ValidateAddress validates an EVM address with the same checksum/zero-address
// rules as Adapter.ValidateAddress. It is safe to call without an adapter.
func ValidateAddress(address string) error {
	_, err := normalizeAddress(address)
	return err
}

func normalizeAddress(address string) (string, error) {
	if address == "" || address != strings.TrimSpace(address) {
		return "", fmt.Errorf("evm: address is required without surrounding whitespace")
	}
	if len(address) != 42 || !strings.HasPrefix(address, "0x") {
		return "", fmt.Errorf("evm: address must be 0x followed by 40 hex characters")
	}
	raw := address[2:]
	if _, err := hex.DecodeString(raw); err != nil {
		return "", fmt.Errorf("evm: address contains non-hex characters")
	}
	decoded := common.HexToAddress(address)
	if decoded == (common.Address{}) {
		return "", fmt.Errorf("evm: zero address is not a valid wallet address")
	}
	lower := strings.ToLower(raw)
	upper := strings.ToUpper(raw)
	if raw != lower && raw != upper {
		if decoded.Hex() != address {
			return "", fmt.Errorf("evm: invalid EIP-55 checksum")
		}
	}
	return decoded.Hex(), nil
}

// DeriveAddress derives the EIP-55 checksummed address from an
// "evm_private_key" KeyMaterial. Bytes may be the raw 32-byte scalar or its
// 64/66-character hex encoding. Key bytes never appear in errors.
func (a *Adapter) DeriveAddress(material impactproof.KeyMaterial) (string, error) {
	if material.Format != keyFormatEVM {
		return "", fmt.Errorf("evm: unsupported key format %q", material.Format)
	}
	keyBytes, err := parseEVMPrivateKey(material.Bytes)
	if err != nil {
		return "", err
	}
	defer wipe(keyBytes)
	key, err := gethcrypto.ToECDSA(keyBytes)
	if err != nil {
		return "", fmt.Errorf("evm: invalid private key")
	}
	return gethcrypto.PubkeyToAddress(key.PublicKey).Hex(), nil
}

func parseEVMPrivateKey(in []byte) ([]byte, error) {
	if len(in) == 32 {
		out := make([]byte, 32)
		copy(out, in)
		return out, nil
	}
	trimmed := bytes.TrimSpace(in)
	if len(trimmed) == 66 && (bytes.HasPrefix(trimmed, []byte("0x")) || bytes.HasPrefix(trimmed, []byte("0X"))) {
		trimmed = trimmed[2:]
	}
	if len(trimmed) != 64 {
		return nil, fmt.Errorf("evm: private key must be 32 raw bytes or 64 hex characters")
	}
	out := make([]byte, 32)
	if _, err := hex.Decode(out, trimmed); err != nil {
		return nil, fmt.Errorf("evm: private key must be hex encoded")
	}
	return out, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

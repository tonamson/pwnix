package bitcoin

import (
	"context"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"

	"pwnix/internal/impactproof"
)

func paramsForNetwork(network impactproof.Network) (*chaincfg.Params, error) {
	switch network {
	case impactproof.NetworkLabLocal:
		return &chaincfg.RegressionNetParams, nil
	case impactproof.NetworkTestnet:
		return &chaincfg.TestNet3Params, nil
	case impactproof.NetworkMainnet:
		return &chaincfg.MainNetParams, nil
	default:
		return nil, fmt.Errorf("bitcoin: unknown network %q", network)
	}
}

func validateBitcoinAddress(address string, params *chaincfg.Params) error {
	if address == "" || address != strings.TrimSpace(address) {
		return fmt.Errorf("bitcoin: address is required without surrounding whitespace")
	}
	if len(address) > 128 {
		return fmt.Errorf("bitcoin: address exceeds maximum length")
	}
	decoded, err := btcutil.DecodeAddress(address, params)
	if err != nil || decoded == nil {
		return fmt.Errorf("bitcoin: invalid address for configured network")
	}
	if !decoded.IsForNet(params) {
		return fmt.Errorf("bitcoin: address network prefix does not match configured network")
	}
	return nil
}

// ValidateAddressForNetwork validates a Bitcoin address for the supplied
// network (regtest/testnet/mainnet) without requiring an adapter.
func ValidateAddressForNetwork(network impactproof.Network, address string) error {
	params, err := paramsForNetwork(network)
	if err != nil {
		return err
	}
	return validateBitcoinAddress(address, params)
}

// ValidateDestinationAddress validates a Bitcoin address for any supported
// Bitcoin network (mainnet, testnet or regtest).
func ValidateDestinationAddress(address string) error {
	for _, network := range []impactproof.Network{
		impactproof.NetworkMainnet, impactproof.NetworkTestnet, impactproof.NetworkLabLocal,
	} {
		params, err := paramsForNetwork(network)
		if err != nil {
			continue
		}
		if validateBitcoinAddress(address, params) == nil {
			return nil
		}
	}
	return fmt.Errorf("bitcoin: invalid address for supported networks")
}

// ValidateAddress decodes the address with btcsuite using the adapter's
// configured network params and rejects wrong-network prefixes.
func (a *Adapter) ValidateAddress(address string) error {
	if a == nil {
		return fmt.Errorf("bitcoin: adapter is not configured")
	}
	params, err := paramsForNetwork(a.network)
	if err != nil {
		return err
	}
	return validateBitcoinAddress(address, params)
}

// ValidateAddressForNetwork validates an address using the requested network
// and engagement endpoint configuration. It fails closed when the configured
// endpoint expected_chain_id is missing/mismatched or mainnet is disabled.
func (a *Adapter) ValidateAddressForNetwork(ctx context.Context, network impactproof.Network, address string) error {
	if a == nil {
		return fmt.Errorf("bitcoin: adapter is not configured")
	}
	if _, err := a.expectedChainForNetwork(ctx, btcEngagementIDFromContext(ctx), network); err != nil {
		return err
	}
	params, err := paramsForNetwork(network)
	if err != nil {
		return err
	}
	return validateBitcoinAddress(address, params)
}

// DeriveAddressForNetwork derives a Bitcoin address from WIF material using
// the requested network and engagement endpoint configuration.
func (a *Adapter) DeriveAddressForNetwork(ctx context.Context, network impactproof.Network, material impactproof.KeyMaterial) (string, error) {
	if a == nil {
		return "", fmt.Errorf("bitcoin: adapter is not configured")
	}
	if _, err := a.expectedChainForNetwork(ctx, btcEngagementIDFromContext(ctx), network); err != nil {
		return "", err
	}
	params, err := paramsForNetwork(network)
	if err != nil {
		return "", err
	}
	return deriveBitcoinAddressWithParams(material, params)
}

// DeriveAddress decodes a WIF private key and derives the compressed P2PKH
// address for the supported format "bitcoin_wif" (or explicit
// "bitcoin_wif_p2pkh"/"bitcoin_wif_p2wpkh" hints). WIF network must match the
// adapter's configured network. Errors never include WIF material.
func (a *Adapter) DeriveAddress(material impactproof.KeyMaterial) (string, error) {
	if a == nil {
		return "", fmt.Errorf("bitcoin: adapter is not configured")
	}
	params, err := paramsForNetwork(a.network)
	if err != nil {
		return "", err
	}
	return deriveBitcoinAddressWithParams(material, params)
}

func deriveBitcoinAddressWithParams(material impactproof.KeyMaterial, params *chaincfg.Params) (string, error) {
	wantWitness := false
	switch material.Format {
	case "bitcoin_wif", "bitcoin_wif_p2pkh":
	case "bitcoin_wif_p2wpkh":
		wantWitness = true
	default:
		return "", fmt.Errorf("bitcoin: unsupported key format %q", material.Format)
	}
	raw := strings.TrimSpace(string(material.Bytes))
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", fmt.Errorf("bitcoin: WIF key material is malformed")
	}
	wif, err := btcutil.DecodeWIF(raw)
	if err != nil || wif == nil || wif.PrivKey == nil {
		return "", fmt.Errorf("bitcoin: invalid WIF private key")
	}
	if !wif.IsForNet(params) {
		return "", fmt.Errorf("bitcoin: WIF network prefix does not match configured network")
	}
	hash160 := btcutil.Hash160(wif.SerializePubKey())
	if wantWitness {
		addr, err := btcutil.NewAddressWitnessPubKeyHash(hash160, params)
		if err != nil {
			return "", fmt.Errorf("bitcoin: derive P2WPKH address failed")
		}
		return addr.EncodeAddress(), nil
	}
	addr, err := btcutil.NewAddressPubKeyHash(hash160, params)
	if err != nil {
		return "", fmt.Errorf("bitcoin: derive P2PKH address failed")
	}
	return addr.EncodeAddress(), nil
}

package bitcoin

import (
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

// DeriveAddress decodes a WIF private key and derives the compressed P2PKH
// address for the supported format "bitcoin_wif" (or explicit
// "bitcoin_wif_p2pkh"/"bitcoin_wif_p2wpkh" hints). WIF network must match the
// adapter's configured network. Errors never include WIF material.
func (a *Adapter) DeriveAddress(material impactproof.KeyMaterial) (string, error) {
	if a == nil {
		return "", fmt.Errorf("bitcoin: adapter is not configured")
	}
	wantWitness := false
	switch material.Format {
	case "bitcoin_wif", "bitcoin_wif_p2pkh":
	case "bitcoin_wif_p2wpkh":
		wantWitness = true
	default:
		return "", fmt.Errorf("bitcoin: unsupported key format %q", material.Format)
	}
	params, err := paramsForNetwork(a.network)
	if err != nil {
		return "", err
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

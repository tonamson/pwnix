package cryptoproof_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mr-tron/base58"
	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
)

func reencodeExtendedKeyVersion(t *testing.T, key string, version []byte) string {
	t.Helper()
	decoded, err := base58.Decode(key)
	require.NoError(t, err)
	require.Len(t, decoded, 82)
	payload := append([]byte(nil), decoded[:78]...)
	copy(payload[:4], version)
	sum := sha256.Sum256(payload)
	sum2 := sha256.Sum256(sum[:])
	out := append(payload, sum2[:4]...)
	return base58.Encode(out)
}

func encodeWIFForTest(t *testing.T, keyBytes []byte, version byte, compressed bool) string {
	t.Helper()
	require.Len(t, keyBytes, 32)
	payload := []byte{version}
	payload = append(payload, keyBytes...)
	if compressed {
		payload = append(payload, 0x01)
	}
	sum := sha256.Sum256(payload)
	sum2 := sha256.Sum256(sum[:])
	out := append(payload, sum2[:4]...)
	return base58.Encode(out)
}

func TestFormatDetectorsAndDerivation(t *testing.T) {
	sc, svc, eng := newScannerEnv(t)
	_ = svc
	ctx := context.Background()

	t.Run("evm_private_key", func(t *testing.T) {
		res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "evm", Data: fixtureBytes(t, "keys/evm_hex.txt")})
		require.NoError(t, err)
		require.Len(t, res.Findings, 1)
		f := res.Findings[0]
		require.Equal(t, domain.KeyFormatEVMPrivateKey, f.Format)
		require.Equal(t, domain.ChainEVM, f.Chain)
		require.True(t, f.Validated)
		require.Regexp(t, `^0x[0-9a-fA-F]{40}$`, f.Address)
		cap, err := sc.Evidence.Store.GetEvidenceCapture(ctx, f.EvidenceID)
		require.NoError(t, err)
		require.Equal(t, domain.EvidenceKindPrivateKey, cap.Kind)
		require.Equal(t, "evm_private_key", cap.Format)
	})

	t.Run("evm_invalid_zero_and_curve_order", func(t *testing.T) {
		sc2, _, eng2 := newScannerEnv(t)
		zero := "0x" + strings.Repeat("0", 64)
		order := "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
		res, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "bad-evm", Data: []byte(zero + "\n" + order + "\n")})
		require.NoError(t, err)
		require.Empty(t, res.Findings)
		require.Empty(t, res.Captures)
	})

	t.Run("bip39_and_passphrase", func(t *testing.T) {
		sc2, _, eng2 := newScannerEnv(t)
		data := fixtureBytes(t, "keys/bip39.txt")
		plain, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "bip39", Data: data})
		require.NoError(t, err)
		require.Len(t, plain.Findings, 1)
		f := plain.Findings[0]
		require.Equal(t, domain.KeyFormatBIP39Mnemonic, f.Format)
		require.Equal(t, domain.ChainEVM, f.Chain)
		require.Equal(t, "m/44'/60'/0'/0/0", f.DerivationPath)
		require.True(t, f.Validated)
		require.Contains(t, f.ProvenanceJSON, `"derivations"`)
		require.Contains(t, f.ProvenanceJSON, "bitcoin_p2pkh")
		require.Contains(t, f.ProvenanceJSON, "bitcoin_p2wpkh")

		passphrase := "correct horse battery staple synthetic"
		withPass, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "bip39-passphrase", Data: data, Password: passphrase})
		require.NoError(t, err)
		require.Len(t, withPass.Findings, 1)
		pf := withPass.Findings[0]
		require.True(t, pf.Validated)
		require.NotEqual(t, f.Address, pf.Address)
		require.Contains(t, pf.ProvenanceJSON, `"passphrase_used":true`)
		require.Contains(t, pf.ProvenanceJSON, "passphrase_evidence_id")
		require.NotContains(t, pf.ProvenanceJSON, passphrase)
		require.NotContains(t, pf.MaskedPreview, passphrase)
		require.Len(t, withPass.Captures, 2, "mnemonic and passphrase are both target evidence")
		passCap, ok := findCaptureByFormat(withPass.Captures, "generic_secret")
		require.True(t, ok)
		require.Equal(t, domain.EvidenceKindCredential, passCap.Kind)
	})

	t.Run("bip32_xprv_yprv_zprv", func(t *testing.T) {
		sc2, _, eng2 := newScannerEnv(t)
		xprv := "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
		res, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "xprv", Data: []byte("BIP32_XPRV=" + xprv + "\n")})
		require.NoError(t, err)
		require.Len(t, res.Findings, 1)
		xf := res.Findings[0]
		require.Equal(t, domain.KeyFormatBIP32XPRV, xf.Format)
		require.Equal(t, domain.ChainEVM, xf.Chain)
		require.Equal(t, "m/44'/60'/0'/0/0", xf.DerivationPath)
		require.Regexp(t, `^0x[0-9a-fA-F]{40}$`, xf.Address)
		require.True(t, xf.Validated)

		yprv := reencodeExtendedKeyVersion(t, xprv, []byte{0x04, 0x9D, 0x78, 0x78})
		yres, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "yprv", Data: []byte(yprv)})
		require.NoError(t, err)
		require.Len(t, yres.Findings, 1)
		require.Equal(t, domain.KeyFormatBIP32XPRV, yres.Findings[0].Format)
		require.Equal(t, domain.ChainBitcoin, yres.Findings[0].Chain)
		require.Equal(t, "m/49'/0'/0'/0/0", yres.Findings[0].DerivationPath)
		require.True(t, strings.HasPrefix(yres.Findings[0].Address, "3"))

		zprv := reencodeExtendedKeyVersion(t, xprv, []byte{0x04, 0xB2, 0x43, 0x0C})
		zres, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "zprv", Data: []byte(zprv)})
		require.NoError(t, err)
		require.Len(t, zres.Findings, 1)
		require.Equal(t, domain.KeyFormatBIP32XPRV, zres.Findings[0].Format)
		require.Equal(t, domain.ChainBitcoin, zres.Findings[0].Chain)
		require.Equal(t, "m/84'/0'/0'/0/0", zres.Findings[0].DerivationPath)
		require.True(t, strings.HasPrefix(zres.Findings[0].Address, "bc1q"))
	})

	t.Run("bitcoin_wif", func(t *testing.T) {
		sc2, _, eng2 := newScannerEnv(t)
		res, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "wif", Data: fixtureBytes(t, "keys/bitcoin_wif.txt")})
		require.NoError(t, err)
		require.Len(t, res.Findings, 1)
		f := res.Findings[0]
		require.Equal(t, domain.KeyFormatBitcoinWIF, f.Format)
		require.Equal(t, domain.ChainBitcoin, f.Chain)
		require.Equal(t, "p2pkh", f.DerivationPath)
		require.True(t, strings.HasPrefix(f.Address, "1"))
		require.True(t, f.Validated)

		keyBytes, err := hex.DecodeString("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
		require.NoError(t, err)
		compressed := encodeWIFForTest(t, keyBytes, 0x80, true)
		cres, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "wif-compressed", Data: []byte(compressed)})
		require.NoError(t, err)
		require.Len(t, cres.Findings, 1)
		require.True(t, strings.HasPrefix(cres.Findings[0].Address, "1"))
		require.Contains(t, cres.Findings[0].ProvenanceJSON, `"p2wpkh"`)
		require.Contains(t, cres.Findings[0].ProvenanceJSON, `"bc1q`)

		testnet := encodeWIFForTest(t, keyBytes, 0xEF, true)
		tres, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "wif-testnet", Data: []byte(testnet)})
		require.NoError(t, err)
		require.Len(t, tres.Findings, 1)
		require.Contains(t, tres.Findings[0].ProvenanceJSON, `"p2wpkh"`)
		require.Contains(t, tres.Findings[0].ProvenanceJSON, `"tb1q`)
	})

	t.Run("solana_keypair_json_and_base58", func(t *testing.T) {
		sc2, _, eng2 := newScannerEnv(t)
		raw := fixtureBytes(t, "keys/solana_keypair.json")
		res, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "solana-json", Data: raw})
		require.NoError(t, err)
		require.Len(t, res.Findings, 1)
		f := res.Findings[0]
		require.Equal(t, domain.KeyFormatSolanaKeypair, f.Format)
		require.Equal(t, domain.ChainSolana, f.Chain)
		require.True(t, f.Validated)
		require.NotEmpty(t, f.Address)

		var ints []int
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &ints))
		secret := make([]byte, len(ints))
		for i, v := range ints {
			secret[i] = byte(v)
		}
		b58 := base58.Encode(secret)
		bres, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "solana-base58", Data: []byte("SOLANA_SECRET=" + b58)})
		require.NoError(t, err)
		require.Len(t, bres.Findings, 1)
		require.Equal(t, domain.KeyFormatSolanaKeypair, bres.Findings[0].Format)
		require.Equal(t, f.Address, bres.Findings[0].Address)
	})

	t.Run("flags_exact_bytes_and_product_prefixes", func(t *testing.T) {
		sc2, _, eng2 := newScannerEnv(t)
		res, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "flag", Data: fixtureBytes(t, "keys/flag.txt")})
		require.NoError(t, err)
		require.Len(t, res.Findings, 1)
		f := res.Findings[0]
		require.Equal(t, domain.KeyFormatCTFFlag, f.Format)
		require.Equal(t, domain.EvidenceKindFlag, mustCapture(t, sc2, f.EvidenceID).Kind)
		cap := mustCapture(t, sc2, f.EvidenceID)
		require.Equal(t, sha256Ref([]byte("flag{v5_t4_synthetic_flag_7c2a}")), cap.PlaintextSHA256)

		scProd := &cryptoproof.Scanner{Evidence: sc2.Evidence, Now: sc.Now, FlagPrefixes: []string{"PROD"}}
		pres, err := scProd.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "product-flag", Data: []byte("x PROD{v5_t4_product_flag_1234} y")})
		require.NoError(t, err)
		require.Len(t, pres.Findings, 1)
		require.Equal(t, domain.KeyFormatProductFlag, pres.Findings[0].Format)
		cap = mustCapture(t, scProd, pres.Findings[0].EvidenceID)
		require.Equal(t, domain.EvidenceKindFlag, cap.Kind)
		require.Equal(t, "product_flag", cap.Format)

		// Explicit configured prefix via KindHint also works.
		hres, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "hint-flag", KindHint: "flag:ACME", Data: []byte("ACME{v5_t4_hint_flag_5678}")})
		require.NoError(t, err)
		require.Len(t, hres.Findings, 1)
		require.Equal(t, domain.KeyFormatProductFlag, hres.Findings[0].Format)
	})

	t.Run("generic_secret_requires_explicit_hint", func(t *testing.T) {
		sc2, _, eng2 := newScannerEnv(t)
		data := []byte("API_KEY_ABCDEF0123456789 and TOKEN_12345678\n")
		noHint, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "generic", Data: data})
		require.NoError(t, err)
		require.Empty(t, noHint.Findings, "generic_secret must not over-capture without explicit hint")

		scGeneric := &cryptoproof.Scanner{
			Evidence: sc2.Evidence, Now: sc.Now,
			GenericSecretRules: []cryptoproof.GenericSecretRule{{Name: "api_key", Pattern: `API_KEY_[A-Z0-9]{16}`}},
		}
		hinted, err := scGeneric.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "generic", KindHint: "generic_secret", Data: data})
		require.NoError(t, err)
		require.Len(t, hinted.Findings, 1)
		require.Equal(t, domain.KeyFormatGenericSecret, hinted.Findings[0].Format)
		cap := mustCapture(t, scGeneric, hinted.Findings[0].EvidenceID)
		require.Equal(t, domain.EvidenceKindCredential, cap.Kind)
		require.Equal(t, "generic_secret", cap.Format)
		require.Equal(t, sha256Ref([]byte("API_KEY_ABCDEF0123456789")), cap.PlaintextSHA256)

		inline, err := sc2.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "generic", KindHint: `generic_secret:TOKEN_[0-9]{8}`, Data: data})
		require.NoError(t, err)
		require.Len(t, inline.Findings, 1)
		require.Equal(t, domain.KeyFormatGenericSecret, inline.Findings[0].Format)
	})
}

func TestWalletDatDetectionBlockedWithoutFakeKeys(t *testing.T) {
	sc, _, eng := newScannerEnv(t)
	ctx := context.Background()
	makeWallet := func(encrypted bool) []byte {
		b := make([]byte, 256)
		copy(b[12:16], []byte{0x61, 0x15, 0x06, 0x00})
		binary.LittleEndian.PutUint32(b[16:20], 9)
		if encrypted {
			copy(b[40:], []byte("mkey-encrypted-synthetic-marker"))
		}
		return b
	}

	enc := makeWallet(true)
	res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet.dat", Data: enc})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	f := res.Findings[0]
	require.Equal(t, domain.KeyFormatBitcoinWalletDat, f.Format)
	require.Equal(t, domain.ChainBitcoin, f.Chain)
	require.False(t, f.Validated)
	require.Equal(t, "blocked:wallet_dat_encrypted", f.ValidationError)
	require.Empty(t, f.Address)
	cap := mustCapture(t, sc, f.EvidenceID)
	require.Equal(t, domain.EvidenceKindKeystore, cap.Kind)
	require.Equal(t, "bitcoin_wallet_dat", cap.Format)
	require.Contains(t, f.ProvenanceJSON, "original_sha256")
	require.Contains(t, f.ProvenanceJSON, `"parser_verified":false`)
	originalSHA := sha256.Sum256(enc)
	require.Contains(t, f.ProvenanceJSON, hex.EncodeToString(originalSHA[:]))

	plain := makeWallet(false)
	pres, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet-plain.dat", Data: plain})
	require.NoError(t, err)
	require.Len(t, pres.Findings, 1)
	require.False(t, pres.Findings[0].Validated)
	require.Equal(t, "blocked:wallet_dat_encrypted", pres.Findings[0].ValidationError)
	require.Contains(t, pres.Findings[0].ProvenanceJSON, `"parser_verified":false`)
	require.Contains(t, pres.Findings[0].ProvenanceJSON, `"encrypted":false`)
}

func mustCapture(t *testing.T, sc *cryptoproof.Scanner, id string) domain.EvidenceCapture {
	t.Helper()
	cap, err := sc.Evidence.Store.GetEvidenceCapture(context.Background(), id)
	require.NoError(t, err)
	return *cap
}

func findCaptureByFormat(caps []domain.EvidenceCapture, format string) (domain.EvidenceCapture, bool) {
	for _, c := range caps {
		if c.Format == format {
			return c, true
		}
	}
	return domain.EvidenceCapture{}, false
}

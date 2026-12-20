package cryptoproof_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
)

const testKeystorePrivateKeyHex = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"

func makeTestKeystore(t *testing.T) ([]byte, string) {
	t.Helper()
	keyBytes, err := hex.DecodeString(testKeystorePrivateKeyHex)
	require.NoError(t, err)
	priv, err := crypto.ToECDSA(keyBytes)
	require.NoError(t, err)
	password := "v5-t4-same-target-password"
	key := &keystore.Key{
		Id:         uuid.New(),
		Address:    crypto.PubkeyToAddress(priv.PublicKey),
		PrivateKey: priv,
	}
	ks, err := keystore.EncryptKey(key, password, keystore.LightScryptN, keystore.LightScryptP)
	require.NoError(t, err)
	return ks, password
}

func TestKeystoreDecryptOnlyWithSameTargetPassword(t *testing.T) {
	sc, _, eng := newScannerEnv(t)
	ctx := context.Background()
	ks, password := makeTestKeystore(t)

	res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet/keystore.json", Data: ks})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	require.Equal(t, "evm_keystore", string(res.Findings[0].Format))
	require.Equal(t, "blocked", res.Findings[0].ValidationError)
	require.False(t, res.Findings[0].Validated)
	require.Empty(t, res.Findings[0].Address)
	require.NotEmpty(t, res.Findings[0].EvidenceID)
	require.Contains(t, res.Findings[0].ProvenanceJSON, "passphrase_required")
	blockedCap := mustCapture(t, sc, res.Findings[0].EvidenceID)
	require.Equal(t, domain.EvidenceKindKeystore, blockedCap.Kind)
	require.Equal(t, "evm_keystore", blockedCap.Format)

	res, err = sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet/keystore.json", Data: ks, Password: password})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	require.True(t, res.Findings[0].Validated)
	require.NotEmpty(t, res.Findings[0].Address)
	require.Equal(t, "", res.Findings[0].ValidationError)
	require.Equal(t, domain.ChainEVM, res.Findings[0].Chain)
	keyBytes, err := hex.DecodeString(testKeystorePrivateKeyHex)
	require.NoError(t, err)
	priv, err := crypto.ToECDSA(keyBytes)
	require.NoError(t, err)
	require.Equal(t, crypto.PubkeyToAddress(priv.PublicKey).Hex(), res.Findings[0].Address)
	require.Contains(t, res.Findings[0].ProvenanceJSON, `"passphrase_used":true`)
	require.Contains(t, res.Findings[0].ProvenanceJSON, "passphrase_evidence_id")
	require.NotContains(t, res.Findings[0].ProvenanceJSON, password)
	out, err := json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(out), password)
	passCap, ok := findCaptureByFormat(res.Captures, "generic_secret")
	require.True(t, ok)
	require.Equal(t, domain.EvidenceKindCredential, passCap.Kind)
	require.NotContains(t, passCap.MaskedPreview, password)

	// Wrong password is blocked/failed with no key material and no raw leak.
	wrong := "definitely-wrong-password-v5t4"
	res, err = sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet/keystore.json", Data: ks, Password: wrong})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	require.False(t, res.Findings[0].Validated)
	require.Contains(t, res.Findings[0].ValidationError, "blocked")
	require.Empty(t, res.Findings[0].Address)
	out, err = json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(out), wrong)

	// Scrypt bounds are checked before any KDF work is attempted.
	var doc map[string]any
	require.NoError(t, json.Unmarshal(ks, &doc))
	cryptoObj, ok := doc["crypto"].(map[string]any)
	require.True(t, ok)
	kdfParams, ok := cryptoObj["kdfparams"].(map[string]any)
	require.True(t, ok)
	kdfParams["r"] = float64(64)
	tooBig, err := json.Marshal(doc)
	require.NoError(t, err)
	res, err = sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet/big-params.json", Data: tooBig, Password: password})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	require.False(t, res.Findings[0].Validated)
	require.True(t, strings.Contains(res.Findings[0].ValidationError, "blocked"), res.Findings[0].ValidationError)
	require.Contains(t, res.Findings[0].ValidationError, "kdf_parameters_out_of_bounds")
}

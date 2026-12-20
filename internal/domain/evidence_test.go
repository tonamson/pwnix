package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	evidenceTestHashA = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	evidenceTestHashB = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	evidenceTestHashC = "sha256:" + "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func TestEvidenceCaptureValidationAndClasses(t *testing.T) {
	c := EvidenceCapture{
		ID: "cap-1", EngagementID: "eng-1",
		Class: SecretClassTargetEvidence, OriginClass: SecretClassTargetEvidence,
		Kind: EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "app/config.json", ArtifactID: "art-1",
		PlaintextSHA256: evidenceTestHashA, CiphertextSHA256: evidenceTestHashB,
		SizeBytes: 64, MaskedPreview: "0x4c08…2318", RawReadable: true,
		CapturedAt: time.Now().UTC(),
	}
	require.NoError(t, c.Validate())

	c.Class = SecretClassOperator
	err := c.Validate()
	require.Error(t, err, "operator-class values are never captured as evidence")
	require.Contains(t, err.Error(), "operator-class values are never captured as evidence")

	c.Class = SecretClassLabSeed
	err = c.Validate()
	require.Error(t, err, "lab seed requires origin/class consistency and explicit promotion state")
	require.Contains(t, err.Error(), "lab seed requires origin/class consistency and explicit promotion state")

	// A consistent lab seed capture is valid only when masked and not raw
	// readable.
	seed := c
	seed.OriginClass = SecretClassLabSeed
	seed.RawReadable = false
	seed.AccessPolicy = "masked"
	seed.Kind = EvidenceKindCredential
	seed.Format = string(KeyFormatGenericSecret)
	require.NoError(t, seed.Validate())

	seed.RawReadable = true
	require.Error(t, seed.Validate())
	seed.RawReadable = false
	seed.Exempt = true
	require.Error(t, seed.Validate())
	seed.Exempt = false
	seed.AccessPolicy = "evidence_raw:read"
	require.Error(t, seed.Validate())

	// Promotion keeps origin_class=lab_seed and requires an explicit promotion
	// provenance marker.
	promoted := c
	promoted.Class = SecretClassTargetEvidence
	promoted.OriginClass = SecretClassLabSeed
	promoted.RawReadable = true
	promoted.Kind = EvidenceKindCredential
	promoted.Format = string(KeyFormatGenericSecret)
	require.Error(t, promoted.Validate())
	promoted.ProvenanceJSON = `{"promoted_from_lab_seed":true,"lab_id":"lab-1"}`
	require.NoError(t, promoted.Validate())
	promoted.ProvenanceJSON = `{"promoted_from":"lab_seed"}`
	require.NoError(t, promoted.Validate())

	// Required IDs/hashes, UTC timestamps, class/format consistency and kind
	// vocabulary are strict.
	bad := c
	bad.Class = SecretClassTargetEvidence
	bad.OriginClass = SecretClassTargetEvidence
	bad.Kind = EvidenceKindPrivateKey
	bad.Format = "evm_private_key"
	bad.ID = ""
	require.Error(t, bad.Validate())
	bad = c
	bad.Class = SecretClassTargetEvidence
	bad.OriginClass = SecretClassTargetEvidence
	bad.Kind = EvidenceKindPrivateKey
	bad.Format = "evm_private_key"
	bad.PlaintextSHA256 = "sha256:xyz"
	require.Error(t, bad.Validate())
	bad.CiphertextSHA256 = strings.Repeat("a", 64)
	require.Error(t, bad.Validate())
	bad = c
	bad.Class = SecretClassTargetEvidence
	bad.OriginClass = SecretClassTargetEvidence
	bad.Kind = EvidenceKindPrivateKey
	bad.Format = "evm_private_key"
	bad.SizeBytes = -1
	require.Error(t, bad.Validate())
	bad = c
	bad.Class = SecretClassTargetEvidence
	bad.OriginClass = SecretClassTargetEvidence
	bad.Kind = EvidenceKindPrivateKey
	bad.Format = "evm_private_key"
	bad.CapturedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.FixedZone("UTC+1", 3600))
	require.Error(t, bad.Validate())
	bad = c
	bad.Class = SecretClassTargetEvidence
	bad.OriginClass = SecretClassTargetEvidence
	bad.Kind = EvidenceKindPrivateKey
	bad.Format = "text"
	require.Error(t, bad.Validate())
	bad.Format = "evm_keystore"
	require.Error(t, bad.Validate())
	bad.Format = string(KeyFormatGenericSecret)
	require.Error(t, bad.Validate(), "key material kinds must not use generic_secret")
	bad.Format = ""
	require.Error(t, bad.Validate(), "key material kinds require an explicit concrete format")
	bad = c
	bad.Class = SecretClassTargetEvidence
	bad.OriginClass = SecretClassTargetEvidence
	bad.Kind = EvidenceKindScreenshot
	bad.Format = "generic_secret"
	require.Error(t, bad.Validate())

	// Concrete key formats are accepted only for their matching key kind.
	keyFormats := []struct {
		kind   EvidenceKind
		format KeyFormat
	}{
		{EvidenceKindPrivateKey, KeyFormatEVMPrivateKey},
		{EvidenceKindPrivateKey, KeyFormatBIP32XPRV},
		{EvidenceKindMnemonic, KeyFormatBIP39Mnemonic},
		{EvidenceKindKeystore, KeyFormatEVMKeystore},
		{EvidenceKindKeystore, KeyFormatBitcoinWalletDat},
		{EvidenceKindWIF, KeyFormatBitcoinWIF},
		{EvidenceKindSolanaKeypair, KeyFormatSolanaKeypair},
	}
	for _, tc := range keyFormats {
		valid := c
		valid.Class = SecretClassTargetEvidence
		valid.OriginClass = SecretClassTargetEvidence
		valid.Kind = tc.kind
		valid.Format = string(tc.format)
		require.NoError(t, valid.Validate(), "%s/%s", tc.kind, tc.format)
	}
	// Non-key kinds use their closed kind→format vocabulary: flags reject
	// arbitrary pattern-valid strings, while explicit non-key formats work.
	flag := c
	flag.Class = SecretClassTargetEvidence
	flag.OriginClass = SecretClassTargetEvidence
	flag.Kind = EvidenceKindFlag
	flag.Format = "text"
	require.Error(t, flag.Validate())
	flag.Format = string(KeyFormatCTFFlag)
	require.NoError(t, flag.Validate())
	flag.Format = string(KeyFormatProductFlag)
	require.NoError(t, flag.Validate())
	flag.Format = string(KeyFormatGenericSecret)
	require.Error(t, flag.Validate())
	cred := c
	cred.Class = SecretClassTargetEvidence
	cred.OriginClass = SecretClassTargetEvidence
	cred.Kind = EvidenceKindCredential
	cred.Format = string(KeyFormatGenericSecret)
	require.NoError(t, cred.Validate())
	cred.Format = "text"
	require.Error(t, cred.Validate())
	msg := c
	msg.Class = SecretClassTargetEvidence
	msg.OriginClass = SecretClassTargetEvidence
	msg.Kind = EvidenceKindMessage
	msg.Format = "json"
	require.NoError(t, msg.Validate())
	msg.Format = "bip39_mnemonic"
	require.Error(t, msg.Validate())
	bad = c
	bad.Class = SecretClassTargetEvidence
	bad.OriginClass = SecretClassTargetEvidence
	bad.Kind = EvidenceKindPrivateKey
	bad.Format = "evm_private_key"
	bad.ProvenanceJSON = "[1]"
	require.Error(t, bad.Validate())
}

func TestEvidenceKindMappingAndAccessHelpers(t *testing.T) {
	for _, kind := range []EvidenceKind{
		EvidenceKindPrivateKey, EvidenceKindMnemonic, EvidenceKindKeystore,
		EvidenceKindWIF, EvidenceKindSolanaKeypair, EvidenceKindFlag,
		EvidenceKindCredential, EvidenceKindSessionToken, EvidenceKindDBDump,
		EvidenceKindSourceDump, EvidenceKindEnvDump, EvidenceKindMessage,
		EvidenceKindWalletBalance, EvidenceKindTxProof, EvidenceKindOther,
	} {
		require.True(t, kind.ValidCryptoEvidenceKind(), kind)
		require.True(t, ValidCryptoEvidenceKind(kind), kind)
		require.True(t, TargetEvidenceKindForCrypto(kind).ValidTargetEvidenceKind(), kind)
	}
	require.False(t, EvidenceKindScreenshot.ValidCryptoEvidenceKind())
	// V4's closed vocabulary stays unchanged: the new V5 names are not V4
	// target evidence kinds, while mapped V4 synonyms are.
	require.True(t, EvidenceKindSeedPhrase.ValidTargetEvidenceKind())
	require.False(t, EvidenceKindMnemonic.ValidTargetEvidenceKind())
	require.False(t, EvidenceKindWIF.ValidTargetEvidenceKind())
	require.False(t, EvidenceKindCredential.ValidTargetEvidenceKind())

	mapping := map[EvidenceKind]EvidenceKind{
		EvidenceKindMnemonic:      EvidenceKindSeedPhrase,
		EvidenceKindWIF:           EvidenceKindPrivateKey,
		EvidenceKindSolanaKeypair: EvidenceKindPrivateKey,
		EvidenceKindCredential:    EvidenceKindAuthToken,
		EvidenceKindMessage:       EvidenceKindPrivateMessage,
		EvidenceKindWalletBalance: EvidenceKindCryptoBalance,
		EvidenceKindPrivateKey:    EvidenceKindPrivateKey,
		EvidenceKindOther:         EvidenceKindOther,
	}
	for v5, v4 := range mapping {
		require.Equal(t, v4, TargetEvidenceKindForCrypto(v5), v5)
	}
	require.Equal(t, EvidenceKindMnemonic, CryptoEvidenceKindForTarget(EvidenceKindSeedPhrase))
	require.Equal(t, EvidenceKindCredential, CryptoEvidenceKindForTarget(EvidenceKindAuthToken))
	require.Equal(t, EvidenceKindMessage, CryptoEvidenceKindForTarget(EvidenceKindPrivateMessage))
	require.Equal(t, EvidenceKindWalletBalance, CryptoEvidenceKindForTarget(EvidenceKindCryptoBalance))
	require.Equal(t, EvidenceKindOther, CryptoEvidenceKindForTarget(EvidenceKindReceipt))

	// Additive EvidenceAccessLog validation accepts V5 fields and mapped actions.
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	logEntry := EvidenceAccessLog{
		EvidenceID: "cap-1", CaptureID: "cap-1", Actor: "op-1",
		Action: EvidenceAccessRawRead, Purpose: EvidencePurposeUIReveal,
		Allowed: true, Reason: "operator reveal", V5Action: "read_raw",
		CreatedAt: now,
	}
	require.NoError(t, logEntry.Validate())
	mappedLog := logEntry
	mappedLog.Action = "read_raw"
	require.NoError(t, mappedLog.Validate())
	mappedLog.V5Action = ""
	require.Error(t, mappedLog.Validate())
	mappedLog.V5Action = "read_raw"
	mappedLog.Purpose = "bogus"
	require.Error(t, mappedLog.Validate())
	captureOnly := logEntry
	captureOnly.EvidenceID = ""
	require.NoError(t, captureOnly.Validate(), "capture_id-only log entry validates; stores populate evidence_id")
	mismatch := logEntry
	mismatch.EvidenceID = "cap-1"
	mismatch.CaptureID = "cap-other"
	require.Error(t, mismatch.Validate(), "evidence_id/capture_id mismatch is rejected")

	// Exemptions fail closed on expiry/revocation and validate bindings.
	ex := EvidenceExemption{
		ID: "ex-1", CaptureID: "cap-1", ArtifactID: "art-1",
		ContentSHA256: evidenceTestHashA, Scope: EvidenceScopeUI,
		Reason: "operator reveal", ApprovedBy: "op-1",
		ApprovedAt: now, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	require.NoError(t, ex.Validate())
	require.True(t, ex.ActiveAt(now.Add(30*time.Minute)))
	require.False(t, ex.ActiveAt(now.Add(2*time.Hour)))
	ex.Scope = "bogus"
	require.Error(t, ex.Validate())
	ex.Scope = EvidenceScopePrompt
	ex.ContentSHA256 = "sha256:bad"
	require.Error(t, ex.Validate())

	// Custody hash formula matches spec 7.2 and is deterministic.
	artifactHash := evidenceTestHashC
	t1 := now.Add(2 * time.Second)
	got := EvidenceCustodyHash(GenesisCustodyHash, EvidenceCustodyCaptured, "cap-1", artifactHash, t1)
	h := sha256.Sum256([]byte(strings.Join([]string{
		GenesisCustodyHash, string(EvidenceCustodyCaptured), "cap-1", artifactHash,
		t1.UTC().Format(time.RFC3339Nano),
	}, "\n")))
	want := hex.EncodeToString(h[:])
	require.Equal(t, want, got)
	require.Len(t, got, 64)
	require.Equal(t, GenesisCustodyHash, strings.Repeat("0", 64))

	entry := EvidenceCustodyEntry{
		ID: "cust-1", EngagementID: "eng-1", CaptureID: "cap-1",
		Action: EvidenceCustodyCaptured, Actor: "op-1",
		ArtifactID: "art-1", ArtifactSHA256: artifactHash,
		HashPrev: GenesisCustodyHash, Hash: got,
		MetadataJSON: `{"source":"capture"}`, CreatedAt: t1,
	}
	require.NoError(t, entry.Validate())
	entry.Action = "imported"
	require.Error(t, entry.Validate())
}

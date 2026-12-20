package cryptoproof_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	testOperatorSentinel = "OPERATOR_SECRET_SENTINEL_V5_T4_a1b2c3d4e5f6"
	testNowRFC3339       = "2026-12-21T10:00:00Z"
)

type testEnv struct {
	t         *testing.T
	ctx       context.Context
	dir       string
	dbPath    string
	st        *store.Store
	sealer    *secrets.Sealer
	artifacts *artifacts.Store
	redactor  *vault.Redactor
	verifySvc *verify.Service
	svc       *evidence.Service
	now       time.Time
	nowFn     func() time.Time
	idMu      sync.Mutex
	idSeq     int
}

func (e *testEnv) nextID() string {
	e.idMu.Lock()
	defer e.idMu.Unlock()
	e.idSeq++
	return fmt.Sprintf("cap_v5t4_%04d", e.idSeq)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x54}, 32))
	require.NoError(t, err)
	now, err := time.Parse(time.RFC3339, testNowRFC3339)
	require.NoError(t, err)
	nowFn := func() time.Time { return now }
	redactor := vault.NewRedactor()
	redactor.AddSecret(testOperatorSentinel)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	env := &testEnv{
		t: t, ctx: ctx, dir: dir, dbPath: dbPath, st: st, sealer: sealer,
		artifacts: artStore, redactor: redactor, verifySvc: verifySvc,
		now: now, nowFn: nowFn,
	}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = artStore
	registry.Sealer = sealer
	registry.Now = nowFn
	env.svc = &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: nowFn, NewID: env.nextID,
	}
	return env
}

func newEvidenceService(t *testing.T) (*evidence.Service, *store.Store) {
	t.Helper()
	env := newTestEnv(t)
	return env.svc, env.st
}

func seedEngagement(t *testing.T, st *store.Store) domain.Engagement {
	t.Helper()
	return seedEngagementWithID(t, st, "eng-v5t4")
}

func seedEngagementWithID(t *testing.T, st *store.Store, id string) domain.Engagement {
	t.Helper()
	now, err := time.Parse(time.RFC3339, testNowRFC3339)
	require.NoError(t, err)
	eng := domain.Engagement{
		ID: id, Name: "V5 Task 4 crypto discovery", Client: "owner",
		AuthorizedBy: "owner", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), eng))
	return eng
}

func newScannerEnv(t *testing.T) (*cryptoproof.Scanner, *evidence.Service, domain.Engagement) {
	t.Helper()
	env := newTestEnv(t)
	eng := seedEngagement(t, env.st)
	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
	return sc, env.svc, eng
}

func fixtureBytes(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(rel)))
	require.NoError(t, err)
	return data
}

func sha256Ref(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func findingByFormat(findings []domain.CryptoWalletFinding, format domain.KeyFormat) (domain.CryptoWalletFinding, bool) {
	for _, f := range findings {
		if f.Format == format {
			return f, true
		}
	}
	return domain.CryptoWalletFinding{}, false
}

func TestKeyDiscoveryAllFormatsAndEvidence(t *testing.T) {
	svc, st := newEvidenceService(t)
	eng := seedEngagement(t, st)
	sc := &cryptoproof.Scanner{Evidence: svc}
	ctx := context.Background()
	data := fixtureBytes(t, "keys/all.txt")
	res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "fixture", ArtifactID: "art-1", Data: data})
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(res.Findings), 5)

	formats := map[string]bool{}
	for _, f := range res.Findings {
		formats[string(f.Format)] = true
	}
	require.True(t, formats["evm_private_key"])
	require.True(t, formats["bip39_mnemonic"])
	require.True(t, formats["bitcoin_wif"])
	require.True(t, formats["solana_keypair"])
	require.True(t, formats["ctf_flag"])
	require.True(t, formats["bip32_xprv"])

	expectedKind := map[domain.KeyFormat]domain.EvidenceKind{
		domain.KeyFormatEVMPrivateKey: domain.EvidenceKindPrivateKey,
		domain.KeyFormatBIP39Mnemonic: domain.EvidenceKindMnemonic,
		domain.KeyFormatBitcoinWIF:    domain.EvidenceKindWIF,
		domain.KeyFormatSolanaKeypair: domain.EvidenceKindSolanaKeypair,
		domain.KeyFormatBIP32XPRV:     domain.EvidenceKindPrivateKey,
		domain.KeyFormatCTFFlag:       domain.EvidenceKindFlag,
		domain.KeyFormatProductFlag:   domain.EvidenceKindFlag,
	}
	for _, f := range res.Findings {
		require.NotEmpty(t, f.EvidenceID)
		require.NotContains(t, f.MaskedPreview, "4c0883a69102937d")
		require.NotContains(t, f.MaskedPreview, "abandon abandon")
		require.NotContains(t, f.MaskedPreview, "5HueCGU8")
		require.NotContains(t, f.MaskedPreview, "xprv9s21")
		require.True(t, f.Validated, "format %s should validate", f.Format)
		require.Empty(t, f.ValidationError)
		require.Len(t, f.KeyFingerprint, 32)
		require.True(t, strings.HasPrefix(f.RawSHA256, "sha256:"))
		require.Len(t, strings.TrimPrefix(f.RawSHA256, "sha256:"), 64)

		stored, err := st.GetCryptoWalletFinding(ctx, f.ID)
		require.NoError(t, err)
		require.Equal(t, f.EvidenceID, stored.EvidenceID)
		require.Equal(t, f.KeyFingerprint, stored.KeyFingerprint)
		require.Equal(t, f.RawSHA256, stored.RawSHA256)

		cap, err := st.GetEvidenceCapture(ctx, f.EvidenceID)
		require.NoError(t, err)
		require.Equal(t, domain.SecretClassTargetEvidence, cap.Class)
		require.Equal(t, domain.SecretClassTargetEvidence, cap.OriginClass)
		require.Equal(t, string(f.Format), cap.Format)
		require.Equal(t, expectedKind[f.Format], cap.Kind)
		require.Equal(t, f.KeyFingerprint, cap.KeyFingerprint)
		require.True(t, cap.RawReadable)
		require.NotEmpty(t, cap.ArtifactID)
		require.Equal(t, strings.TrimPrefix(cap.PlaintextSHA256, "sha256:"), strings.TrimPrefix(f.RawSHA256, "sha256:"))
		exemptions, err := st.ListEvidenceExemptions(ctx, cap.ID)
		require.NoError(t, err)
		require.Empty(t, exemptions, "scanner must not auto-grant exemptions")
		// Raw evidence is not readable without an active exemption.
		_, err = svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
		require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
	}
	require.GreaterOrEqual(t, len(res.Captures), 5)

	evmFinding, ok := findingByFormat(res.Findings, domain.KeyFormatEVMPrivateKey)
	require.True(t, ok)
	require.Equal(t, domain.ChainEVM, evmFinding.Chain)
	require.Regexp(t, `^0x[0-9a-fA-F]{40}$`, evmFinding.Address)
	evmRaw := []byte("0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
	require.Equal(t, sha256Ref(evmRaw), evmFinding.RawSHA256)

	wifFinding, ok := findingByFormat(res.Findings, domain.KeyFormatBitcoinWIF)
	require.True(t, ok)
	require.Equal(t, domain.ChainBitcoin, wifFinding.Chain)
	require.NotEmpty(t, wifFinding.Address)

	mnemonicFinding, ok := findingByFormat(res.Findings, domain.KeyFormatBIP39Mnemonic)
	require.True(t, ok)
	require.Equal(t, domain.ChainEVM, mnemonicFinding.Chain)
	require.NotEmpty(t, mnemonicFinding.Address)
	require.Equal(t, "m/44'/60'/0'/0/0", mnemonicFinding.DerivationPath)

	solFinding, ok := findingByFormat(res.Findings, domain.KeyFormatSolanaKeypair)
	require.True(t, ok)
	require.Equal(t, domain.ChainSolana, solFinding.Chain)
	require.NotEmpty(t, solFinding.Address)
	require.NotEqual(t, "a40cfc0ee4898645c0bcb815982b2da8e75d60ee967687f7ac1336ea67a05734", solFinding.Address)
}

func TestDedupeByFingerprintAndSource(t *testing.T) {
	svc, st := newEvidenceService(t)
	eng := seedEngagement(t, st)
	sc := &cryptoproof.Scanner{Evidence: svc}
	ctx := context.Background()
	data := fixtureBytes(t, "keys/evm_hex.txt")

	reqA := cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "source-a", Path: "config/key.env", Data: data}
	first, err := sc.ScanBytes(ctx, reqA)
	require.NoError(t, err)
	require.Len(t, first.Findings, 1)
	fp := first.Findings[0].KeyFingerprint
	require.Len(t, fp, 32)
	firstCaptureID := first.Findings[0].EvidenceID
	require.NotEmpty(t, firstCaptureID)
	capturesAfterFirst, err := st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, capturesAfterFirst, 1)

	// Same key, same source => one canonical finding and no duplicate capture.
	second, err := sc.ScanBytes(ctx, reqA)
	require.NoError(t, err)
	require.Len(t, second.Findings, 1)
	require.Equal(t, first.Findings[0].ID, second.Findings[0].ID)
	require.Equal(t, first.Findings[0].EvidenceID, second.Findings[0].EvidenceID)
	require.Equal(t, fp, second.Findings[0].KeyFingerprint)
	capturesAfterSecond, err := st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, capturesAfterSecond, 1)

	// Same key, different source => separate source row/capture sharing fingerprint.
	reqB := cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "source-b", Path: "backup/key.env", Data: data}
	third, err := sc.ScanBytes(ctx, reqB)
	require.NoError(t, err)
	require.Len(t, third.Findings, 1)
	require.NotEqual(t, first.Findings[0].ID, third.Findings[0].ID)
	require.NotEqual(t, first.Findings[0].EvidenceID, third.Findings[0].EvidenceID)
	require.NotEqual(t, first.Findings[0].SourceRef, third.Findings[0].SourceRef)
	require.Equal(t, fp, third.Findings[0].KeyFingerprint)
	require.Equal(t, first.Findings[0].RawSHA256, third.Findings[0].RawSHA256)

	findings, err := st.ListCryptoWalletFindings(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, findings, 2)
	capturesAfterThird, err := st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, capturesAfterThird, 2)

	cfg1, err := st.GetCryptoProofConfig(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, cfg1.FingerprintSalt, 32)
	require.Equal(t, domain.NetworkLabLocal, cfg1.DefaultNetwork)
	require.False(t, cfg1.MainnetEnabled)

	// Per-engagement salt isolation: same key yields a different fingerprint.
	eng2 := seedEngagementWithID(t, st, "eng-v5t4-second")
	other, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "source-a", Path: "config/key.env", Data: data})
	require.NoError(t, err)
	require.Len(t, other.Findings, 1)
	cfg2, err := st.GetCryptoProofConfig(ctx, eng2.ID)
	require.NoError(t, err)
	require.Len(t, cfg2.FingerprintSalt, 32)
	require.NotEqual(t, cfg1.FingerprintSalt, cfg2.FingerprintSalt)
	require.NotEqual(t, fp, other.Findings[0].KeyFingerprint)
	require.Equal(t, first.Findings[0].RawSHA256, other.Findings[0].RawSHA256)
}

func TestInvalidKeyChecksumRejected(t *testing.T) {
	svc, st := newEvidenceService(t)
	eng := seedEngagement(t, st)
	sc := &cryptoproof.Scanner{Evidence: svc}
	ctx := context.Background()

	badMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	badWIF := "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTK"
	badXprv := "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHj"
	// Invalid Solana keypair: valid JSON array of 64 bytes but trailing public key mismatched.
	sol := fixtureBytes(t, "keys/solana_keypair.json")
	badSol := []byte(strings.TrimSpace(string(sol)))
	require.True(t, strings.HasSuffix(string(badSol), "52]"))
	badSol = append([]byte(strings.TrimSuffix(string(badSol), "52]")), []byte("53]")...)

	data := []byte(strings.Join([]string{badMnemonic, badWIF, badXprv, string(badSol)}, "\n"))
	res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "invalid-fixture", Data: data})
	require.NoError(t, err)
	require.Empty(t, res.Findings)
	require.Empty(t, res.Captures)
	findings, err := st.ListCryptoWalletFindings(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, findings)
	captures, err := st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, captures)
}

func TestNoRawKeyInScanOutput(t *testing.T) {
	env := newTestEnv(t)
	eng := seedEngagement(t, env.st)
	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
	ctx := context.Background()
	data := fixtureBytes(t, "keys/all.txt")

	res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "fixture", ArtifactID: "art-1", Data: data})
	require.NoError(t, err)
	require.NotEmpty(t, res.Findings)
	require.NotEmpty(t, res.Captures)

	out, err := json.Marshal(res)
	require.NoError(t, err)
	rawSentinels := []string{
		"4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		"5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
		"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
		"44,71,194,229,40,94,8,79",
		"flag{v5_t4_synthetic_flag_7c2a}",
		"CTF{v5_t4_synthetic_ctf_flag_91be}",
	}
	for _, sentinel := range rawSentinels {
		require.NotContains(t, string(out), sentinel, "ScanResult leaked raw material")
	}

	findings, err := env.st.ListCryptoWalletFindings(ctx, eng.ID)
	require.NoError(t, err)
	findingsJSON, err := json.Marshal(findings)
	require.NoError(t, err)
	captures, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	capturesJSON, err := json.Marshal(captures)
	require.NoError(t, err)
	for _, sentinel := range rawSentinels {
		require.NotContains(t, string(findingsJSON), sentinel)
		require.NotContains(t, string(capturesJSON), sentinel)
	}

	events, err := env.st.ListEvents(ctx, nil, 0, 500)
	require.NoError(t, err)
	eventsJSON, err := json.Marshal(events)
	require.NoError(t, err)
	for _, sentinel := range rawSentinels {
		require.NotContains(t, string(eventsJSON), sentinel)
	}
	require.Contains(t, string(eventsJSON), "crypto_key_found")

	// A candidate that itself contains an operator secret must fail closed with
	// no raw bytes in the error result.
	operatorFlag := []byte("flag{" + testOperatorSentinel + "}")
	_, err = sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "operator-test", Data: operatorFlag})
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrOperatorSecretInTarget))
	require.NotContains(t, err.Error(), testOperatorSentinel)
	require.NotContains(t, err.Error(), "flag{")

	// Oversized input is rejected without echoing content.
	big := bytes.Repeat([]byte("A"), 128)
	_, err = sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "big", Data: big, MaxBytes: 64})
	require.Error(t, err)
	require.NotContains(t, err.Error(), strings.Repeat("A", 32))
}

func TestFingerprintSaltOverrideCannotBypassEngagementIsolation(t *testing.T) {
	env := newTestEnv(t)
	eng1 := seedEngagement(t, env.st)
	eng2 := seedEngagementWithID(t, env.st, "eng-v5t4-salt-second")
	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
	ctx := context.Background()
	data := fixtureBytes(t, "keys/evm_hex.txt")

	res1, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng1.ID, Source: "config-a", Data: data})
	require.NoError(t, err)
	require.Len(t, res1.Findings, 1)
	cfg1, err := env.st.GetCryptoProofConfig(ctx, eng1.ID)
	require.NoError(t, err)
	require.Len(t, cfg1.FingerprintSalt, 32)

	// Matching override against the persisted engagement salt is allowed and
	// yields the same fingerprint.
	scMatch := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Salt: append([]byte(nil), cfg1.FingerprintSalt...)}
	resMatch, err := scMatch.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng1.ID, Source: "config-b", Data: data})
	require.NoError(t, err)
	require.Len(t, resMatch.Findings, 1)
	require.Equal(t, res1.Findings[0].KeyFingerprint, resMatch.Findings[0].KeyFingerprint)

	// Mismatching override on an existing engagement fails closed with no new
	// finding, capture or config mutation.
	capturesBefore, err := env.st.ListEvidenceCaptures(ctx, eng1.ID)
	require.NoError(t, err)
	findingsBefore, err := env.st.ListCryptoWalletFindings(ctx, eng1.ID)
	require.NoError(t, err)
	wrong := bytes.Repeat([]byte{0x42}, 32)
	scWrong := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Salt: wrong}
	resWrong, err := scWrong.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng1.ID, Source: "config-c", Data: data})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "salt")
	require.Empty(t, resWrong.Findings)
	require.Empty(t, resWrong.Captures)
	capturesAfter, err := env.st.ListEvidenceCaptures(ctx, eng1.ID)
	require.NoError(t, err)
	require.Len(t, capturesAfter, len(capturesBefore))
	findingsAfter, err := env.st.ListCryptoWalletFindings(ctx, eng1.ID)
	require.NoError(t, err)
	require.Len(t, findingsAfter, len(findingsBefore))
	cfg1After, err := env.st.GetCryptoProofConfig(ctx, eng1.ID)
	require.NoError(t, err)
	require.Equal(t, cfg1.FingerprintSalt, cfg1After.FingerprintSalt)

	// A caller-supplied salt cannot create/bypass the salt for a fresh
	// engagement.
	scBypass := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Salt: append([]byte(nil), cfg1.FingerprintSalt...)}
	resBypass, err := scBypass.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "config-a", Data: data})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "salt")
	require.Empty(t, resBypass.Findings)
	require.Empty(t, resBypass.Captures)
	_, err = env.st.GetCryptoProofConfig(ctx, eng2.ID)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Without an override, the second engagement gets its own persisted salt
	// and distinct fingerprint for the same raw key.
	res2, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng2.ID, Source: "config-a", Data: data})
	require.NoError(t, err)
	require.Len(t, res2.Findings, 1)
	cfg2, err := env.st.GetCryptoProofConfig(ctx, eng2.ID)
	require.NoError(t, err)
	require.Len(t, cfg2.FingerprintSalt, 32)
	require.NotEqual(t, cfg1.FingerprintSalt, cfg2.FingerprintSalt)
	require.NotEqual(t, res1.Findings[0].KeyFingerprint, res2.Findings[0].KeyFingerprint)
}

func TestLabContextForcesLabSeedClass(t *testing.T) {
	env := newTestEnv(t)
	eng := seedEngagement(t, env.st)
	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
	ctx := context.Background()
	data := fixtureBytes(t, "keys/flag.txt")

	// LabID lab context forces lab_seed even if caller requests target_evidence.
	res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{
		EngagementID: eng.ID, Source: "lab-a", LabID: "lab-1",
		Class: domain.SecretClassTargetEvidence, Data: data,
	})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	cap1, err := env.st.GetEvidenceCapture(ctx, res.Findings[0].EvidenceID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassLabSeed, cap1.Class)
	require.Equal(t, domain.SecretClassLabSeed, cap1.OriginClass)
	require.False(t, cap1.RawReadable)
	exemptions, err := env.st.ListEvidenceExemptions(ctx, cap1.ID)
	require.NoError(t, err)
	require.Empty(t, exemptions)

	// SourceLab context (even without LabID) also forces lab_seed.
	res2, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{
		EngagementID: eng.ID, Source: "lab-b", SourceKind: domain.SourceLab,
		Class: domain.SecretClassTargetEvidence, Data: data,
	})
	require.NoError(t, err)
	require.Len(t, res2.Findings, 1)
	cap2, err := env.st.GetEvidenceCapture(ctx, res2.Findings[0].EvidenceID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassLabSeed, cap2.Class)
	require.Equal(t, domain.SecretClassLabSeed, cap2.OriginClass)
	require.False(t, cap2.RawReadable)

	// Non-lab explicit target_evidence works as target evidence.
	res3, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{
		EngagementID: eng.ID, Source: "target-a", Class: domain.SecretClassTargetEvidence, Data: data,
	})
	require.NoError(t, err)
	require.Len(t, res3.Findings, 1)
	cap3, err := env.st.GetEvidenceCapture(ctx, res3.Findings[0].EvidenceID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, cap3.Class)
	require.Equal(t, domain.SecretClassTargetEvidence, cap3.OriginClass)
	require.True(t, cap3.RawReadable)
}

func TestRunMetadataAndLabSeedClass(t *testing.T) {
	env := newTestEnv(t)
	eng := seedEngagement(t, env.st)
	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
	ctx := context.Background()
	data := fixtureBytes(t, "keys/flag.txt")
	res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{
		EngagementID: eng.ID, RunID: "run-1", NodeID: "node-1", LabID: "lab-1",
		Source: "lab-fixture", ArtifactID: "art-lab", Path: "targets/lab/flag.txt", Data: data,
	})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	f := res.Findings[0]
	require.Equal(t, "run-1", f.ProofRunID)
	require.Equal(t, "node-1", f.NodeID)
	require.Contains(t, f.ProvenanceJSON, `"lab_id":"lab-1"`)
	require.Contains(t, f.ProvenanceJSON, `"path":"targets/lab/flag.txt"`)

	cap, err := env.st.GetEvidenceCapture(ctx, f.EvidenceID)
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassLabSeed, cap.Class)
	require.Equal(t, domain.SecretClassLabSeed, cap.OriginClass)
	require.False(t, cap.RawReadable)
	require.Equal(t, "lab-1", cap.LabID)
	require.Equal(t, "run-1", cap.RunID)
	require.Equal(t, "node-1", cap.NodeID)
	exemptions, err := env.st.ListEvidenceExemptions(ctx, cap.ID)
	require.NoError(t, err)
	require.Empty(t, exemptions)
}

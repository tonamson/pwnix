package impactproof_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
)

type fakePartnerFlagSource struct {
	mu           sync.Mutex
	flags        map[string][]impactproof.PartnerFlagRef
	raw          map[string][]byte
	lastReturned []byte
	listErr      error
	openErr      error
	listCalls    int
	openCalls    int
	lastEngID    string
	lastOpID     string
	openedFlags  []string
}

var _ impactproof.PartnerFlagSource = (*fakePartnerFlagSource)(nil)

func newFakePartnerFlagSource() *fakePartnerFlagSource {
	return &fakePartnerFlagSource{
		flags: map[string][]impactproof.PartnerFlagRef{},
		raw:   map[string][]byte{},
	}
}

func (f *fakePartnerFlagSource) add(engagementID string, ref impactproof.PartnerFlagRef, raw []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := engagementID + "\x00" + ref.OperationID
	f.flags[key] = append(f.flags[key], ref)
	f.raw[ref.FlagID] = append([]byte(nil), raw...)
}

func (f *fakePartnerFlagSource) ListPartnerFlags(_ context.Context, engagementID, operationID string) ([]impactproof.PartnerFlagRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	f.lastEngID = engagementID
	f.lastOpID = operationID
	if f.listErr != nil {
		return nil, f.listErr
	}
	key := engagementID + "\x00" + operationID
	return append([]impactproof.PartnerFlagRef(nil), f.flags[key]...), nil
}

func (f *fakePartnerFlagSource) OpenPartnerFlag(_ context.Context, flagID string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openCalls++
	f.openedFlags = append(f.openedFlags, flagID)
	if f.openErr != nil {
		return nil, f.openErr
	}
	raw, ok := f.raw[flagID]
	if !ok {
		return nil, errors.New("flag not found")
	}
	out := append([]byte(nil), raw...)
	f.lastReturned = out
	return out, nil
}

func (f *fakePartnerFlagSource) snapshotLastReturned() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastReturned
}

func partnerKindForFormat(format domain.KeyFormat) domain.EvidenceKind {
	switch format {
	case domain.KeyFormatEVMPrivateKey, domain.KeyFormatBIP32XPRV:
		return domain.EvidenceKindPrivateKey
	case domain.KeyFormatEVMKeystore, domain.KeyFormatBitcoinWalletDat:
		return domain.EvidenceKindKeystore
	case domain.KeyFormatBIP39Mnemonic:
		return domain.EvidenceKindMnemonic
	case domain.KeyFormatBitcoinWIF:
		return domain.EvidenceKindWIF
	case domain.KeyFormatSolanaKeypair:
		return domain.EvidenceKindSolanaKeypair
	case domain.KeyFormatCTFFlag, domain.KeyFormatProductFlag:
		return domain.EvidenceKindFlag
	case domain.KeyFormatGenericSecret:
		return domain.EvidenceKindCredential
	default:
		return ""
	}
}

func seedPartnerFlagCapture(t *testing.T, env *approvalEnv, raw []byte, format domain.KeyFormat, chain domain.Chain, address string, operationID, source, sourceRef, fingerprint string) domain.EvidenceCapture {
	t.Helper()
	cap, err := env.ev.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: env.eng.ID, RunID: "run-partner-1", NodeID: "node-1",
		OperationID: operationID, Class: domain.SecretClassTargetEvidence,
		Kind: partnerKindForFormat(format), Format: string(format), Chain: string(chain),
		Address: address, Source: source, SourceRef: sourceRef,
		Data:           append([]byte(nil), raw...),
		ProvenanceJSON: json.RawMessage(`{"partner":"honeypot","operation_id":"op-1","flag_id":"flag-1"}`),
		RequestExemptionScopes: []string{
			domain.EvidenceScopeVerifier, domain.EvidenceScopeReport, domain.EvidenceScopeUI,
		},
		CapturedBy: "operator", KeyFingerprint: fingerprint,
	})
	require.NoError(t, err)
	return cap
}

func partnerFlagFixture(t *testing.T, env *approvalEnv) (*fakePartnerFlagSource, impactproof.PartnerFlagRef, domain.EvidenceCapture) {
	t.Helper()
	fp := strings.Repeat("ab", 16)
	source := "partner:honeypot"
	sourceRef := "partner:honeypot/flag-1"
	cap := seedPartnerFlagCapture(t, env, env.rawKey, domain.KeyFormatEVMPrivateKey, domain.ChainEVM,
		env.from, "op-1", source, sourceRef, fp)
	ref := impactproof.PartnerFlagRef{
		OperationID: "op-1", FlagID: "flag-1", EvidenceID: cap.ID,
		Format: string(domain.KeyFormatEVMPrivateKey), Source: source, Fingerprint: fp,
	}
	src := newFakePartnerFlagSource()
	src.add(env.eng.ID, ref, env.rawKey)
	return src, ref, cap
}

func TestCreateFromPartnerFlag(t *testing.T) {
	env := newApprovalEnv(t)
	src, ref, cap := partnerFlagFixture(t, env)
	svc := *env.svc
	svc.PartnerFlags = src
	svc.PartnerDestinationID = env.destID

	proof, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
	require.NoError(t, err)
	require.Equal(t, impactproof.SourcePartnerFlag, proof.SourceKind)
	require.Equal(t, domain.SourcePartnerFlag, proof.SourceKind)
	require.Equal(t, domain.ProofRequested, proof.Status)
	require.Equal(t, domain.ProofLabSweep, proof.Kind)
	require.Equal(t, domain.ChainEVM, proof.Chain)
	require.Equal(t, domain.NetworkLabLocal, proof.Network)
	require.Contains(t, proof.SourceRef, "op-1")
	require.Contains(t, proof.SourceRef, "flag-1")
	require.NotEmpty(t, proof.KeyFindingID)
	require.Equal(t, env.from, proof.WalletAddress)
	require.Equal(t, env.destID, proof.DestinationID)
	require.Equal(t, env.to, proof.DestinationAddress)
	require.Contains(t, proof.EvidenceRefsJSON, cap.ID)
	require.NotContains(t, proof.ResultJSON, string(env.rawKey))
	require.NotContains(t, proof.ResultJSON, hex.EncodeToString(env.rawKey))

	require.Equal(t, 1, src.listCalls)
	require.Equal(t, env.eng.ID, src.lastEngID)
	require.Equal(t, ref.OperationID, src.lastOpID)
	require.Equal(t, 1, src.openCalls)
	require.Equal(t, []string{ref.FlagID}, src.openedFlags)
	for _, b := range src.snapshotLastReturned() {
		require.Zero(t, b, "returned partner raw bytes must be zeroed after adapter validation")
	}

	finding, err := env.st.GetCryptoWalletFinding(env.ctx, proof.KeyFindingID)
	require.NoError(t, err)
	require.Equal(t, domain.SourcePartnerFlag, finding.SourceKind)
	require.Equal(t, cap.ID, finding.EvidenceID)
	require.Equal(t, domain.KeyFormatEVMPrivateKey, finding.Format)
	require.Equal(t, domain.ChainEVM, finding.Chain)
	require.Equal(t, env.from, finding.Address)
	require.Equal(t, ref.Fingerprint, finding.KeyFingerprint)
	require.Equal(t, cap.PlaintextSHA256, finding.RawSHA256)
	require.True(t, finding.Validated)
	require.Contains(t, finding.ProvenanceJSON, ref.OperationID)
	require.Contains(t, finding.ProvenanceJSON, ref.FlagID)
	require.NotContains(t, finding.ProvenanceJSON, string(env.rawKey))
	require.NotContains(t, finding.ProvenanceJSON, hex.EncodeToString(env.rawKey))

	events := requireEventKind(t, env.st, "crypto_m11_reuse")
	require.NotEmpty(t, events)
	require.Contains(t, events[0].PayloadJSON, proof.ID)
	require.Contains(t, events[0].PayloadJSON, finding.ID)
	require.Contains(t, events[0].PayloadJSON, cap.ID)
	require.NotContains(t, events[0].PayloadJSON, string(env.rawKey))
	require.NotContains(t, events[0].PayloadJSON, hex.EncodeToString(env.rawKey))

	// Repeated partner flag creation is idempotent for the same capture/flag.
	again, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
	require.NoError(t, err)
	require.Equal(t, proof.ID, again.ID)
	require.Equal(t, proof.KeyFindingID, again.KeyFindingID)
	proofs, err := env.st.ListCryptoProofRuns(env.ctx, env.eng.ID)
	require.NoError(t, err)
	require.Len(t, proofs, 1)
}

func TestCreateFromPartnerFlagRejectsInvalidInputs(t *testing.T) {
	t.Run("nil partner flag source", func(t *testing.T) {
		env := newApprovalEnv(t)
		_, ref, _ := partnerFlagFixture(t, env)
		svc := *env.svc
		_, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
		require.ErrorIs(t, err, impactproof.ErrPartnerFlagSourceRequired)
		requireNoPartnerProofOrFinding(t, env)
	})

	t.Run("unassigned operation flag", func(t *testing.T) {
		env := newApprovalEnv(t)
		src, ref, _ := partnerFlagFixture(t, env)
		src.mu.Lock()
		src.flags = map[string][]impactproof.PartnerFlagRef{}
		src.mu.Unlock()
		svc := *env.svc
		svc.PartnerFlags = src
		svc.PartnerDestinationID = env.destID
		_, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
		require.ErrorIs(t, err, impactproof.ErrPartnerFlagNotAssigned)
		require.Equal(t, 0, src.openCalls)
		requireNoPartnerProofOrFinding(t, env)
	})

	t.Run("metadata mismatch", func(t *testing.T) {
		env := newApprovalEnv(t)
		src, ref, _ := partnerFlagFixture(t, env)
		src.mu.Lock()
		src.flags[env.eng.ID+"\x00"+ref.OperationID][0].Fingerprint = strings.Repeat("cd", 16)
		src.mu.Unlock()
		svc := *env.svc
		svc.PartnerFlags = src
		svc.PartnerDestinationID = env.destID
		_, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
		require.ErrorIs(t, err, impactproof.ErrPartnerFlagMismatch)
		require.Equal(t, 0, src.openCalls)
		requireNoPartnerProofOrFinding(t, env)
	})

	t.Run("raw hash mismatch", func(t *testing.T) {
		env := newApprovalEnv(t)
		src, ref, _ := partnerFlagFixture(t, env)
		src.mu.Lock()
		src.raw[ref.FlagID] = []byte("different raw flag bytes")
		src.mu.Unlock()
		svc := *env.svc
		svc.PartnerFlags = src
		svc.PartnerDestinationID = env.destID
		_, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
		require.ErrorIs(t, err, impactproof.ErrPartnerFlagRawMismatch)
		for _, b := range src.snapshotLastReturned() {
			require.Zero(t, b)
		}
		requireNoPartnerProofOrFinding(t, env)
	})

	t.Run("missing evidence capture", func(t *testing.T) {
		env := newApprovalEnv(t)
		src, ref, _ := partnerFlagFixture(t, env)
		ref.EvidenceID = "cap-missing"
		src.mu.Lock()
		src.flags[env.eng.ID+"\x00"+ref.OperationID][0].EvidenceID = ref.EvidenceID
		src.mu.Unlock()
		svc := *env.svc
		svc.PartnerFlags = src
		svc.PartnerDestinationID = env.destID
		_, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
		require.Error(t, err)
		require.Equal(t, 0, src.openCalls)
		requireNoPartnerProofOrFinding(t, env)
	})

	t.Run("multiple active destinations fail closed", func(t *testing.T) {
		env := newApprovalEnv(t)
		src, ref, _ := partnerFlagFixture(t, env)
		_, otherAddr := evmKeyForLabel(t, "pwnix-v5-t14-second-dest")
		require.NoError(t, env.st.CreateCryptoDestination(env.ctx, domain.CryptoDestination{
			ID: "dst_second", EngagementID: env.eng.ID, Chain: domain.ChainEVM,
			Address: otherAddr, Label: "second", RegisteredBy: "operator", CreatedAt: env.now,
		}))
		svc := *env.svc
		svc.PartnerFlags = src
		_, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkLabLocal)
		require.Error(t, err)
		requireNoPartnerProofOrFinding(t, env)
	})

	t.Run("mainnet disabled by default", func(t *testing.T) {
		env := newApprovalEnv(t)
		src, ref, _ := partnerFlagFixture(t, env)
		svc := *env.svc
		svc.PartnerFlags = src
		svc.PartnerDestinationID = env.destID
		_, err := svc.CreateFromPartnerFlag(env.ctx, ref, impactproof.NetworkMainnet)
		require.ErrorIs(t, err, impactproof.ErrMainnetDisabled)
		requireNoPartnerProofOrFinding(t, env)
	})
}

func requireNoPartnerProofOrFinding(t *testing.T, env *approvalEnv) {
	t.Helper()
	proofs, err := env.st.ListCryptoProofRuns(env.ctx, env.eng.ID)
	require.NoError(t, err)
	require.Empty(t, proofs)
	findings, err := env.st.ListCryptoWalletFindings(env.ctx, env.eng.ID)
	require.NoError(t, err)
	require.Empty(t, findings)
}

package partnerwiring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func TestPartnerFlagSourceCreateFromPartnerFlag(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	sealer, err := secrets.New(bytes.Repeat([]byte{0x51}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: clock}
	verifySvc := &verify.Service{Store: st, Now: clock}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = arts
	registry.Sealer = sealer
	registry.Now = clock
	ev := &evidence.Service{
		Store: st, Artifacts: arts, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: clock,
	}
	eng := domain.Engagement{
		ID: "eng-pf", Name: "Partner Flag", Client: "owner", ContractRef: "CTR-PF",
		AuthorizedBy: "owner", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, domain.CryptoProofConfig{
		EngagementID: eng.ID, FingerprintSalt: bytes.Repeat([]byte{0x22}, 32),
		DefaultNetwork: domain.NetworkLabLocal, MainnetEnabled: false,
		TokenAllowlistJSON: "[]", CapsJSON: "{}", UpdatedBy: "operator", UpdatedAt: now,
	}))
	destAddr := "0x00000000000000000000000000000000000000aa"
	require.NoError(t, st.CreateCryptoDestination(ctx, domain.CryptoDestination{
		ID: "dst-pf", EngagementID: eng.ID, Chain: domain.ChainEVM, Address: destAddr,
		Label: "custody", RegisteredBy: "operator", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertPartnerEngagement(ctx, domain.PartnerEngagement{
		EngagementID: eng.ID, PartnerName: "Acme", TargetKind: domain.TargetKindHoneypot, BlueTeamTelemetry: "not_available",
		AuthorizationRecordArtifactID: "art-auth", EgressMode: domain.PartnerEgressTorOnly,
		SourceMaxTotalBytes: 8 << 20, SourceChunkBytes: 1 << 20, SourceMaxFiles: 100, RetentionDays: 30,
		FlagFingerprintSalt: bytes.Repeat([]byte{0x44}, 32), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertPartnerOperation(ctx, domain.PartnerOperation{
		ID: "op-pf", EngagementID: eng.ID, RunID: "run-pf", NodeID: "node-pf",
		Kind: "impact", Plane: "tor", Status: "running", CreatedAt: now, UpdatedAt: now,
	}))
	raw := []byte(`{"address":"0x00000000000000000000000000000000000000bb","crypto":{"cipher":"aes-128-ctr","ciphertext":"deadbeef","kdf":"scrypt"},"version":3}`)
	sum := sha256.Sum256(raw)
	fp := hex.EncodeToString(bytes.Repeat([]byte{0xab}, 16))
	require.NoError(t, st.CreatePartnerFlag(ctx, domain.FlagRecord{
		ID: "flag-pf", EngagementID: eng.ID, OperationID: "op-pf", CollectionID: "coll-pf",
		Label: "keystore.json", Path: "keys/keystore.json", Filename: "keystore.json",
		Format: "ethereum_keystore", SizeBytes: int64(len(raw)), SHA256: hex.EncodeToString(sum[:]),
		WalletAddress: "0x00000000000000000000000000000000000000bb", Chain: "ethereum",
		KeyType: "keystore", Fingerprint: fp, RawValue: string(raw), RawEncoding: "utf8",
		Captured: true, StorageRef: "vault-ref", ProvenanceJSON: "{}", CapturedAt: now, CreatedAt: now,
	}))

	src := &PartnerFlagSource{Store: st, EvidenceV5: ev, Now: clock}
	refs, err := src.ListPartnerFlags(ctx, eng.ID, "op-pf")
	require.NoError(t, err)
	require.Len(t, refs, 1)
	ref := refs[0]
	require.Equal(t, "flag-pf", ref.FlagID)
	require.Equal(t, string(domain.KeyFormatEVMKeystore), ref.Format)
	require.Equal(t, "partner_flag", ref.Source)
	require.NotEmpty(t, ref.EvidenceID)

	// Capture ID is persisted on flag provenance (idempotent second list).
	fl, err := st.GetPartnerFlag(ctx, "flag-pf")
	require.NoError(t, err)
	require.Contains(t, fl.ProvenanceJSON, ref.EvidenceID)
	refs2, err := src.ListPartnerFlags(ctx, eng.ID, "op-pf")
	require.NoError(t, err)
	require.Len(t, refs2, 1)
	require.Equal(t, ref.EvidenceID, refs2[0].EvidenceID)

	rawOpen, err := src.OpenPartnerFlag(ctx, "flag-pf")
	require.NoError(t, err)
	require.Equal(t, raw, rawOpen)
	require.False(t, decodeMatches(rawOpen, []byte("other")))

	impactSvc := &impactproof.Service{
		Store: st, Evidence: ev, Approvals: &approval.Service{Store: st, Now: clock},
		Now: clock, Actor: "operator", PartnerFlags: src,
	}
	proof, err := impactSvc.CreateFromPartnerFlag(ctx, ref, impactproof.NetworkLabLocal)
	require.NoError(t, err)
	require.Equal(t, domain.SourcePartnerFlag, proof.SourceKind)
	require.Equal(t, domain.ChainEVM, proof.Chain)
	require.Equal(t, domain.NetworkLabLocal, proof.Network)
	require.Equal(t, "dst-pf", proof.DestinationID)
	require.Equal(t, destAddr, proof.DestinationAddress)
	require.Equal(t, "0x00000000000000000000000000000000000000bb", proof.WalletAddress)
	require.Contains(t, proof.EvidenceRefsJSON, ref.EvidenceID)
	require.NotContains(t, proof.ResultJSON, string(raw))

	// Idempotent second call returns the same V5 proof run (no duplicate).
	again, err := impactSvc.CreateFromPartnerFlag(ctx, ref, impactproof.NetworkLabLocal)
	require.NoError(t, err)
	require.Equal(t, proof.ID, again.ID)
	runs, err := st.ListCryptoProofRuns(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	finding, err := st.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
	require.NoError(t, err)
	require.Equal(t, ref.EvidenceID, finding.EvidenceID)
	require.Equal(t, domain.SourcePartnerFlag, finding.SourceKind)
	require.Equal(t, domain.KeyFormatEVMKeystore, finding.Format)

	// Provenance JSON on the created finding links operation/flag/capture.
	var prov map[string]any
	require.NoError(t, json.Unmarshal([]byte(finding.ProvenanceJSON), &prov))
	require.Equal(t, "op-pf", prov["operation_id"])
	require.Equal(t, "flag-pf", prov["flag_id"])
	require.Equal(t, ref.EvidenceID, prov["evidence_capture_id"])
}

func decodeMatches(a, b []byte) bool { return bytes.Equal(a, b) }

func TestPartnerFlagSourceFailClosed(t *testing.T) {
	ctx := context.Background()
	_, err := (&PartnerFlagSource{}).ListPartnerFlags(ctx, "e", "o")
	require.Error(t, err)
	_, err = (&PartnerFlagSource{}).OpenPartnerFlag(ctx, "f")
	require.Error(t, err)
}

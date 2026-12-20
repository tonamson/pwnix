package evidence_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
)

func TestCustodyChain(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: []byte(env.sentinels.EVMPrivateKey),
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.NoError(t, err)

	entries, err := env.st.ListEvidenceCustodyEntries(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, entries, 3)
	require.Equal(t, domain.EvidenceCustodyCaptured, entries[0].Action)
	require.Equal(t, domain.EvidenceCustodySealed, entries[1].Action)
	require.Equal(t, domain.EvidenceCustodyAccessed, entries[2].Action)
	require.Equal(t, domain.GenesisCustodyHash, entries[0].HashPrev)
	require.Equal(t, entries[0].Hash, entries[1].HashPrev)
	require.Equal(t, entries[1].Hash, entries[2].HashPrev)
	for _, e := range entries {
		require.Equal(t, cap.ID, e.CaptureID)
		require.Equal(t, eng.ID, e.EngagementID)
		require.NotEmpty(t, e.Hash)
	}
	require.NoError(t, env.st.VerifyEvidenceCustodyChain(ctx, cap.ID))

	// Tampering with any link breaks verification fail-closed.
	tamperedHash := strings.Repeat("f", 64)
	_, err = env.st.DB().ExecContext(ctx, `UPDATE evidence_custody_entries SET hash=? WHERE id=?`, tamperedHash, entries[1].ID)
	require.NoError(t, err)
	err = env.st.VerifyEvidenceCustodyChain(ctx, cap.ID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "custody chain")
}

func TestEvidencePurge(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.EVMPrivateKey)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	_, rec, err := env.svc.Artifacts.Read(ctx, cap.ArtifactID, 1<<20)
	require.NoError(t, err)
	cipherPath := rec.Path
	require.FileExists(t, cipherPath)

	got, err := env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, raw, got)

	require.NoError(t, env.svc.Purge(ctx, cap.ID, "op-1", "retention expired"))

	purged, err := env.st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.False(t, purged.RawReadable)
	require.False(t, purged.PurgedAt.IsZero())
	require.Equal(t, domain.CustodyPurged, purged.Custody)
	require.Equal(t, cap.PlaintextSHA256, purged.PlaintextSHA256)
	require.Equal(t, cap.CiphertextSHA256, purged.CiphertextSHA256)
	require.Equal(t, cap.EngagementID, purged.EngagementID)

	require.NoFileExists(t, cipherPath)
	require.Empty(t, v5FilesUnder(t, env.artifacts.Dir))
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, raw))

	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidencePurged)

	// Metadata, custody chain and access audit remain after purge.
	entries, err := env.st.ListEvidenceCustodyEntries(ctx, cap.ID)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	require.Equal(t, domain.EvidenceCustodyPurged, entries[len(entries)-1].Action)
	require.NoError(t, env.st.VerifyEvidenceCustodyChain(ctx, cap.ID))
	logs, err := env.st.ListEvidenceAccessLogs(ctx, cap.ID)
	require.NoError(t, err)
	var allowedRead, deniedAfterPurge, purgeAudit bool
	for _, l := range logs {
		if l.Allowed && l.Action == domain.EvidenceAccessRawRead {
			allowedRead = true
		}
		if !l.Allowed && l.Action == domain.EvidenceAccessRawRead {
			deniedAfterPurge = true
		}
		if l.Allowed && l.Action == domain.EvidenceAccessPurge {
			purgeAudit = true
		}
	}
	require.True(t, allowedRead)
	require.True(t, deniedAfterPurge)
	require.True(t, purgeAudit)

	exemptions, err := env.st.ListEvidenceExemptions(ctx, cap.ID)
	require.NoError(t, err)
	for _, ex := range exemptions {
		require.False(t, ex.RevokedAt.IsZero())
	}

	events := v5Events(t, env.st, evidence.EventCryptoEvidencePurged)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, string(raw))
	require.Contains(t, events[0].PayloadJSON, cap.ID)
	require.Contains(t, events[0].PayloadJSON, `"exemptions_revoked":1`)
	require.Contains(t, events[0].PayloadJSON, `"artifacts_detached":1`)
	require.Contains(t, events[0].PayloadJSON, `"artifact_files_deleted":1`)
	require.Contains(t, events[0].PayloadJSON, `"artifacts_deleted":1`)

	// Purge completion is idempotent: a completed second purge succeeds and
	// writes no duplicate custody/audit/event entries.
	require.NoError(t, env.svc.Purge(ctx, cap.ID, "op-1", "again"))
	events = v5Events(t, env.st, evidence.EventCryptoEvidencePurged)
	require.Len(t, events, 1)
	entries, err = env.st.ListEvidenceCustodyEntries(ctx, cap.ID)
	require.NoError(t, err)
	var purgedCustodyCount int
	for _, e := range entries {
		if e.Action == domain.EvidenceCustodyPurged {
			purgedCustodyCount++
		}
	}
	require.Equal(t, 1, purgedCustodyCount)
}

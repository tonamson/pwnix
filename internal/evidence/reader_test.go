package evidence_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
)

func TestEvidenceHashMismatchRejected(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.EVMPrivateKey)
	actor := evidence.Actor{Kind: "verifier", ID: "ver-1"}

	// Tampered ciphertext artifact bytes.
	cap1, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	_, rec1, err := env.svc.Artifacts.Read(ctx, cap1.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rec1.Path, []byte("tampered-ciphertext-bytes"), 0o600))
	_, err = env.svc.OpenRaw(ctx, cap1.ID, actor, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)
	logs, err := env.st.ListEvidenceAccessLogs(ctx, cap1.ID)
	require.NoError(t, err)
	require.NotEmpty(t, logs)
	last := logs[len(logs)-1]
	require.False(t, last.Allowed)
	require.NotContains(t, last.Reason, string(raw))

	// Tampered capture plaintext hash in SQLite.
	cap2, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	tamperedHash := "sha256:" + strings.Repeat("a", 64)
	_, err = env.st.DB().ExecContext(ctx, `UPDATE target_evidence SET plaintext_sha256=? WHERE id=?`, tamperedHash, cap2.ID)
	require.NoError(t, err)
	_, err = env.svc.OpenRaw(ctx, cap2.ID, actor, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)

	// Reader verifies a healthy capture and records verified/mismatch audits.
	cap3, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Chain: "evm", Address: "0x0000000000000000000000000000000000000001",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"verifier"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	reader := evidence.NewReader(env.svc)
	verifiedRaw, verifiedCap, result, err := reader.Read(ctx, cap3.ID, actor, evidence.PurposeVerifier)
	require.NoError(t, err)
	require.Equal(t, raw, verifiedRaw)
	require.Equal(t, cap3.ID, verifiedCap.ID)
	require.True(t, result.Verified)
	require.Equal(t, evidence.VerificationStatusVerified, result.Status)
	require.Equal(t, cap3.PlaintextSHA256, result.PlaintextSHA256)

	logs3, err := env.st.ListEvidenceAccessLogs(ctx, cap3.ID)
	require.NoError(t, err)
	var verifyAllowed bool
	for _, l := range logs3 {
		if l.Action == domain.EvidenceAccessVerify && l.Allowed {
			verifyAllowed = true
		}
	}
	require.True(t, verifyAllowed)

	// Reader records mismatch on tampered artifact.
	_, rec3, err := env.svc.Artifacts.Read(ctx, cap3.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rec3.Path, []byte("tampered-reader-ciphertext"), 0o600))
	badRaw, _, badResult, err := reader.Read(ctx, cap3.ID, actor, evidence.PurposeVerifier)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)
	require.Nil(t, badRaw)
	require.False(t, badResult.Verified)
	require.Equal(t, evidence.VerificationStatusMismatch, badResult.Status)
	logs3, err = env.st.ListEvidenceAccessLogs(ctx, cap3.ID)
	require.NoError(t, err)
	var verifyDenied bool
	for _, l := range logs3 {
		if l.Action == domain.EvidenceAccessVerify && !l.Allowed {
			verifyDenied = true
		}
	}
	require.True(t, verifyDenied)
}

func TestEvidenceReaderAddressAndFormatVerification(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.EVMPrivateKey)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Chain: "evm", Address: "not-an-evm-address",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"verifier", "report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	reader := evidence.NewReader(env.svc)
	_, _, result, err := reader.Read(ctx, cap.ID, evidence.Actor{Kind: "verifier", ID: "ver-1"}, evidence.PurposeVerifier)
	require.Error(t, err)
	require.False(t, result.Verified)
	require.Equal(t, evidence.VerificationStatusMismatch, result.Status)
	require.Equal(t, "address_mismatch", result.Reason)

	verifyResult, err := reader.Verify(ctx, cap.ID, evidence.Actor{Kind: "verifier", ID: "ver-1"})
	require.Error(t, err)
	require.False(t, verifyResult.Verified)
}

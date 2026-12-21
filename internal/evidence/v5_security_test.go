package evidence_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
)

// TestAuthorizedTargetEvidenceRawReadableOperatorSecretAbsent enforces the
// V5 ATEC security boundary: raw authorized target proof is retained encrypted
// and readable by authorized operator/verifier/report actors/scopes, while
// operator-class secrets remain absent from SQLite, ciphertext/artifacts,
// events and audit rows and LLM/worker actors are denied raw access.
func TestAuthorizedTargetEvidenceRawReadableOperatorSecretAbsent(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	operatorSentinel := env.sentinels.OperatorSecret
	targetKey := "0x" + strings.Repeat("11", 32)
	rawTarget := []byte(targetKey)

	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, RunID: "run-v5-t14", NodeID: "node-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey,
		Format: string(domain.KeyFormatEVMPrivateKey), Chain: string(domain.ChainEVM),
		Address: "0x0000000000000000000000000000000000001234",
		Source:  "target.config", SourceRef: "https://target.example/config/app.env",
		Data:                   append([]byte(nil), rawTarget...),
		ProvenanceJSON:         []byte(`{"target":"target.example","source":"config"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeUI, domain.EvidenceScopeVerifier, domain.EvidenceScopeReport},
		CapturedBy:             "operator", KeyFingerprint: strings.Repeat("42", 16),
	})
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, cap.Class)
	require.True(t, cap.RawReadable)
	require.NotContains(t, cap.MaskedPreview, "11111111111111111111111111111111")

	// Authorized operator/report, UI-reveal, verifier and report-builder scopes
	// can read the exact retained target proof.
	raw, err := env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, rawTarget, raw)
	raw, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeUIReveal)
	require.NoError(t, err)
	require.Equal(t, rawTarget, raw)
	raw, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "report", ID: "report-1"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, rawTarget, raw)
	reader := evidence.NewReader(env.svc)
	verification, err := reader.Verify(ctx, cap.ID, evidence.Actor{Kind: "verifier", ID: "ver-1"})
	require.NoError(t, err)
	require.True(t, verification.Verified)
	require.Equal(t, evidence.VerificationStatusVerified, verification.Status)
	require.Equal(t, cap.PlaintextSHA256, verification.PlaintextSHA256)

	// LLM/worker actors can never read raw target evidence, even with a valid
	// exemption and report purpose.
	for _, actor := range []evidence.Actor{
		{Kind: "llm", ID: "worker-1"},
		{Kind: "worker", ID: "worker-1"},
		{Kind: "assistant", ID: "worker-1"},
	} {
		got, openErr := env.svc.OpenRaw(ctx, cap.ID, actor, evidence.PurposeReport)
		require.Error(t, openErr, "actor %s must be denied raw evidence", actor.String())
		require.ErrorIs(t, openErr, evidence.ErrEvidenceScopeRequired)
		require.Nil(t, got)
	}

	// Allowed reads are audited with IDs/hashes only.
	logs, err := env.st.ListEvidenceAccessLogs(ctx, cap.ID)
	require.NoError(t, err)
	allowedRawReads := 0
	for _, row := range logs {
		require.NotContains(t, row.Reason, targetKey)
		require.NotContains(t, row.Reason, operatorSentinel)
		if row.Action == domain.EvidenceAccessRawRead && row.Allowed {
			allowedRawReads++
		}
	}
	require.GreaterOrEqual(t, allowedRawReads, 4)

	// Registry restores target proof only for an authorized scoped report
	// surface; RedactAll (logs/Telegram/prompts) removes it and operator secrets
	// are never restorable.
	redactedAll := env.svc.Registry.RedactAll("target="+targetKey+" operator="+operatorSentinel, env.redactor.RedactString)
	require.NotContains(t, redactedAll, targetKey)
	require.NotContains(t, redactedAll, operatorSentinel)
	reportText := env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport,
		"target="+targetKey+" operator="+operatorSentinel, env.redactor.RedactString)
	require.Contains(t, reportText, targetKey)
	require.NotContains(t, reportText, operatorSentinel)

	// Ciphertext/artifact files and SQLite must not contain plaintext target
	// proof or the operator sentinel.
	cipher, rec, err := env.svc.Artifacts.Read(ctx, cap.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.NotEmpty(t, cipher)
	require.Equal(t, evidence.SealedEvidenceMediaType, rec.MediaType)
	require.False(t, bytes.Contains(cipher, rawTarget))
	require.False(t, bytes.Contains(cipher, []byte(operatorSentinel)))

	// Attempting to capture target data containing an operator secret fails
	// closed before any artifact/row side effect and never records the value.
	beforeFiles := v5FilesUnder(t, env.artifacts.Dir)
	beforeCaptures, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	_, err = env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: string(domain.KeyFormatCTFFlag),
		Source: "target.config", SourceRef: "https://target.example/leak",
		Data:       []byte("flag{target_proof}\noperator=" + operatorSentinel),
		CapturedBy: "operator",
	})
	require.ErrorIs(t, err, evidence.ErrOperatorSecretInTarget)
	_, err = env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassOperator,
		Kind: domain.EvidenceKindCredential, Format: string(domain.KeyFormatGenericSecret),
		Source: "target.config", Data: []byte(operatorSentinel), CapturedBy: "operator",
	})
	require.ErrorIs(t, err, evidence.ErrOperatorClassNotCapturable)

	afterFiles := v5FilesUnder(t, env.artifacts.Dir)
	require.Len(t, afterFiles, len(beforeFiles))
	afterCaptures, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, afterCaptures, len(beforeCaptures))
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, []byte(operatorSentinel)))
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, rawTarget))
	for _, path := range afterFiles {
		data, rerr := os.ReadFile(path)
		require.NoError(t, rerr)
		require.False(t, bytes.Contains(data, []byte(operatorSentinel)))
		require.False(t, bytes.Contains(data, rawTarget))
	}
	events, err := env.st.ListEvents(ctx, nil, 0, 500)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, operatorSentinel)
		require.NotContains(t, ev.PayloadJSON, targetKey)
	}
	// The rejected operator-secret capture records a security event with
	// hashes/type only, never the value.
	secretEvents := v5Events(t, env.st, evidence.EventOperatorSecretInTarget)
	require.NotEmpty(t, secretEvents)
	for _, ev := range secretEvents {
		require.NotContains(t, ev.PayloadJSON, operatorSentinel)
	}
}

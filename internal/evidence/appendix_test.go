package evidence

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/vault"
)

func TestAppendixIncludesRawProofAndCustody(t *testing.T) {
	env := newEvidenceTestEnv(t)
	base := env.base
	ex := NewExemptor(base)
	pem := []byte("-----BEGIN PRIVATE KEY-----\nappendix-target-pem-proof\n-----END PRIVATE KEY-----")
	aws := []byte("AKIAIOSFODNN7EXAMPLE")
	pemEv := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, pem)
	awsEv := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindAuthToken, aws)
	require.NoError(t, env.st.TransitionCustody(env.ctx, awsEv.ID, "verifier-1", domain.CustodyVerified))

	src := &AppendixSource{Reader: env.st, Exempt: ex, Base: base}
	out, err := src.Build(env.ctx, "eng-1", []string{pemEv.ID, awsEv.ID})
	require.NoError(t, err)
	require.Contains(t, out, pemEv.ID)
	require.Contains(t, out, awsEv.ID)
	require.Contains(t, out, string(pem))
	require.Contains(t, out, string(aws), "target-shaped AWS key must survive report appendix")
	require.Contains(t, out, pemEv.PlaintextSHA256)
	require.Contains(t, out, pemEv.CiphertextSHA256)
	require.Contains(t, out, awsEv.PlaintextSHA256)
	require.Contains(t, out, "private_key")
	require.Contains(t, out, "captured")
	require.Contains(t, out, "verified")
	require.Contains(t, out, "rea_static")
	require.Contains(t, out, "run-1")
	require.Contains(t, out, "node-1")
	require.Contains(t, out, "eng-1")
	require.True(t, ex.Has("eng-1", pemEv.ID))
	require.True(t, ex.Has("eng-1", awsEv.ID))

	for _, id := range []string{pemEv.ID, awsEv.ID} {
		logs, err := env.records.ListEvidenceAccessLog(env.ctx, id)
		require.NoError(t, err)
		var found bool
		for _, entry := range logs {
			if entry.Action == domain.EvidenceAccessRawRead && entry.Actor == "report_appendix" {
				found = true
			}
		}
		require.True(t, found, "raw read audit for %s", id)
	}
	require.False(t, evidenceDBContainsRawBytes(t, env, pem))
	require.False(t, evidenceDBContainsRawBytes(t, env, aws))
}

func TestAppendixRedactsOperatorSecrets(t *testing.T) {
	env := newEvidenceTestEnv(t)
	base := vault.NewRedactor()
	base.AddSecret("rea_static")
	ex := NewExemptor(base)
	pem := []byte("-----BEGIN PRIVATE KEY-----\noperator-safe-target-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, pem)

	out, err := (&AppendixSource{Reader: env.st, Exempt: ex, Base: base}).Build(env.ctx, "eng-1", []string{ev.ID})
	require.NoError(t, err)
	require.NotContains(t, out, "rea_static")
	require.Contains(t, out, string(pem))
	require.Contains(t, out, "operator-safe-target-proof")
	require.Contains(t, out, vault.RedactionMarker)
}

func TestAppendixRejectsOperatorSentinelInCapturedRaw(t *testing.T) {
	env := newEvidenceTestEnv(t)
	// Simulate a crafted/legacy capture written without operator-secret
	// detection at capture time.
	env.st.OperatorSecrets = nil
	raw := []byte("-----BEGIN PRIVATE KEY-----\nprefix operator-sentinel suffix\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)

	base := vault.NewRedactor()
	base.AddSecret("operator-sentinel")
	ex := NewExemptor(base)
	out, err := (&AppendixSource{Reader: env.st, Exempt: ex, Base: base}).Build(env.ctx, "eng-1", []string{ev.ID})
	require.Error(t, err)
	require.Equal(t, "operator_secret_detected", platform.Code(err))
	require.Empty(t, out)
	require.False(t, ex.Has("eng-1", ev.ID))

	// Even if someone pre-registers the unsafe raw value, RedactExcept must
	// not preserve the operator sentinel.
	badEx := NewExemptor(base)
	require.NoError(t, badEx.AddScoped("eng-1", "ev-bad", raw))
	report := badEx.RedactExcept("eng-1", "report "+string(raw)+" end")
	require.NotContains(t, report, "operator-sentinel")
}

func TestAppendixRejectsBadBindingsAndFailClosed(t *testing.T) {
	env := newEvidenceTestEnv(t)
	pem := []byte("-----BEGIN PRIVATE KEY-----\nreject-test-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, pem)
	src := &AppendixSource{Reader: env.st, Exempt: NewExemptor(env.base), Base: env.base}

	_, err := src.Build(env.ctx, "eng-2", []string{ev.ID})
	require.Equal(t, "target_evidence_scope_denied", platform.Code(err))
	_, err = src.Build(env.ctx, "eng-1", []string{"ev_missing"})
	require.Equal(t, "target_evidence_missing", platform.Code(err))
	_, err = src.Build(env.ctx, "eng-1", nil)
	require.Equal(t, "target_evidence_missing", platform.Code(err))
	_, err = src.Build(env.ctx, "", []string{ev.ID})
	require.Equal(t, "target_evidence_scope_denied", platform.Code(err))
	_, err = src.Build(env.ctx, "*", []string{ev.ID})
	require.Equal(t, "target_evidence_scope_denied", platform.Code(err))

	noBase := &AppendixSource{Reader: env.st, Exempt: NewExemptor(env.base), Base: nil}
	_, err = noBase.Build(env.ctx, "eng-1", []string{ev.ID})
	require.Equal(t, "target_evidence_redaction_failed", platform.Code(err))
	noExempt := &AppendixSource{Reader: env.st, Exempt: nil, Base: env.base}
	_, err = noExempt.Build(env.ctx, "eng-1", []string{ev.ID})
	require.Equal(t, "target_evidence_redaction_failed", platform.Code(err))
	noSealer := &Store{Records: env.records, Sealer: nil, Dir: env.dir, Now: env.st.Now}
	_, err = (&AppendixSource{Reader: noSealer, Exempt: NewExemptor(env.base), Base: env.base}).Build(env.ctx, "eng-1", []string{ev.ID})
	require.Equal(t, "target_evidence_redaction_failed", platform.Code(err))
	var nilSrc *AppendixSource
	_, err = nilSrc.Build(env.ctx, "eng-1", []string{ev.ID})
	require.Equal(t, "target_evidence_redaction_failed", platform.Code(err))
}

func TestAppendixPurgedAndBounded(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\npurged-appendix-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyRetained))
	require.NoError(t, env.st.Purge(env.ctx, ev.ID, "operator-1"))

	out, err := (&AppendixSource{Reader: env.st, Exempt: NewExemptor(env.base), Base: env.base}).Build(env.ctx, "eng-1", []string{ev.ID})
	require.NoError(t, err)
	require.Contains(t, out, ev.ID)
	require.Contains(t, out, "purged")
	require.Contains(t, out, "PURGED")
	require.NotContains(t, out, string(raw))
	require.Contains(t, out, ev.PlaintextSHA256)

	big := bytes.Repeat([]byte("A"), int(maxAppendixBytes))
	bigStore := &Store{
		Records: env.records, Sealer: env.sealer, Dir: env.dir,
		MaxItemBytes: int64(len(big)) + 1024, MaxCampaignBytes: int64(len(big)) + 1<<20, Now: env.st.Now,
	}
	bigEv := mustCaptureEvidenceWith(t, bigStore, "eng-1", big)
	_, err = (&AppendixSource{Reader: bigStore, Exempt: NewExemptor(env.base), Base: env.base}).Build(env.ctx, "eng-1", []string{bigEv.ID})
	require.Equal(t, "target_evidence_too_large", platform.Code(err))
}

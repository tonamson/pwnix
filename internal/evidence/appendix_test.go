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

func TestAppendixRawTargetProof(t *testing.T) {
	env := newEvidenceTestEnv(t)
	env.base.AddSecret("operator-sentinel-v4")
	ex := NewExemptor(env.base)
	pem := []byte("-----BEGIN PRIVATE KEY-----\nappendix-v4-raw-target-pem\n-----END PRIVATE KEY-----")
	token := []byte("target-session-token-v4-proof-0123456789")
	otherSameEng := []byte("unlisted-same-engagement-proof-0123456789")
	foreign := []byte("foreign-engagement-proof-0123456789")

	pemEv := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, pem)
	tokenEv := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindSessionToken, token)
	otherEv := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindAuthToken, otherSameEng)
	foreignEv := mustCaptureEvidence(t, env, "eng-2", domain.SecretClassTargetEvidence, domain.EvidenceKindAuthToken, foreign)
	require.NoError(t, env.st.TransitionCustody(env.ctx, tokenEv.ID, "verifier-1", domain.CustodyVerified))

	src := &AppendixSource{Reader: env.st, Exempt: ex, Base: env.base}
	out, err := src.Build(env.ctx, "eng-1", []string{pemEv.ID, tokenEv.ID})
	require.NoError(t, err)
	require.Contains(t, out, pemEv.ID)
	require.Contains(t, out, tokenEv.ID)
	require.Contains(t, out, string(pem), "raw target PEM must be readable/included in appendix")
	require.Contains(t, out, string(token), "raw target token must be readable/included in appendix")
	require.Contains(t, out, "private_key")
	require.Contains(t, out, "session_token")
	require.Contains(t, out, "Plaintext SHA-256: "+pemEv.PlaintextSHA256)
	require.Contains(t, out, "Ciphertext SHA-256: "+pemEv.CiphertextSHA256)
	require.Contains(t, out, "Plaintext SHA-256: "+tokenEv.PlaintextSHA256)
	require.Contains(t, out, "Ciphertext SHA-256: "+tokenEv.CiphertextSHA256)
	require.Contains(t, out, "Custody: captured")
	require.Contains(t, out, "Custody: verified")
	require.Contains(t, out, "Retention until:")

	require.True(t, ex.Has("eng-1", pemEv.ID))
	require.True(t, ex.Has("eng-1", tokenEv.ID))
	require.False(t, ex.Has("eng-1", otherEv.ID), "unlisted same-engagement evidence ID must not be exempted")
	require.False(t, ex.Has("eng-1", foreignEv.ID), "cross-engagement evidence ID must not be exempted")
	require.False(t, ex.Has("eng-2", foreignEv.ID), "appendix build for eng-1 must not register eng-2 evidence")

	// Report integration through the scoped EvidenceExemptor: operator
	// sentinel is redacted, raw target proof values are retained.
	report := ex.RedactExcept("eng-1", "# Report\noperator-sentinel-v4\n"+out+"\n")
	require.NotContains(t, report, "operator-sentinel-v4")
	require.Contains(t, report, string(pem))
	require.Contains(t, report, string(token))
	require.Contains(t, report, pemEv.PlaintextSHA256)

	// Cross-engagement evidence IDs are rejected and never exempted.
	_, err = src.Build(env.ctx, "eng-1", []string{foreignEv.ID})
	require.Equal(t, "target_evidence_scope_denied", platform.Code(err))
	require.False(t, ex.Has("eng-1", foreignEv.ID))

	// A value exempt for another engagement is actively redacted for eng-1.
	require.NoError(t, ex.AddScoped("eng-2", foreignEv.ID, foreign))
	foreignReport := ex.RedactExcept("eng-1", "report "+string(foreign)+" end")
	require.NotContains(t, foreignReport, string(foreign))
	require.Contains(t, foreignReport, vault.RedactionMarker)

	// The same-engagement evidence excluded from Build is not in the appendix
	// output and not registered in the exemption map.
	require.NotContains(t, out, otherEv.ID)
	require.NotContains(t, out, string(otherSameEng))
	require.False(t, ex.Has("eng-1", otherEv.ID))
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

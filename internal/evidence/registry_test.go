package evidence_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
)

func TestRegistryRestoresOnlyTargetEvidence(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	targetRaw := []byte(env.sentinels.EVMPrivateKey)
	labRaw := []byte(env.sentinels.LabSeed)
	operatorRaw := []byte(env.sentinels.OperatorSecret)

	targetCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: targetRaw,
		RequestExemptionScopes: []string{"evidence_ui", "report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	seedCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		Source: "lab-seed", Data: labRaw, CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.NotEqual(t, targetCap.ID, seedCap.ID)

	reg := env.svc.Registry
	require.ErrorIs(t, reg.Add("op-direct", domain.SecretClassOperator, operatorRaw, []string{"report"}), evidence.ErrOperatorClassNotCapturable)
	require.ErrorIs(t, reg.Add("lab-direct", domain.SecretClassLabSeed, labRaw, []string{"report"}), evidence.ErrLabSeedNotPromoted)
	require.Error(t, reg.Add("bad-scope", domain.SecretClassTargetEvidence, targetRaw, []string{"prompt"}))
	require.False(t, reg.Has("op-direct"))

	text := "prefix " + string(targetRaw) + " middle " + string(labRaw) + " operator " + string(operatorRaw) + " suffix"
	base := func(s string) string {
		redacted := env.redactor.RedactString(s)
		// Exercise restoration after base redaction: base explicitly redacts
		// the target evidence value too, and the registry must restore it only
		// because a valid active exemption exists.
		redacted = strings.ReplaceAll(redacted, string(targetRaw), "[BASE-REDACTED]")
		return redacted
	}
	except := reg.RedactExcept(text, base)
	require.Contains(t, except, string(targetRaw))
	require.NotContains(t, except, string(labRaw))
	require.NotContains(t, except, string(operatorRaw))
	require.NotContains(t, except, env.sentinels.OperatorSecret)

	all := reg.RedactAll(text, base)
	require.NotContains(t, all, string(targetRaw))
	require.NotContains(t, all, string(labRaw))
	require.NotContains(t, all, string(operatorRaw))
	require.Contains(t, all, "[REDACTED]")

	// Expiring/revoking the exemption removes restoration after reload.
	exemptions, err := env.st.ListEvidenceExemptions(ctx, targetCap.ID)
	require.NoError(t, err)
	require.NotEmpty(t, exemptions)
	for _, ex := range exemptions {
		if ex.Scope == domain.EvidenceScopeReport || ex.Scope == domain.EvidenceScopeUI {
			require.NoError(t, env.st.RevokeEvidenceExemption(ctx, ex.ID, env.now.Add(time.Minute)))
		}
	}
	require.NoError(t, reg.LoadExemptions(ctx))
	afterRevoke := reg.RedactExcept(text, base)
	require.NotContains(t, afterRevoke, string(targetRaw))
	require.NotContains(t, afterRevoke, string(labRaw))
	require.NotContains(t, afterRevoke, string(operatorRaw))
}

func TestEvidenceRestartReload(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	targetRaw := []byte(env.sentinels.Flag)
	unexemptRaw := []byte(env.sentinels.SessionToken)
	labRaw := []byte(env.sentinels.LabSeed)

	targetCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: targetRaw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	unexemptCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindSessionToken, Format: "generic_secret",
		Source: "target/session", Data: unexemptRaw, CapturedBy: "operator",
	})
	require.NoError(t, err)
	seedCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		Source: "lab-seed", Data: labRaw, CapturedBy: "operator",
	})
	require.NoError(t, err)

	// Simulate restart: fresh Service/Registry over the same SQLite DB,
	// artifact directory and sealer key. No plaintext is persisted in SQLite.
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, targetRaw))
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, unexemptRaw))
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, labRaw))

	freshReg := evidence.NewRegistry(env.st, env.redactor)
	freshReg.Artifacts = env.artifacts
	freshReg.Sealer = env.sealer
	freshReg.Now = env.nowFn
	freshSvc := &evidence.Service{
		Store: env.st, Artifacts: env.artifacts, Sealer: env.sealer,
		Verify: env.verifySvc, Redactor: env.redactor, Registry: freshReg,
		Now: env.nowFn, NewID: env.nextID,
	}
	require.NoError(t, freshSvc.Registry.LoadExemptions(ctx))

	text := "target " + string(targetRaw) + " unexempt " + string(unexemptRaw) + " lab " + string(labRaw) + " operator " + env.sentinels.OperatorSecret
	except := freshSvc.Registry.RedactExcept(text, env.redactor.RedactString)
	require.Contains(t, except, string(targetRaw))
	require.NotContains(t, except, string(unexemptRaw))
	require.NotContains(t, except, string(labRaw))
	require.NotContains(t, except, env.sentinels.OperatorSecret)
	all := freshSvc.Registry.RedactAll(text, env.redactor.RedactString)
	require.NotContains(t, all, string(targetRaw))
	require.NotContains(t, all, string(unexemptRaw))
	require.NotContains(t, all, string(labRaw))
	require.NotContains(t, all, env.sentinels.OperatorSecret)

	raw, err := freshSvc.OpenRaw(ctx, targetCap.ID, evidence.Actor{Kind: "operator", ID: "op-restart"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, targetRaw, raw)
	_, err = freshSvc.OpenRaw(ctx, unexemptCap.ID, evidence.Actor{Kind: "operator", ID: "op-restart"}, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
	_, err = freshSvc.OpenRaw(ctx, seedCap.ID, evidence.Actor{Kind: "operator", ID: "op-restart"}, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrLabSeedNotPromoted)

	// Base redactor still redacts operator secrets and a nil base fails closed.
	require.NotContains(t, freshSvc.Registry.RedactExcept("x "+env.sentinels.OperatorSecret+" y", env.redactor.RedactString), env.sentinels.OperatorSecret)
	require.NotEmpty(t, freshSvc.Registry.RedactAll("x "+env.sentinels.OperatorSecret+" y", nil))
	require.NotContains(t, freshSvc.Registry.RedactAll("x "+env.sentinels.OperatorSecret+" y", nil), env.sentinels.OperatorSecret)

	// A bare NewRegistry(st, redactor) can still reload from the remembered
	// in-process runtime wiring without the caller restating artifacts/sealer.
	bareReg := evidence.NewRegistry(env.st, env.redactor)
	require.NoError(t, bareReg.LoadExemptions(ctx))
	require.Contains(t, bareReg.RedactExcept("x "+string(targetRaw), env.redactor.RedactString), string(targetRaw))

	// A registry without store/loader fails closed on reload.
	emptyReg := evidence.NewRegistry(nil, env.redactor)
	require.Error(t, emptyReg.LoadExemptions(context.Background()))
}

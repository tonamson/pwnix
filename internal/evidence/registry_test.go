package evidence_test

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/secrets"
	"pwnix/internal/vault"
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
		LabID: "lab-seed", Source: "lab-seed", Data: labRaw, CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.NotEqual(t, targetCap.ID, seedCap.ID)

	reg := env.svc.Registry
	require.ErrorIs(t, reg.Add("op-direct", domain.SecretClassOperator, operatorRaw, []string{"report"}), evidence.ErrOperatorClassNotCapturable)
	require.ErrorIs(t, reg.Add("lab-direct", domain.SecretClassLabSeed, labRaw, []string{"report"}), evidence.ErrLabSeedNotPromoted)
	require.Error(t, reg.Add("bad-scope", domain.SecretClassTargetEvidence, targetRaw, []string{"prompt"}))
	require.False(t, reg.Has("op-direct"))

	text := "prefix " + string(targetRaw) + " middle " + string(labRaw) + " operator " + string(operatorRaw) + " suffix"
	base := env.redactor.RedactString
	except := reg.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base)
	require.Contains(t, except, string(targetRaw))
	require.NotContains(t, except, string(labRaw))
	require.NotContains(t, except, string(operatorRaw))
	require.NotContains(t, except, env.sentinels.OperatorSecret)

	// The plan-compat unscoped signature has no engagement/purpose context and
	// is fail-closed: it never restores target evidence.
	unscoped := reg.RedactExcept(text, base)
	require.NotContains(t, unscoped, string(targetRaw))
	require.NotContains(t, unscoped, string(labRaw))
	require.NotContains(t, unscoped, string(operatorRaw))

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
	afterRevoke := reg.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base)
	require.NotContains(t, afterRevoke, string(targetRaw))
	require.NotContains(t, afterRevoke, string(labRaw))
	require.NotContains(t, afterRevoke, string(operatorRaw))
}

func TestRegistryEngagementIsolationPurposeAndImmediateRevoke(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	engA := seedEngagement(t, env.st)
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	engB := domain.Engagement{
		ID: "eng-v5t3-b", Name: "second engagement", Client: "owner",
		AuthorizedBy: "owner", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, env.st.CreateEngagement(ctx, engB))

	rawA := []byte(env.sentinels.Flag)
	rawB := []byte(env.sentinels.SessionToken)
	capA, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: engA.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/a", Data: rawA,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	capB, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: engB.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindSessionToken, Format: "generic_secret",
		Source: "target/b", Data: rawB,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)

	reg := env.svc.Registry
	base := env.redactor.RedactString
	text := "A=" + string(rawA) + " B=" + string(rawB)

	gotA := reg.RedactExceptFor(engA.ID, evidence.PurposeReport, text, base)
	require.Contains(t, gotA, string(rawA))
	require.NotContains(t, gotA, string(rawB), "foreign engagement value must not leak into engA report")

	gotB := reg.RedactExceptFor(engB.ID, evidence.PurposeReport, text, base)
	require.Contains(t, gotB, string(rawB))
	require.NotContains(t, gotB, string(rawA), "foreign engagement value must not leak into engB report")

	// Wrong surface: capA only has report scope, not evidence_ui.
	wrongSurface := reg.RedactExceptFor(engA.ID, evidence.PurposeUIReveal, text, base)
	require.NotContains(t, wrongSurface, string(rawA))

	// Wrong/unknown engagement never restores.
	unknown := reg.RedactExceptFor("eng-unknown", evidence.PurposeReport, text, base)
	require.NotContains(t, unknown, string(rawA))
	require.NotContains(t, unknown, string(rawB))

	// Immediate revocation through Service.RevokeExemption removes registry
	// restoration without waiting for a reload, and audit/event are recorded.
	exA, err := env.st.ListEvidenceExemptions(ctx, capA.ID)
	require.NoError(t, err)
	require.Len(t, exA, 1)
	require.NoError(t, env.svc.RevokeExemption(ctx, exA[0].ID, "op-revoker", "immediate revoke"))
	afterRevoke := reg.RedactExceptFor(engA.ID, evidence.PurposeReport, text, base)
	require.NotContains(t, afterRevoke, string(rawA))
	// engB still restores for its own engagement while engA does not.
	afterRevokeB := reg.RedactExceptFor(engB.ID, evidence.PurposeReport, text, base)
	require.Contains(t, afterRevokeB, string(rawB))
	require.NotContains(t, afterRevokeB, string(rawA))

	logs, err := env.st.ListEvidenceAccessLogs(ctx, capA.ID)
	require.NoError(t, err)
	var revokeAudit bool
	for _, l := range logs {
		if l.V5Action == "exemption_revoke" && l.Allowed {
			revokeAudit = true
		}
	}
	require.True(t, revokeAudit)
	var revokeEvent bool
	for _, ev := range v5Events(t, env.st, evidence.EventCryptoCustodyUpdated) {
		if strings.Contains(ev.PayloadJSON, "exemption_revoke") && strings.Contains(ev.PayloadJSON, exA[0].ID) {
			revokeEvent = true
		}
	}
	require.True(t, revokeEvent)

	// Expiry stops restoration immediately without reload.
	expiringCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: engB.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/expiring", Data: []byte("flag{expiring_registry_scope}"), CapturedBy: "operator",
	})
	require.NoError(t, err)
	_, err = env.svc.GrantExemption(ctx, expiringCap.ID, domain.EvidenceScopeReport, "op-1", "short-lived", env.now.Add(time.Hour))
	require.NoError(t, err)
	expText := "x flag{expiring_registry_scope} y"
	require.Contains(t, reg.RedactExceptFor(engB.ID, evidence.PurposeReport, expText, base), "flag{expiring_registry_scope}")
	env.now = env.now.Add(2 * time.Hour)
	require.NotContains(t, reg.RedactExceptFor(engB.ID, evidence.PurposeReport, expText, base), "flag{expiring_registry_scope}")
	_ = capB
}

func TestRegistryBaseRedactorKnownSecretFailsClosed(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	baseOnlySecret := "BASE_ONLY_OPERATOR_SECRET_V5_T3_9f3c2a"
	baseRedactor := vault.NewRedactor()
	baseRedactor.AddSecret(baseOnlySecret)

	targetRaw := []byte("target proof containing " + baseOnlySecret + " tail")
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindOther, Format: "other",
		Source: "target/config", Data: targetRaw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)

	reg := env.svc.Registry
	text := "prefix " + string(targetRaw) + " suffix"
	// Explicit base-redactor API supplies exact matcher directly.
	out := reg.RedactExceptForRedactor(eng.ID, evidence.PurposeReport, text, baseRedactor)
	require.NotContains(t, out, baseOnlySecret)
	require.NotContains(t, out, string(targetRaw))
	require.Contains(t, out, vault.RedactionMarker)

	// Registry exact secret (without caller base knowing it) also fails closed.
	env.redactor.AddSecret("registry-exact-only-secret-v5t3")
	raw2 := []byte("target proof with registry-exact-only-secret-v5t3 inside")
	cap2, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindOther, Format: "other",
		Source: "target/config2", Data: raw2,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	// Capture itself rejects registry-known operator secrets.
	require.ErrorIs(t, err, evidence.ErrOperatorSecretInTarget)
	require.Empty(t, cap2.ID)
	// Direct registry Add of a value containing a registry exact secret is
	// never restored even if manually registered.
	rawDirect := []byte("direct registry proof registry-exact-only-secret-v5t3 end")
	require.NoError(t, reg.AddForEngagement(eng.ID, "cap-direct-op", domain.SecretClassTargetEvidence, rawDirect, []string{"report"}))
	outDirect := reg.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(rawDirect)+" y", env.redactor.RedactString)
	require.NotContains(t, outDirect, "registry-exact-only-secret-v5t3")
	require.NotContains(t, outDirect, string(rawDirect))

	// Pattern-shaped candidate containing a base-only exact operator secret is
	// blocked when the caller exposes the base redactor object explicitly.
	rawPatternSecret := []byte("DB_PASSWORD=" + baseOnlySecret)
	_, err = env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindEnvDump, Format: "env_dump",
		Source: "target/env-with-base-secret", Data: rawPatternSecret,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	// Explicit RedactExceptForRedactor blocks base-only exact secret hidden
	// inside a pattern-shaped target value.
	outExplicitPattern := reg.RedactExceptForRedactor(eng.ID, evidence.PurposeReport, "x "+string(rawPatternSecret)+" y", baseRedactor)
	require.NotContains(t, outExplicitPattern, baseOnlySecret)
	require.NotContains(t, outExplicitPattern, string(rawPatternSecret))

	// Setting Registry.BaseRedactor explicitly also makes the generic
	// callback form check that matcher.
	reg.BaseRedactor = baseRedactor
	outPatternSecret := reg.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(rawPatternSecret)+" y", baseRedactor.RedactString)
	require.NotContains(t, outPatternSecret, baseOnlySecret)
	require.NotContains(t, outPatternSecret, string(rawPatternSecret))
	_ = cap
}

func TestRegistryAutoWiredBaseRedactorBlocksPatternSecret(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	baseRedactor := vault.NewRedactor()
	baseRedactor.AddSecret("hunter2")
	raw := []byte("DB_PASSWORD=hunter2")
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindEnvDump, Format: "env_dump",
		Source: "target/.env", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	text := "x " + string(raw) + " y"

	// NewRegistry(store, redactor) auto-wires BaseRedactor/exact matcher.
	autoReg := evidence.NewRegistry(env.st, baseRedactor)
	require.Same(t, baseRedactor, autoReg.BaseRedactor)
	autoReg.Artifacts = env.artifacts
	autoReg.Sealer = env.sealer
	autoReg.Now = env.nowFn
	require.NoError(t, autoReg.LoadExemptions(ctx))
	out := autoReg.RedactExceptFor(eng.ID, evidence.PurposeReport, text, baseRedactor.RedactString)
	require.NotContains(t, out, "hunter2")
	require.NotContains(t, out, string(raw))
	require.Contains(t, out, vault.RedactionMarker)

	// Service.ensureRegistry auto-wires BaseRedactor from Service.Redactor.
	freshSvc := &evidence.Service{
		Store: env.st, Artifacts: env.artifacts, Sealer: env.sealer,
		Verify: env.verifySvc, Redactor: baseRedactor, Now: env.nowFn,
	}
	_, err = freshSvc.GrantExemption(ctx, cap.ID, domain.EvidenceScopeVerifier, "op-1", "auto wire test", env.now.Add(time.Hour))
	require.NoError(t, err)
	require.NotNil(t, freshSvc.Registry)
	require.Same(t, baseRedactor, freshSvc.Registry.BaseRedactor)
	require.NoError(t, freshSvc.Registry.LoadExemptions(ctx))
	outSvc := freshSvc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, text, baseRedactor.RedactString)
	require.NotContains(t, outSvc, "hunter2")
	require.NotContains(t, outSvc, string(raw))
	require.Contains(t, outSvc, vault.RedactionMarker)
}

func TestRegistryCustomPatternBaseAndNoMatcherFailClosed(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte("DB_PASSWORD=random-target-value-12345")
	_, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindEnvDump, Format: "env_dump",
		Source: "target/.env", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)

	// Custom base pattern redaction (no exact secrets) must not block
	// restoration of authorized pattern-shaped target evidence.
	customBase := func(s string) string {
		return strings.ReplaceAll(s, "CUSTOM_MARKER", "[CUSTOM]")
	}
	text := "CUSTOM_MARKER prefix " + string(raw) + " suffix"
	out := env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, text, customBase)
	require.Contains(t, out, string(raw))
	require.NotContains(t, out, "CUSTOM_MARKER")
	require.Contains(t, out, "[CUSTOM]")

	// No exact-secret matcher configured => generic base callback fails closed
	// (no target restoration).
	noMatcher := evidence.NewRegistry(env.st, nil)
	require.NoError(t, noMatcher.AddForEngagement(eng.ID, "cap-no-matcher", domain.SecretClassTargetEvidence, raw, []string{"report"}))
	identity := func(s string) string { return s }
	failClosed := noMatcher.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", identity)
	require.NotContains(t, failClosed, string(raw))
	require.Contains(t, failClosed, vault.RedactionMarker)
}

func TestRegistryPatternShapedTargetEvidenceRestores(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	base := env.redactor.RedactString
	cases := []struct {
		name   string
		kind   domain.EvidenceKind
		format string
		raw    string
	}{
		{"aws_key", domain.EvidenceKindOther, "other", "AKIAIOSFODNN7EXAMPLE"},
		{"env_dump_password", domain.EvidenceKindEnvDump, "env_dump", "SYNTHETIC_DB_HOST=db.invalid\nSYNTHETIC_DB_PASSWORD=synthetic-env-password-sentinel"},
		{"bearer_jwt", domain.EvidenceKindSessionToken, "generic_secret", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0YXJnZXQifQ.sig"},
		{"sk_key", domain.EvidenceKindCredential, "generic_secret", "sk-target1234567890abcdef"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			// Confirm the normal base redactor patterns would rewrite this
			// target value; restoration must still win under report exemption.
			require.NotEqual(t, string(raw), base(string(raw)))
			cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
				EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
				Kind: tc.kind, Format: tc.format,
				Source: "target/" + tc.name, Data: raw,
				RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
			})
			require.NoError(t, err)
			require.NotEmpty(t, cap.ID)
			text := "prefix " + string(raw) + " operator " + env.sentinels.OperatorSecret + " suffix"
			out := env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base)
			require.Contains(t, out, string(raw), "pattern-shaped target evidence must restore under active report exemption")
			require.NotContains(t, out, env.sentinels.OperatorSecret)
		})
	}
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
		LabID: "lab-seed", Source: "lab-seed", Data: labRaw, CapturedBy: "operator",
	})
	require.NoError(t, err)

	// Simulate restart: fresh Service/Registry over the same SQLite DB,
	// artifact directory and sealer key with explicit runtime deps (no global
	// runtime hint). No plaintext is persisted in SQLite.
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
	base := env.redactor.RedactString
	except := freshSvc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base)
	require.Contains(t, except, string(targetRaw))
	require.NotContains(t, except, string(unexemptRaw))
	require.NotContains(t, except, string(labRaw))
	require.NotContains(t, except, env.sentinels.OperatorSecret)
	all := freshSvc.Registry.RedactAll(text, base)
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
	require.NotContains(t, freshSvc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+env.sentinels.OperatorSecret+" y", base), env.sentinels.OperatorSecret)
	require.NotEmpty(t, freshSvc.Registry.RedactAll("x "+env.sentinels.OperatorSecret+" y", nil))
	require.NotContains(t, freshSvc.Registry.RedactAll("x "+env.sentinels.OperatorSecret+" y", nil), env.sentinels.OperatorSecret)

	// A bare NewRegistry(st, redactor) has no explicit Artifacts/Sealer/Loader
	// runtime wiring and must fail closed on reload and never restore.
	bareReg := evidence.NewRegistry(env.st, env.redactor)
	err = bareReg.LoadExemptions(ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "Artifacts")
	require.NotContains(t, bareReg.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(targetRaw), base), string(targetRaw))
	require.NotContains(t, bareReg.RedactAll("x "+string(targetRaw), base), string(targetRaw))

	// A registry without store/loader fails closed on reload.
	emptyReg := evidence.NewRegistry(nil, env.redactor)
	require.Error(t, emptyReg.LoadExemptions(context.Background()))
}

func TestEvidenceReloadFailureDegradesFailClosed(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	targetRaw := []byte(env.sentinels.Flag)
	labRaw := []byte(env.sentinels.LabSeed)
	capTarget, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: targetRaw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	capSeed, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		LabID: "lab-seed", Source: "lab-seed", Data: labRaw, CapturedBy: "operator",
	})
	require.NoError(t, err)

	base := env.redactor.RedactString
	freshReg := evidence.NewRegistry(env.st, env.redactor)
	freshReg.Artifacts = env.artifacts
	freshReg.Sealer = env.sealer
	freshReg.Now = env.nowFn
	require.NoError(t, freshReg.LoadExemptions(ctx))
	text := "target " + string(targetRaw) + " lab " + string(labRaw)
	require.Contains(t, freshReg.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base), string(targetRaw))

	// Revoke the DB exemption, then force a reload failure (wrong sealer).
	// The old registry entry with the old active scope must NOT remain
	// restorable on error: reload clears/degrade state fail-closed.
	exemptions, err := env.st.ListEvidenceExemptions(ctx, capTarget.ID)
	require.NoError(t, err)
	for _, ex := range exemptions {
		require.NoError(t, env.st.RevokeEvidenceExemption(ctx, ex.ID, env.now.Add(time.Minute)))
	}
	wrongSealer, err := secrets.New(bytes.Repeat([]byte{0x99}, 32))
	require.NoError(t, err)
	freshReg.Sealer = wrongSealer
	err = freshReg.LoadExemptions(ctx)
	require.Error(t, err)
	require.False(t, freshReg.Has(capTarget.ID))
	afterFail := freshReg.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base)
	require.NotContains(t, afterFail, string(targetRaw))
	require.NotContains(t, afterFail, string(labRaw))
	require.NotContains(t, freshReg.RedactAll(text, base), string(labRaw))

	// Lab seed decrypt failure must not silently drop redaction: fail closed,
	// return error, and keep both lab seed and target values unrecoverable.
	freshReg2 := evidence.NewRegistry(env.st, env.redactor)
	freshReg2.Artifacts = env.artifacts
	freshReg2.Sealer = env.sealer
	freshReg2.Now = env.nowFn
	// Restore target exemption so only lab seed decrypt fails.
	_, err = env.svc.GrantExemption(ctx, capTarget.ID, domain.EvidenceScopeReport, "op-1", "reload grant", env.now.Add(time.Hour))
	require.NoError(t, err)
	require.NoError(t, freshReg2.LoadExemptions(ctx))
	// Remove the lab seed artifact file to induce lab-seed decrypt failure.
	_, rec, err := env.artifacts.Read(ctx, capSeed.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.NoError(t, os.Remove(rec.Path))
	err = freshReg2.LoadExemptions(ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab seed")
	require.False(t, freshReg2.Has(capTarget.ID))
	require.NotContains(t, freshReg2.RedactAll("x "+string(labRaw)+" y", base), string(labRaw))
	require.NotContains(t, freshReg2.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(targetRaw)+" y", base), string(targetRaw))
	require.NotContains(t, freshReg2.RedactAll("x "+string(targetRaw)+" y", base), string(targetRaw))
	_ = capTarget
}

func TestRegistryConcurrentReloadAndRedaction(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.Flag)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	reg := env.svc.Registry
	base := env.redactor.RedactString
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := reg.LoadExemptions(ctx); err != nil {
				errs <- err
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := reg.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", base)
			if !strings.Contains(out, string(raw)) {
				errs <- context.DeadlineExceeded
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.True(t, reg.Has(cap.ID))
}

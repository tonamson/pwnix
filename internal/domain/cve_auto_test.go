package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func autoTestHash(ch byte) string {
	return strings.Repeat(string(ch), 64)
}

func validAutoVerifySettings() AutoVerifySettings {
	s := DefaultAutoVerifySettings()
	s.Enabled = true
	s.ResearchProviderProfileID = "p-research"
	s.ResearchModel = "model-research"
	s.UpdatedBy = "operator"
	s.UpdatedAt = time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	return s
}

func validAutoEvidence() AutoEvidence {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	return AutoEvidence{
		ID:             "ev_1",
		CVEID:          "CVE-2025-1234",
		SourceKey:      "nvd",
		URL:            "https://nvd.nist.gov/vuln/detail/CVE-2025-1234",
		URLHash:        autoTestHash('a'),
		Title:          "NVD CVE-2025-1234",
		MediaType:      "text/plain",
		ArtifactID:     "art_1",
		RawSHA256:      autoTestHash('b'),
		TextSHA256:     autoTestHash('c'),
		TextBytes:      128,
		HTTPStatus:     200,
		WarningsJSON:   `[{"code":"truncated","source_key":"nvd","detail":"bounded detail"}]`,
		ProvenanceJSON: `{"source":"nvd"}`,
		FetchedAt:      now,
		ExpiresAt:      now.Add(168 * time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
}

func validResearchRun() ResearchRun {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	return ResearchRun{
		ID:                    "cres_1",
		BatchID:               "batch_1",
		CVEID:                 "CVE-2025-1234",
		Trigger:               DistillTriggerManual,
		Status:                ResearchRunQueued,
		RequestedBy:           "operator",
		ResearchPromptVersion: "cve_research_v1",
		ResearchSchemaVersion: "cve_research_v1",
		PromptSHA256:          autoTestHash('a'),
		EvidenceManifestHash:  autoTestHash('b'),
		EvidenceIDsJSON:       `["ev_1"]`,
		SkillHashesJSON:       `[]`,
		ClaimsJSON:            `[]`,
		WarningsJSON:          `[{"code":"rate_limited","source_key":"epss","detail":"429"}]`,
		UsageRecordIDsJSON:    `[1,2]`,
		TokensInput:           100,
		TokensOutput:          50,
		Attempts:              1,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
}

func validVerification() Verification {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	return Verification{
		ID:                        "ver_1",
		CVEID:                     "CVE-2025-1234",
		ResearchRunID:             "cres_1",
		DocID:                     "kdoc_1",
		DocVersion:                1,
		DocContentHash:            autoTestHash('a'),
		EvidenceManifestHash:      autoTestHash('b'),
		VerifierProviderProfileID: "p-verify",
		VerifierModel:             "model-verify",
		VerifierPromptVersion:     "cve_verify_v1",
		VerifierSchemaVersion:     "cve_verify_v1",
		PromptSHA256:              autoTestHash('c'),
		SkillHashesJSON:           `[]`,
		Independence:              VerifierIndependenceDistinctProvider,
		Verdict:                   VerificationVerdictVerified,
		GatePassed:                true,
		GatePolicyVersion:         "cve_verify_gate_v1",
		GateConfigHash:            autoTestHash('d'),
		GateReasonsJSON:           `[]`,
		VerdictJSON:               `{"summary":"ok"}`,
		VerifierConfidence:        0.95,
		VerifierScore:             1,
		ClaimsTotal:               2,
		ClaimsSupported:           2,
		UsageRecordIDsJSON:        `[3]`,
		TokensInput:               200,
		TokensOutput:              100,
		Attempts:                  1,
		WarningsJSON:              `[{"code":"truncated","source_key":"nvd","detail":"bounded"}]`,
		CreatedAt:                 now,
		UpdatedAt:                 now,
		CompletedAt:               now,
	}
}

func validAutoVerifyState() AutoVerifyState {
	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	return AutoVerifyState{
		CVEID:            "CVE-2025-1234",
		Stage:            AutoVerifyStageIdle,
		NextRetryAt:      now.Add(15 * time.Minute),
		WarningCodesJSON: `[]`,
		WarningCount:     0,
		LastAttemptedAt:  now,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

func TestCveAutoVerifiedByAndIndependence(t *testing.T) {
	for _, v := range []VerifiedBy{VerifiedByNone, VerifiedByOperator, VerifiedByAIVerifier} {
		require.True(t, v.Valid(), v)
	}
	require.False(t, VerifiedBy("model").Valid())

	doc := validDistillDoc()
	require.Equal(t, VerifiedByNone, doc.EffectiveVerifiedBy())
	doc.Trust = KnowledgeTrustVerified
	require.Equal(t, VerifiedByOperator, doc.EffectiveVerifiedBy(), "legacy verified empty column is operator")
	doc.VerifiedBy = string(VerifiedByAIVerifier)
	require.Equal(t, VerifiedByAIVerifier, doc.EffectiveVerifiedBy())

	idea := validAttackIdea()
	require.Equal(t, VerifiedByNone, idea.EffectiveVerifiedBy())
	idea.Trust = KnowledgeTrustVerified
	require.Equal(t, VerifiedByOperator, idea.EffectiveVerifiedBy())
	idea.VerifiedBy = string(VerifiedByOperator)
	require.Equal(t, VerifiedByOperator, idea.EffectiveVerifiedBy())

	cases := []struct {
		rp, rm, vp, vm string
		want           VerifierIndependence
	}{
		{"p1", "m1", "p1", "m1", VerifierIndependenceSameModelSeparateCall},
		{"p1", "m1", "", "", VerifierIndependenceSameModelSeparateCall},
		{"p1", "m1", "p1", "m2", VerifierIndependenceDistinctModel},
		{"p1", "m1", "", "m2", VerifierIndependenceDistinctModel},
		{"p1", "m1", "p2", "m1", VerifierIndependenceDistinctProvider},
		{"p1", "m1", "p2", "m2", VerifierIndependenceDistinctProvider},
		{" p1 ", " m1 ", " p2 ", " m2 ", VerifierIndependenceDistinctProvider},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, ComputeVerifierIndependence(tc.rp, tc.rm, tc.vp, tc.vm), tc)
	}

	require.False(t, VerifierIndependence("").Valid())
	require.True(t, VerifierIndependenceSameModelSeparateCall.Satisfies(VerifierIndependencePolicyAny))
	require.False(t, VerifierIndependenceSameModelSeparateCall.Satisfies(VerifierIndependencePolicyDistinctModel))
	require.False(t, VerifierIndependenceSameModelSeparateCall.Satisfies(VerifierIndependencePolicyDistinctProvider))
	require.True(t, VerifierIndependenceDistinctModel.Satisfies(VerifierIndependencePolicyDistinctModel))
	require.True(t, VerifierIndependenceDistinctModel.Satisfies(VerifierIndependencePolicyAny))
	require.False(t, VerifierIndependenceDistinctModel.Satisfies(VerifierIndependencePolicyDistinctProvider))
	require.True(t, VerifierIndependenceDistinctProvider.Satisfies(VerifierIndependencePolicyDistinctProvider))
	require.True(t, VerifierIndependenceDistinctProvider.Satisfies(VerifierIndependencePolicyDistinctModel))
	require.False(t, VerifierIndependenceDistinctProvider.Satisfies(VerifierIndependencePolicy("bogus")))
	for _, p := range []VerifierIndependencePolicy{
		VerifierIndependencePolicyAny, VerifierIndependencePolicyDistinctModel, VerifierIndependencePolicyDistinctProvider,
	} {
		require.True(t, p.Valid(), p)
	}
	require.False(t, VerifierIndependencePolicy("bogus").Valid())
}

func TestCveAutoWarnings(t *testing.T) {
	valid := []AutoWarningCode{
		AutoWarningSkippedUnallowlisted,
		AutoWarningSkippedUnsupportedMediaType,
		AutoWarningSkippedExploitReference,
		AutoWarningBlocked,
		AutoWarningTooLarge,
		AutoWarningTooManyRedirects,
		AutoWarningTimeout,
		AutoWarningRateLimited,
		AutoWarningHTTPStatus,
		AutoWarningSourceDisabled,
		AutoWarningSourceUnavailable,
		AutoWarningSourceQuotaDeferred,
		AutoWarningStaleCacheFallback,
		AutoWarningTruncated,
		AutoWarningPaginationTruncated,
	}
	for _, code := range valid {
		require.True(t, code.Valid(), code)
		w := AutoWarning{Code: code, SourceKey: "nvd", Detail: "bounded"}
		require.NoError(t, w.Validate())
	}
	require.NoError(t, AutoWarning{Code: AutoWarningTimeout}.Validate(), "source key and detail are optional")

	bad := AutoWarning{Code: "free form warning"}
	require.ErrorContains(t, bad.Validate(), "code")
	bad = AutoWarning{Code: AutoWarningTimeout, SourceKey: strings.Repeat("x", 65)}
	require.Error(t, bad.Validate())
	bad = AutoWarning{Code: AutoWarningTimeout, SourceKey: "bad source!"}
	require.Error(t, bad.Validate())
	bad = AutoWarning{Code: AutoWarningTimeout, Detail: strings.Repeat("x", 2049)}
	require.Error(t, bad.Validate())
	bad = AutoWarning{Code: AutoWarningTimeout, Detail: "bad\x00detail"}
	require.Error(t, bad.Validate())
	bad = AutoWarning{Code: AutoWarningTimeout, Detail: string([]byte{0xff})}
	require.Error(t, bad.Validate())

	ws := []AutoWarning{
		{Code: AutoWarningTimeout},
		{Code: AutoWarningBlocked},
		{Code: AutoWarningTimeout},
		{Code: AutoWarningRateLimited},
	}
	require.Equal(t, []string{"blocked", "rate_limited", "timeout"}, WarningCodes(ws))
	require.Equal(t, []string{}, WarningCodes(nil))
	require.Equal(t, []string{}, WarningCodes([]AutoWarning{}))
}

func TestAutoVerifySettingsValidation(t *testing.T) {
	def := DefaultAutoVerifySettings()
	require.Equal(t, 1, def.ID)
	require.False(t, def.Enabled)
	require.True(t, def.AutoPromote)
	require.Equal(t, "cve_research_v1", def.ResearchPromptVersion)
	require.Equal(t, "cve_verify_v1", def.VerifyPromptVersion)
	require.Equal(t, 16384, def.MaxOutputTokens)
	require.Equal(t, 0, def.TokenBudgetPerRun)
	require.Equal(t, 50, def.MaxBacklog)
	require.Equal(t, 10, def.BatchSize)
	require.Equal(t, 3, def.MaxAttempts)
	require.Equal(t, 0.85, def.MinVerifierConfidence)
	require.Equal(t, 0.85, def.MinVerifierScore)
	require.Equal(t, 0, def.MaxUnsupportedClaims)
	require.Equal(t, 0, def.MaxContradictions)
	require.Equal(t, VerifierIndependencePolicyAny, def.VerifierIndependenceRequired)
	require.Equal(t, 168, def.EvidenceTTLHours)
	require.False(t, def.Paused)
	require.NoError(t, def.Validate())

	normalized := NormalizeAutoVerifySettings(AutoVerifySettings{ID: 0})
	require.Equal(t, 1, normalized.ID)
	require.Equal(t, "cve_research_v1", normalized.ResearchPromptVersion)
	require.Equal(t, "cve_verify_v1", normalized.VerifyPromptVersion)
	require.Equal(t, 16384, normalized.MaxOutputTokens)
	require.Equal(t, 50, normalized.MaxBacklog)
	require.Equal(t, 10, normalized.BatchSize)
	require.Equal(t, 3, normalized.MaxAttempts)
	require.Equal(t, VerifierIndependencePolicyAny, normalized.VerifierIndependenceRequired)
	require.Equal(t, 168, normalized.EvidenceTTLHours)
	require.NoError(t, normalized.Validate())

	valid := validAutoVerifySettings()
	require.NoError(t, valid.Validate())

	disabled := DefaultAutoVerifySettings()
	require.NoError(t, disabled.Validate(), "disabled settings may omit providers")

	bad := valid
	bad.ID = 2
	require.ErrorContains(t, bad.Validate(), "id")
	bad = valid
	bad.ResearchPromptVersion = "cve_research_v2"
	require.ErrorContains(t, bad.Validate(), "research_prompt_version")
	bad = valid
	bad.VerifyPromptVersion = "cve_verify_v2"
	require.ErrorContains(t, bad.Validate(), "verify_prompt_version")
	bad = valid
	bad.MaxOutputTokens = 1023
	require.ErrorContains(t, bad.Validate(), "max_output_tokens")
	bad = valid
	bad.MaxOutputTokens = 32769
	require.ErrorContains(t, bad.Validate(), "max_output_tokens")
	bad = valid
	bad.TokenBudgetPerRun = -1
	require.ErrorContains(t, bad.Validate(), "token_budget_per_run")
	bad = valid
	bad.MaxBacklog = 501
	require.ErrorContains(t, bad.Validate(), "max_backlog")
	bad = valid
	bad.BatchSize = 51
	require.ErrorContains(t, bad.Validate(), "batch_size")
	bad = valid
	bad.MaxAttempts = 6
	require.ErrorContains(t, bad.Validate(), "max_attempts")
	bad = valid
	bad.MinVerifierConfidence = 1.1
	require.ErrorContains(t, bad.Validate(), "min_verifier_confidence")
	bad = valid
	bad.MinVerifierConfidence = -0.1
	require.ErrorContains(t, bad.Validate(), "min_verifier_confidence")
	bad = valid
	bad.MinVerifierScore = 1.1
	require.ErrorContains(t, bad.Validate(), "min_verifier_score")
	bad = valid
	bad.MaxUnsupportedClaims = 21
	require.ErrorContains(t, bad.Validate(), "max_unsupported_claims")
	bad = valid
	bad.MaxContradictions = 21
	require.ErrorContains(t, bad.Validate(), "max_contradictions")
	bad = valid
	bad.VerifierIndependenceRequired = "bogus"
	require.ErrorContains(t, bad.Validate(), "verifier_independence_required")
	bad = valid
	bad.EvidenceTTLHours = 0
	require.ErrorContains(t, bad.Validate(), "evidence_ttl_hours")
	bad = valid
	bad.EvidenceTTLHours = 721
	require.ErrorContains(t, bad.Validate(), "evidence_ttl_hours")

	noProvider := valid
	noProvider.ResearchProviderProfileID = ""
	require.ErrorContains(t, noProvider.Validate(), "research_provider_profile_id")
	noModel := valid
	noModel.ResearchModel = ""
	require.ErrorContains(t, noModel.Validate(), "research_model")

	// Policy is enforced when enabled; empty verifier fields inherit research.
	policySame := valid
	policySame.VerifierIndependenceRequired = VerifierIndependencePolicyDistinctModel
	policySame.VerifierProviderProfileID = ""
	policySame.VerifierModel = ""
	require.ErrorContains(t, policySame.Validate(), "independence")
	policyDiffModel := policySame
	policyDiffModel.VerifierModel = "model-verify"
	require.NoError(t, policyDiffModel.Validate())
	policyProvider := valid
	policyProvider.VerifierIndependenceRequired = VerifierIndependencePolicyDistinctProvider
	policyProvider.VerifierModel = "model-verify"
	require.ErrorContains(t, policyProvider.Validate(), "independence")
	policyProvider.VerifierProviderProfileID = "p-verify"
	require.NoError(t, policyProvider.Validate())

	disabledPolicy := DefaultAutoVerifySettings()
	disabledPolicy.VerifierIndependenceRequired = VerifierIndependencePolicyDistinctProvider
	require.NoError(t, disabledPolicy.Validate())
}

func TestAutoVerifyEvidenceValidation(t *testing.T) {
	ev := validAutoEvidence()
	require.NoError(t, ev.Validate())

	bad := ev
	bad.ID = ""
	require.ErrorContains(t, bad.Validate(), "id")
	bad = ev
	bad.ID = " ev_1 "
	require.ErrorContains(t, bad.Validate(), "id")
	bad = ev
	bad.CVEID = "cve-2025-1234"
	require.ErrorContains(t, bad.Validate(), "cve_id")
	bad = ev
	bad.SourceKey = ""
	require.ErrorContains(t, bad.Validate(), "source_key")
	bad = ev
	bad.SourceKey = "BAD SOURCE"
	require.ErrorContains(t, bad.Validate(), "source_key")
	bad = ev
	bad.URL = ""
	require.ErrorContains(t, bad.Validate(), "url")
	bad = ev
	bad.URL = "ftp://example.com/a"
	require.ErrorContains(t, bad.Validate(), "url")
	bad = ev
	bad.URL = "https://user:pass@example.com/a"
	require.ErrorContains(t, bad.Validate(), "url")
	bad = ev
	bad.URLHash = "short"
	require.ErrorContains(t, bad.Validate(), "url_hash")
	bad = ev
	bad.URLHash = strings.ToUpper(autoTestHash('a'))
	require.ErrorContains(t, bad.Validate(), "url_hash")
	bad = ev
	bad.ArtifactID = ""
	require.ErrorContains(t, bad.Validate(), "artifact_id")
	bad = ev
	bad.RawSHA256 = ""
	require.ErrorContains(t, bad.Validate(), "raw_sha256")
	bad = ev
	bad.RawSHA256 = "not-a-hash"
	require.ErrorContains(t, bad.Validate(), "raw_sha256")
	bad = ev
	bad.TextSHA256 = ""
	require.ErrorContains(t, bad.Validate(), "text_sha256")
	bad = ev
	bad.TextBytes = -1
	require.ErrorContains(t, bad.Validate(), "text_bytes")
	bad = ev
	bad.HTTPStatus = -1
	require.ErrorContains(t, bad.Validate(), "http_status")
	bad = ev
	bad.WarningsJSON = `{"code":"timeout"}`
	require.ErrorContains(t, bad.Validate(), "warnings_json")
	bad = ev
	bad.WarningsJSON = `[{"code":"not_a_code"}]`
	require.ErrorContains(t, bad.Validate(), "warnings_json")
	bad = ev
	bad.WarningsJSON = `[{"code":"timeout","detail":"` + strings.Repeat("x", 2049) + `"}]`
	require.ErrorContains(t, bad.Validate(), "warnings_json")
	bad = ev
	bad.ProvenanceJSON = `[]`
	require.ErrorContains(t, bad.Validate(), "provenance_json")
	bad = ev
	bad.Title = string([]byte{0xff})
	require.Error(t, bad.Validate())
	bad = ev
	bad.ExpiresAt = ev.FetchedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "expires_at")
	bad = ev
	bad.UpdatedAt = ev.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "updated_at")
}

func TestAutoVerifyResearchRunValidation(t *testing.T) {
	run := validResearchRun()
	require.NoError(t, run.Validate())

	bad := run
	bad.ID = "drun_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = run
	bad.ID = "cres_"
	require.ErrorContains(t, bad.Validate(), "id")
	bad = run
	bad.CVEID = "GHSA-1234"
	require.ErrorContains(t, bad.Validate(), "cve_id")
	bad = run
	bad.Trigger = "timer"
	require.ErrorContains(t, bad.Validate(), "trigger")
	bad = run
	bad.Status = "stuck"
	require.ErrorContains(t, bad.Validate(), "status")
	bad = run
	bad.BatchID = strings.Repeat("x", 200)
	require.Error(t, bad.Validate())
	bad = run
	bad.PromptSHA256 = "bad"
	require.ErrorContains(t, bad.Validate(), "prompt_sha256")
	bad = run
	bad.EvidenceManifestHash = strings.ToUpper(autoTestHash('b'))
	require.ErrorContains(t, bad.Validate(), "evidence_manifest_hash")
	bad = run
	bad.DocContentHash = "bad"
	require.ErrorContains(t, bad.Validate(), "doc_content_hash")
	bad = run
	bad.DocID = "doc_1"
	bad.DocVersion = 1
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = run
	bad.DocID = "kdoc_1"
	bad.DocVersion = -1
	require.ErrorContains(t, bad.Validate(), "doc_version")
	bad = run
	bad.SkillHashesJSON = `{}`
	require.ErrorContains(t, bad.Validate(), "skill_hashes_json")
	bad = run
	bad.EvidenceIDsJSON = `{"ev":1}`
	require.ErrorContains(t, bad.Validate(), "evidence_ids_json")
	bad = run
	bad.EvidenceIDsJSON = `[""]`
	require.ErrorContains(t, bad.Validate(), "evidence_ids_json")
	bad = run
	bad.ClaimsJSON = `{}`
	require.ErrorContains(t, bad.Validate(), "claims_json")
	bad = run
	bad.WarningsJSON = `[{"code":"bogus"}]`
	require.ErrorContains(t, bad.Validate(), "warnings_json")
	bad = run
	bad.UsageRecordIDsJSON = `["1"]`
	require.ErrorContains(t, bad.Validate(), "usage_record_ids_json")
	bad = run
	bad.UsageRecordIDsJSON = `[-1]`
	require.ErrorContains(t, bad.Validate(), "usage_record_ids_json")
	bad = run
	bad.TokensInput = -1
	require.ErrorContains(t, bad.Validate(), "tokens_input")
	bad = run
	bad.TokensOutput = -1
	require.ErrorContains(t, bad.Validate(), "tokens_output")
	bad = run
	bad.Attempts = -1
	require.ErrorContains(t, bad.Validate(), "attempts")
	bad = run
	bad.Error = strings.Repeat("x", 2049)
	require.ErrorContains(t, bad.Validate(), "error")
	bad = run
	bad.ResearchModel = string([]byte{0xff})
	require.Error(t, bad.Validate())
	bad = run
	bad.StartedAt = run.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "started_at")
	bad = run
	bad.CompletedAt = run.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "completed_at")
	bad = run
	bad.UpdatedAt = run.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "updated_at")
}

func TestAutoVerifyVerificationValidation(t *testing.T) {
	v := validVerification()
	require.NoError(t, v.Validate())

	emptyIndependence := v
	emptyIndependence.Independence = ""
	require.NoError(t, emptyIndependence.Validate(), "schema default empty independence is allowed for pre-verifier rows")

	bad := v
	bad.ID = "cres_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = v
	bad.ID = "ver_"
	require.ErrorContains(t, bad.Validate(), "id")
	bad = v
	bad.CVEID = "nope"
	require.ErrorContains(t, bad.Validate(), "cve_id")
	bad = v
	bad.ResearchRunID = "drun_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = v
	bad.DocID = "doc_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = v
	bad.DocID = ""
	require.ErrorContains(t, bad.Validate(), "doc_id")
	bad = v
	bad.DocVersion = 0
	require.ErrorContains(t, bad.Validate(), "doc_version")
	bad = v
	bad.DocContentHash = "bad"
	require.ErrorContains(t, bad.Validate(), "doc_content_hash")
	bad = v
	bad.EvidenceManifestHash = ""
	require.ErrorContains(t, bad.Validate(), "evidence_manifest_hash")
	bad = v
	bad.PromptSHA256 = "bad"
	require.ErrorContains(t, bad.Validate(), "prompt_sha256")
	bad = v
	bad.SkillHashesJSON = `{"a":1}`
	require.ErrorContains(t, bad.Validate(), "skill_hashes_json")
	bad = v
	bad.Independence = "bogus"
	require.ErrorContains(t, bad.Validate(), "independence")
	bad = v
	bad.Verdict = "maybe"
	require.ErrorContains(t, bad.Validate(), "verdict")
	bad = v
	bad.GateConfigHash = "bad"
	require.ErrorContains(t, bad.Validate(), "gate_config_hash")
	bad = v
	bad.GateReasonsJSON = `{"reason":"x"}`
	require.ErrorContains(t, bad.Validate(), "gate_reasons_json")
	bad = v
	bad.GateReasonsJSON = `[""]`
	require.ErrorContains(t, bad.Validate(), "gate_reasons_json")
	bad = v
	bad.VerdictJSON = `[]`
	require.ErrorContains(t, bad.Validate(), "verdict_json")
	bad = v
	bad.VerifierConfidence = 1.1
	require.ErrorContains(t, bad.Validate(), "verifier_confidence")
	bad = v
	bad.VerifierConfidence = -0.1
	require.ErrorContains(t, bad.Validate(), "verifier_confidence")
	bad = v
	bad.VerifierScore = 1.1
	require.ErrorContains(t, bad.Validate(), "verifier_score")
	bad = v
	bad.ClaimsTotal = 1
	bad.ClaimsSupported = 2
	bad.ClaimsUnsupported = 0
	bad.ClaimsContradicted = 0
	bad.ClaimsUnclear = 0
	require.ErrorContains(t, bad.Validate(), "claims")
	bad = v
	bad.ClaimsUnsupported = -1
	require.ErrorContains(t, bad.Validate(), "claims_unsupported")
	bad = v
	bad.ClaimsContradicted = -1
	require.ErrorContains(t, bad.Validate(), "claims_contradicted")
	bad = v
	bad.ClaimsUnclear = -1
	require.ErrorContains(t, bad.Validate(), "claims_unclear")
	bad = v
	bad.ClaimsTotal = -1
	require.ErrorContains(t, bad.Validate(), "claims_total")
	bad = v
	bad.PromotionError = strings.Repeat("x", 2049)
	require.ErrorContains(t, bad.Validate(), "promotion_error")
	bad = v
	bad.Error = strings.Repeat("x", 2049)
	require.ErrorContains(t, bad.Validate(), "error")
	bad = v
	bad.WarningsJSON = `[{"code":"bogus"}]`
	require.ErrorContains(t, bad.Validate(), "warnings_json")
	bad = v
	bad.UsageRecordIDsJSON = `["x"]`
	require.ErrorContains(t, bad.Validate(), "usage_record_ids_json")
	bad = v
	bad.TokensInput = -1
	require.ErrorContains(t, bad.Validate(), "tokens_input")
	bad = v
	bad.TokensOutput = -1
	require.ErrorContains(t, bad.Validate(), "tokens_output")
	bad = v
	bad.Attempts = -1
	require.ErrorContains(t, bad.Validate(), "attempts")
	bad = v
	bad.PromotedAt = v.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "promoted_at")
	bad = v
	bad.CompletedAt = v.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "completed_at")
	bad = v
	bad.UpdatedAt = v.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "updated_at")
}

func TestAutoVerifyStateValidation(t *testing.T) {
	st := validAutoVerifyState()
	require.NoError(t, st.Validate())

	withWarnings := st
	withWarnings.WarningCodesJSON = `["blocked","timeout"]`
	withWarnings.WarningCount = 3
	require.NoError(t, withWarnings.Validate(), "warning count may exceed unique codes")

	for _, stage := range []AutoVerifyStage{
		AutoVerifyStageIdle, AutoVerifyStageResearchQueued, AutoVerifyStageResearchRunning,
		AutoVerifyStageResearchFailed, AutoVerifyStageResearchReady, AutoVerifyStageVerifyQueued,
		AutoVerifyStageVerifyRunning, AutoVerifyStagePromotionPending, AutoVerifyStageVerificationPassed,
		AutoVerifyStageVerifiedAI, AutoVerifyStageRejected, AutoVerifyStageInconclusive,
		AutoVerifyStageNeedsReview, AutoVerifyStageBlocked, AutoVerifyStageStale,
	} {
		require.True(t, stage.Valid(), stage)
	}
	require.False(t, AutoVerifyStage("bogus").Valid())

	bad := st
	bad.CVEID = "cve-2025-1234"
	require.ErrorContains(t, bad.Validate(), "cve_id")
	bad = st
	bad.Stage = "bogus"
	require.ErrorContains(t, bad.Validate(), "stage")
	bad = st
	bad.Attempts = -1
	require.ErrorContains(t, bad.Validate(), "attempts")
	bad = st
	bad.DocVersion = -1
	require.ErrorContains(t, bad.Validate(), "doc_version")
	bad = st
	bad.LastResearchRunID = "ver_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = st
	bad.LastVerificationID = "cres_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = st
	bad.DocID = "doc_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = st
	bad.DocContentHash = "bad"
	require.ErrorContains(t, bad.Validate(), "doc_content_hash")
	bad = st
	bad.EvidenceManifestHash = "bad"
	require.ErrorContains(t, bad.Validate(), "evidence_manifest_hash")
	bad = st
	bad.LastError = strings.Repeat("x", 2049)
	require.ErrorContains(t, bad.Validate(), "last_error")
	bad = st
	bad.LastError = "bad\x00error"
	require.Error(t, bad.Validate())

	// State warning columns carry only sorted unique closed-set codes/count.
	bad = st
	bad.WarningCodesJSON = `["timeout","blocked"]`
	bad.WarningCount = 2
	require.ErrorContains(t, bad.Validate(), "warning_codes_json")
	bad = st
	bad.WarningCodesJSON = `["timeout","timeout"]`
	bad.WarningCount = 2
	require.ErrorContains(t, bad.Validate(), "warning_codes_json")
	bad = st
	bad.WarningCodesJSON = `["not_a_code"]`
	bad.WarningCount = 1
	require.ErrorContains(t, bad.Validate(), "warning_codes_json")
	bad = st
	bad.WarningCodesJSON = `[{"code":"timeout","detail":"free form warning text"}]`
	bad.WarningCount = 1
	require.ErrorContains(t, bad.Validate(), "warning_codes_json")
	bad = st
	bad.WarningCodesJSON = `null`
	bad.WarningCount = 0
	require.ErrorContains(t, bad.Validate(), "warning_codes_json")
	bad = st
	bad.WarningCodesJSON = `["timeout"]`
	bad.WarningCount = 0
	require.ErrorContains(t, bad.Validate(), "warning_count")
	bad = st
	bad.WarningCodesJSON = `["blocked","timeout"]`
	bad.WarningCount = 1
	require.ErrorContains(t, bad.Validate(), "warning_count")
	bad = st
	bad.WarningCodesJSON = `[]`
	bad.WarningCount = 1
	require.ErrorContains(t, bad.Validate(), "warning_count")
	bad = st
	bad.WarningCodesJSON = `[]`
	bad.WarningCount = -1
	require.ErrorContains(t, bad.Validate(), "warning_count")
	bad = st
	bad.UpdatedAt = st.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "updated_at")
}

func TestCveAutoStructJSONFields(t *testing.T) {
	doc := validDistillDoc()
	doc.Trust = KnowledgeTrustVerified
	doc.VerifiedBy = string(VerifiedByOperator)
	doc.VerifiedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"verified_by":"operator"`)
	require.Contains(t, string(raw), `"verified_at":"2026-12-20T12:00:00Z"`)

	idea := validAttackIdea()
	idea.Trust = KnowledgeTrustVerified
	idea.VerifiedBy = string(VerifiedByAIVerifier)
	idea.VerifiedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	raw, err = json.Marshal(idea)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"verified_by":"ai_verifier"`)
	require.Contains(t, string(raw), `"verified_at":"2026-12-20T12:00:00Z"`)
}

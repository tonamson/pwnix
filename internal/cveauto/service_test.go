package cveauto

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func autoVerifySettingsForValidation() domain.AutoVerifySettings {
	st := domain.DefaultAutoVerifySettings()
	st.Enabled = true
	st.ResearchProviderProfileID = "profile-a"
	st.ResearchModel = "model-a"
	st.VerifierIndependenceRequired = domain.VerifierIndependencePolicyAny
	return st
}

func TestAutoVerifySettingsValidationProviderModelInheritanceIndependence(t *testing.T) {
	h := newResearchHarness(t)
	ctx := context.Background()
	h.seedProviderProfile("profile-a", "active", domain.ProtocolOpenAIChat, []string{"model-a", "model-b"})
	h.seedProviderProfile("profile-b", "active", domain.ProtocolAnthropicMessages, []string{"model-v"})
	h.seedProviderProfile("profile-off", "inactive", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedProviderProfile("profile-badproto", "active", domain.Protocol("bogus"), []string{"model-a"})

	t.Run("default any allows blank verifier inheritance", func(t *testing.T) {
		st := autoVerifySettingsForValidation()
		require.NoError(t, h.svc.ValidateSettings(ctx, st))
		eff, err := h.svc.ResolveSettings(ctx, st)
		require.NoError(t, err)
		require.Equal(t, "profile-a", eff.ResearchProviderProfileID)
		require.Equal(t, "model-a", eff.ResearchModel)
		require.Equal(t, "profile-a", eff.VerifierProviderProfileID, "blank verifier profile inherits research profile")
		require.Equal(t, "model-a", eff.VerifierModel, "blank verifier model inherits research model")
		require.Equal(t, domain.VerifierIndependenceSameModelSeparateCall, eff.Independence)
		require.Equal(t, domain.VerifierIndependencePolicyAny, eff.VerifierIndependenceRequired)

		// Zero-value policy normalizes to the documented default "any".
		zeroPolicy := autoVerifySettingsForValidation()
		zeroPolicy.VerifierIndependenceRequired = ""
		require.NoError(t, h.svc.ValidateSettings(ctx, zeroPolicy))
		eff, err = h.svc.ResolveSettings(ctx, zeroPolicy)
		require.NoError(t, err)
		require.Equal(t, domain.VerifierIndependencePolicyAny, eff.VerifierIndependenceRequired)
	})

	t.Run("distinct model policy and inheritance", func(t *testing.T) {
		st := autoVerifySettingsForValidation()
		st.VerifierModel = "model-b"
		st.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctModel
		require.NoError(t, h.svc.ValidateSettings(ctx, st))
		eff, err := h.svc.ResolveSettings(ctx, st)
		require.NoError(t, err)
		require.Equal(t, "profile-a", eff.VerifierProviderProfileID)
		require.Equal(t, "model-b", eff.VerifierModel)
		require.Equal(t, domain.VerifierIndependenceDistinctModel, eff.Independence)

		same := autoVerifySettingsForValidation()
		same.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctModel
		err = h.svc.ValidateSettings(ctx, same)
		require.ErrorIs(t, err, ErrInvalidSettings)
		require.Contains(t, err.Error(), "independence")
	})

	t.Run("distinct provider policy", func(t *testing.T) {
		st := autoVerifySettingsForValidation()
		st.VerifierProviderProfileID = "profile-b"
		st.VerifierModel = "model-v"
		st.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctProvider
		require.NoError(t, h.svc.ValidateSettings(ctx, st))
		eff, err := h.svc.ResolveSettings(ctx, st)
		require.NoError(t, err)
		require.Equal(t, "profile-b", eff.VerifierProviderProfileID)
		require.Equal(t, "model-v", eff.VerifierModel)
		require.Equal(t, domain.VerifierIndependenceDistinctProvider, eff.Independence)

		distinctModelOnly := autoVerifySettingsForValidation()
		distinctModelOnly.VerifierModel = "model-b"
		distinctModelOnly.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctProvider
		err = h.svc.ValidateSettings(ctx, distinctModelOnly)
		require.ErrorIs(t, err, ErrInvalidSettings)
	})

	t.Run("provider and model validation", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*domain.AutoVerifySettings)
			want   string
		}{
			{"missing research profile", func(s *domain.AutoVerifySettings) { s.ResearchProviderProfileID = "" }, "research_provider_profile_id"},
			{"missing research model", func(s *domain.AutoVerifySettings) { s.ResearchModel = "" }, "research_model"},
			{"unknown research profile", func(s *domain.AutoVerifySettings) { s.ResearchProviderProfileID = "missing" }, "not found"},
			{"inactive research profile", func(s *domain.AutoVerifySettings) { s.ResearchProviderProfileID = "profile-off" }, "not active"},
			{"bad protocol profile", func(s *domain.AutoVerifySettings) { s.ResearchProviderProfileID = "profile-badproto" }, "protocol"},
			{"research model not in profile", func(s *domain.AutoVerifySettings) { s.ResearchModel = "model-missing" }, "not in provider profile"},
			{"unknown verifier profile", func(s *domain.AutoVerifySettings) { s.VerifierProviderProfileID = "missing-verifier" }, "not found"},
			{"verifier model not in profile", func(s *domain.AutoVerifySettings) {
				s.VerifierProviderProfileID = "profile-b"
				s.VerifierModel = "model-a"
			}, "not in provider profile"},
			{"invalid independence policy", func(s *domain.AutoVerifySettings) { s.VerifierIndependenceRequired = "weird" }, "independence"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st := autoVerifySettingsForValidation()
				tc.mutate(&st)
				err := h.svc.ValidateSettings(ctx, st)
				require.ErrorIs(t, err, ErrInvalidSettings)
				require.Contains(t, err.Error(), tc.want)
				require.NotContains(t, err.Error(), researchTestAPIKey)
				require.NotContains(t, err.Error(), researchTestExtraHeader)
			})
		}
	})
}

func TestAutoVerifySettingsRejectsInvalidRangesPromptsAndLeaksNoSecrets(t *testing.T) {
	h := newResearchHarness(t)
	ctx := context.Background()
	h.seedProviderProfile("profile-a", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedProviderProfile("profile-corrupt", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	// Corrupt ciphertext must never be echoed in validation errors; validation
	// inspects profile metadata only.
	_, err := h.st.DB().Exec(`UPDATE provider_profiles SET api_key_encrypted=?, extra_headers_encrypted=? WHERE id='profile-corrupt'`,
		[]byte("corrupt-ciphertext-"+researchTestAPIKey), []byte("corrupt-headers-"+researchTestExtraHeader))
	require.NoError(t, err)

	valid := autoVerifySettingsForValidation()
	require.NoError(t, h.svc.ValidateSettings(ctx, valid))
	_, err = h.svc.ResolveSettings(ctx, valid)
	require.NoError(t, err)

	// Default settings without a configured research provider/model fail
	// validation rather than pretending a research run is possible.
	err = h.svc.ValidateSettings(ctx, domain.DefaultAutoVerifySettings())
	require.ErrorIs(t, err, ErrInvalidSettings)

	cases := []struct {
		name   string
		mutate func(*domain.AutoVerifySettings)
	}{
		{"max output tokens low", func(s *domain.AutoVerifySettings) { s.MaxOutputTokens = 1 }},
		{"max attempts high", func(s *domain.AutoVerifySettings) { s.MaxAttempts = 6 }},
		{"batch size high", func(s *domain.AutoVerifySettings) { s.BatchSize = 51 }},
		{"max backlog high", func(s *domain.AutoVerifySettings) { s.MaxBacklog = 501 }},
		{"token budget negative", func(s *domain.AutoVerifySettings) { s.TokenBudgetPerRun = -1 }},
		{"min confidence high", func(s *domain.AutoVerifySettings) { s.MinVerifierConfidence = 1.1 }},
		{"min score negative", func(s *domain.AutoVerifySettings) { s.MinVerifierScore = -0.1 }},
		{"unsupported research prompt", func(s *domain.AutoVerifySettings) { s.ResearchPromptVersion = "cve_research_v2" }},
		{"unsupported verify prompt", func(s *domain.AutoVerifySettings) { s.VerifyPromptVersion = "cve_verify_v2" }},
		{"evidence ttl high", func(s *domain.AutoVerifySettings) { s.EvidenceTTLHours = 721 }},
		{"max unsupported high", func(s *domain.AutoVerifySettings) { s.MaxUnsupportedClaims = 21 }},
		{"max contradictions high", func(s *domain.AutoVerifySettings) { s.MaxContradictions = 21 }},
		{"corrupt profile ciphertext not leaked", func(s *domain.AutoVerifySettings) {
			s.ResearchProviderProfileID = "profile-corrupt"
			s.ResearchModel = "missing-model"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := autoVerifySettingsForValidation()
			tc.mutate(&st)
			err := h.svc.ValidateSettings(ctx, st)
			require.ErrorIs(t, err, ErrInvalidSettings)
			require.NotContains(t, err.Error(), researchTestAPIKey)
			require.NotContains(t, err.Error(), researchTestExtraHeader)
			require.NotContains(t, err.Error(), "corrupt-ciphertext")
			require.NotContains(t, err.Error(), "corrupt-headers")
			require.False(t, strings.Contains(err.Error(), strings.Repeat("A", 16)))
		})
	}
}

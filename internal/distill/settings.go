package distill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
)

// ValidateSettings applies the documented settings ranges and provider/model
// selection rules. The provider API key is never read, returned or logged
// here; only the profile ID, status, protocol, model and model list are
// inspected.
func (s *Service) ValidateSettings(ctx context.Context, st domain.DistillSettings) error {
	if s == nil || s.Store == nil {
		return ErrDistillerUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	st = domain.NormalizeDistillSettings(st)
	providerID := strings.TrimSpace(st.ProviderProfileID)
	if providerID == "" {
		if st.Enabled {
			return fmt.Errorf("%w: provider_profile_id is required", ErrProviderNotFound)
		}
		return st.Validate()
	}
	if err := st.Validate(); err != nil {
		if st.Enabled && strings.TrimSpace(st.Model) == "" {
			return fmt.Errorf("%w: model is required", ErrProviderInvalid)
		}
		return err
	}
	profile, err := s.providerProfile(ctx, providerID)
	if err != nil {
		return err
	}
	return validateProviderModel(profile, st.Model)
}

func (s *Service) loadSettings(ctx context.Context) (domain.DistillSettings, error) {
	var zero domain.DistillSettings
	if s == nil || s.Store == nil {
		return zero, ErrDistillerUnavailable
	}
	st, err := s.Store.GetDistillSettings(ctx)
	if err != nil {
		return zero, fmt.Errorf("distill: load settings: %w", err)
	}
	if st == nil {
		return zero, ErrDistillerUnavailable
	}
	normalized := domain.NormalizeDistillSettings(*st)
	normalized.ProviderProfileID = strings.TrimSpace(normalized.ProviderProfileID)
	normalized.Model = strings.TrimSpace(normalized.Model)
	return normalized, nil
}

func (s *Service) providerProfile(ctx context.Context, providerID string) (*domain.ProviderProfile, error) {
	providerID = strings.TrimSpace(providerID)
	if providerID == "" {
		return nil, fmt.Errorf("%w: provider_profile_id is required", ErrProviderNotFound)
	}
	profile, err := s.Store.GetProviderProfile(ctx, providerID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, providerID)
		}
		return nil, fmt.Errorf("%w: load provider profile", ErrDistillerUnavailable)
	}
	if profile == nil {
		return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, providerID)
	}
	return profile, nil
}

func validateProviderModel(profile *domain.ProviderProfile, model string) error {
	if profile == nil {
		return fmt.Errorf("%w: provider profile is missing", ErrProviderNotFound)
	}
	if !strings.EqualFold(strings.TrimSpace(profile.Status), "active") {
		return fmt.Errorf("%w: provider profile %s is not active", ErrProviderInvalid, profile.ID)
	}
	if !profile.Protocol.Valid() {
		return fmt.Errorf("%w: provider profile %s has an unsupported protocol", ErrProviderInvalid, profile.ID)
	}
	model = strings.TrimSpace(model)
	if model == "" {
		return fmt.Errorf("%w: model is required", ErrProviderInvalid)
	}
	if len(profile.Models) == 0 {
		return nil
	}
	for _, candidate := range profile.Models {
		if strings.TrimSpace(candidate) == model {
			return nil
		}
	}
	return fmt.Errorf("%w: model %q is not in provider profile %s models", ErrProviderInvalid, model, profile.ID)
}

func (s *Service) callContextForProfile(profile *domain.ProviderProfile, st domain.DistillSettings, runID string) (agents.CallContext, error) {
	var zero agents.CallContext
	if profile == nil {
		return zero, fmt.Errorf("%w: provider profile is missing", ErrProviderNotFound)
	}
	creds, err := s.decryptProviderCredentials(profile)
	if err != nil {
		return zero, err
	}
	return agents.CallContext{
		Profile:       *profile,
		Creds:         creds,
		RunID:         strings.TrimSpace(runID),
		AgentRole:     agents.RoleDistiller,
		Model:         strings.TrimSpace(st.Model),
		MaxTokens:     st.MaxOutputTokens,
		PromptVersion: agents.DistillPromptVersion,
	}, nil
}

func (s *Service) decryptProviderCredentials(profile *domain.ProviderProfile) (providers.Credentials, error) {
	var creds providers.Credentials
	if profile == nil {
		return creds, fmt.Errorf("%w: provider profile is missing", ErrProviderNotFound)
	}
	if len(profile.APIKeyEncrypted) > 0 {
		if s.Sealer == nil {
			return creds, fmt.Errorf("%w: sealer is not configured", ErrDistillerUnavailable)
		}
		plain, err := s.Sealer.Open(profile.APIKeyEncrypted)
		if err != nil {
			return creds, fmt.Errorf("%w: provider profile %s credentials are not decryptable", ErrProviderInvalid, profile.ID)
		}
		creds.APIKey = string(plain)
	}
	if len(profile.ExtraHeadersEncrypted) > 0 {
		if s.Sealer == nil {
			return creds, fmt.Errorf("%w: sealer is not configured", ErrDistillerUnavailable)
		}
		plain, err := s.Sealer.Open(profile.ExtraHeadersEncrypted)
		if err != nil {
			return creds, fmt.Errorf("%w: provider profile %s extra headers are not decryptable", ErrProviderInvalid, profile.ID)
		}
		if len(strings.TrimSpace(string(plain))) > 0 {
			var headers map[string]string
			if err := json.Unmarshal(plain, &headers); err != nil {
				return creds, fmt.Errorf("%w: provider profile %s extra headers are invalid", ErrProviderInvalid, profile.ID)
			}
			if len(headers) > 0 {
				creds.ExtraHeaders = headers
			}
		}
	}
	return creds, nil
}

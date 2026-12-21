package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// PreviewInput is the non-secret request to validate a cloud credential scope.
type PreviewInput struct {
	EngagementID    string
	CloudAccountID  string
	CredentialID    string
	Provider        domain.CloudProvider
	RequestedRegion string
	Purpose         string
	Tool            string
	// Write requests validation for a mutating cloud action. Read-only
	// vault scopes fail closed when Write is true.
	Write bool
}

// ResolvedCloudContext is the non-secret cloud context bound into approval
// previews and hashes. It never contains credential material.
type ResolvedCloudContext struct {
	CloudAccountID      string               `json:"cloud_account_id"`
	Provider            domain.CloudProvider `json:"provider"`
	ProviderAccountID   string               `json:"provider_account_id"`
	Regions             []string             `json:"regions"`
	Region              string               `json:"region"`
	Endpoint            string               `json:"endpoint"`
	CredentialID        string               `json:"credential_id"`
	CredentialType      string               `json:"credential_type"`
	CredentialVersion   string               `json:"credential_version,omitempty"`
	CredentialUpdatedAt time.Time            `json:"credential_updated_at,omitempty"`
	SecretSet           bool                 `json:"secret_set"`
	LabCloudRequired    bool                 `json:"lab_cloud_required"`
	ReadOnly            bool                 `json:"read_only"`
	AllowedActions      []string             `json:"allowed_actions,omitempty"`
	Projects            []string             `json:"projects,omitempty"`
	Scopes              []string             `json:"scopes,omitempty"`
}

// ScopePreview is the result of PreviewScope: resolved non-secret context and
// effective rate policy. PreviewScope never decrypts credentials and never
// writes cloud_credential_uses.
type ScopePreview struct {
	ResolvedCloudContext
	RatePolicy domain.CloudRatePolicy `json:"rate_policy"`
}

type scopeRequest struct {
	engagementID    string
	cloudAccountID  string
	credentialID    string
	provider        domain.CloudProvider
	requestedRegion string
	purpose         string
	tool            string
	endpoint        string
	requireActive   bool
	write           bool
}

type resolvedScope struct {
	account  *domain.CloudAccount
	meta     *CredentialMetadata
	settings *domain.CloudSettings
	preview  ScopePreview
}

func validateScopeRequest(req scopeRequest) error {
	if err := validateRequiredField("engagement_id", req.engagementID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateRequiredField("cloud_account_id", req.cloudAccountID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateRequiredField("credential_id", req.credentialID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if !req.provider.Valid() {
		return fmt.Errorf("%w: unknown cloud provider", ErrScopePreviewInvalid)
	}
	if req.requestedRegion != "" {
		if err := validateRequiredField("region", req.requestedRegion, maxRegionLen); err != nil {
			return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
		}
	}
	if err := validateOptionalText("purpose", req.purpose, maxPurposeLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateOptionalText("tool", req.tool, maxToolLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if req.endpoint != "" {
		if len(req.endpoint) > maxEndpointLen || strings.TrimSpace(req.endpoint) != req.endpoint {
			return fmt.Errorf("%w: endpoint is invalid", ErrScopePreviewInvalid)
		}
	}
	return nil
}

func resolveScope(ctx context.Context, b *Broker, req scopeRequest) (*resolvedScope, error) {
	if err := validateScopeRequest(req); err != nil {
		return nil, err
	}
	if b == nil || b.Store == nil {
		return nil, fmt.Errorf("%w: cloud broker store is not configured", ErrScopePreviewInvalid)
	}
	settings, err := b.Store.GetCloudSettings(ctx)
	if err != nil || settings == nil {
		return nil, fmt.Errorf("%w: cloud settings unavailable", ErrScopePreviewInvalid)
	}
	account, err := b.Store.GetCloudAccount(ctx, req.cloudAccountID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: cloud account not found", ErrAccountDenied)
		}
		return nil, fmt.Errorf("%w: cloud account unavailable", ErrAccountDenied)
	}
	if account.EngagementID != req.engagementID {
		return nil, fmt.Errorf("%w: cloud account not found in engagement", ErrAccountDenied)
	}
	if !account.Enabled {
		return nil, fmt.Errorf("%w: cloud account is disabled", ErrAccountDenied)
	}
	if account.Provider != req.provider {
		return nil, fmt.Errorf("%w: %w: provider does not match cloud account", ErrAccountDenied, ErrScopePreviewInvalid)
	}

	region := req.requestedRegion
	if region == "" {
		if len(account.Regions) == 0 {
			return nil, fmt.Errorf("%w: %w: cloud account has no allowed regions", ErrScopePreviewInvalid, ErrAccountDenied)
		}
		region = account.Regions[0]
	} else {
		allowed := false
		for _, candidate := range account.Regions {
			if candidate == region {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: %w: region is not allowed for cloud account", ErrScopePreviewInvalid, ErrAccountDenied)
		}
	}

	backend, err := b.credentialBackend()
	if err != nil {
		if errors.Is(err, store.ErrLegacyCloudStoreRetired) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: credential backend unavailable", ErrCredentialUnavailable)
	}
	meta, err := backend.PreviewCredentialMetadata(ctx, req.engagementID, req.credentialID)
	if err != nil || meta == nil {
		return nil, fmt.Errorf("%w: credential metadata unavailable", ErrCredentialUnavailable)
	}
	if meta.ID != "" && meta.ID != req.credentialID {
		return nil, fmt.Errorf("%w: credential metadata mismatch", ErrCredentialUnavailable)
	}
	if meta.EngagementID != req.engagementID ||
		meta.CloudAccountID != account.ID ||
		meta.Provider != account.Provider ||
		meta.Status != domain.CloudCredentialStatusActive ||
		!meta.HasSecret ||
		!credentialTypeValidForProvider(account.Provider, meta.CredentialType) {
		return nil, fmt.Errorf("%w: credential is unavailable for this scope", ErrCredentialUnavailable)
	}
	legacyReadOnly, legacyProjects, legacyScopes := parseLegacyScopeMetadata(meta.MetadataJSON)
	if req.write && legacyReadOnly {
		return nil, fmt.Errorf("%w: cloud credential scope is read-only", ErrCloudScopeDenied)
	}
	if req.requireActive {
		if err := backend.CheckCredentialActive(ctx, req.engagementID, req.credentialID); err != nil {
			return nil, fmt.Errorf("%w: credential is not active", ErrCredentialUnavailable)
		}
	}

	var endpoint string
	var labRequired bool
	if req.endpoint != "" {
		labRequired, err = validateEndpointWithSettings(ctx, b, req.engagementID, account.Provider, req.endpoint, settings)
		if err != nil {
			return nil, fmt.Errorf("%w: endpoint is not allowed", ErrEndpointDenied)
		}
		endpoint = req.endpoint
	} else {
		endpoint, err = resolveEndpointForProvider(account.Provider, settings)
		if err != nil {
			return nil, fmt.Errorf("%w: no allowed endpoint for provider", ErrEndpointDenied)
		}
		labRequired, err = validateEndpointWithSettings(ctx, b, req.engagementID, account.Provider, endpoint, settings)
		if err != nil {
			return nil, fmt.Errorf("%w: endpoint is not allowed", ErrEndpointDenied)
		}
	}

	rate := settings.RateLimit
	if rate.IsZero() {
		rate = domain.DefaultCloudRatePolicy()
	}
	if err := rate.Validate(); err != nil {
		return nil, fmt.Errorf("%w: cloud rate policy is invalid", ErrScopePreviewInvalid)
	}

	regions := append([]string(nil), account.Regions...)
	credentialID := req.credentialID
	if meta.ID != "" {
		credentialID = meta.ID
	}
	allowedActions := []string{"cloud_read", "cloud_write"}
	if legacyReadOnly {
		allowedActions = []string{"cloud_read"}
	}
	preview := ScopePreview{
		ResolvedCloudContext: ResolvedCloudContext{
			CloudAccountID:    account.ID,
			Provider:          account.Provider,
			ProviderAccountID: account.AccountID,
			Regions:           regions,
			Region:            region,
			Endpoint:          endpoint,
			CredentialID:      credentialID,
			CredentialType:    meta.CredentialType,
			SecretSet:         meta.HasSecret,
			LabCloudRequired:  labRequired,
			ReadOnly:          legacyReadOnly,
			AllowedActions:    allowedActions,
			Projects:          append([]string(nil), legacyProjects...),
			Scopes:            append([]string(nil), legacyScopes...),
		},
		RatePolicy: rate,
	}
	return &resolvedScope{
		account:  account,
		meta:     meta,
		settings: settings,
		preview:  preview,
	}, nil
}

// PreviewScope validates account/credential/region/endpoint scope and returns
// a non-secret ScopePreview. It never decrypts secrets (no DecryptCredential
// or Sealer.Open call) and never writes cloud_credential_uses.
func (b *Broker) PreviewScope(ctx context.Context, input PreviewInput) (*ScopePreview, error) {
	if b != nil && b.vaultMode() {
		return b.previewVaultScope(ctx, input)
	}
	scope, err := resolveScope(ctx, b, scopeRequest{
		engagementID:    input.EngagementID,
		cloudAccountID:  input.CloudAccountID,
		credentialID:    input.CredentialID,
		provider:        input.Provider,
		requestedRegion: input.RequestedRegion,
		purpose:         input.Purpose,
		tool:            input.Tool,
		write:           input.Write,
	})
	if err != nil {
		return nil, err
	}
	preview := scope.preview
	preview.Regions = append([]string(nil), scope.preview.Regions...)
	preview.AllowedActions = append([]string(nil), scope.preview.AllowedActions...)
	preview.Projects = append([]string(nil), scope.preview.Projects...)
	preview.Scopes = append([]string(nil), scope.preview.Scopes...)
	return &preview, nil
}

func parseLegacyScopeMetadata(raw json.RawMessage) (bool, []string, []string) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" {
		return false, nil, nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return false, nil, nil
	}
	readOnly, _ := obj["read_only"].(bool)
	return readOnly, metaStringSlice(obj["projects"]), metaStringSlice(obj["scopes"])
}

func leaseTTL(settings domain.CloudSettings) (time.Duration, error) {
	if err := domain.ValidateCredentialTTLSeconds(settings.CredentialTTLSeconds); err != nil {
		return 0, err
	}
	return time.Duration(settings.CredentialTTLSeconds) * time.Second, nil
}

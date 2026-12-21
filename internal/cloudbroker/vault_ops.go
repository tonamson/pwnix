package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func (b *Broker) addVaultCredential(ctx context.Context, input AddCredentialInput) (*domain.CloudCredential, error) {
	if b.Vault == nil {
		return nil, errors.New("vault is not configured")
	}
	if err := validateRequiredField("engagement_id", input.EngagementID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if _, err := b.Store.GetEngagement(ctx, input.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: engagement not found", ErrAccountDenied)
		}
		return nil, err
	}
	if err := validateOptionalText("credential label", input.Label, maxCredentialLabelLen); err != nil {
		return nil, validationErr(err)
	}
	if err := validateOptionalID("cloud account id", input.CloudAccountID, maxIDFieldLen); err != nil {
		return nil, validationErr(errors.New("cloud credential cloud_account_id is invalid"))
	}
	metadata := map[string]any{}
	if raw := strings.TrimSpace(string(input.MetadataJSON)); raw != "" {
		if err := domain.ValidateMetadataJSON([]byte(raw)); err != nil {
			return nil, validationErr(fmt.Errorf("cloud credential metadata_json: %w", err))
		}
		if err := json.Unmarshal([]byte(raw), &metadata); err != nil {
			return nil, validationErr(errors.New("cloud credential metadata_json is invalid"))
		}
	}
	var legacyAcct *domain.CloudAccount
	if input.CloudAccountID != "" {
		acct, err := b.Store.GetCloudAccount(ctx, input.CloudAccountID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: %w: cloud account not found", ErrAccountDenied, store.ErrNotFound)
			}
			return nil, err
		}
		if acct == nil || acct.EngagementID != input.EngagementID {
			return nil, fmt.Errorf("%w: %w: cloud account does not belong to engagement", ErrAccountDenied, store.ErrNotFound)
		}
		if !acct.Enabled {
			return nil, fmt.Errorf("%w: cloud account is disabled", ErrAccountDenied)
		}
		legacyAcct = acct
	}
	provider := input.Provider
	if provider == "" {
		if s, ok := metadata["provider"].(string); ok {
			provider = domain.CloudProvider(s)
		}
	}
	if provider == "" && legacyAcct != nil {
		provider = legacyAcct.Provider
	}
	if !provider.Valid() {
		return nil, validationErr(errors.New("cloud credential provider is required"))
	}
	if legacyAcct != nil && provider != legacyAcct.Provider {
		return nil, fmt.Errorf("%w: cloud account provider does not match credential", ErrAccountDenied)
	}
	accountID := strings.TrimSpace(input.AccountID)
	if accountID == "" {
		if s, ok := metadata["account_id"].(string); ok {
			accountID = strings.TrimSpace(s)
		}
	}
	if accountID == "" && legacyAcct != nil {
		accountID = legacyAcct.AccountID
	}
	if accountID == "" {
		accountID = input.CloudAccountID
	}
	if accountID == "" || len(accountID) > 256 || strings.ContainsAny(accountID, " \t\r\n\x00") {
		return nil, validationErr(errors.New("cloud credential account_id is invalid"))
	}
	if legacyAcct != nil && accountID != legacyAcct.AccountID {
		return nil, fmt.Errorf("%w: cloud credential account_id does not match cloud account", ErrAccountDenied)
	}
	credentialType := strings.TrimSpace(input.CredentialType)
	if credentialType == "" {
		if s, ok := metadata["credential_type"].(string); ok {
			credentialType = strings.TrimSpace(s)
		}
	}
	if credentialType == "" || len(credentialType) > 128 || strings.TrimSpace(credentialType) != credentialType {
		return nil, validationErr(errors.New("cloud credential credential_type is required"))
	}
	if !credentialTypeValidForProvider(provider, credentialType) {
		return nil, validationErr(errors.New("cloud credential credential_type is unsupported for provider"))
	}
	regions := append([]string(nil), input.Regions...)
	if len(regions) == 0 {
		regions = metaStringSlice(metadata["regions"])
	}
	if len(regions) == 0 && legacyAcct != nil {
		regions = append([]string(nil), legacyAcct.Regions...)
	}
	regions = sortedUniqueStrings(regions)
	if len(regions) == 0 {
		return nil, validationErr(errors.New("cloud credential regions are required"))
	}
	for _, r := range regions {
		if len(r) > 64 || strings.ContainsAny(r, " \t\r\n\x00") {
			return nil, validationErr(errors.New("cloud credential region is invalid"))
		}
	}
	if legacyAcct != nil {
		allowed := make(map[string]bool, len(legacyAcct.Regions))
		for _, r := range legacyAcct.Regions {
			allowed[r] = true
		}
		for _, r := range regions {
			if !allowed[r] {
				return nil, fmt.Errorf("%w: cloud credential region is outside cloud account", ErrAccountDenied)
			}
		}
	}
	projects := sortedUniqueStrings(input.Projects)
	if len(projects) == 0 {
		projects = sortedUniqueStrings(metaStringSlice(metadata["projects"]))
	}
	scopes := sortedUniqueStrings(input.Scopes)
	if len(scopes) == 0 {
		scopes = sortedUniqueStrings(metaStringSlice(metadata["scopes"]))
	}
	if len(projects) > 64 || len(scopes) > 64 {
		return nil, validationErr(errors.New("cloud credential scope lists exceed bounds"))
	}
	readOnly := true
	if input.ReadOnly != nil {
		readOnly = *input.ReadOnly
	} else if v, ok := metadata["read_only"].(bool); ok {
		readOnly = v
	}
	label := input.Label
	if label == "" {
		if s, ok := metadata["label"].(string); ok {
			label = s
		}
	}
	secretTrimmed := []byte(strings.TrimSpace(string(input.SecretJSON)))
	if _, err := parseCredentialSecret(provider, credentialType, secretTrimmed); err != nil {
		return nil, validationErr(fmt.Errorf("cloud credential secret: %w", err))
	}
	version := "1"
	if s, ok := metadata["version"].(string); ok && strings.TrimSpace(s) != "" {
		version = strings.TrimSpace(s)
	}
	legacyCloudAccountID := input.CloudAccountID
	if legacyAcct != nil {
		legacyCloudAccountID = legacyAcct.ID
	}
	legacyCloudCredID := ""
	if s, ok := metadata["legacy_cloud_credential_id"].(string); ok {
		legacyCloudCredID = s
	}
	meta := map[string]any{}
	for k, v := range metadata {
		meta[k] = v
	}
	meta["provider"] = string(provider)
	meta["account_id"] = accountID
	meta["regions"] = regions
	meta["projects"] = projects
	meta["scopes"] = scopes
	meta["read_only"] = readOnly
	meta["credential_type"] = credentialType
	meta["label"] = label
	meta["version"] = version
	meta["legacy_cloud_account_id"] = legacyCloudAccountID
	meta["legacy_cloud_credential_id"] = legacyCloudCredID
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, validationErr(errors.New("cloud credential metadata encode failed"))
	}
	credID := uuid.NewString()
	cred, err := b.Vault.AddCredential(ctx, vault.AddCredentialInput{
		ID:           credID,
		EngagementID: input.EngagementID,
		Kind:         domain.CredentialCloud,
		Principal:    label,
		Target:       accountID,
		Secret:       secretTrimmed,
		MetadataJSON: string(metaBytes),
		Confidence:   1,
	})
	zeroBytes(secretTrimmed)
	if err != nil {
		return nil, err
	}
	regionsJSON, _ := json.Marshal(regions)
	projectsJSON, _ := json.Marshal(projects)
	scopesJSON, _ := json.Marshal(scopes)
	scopeRec := domain.CloudAccountScope{
		CredentialRef:           cred.ID,
		EngagementID:            input.EngagementID,
		Provider:                string(provider),
		AccountID:               accountID,
		RegionsJSON:             string(regionsJSON),
		ProjectsJSON:            string(projectsJSON),
		ScopesJSON:              string(scopesJSON),
		ReadOnly:                readOnly,
		LegacyCloudAccountID:    legacyCloudAccountID,
		LegacyCloudCredentialID: legacyCloudCredID,
		CreatedAt:               cred.CreatedAt,
		UpdatedAt:               cred.UpdatedAt,
	}
	if err := b.Store.UpsertCloudAccountScope(ctx, scopeRec); err != nil {
		_ = b.Vault.Revoke(ctx, cred.ID)
		return nil, fmt.Errorf("cloudbroker: create cloud account scope failed")
	}
	cloudAccountID := legacyCloudAccountID
	if strings.TrimSpace(cloudAccountID) == "" {
		cloudAccountID = accountID
	}
	return &domain.CloudCredential{
		ID:             cred.ID,
		EngagementID:   cred.EngagementID,
		CloudAccountID: cloudAccountID,
		Provider:       provider,
		Label:          label,
		CredentialType: credentialType,
		MetadataJSON:   json.RawMessage(cred.MetadataJSON),
		Status:         domain.CloudCredentialStatusActive,
		CreatedAt:      cred.CreatedAt,
		UpdatedAt:      cred.UpdatedAt,
	}, nil
}

func metaStringSlice(raw any) []string {
	switch v := raw.(type) {
	case []any:
		out := []string{}
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return append([]string(nil), v...)
	case string:
		if strings.TrimSpace(v) != "" {
			return []string{v}
		}
	}
	return nil
}

func (b *Broker) listVaultCredentialsMasked(ctx context.Context, engagementID string) ([]MaskedCredential, error) {
	scopes, err := b.Store.ListCloudAccountScopesByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]MaskedCredential, 0, len(scopes))
	for _, sc := range scopes {
		cred, err := b.Store.GetCredential(ctx, sc.CredentialRef)
		if err != nil || cred == nil || cred.EngagementID != engagementID || cred.Kind != domain.CredentialCloud {
			continue
		}
		meta, merr := parseVaultCredentialMetadata(cred.MetadataJSON)
		if merr != nil {
			continue
		}
		status := domain.CloudCredentialStatusActive
		if cred.Status != domain.CredentialStatusActive {
			status = domain.CloudCredentialStatusRevoked
		}
		cloudAccountID := sc.LegacyCloudAccountID
		if strings.TrimSpace(cloudAccountID) == "" {
			cloudAccountID = sc.AccountID
		}
		maskedMeta := json.RawMessage(cred.MetadataJSON)
		out = append(out, MaskedCredential{
			ID:             cred.ID,
			EngagementID:   cred.EngagementID,
			CloudAccountID: cloudAccountID,
			Provider:       meta.Provider,
			Label:          meta.Label,
			CredentialType: meta.CredentialType,
			Status:         status,
			SecretSet:      len(cred.SecretEncrypted) > 0,
			SecretMasked:   SecretMasked,
			MetadataJSON:   maskedMeta,
			CreatedAt:      cred.CreatedAt,
			UpdatedAt:      cred.UpdatedAt,
		})
	}
	return out, nil
}

func (b *Broker) previewVaultScope(ctx context.Context, input PreviewInput) (*ScopePreview, error) {
	sc, err := b.resolveMaterialScope(ctx, MaterializeInput{
		EngagementID:   input.EngagementID,
		CredentialRef:  input.CredentialID,
		CloudAccountID: input.CloudAccountID,
		Provider:       input.Provider,
		Region:         input.RequestedRegion,
		Tool:           input.Tool,
		Write:          input.Write,
	})
	if err != nil {
		return nil, err
	}
	region := input.RequestedRegion
	if region == "" {
		region = sc.Regions[0]
	}
	return &ScopePreview{
		ResolvedCloudContext: ResolvedCloudContext{
			CloudAccountID:      sc.CloudAccountID,
			Provider:            sc.Provider,
			ProviderAccountID:   sc.AccountID,
			Regions:             append([]string(nil), sc.Regions...),
			Region:              region,
			Endpoint:            sc.Endpoint,
			CredentialID:        sc.CredentialRef,
			CredentialType:      sc.CredentialType,
			CredentialVersion:   sc.Version,
			CredentialUpdatedAt: sc.UpdatedAt,
			SecretSet:           true,
			LabCloudRequired:    sc.LabCloudRequired,
			ReadOnly:            sc.ReadOnly,
			AllowedActions:      append([]string(nil), sc.AllowedActions...),
			Projects:            append([]string(nil), sc.Projects...),
			Scopes:              append([]string(nil), sc.Scopes...),
		},
		RatePolicy: sc.RatePolicy,
	}, nil
}

func (b *Broker) resolveVaultLease(ctx context.Context, input ResolveInput) (*Lease, error) {
	if err := validateOptionalText("run_id", input.RunID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateOptionalText("tool_invocation_id", input.ToolInvocationID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateOptionalText("purpose", input.Purpose, maxPurposeLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	sc, err := b.resolveMaterialScope(ctx, MaterializeInput{
		EngagementID:   input.EngagementID,
		CredentialRef:  input.CredentialID,
		CloudAccountID: input.CloudAccountID,
		Provider:       input.Provider,
		Region:         input.Region,
		Write:          input.Write,
		Tool:           input.Purpose,
	})
	if err != nil {
		if errors.Is(err, ErrCloudScopeDenied) {
			return nil, err
		}
		return nil, err
	}
	if strings.TrimSpace(input.Endpoint) != "" && strings.TrimSpace(input.Endpoint) != sc.Endpoint {
		return nil, fmt.Errorf("%w: endpoint does not match resolved cloud scope", ErrEndpointDenied)
	}
	region := input.Region
	if region == "" {
		region = sc.Regions[0]
	}
	plaintext, err := b.Vault.Resolve(ctx, input.CredentialID, input.EngagementID)
	if err != nil || len(plaintext) == 0 {
		zeroBytes(plaintext)
		return nil, fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
	}
	values, err := parseCredentialSecret(sc.Provider, sc.CredentialType, plaintext)
	zeroBytes(plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential material is invalid", ErrCredentialUnavailable)
	}
	files, env, redactTokens, err := buildVaultMaterial(sc.Provider, sc.CredentialType, values, region, sc.Endpoint, sc.Regions[0])
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential material is invalid", ErrCredentialUnavailable)
	}
	now := b.now()
	ttl, err := leaseTTLFromRate(sc.RatePolicy, b, ctx)
	if err != nil {
		zeroSecretFiles(files)
		return nil, err
	}
	purpose := strings.TrimSpace(input.Purpose)
	if purpose == "" {
		purpose = "cloud_tool"
	} else if !strings.HasPrefix(purpose, "cloud_tool:") {
		purpose = "cloud_tool:" + purpose
	}
	if err := b.Vault.RecordUse(ctx, domain.SecretUse{
		ID:           uuid.NewString(),
		CredentialID: input.CredentialID,
		EngagementID: input.EngagementID,
		RunID:        input.RunID,
		InvocationID: input.ToolInvocationID,
		Purpose:      purpose,
		UsedAt:       now,
	}); err != nil {
		zeroSecretFiles(files)
		return nil, fmt.Errorf("%w: cloud credential use recording failed", ErrCredentialUnavailable)
	}
	if err := b.appendCloudAuditEvent(ctx, input.RunID, "", "cloud_credential_used", map[string]any{
		"credential_ref":   input.CredentialID,
		"provider":         string(sc.Provider),
		"account":          sc.AccountID,
		"cloud_account_id": sc.CloudAccountID,
		"scopes":           sc.Scopes,
		"read_only":        sc.ReadOnly,
	}); err != nil {
		zeroSecretFiles(files)
		return nil, fmt.Errorf("%w: cloud credential audit failed", ErrCredentialUnavailable)
	}
	return &Lease{
		AccountID:         sc.CloudAccountID,
		ProviderAccountID: sc.AccountID,
		Provider:          sc.Provider,
		Endpoint:          sc.Endpoint,
		Region:            region,
		Regions:           append([]string(nil), sc.Regions...),
		CredentialID:      input.CredentialID,
		CredentialType:    sc.CredentialType,
		SecretFiles:       files,
		Env:               env,
		RedactTokens:      redactTokens,
		ExpiresAt:         now.Add(ttl),
	}, nil
}

package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/cloudtools"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
)

// ErrCloudScopeDenied is the fail-closed sentinel for cloud scope resolution
// and materialization denials. Error text never contains secret material.
var ErrCloudScopeDenied = errors.New("cloud scope denied")

// Scope is the non-secret resolved cloud scope for one vault credential_ref.
// It never carries secret material or ciphertext.
type Scope struct {
	CredentialRef           string                 `json:"credential_ref"`
	EngagementID            string                 `json:"engagement_id"`
	Provider                domain.CloudProvider   `json:"provider"`
	CloudAccountID          string                 `json:"cloud_account_id"`
	AccountID               string                 `json:"account_id"`
	Regions                 []string               `json:"regions"`
	Projects                []string               `json:"projects"`
	Scopes                  []string               `json:"scopes"`
	ReadOnly                bool                   `json:"read_only"`
	AllowedActions          []string               `json:"allowed_actions"`
	CredentialType          string                 `json:"credential_type"`
	Version                 string                 `json:"version"`
	UpdatedAt               time.Time              `json:"updated_at"`
	Endpoint                string                 `json:"endpoint"`
	LabCloudRequired        bool                   `json:"lab_cloud_required"`
	RatePolicy              domain.CloudRatePolicy `json:"rate_policy"`
	LegacyCloudAccountID    string                 `json:"legacy_cloud_account_id,omitempty"`
	LegacyCloudCredentialID string                 `json:"legacy_cloud_credential_id,omitempty"`
}

type vaultCredentialMetadata struct {
	Provider                domain.CloudProvider `json:"provider"`
	AccountID               string               `json:"account_id"`
	Regions                 []string             `json:"regions"`
	Projects                []string             `json:"projects"`
	Scopes                  []string             `json:"scopes"`
	ReadOnly                *bool                `json:"read_only"`
	CredentialType          string               `json:"credential_type"`
	Label                   string               `json:"label"`
	Version                 string               `json:"version"`
	LegacyCloudAccountID    string               `json:"legacy_cloud_account_id"`
	LegacyCloudCredentialID string               `json:"legacy_cloud_credential_id"`
}

func parseVaultCredentialMetadata(raw string) (vaultCredentialMetadata, error) {
	var meta vaultCredentialMetadata
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return meta, errors.New("cloud credential metadata is empty")
	}
	if len(trimmed) > 64*1024 {
		return meta, errors.New("cloud credential metadata is too large")
	}
	if err := json.Unmarshal([]byte(trimmed), &meta); err != nil {
		return meta, errors.New("cloud credential metadata is invalid")
	}
	if !meta.Provider.Valid() {
		return meta, errors.New("cloud credential metadata provider is invalid")
	}
	if strings.TrimSpace(meta.AccountID) == "" {
		return meta, errors.New("cloud credential metadata account_id is required")
	}
	if strings.TrimSpace(meta.CredentialType) == "" {
		return meta, errors.New("cloud credential metadata credential_type is required")
	}
	if !credentialTypeValidForProvider(meta.Provider, meta.CredentialType) {
		return meta, errors.New("cloud credential metadata credential_type is unsupported")
	}
	return meta, nil
}

func sortedUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// intersectStrings returns the intersection preserving a deterministic order.
// When either input is empty the other side is returned (no additional
// restriction). Both empty returns an empty slice.
func intersectStrings(a, b []string) []string {
	aa := sortedUniqueStrings(a)
	bb := sortedUniqueStrings(b)
	if len(aa) == 0 {
		return bb
	}
	if len(bb) == 0 {
		return aa
	}
	set := map[string]bool{}
	for _, v := range aa {
		set[v] = true
	}
	out := []string{}
	for _, v := range bb {
		if set[v] {
			out = append(out, v)
		}
	}
	return out
}

type cloudTopologyScope struct {
	found    bool
	regions  []string
	projects []string
	scopes   []string
	endpoint string
	assets   []domain.Asset
}

func parseCloudAttributes(raw string) map[string]any {
	out := map[string]any{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func attrString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func attrStringSlice(m map[string]any, keys ...string) []string {
	for _, key := range keys {
		raw, ok := m[key]
		if !ok {
			continue
		}
		switch v := raw.(type) {
		case []any:
			out := []string{}
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
			return out
		case []string:
			return append([]string(nil), v...)
		case string:
			if strings.TrimSpace(v) != "" {
				return []string{strings.TrimSpace(v)}
			}
		}
	}
	return nil
}

// cloudTopologyFor intersects engagement topology cloud_resource assets (and
// optional segment attributes) with the resolved provider/account. A missing
// cloud topology entry fails closed.
func (b *Broker) cloudTopologyFor(ctx context.Context, engagementID string, provider domain.CloudProvider, accountID string) (cloudTopologyScope, error) {
	out := cloudTopologyScope{}
	assets, err := b.Store.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return out, fmt.Errorf("%w: cloud topology unavailable", ErrCloudScopeDenied)
	}
	var regions, projects, scopes []string
	var endpoints []string
	matched := false
	for _, asset := range assets {
		if asset.Kind != domain.AssetCloudResource {
			continue
		}
		attrs := parseCloudAttributes(asset.AttributesJSON)
		ap := strings.ToLower(attrString(attrs, "provider", "cloud_provider", "cloud"))
		if ap != "" && ap != string(provider) {
			continue
		}
		acct := attrString(attrs, "account_id", "account", "provider_account_id")
		if acct == "" {
			acct = asset.Name
		}
		if acct != "" && acct != accountID {
			continue
		}
		matched = true
		out.assets = append(out.assets, asset)
		if r := attrStringSlice(attrs, "regions", "region"); len(r) > 0 {
			regions = intersectStrings(regions, r)
		}
		if p := attrStringSlice(attrs, "projects", "project"); len(p) > 0 {
			projects = intersectStrings(projects, p)
		}
		if s := attrStringSlice(attrs, "scopes", "allowed_actions", "scope"); len(s) > 0 {
			scopes = intersectStrings(scopes, s)
		}
		if ep := attrString(attrs, "cloud_endpoint", "endpoint"); ep != "" {
			endpoints = append(endpoints, ep)
		}
	}
	// Segments may declare a lab cloud_endpoint or account attributes.
	segments, err := b.Store.ListSegmentsByEngagement(ctx, engagementID)
	if err == nil {
		for _, seg := range segments {
			attrs := parseCloudAttributes(seg.AttributesJSON)
			if ep := attrString(attrs, "cloud_endpoint"); ep != "" {
				endpoints = append(endpoints, ep)
			}
		}
	}
	if !matched {
		return out, fmt.Errorf("%w: cloud topology scope is missing for provider/account", ErrCloudScopeDenied)
	}
	dedupEndpoints := sortedUniqueStrings(endpoints)
	if len(dedupEndpoints) > 1 {
		return out, fmt.Errorf("%w: ambiguous cloud endpoint topology attribute", ErrCloudScopeDenied)
	}
	if len(dedupEndpoints) == 1 {
		out.endpoint = dedupEndpoints[0]
	}
	out.found = true
	out.regions = regions
	out.projects = projects
	out.scopes = scopes
	return out, nil
}

func (b *Broker) resolveVaultScope(ctx context.Context, engagementID, credentialRef, providerStr string) (Scope, *domain.EngagementPolicy, error) {
	var out Scope
	if b == nil || b.Store == nil || b.Vault == nil {
		return out, nil, fmt.Errorf("%w: vault-backed cloud broker is not configured", ErrCloudScopeDenied)
	}
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return out, nil, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	if err := validateRequiredField("credential_ref", credentialRef, maxIDFieldLen); err != nil {
		return out, nil, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	provider := domain.CloudProvider(providerStr)
	if !provider.Valid() {
		return out, nil, fmt.Errorf("%w: unknown cloud provider", ErrCloudScopeDenied)
	}
	engagement, err := b.Store.GetEngagement(ctx, engagementID)
	if err != nil || engagement == nil {
		return out, nil, fmt.Errorf("%w: engagement unavailable", ErrCloudScopeDenied)
	}
	policyRec, err := b.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil || policyRec == nil {
		return out, nil, fmt.Errorf("%w: engagement cloud policy is missing", ErrCloudScopeDenied)
	}
	if !policyRec.CloudEnabled {
		return out, nil, fmt.Errorf("%w: cloud is disabled for engagement", ErrCloudScopeDenied)
	}
	cred, err := b.Store.GetCredential(ctx, credentialRef)
	if err != nil || cred == nil {
		return out, nil, fmt.Errorf("%w: cloud credential unavailable", ErrCloudScopeDenied)
	}
	if cred.EngagementID != engagementID || cred.Kind != domain.CredentialCloud || len(cred.SecretEncrypted) == 0 {
		return out, nil, fmt.Errorf("%w: cloud credential unavailable", ErrCloudScopeDenied)
	}
	if cred.Status != domain.CredentialStatusActive {
		return out, nil, fmt.Errorf("%w: cloud credential is not active", ErrCloudScopeDenied)
	}
	if !cred.ValidUntil.IsZero() && b.now().After(cred.ValidUntil) {
		return out, nil, fmt.Errorf("%w: cloud credential is expired", ErrCloudScopeDenied)
	}
	scopeRow, err := b.Store.GetCloudAccountScope(ctx, credentialRef)
	if err != nil || scopeRow == nil {
		return out, nil, fmt.Errorf("%w: cloud account scope unavailable", ErrCloudScopeDenied)
	}
	if scopeRow.EngagementID != engagementID {
		return out, nil, fmt.Errorf("%w: cloud account scope engagement mismatch", ErrCloudScopeDenied)
	}
	if !domain.CloudProvider(scopeRow.Provider).Valid() || scopeRow.Provider != string(provider) {
		return out, nil, fmt.Errorf("%w: cloud provider mismatch", ErrCloudScopeDenied)
	}
	if strings.TrimSpace(scopeRow.AccountID) == "" {
		return out, nil, fmt.Errorf("%w: cloud account scope is missing account", ErrCloudScopeDenied)
	}
	meta, err := parseVaultCredentialMetadata(cred.MetadataJSON)
	if err != nil {
		return out, nil, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	if meta.Provider != provider || meta.AccountID != scopeRow.AccountID {
		return out, nil, fmt.Errorf("%w: credential metadata does not match cloud account scope", ErrCloudScopeDenied)
	}
	var scopeRegions, scopeProjects, scopeScopes []string
	if err := json.Unmarshal([]byte(scopeRow.RegionsJSON), &scopeRegions); err != nil {
		return out, nil, fmt.Errorf("%w: cloud account scope regions are invalid", ErrCloudScopeDenied)
	}
	if err := json.Unmarshal([]byte(scopeRow.ProjectsJSON), &scopeProjects); err != nil {
		return out, nil, fmt.Errorf("%w: cloud account scope projects are invalid", ErrCloudScopeDenied)
	}
	if err := json.Unmarshal([]byte(scopeRow.ScopesJSON), &scopeScopes); err != nil {
		return out, nil, fmt.Errorf("%w: cloud account scope scopes are invalid", ErrCloudScopeDenied)
	}
	regions := intersectStrings(meta.Regions, scopeRegions)
	projects := intersectStrings(meta.Projects, scopeProjects)
	scopes := intersectStrings(meta.Scopes, scopeScopes)
	topo, err := b.cloudTopologyFor(ctx, engagementID, provider, scopeRow.AccountID)
	if err != nil {
		return out, nil, err
	}
	regions = intersectStrings(regions, topo.regions)
	projects = intersectStrings(projects, topo.projects)
	scopes = intersectStrings(scopes, topo.scopes)
	if len(regions) == 0 {
		return out, nil, fmt.Errorf("%w: cloud scope has no allowed regions", ErrCloudScopeDenied)
	}
	readOnly := scopeRow.ReadOnly
	if meta.ReadOnly != nil && *meta.ReadOnly {
		readOnly = true
	}
	settings, err := b.Store.GetCloudSettings(ctx)
	if err != nil || settings == nil {
		return out, nil, fmt.Errorf("%w: cloud settings unavailable", ErrCloudScopeDenied)
	}
	rate := settings.RateLimit
	if rate.IsZero() {
		rate = domain.DefaultCloudRatePolicy()
	}
	if err := rate.Validate(); err != nil {
		return out, nil, fmt.Errorf("%w: cloud rate policy is invalid", ErrCloudScopeDenied)
	}
	var endpoint string
	var labRequired bool
	if topo.endpoint != "" {
		if engagement.Environment.Effective() != domain.EnvironmentLab {
			return out, nil, fmt.Errorf("%w: explicit cloud_endpoint is lab-only", ErrEndpointDenied)
		}
		labRequired, err = validateEndpointWithSettings(ctx, b, engagementID, provider, topo.endpoint, settings)
		if err != nil {
			return out, nil, fmt.Errorf("%w: cloud_endpoint is not allowed", ErrEndpointDenied)
		}
		endpoint = topo.endpoint
	} else {
		endpoint, err = resolveEndpointForProvider(provider, settings)
		if err != nil {
			return out, nil, fmt.Errorf("%w: no allowed endpoint for provider", ErrEndpointDenied)
		}
		labRequired, err = validateEndpointWithSettings(ctx, b, engagementID, provider, endpoint, settings)
		if err != nil {
			return out, nil, fmt.Errorf("%w: endpoint is not allowed", ErrEndpointDenied)
		}
		// Insecure/private lab endpoints require the explicit engagement
		// topology cloud_endpoint attribute plus environment=lab; an allowlist
		// resolved HTTP/private endpoint without that attribute fails closed.
		if labRequired {
			return out, nil, fmt.Errorf("%w: lab endpoint requires explicit topology cloud_endpoint", ErrEndpointDenied)
		}
	}
	// Campaign policy evaluation: deny rules fail closed; step-up is enforced
	// at materialization time.
	actionCtx := policy.ActionContext{
		Tool:        "cloud",
		ActionClass: "cloud_read",
		Risk:        "medium",
		Engagement:  *engagement,
		Policy:      *policyRec,
		TargetHost:  string(provider) + ":" + scopeRow.AccountID,
		Now:         b.now(),
	}
	if dec := policy.EvaluateV2(actionCtx); dec.Decision == policy.DecisionDeny {
		return out, nil, fmt.Errorf("%w: %s", ErrCloudScopeDenied, dec.Reason)
	}
	rules, err := b.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return out, nil, fmt.Errorf("%w: engagement scope rules unavailable", ErrCloudScopeDenied)
	}
	if len(rules) > 0 {
		matcher, cerr := scope.Compile(rules)
		if cerr != nil {
			return out, nil, fmt.Errorf("%w: engagement scope rules are invalid", ErrCloudScopeDenied)
		}
		parsedEndpoint, perr := parseEndpointURL(endpoint)
		if perr != nil {
			return out, nil, fmt.Errorf("%w: resolved endpoint is invalid for scope rules", ErrEndpointDenied)
		}
		portNum, aerr := strconv.Atoi(endpointPort(parsedEndpoint))
		if aerr != nil {
			return out, nil, fmt.Errorf("%w: resolved endpoint port is invalid", ErrEndpointDenied)
		}
		if res := matcher.CheckHost(parsedEndpoint.hostLower, portNum); !res.Allowed || res.Excluded || res.PortDenied {
			return out, nil, fmt.Errorf("%w: resolved endpoint is not allowed by engagement scope rules", ErrEndpointDenied)
		}
	}
	cloudAccountID := scopeRow.LegacyCloudAccountID
	if strings.TrimSpace(cloudAccountID) == "" {
		cloudAccountID = scopeRow.AccountID
	}
	version := meta.Version
	if strings.TrimSpace(version) == "" {
		version = "1"
	}
	actions := []string{"cloud_read"}
	if !readOnly {
		actions = append(actions, "cloud_write")
	}
	out = Scope{
		CredentialRef:           credentialRef,
		EngagementID:            engagementID,
		Provider:                provider,
		CloudAccountID:          cloudAccountID,
		AccountID:               scopeRow.AccountID,
		Regions:                 append([]string(nil), regions...),
		Projects:                append([]string(nil), projects...),
		Scopes:                  append([]string(nil), scopes...),
		ReadOnly:                readOnly,
		AllowedActions:          actions,
		CredentialType:          meta.CredentialType,
		Version:                 version,
		UpdatedAt:               cred.UpdatedAt,
		Endpoint:                endpoint,
		LabCloudRequired:        labRequired,
		RatePolicy:              rate,
		LegacyCloudAccountID:    scopeRow.LegacyCloudAccountID,
		LegacyCloudCredentialID: scopeRow.LegacyCloudCredentialID,
	}
	return out, policyRec, nil
}

// ResolveScope derives the allowed provider/account/regions/projects/scopes
// and read-only/allowed actions from the engagement topology, the vault
// credential metadata + cloud_account_scopes row, and the engagement campaign
// policy. It intersects all constraints and fails closed on missing or
// ambiguous scope.
func (b *Broker) ResolveScope(ctx context.Context, engagementID, credentialRef, provider string) (Scope, error) {
	sc, _, err := b.resolveVaultScope(ctx, engagementID, credentialRef, provider)
	if err != nil {
		return Scope{}, err
	}
	return sc, nil
}

// MaterializeTarget is one account/region/endpoint target validated against
// engagement scope rules and topology assets.
type MaterializeTarget struct {
	Provider string `json:"provider"`
	Account  string `json:"account"`
	Region   string `json:"region"`
	Endpoint string `json:"endpoint,omitempty"`
}

// ValidateTargets validates account/region/endpoint targets against scope
// rules and cloud_resource topology assets. It never performs network I/O and
// fails closed when scope or topology evidence is missing.
func ValidateTargets(rules []domain.ScopeRule, assets []domain.Asset, targets []MaterializeTarget) error {
	if len(targets) == 0 {
		return fmt.Errorf("%w: no cloud targets", ErrCloudScopeDenied)
	}
	var matcher *scope.Matcher
	if len(rules) > 0 {
		var err error
		if matcher, err = scope.Compile(rules); err != nil {
			return fmt.Errorf("%w: scope rules are invalid", ErrCloudScopeDenied)
		}
	}
	for _, target := range targets {
		if !domain.CloudProvider(target.Provider).Valid() || strings.TrimSpace(target.Account) == "" ||
			target.Account != strings.TrimSpace(target.Account) {
			return fmt.Errorf("%w: target provider/account is invalid", ErrCloudScopeDenied)
		}
		if !cloudtools.ValidRegion(target.Region) {
			return fmt.Errorf("%w: target region is invalid", ErrCloudScopeDenied)
		}
		matchedAsset := false
		for _, asset := range assets {
			if asset.Kind != domain.AssetCloudResource {
				continue
			}
			attrs := parseCloudAttributes(asset.AttributesJSON)
			ap := strings.ToLower(attrString(attrs, "provider", "cloud_provider", "cloud"))
			if ap != "" && ap != strings.ToLower(target.Provider) {
				continue
			}
			acct := attrString(attrs, "account_id", "account", "provider_account_id")
			if acct == "" {
				acct = asset.Name
			}
			if acct != "" && acct != target.Account {
				continue
			}
			if target.Region != "" {
				regions := attrStringSlice(attrs, "regions", "region")
				if len(regions) > 0 {
					found := false
					for _, r := range regions {
						if r == target.Region {
							found = true
							break
						}
					}
					if !found {
						continue
					}
				}
			}
			matchedAsset = true
			break
		}
		if !matchedAsset {
			return fmt.Errorf("%w: target is not in cloud topology scope", ErrCloudScopeDenied)
		}
		if matcher != nil && strings.TrimSpace(target.Endpoint) == "" {
			return fmt.Errorf("%w: target endpoint is required when engagement scope rules exist", ErrEndpointDenied)
		}
		if target.Endpoint != "" {
			parsed, err := parseEndpointURL(target.Endpoint)
			if err != nil {
				return fmt.Errorf("%w: target endpoint is invalid", ErrEndpointDenied)
			}
			if matcher != nil {
				allowed := false
				port := endpointPort(parsed)
				portNum, convErr := strconv.Atoi(port)
				if convErr == nil {
					if res := matcher.CheckHost(parsed.hostLower, portNum); res.Allowed && !res.Excluded && !res.PortDenied {
						allowed = true
					}
				}
				if !allowed {
					return fmt.Errorf("%w: target endpoint is not in scope rules", ErrCloudScopeDenied)
				}
			}
		}
	}
	return nil
}

// ListVaultScopes lists the engagement's vault-backed cloud scopes.
func (b *Broker) ListVaultScopes(ctx context.Context, engagementID string) ([]domain.CloudAccountScope, error) {
	if b == nil || b.Store == nil {
		return nil, errors.New("cloud broker store is not configured")
	}
	scopes, err := b.Store.ListCloudAccountScopesByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	if scopes == nil {
		scopes = []domain.CloudAccountScope{}
	}
	return scopes, nil
}

package cloudbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Broker sentinel errors. Callers and tests match them with errors.Is; error
// text is intentionally generic and never contains credential material.
var (
	ErrCredentialUnavailable = errors.New("cloud credential unavailable")
	ErrAccountDenied         = store.ErrAccountDenied
	ErrEndpointDenied        = errors.New("cloud endpoint denied")
	ErrScopePreviewInvalid   = errors.New("cloud scope preview invalid")
	ErrLeaseExpired          = errors.New("cloud credential lease expired")
	// ErrValidation marks malformed caller-supplied account/credential input.
	// Internal failures (for example credential encryption or storage errors)
	// never wrap it, so API handlers can map it to a 400 response safely.
	ErrValidation = errors.New("cloud validation failed")
)

// validationError preserves the sanitized error message while matching both
// ErrValidation and any wrapped sentinel with errors.Is.
type validationError struct{ err error }

func (e validationError) Error() string { return e.err.Error() }

func (e validationError) Unwrap() []error { return []error{ErrValidation, e.err} }

func validationErr(err error) error {
	if err == nil {
		return nil
	}
	return validationError{err: err}
}

const (
	// SecretMasked is the only secret representation returned by masked
	// credential listings.
	SecretMasked = "****"
	// RedactedMarker replaces redacted secret material in broker output.
	RedactedMarker = "[REDACTED]"

	CredentialTypeAWSAccessKey        = "access_key"
	CredentialTypeAWSSessionToken     = "session_token"
	CredentialTypeAWSRoleARN          = "role_arn"
	CredentialTypeAzureClientSecret   = "client_secret"
	CredentialTypeAzureFederatedToken = "federated_token"
	CredentialTypeGCPServiceAccount   = "service_account"

	maxCredentialLabelLen     = 256
	maxGenericSecretJSONBytes = 8 * 1024
	maxGCPServiceAccountBytes = 32 * 1024
	maxIDFieldLen             = 256
	maxPurposeLen             = 256
	maxToolLen                = 128
	maxRegionLen              = 64
)

var (
	awsAccessKeyIDPattern  = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	awsRoleARNPattern      = regexp.MustCompile(`^arn:aws(?:-[a-z0-9-]+)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@/_-]{1,256}$`)
	azureIDPattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	gcpProjectIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	gcpPrivateKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	gcpClientIDPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	gcpPrivateKeyPattern   = regexp.MustCompile(`(?s)^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*-----END [A-Z0-9 ]*PRIVATE KEY-----$`)
)

// Broker is the cloud credential broker. When Vault is configured the broker
// is vault-backed: credentials live in U1 vault (kind cloud) with metadata in
// cloud_account_scopes, and the M7 sealed tables are retired after migration.
// NewBroker retains the legacy sealed-table compatibility path for existing
// M7 callers/tests when Vault is nil.
type Broker struct {
	Store                     *store.Store
	Vault                     *vault.Service
	Redactor                  *vault.Redactor
	Sealer                    *secrets.Sealer
	Now                       func() time.Time
	AllowInsecureLabEndpoints bool
	Backend                   CredentialBackend
}

// NewVaultBroker constructs a vault-backed broker with the shared U1 vault
// service and redactor.
func NewVaultBroker(st *store.Store, vaultSvc *vault.Service, redactor *vault.Redactor) *Broker {
	b := &Broker{Store: st, Vault: vaultSvc, Redactor: redactor, Now: time.Now}
	if vaultSvc != nil {
		b.Sealer = vaultSvc.Sealer
		if redactor == nil {
			b.Redactor = vaultSvc.Redactor
		}
	}
	return b
}

func (b *Broker) vaultMode() bool {
	return b != nil && b.Vault != nil
}

func (b *Broker) legacyRetired(ctx context.Context) (bool, error) {
	if b == nil || b.Store == nil {
		return false, nil
	}
	return b.Store.IsCloudLegacyMigrated(ctx)
}

// CredentialMetadataFor returns non-secret credential metadata for both
// vault-backed and legacy brokers. It never decrypts secret material.
func (b *Broker) CredentialMetadataFor(ctx context.Context, engagementID, credentialID string) (*CredentialMetadata, error) {
	backend, err := b.credentialBackend()
	if err != nil {
		return nil, err
	}
	return backend.PreviewCredentialMetadata(ctx, engagementID, credentialID)
}

// NewBroker constructs a broker over the sealed SQLite M7 tables. The
// narrow CredentialBackend boundary allows V2 U3 to substitute a vault
// adapter without changing the public Broker methods.
func NewBroker(st *store.Store, sealer *secrets.Sealer) *Broker {
	return &Broker{
		Store:   st,
		Sealer:  sealer,
		Now:     time.Now,
		Backend: newStoreBackend(st, sealer),
	}
}

func (b *Broker) now() time.Time {
	if b != nil && b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

func (b *Broker) credentialBackend() (CredentialBackend, error) {
	if b == nil {
		return nil, errors.New("cloud broker is not configured")
	}
	if b.Store == nil {
		return nil, errors.New("cloud broker store is not configured")
	}
	if b.vaultMode() {
		if b.Backend != nil {
			return b.Backend, nil
		}
		return newVaultBackend(b), nil
	}
	if retired, err := b.Store.IsCloudLegacyMigrated(context.Background()); err != nil {
		return nil, err
	} else if retired {
		return nil, store.ErrLegacyCloudStoreRetired
	}
	if b.Backend != nil {
		return b.Backend, nil
	}
	if b.Sealer == nil {
		return nil, errors.New("cloud broker sealer is not configured")
	}
	return newStoreBackend(b.Store, b.Sealer), nil
}

// AddCredentialInput is the write-only credential creation request.
// Provider/AccountID/Regions/Projects/Scopes/ReadOnly are optional non-secret
// scope fields for the vault-backed path; the M7 request body remains valid.
type AddCredentialInput struct {
	EngagementID   string
	CloudAccountID string
	Label          string
	CredentialType string
	SecretJSON     json.RawMessage
	MetadataJSON   json.RawMessage
	Provider       domain.CloudProvider
	AccountID      string
	Regions        []string
	Projects       []string
	Scopes         []string
	ReadOnly       *bool
}

// MaskedCredential is the safe list response shape; it never carries secret
// material or ciphertext.
type MaskedCredential struct {
	ID             string                       `json:"id"`
	EngagementID   string                       `json:"engagement_id"`
	CloudAccountID string                       `json:"cloud_account_id"`
	Provider       domain.CloudProvider         `json:"provider"`
	Label          string                       `json:"label"`
	CredentialType string                       `json:"credential_type"`
	Status         domain.CloudCredentialStatus `json:"status"`
	SecretSet      bool                         `json:"secret_set"`
	SecretMasked   string                       `json:"secret_masked"`
	MetadataJSON   json.RawMessage              `json:"metadata_json,omitempty"`
	CreatedAt      time.Time                    `json:"created_at"`
	UpdatedAt      time.Time                    `json:"updated_at"`
}

func validateRequiredField(name, value string, maxLen int) error {
	if value == "" || len(value) > maxLen {
		return fmt.Errorf("%s is invalid", name)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("%s has leading or trailing whitespace", name)
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f || !utf8.ValidRune(r) {
			return fmt.Errorf("%s contains invalid characters", name)
		}
	}
	return nil
}

func validateOptionalText(name, value string, maxLen int) error {
	if len(value) > maxLen {
		return fmt.Errorf("%s exceeds %d bytes", name, maxLen)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || !utf8.ValidRune(r) {
			return fmt.Errorf("%s contains invalid characters", name)
		}
	}
	return nil
}

func validateOptionalID(name, value string, maxLen int) error {
	if value == "" {
		return nil
	}
	return validateRequiredField(name, value, maxLen)
}

func validateCloudAccountInput(a domain.CloudAccount) error {
	if !a.Provider.Valid() {
		return fmt.Errorf("%w: unknown cloud provider", ErrScopePreviewInvalid)
	}
	if strings.TrimSpace(a.AccountID) == "" || len(a.AccountID) > 256 || strings.TrimSpace(a.AccountID) != a.AccountID {
		return fmt.Errorf("cloud account account_id is invalid")
	}
	for _, r := range a.AccountID {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("cloud account account_id contains invalid characters")
		}
	}
	if err := validateOptionalText("display_name", a.DisplayName, 256); err != nil {
		return err
	}
	return nil
}

// AddAccount creates an engagement-scoped cloud account row.
func (b *Broker) AddAccount(ctx context.Context, account domain.CloudAccount) (*domain.CloudAccount, error) {
	if b == nil || b.Store == nil {
		return nil, errors.New("cloud broker store is not configured")
	}
	if b.vaultMode() {
		return b.addVaultAccount(ctx, account)
	}
	if err := validateRequiredField("engagement_id", account.EngagementID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateCloudAccountInput(account); err != nil {
		return nil, validationErr(err)
	}
	if account.ID == "" {
		account.ID = uuid.NewString()
	} else if err := validateRequiredField("cloud account id", account.ID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if _, err := b.Store.GetEngagement(ctx, account.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: engagement not found", ErrAccountDenied)
		}
		return nil, err
	}
	now := b.now()
	if account.CreatedAt.IsZero() {
		account.CreatedAt = now
	}
	if account.UpdatedAt.IsZero() {
		account.UpdatedAt = account.CreatedAt
	}
	if err := b.Store.CreateCloudAccount(ctx, account); err != nil {
		return nil, err
	}
	return &account, nil
}

func (b *Broker) addVaultAccount(ctx context.Context, account domain.CloudAccount) (*domain.CloudAccount, error) {
	if err := validateRequiredField("engagement_id", account.EngagementID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateCloudAccountInput(account); err != nil {
		return nil, validationErr(err)
	}
	if account.ID == "" {
		account.ID = uuid.NewString()
	} else if err := validateRequiredField("cloud account id", account.ID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if _, err := b.Store.GetEngagement(ctx, account.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: engagement not found", ErrAccountDenied)
		}
		return nil, err
	}
	if account.Regions == nil {
		account.Regions = []string{}
	}
	if account.Labels == nil {
		account.Labels = map[string]string{}
	}
	accounts, err := b.Store.ListCloudAccountsByEngagement(ctx, account.EngagementID)
	if err != nil {
		return nil, err
	}
	for _, existing := range accounts {
		if existing.Provider == account.Provider && existing.AccountID == account.AccountID {
			return nil, store.ErrConflict
		}
	}
	scopes, err := b.Store.ListCloudAccountScopesByEngagement(ctx, account.EngagementID)
	if err != nil {
		return nil, err
	}
	for _, sc := range scopes {
		if sc.Provider == string(account.Provider) && sc.AccountID == account.AccountID {
			return nil, store.ErrConflict
		}
	}
	now := b.now()
	if account.CreatedAt.IsZero() {
		account.CreatedAt = now
	}
	if account.UpdatedAt.IsZero() {
		account.UpdatedAt = account.CreatedAt
	}
	if err := b.Store.CreateVaultCloudAccount(ctx, account); err != nil {
		return nil, err
	}
	copied := account
	copied.Regions = append([]string(nil), account.Regions...)
	return &copied, nil
}

func (b *Broker) listVaultAccounts(ctx context.Context, engagementID string) ([]domain.CloudAccount, error) {
	scopes, err := b.Store.ListCloudAccountScopesByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	accounts, err := b.Store.ListCloudAccountsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	byID := map[string]domain.CloudAccount{}
	byProviderAccount := map[string]domain.CloudAccount{}
	for _, acct := range accounts {
		cp := acct
		cp.Regions = append([]string(nil), acct.Regions...)
		if cp.Labels == nil {
			cp.Labels = map[string]string{}
		}
		byID[cp.ID] = cp
		byProviderAccount[string(cp.Provider)+"\x00"+cp.AccountID] = cp
	}
	seen := map[string]bool{}
	out := []domain.CloudAccount{}
	for _, sc := range scopes {
		id := sc.LegacyCloudAccountID
		if strings.TrimSpace(id) == "" {
			id = sc.AccountID
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		var regions []string
		_ = json.Unmarshal([]byte(sc.RegionsJSON), &regions)
		if acct, ok := byID[id]; ok {
			if len(acct.Regions) == 0 {
				acct.Regions = regions
			}
			out = append(out, acct)
			continue
		}
		if acct, ok := byProviderAccount[sc.Provider+"\x00"+sc.AccountID]; ok {
			seen[acct.ID] = true
			if len(acct.Regions) == 0 {
				acct.Regions = regions
			}
			out = append(out, acct)
			continue
		}
		out = append(out, domain.CloudAccount{
			ID: id, EngagementID: sc.EngagementID, Provider: domain.CloudProvider(sc.Provider),
			AccountID: sc.AccountID, Regions: regions, Labels: map[string]string{}, Enabled: true,
			CreatedAt: sc.CreatedAt, UpdatedAt: sc.UpdatedAt,
		})
	}
	for _, acct := range accounts {
		if seen[acct.ID] {
			continue
		}
		seen[acct.ID] = true
		out = append(out, byID[acct.ID])
	}
	return out, nil
}

func (b *Broker) deleteVaultAccount(ctx context.Context, engagementID, accountID string) error {
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateRequiredField("account_id", accountID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	var acct *domain.CloudAccount
	if existing, err := b.Store.GetCloudAccount(ctx, accountID); err == nil && existing != nil {
		acct = existing
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if acct != nil && acct.EngagementID != engagementID {
		return fmt.Errorf("%w: %w: cloud account not found in engagement", ErrAccountDenied, store.ErrNotFound)
	}
	scopes, err := b.Store.ListCloudAccountScopesByEngagement(ctx, engagementID)
	if err != nil {
		return err
	}
	matched := []domain.CloudAccountScope{}
	for _, sc := range scopes {
		switch {
		case sc.LegacyCloudAccountID == accountID:
			matched = append(matched, sc)
		case acct != nil && sc.LegacyCloudAccountID == "" && sc.Provider == string(acct.Provider) && sc.AccountID == acct.AccountID:
			matched = append(matched, sc)
		case acct == nil && sc.LegacyCloudAccountID == "" && sc.AccountID == accountID:
			matched = append(matched, sc)
		}
	}
	if acct == nil && len(matched) == 0 {
		return fmt.Errorf("%w: %w: cloud account not found in engagement", ErrAccountDenied, store.ErrNotFound)
	}
	for _, sc := range matched {
		cred, cerr := b.Store.GetCredential(ctx, sc.CredentialRef)
		if cerr == nil && cred != nil && cred.Status == domain.CredentialStatusActive {
			if rerr := b.Vault.Revoke(ctx, sc.CredentialRef); rerr != nil {
				return fmt.Errorf("%w: cloud credential revoke failed", ErrCredentialUnavailable)
			}
		}
		if derr := b.Store.DeleteCloudAccountScope(ctx, sc.CredentialRef); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			return derr
		}
	}
	if acct != nil {
		if err := b.Store.DeleteVaultCloudAccount(ctx, accountID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}

// ListAccounts lists cloud accounts belonging to an engagement.
func (b *Broker) ListAccounts(ctx context.Context, engagementID string) ([]domain.CloudAccount, error) {
	if b == nil || b.Store == nil {
		return nil, errors.New("cloud broker store is not configured")
	}
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if b.vaultMode() {
		return b.listVaultAccounts(ctx, engagementID)
	}
	accounts, err := b.Store.ListCloudAccountsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	if accounts == nil {
		accounts = []domain.CloudAccount{}
	}
	for i := range accounts {
		if accounts[i].Regions != nil {
			accounts[i].Regions = append([]string(nil), accounts[i].Regions...)
		}
	}
	return accounts, nil
}

// DeleteAccount deletes an account only when it belongs to the engagement.
// Credentials and uses cascade at the database level.
func (b *Broker) DeleteAccount(ctx context.Context, engagementID, accountID string) error {
	if b == nil || b.Store == nil {
		return errors.New("cloud broker store is not configured")
	}
	if b.vaultMode() {
		return b.deleteVaultAccount(ctx, engagementID, accountID)
	}
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateRequiredField("account_id", accountID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	acct, err := b.Store.GetCloudAccount(ctx, accountID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: cloud account not found in engagement", ErrAccountDenied, store.ErrNotFound)
		}
		return err
	}
	if acct.EngagementID != engagementID {
		return fmt.Errorf("%w: %w: cloud account not found in engagement", ErrAccountDenied, store.ErrNotFound)
	}
	if err := b.Store.DeleteCloudAccount(ctx, accountID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: cloud account not found in engagement", ErrAccountDenied, store.ErrNotFound)
		}
		return err
	}
	return nil
}

func credentialTypeValidForProvider(provider domain.CloudProvider, credentialType string) bool {
	switch provider {
	case domain.CloudProviderAWS:
		return credentialType == CredentialTypeAWSAccessKey ||
			credentialType == CredentialTypeAWSSessionToken ||
			credentialType == CredentialTypeAWSRoleARN
	case domain.CloudProviderAzure:
		return credentialType == CredentialTypeAzureClientSecret ||
			credentialType == CredentialTypeAzureFederatedToken
	case domain.CloudProviderGCP:
		return credentialType == CredentialTypeGCPServiceAccount
	}
	return false
}

// parseCredentialSecret validates a provider/type-specific secret JSON object
// strictly and returns its normalized string fields. Errors never include
// secret values, keys, or raw JSON snippets.
func parseCredentialSecret(provider domain.CloudProvider, credentialType string, raw []byte) (map[string]string, error) {
	if !credentialTypeValidForProvider(provider, credentialType) {
		return nil, errors.New("credential type is not supported for this provider")
	}
	maxBytes := maxGenericSecretJSONBytes
	if provider == domain.CloudProviderGCP && credentialType == CredentialTypeGCPServiceAccount {
		maxBytes = maxGCPServiceAccountBytes
	}
	obj, err := decodeStrictJSONObject(raw, maxBytes)
	if err != nil {
		return nil, err
	}

	checkAllowed := func(allowed ...string) error {
		set := make(map[string]bool, len(allowed))
		for _, k := range allowed {
			set[k] = true
		}
		for key := range obj {
			if !set[key] {
				return errors.New("secret JSON contains an unknown field")
			}
		}
		return nil
	}
	requireString := func(field string, minLen, maxLen int, allowWhitespace, allowNewlines bool) (string, error) {
		v, ok := obj[field]
		if !ok {
			return "", fmt.Errorf("secret field %q is required", field)
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("secret field %q must be a string", field)
		}
		if len(s) < minLen || len(s) > maxLen {
			return "", fmt.Errorf("secret field %q has an invalid length", field)
		}
		for _, r := range s {
			if !utf8.ValidRune(r) {
				return "", fmt.Errorf("secret field %q contains invalid characters", field)
			}
			if r == '\n' || r == '\r' || r == '\t' {
				if !allowNewlines {
					return "", fmt.Errorf("secret field %q contains invalid characters", field)
				}
				continue
			}
			if r < 0x20 || r == 0x7f {
				return "", fmt.Errorf("secret field %q contains invalid characters", field)
			}
			if !allowWhitespace && r <= 0x20 {
				return "", fmt.Errorf("secret field %q contains whitespace", field)
			}
		}
		return s, nil
	}
	optionalString := func(field string, minLen, maxLen int, allowWhitespace, allowNewlines bool) (string, bool, error) {
		if _, ok := obj[field]; !ok {
			return "", false, nil
		}
		s, err := requireString(field, minLen, maxLen, allowWhitespace, allowNewlines)
		if err != nil {
			return "", false, err
		}
		return s, true, nil
	}

	out := map[string]string{}
	switch provider {
	case domain.CloudProviderAWS:
		switch credentialType {
		case CredentialTypeAWSAccessKey, CredentialTypeAWSSessionToken:
			if err := checkAllowed("access_key_id", "secret_access_key", "session_token"); err != nil {
				return nil, err
			}
			accessKeyID, err := requireString("access_key_id", 1, 128, false, false)
			if err != nil {
				return nil, err
			}
			if !awsAccessKeyIDPattern.MatchString(accessKeyID) {
				return nil, errors.New("secret field \"access_key_id\" has an invalid format")
			}
			secretKey, err := requireString("secret_access_key", 1, 256, false, false)
			if err != nil {
				return nil, err
			}
			out["access_key_id"] = accessKeyID
			out["secret_access_key"] = secretKey
			sessionToken, present, err := optionalString("session_token", 1, 4096, false, false)
			if err != nil {
				return nil, err
			}
			if credentialType == CredentialTypeAWSSessionToken && !present {
				return nil, errors.New("secret field \"session_token\" is required")
			}
			if present {
				out["session_token"] = sessionToken
			}
		case CredentialTypeAWSRoleARN:
			if err := checkAllowed("role_arn", "external_id"); err != nil {
				return nil, err
			}
			roleARN, err := requireString("role_arn", 1, 512, false, false)
			if err != nil {
				return nil, err
			}
			if !awsRoleARNPattern.MatchString(roleARN) {
				return nil, errors.New("secret field \"role_arn\" has an invalid format")
			}
			out["role_arn"] = roleARN
			externalID, present, err := optionalString("external_id", 1, 256, true, false)
			if err != nil {
				return nil, err
			}
			if present {
				out["external_id"] = externalID
			}
		default:
			return nil, errors.New("credential type is not supported for this provider")
		}
	case domain.CloudProviderAzure:
		switch credentialType {
		case CredentialTypeAzureClientSecret:
			if err := checkAllowed("tenant_id", "client_id", "client_secret"); err != nil {
				return nil, err
			}
			tenantID, err := requireString("tenant_id", 1, 128, false, false)
			if err != nil {
				return nil, err
			}
			if !azureIDPattern.MatchString(tenantID) {
				return nil, errors.New("secret field \"tenant_id\" has an invalid format")
			}
			clientID, err := requireString("client_id", 1, 128, false, false)
			if err != nil {
				return nil, err
			}
			if !azureIDPattern.MatchString(clientID) {
				return nil, errors.New("secret field \"client_id\" has an invalid format")
			}
			clientSecret, err := requireString("client_secret", 1, 1024, false, false)
			if err != nil {
				return nil, err
			}
			out["tenant_id"] = tenantID
			out["client_id"] = clientID
			out["client_secret"] = clientSecret
		case CredentialTypeAzureFederatedToken:
			if err := checkAllowed("tenant_id", "client_id", "token", "federated_token"); err != nil {
				return nil, err
			}
			tenantID, err := requireString("tenant_id", 1, 128, false, false)
			if err != nil {
				return nil, err
			}
			if !azureIDPattern.MatchString(tenantID) {
				return nil, errors.New("secret field \"tenant_id\" has an invalid format")
			}
			clientID, err := requireString("client_id", 1, 128, false, false)
			if err != nil {
				return nil, err
			}
			if !azureIDPattern.MatchString(clientID) {
				return nil, errors.New("secret field \"client_id\" has an invalid format")
			}
			_, hasToken := obj["token"]
			_, hasFederated := obj["federated_token"]
			if hasToken == hasFederated {
				return nil, errors.New("secret JSON must contain exactly one token field")
			}
			tokenField := "token"
			if hasFederated {
				tokenField = "federated_token"
			}
			token, err := requireString(tokenField, 1, 8192, false, false)
			if err != nil {
				return nil, err
			}
			out["tenant_id"] = tenantID
			out["client_id"] = clientID
			out["federated_token"] = token
		default:
			return nil, errors.New("credential type is not supported for this provider")
		}
	case domain.CloudProviderGCP:
		if credentialType != CredentialTypeGCPServiceAccount {
			return nil, errors.New("credential type is not supported for this provider")
		}
		if err := checkAllowed(
			"type", "project_id", "private_key_id", "private_key", "client_email",
			"client_id", "auth_uri", "token_uri", "auth_provider_x509_cert_url",
			"client_x509_cert_url", "universe_domain",
		); err != nil {
			return nil, err
		}
		saType, err := requireString("type", 1, 64, false, false)
		if err != nil {
			return nil, err
		}
		if saType != "service_account" {
			return nil, errors.New("secret field \"type\" must be service_account")
		}
		projectID, err := requireString("project_id", 1, 128, false, false)
		if err != nil {
			return nil, err
		}
		if !gcpProjectIDPattern.MatchString(projectID) {
			return nil, errors.New("secret field \"project_id\" has an invalid format")
		}
		privateKeyID, err := requireString("private_key_id", 1, 128, false, false)
		if err != nil {
			return nil, err
		}
		if !gcpPrivateKeyIDPattern.MatchString(privateKeyID) {
			return nil, errors.New("secret field \"private_key_id\" has an invalid format")
		}
		privateKey, err := requireString("private_key", 1, 16*1024, true, true)
		if err != nil {
			return nil, err
		}
		trimmedKey := strings.TrimSpace(privateKey)
		if !strings.Contains(trimmedKey, "\n") || !gcpPrivateKeyPattern.MatchString(trimmedKey) {
			return nil, errors.New("secret field \"private_key\" must be a PEM private key")
		}
		clientEmail, err := requireString("client_email", 1, 320, false, false)
		if err != nil {
			return nil, err
		}
		if !strings.Contains(clientEmail, "@") {
			return nil, errors.New("secret field \"client_email\" has an invalid format")
		}
		clientID, err := requireString("client_id", 1, 64, false, false)
		if err != nil {
			return nil, err
		}
		if !gcpClientIDPattern.MatchString(clientID) {
			return nil, errors.New("secret field \"client_id\" has an invalid format")
		}
		out["type"] = saType
		out["project_id"] = projectID
		out["private_key_id"] = privateKeyID
		out["private_key"] = privateKey
		out["client_email"] = clientEmail
		out["client_id"] = clientID
		for _, field := range []string{
			"auth_uri", "token_uri", "auth_provider_x509_cert_url",
			"client_x509_cert_url", "universe_domain",
		} {
			value, present, err := optionalString(field, 1, 512, false, false)
			if err != nil {
				return nil, err
			}
			if present {
				out[field] = value
			}
		}
	default:
		return nil, errors.New("unknown cloud provider")
	}
	return out, nil
}

func decodeStrictJSONObject(raw []byte, maxBytes int) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("secret JSON is empty")
	}
	if len(trimmed) > maxBytes {
		return nil, fmt.Errorf("secret JSON exceeds %d bytes", maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("secret JSON is invalid")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("secret JSON must be an object")
	}
	obj, err := decodeJSONObjectBody(dec, 1)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("secret JSON must be a single value")
	}
	return obj, nil
}

func decodeJSONObjectBody(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > 4 {
		return nil, errors.New("secret JSON is nested too deeply")
	}
	obj := map[string]any{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, errors.New("secret JSON is invalid")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("secret JSON is invalid")
		}
		if _, exists := obj[key]; exists {
			return nil, errors.New("secret JSON contains a duplicate field")
		}
		val, err := decodeJSONValue(dec, depth)
		if err != nil {
			return nil, err
		}
		obj[key] = val
	}
	end, err := dec.Token()
	if err != nil {
		return nil, errors.New("secret JSON is invalid")
	}
	if delim, ok := end.(json.Delim); !ok || delim != '}' {
		return nil, errors.New("secret JSON is invalid")
	}
	return obj, nil
}

func decodeJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 4 {
		return nil, errors.New("secret JSON is nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("secret JSON is invalid")
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return decodeJSONObjectBody(dec, depth+1)
		case '[':
			items := []any{}
			for dec.More() {
				if len(items) >= 64 {
					return nil, errors.New("secret JSON array is too large")
				}
				item, err := decodeJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				items = append(items, item)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, errors.New("secret JSON is invalid")
			}
			if delim, ok := end.(json.Delim); !ok || delim != ']' {
				return nil, errors.New("secret JSON is invalid")
			}
			return items, nil
		default:
			return nil, errors.New("secret JSON is invalid")
		}
	case string, json.Number, bool, nil:
		return t, nil
	default:
		return nil, errors.New("secret JSON is invalid")
	}
}

// AddCredential validates provider/type-specific secret JSON strictly, seals
// it with AES-256-GCM via secrets.Sealer, and stores only ciphertext.
func (b *Broker) AddCredential(ctx context.Context, input AddCredentialInput) (*domain.CloudCredential, error) {
	if b == nil || b.Store == nil {
		return nil, errors.New("cloud broker store is not configured")
	}
	if b.vaultMode() {
		return b.addVaultCredential(ctx, input)
	}
	if b.Sealer == nil {
		return nil, errors.New("cloud broker sealer is not configured")
	}
	if err := validateRequiredField("engagement_id", input.EngagementID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateRequiredField("cloud_account_id", input.CloudAccountID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateOptionalText("credential label", input.Label, maxCredentialLabelLen); err != nil {
		return nil, validationErr(err)
	}
	if strings.TrimSpace(input.CredentialType) == "" || len(input.CredentialType) > 128 || strings.TrimSpace(input.CredentialType) != input.CredentialType {
		return nil, validationErr(errors.New("cloud credential credential_type is required"))
	}

	metadata := bytes.TrimSpace(input.MetadataJSON)
	if len(metadata) == 0 {
		metadata = []byte(`{}`)
	}
	metadataCopy := append([]byte(nil), metadata...)
	if err := domain.ValidateMetadataJSON(metadataCopy); err != nil {
		return nil, validationErr(fmt.Errorf("cloud credential metadata_json: %w", err))
	}

	acct, err := b.Store.GetCloudAccount(ctx, input.CloudAccountID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: %w: cloud account not found", ErrAccountDenied, store.ErrCloudProviderMismatch)
		}
		return nil, err
	}
	if acct.EngagementID != input.EngagementID {
		return nil, fmt.Errorf("%w: %w: cloud account does not belong to engagement", ErrAccountDenied, store.ErrCloudProviderMismatch)
	}
	if !acct.Enabled {
		return nil, fmt.Errorf("%w: cloud account is disabled", ErrAccountDenied)
	}

	secretTrimmed := bytes.TrimSpace(input.SecretJSON)
	if _, err := parseCredentialSecret(acct.Provider, input.CredentialType, secretTrimmed); err != nil {
		return nil, validationErr(fmt.Errorf("cloud credential secret: %w", err))
	}
	sealed, err := b.Sealer.Seal(secretTrimmed)
	if err != nil {
		return nil, errors.New("encrypt cloud credential failed")
	}

	now := b.now()
	cred := domain.CloudCredential{
		ID:              uuid.NewString(),
		EngagementID:    input.EngagementID,
		CloudAccountID:  acct.ID,
		Provider:        acct.Provider,
		Label:           input.Label,
		CredentialType:  input.CredentialType,
		SecretEncrypted: sealed,
		MetadataJSON:    metadataCopy,
		Status:          domain.CloudCredentialStatusActive,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := b.Store.CreateCloudCredential(ctx, cred); err != nil {
		if errors.Is(err, store.ErrAccountDenied) {
			return nil, fmt.Errorf("%w: cloud account is disabled", ErrAccountDenied)
		}
		if errors.Is(err, store.ErrCloudProviderMismatch) {
			return nil, fmt.Errorf("%w: %w: cloud account mismatch", ErrAccountDenied, store.ErrCloudProviderMismatch)
		}
		return nil, err
	}
	// Never return ciphertext from the broker API surface.
	cred.SecretEncrypted = nil
	return &cred, nil
}

// ListCredentialsMasked returns safe metadata for all credentials in an
// engagement. Secret material is replaced by "****" and secret_set.
func (b *Broker) ListCredentialsMasked(ctx context.Context, engagementID string) ([]MaskedCredential, error) {
	if b == nil || b.Store == nil {
		return nil, errors.New("cloud broker store is not configured")
	}
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if b.vaultMode() {
		return b.listVaultCredentialsMasked(ctx, engagementID)
	}
	creds, err := b.Store.ListCloudCredentialsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	masked := make([]MaskedCredential, 0, len(creds))
	for _, cred := range creds {
		metadata := append([]byte(nil), cred.MetadataJSON...)
		masked = append(masked, MaskedCredential{
			ID:             cred.ID,
			EngagementID:   cred.EngagementID,
			CloudAccountID: cred.CloudAccountID,
			Provider:       cred.Provider,
			Label:          cred.Label,
			CredentialType: cred.CredentialType,
			Status:         cred.Status,
			SecretSet:      len(cred.SecretEncrypted) > 0,
			SecretMasked:   SecretMasked,
			MetadataJSON:   metadata,
			CreatedAt:      cred.CreatedAt,
			UpdatedAt:      cred.UpdatedAt,
		})
	}
	return masked, nil
}

// RevokeCredential marks a credential revoked only when it belongs to the
// engagement. Repeating revoke is idempotent and preserves revoked_at.
func (b *Broker) RevokeCredential(ctx context.Context, engagementID, credentialID string) error {
	if b == nil || b.Store == nil {
		return errors.New("cloud broker store is not configured")
	}
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateRequiredField("credential_id", credentialID, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if b.vaultMode() {
		cred, err := b.Store.GetCredential(ctx, credentialID)
		if err != nil || cred == nil || cred.EngagementID != engagementID || cred.Kind != domain.CredentialCloud {
			return fmt.Errorf("%w: %w: cloud credential not found in engagement", ErrCredentialUnavailable, store.ErrNotFound)
		}
		return b.Revoke(ctx, credentialID, engagementID)
	}
	cred, err := b.Store.GetCloudCredential(ctx, credentialID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: cloud credential not found in engagement", ErrCredentialUnavailable, store.ErrNotFound)
		}
		return err
	}
	if cred.EngagementID != engagementID {
		return fmt.Errorf("%w: %w: cloud credential not found in engagement", ErrCredentialUnavailable, store.ErrNotFound)
	}
	if cred.Status == domain.CloudCredentialStatusRevoked {
		return nil
	}
	if err := b.Store.UpdateCloudCredentialStatus(ctx, credentialID, domain.CloudCredentialStatusRevoked, b.now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: cloud credential not found in engagement", ErrCredentialUnavailable, store.ErrNotFound)
		}
		return err
	}
	return nil
}

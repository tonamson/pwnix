package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/domain"
)

var (
	labServiceNamePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	labActionPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	labAvailabilityPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,255}$`)
)

type scanner interface {
	Scan(dest ...any) error
}

func normalizeJSONBytes(raw []byte, fallback string) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []byte(fallback)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return out
}

func parseOptionalTime(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	return parseTime(v)
}

// --- Cloud accounts ---

const cloudAccountCols = `id, engagement_id, provider, account_id, display_name, regions_json, labels_json, enabled, created_at, updated_at`

func validateCloudRegions(regions []string) error {
	if len(regions) > 64 {
		return fmt.Errorf("cloud account regions exceeds 64 entries")
	}
	for _, region := range regions {
		if region == "" || len(region) > 64 || strings.TrimSpace(region) != region {
			return fmt.Errorf("cloud account region is invalid")
		}
		for _, r := range region {
			if r < 0x21 || r > 0x7e {
				return fmt.Errorf("cloud account region contains invalid characters")
			}
		}
	}
	return nil
}

func (s *Store) CreateCloudAccount(ctx context.Context, a domain.CloudAccount) error {
	if migrated, err := s.IsCloudLegacyMigrated(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyCloudStoreRetired
	}
	return s.createCloudAccount(ctx, a)
}

// CreateVaultCloudAccount stores vault-backed M7 account metadata after the
// legacy credential migration marker is present. Legacy credential table
// writes remain retired; account metadata stays usable for M7 account routes.
func (s *Store) CreateVaultCloudAccount(ctx context.Context, a domain.CloudAccount) error {
	return s.createCloudAccount(ctx, a)
}

func (s *Store) createCloudAccount(ctx context.Context, a domain.CloudAccount) error {
	if a.ID == "" || a.EngagementID == "" || strings.TrimSpace(a.AccountID) == "" {
		return fmt.Errorf("cloud account id, engagement_id, and account_id are required")
	}
	if !a.Provider.Valid() {
		return fmt.Errorf("unknown cloud provider %q", a.Provider)
	}
	if err := validateCloudRegions(a.Regions); err != nil {
		return err
	}
	regions := a.Regions
	if regions == nil {
		regions = []string{}
	}
	regionsJSON, err := json.Marshal(regions)
	if err != nil {
		return err
	}
	labels := a.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	labelsJSON, err := json.Marshal(labels)
	if err != nil {
		return err
	}
	if err := domain.ValidateMetadataJSON(labelsJSON); err != nil {
		return fmt.Errorf("cloud account labels: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO cloud_accounts (`+cloudAccountCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.EngagementID, string(a.Provider), a.AccountID, a.DisplayName,
		string(regionsJSON), string(labelsJSON), boolInt(a.Enabled),
		formatTime(a.CreatedAt), formatTime(a.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCloudAccount(sc scanner) (domain.CloudAccount, error) {
	var a domain.CloudAccount
	var provider, regionsJSON, labelsJSON, createdAt, updatedAt string
	var enabled int
	if err := sc.Scan(&a.ID, &a.EngagementID, &provider, &a.AccountID, &a.DisplayName,
		&regionsJSON, &labelsJSON, &enabled, &createdAt, &updatedAt); err != nil {
		return a, err
	}
	a.Provider = domain.CloudProvider(provider)
	if !a.Provider.Valid() {
		return domain.CloudAccount{}, fmt.Errorf("stored cloud account has invalid provider")
	}
	if err := json.Unmarshal([]byte(regionsJSON), &a.Regions); err != nil {
		return domain.CloudAccount{}, fmt.Errorf("stored cloud account regions_json is invalid: %w", err)
	}
	if err := validateCloudRegions(a.Regions); err != nil {
		return domain.CloudAccount{}, err
	}
	if err := domain.ValidateMetadataJSON([]byte(labelsJSON)); err != nil {
		return domain.CloudAccount{}, fmt.Errorf("stored cloud account labels_json is invalid: %w", err)
	}
	if err := json.Unmarshal([]byte(labelsJSON), &a.Labels); err != nil {
		return domain.CloudAccount{}, fmt.Errorf("stored cloud account labels_json is invalid: %w", err)
	}
	a.Enabled = enabled != 0
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

func (s *Store) GetCloudAccount(ctx context.Context, id string) (*domain.CloudAccount, error) {
	a, err := scanCloudAccount(s.db.QueryRowContext(ctx, `SELECT `+cloudAccountCols+` FROM cloud_accounts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListCloudAccountsByEngagement(ctx context.Context, engagementID string) ([]domain.CloudAccount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cloudAccountCols+` FROM cloud_accounts WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CloudAccount{}
	for rows.Next() {
		a, err := scanCloudAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) DeleteCloudAccount(ctx context.Context, id string) error {
	if migrated, err := s.IsCloudLegacyMigrated(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyCloudStoreRetired
	}
	return s.deleteCloudAccount(ctx, id)
}

// DeleteVaultCloudAccount removes vault-backed account metadata after legacy
// credential migration while preserving legacy credential retirement guards.
func (s *Store) DeleteVaultCloudAccount(ctx context.Context, id string) error {
	return s.deleteCloudAccount(ctx, id)
}

func (s *Store) deleteCloudAccount(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cloud_accounts WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Cloud credentials ---

const cloudCredentialCols = `id, engagement_id, cloud_account_id, provider, label, credential_type, secret_encrypted, metadata_json, status, created_at, updated_at, revoked_at`

func (s *Store) CreateCloudCredential(ctx context.Context, c domain.CloudCredential) error {
	if migrated, err := s.IsCloudLegacyMigrated(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyCloudStoreRetired
	}
	if c.ID == "" || c.EngagementID == "" || c.CloudAccountID == "" {
		return fmt.Errorf("cloud credential id, engagement_id, and cloud_account_id are required")
	}
	if !c.Provider.Valid() {
		return fmt.Errorf("unknown cloud provider %q", c.Provider)
	}
	if strings.TrimSpace(c.CredentialType) == "" {
		return fmt.Errorf("cloud credential credential_type is required")
	}
	if len(c.SecretEncrypted) == 0 {
		return fmt.Errorf("cloud credential secret_encrypted is required")
	}
	if c.Status == "" {
		c.Status = domain.CloudCredentialStatusActive
	}
	if !c.Status.Valid() {
		return fmt.Errorf("unknown cloud credential status %q", c.Status)
	}
	c.MetadataJSON = normalizeJSONBytes(c.MetadataJSON, "{}")
	if err := domain.ValidateMetadataJSON(c.MetadataJSON); err != nil {
		return fmt.Errorf("cloud credential metadata_json: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var accountEngagement, accountProvider string
	var enabled int
	err = tx.QueryRowContext(ctx, `SELECT engagement_id, provider, enabled FROM cloud_accounts WHERE id=?`, c.CloudAccountID).
		Scan(&accountEngagement, &accountProvider, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: cloud account not found", ErrCloudProviderMismatch)
	}
	if err != nil {
		return err
	}
	if accountEngagement != c.EngagementID || domain.CloudProvider(accountProvider) != c.Provider {
		return fmt.Errorf("%w: credential does not match cloud account engagement/provider", ErrCloudProviderMismatch)
	}
	if enabled == 0 {
		return fmt.Errorf("%w: cloud account is disabled", ErrAccountDenied)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cloud_credentials (`+cloudCredentialCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.EngagementID, c.CloudAccountID, string(c.Provider), c.Label, c.CredentialType,
		c.SecretEncrypted, string(c.MetadataJSON), string(c.Status),
		formatTime(c.CreatedAt), formatTime(c.UpdatedAt), formatOptionalTime(c.RevokedAt))
	if err != nil {
		return mapConstraintErr(err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func scanCloudCredential(sc scanner) (domain.CloudCredential, error) {
	var c domain.CloudCredential
	var provider, credentialType, metadataJSON, status, createdAt, updatedAt, revokedAt string
	if err := sc.Scan(&c.ID, &c.EngagementID, &c.CloudAccountID, &provider, &c.Label,
		&credentialType, &c.SecretEncrypted, &metadataJSON, &status,
		&createdAt, &updatedAt, &revokedAt); err != nil {
		return c, err
	}
	c.Provider = domain.CloudProvider(provider)
	if !c.Provider.Valid() {
		return domain.CloudCredential{}, fmt.Errorf("stored cloud credential has invalid provider")
	}
	c.CredentialType = credentialType
	c.Status = domain.CloudCredentialStatus(status)
	if !c.Status.Valid() {
		return domain.CloudCredential{}, fmt.Errorf("stored cloud credential has invalid status")
	}
	if err := domain.ValidateMetadataJSON([]byte(metadataJSON)); err != nil {
		return domain.CloudCredential{}, fmt.Errorf("stored cloud credential metadata_json is invalid: %w", err)
	}
	c.MetadataJSON = []byte(metadataJSON)
	if c.SecretEncrypted != nil {
		c.SecretEncrypted = append([]byte(nil), c.SecretEncrypted...)
	}
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	c.RevokedAt = parseOptionalTime(revokedAt)
	return c, nil
}

func (s *Store) GetCloudCredential(ctx context.Context, id string) (*domain.CloudCredential, error) {
	c, err := scanCloudCredential(s.db.QueryRowContext(ctx, `SELECT `+cloudCredentialCols+` FROM cloud_credentials WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListCloudCredentialsByEngagement(ctx context.Context, engagementID string) ([]domain.CloudCredential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cloudCredentialCols+` FROM cloud_credentials WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CloudCredential{}
	for rows.Next() {
		c, err := scanCloudCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCloudCredentialStatus(ctx context.Context, id string, status domain.CloudCredentialStatus, now time.Time) error {
	if migrated, err := s.IsCloudLegacyMigrated(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyCloudStoreRetired
	}
	if !status.Valid() {
		return fmt.Errorf("unknown cloud credential status %q", status)
	}
	revokedAt := ""
	if status == domain.CloudCredentialStatusRevoked {
		revokedAt = formatTime(now)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cloud_credentials SET status=?, updated_at=?, revoked_at=? WHERE id=?`,
		string(status), formatTime(now), revokedAt, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RevokeCloudCredential(ctx context.Context, id string, now time.Time) error {
	return s.UpdateCloudCredentialStatus(ctx, id, domain.CloudCredentialStatusRevoked, now)
}

// --- Cloud credential uses ---

const cloudCredentialUseCols = `id, credential_id, engagement_id, cloud_account_id, run_id, tool_invocation_id, purpose, used_at`

func (s *Store) CreateCloudCredentialUse(ctx context.Context, u domain.CloudCredentialUse) error {
	if migrated, err := s.IsCloudLegacyMigrated(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyCloudStoreRetired
	}
	if u.ID == "" || u.CredentialID == "" || u.EngagementID == "" || u.CloudAccountID == "" {
		return fmt.Errorf("cloud credential use id, credential_id, engagement_id, and cloud_account_id are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var credEngagement, credAccount string
	err = tx.QueryRowContext(ctx, `SELECT engagement_id, cloud_account_id FROM cloud_credentials WHERE id=?`, u.CredentialID).
		Scan(&credEngagement, &credAccount)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if credEngagement != u.EngagementID || credAccount != u.CloudAccountID {
		return fmt.Errorf("%w: credential use ownership mismatch", ErrCloudProviderMismatch)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cloud_credential_uses (`+cloudCredentialUseCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		u.ID, u.CredentialID, u.EngagementID, u.CloudAccountID,
		u.RunID, u.ToolInvocationID, u.Purpose, formatTime(u.UsedAt))
	if err != nil {
		return mapConstraintErr(err)
	}
	return tx.Commit()
}

func (s *Store) ListCloudCredentialUses(ctx context.Context, credentialID string) ([]domain.CloudCredentialUse, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cloudCredentialUseCols+` FROM cloud_credential_uses WHERE credential_id=? ORDER BY used_at, id`, credentialID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CloudCredentialUse{}
	for rows.Next() {
		var u domain.CloudCredentialUse
		var usedAt string
		if err := rows.Scan(&u.ID, &u.CredentialID, &u.EngagementID, &u.CloudAccountID,
			&u.RunID, &u.ToolInvocationID, &u.Purpose, &usedAt); err != nil {
			return nil, err
		}
		u.UsedAt = parseTime(usedAt)
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- Cloud settings ---

func (s *Store) GetCloudSettings(ctx context.Context) (*domain.CloudSettings, error) {
	var settings domain.CloudSettings
	var allowlist, rateJSON, updatedAt string
	var labCloudEnabled, insecure int
	err := s.db.QueryRowContext(ctx, `
		SELECT endpoint_allowlist_json, lab_cloud_enabled, allow_insecure_lab_endpoints,
		       credential_ttl_seconds, cloud_rate_limit_json, updated_at
		FROM cloud_settings WHERE id=1`).
		Scan(&allowlist, &labCloudEnabled, &insecure, &settings.CredentialTTLSeconds, &rateJSON, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		def := domain.DefaultCloudSettings()
		return &def, nil
	}
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateEndpointAllowlistJSON([]byte(allowlist)); err != nil {
		return nil, fmt.Errorf("stored cloud endpoint_allowlist_json is invalid: %w", err)
	}
	settings.EndpointAllowlistJSON = json.RawMessage(allowlist)
	rate, err := domain.CloudRatePolicyFromJSON([]byte(rateJSON))
	if err != nil {
		return nil, fmt.Errorf("stored cloud_rate_limit_json is invalid: %w", err)
	}
	settings.RateLimit = rate
	if err := domain.ValidateCredentialTTLSeconds(settings.CredentialTTLSeconds); err != nil {
		return nil, err
	}
	settings.LabCloudEnabled = labCloudEnabled != 0
	settings.AllowInsecureLabEndpoints = insecure != 0
	settings.UpdatedAt = parseTime(updatedAt)
	return &settings, nil
}

func (s *Store) UpsertCloudSettings(ctx context.Context, settings domain.CloudSettings) error {
	allowlist := normalizeJSONBytes(settings.EndpointAllowlistJSON, "{}")
	if err := domain.ValidateEndpointAllowlistJSON(allowlist); err != nil {
		return err
	}
	if err := domain.ValidateCredentialTTLSeconds(settings.CredentialTTLSeconds); err != nil {
		return err
	}
	rate := settings.RateLimit
	if rate.IsZero() {
		rate = domain.DefaultCloudRatePolicy()
	}
	if err := rate.Validate(); err != nil {
		return fmt.Errorf("cloud_rate_limit_json: %w", err)
	}
	rateJSON, err := json.Marshal(rate)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO cloud_settings (id, endpoint_allowlist_json, lab_cloud_enabled, allow_insecure_lab_endpoints, credential_ttl_seconds, cloud_rate_limit_json, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
		  endpoint_allowlist_json=excluded.endpoint_allowlist_json,
		  lab_cloud_enabled=excluded.lab_cloud_enabled,
		  allow_insecure_lab_endpoints=excluded.allow_insecure_lab_endpoints,
		  credential_ttl_seconds=excluded.credential_ttl_seconds,
		  cloud_rate_limit_json=excluded.cloud_rate_limit_json,
		  updated_at=excluded.updated_at`,
		string(allowlist), boolInt(settings.LabCloudEnabled), boolInt(settings.AllowInsecureLabEndpoints),
		settings.CredentialTTLSeconds, string(rateJSON), formatTime(settings.UpdatedAt))
	return err
}

// CloudCredentialTTL returns the configured credential lease TTL.
func (s *Store) CloudCredentialTTL(ctx context.Context) (time.Duration, error) {
	settings, err := s.GetCloudSettings(ctx)
	if err != nil {
		return 0, err
	}
	if err := domain.ValidateCredentialTTLSeconds(settings.CredentialTTLSeconds); err != nil {
		return 0, err
	}
	return time.Duration(settings.CredentialTTLSeconds) * time.Second, nil
}

// --- Lab settings ---

func validateEnabledServices(services []string) error {
	if len(services) > 64 {
		return fmt.Errorf("lab enabled_services exceeds 64 entries")
	}
	seen := map[string]bool{}
	for _, service := range services {
		if !labServiceNamePattern.MatchString(service) || strings.Contains(service, "..") {
			return fmt.Errorf("lab enabled_services contains invalid service name")
		}
		if seen[service] {
			return fmt.Errorf("lab enabled_services contains duplicate service %q", service)
		}
		seen[service] = true
	}
	return nil
}

func (s *Store) GetLabSettings(ctx context.Context) (*domain.LabSettings, error) {
	var settings domain.LabSettings
	var profilesJSON, servicesJSON, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT allowed_lab_profiles_json, enabled_services_json, updated_at FROM lab_settings WHERE id=1`).
		Scan(&profilesJSON, &servicesJSON, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return &domain.LabSettings{AllowedLabProfiles: []string{}, EnabledServices: []string{}}, nil
	}
	if err != nil {
		return nil, err
	}
	profiles, err := domain.LabProfilesFromJSON([]byte(profilesJSON))
	if err != nil {
		return nil, fmt.Errorf("stored allowed_lab_profiles_json is invalid: %w", err)
	}
	services, err := decodeStringArrayJSON([]byte(servicesJSON), "lab enabled_services_json", 64)
	if err != nil {
		return nil, err
	}
	if err := validateEnabledServices(services); err != nil {
		return nil, err
	}
	settings.AllowedLabProfiles = profiles
	settings.EnabledServices = services
	settings.UpdatedAt = parseTime(updatedAt)
	return &settings, nil
}

func decodeStringArrayJSON(raw []byte, field string, maxItems int) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 64*1024 {
		return nil, fmt.Errorf("%s is empty or too large", field)
	}
	var arr []string
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&arr); err != nil {
		return nil, fmt.Errorf("%s is invalid: %w", field, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = fmt.Errorf("unexpected trailing content")
		}
		return nil, fmt.Errorf("%s is invalid: %w", field, err)
	}
	if arr == nil {
		return nil, fmt.Errorf("%s must be a JSON array", field)
	}
	if len(arr) > maxItems {
		return nil, fmt.Errorf("%s exceeds %d entries", field, maxItems)
	}
	return arr, nil
}

func (s *Store) UpsertLabSettings(ctx context.Context, settings domain.LabSettings) error {
	if err := domain.ValidateLabProfiles(settings.AllowedLabProfiles); err != nil {
		return err
	}
	if err := validateEnabledServices(settings.EnabledServices); err != nil {
		return err
	}
	profiles := settings.AllowedLabProfiles
	if profiles == nil {
		profiles = []string{}
	}
	services := settings.EnabledServices
	if services == nil {
		services = []string{}
	}
	profilesJSON, err := json.Marshal(profiles)
	if err != nil {
		return err
	}
	servicesJSON, err := json.Marshal(services)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO lab_settings (id, allowed_lab_profiles_json, enabled_services_json, updated_at)
		VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
		  allowed_lab_profiles_json=excluded.allowed_lab_profiles_json,
		  enabled_services_json=excluded.enabled_services_json,
		  updated_at=excluded.updated_at`,
		string(profilesJSON), string(servicesJSON), formatTime(settings.UpdatedAt))
	return err
}

// --- Lab services ---

const labServiceCols = `id, engagement_id, run_id, node_id, service_name, image_ref, status, health, cleanup_state, last_error, lab_profile, network_name, container_id, approval_id, limits_json, cleanup_spec_json, metadata_json, expires_at, created_at, updated_at, stopped_at`

func validateLabService(s domain.LabService) (domain.LabService, error) {
	if s.ID == "" || s.EngagementID == "" {
		return domain.LabService{}, fmt.Errorf("lab service id and engagement_id are required")
	}
	if !labServiceNamePattern.MatchString(s.ServiceName) || strings.Contains(s.ServiceName, "..") {
		return domain.LabService{}, fmt.Errorf("lab service service_name is invalid")
	}
	if strings.TrimSpace(s.ImageRef) == "" || len(s.ImageRef) > 512 || hasWhitespaceOrControl(s.ImageRef) {
		return domain.LabService{}, fmt.Errorf("lab service image_ref is invalid")
	}
	if !s.Status.Valid() {
		return domain.LabService{}, fmt.Errorf("unknown lab service status %q", s.Status)
	}
	if s.Health == "" {
		s.Health = domain.LabServiceHealthUnknown
	}
	if !s.Health.Valid() {
		return domain.LabService{}, fmt.Errorf("unknown lab service health %q", s.Health)
	}
	if s.CleanupState == "" {
		s.CleanupState = domain.LabServiceCleanupStateNone
	}
	if !s.CleanupState.Valid() {
		return domain.LabService{}, fmt.Errorf("unknown lab service cleanup_state %q", s.CleanupState)
	}
	if s.LabProfile != "" && !s.LabProfile.Valid() {
		return domain.LabService{}, fmt.Errorf("unknown lab profile %q", s.LabProfile)
	}
	s.LimitsJSON = normalizeJSONBytes(s.LimitsJSON, "{}")
	if err := domain.ValidateLimitsJSON(s.LimitsJSON); err != nil {
		return domain.LabService{}, err
	}
	s.CleanupSpecJSON = normalizeJSONBytes(s.CleanupSpecJSON, "{}")
	if err := domain.ValidateCleanupSpecJSON(s.CleanupSpecJSON); err != nil {
		return domain.LabService{}, err
	}
	s.MetadataJSON = normalizeJSONBytes(s.MetadataJSON, "{}")
	if err := domain.ValidateMetadataJSON(s.MetadataJSON); err != nil {
		return domain.LabService{}, err
	}
	if len(s.LastError) > 16*1024 {
		return domain.LabService{}, fmt.Errorf("lab service last_error is too large")
	}
	return s, nil
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func containsControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func (s *Store) CreateLabService(ctx context.Context, svc domain.LabService) error {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyLabServiceRetired
	}
	normalized, err := validateLabService(svc)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO lab_services (`+labServiceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		normalized.ID, normalized.EngagementID, normalized.RunID, normalized.NodeID,
		normalized.ServiceName, normalized.ImageRef, string(normalized.Status),
		string(normalized.Health), string(normalized.CleanupState), normalized.LastError,
		string(normalized.LabProfile), normalized.NetworkName, normalized.ContainerID,
		normalized.ApprovalID, string(normalized.LimitsJSON), string(normalized.CleanupSpecJSON),
		string(normalized.MetadataJSON), formatOptionalTime(normalized.ExpiresAt),
		formatTime(normalized.CreatedAt), formatTime(normalized.UpdatedAt),
		formatOptionalTime(normalized.StoppedAt))
	return mapConstraintErr(err)
}

// GetLabServiceByApproval returns the lab service bound to a non-empty approval
// ID, or ErrNotFound when no service has claimed it.
func (s *Store) GetLabServiceByApproval(ctx context.Context, approvalID string) (*domain.LabService, error) {
	if strings.TrimSpace(approvalID) == "" {
		return nil, ErrNotFound
	}
	svc, err := scanLabService(s.db.QueryRowContext(ctx,
		`SELECT `+labServiceCols+` FROM lab_services WHERE approval_id=? ORDER BY created_at, id LIMIT 1`, approvalID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &svc, nil
}

// CreateLabServiceOnce atomically inserts svc unless a lab service row already
// exists for the same non-empty approval ID. It returns the persisted existing
// row and created=false when the approval was already bound, so a replayed or
// concurrently claimed start job can never create a duplicate service.
func (s *Store) CreateLabServiceOnce(ctx context.Context, svc domain.LabService) (*domain.LabService, bool, error) {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return nil, false, err
	} else if migrated {
		return nil, false, ErrLegacyLabServiceRetired
	}
	normalized, err := validateLabService(svc)
	if err != nil {
		return nil, false, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO lab_services (`+labServiceCols+`)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
		WHERE NOT EXISTS (SELECT 1 FROM lab_services WHERE approval_id=? AND approval_id != '')`,
		normalized.ID, normalized.EngagementID, normalized.RunID, normalized.NodeID,
		normalized.ServiceName, normalized.ImageRef, string(normalized.Status),
		string(normalized.Health), string(normalized.CleanupState), normalized.LastError,
		string(normalized.LabProfile), normalized.NetworkName, normalized.ContainerID,
		normalized.ApprovalID, string(normalized.LimitsJSON), string(normalized.CleanupSpecJSON),
		string(normalized.MetadataJSON), formatOptionalTime(normalized.ExpiresAt),
		formatTime(normalized.CreatedAt), formatTime(normalized.UpdatedAt),
		formatOptionalTime(normalized.StoppedAt), normalized.ApprovalID)
	if err != nil {
		return nil, false, mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		out := normalized
		return &out, true, nil
	}
	existing, err := s.GetLabServiceByApproval(ctx, normalized.ApprovalID)
	if err != nil {
		return nil, false, err
	}
	return existing, false, nil
}

func scanLabService(sc scanner) (domain.LabService, error) {
	var svc domain.LabService
	var status, health, cleanupState, labProfile, limitsJSON, cleanupSpecJSON, metadataJSON string
	var expiresAt, createdAt, updatedAt, stoppedAt string
	if err := sc.Scan(&svc.ID, &svc.EngagementID, &svc.RunID, &svc.NodeID,
		&svc.ServiceName, &svc.ImageRef, &status, &health, &cleanupState, &svc.LastError,
		&labProfile, &svc.NetworkName, &svc.ContainerID, &svc.ApprovalID,
		&limitsJSON, &cleanupSpecJSON, &metadataJSON, &expiresAt, &createdAt, &updatedAt, &stoppedAt); err != nil {
		return svc, err
	}
	svc.Status = domain.LabServiceStatus(status)
	if !svc.Status.Valid() {
		return domain.LabService{}, fmt.Errorf("stored lab service has invalid status")
	}
	svc.Health = domain.LabServiceHealth(health)
	if !svc.Health.Valid() {
		return domain.LabService{}, fmt.Errorf("stored lab service has invalid health")
	}
	svc.CleanupState = domain.LabServiceCleanupState(cleanupState)
	if !svc.CleanupState.Valid() {
		return domain.LabService{}, fmt.Errorf("stored lab service has invalid cleanup_state")
	}
	svc.LabProfile = domain.LabProfile(labProfile)
	if svc.LabProfile != "" && !svc.LabProfile.Valid() {
		return domain.LabService{}, fmt.Errorf("stored lab service has invalid lab_profile")
	}
	if err := domain.ValidateLimitsJSON([]byte(limitsJSON)); err != nil {
		return domain.LabService{}, fmt.Errorf("stored lab service limits_json is invalid: %w", err)
	}
	if err := domain.ValidateCleanupSpecJSON([]byte(cleanupSpecJSON)); err != nil {
		return domain.LabService{}, fmt.Errorf("stored lab service cleanup_spec_json is invalid: %w", err)
	}
	if err := domain.ValidateMetadataJSON([]byte(metadataJSON)); err != nil {
		return domain.LabService{}, fmt.Errorf("stored lab service metadata_json is invalid: %w", err)
	}
	svc.LimitsJSON = []byte(limitsJSON)
	svc.CleanupSpecJSON = []byte(cleanupSpecJSON)
	svc.MetadataJSON = []byte(metadataJSON)
	svc.ExpiresAt = parseOptionalTime(expiresAt)
	svc.CreatedAt = parseTime(createdAt)
	svc.UpdatedAt = parseTime(updatedAt)
	svc.StoppedAt = parseOptionalTime(stoppedAt)
	return svc, nil
}

func (s *Store) GetLabService(ctx context.Context, id string) (*domain.LabService, error) {
	svc, err := scanLabService(s.db.QueryRowContext(ctx, `SELECT `+labServiceCols+` FROM lab_services WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &svc, nil
}

func (s *Store) queryLabServices(ctx context.Context, query string, args ...any) ([]domain.LabService, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LabService{}
	for rows.Next() {
		svc, err := scanLabService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	return out, rows.Err()
}

func (s *Store) ListLabServicesByEngagement(ctx context.Context, engagementID string) ([]domain.LabService, error) {
	return s.queryLabServices(ctx, `SELECT `+labServiceCols+` FROM lab_services WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
}

func (s *Store) ListLabServicesByRun(ctx context.Context, runID string) ([]domain.LabService, error) {
	return s.queryLabServices(ctx, `SELECT `+labServiceCols+` FROM lab_services WHERE run_id=? ORDER BY created_at, id`, runID)
}

func (s *Store) ListActiveLabServices(ctx context.Context) ([]domain.LabService, error) {
	return s.queryLabServices(ctx, `SELECT `+labServiceCols+` FROM lab_services WHERE status IN ('creating','running','stopping') ORDER BY created_at, id`)
}

func (s *Store) UpdateLabService(ctx context.Context, svc domain.LabService) error {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyLabServiceRetired
	}
	normalized, err := validateLabService(svc)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE lab_services SET
		run_id=?, node_id=?, service_name=?, image_ref=?, status=?, health=?, cleanup_state=?,
		last_error=?, lab_profile=?, network_name=?, container_id=?, approval_id=?,
		limits_json=?, cleanup_spec_json=?, metadata_json=?, expires_at=?, updated_at=?, stopped_at=?
		WHERE id=?`,
		normalized.RunID, normalized.NodeID, normalized.ServiceName, normalized.ImageRef,
		string(normalized.Status), string(normalized.Health), string(normalized.CleanupState),
		normalized.LastError, string(normalized.LabProfile), normalized.NetworkName,
		normalized.ContainerID, normalized.ApprovalID,
		string(normalized.LimitsJSON), string(normalized.CleanupSpecJSON), string(normalized.MetadataJSON),
		formatOptionalTime(normalized.ExpiresAt), formatTime(normalized.UpdatedAt),
		formatOptionalTime(normalized.StoppedAt), normalized.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateLabServiceRunningIfCreating atomically transitions a creating service
// with no cleanup requested to running/healthy with the given expiry. It
// returns ErrConflict when a concurrent stop or reconcile already changed the
// row, so a late starter can never overwrite a stop request.
func (s *Store) UpdateLabServiceRunningIfCreating(ctx context.Context, id string, now, expiresAt time.Time) error {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyLabServiceRetired
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE lab_services SET status='running', health='healthy', cleanup_state='none',
			last_error='', expires_at=?, updated_at=?
		WHERE id=? AND status='creating' AND cleanup_state='none'`,
		formatOptionalTime(expiresAt), formatTime(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var exists int
	err = s.db.QueryRowContext(ctx, `SELECT 1 FROM lab_services WHERE id=?`, id).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return ErrConflict
}

func (s *Store) UpdateLabServiceStatus(ctx context.Context, id string, status domain.LabServiceStatus, now time.Time) error {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyLabServiceRetired
	}
	if !status.Valid() {
		return fmt.Errorf("unknown lab service status %q", status)
	}
	var res sql.Result
	var err error
	if status == domain.LabServiceStatusStopped || status == domain.LabServiceStatusCleaned {
		nowStr := formatTime(now)
		res, err = s.db.ExecContext(ctx, `UPDATE lab_services SET status=?, updated_at=?, stopped_at=CASE WHEN stopped_at='' THEN ? ELSE stopped_at END WHERE id=?`,
			string(status), nowStr, nowStr, id)
	} else {
		res, err = s.db.ExecContext(ctx, `UPDATE lab_services SET status=?, updated_at=? WHERE id=?`,
			string(status), formatTime(now), id)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RequestLabServiceStop atomically transitions creating/running services to
// stopping with cleanup requested.
func (s *Store) RequestLabServiceStop(ctx context.Context, id string, now time.Time) error {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyLabServiceRetired
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE lab_services SET status='stopping', cleanup_state='requested', updated_at=?
		WHERE id=? AND status IN ('creating','running')`, formatTime(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var exists int
	err = s.db.QueryRowContext(ctx, `SELECT 1 FROM lab_services WHERE id=?`, id).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return ErrConflict
}

// RollbackLabServiceStop restores a creating/running row after a stop request
// could not enqueue its stop job. It is a guarded compare-and-swap on the exact
// transition (status=stopping, cleanup_state=requested, updated_at=requestedAt)
// so a concurrent reconcile/stop that already advanced the row is never
// overwritten. It returns false when the row no longer matches.
func (s *Store) RollbackLabServiceStop(ctx context.Context, id string, status domain.LabServiceStatus, cleanupState domain.LabServiceCleanupState, requestedAt, now time.Time) (bool, error) {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return false, err
	} else if migrated {
		return false, ErrLegacyLabServiceRetired
	}
	if status != domain.LabServiceStatusCreating && status != domain.LabServiceStatusRunning {
		return false, fmt.Errorf("lab service rollback status must be creating or running, got %q", status)
	}
	if !cleanupState.Valid() {
		return false, fmt.Errorf("unknown lab service cleanup state %q", cleanupState)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE lab_services SET status=?, cleanup_state=?, updated_at=?
		WHERE id=? AND status='stopping' AND cleanup_state='requested' AND updated_at=?`,
		string(status), string(cleanupState), formatTime(now), id, formatTime(requestedAt))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// --- Lab service actions ---

const labServiceActionCols = `id, service_id, engagement_id, run_id, node_id, action, input_json, status, approval_id, output_artifact_id, error, created_at, ended_at`

func validateLabServiceActionFields(a domain.LabServiceAction) error {
	if a.ID == "" || a.ServiceID == "" || a.EngagementID == "" {
		return fmt.Errorf("lab service action id, service_id, and engagement_id are required")
	}
	if !labActionPattern.MatchString(a.Action) || strings.Contains(a.Action, "..") {
		return fmt.Errorf("lab service action action is invalid")
	}
	if !a.Status.Valid() {
		return fmt.Errorf("unknown lab service action status %q", a.Status)
	}
	if len(a.Error) > 16*1024 {
		return fmt.Errorf("lab service action error is too large")
	}
	return nil
}

func (s *Store) CreateLabServiceAction(ctx context.Context, action domain.LabServiceAction, inputSchema []byte) error {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyLabServiceRetired
	}
	if err := validateLabServiceActionFields(action); err != nil {
		return err
	}
	action.InputJSON = normalizeJSONBytes(action.InputJSON, "{}")
	if err := domain.ValidateActionInputJSON(inputSchema, action.InputJSON); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var serviceEngagement string
	err = tx.QueryRowContext(ctx, `SELECT engagement_id FROM lab_services WHERE id=?`, action.ServiceID).Scan(&serviceEngagement)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if serviceEngagement != action.EngagementID {
		return ErrNotFound
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO lab_service_actions (`+labServiceActionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		action.ID, action.ServiceID, action.EngagementID, action.RunID, action.NodeID,
		action.Action, string(action.InputJSON), string(action.Status), action.ApprovalID,
		action.OutputArtifactID, action.Error, formatTime(action.CreatedAt),
		formatOptionalTime(action.EndedAt))
	if err != nil {
		return mapConstraintErr(err)
	}
	return tx.Commit()
}

func scanLabServiceAction(sc scanner) (domain.LabServiceAction, error) {
	var a domain.LabServiceAction
	var inputJSON, status, createdAt, endedAt string
	if err := sc.Scan(&a.ID, &a.ServiceID, &a.EngagementID, &a.RunID, &a.NodeID,
		&a.Action, &inputJSON, &status, &a.ApprovalID, &a.OutputArtifactID,
		&a.Error, &createdAt, &endedAt); err != nil {
		return a, err
	}
	a.InputJSON = []byte(inputJSON)
	if err := domain.ValidateActionInputJSONSyntax(a.InputJSON); err != nil {
		return domain.LabServiceAction{}, fmt.Errorf("stored lab service action input_json is invalid: %w", err)
	}
	a.Status = domain.LabServiceActionStatus(status)
	if !a.Status.Valid() {
		return domain.LabServiceAction{}, fmt.Errorf("stored lab service action has invalid status")
	}
	if !labActionPattern.MatchString(a.Action) || strings.Contains(a.Action, "..") {
		return domain.LabServiceAction{}, fmt.Errorf("stored lab service action has invalid action")
	}
	a.CreatedAt = parseTime(createdAt)
	a.EndedAt = parseOptionalTime(endedAt)
	return a, nil
}

func (s *Store) UpdateLabServiceAction(ctx context.Context, action domain.LabServiceAction) error {
	if migrated, err := s.HasLabServiceMigrations(ctx); err != nil {
		return err
	} else if migrated {
		return ErrLegacyLabServiceRetired
	}
	if err := validateLabServiceActionFields(action); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE lab_service_actions SET status=?, approval_id=?, output_artifact_id=?, error=?, ended_at=?
		WHERE id=? AND service_id=? AND engagement_id=?`,
		string(action.Status), action.ApprovalID, action.OutputArtifactID, action.Error,
		formatOptionalTime(action.EndedAt), action.ID, action.ServiceID, action.EngagementID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListLabServiceActions(ctx context.Context, serviceID string) ([]domain.LabServiceAction, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+labServiceActionCols+` FROM lab_service_actions WHERE service_id=? ORDER BY created_at, id`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LabServiceAction{}
	for rows.Next() {
		a, err := scanLabServiceAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// --- Lab availability ---

const labAvailabilityCols = `id, kind, name, available, reason, updated_at`

func validateLabAvailability(a domain.LabAvailability) error {
	if a.ID == "" {
		return fmt.Errorf("lab availability id is required")
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("unknown lab availability kind %q", a.Kind)
	}
	if !labAvailabilityPattern.MatchString(a.Name) || strings.Contains(a.Name, "..") {
		return fmt.Errorf("lab availability name is invalid")
	}
	if len(a.Reason) > 1024 || containsControlRune(a.Reason) {
		return fmt.Errorf("lab availability reason is invalid")
	}
	return nil
}

func (s *Store) UpsertLabAvailability(ctx context.Context, a domain.LabAvailability) error {
	if err := validateLabAvailability(a); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO lab_availability (`+labAvailabilityCols+`) VALUES (?,?,?,?,?,?)
		ON CONFLICT(kind, name) DO UPDATE SET
		  available=excluded.available,
		  reason=excluded.reason,
		  updated_at=excluded.updated_at`,
		a.ID, string(a.Kind), a.Name, boolInt(a.Available), a.Reason, formatTime(a.UpdatedAt))
	return mapConstraintErr(err)
}

func scanLabAvailability(sc scanner) (domain.LabAvailability, error) {
	var a domain.LabAvailability
	var kind, updatedAt string
	var available int
	if err := sc.Scan(&a.ID, &kind, &a.Name, &available, &a.Reason, &updatedAt); err != nil {
		return a, err
	}
	a.Kind = domain.LabAvailabilityKind(kind)
	if !a.Kind.Valid() {
		return domain.LabAvailability{}, fmt.Errorf("stored lab availability has invalid kind")
	}
	if !labAvailabilityPattern.MatchString(a.Name) || strings.Contains(a.Name, "..") {
		return domain.LabAvailability{}, fmt.Errorf("stored lab availability has invalid name")
	}
	a.Available = available != 0
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

func (s *Store) GetLabAvailability(ctx context.Context, kind domain.LabAvailabilityKind, name string) (*domain.LabAvailability, error) {
	a, err := scanLabAvailability(s.db.QueryRowContext(ctx, `SELECT `+labAvailabilityCols+` FROM lab_availability WHERE kind=? AND name=?`, string(kind), name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListLabAvailability(ctx context.Context) ([]domain.LabAvailability, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+labAvailabilityCols+` FROM lab_availability ORDER BY kind, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LabAvailability{}
	for rows.Next() {
		a, err := scanLabAvailability(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// --- Cloud resources ---

const cloudResourceCols = `id, engagement_id, run_id, provider, account, region, resource_id, arn, kind, name, tags_json, status, cleanup_action_id, first_seen, last_seen, created_at, updated_at`

func normalizeCloudResource(r domain.CloudResource) domain.CloudResource {
	if r.TagsJSON == "" {
		r.TagsJSON = "{}"
	}
	if r.Status == "" {
		r.Status = domain.CloudResourceStatusDiscovered
	}
	now := time.Now().UTC()
	if r.FirstSeen.IsZero() {
		r.FirstSeen = now
	}
	if r.LastSeen.IsZero() {
		r.LastSeen = r.FirstSeen
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = r.CreatedAt
	}
	return r
}

func (s *Store) UpsertCloudResource(ctx context.Context, r domain.CloudResource) (*domain.CloudResource, error) {
	r = normalizeCloudResource(r)
	if err := r.Validate(); err != nil {
		return nil, err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cloud_resources (`+cloudResourceCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id, provider, account, resource_id) DO UPDATE SET
		  run_id=excluded.run_id, region=excluded.region, arn=excluded.arn,
		  kind=excluded.kind, name=excluded.name, tags_json=excluded.tags_json,
		  status=excluded.status, cleanup_action_id=excluded.cleanup_action_id,
		  last_seen=excluded.last_seen, updated_at=excluded.updated_at`,
		r.ID, r.EngagementID, r.RunID, r.Provider, r.Account, r.Region, r.ResourceID,
		r.ARN, r.Kind, r.Name, r.TagsJSON, r.Status, r.CleanupActionID,
		formatTime(r.FirstSeen), formatTime(r.LastSeen), formatTime(r.CreatedAt), formatTime(r.UpdatedAt))
	if err != nil {
		return nil, mapConstraintErr(err)
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+cloudResourceCols+` FROM cloud_resources WHERE engagement_id=? AND provider=? AND account=? AND resource_id=?`,
		r.EngagementID, r.Provider, r.Account, r.ResourceID)
	out, err := scanCloudResource(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func scanCloudResource(sc scanner) (domain.CloudResource, error) {
	var r domain.CloudResource
	var firstSeen, lastSeen, createdAt, updatedAt string
	if err := sc.Scan(&r.ID, &r.EngagementID, &r.RunID, &r.Provider, &r.Account, &r.Region,
		&r.ResourceID, &r.ARN, &r.Kind, &r.Name, &r.TagsJSON, &r.Status, &r.CleanupActionID,
		&firstSeen, &lastSeen, &createdAt, &updatedAt); err != nil {
		return r, err
	}
	r.FirstSeen = parseTime(firstSeen)
	r.LastSeen = parseTime(lastSeen)
	r.CreatedAt = parseTime(createdAt)
	r.UpdatedAt = parseTime(updatedAt)
	return r, nil
}

func (s *Store) GetCloudResource(ctx context.Context, id string) (*domain.CloudResource, error) {
	r, err := scanCloudResource(s.db.QueryRowContext(ctx, `SELECT `+cloudResourceCols+` FROM cloud_resources WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) listCloudResources(ctx context.Context, where, arg string) ([]domain.CloudResource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cloudResourceCols+` FROM cloud_resources WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CloudResource{}
	for rows.Next() {
		r, err := scanCloudResource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListCloudResourcesByEngagement(ctx context.Context, engagementID string) ([]domain.CloudResource, error) {
	return s.listCloudResources(ctx, "engagement_id=?", engagementID)
}

func (s *Store) ListCloudResourcesByRun(ctx context.Context, runID string) ([]domain.CloudResource, error) {
	return s.listCloudResources(ctx, "run_id=?", runID)
}

func (s *Store) UpdateCloudResourceStatus(ctx context.Context, id, status string) error {
	switch status {
	case domain.CloudResourceStatusDiscovered, domain.CloudResourceStatusCreated,
		domain.CloudResourceStatusDeleted, domain.CloudResourceStatusOrphaned:
	default:
		return fmt.Errorf("unknown cloud resource status %q", status)
	}
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE cloud_resources SET status=?, updated_at=? WHERE id=?`, status, formatTime(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) LinkCloudResourceCleanup(ctx context.Context, id, cleanupActionID string) error {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE cloud_resources SET cleanup_action_id=?, updated_at=? WHERE id=?`, cleanupActionID, formatTime(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListResourcesByTag(ctx context.Context, engagementID, provider, account, tagKey, tagValue string) ([]domain.CloudResource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cloudResourceCols+` FROM cloud_resources WHERE engagement_id=? AND provider=? AND account=? ORDER BY created_at, id`,
		engagementID, provider, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CloudResource{}
	for rows.Next() {
		r, err := scanCloudResource(rows)
		if err != nil {
			return nil, err
		}
		if cloudTagsMatch(r.TagsJSON, tagKey, tagValue) {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

func cloudTagsMatch(tagsJSON, key, value string) bool {
	trimmed := strings.TrimSpace(tagsJSON)
	if trimmed == "" || trimmed == "{}" {
		return false
	}
	var tags map[string]any
	if err := json.Unmarshal([]byte(trimmed), &tags); err != nil {
		return false
	}
	for k, v := range tags {
		if k == key {
			return fmt.Sprint(v) == value
		}
	}
	return false
}

// --- Cloud account scopes ---

const cloudAccountScopeCols = `credential_ref, engagement_id, provider, account_id, regions_json, projects_json, scopes_json, read_only, legacy_cloud_account_id, legacy_cloud_credential_id, created_at, updated_at`

func normalizeCloudScope(sc domain.CloudAccountScope) domain.CloudAccountScope {
	if strings.TrimSpace(sc.RegionsJSON) == "" {
		sc.RegionsJSON = "[]"
	}
	if strings.TrimSpace(sc.ProjectsJSON) == "" {
		sc.ProjectsJSON = "[]"
	}
	if strings.TrimSpace(sc.ScopesJSON) == "" {
		sc.ScopesJSON = "[]"
	}
	now := time.Now().UTC()
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = now
	}
	if sc.UpdatedAt.IsZero() {
		sc.UpdatedAt = sc.CreatedAt
	}
	return sc
}

func (s *Store) UpsertCloudAccountScope(ctx context.Context, sc domain.CloudAccountScope) error {
	sc = normalizeCloudScope(sc)
	if strings.TrimSpace(sc.CredentialRef) == "" || strings.TrimSpace(sc.EngagementID) == "" ||
		strings.TrimSpace(sc.Provider) == "" || strings.TrimSpace(sc.AccountID) == "" {
		return fmt.Errorf("cloud account scope credential_ref, engagement_id, provider and account_id are required")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cloud_account_scopes (`+cloudAccountScopeCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(credential_ref) DO UPDATE SET
		  engagement_id=excluded.engagement_id, provider=excluded.provider,
		  account_id=excluded.account_id, regions_json=excluded.regions_json,
		  projects_json=excluded.projects_json, scopes_json=excluded.scopes_json,
		  read_only=excluded.read_only, legacy_cloud_account_id=excluded.legacy_cloud_account_id,
		  legacy_cloud_credential_id=excluded.legacy_cloud_credential_id,
		  updated_at=excluded.updated_at`,
		sc.CredentialRef, sc.EngagementID, sc.Provider, sc.AccountID, sc.RegionsJSON,
		sc.ProjectsJSON, sc.ScopesJSON, boolInt(sc.ReadOnly), sc.LegacyCloudAccountID,
		sc.LegacyCloudCredentialID, formatTime(sc.CreatedAt), formatTime(sc.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCloudAccountScope(sc scanner) (domain.CloudAccountScope, error) {
	var out domain.CloudAccountScope
	var readOnly int
	var createdAt, updatedAt string
	if err := sc.Scan(&out.CredentialRef, &out.EngagementID, &out.Provider, &out.AccountID,
		&out.RegionsJSON, &out.ProjectsJSON, &out.ScopesJSON, &readOnly,
		&out.LegacyCloudAccountID, &out.LegacyCloudCredentialID, &createdAt, &updatedAt); err != nil {
		return out, err
	}
	out.ReadOnly = readOnly != 0
	out.CreatedAt = parseTime(createdAt)
	out.UpdatedAt = parseTime(updatedAt)
	return out, nil
}

func (s *Store) GetCloudAccountScope(ctx context.Context, credentialRef string) (*domain.CloudAccountScope, error) {
	out, err := scanCloudAccountScope(s.db.QueryRowContext(ctx, `SELECT `+cloudAccountScopeCols+` FROM cloud_account_scopes WHERE credential_ref=?`, credentialRef))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListCloudAccountScopesByEngagement(ctx context.Context, engagementID string) ([]domain.CloudAccountScope, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cloudAccountScopeCols+` FROM cloud_account_scopes WHERE engagement_id=? ORDER BY created_at, credential_ref`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CloudAccountScope{}
	for rows.Next() {
		sc, err := scanCloudAccountScope(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *Store) DeleteCloudAccountScope(ctx context.Context, credentialRef string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cloud_account_scopes WHERE credential_ref=?`, credentialRef)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Cloud legacy migration marker ---

func (s *Store) GetCloudLegacyMigration(ctx context.Context) (*domain.CloudLegacyMigration, error) {
	var m domain.CloudLegacyMigration
	var migratedAt string
	err := s.db.QueryRowContext(ctx, `SELECT migrated_at, migrated_accounts, migrated_credentials, migrated_uses FROM cloud_legacy_migration WHERE id=1`).
		Scan(&migratedAt, &m.MigratedAccounts, &m.MigratedCredentials, &m.MigratedUses)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m.MigratedAt = parseTime(migratedAt)
	return &m, nil
}

func (s *Store) IsCloudLegacyMigrated(ctx context.Context) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM cloud_legacy_migration WHERE id=1`).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) PutCloudLegacyMigration(ctx context.Context, m domain.CloudLegacyMigration) error {
	if m.MigratedAt.IsZero() {
		m.MigratedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cloud_legacy_migration (id, migrated_at, migrated_accounts, migrated_credentials, migrated_uses)
		VALUES (1,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET migrated_at=excluded.migrated_at,
		  migrated_accounts=excluded.migrated_accounts,
		  migrated_credentials=excluded.migrated_credentials,
		  migrated_uses=excluded.migrated_uses`,
		formatTime(m.MigratedAt), m.MigratedAccounts, m.MigratedCredentials, m.MigratedUses)
	return err
}

// --- RTNet segment policies ---

const rtnetSegmentPolicyCols = `engagement_id, segment_id, policy_key, policy_json, version, updated_at`

func (s *Store) UpsertRTNetSegmentPolicy(ctx context.Context, p domain.RTNetSegmentPolicy) error {
	if p.EngagementID == "" || p.SegmentID == "" || p.PolicyKey == "" || p.PolicyJSON == "" {
		return fmt.Errorf("rtnet segment policy requires engagement_id, segment_id, policy_key, policy_json")
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO rtnet_segment_policies (`+rtnetSegmentPolicyCols+`)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(engagement_id, segment_id) DO UPDATE SET
		  policy_key=excluded.policy_key, policy_json=excluded.policy_json,
		  version=excluded.version, updated_at=excluded.updated_at`,
		p.EngagementID, p.SegmentID, p.PolicyKey, p.PolicyJSON, p.Version, formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func scanRTNetSegmentPolicy(sc scanner) (domain.RTNetSegmentPolicy, error) {
	var p domain.RTNetSegmentPolicy
	var updatedAt string
	if err := sc.Scan(&p.EngagementID, &p.SegmentID, &p.PolicyKey, &p.PolicyJSON, &p.Version, &updatedAt); err != nil {
		return p, err
	}
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

const rtnetSnapshotVersionSettingKey = "rtnet_snapshot_version"

// AdvanceRTNetSegmentPolicyVersions records the latest successfully pushed
// global snapshot version on every stored segment policy so restart/removal
// version continuity never regresses when the newest row is deleted.
func (s *Store) AdvanceRTNetSegmentPolicyVersions(ctx context.Context, version int64, updatedAt time.Time) error {
	if version <= 0 {
		return fmt.Errorf("rtnet segment policy version must be positive")
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE rtnet_segment_policies SET version=?, updated_at=? WHERE version < ?`, version, formatTime(updatedAt), version)
	return err
}

// GetRTNetSnapshotVersion returns the persisted global gateway snapshot
// version. It survives removal of the final segment policy row so a later
// PushSegment continues above the rtnet high-water mark instead of restarting
// at version 1. Missing state returns 0.
func (s *Store) GetRTNetSnapshotVersion(ctx context.Context) (int64, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, rtnetSnapshotVersionSettingKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	version, perr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if perr != nil || version < 0 {
		return 0, fmt.Errorf("rtnet snapshot version setting is invalid")
	}
	return version, nil
}

// AdvanceRTNetSnapshotVersion atomically advances the persisted global
// gateway snapshot version high-water mark. Versions are monotonic: a stale
// lower value never regresses the recorded version.
func (s *Store) AdvanceRTNetSnapshotVersion(ctx context.Context, version int64, updatedAt time.Time) error {
	if version <= 0 {
		return fmt.Errorf("rtnet snapshot version must be positive")
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
		ON CONFLICT(key) DO UPDATE SET
		  value=CASE WHEN CAST(excluded.value AS INTEGER) > CAST(settings.value AS INTEGER) THEN excluded.value ELSE settings.value END,
		  updated_at=CASE WHEN CAST(excluded.value AS INTEGER) > CAST(settings.value AS INTEGER) THEN excluded.updated_at ELSE settings.updated_at END`,
		rtnetSnapshotVersionSettingKey, strconv.FormatInt(version, 10), formatTime(updatedAt))
	return err
}

func (s *Store) GetRTNetSegmentPolicy(ctx context.Context, engagementID, segmentID string) (*domain.RTNetSegmentPolicy, error) {
	p, err := scanRTNetSegmentPolicy(s.db.QueryRowContext(ctx, `SELECT `+rtnetSegmentPolicyCols+` FROM rtnet_segment_policies WHERE engagement_id=? AND segment_id=?`, engagementID, segmentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListRTNetSegmentPolicies(ctx context.Context) ([]domain.RTNetSegmentPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+rtnetSegmentPolicyCols+` FROM rtnet_segment_policies ORDER BY engagement_id, segment_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.RTNetSegmentPolicy{}
	for rows.Next() {
		p, err := scanRTNetSegmentPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListRTNetSegmentPoliciesByEngagement(ctx context.Context, engagementID string) ([]domain.RTNetSegmentPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+rtnetSegmentPolicyCols+` FROM rtnet_segment_policies WHERE engagement_id=? ORDER BY segment_id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.RTNetSegmentPolicy{}
	for rows.Next() {
		p, err := scanRTNetSegmentPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteRTNetSegmentPolicy(ctx context.Context, engagementID, segmentID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rtnet_segment_policies WHERE engagement_id=? AND segment_id=?`, engagementID, segmentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Legacy lab service migration markers ---

func (s *Store) GetLabServiceMigration(ctx context.Context, legacyServiceID string) (*domain.LabServiceMigration, error) {
	var m domain.LabServiceMigration
	var migratedAt string
	err := s.db.QueryRowContext(ctx, `SELECT legacy_service_id, session_id, outcome, migrated_at FROM lab_service_migrations WHERE legacy_service_id=?`, legacyServiceID).
		Scan(&m.LegacyServiceID, &m.SessionID, &m.Outcome, &migratedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m.MigratedAt = parseTime(migratedAt)
	return &m, nil
}

func (s *Store) PutLabServiceMigration(ctx context.Context, m domain.LabServiceMigration) error {
	if m.LegacyServiceID == "" {
		return fmt.Errorf("legacy_service_id is required")
	}
	if m.Outcome == "" {
		m.Outcome = "mapped"
	}
	if m.MigratedAt.IsZero() {
		m.MigratedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO lab_service_migrations (legacy_service_id, session_id, outcome, migrated_at)
		VALUES (?,?,?,?)
		ON CONFLICT(legacy_service_id) DO UPDATE SET session_id=excluded.session_id, outcome=excluded.outcome, migrated_at=excluded.migrated_at`,
		m.LegacyServiceID, m.SessionID, m.Outcome, formatTime(m.MigratedAt))
	return err
}

func (s *Store) HasLabServiceMigrations(ctx context.Context) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM lab_service_migrations LIMIT 1`).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
)

// --- M10 assigned platform targets ---

const m10PlatformTargetCols = `id, engagement_id, platform, target_mode, provider_kind,
	tenant_id, endpoint, allowed_hosts_json, cluster_fingerprint, host_key_fingerprint,
	namespace_allowlist_json, label_allowlist_json, credential_ref, status,
	assigned_by, authorization_note, attributes_json, created_at, updated_at`

func m10JSONOr(raw, fallback string) string {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	return raw
}

func (s *Store) CreateAssignedPlatformTarget(ctx context.Context, t domain.AssignedPlatformTarget) error {
	if strings.TrimSpace(t.ID) == "" {
		return errors.New("store: assigned platform target id is required")
	}
	if t.TargetMode == "" {
		t.TargetMode = domain.TargetModeAssignedSandbox
	}
	if t.Status == "" {
		t.Status = "active"
	}
	allowed, err := json.Marshal(nonNilStrings(t.AllowedHosts))
	if err != nil {
		return fmt.Errorf("store: encode allowed_hosts: %w", err)
	}
	namespaces, err := json.Marshal(nonNilStrings(t.NamespaceAllowlist))
	if err != nil {
		return fmt.Errorf("store: encode namespace_allowlist: %w", err)
	}
	labels := t.LabelAllowlist
	if labels == nil {
		labels = map[string]string{}
	}
	labelJSON, err := json.Marshal(labels)
	if err != nil {
		return fmt.Errorf("store: encode label_allowlist: %w", err)
	}
	now := s.nowUTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = t.CreatedAt
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO assigned_platform_registry (`+m10PlatformTargetCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.EngagementID, t.Platform, string(t.TargetMode), t.ProviderKind, t.TenantID,
		t.Endpoint, string(allowed), t.ClusterFingerprint, t.HostKeyFingerprint,
		string(namespaces), string(labelJSON), t.CredentialRef, t.Status,
		t.AssignedBy, t.AuthorizationNote, m10JSONOr(t.AttributesJSON, "{}"),
		formatTime(t.CreatedAt), formatTime(t.UpdatedAt))
	return mapConstraintErr(err)
}

func scanAssignedPlatformTarget(sc scanner) (domain.AssignedPlatformTarget, error) {
	var t domain.AssignedPlatformTarget
	var targetMode, allowed, namespaces, labels, createdAt, updatedAt string
	if err := sc.Scan(&t.ID, &t.EngagementID, &t.Platform, &targetMode, &t.ProviderKind,
		&t.TenantID, &t.Endpoint, &allowed, &t.ClusterFingerprint, &t.HostKeyFingerprint,
		&namespaces, &labels, &t.CredentialRef, &t.Status,
		&t.AssignedBy, &t.AuthorizationNote, &t.AttributesJSON, &createdAt, &updatedAt); err != nil {
		return t, err
	}
	t.TargetMode = domain.TargetMode(targetMode)
	if err := json.Unmarshal([]byte(allowed), &t.AllowedHosts); err != nil {
		return t, fmt.Errorf("store: decode allowed_hosts_json: %w", err)
	}
	if err := json.Unmarshal([]byte(namespaces), &t.NamespaceAllowlist); err != nil {
		return t, fmt.Errorf("store: decode namespace_allowlist_json: %w", err)
	}
	if err := json.Unmarshal([]byte(labels), &t.LabelAllowlist); err != nil {
		return t, fmt.Errorf("store: decode label_allowlist_json: %w", err)
	}
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func (s *Store) GetAssignedPlatformTarget(ctx context.Context, id string) (*domain.AssignedPlatformTarget, error) {
	t, err := scanAssignedPlatformTarget(s.db.QueryRowContext(ctx,
		`SELECT `+m10PlatformTargetCols+` FROM assigned_platform_registry WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) ListAssignedPlatformTargets(ctx context.Context, engagementID string) ([]domain.AssignedPlatformTarget, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+m10PlatformTargetCols+` FROM assigned_platform_registry WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AssignedPlatformTarget{}
	for rows.Next() {
		t, err := scanAssignedPlatformTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAssignedPlatformTargetStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE assigned_platform_registry SET status=?, updated_at=? WHERE id=?`,
		status, formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteAssignedPlatformTarget(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM assigned_platform_registry WHERE id=?`, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// UpdateAssignedPlatformTargetCredentialRef replaces the vault credential ref
// for an assigned platform target (for example after k8s kubeconfig bootstrap).
func (s *Store) UpdateAssignedPlatformTargetCredentialRef(ctx context.Context, id, credentialRef string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE assigned_platform_registry SET credential_ref=?, updated_at=? WHERE id=?`,
		strings.TrimSpace(credentialRef), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

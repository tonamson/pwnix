package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

// V4 platform persistence (mobile, desktop, game/IAP, REA adapter metadata,
// capability registry, tool profiles, MITM sessions and impact proofs). All
// writes validate through domain before touching SQLite, timestamps are UTC in
// the shared store layout, unique/primary-key violations map to ErrConflict and
// missing rows map to ErrNotFound.

// --- Shared helpers ---

func v4JSONOr(raw, fallback string) string {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	return strings.TrimSpace(raw)
}

func v4MarshalStringList(items []string) (string, error) {
	if items == nil {
		items = []string{}
	}
	data, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("marshal string list: %w", err)
	}
	return string(data), nil
}

func v4UnmarshalStringList(field, raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	var items []string
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, fmt.Errorf("decode %s: %w", field, err)
	}
	if items == nil {
		items = []string{}
	}
	return items, nil
}

func (s *Store) v4Times(createdAt, updatedAt time.Time) (time.Time, time.Time) {
	if createdAt.IsZero() {
		createdAt = s.nowUTC()
	} else {
		createdAt = createdAt.UTC()
	}
	if updatedAt.IsZero() {
		updatedAt = createdAt
	} else {
		updatedAt = updatedAt.UTC()
	}
	return createdAt, updatedAt
}

func v4UTCOrZero(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC()
}

func v4RequireStoreID(field, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return nil
}

func v4InvalidTransition(entity string, from, to any) error {
	return fmt.Errorf("%w: invalid %s transition %v -> %v", ErrConflict, entity, from, to)
}

// --- REA providers ---

const reaProviderCols = `id, name, kind, version, node_version, image_ref, image_digest,
	npm_integrity, status, capabilities_json, license_json, verified_at, created_at, updated_at`

func (s *Store) normalizeREAProvider(p domain.REAProvider) domain.REAProvider {
	if p.Status == "" {
		p.Status = domain.REAProviderUnverified
	}
	p.CapabilitiesJSON = v4JSONOr(p.CapabilitiesJSON, "[]")
	p.LicenseJSON = v4JSONOr(p.LicenseJSON, "{}")
	p.VerifiedAt = v4UTCOrZero(p.VerifiedAt)
	p.CreatedAt, p.UpdatedAt = s.v4Times(p.CreatedAt, p.UpdatedAt)
	return p
}

func (s *Store) CreateREAProvider(ctx context.Context, p domain.REAProvider) error {
	p = s.normalizeREAProvider(p)
	if err := p.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO rea_providers (`+reaProviderCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.Kind, p.Version, p.NodeVersion, p.ImageRef, p.ImageDigest,
		p.NPMIntegrity, string(p.Status), p.CapabilitiesJSON, p.LicenseJSON,
		formatOptionalTime(p.VerifiedAt), formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) UpsertREAProvider(ctx context.Context, p domain.REAProvider) error {
	p = s.normalizeREAProvider(p)
	if err := p.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO rea_providers (`+reaProviderCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name, kind=excluded.kind, version=excluded.version,
			node_version=excluded.node_version, image_ref=excluded.image_ref,
			image_digest=excluded.image_digest, npm_integrity=excluded.npm_integrity,
			status=excluded.status, capabilities_json=excluded.capabilities_json,
			license_json=excluded.license_json, verified_at=excluded.verified_at,
			updated_at=excluded.updated_at`,
		p.ID, p.Name, p.Kind, p.Version, p.NodeVersion, p.ImageRef, p.ImageDigest,
		p.NPMIntegrity, string(p.Status), p.CapabilitiesJSON, p.LicenseJSON,
		formatOptionalTime(p.VerifiedAt), formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func scanREAProvider(sc scanner) (domain.REAProvider, error) {
	var p domain.REAProvider
	var status, verifiedAt, createdAt, updatedAt string
	if err := sc.Scan(&p.ID, &p.Name, &p.Kind, &p.Version, &p.NodeVersion, &p.ImageRef,
		&p.ImageDigest, &p.NPMIntegrity, &status, &p.CapabilitiesJSON, &p.LicenseJSON,
		&verifiedAt, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.Status = domain.REAProviderStatus(status)
	p.VerifiedAt = parseOptionalTime(verifiedAt)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) GetREAProvider(ctx context.Context, id string) (*domain.REAProvider, error) {
	p, err := scanREAProvider(s.db.QueryRowContext(ctx, `SELECT `+reaProviderCols+` FROM rea_providers WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListREAProviders(ctx context.Context) ([]domain.REAProvider, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+reaProviderCols+` FROM rea_providers ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.REAProvider{}
	for rows.Next() {
		p, err := scanREAProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// --- REA analyses ---

const reaAnalysisSelectCols = `id, engagement_id, artifact_id, COALESCE(provider_id,''),
	target_kind, status, request_json, evidence_artifact_id, coverage_json,
	evidence_ids_json, limitations_json, error_code, error_detail, started_at,
	completed_at, created_at, updated_at`

const reaAnalysisInsertCols = `id, engagement_id, artifact_id, provider_id,
	target_kind, status, request_json, evidence_artifact_id, coverage_json,
	evidence_ids_json, limitations_json, error_code, error_detail, started_at,
	completed_at, created_at, updated_at`

func (s *Store) normalizeREAAnalysis(a domain.REAAnalysis) domain.REAAnalysis {
	if a.Status == "" {
		a.Status = domain.REAAnalysisQueued
	}
	a.RequestJSON = v4JSONOr(a.RequestJSON, "{}")
	a.CoverageJSON = v4JSONOr(a.CoverageJSON, "{}")
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	if a.Limitations == nil {
		a.Limitations = []string{}
	}
	a.StartedAt = v4UTCOrZero(a.StartedAt)
	a.CompletedAt = v4UTCOrZero(a.CompletedAt)
	a.CreatedAt, a.UpdatedAt = s.v4Times(a.CreatedAt, a.UpdatedAt)
	return a
}

func (s *Store) CreateREAAnalysis(ctx context.Context, a domain.REAAnalysis) error {
	if err := v4RequireStoreID("rea analysis id", a.ID); err != nil {
		return err
	}
	a = s.normalizeREAAnalysis(a)
	if err := a.Validate(); err != nil {
		return err
	}
	if a.Status != domain.REAAnalysisQueued {
		return fmt.Errorf("%w: rea analysis must be created in queued status, got %s", ErrConflict, a.Status)
	}
	evidenceIDsJSON, err := v4MarshalStringList(a.EvidenceIDs)
	if err != nil {
		return err
	}
	limitationsJSON, err := v4MarshalStringList(a.Limitations)
	if err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := v4RequireValidatedAppArtifact(ctx, conn, a.EngagementID, a.ArtifactID); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, `INSERT INTO rea_analyses (`+reaAnalysisInsertCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			a.ID, a.EngagementID, a.ArtifactID, nullableID(a.ProviderID), string(a.TargetKind),
			string(a.Status), a.RequestJSON, a.EvidenceArtifactID, a.CoverageJSON,
			evidenceIDsJSON, limitationsJSON, a.ErrorCode, a.ErrorDetail,
			formatOptionalTime(a.StartedAt), formatOptionalTime(a.CompletedAt),
			formatTime(a.CreatedAt), formatTime(a.UpdatedAt))
		return mapConstraintErr(err)
	})
}

// v4RequireValidatedAppArtifact enforces the V4 state rule that only validated
// app artifacts can bind to a target, authorization or REA analysis, and that
// the artifact belongs to the same engagement. Missing/non-validated/cross-
// engagement bindings fail with the canonical app_artifact_invalid code.
func v4RequireValidatedAppArtifact(ctx context.Context, q queryRower, engagementID, artifactID string) error {
	var status, artifactEngagement string
	err := q.QueryRowContext(ctx, `SELECT status, engagement_id FROM app_artifacts WHERE id=?`, artifactID).Scan(&status, &artifactEngagement)
	if errors.Is(err, sql.ErrNoRows) {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q does not exist", artifactID)
	}
	if err != nil {
		return err
	}
	if artifactEngagement != engagementID {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q belongs to another engagement", artifactID)
	}
	if domain.AppArtifactStatus(status) != domain.AppArtifactValidated {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q status %s is not validated", artifactID, status)
	}
	return nil
}

// v4RequireConsistentMobileAppAuthorization enforces that an authorization row
// matches the validated app_artifacts row it binds: same engagement/status,
// platform-compatible target kind, package/bundle identifier and SHA-256.
// Existing inconsistent rows are also rejected by the toolexec preflight.
func v4RequireConsistentMobileAppAuthorization(ctx context.Context, q queryRower, a domain.MobileAppAuthorization) error {
	var engagementID, targetKind, packageID, bundleID, sha256Hex, status string
	err := q.QueryRowContext(ctx,
		`SELECT engagement_id, target_kind, package_id, bundle_id, sha256, status FROM app_artifacts WHERE id=?`,
		a.ArtifactID).Scan(&engagementID, &targetKind, &packageID, &bundleID, &sha256Hex, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q does not exist", a.ArtifactID)
	}
	if err != nil {
		return err
	}
	if engagementID != a.EngagementID {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q belongs to another engagement", a.ArtifactID)
	}
	if domain.AppArtifactStatus(status) != domain.AppArtifactValidated {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q status %s is not validated", a.ArtifactID, status)
	}
	if strings.TrimSpace(a.SHA256) == "" || !strings.EqualFold(a.SHA256, sha256Hex) {
		return platform.Errorf(platform.CodeAppArtifactInvalid,
			"mobile app authorization sha256 does not match app artifact %q", a.ArtifactID)
	}
	switch {
	case strings.EqualFold(strings.TrimSpace(a.Platform), "android"):
		if targetKind != string(domain.AppTargetMobileAndroid) {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization platform android does not match app artifact target kind %q", targetKind)
		}
		if strings.TrimSpace(packageID) == "" || a.PackageID != packageID {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization package_id does not match app artifact %q", a.ArtifactID)
		}
		if strings.TrimSpace(a.BundleID) != "" && bundleID != "" && a.BundleID != bundleID {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization bundle_id does not match app artifact %q", a.ArtifactID)
		}
	case strings.EqualFold(strings.TrimSpace(a.Platform), "ios"):
		if targetKind != string(domain.AppTargetMobileIOS) {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization platform ios does not match app artifact target kind %q", targetKind)
		}
		if strings.TrimSpace(bundleID) == "" || a.BundleID != bundleID {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization bundle_id does not match app artifact %q", a.ArtifactID)
		}
		if strings.TrimSpace(a.PackageID) != "" && packageID != "" && a.PackageID != packageID {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization package_id does not match app artifact %q", a.ArtifactID)
		}
	default:
		if strings.TrimSpace(a.PackageID) != "" && packageID != a.PackageID {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization package_id does not match app artifact %q", a.ArtifactID)
		}
		if strings.TrimSpace(a.BundleID) != "" && bundleID != a.BundleID {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"mobile app authorization bundle_id does not match app artifact %q", a.ArtifactID)
		}
	}
	return nil
}

func scanREAAnalysis(sc scanner) (domain.REAAnalysis, error) {
	var a domain.REAAnalysis
	var targetKind, status, evidenceIDsJSON, limitationsJSON string
	var startedAt, completedAt, createdAt, updatedAt string
	if err := sc.Scan(&a.ID, &a.EngagementID, &a.ArtifactID, &a.ProviderID,
		&targetKind, &status, &a.RequestJSON, &a.EvidenceArtifactID, &a.CoverageJSON,
		&evidenceIDsJSON, &limitationsJSON, &a.ErrorCode, &a.ErrorDetail,
		&startedAt, &completedAt, &createdAt, &updatedAt); err != nil {
		return a, err
	}
	a.TargetKind = domain.AppTargetKind(targetKind)
	a.Status = domain.REAAnalysisStatus(status)
	evidenceIDs, err := v4UnmarshalStringList("rea_analyses.evidence_ids_json", evidenceIDsJSON)
	if err != nil {
		return domain.REAAnalysis{}, err
	}
	limitations, err := v4UnmarshalStringList("rea_analyses.limitations_json", limitationsJSON)
	if err != nil {
		return domain.REAAnalysis{}, err
	}
	a.EvidenceIDs = evidenceIDs
	a.Limitations = limitations
	a.StartedAt = parseOptionalTime(startedAt)
	a.CompletedAt = parseOptionalTime(completedAt)
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

func (s *Store) GetREAAnalysis(ctx context.Context, id string) (*domain.REAAnalysis, error) {
	a, err := scanREAAnalysis(s.db.QueryRowContext(ctx, `SELECT `+reaAnalysisSelectCols+` FROM rea_analyses WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListREAAnalyses(ctx context.Context, engagementID string) ([]domain.REAAnalysis, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+reaAnalysisSelectCols+` FROM rea_analyses WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.REAAnalysis{}
	for rows.Next() {
		a, err := scanREAAnalysis(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateREAAnalysisStatus enforces queued -> running -> completed|failed|skipped
// in a serialized transaction. Terminal states are immutable and timestamps are
// recorded on entry to running/completion.
func (s *Store) UpdateREAAnalysisStatus(ctx context.Context, id string, status domain.REAAnalysisStatus, errorCode, errorDetail string) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanREAAnalysis(conn.QueryRowContext(ctx,
			`SELECT `+reaAnalysisSelectCols+` FROM rea_analyses WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !current.Status.CanTransitionTo(status) {
			return v4InvalidTransition("rea analysis", current.Status, status)
		}
		now := s.nowUTC()
		startedAt := current.StartedAt
		completedAt := current.CompletedAt
		if status == domain.REAAnalysisRunning && startedAt.IsZero() {
			startedAt = now
		}
		if status == domain.REAAnalysisCompleted || status == domain.REAAnalysisFailed || status == domain.REAAnalysisSkipped {
			if completedAt.IsZero() {
				completedAt = now
			}
		}
		if err := errorText(errorCode, errorDetail); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `UPDATE rea_analyses SET status=?, error_code=?, error_detail=?,
			started_at=?, completed_at=?, updated_at=? WHERE id=?`,
			string(status), errorCode, errorDetail, formatOptionalTime(startedAt),
			formatOptionalTime(completedAt), formatTime(now), id)
		return mapConstraintErr(err)
	})
}

func errorText(code, detail string) error {
	if len(code) > 128 {
		return fmt.Errorf("rea analysis error_code exceeds 128 bytes")
	}
	if len(detail) > 2048 {
		return fmt.Errorf("rea analysis error_detail exceeds 2048 bytes")
	}
	return nil
}

// UpdateREAAnalysis updates mutable analysis output fields (evidence IDs,
// coverage, limitations and status) while enforcing the lifecycle state machine.
func (s *Store) UpdateREAAnalysis(ctx context.Context, a domain.REAAnalysis) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanREAAnalysis(conn.QueryRowContext(ctx,
			`SELECT `+reaAnalysisSelectCols+` FROM rea_analyses WHERE id=?`, a.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if current.Status == domain.REAAnalysisCompleted || current.Status == domain.REAAnalysisFailed || current.Status == domain.REAAnalysisSkipped {
			return fmt.Errorf("%w: terminal rea analysis %s is immutable", ErrConflict, current.Status)
		}
		if a.Status == "" {
			a.Status = current.Status
		}
		if a.Status != current.Status && !current.Status.CanTransitionTo(a.Status) {
			return v4InvalidTransition("rea analysis", current.Status, a.Status)
		}
		if a.CreatedAt.IsZero() {
			a.CreatedAt = current.CreatedAt
		}
		if a.StartedAt.IsZero() {
			a.StartedAt = current.StartedAt
		}
		if a.CompletedAt.IsZero() {
			a.CompletedAt = current.CompletedAt
		}
		now := s.nowUTC()
		if a.Status == domain.REAAnalysisRunning && a.StartedAt.IsZero() {
			a.StartedAt = now
		}
		if (a.Status == domain.REAAnalysisCompleted || a.Status == domain.REAAnalysisFailed || a.Status == domain.REAAnalysisSkipped) && a.CompletedAt.IsZero() {
			a.CompletedAt = now
		}
		a.UpdatedAt = now
		a = s.normalizeREAAnalysis(a)
		if err := a.Validate(); err != nil {
			return err
		}
		evidenceIDsJSON, err := v4MarshalStringList(a.EvidenceIDs)
		if err != nil {
			return err
		}
		limitationsJSON, err := v4MarshalStringList(a.Limitations)
		if err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `UPDATE rea_analyses SET provider_id=?, target_kind=?,
			status=?, request_json=?, evidence_artifact_id=?, coverage_json=?,
			evidence_ids_json=?, limitations_json=?, error_code=?, error_detail=?,
			started_at=?, completed_at=?, updated_at=? WHERE id=?`,
			nullableID(a.ProviderID), string(a.TargetKind), string(a.Status), a.RequestJSON,
			a.EvidenceArtifactID, a.CoverageJSON, evidenceIDsJSON, limitationsJSON,
			a.ErrorCode, a.ErrorDetail, formatOptionalTime(a.StartedAt),
			formatOptionalTime(a.CompletedAt), formatTime(a.UpdatedAt), a.ID)
		return mapConstraintErr(err)
	})
}

// --- App artifacts ---

const appArtifactCols = `id, engagement_id, artifact_id, kind, target_kind, filename,
	sha256, size_bytes, package_id, bundle_id, version, trust, status, metadata_json,
	created_at, updated_at`

func (s *Store) normalizeAppArtifact(a domain.AppArtifact) domain.AppArtifact {
	if a.Status == "" {
		a.Status = domain.AppArtifactUploaded
	}
	if a.Trust == "" {
		a.Trust = domain.ArtifactUntrusted
	}
	a.MetadataJSON = v4JSONOr(a.MetadataJSON, "{}")
	a.CreatedAt, a.UpdatedAt = s.v4Times(a.CreatedAt, a.UpdatedAt)
	return a
}

func (s *Store) CreateAppArtifact(ctx context.Context, a domain.AppArtifact) error {
	if err := v4RequireStoreID("app artifact id", a.ID); err != nil {
		return err
	}
	a = s.normalizeAppArtifact(a)
	if err := a.Validate(); err != nil {
		return err
	}
	if a.Status != domain.AppArtifactUploaded {
		return fmt.Errorf("%w: app artifact must be created in uploaded status, got %s", ErrConflict, a.Status)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO app_artifacts (`+appArtifactCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.EngagementID, a.ArtifactID, a.Kind, string(a.TargetKind), a.Filename,
		a.SHA256, a.SizeBytes, a.PackageID, a.BundleID, a.Version, a.Trust,
		string(a.Status), a.MetadataJSON, formatTime(a.CreatedAt), formatTime(a.UpdatedAt))
	return mapConstraintErr(err)
}

// CreateValidatedAppArtifact inserts an app artifact already in the validated
// state inside a single transaction. It is the atomic ingestion path: a failed
// insert leaves no uploaded row behind, while CreateAppArtifact preserves the
// explicit uploaded -> validated lifecycle for callers that need it.
func (s *Store) CreateValidatedAppArtifact(ctx context.Context, a domain.AppArtifact) error {
	if err := v4RequireStoreID("app artifact id", a.ID); err != nil {
		return err
	}
	if a.Status == "" {
		a.Status = domain.AppArtifactValidated
	}
	if a.Status != domain.AppArtifactValidated {
		return fmt.Errorf("%w: validated app artifact must be created in validated status, got %s", ErrConflict, a.Status)
	}
	a = s.normalizeAppArtifact(a)
	if err := a.Validate(); err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `INSERT INTO app_artifacts (`+appArtifactCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			a.ID, a.EngagementID, a.ArtifactID, a.Kind, string(a.TargetKind), a.Filename,
			a.SHA256, a.SizeBytes, a.PackageID, a.BundleID, a.Version, a.Trust,
			string(a.Status), a.MetadataJSON, formatTime(a.CreatedAt), formatTime(a.UpdatedAt))
		return mapConstraintErr(err)
	})
}

func scanAppArtifact(sc scanner) (domain.AppArtifact, error) {
	var a domain.AppArtifact
	var targetKind, status, createdAt, updatedAt string
	if err := sc.Scan(&a.ID, &a.EngagementID, &a.ArtifactID, &a.Kind, &targetKind,
		&a.Filename, &a.SHA256, &a.SizeBytes, &a.PackageID, &a.BundleID, &a.Version,
		&a.Trust, &status, &a.MetadataJSON, &createdAt, &updatedAt); err != nil {
		return a, err
	}
	a.TargetKind = domain.AppTargetKind(targetKind)
	a.Status = domain.AppArtifactStatus(status)
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

func (s *Store) GetAppArtifact(ctx context.Context, id string) (*domain.AppArtifact, error) {
	a, err := scanAppArtifact(s.db.QueryRowContext(ctx, `SELECT `+appArtifactCols+` FROM app_artifacts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) GetAppArtifactBySHA256(ctx context.Context, engagementID, sha256 string) (*domain.AppArtifact, error) {
	a, err := scanAppArtifact(s.db.QueryRowContext(ctx,
		`SELECT `+appArtifactCols+` FROM app_artifacts WHERE engagement_id=? AND sha256=?`, engagementID, sha256))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListAppArtifacts(ctx context.Context, engagementID string) ([]domain.AppArtifact, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+appArtifactCols+` FROM app_artifacts WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AppArtifact{}
	for rows.Next() {
		a, err := scanAppArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAppArtifactStatus(ctx context.Context, id string, status domain.AppArtifactStatus) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanAppArtifact(conn.QueryRowContext(ctx,
			`SELECT `+appArtifactCols+` FROM app_artifacts WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !current.Status.CanTransitionTo(status) {
			return v4InvalidTransition("app artifact", current.Status, status)
		}
		_, err = conn.ExecContext(ctx, `UPDATE app_artifacts SET status=?, updated_at=? WHERE id=?`,
			string(status), formatTime(s.nowUTC()), id)
		return mapConstraintErr(err)
	})
}

// --- Mobile devices, targets and app authorizations ---

const mobileDeviceCols = `id, engagement_id, platform, profile, endpoint, adb_serial,
	device_udid, status, authorized_by, authorization_note, metadata_json, created_at, updated_at`

func (s *Store) normalizeMobileDevice(d domain.MobileDevice) domain.MobileDevice {
	if d.Status == "" {
		d.Status = domain.MobileDeviceAuthorized
	}
	d.MetadataJSON = v4JSONOr(d.MetadataJSON, "{}")
	d.CreatedAt, d.UpdatedAt = s.v4Times(d.CreatedAt, d.UpdatedAt)
	return d
}

func (s *Store) CreateMobileDevice(ctx context.Context, d domain.MobileDevice) error {
	if err := v4RequireStoreID("mobile device id", d.ID); err != nil {
		return err
	}
	d = s.normalizeMobileDevice(d)
	if err := d.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO mobile_devices (`+mobileDeviceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.EngagementID, d.Platform, d.Profile, d.Endpoint, d.ADBSerial,
		d.DeviceUDID, string(d.Status), d.AuthorizedBy, d.AuthorizationNote,
		d.MetadataJSON, formatTime(d.CreatedAt), formatTime(d.UpdatedAt))
	return mapConstraintErr(err)
}

func scanMobileDevice(sc scanner) (domain.MobileDevice, error) {
	var d domain.MobileDevice
	var status, createdAt, updatedAt string
	if err := sc.Scan(&d.ID, &d.EngagementID, &d.Platform, &d.Profile, &d.Endpoint,
		&d.ADBSerial, &d.DeviceUDID, &status, &d.AuthorizedBy, &d.AuthorizationNote,
		&d.MetadataJSON, &createdAt, &updatedAt); err != nil {
		return d, err
	}
	d.Status = domain.MobileDeviceStatus(status)
	d.CreatedAt = parseTime(createdAt)
	d.UpdatedAt = parseTime(updatedAt)
	return d, nil
}

func (s *Store) GetMobileDevice(ctx context.Context, id string) (*domain.MobileDevice, error) {
	d, err := scanMobileDevice(s.db.QueryRowContext(ctx, `SELECT `+mobileDeviceCols+` FROM mobile_devices WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Store) ListMobileDevices(ctx context.Context, engagementID string) ([]domain.MobileDevice, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+mobileDeviceCols+` FROM mobile_devices WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.MobileDevice{}
	for rows.Next() {
		d, err := scanMobileDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) UpdateMobileDeviceStatus(ctx context.Context, id string, status domain.MobileDeviceStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown mobile device status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE mobile_devices SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const platformTargetSelectCols = `id, engagement_id, target_kind, name, platform, endpoint,
	package_id, COALESCE(artifact_id,''), COALESCE(device_id,''), authorization_note,
	authorized_by, status, metadata_json, created_at, updated_at`

const platformTargetInsertCols = `id, engagement_id, target_kind, name, platform, endpoint,
	package_id, artifact_id, device_id, authorization_note, authorized_by, status,
	metadata_json, created_at, updated_at`

func (s *Store) normalizePlatformTarget(t domain.PlatformTarget) domain.PlatformTarget {
	if t.Status == "" {
		t.Status = domain.PlatformTargetAuthorized
	}
	t.MetadataJSON = v4JSONOr(t.MetadataJSON, "{}")
	t.CreatedAt, t.UpdatedAt = s.v4Times(t.CreatedAt, t.UpdatedAt)
	return t
}

func (s *Store) CreatePlatformTarget(ctx context.Context, t domain.PlatformTarget) error {
	if err := v4RequireStoreID("platform target id", t.ID); err != nil {
		return err
	}
	t = s.normalizePlatformTarget(t)
	if err := t.Validate(); err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if t.ArtifactID != "" {
			if err := v4RequireValidatedAppArtifact(ctx, conn, t.EngagementID, t.ArtifactID); err != nil {
				return err
			}
		}
		_, err := conn.ExecContext(ctx, `INSERT INTO platform_targets (`+platformTargetInsertCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			t.ID, t.EngagementID, string(t.TargetKind), t.Name, t.Platform, t.Endpoint,
			t.PackageID, nullableID(t.ArtifactID), nullableID(t.DeviceID),
			t.AuthorizationNote, t.AuthorizedBy, string(t.Status), t.MetadataJSON,
			formatTime(t.CreatedAt), formatTime(t.UpdatedAt))
		return mapConstraintErr(err)
	})
}

func scanPlatformTarget(sc scanner) (domain.PlatformTarget, error) {
	var t domain.PlatformTarget
	var targetKind, status, createdAt, updatedAt string
	if err := sc.Scan(&t.ID, &t.EngagementID, &targetKind, &t.Name, &t.Platform,
		&t.Endpoint, &t.PackageID, &t.ArtifactID, &t.DeviceID, &t.AuthorizationNote,
		&t.AuthorizedBy, &status, &t.MetadataJSON, &createdAt, &updatedAt); err != nil {
		return t, err
	}
	t.TargetKind = domain.AppTargetKind(targetKind)
	t.Status = domain.PlatformTargetStatus(status)
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func (s *Store) GetPlatformTarget(ctx context.Context, id string) (*domain.PlatformTarget, error) {
	t, err := scanPlatformTarget(s.db.QueryRowContext(ctx, `SELECT `+platformTargetSelectCols+` FROM platform_targets WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) ListPlatformTargets(ctx context.Context, engagementID string) ([]domain.PlatformTarget, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+platformTargetSelectCols+` FROM platform_targets WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PlatformTarget{}
	for rows.Next() {
		t, err := scanPlatformTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) UpdatePlatformTargetStatus(ctx context.Context, id string, status domain.PlatformTargetStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown platform target status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE platform_targets SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeletePlatformTarget(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM platform_targets WHERE id=?`, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const mobileAppAuthorizationCols = `id, engagement_id, artifact_id, platform, package_id,
	bundle_id, sha256, status, authorized_by, authorization_note, created_at, updated_at`

func (s *Store) normalizeMobileAppAuthorization(a domain.MobileAppAuthorization) domain.MobileAppAuthorization {
	if a.Status == "" {
		a.Status = domain.MobileAppAuthorizationActive
	}
	a.CreatedAt, a.UpdatedAt = s.v4Times(a.CreatedAt, a.UpdatedAt)
	return a
}

func (s *Store) CreateMobileAppAuthorization(ctx context.Context, a domain.MobileAppAuthorization) error {
	if err := v4RequireStoreID("mobile app authorization id", a.ID); err != nil {
		return err
	}
	a = s.normalizeMobileAppAuthorization(a)
	if err := a.Validate(); err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := v4RequireValidatedAppArtifact(ctx, conn, a.EngagementID, a.ArtifactID); err != nil {
			return err
		}
		if err := v4RequireConsistentMobileAppAuthorization(ctx, conn, a); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, `INSERT INTO mobile_app_authorizations (`+mobileAppAuthorizationCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			a.ID, a.EngagementID, a.ArtifactID, a.Platform, a.PackageID, a.BundleID,
			a.SHA256, string(a.Status), a.AuthorizedBy, a.AuthorizationNote,
			formatTime(a.CreatedAt), formatTime(a.UpdatedAt))
		return mapConstraintErr(err)
	})
}

func scanMobileAppAuthorization(sc scanner) (domain.MobileAppAuthorization, error) {
	var a domain.MobileAppAuthorization
	var status, createdAt, updatedAt string
	if err := sc.Scan(&a.ID, &a.EngagementID, &a.ArtifactID, &a.Platform, &a.PackageID,
		&a.BundleID, &a.SHA256, &status, &a.AuthorizedBy, &a.AuthorizationNote,
		&createdAt, &updatedAt); err != nil {
		return a, err
	}
	a.Status = domain.MobileAppAuthorizationStatus(status)
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

func (s *Store) GetMobileAppAuthorization(ctx context.Context, id string) (*domain.MobileAppAuthorization, error) {
	a, err := scanMobileAppAuthorization(s.db.QueryRowContext(ctx,
		`SELECT `+mobileAppAuthorizationCols+` FROM mobile_app_authorizations WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListMobileAppAuthorizations(ctx context.Context, engagementID string) ([]domain.MobileAppAuthorization, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+mobileAppAuthorizationCols+` FROM mobile_app_authorizations WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.MobileAppAuthorization{}
	for rows.Next() {
		a, err := scanMobileAppAuthorization(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpdateMobileAppAuthorizationStatus(ctx context.Context, id string, status domain.MobileAppAuthorizationStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown mobile app authorization status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE mobile_app_authorizations SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Capability registry ---

const capabilityCols = `name, status, reason, detail_json, probe_hash, verified_at, updated_at`

func (s *Store) normalizeCapability(c domain.Capability) domain.Capability {
	c.DetailJSON = v4JSONOr(c.DetailJSON, "{}")
	c.VerifiedAt = v4UTCOrZero(c.VerifiedAt)
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = s.nowUTC()
	} else {
		c.UpdatedAt = c.UpdatedAt.UTC()
	}
	return c
}

func (s *Store) UpsertCapability(ctx context.Context, c domain.Capability) error {
	c = s.normalizeCapability(c)
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO capability_registry (`+capabilityCols+`) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
			status=excluded.status, reason=excluded.reason, detail_json=excluded.detail_json,
			probe_hash=excluded.probe_hash, verified_at=excluded.verified_at,
			updated_at=excluded.updated_at`,
		c.Name, string(c.Status), c.Reason, c.DetailJSON, c.ProbeHash,
		formatOptionalTime(c.VerifiedAt), formatTime(c.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCapability(sc scanner) (domain.Capability, error) {
	var c domain.Capability
	var status, verifiedAt, updatedAt string
	if err := sc.Scan(&c.Name, &status, &c.Reason, &c.DetailJSON, &c.ProbeHash,
		&verifiedAt, &updatedAt); err != nil {
		return c, err
	}
	c.Status = domain.CapabilityStatus(status)
	c.VerifiedAt = parseOptionalTime(verifiedAt)
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func (s *Store) GetCapability(ctx context.Context, name string) (*domain.Capability, error) {
	c, err := scanCapability(s.db.QueryRowContext(ctx, `SELECT `+capabilityCols+` FROM capability_registry WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListCapabilities(ctx context.Context) ([]domain.Capability, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+capabilityCols+` FROM capability_registry ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Capability{}
	for rows.Next() {
		c, err := scanCapability(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Capability implements platform.CapabilitySource so adapters can fail closed
// against the persisted capability registry.
func (s *Store) Capability(ctx context.Context, name platform.CapabilityName) (platform.Capability, bool, error) {
	c, err := s.GetCapability(ctx, string(name))
	if errors.Is(err, ErrNotFound) {
		return platform.Capability{}, false, nil
	}
	if err != nil {
		return platform.Capability{}, false, err
	}
	return platform.Capability{
		Name:       platform.CapabilityName(c.Name),
		Status:     platform.CapabilityStatus(c.Status),
		Reason:     c.Reason,
		DetailJSON: c.DetailJSON,
		ProbeHash:  c.ProbeHash,
		VerifiedAt: c.VerifiedAt,
		UpdatedAt:  c.UpdatedAt,
	}, true, nil
}

// --- Tool profiles ---

const toolProfileCols = `name, target_kind, kind, image_ref, image_digest, status,
	requirements_json, capabilities_json, verified_at, created_at, updated_at`

func (s *Store) normalizeToolProfile(p domain.ToolProfile) domain.ToolProfile {
	if p.Status == "" {
		p.Status = domain.ToolProfileDeclared
	}
	p.RequirementsJSON = v4JSONOr(p.RequirementsJSON, "{}")
	p.CapabilitiesJSON = v4JSONOr(p.CapabilitiesJSON, "[]")
	p.VerifiedAt = v4UTCOrZero(p.VerifiedAt)
	p.CreatedAt, p.UpdatedAt = s.v4Times(p.CreatedAt, p.UpdatedAt)
	return p
}

func (s *Store) UpsertToolProfile(ctx context.Context, p domain.ToolProfile) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanToolProfile(conn.QueryRowContext(ctx, `SELECT `+toolProfileCols+` FROM tool_profiles WHERE name=?`, p.Name))
		exists := true
		if errors.Is(err, sql.ErrNoRows) {
			exists = false
		} else if err != nil {
			return err
		}
		if exists {
			if p.CreatedAt.IsZero() {
				p.CreatedAt = current.CreatedAt
			}
			if p.Status == "" {
				p.Status = current.Status
			}
		}
		p = s.normalizeToolProfile(p)
		if exists {
			if p.Status != current.Status && !current.Status.CanTransitionTo(p.Status) {
				return v4InvalidTransition("tool profile", current.Status, p.Status)
			}
			if p.Status == current.Status {
				p.CreatedAt = current.CreatedAt
			}
		} else if p.Status != domain.ToolProfileDeclared {
			return fmt.Errorf("%w: tool profile must be created in declared status, got %s", ErrConflict, p.Status)
		}
		if err := p.Validate(); err != nil {
			return err
		}
		if !exists {
			_, err = conn.ExecContext(ctx, `INSERT INTO tool_profiles (`+toolProfileCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
				p.Name, string(p.TargetKind), p.Kind, p.ImageRef, p.ImageDigest, string(p.Status),
				p.RequirementsJSON, p.CapabilitiesJSON, formatOptionalTime(p.VerifiedAt),
				formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
			return mapConstraintErr(err)
		}
		_, err = conn.ExecContext(ctx, `UPDATE tool_profiles SET target_kind=?, kind=?, image_ref=?,
			image_digest=?, status=?, requirements_json=?, capabilities_json=?, verified_at=?,
			created_at=?, updated_at=? WHERE name=?`,
			string(p.TargetKind), p.Kind, p.ImageRef, p.ImageDigest, string(p.Status),
			p.RequirementsJSON, p.CapabilitiesJSON, formatOptionalTime(p.VerifiedAt),
			formatTime(p.CreatedAt), formatTime(p.UpdatedAt), p.Name)
		return mapConstraintErr(err)
	})
}

func scanToolProfile(sc scanner) (domain.ToolProfile, error) {
	var p domain.ToolProfile
	var targetKind, status, verifiedAt, createdAt, updatedAt string
	if err := sc.Scan(&p.Name, &targetKind, &p.Kind, &p.ImageRef, &p.ImageDigest,
		&status, &p.RequirementsJSON, &p.CapabilitiesJSON, &verifiedAt, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.TargetKind = domain.AppTargetKind(targetKind)
	p.Status = domain.ToolProfileStatus(status)
	p.VerifiedAt = parseOptionalTime(verifiedAt)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) GetToolProfile(ctx context.Context, name string) (*domain.ToolProfile, error) {
	p, err := scanToolProfile(s.db.QueryRowContext(ctx, `SELECT `+toolProfileCols+` FROM tool_profiles WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListToolProfiles(ctx context.Context) ([]domain.ToolProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+toolProfileCols+` FROM tool_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ToolProfile{}
	for rows.Next() {
		p, err := scanToolProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateToolProfileStatus advances a tool profile state machine and records
// digest/verification time when supplied.
func (s *Store) UpdateToolProfileStatus(ctx context.Context, name string, status domain.ToolProfileStatus, imageDigest string, verifiedAt time.Time) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		p, err := scanToolProfile(conn.QueryRowContext(ctx, `SELECT `+toolProfileCols+` FROM tool_profiles WHERE name=?`, name))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !p.Status.CanTransitionTo(status) {
			return v4InvalidTransition("tool profile", p.Status, status)
		}
		if strings.TrimSpace(imageDigest) != "" {
			p.ImageDigest = strings.TrimSpace(imageDigest)
		}
		if !verifiedAt.IsZero() {
			p.VerifiedAt = verifiedAt.UTC()
		}
		p.Status = status
		p.UpdatedAt = s.nowUTC()
		if err := p.Validate(); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `UPDATE tool_profiles SET status=?, image_digest=?,
			verified_at=?, updated_at=? WHERE name=?`,
			string(p.Status), p.ImageDigest, formatOptionalTime(p.VerifiedAt),
			formatTime(p.UpdatedAt), name)
		return mapConstraintErr(err)
	})
}

// --- MITM sessions ---

const mitmSessionSelectCols = `id, engagement_id, COALESCE(target_id,''),
	COALESCE(app_artifact_id,''), status, profile, ca_ref,
	COALESCE(capture_artifact_id,''), error_code, created_at, updated_at`

const mitmSessionInsertCols = `id, engagement_id, target_id, app_artifact_id, status,
	profile, ca_ref, capture_artifact_id, error_code, created_at, updated_at`

func (s *Store) normalizeMITMSession(m domain.MITMSession) domain.MITMSession {
	if m.Status == "" {
		m.Status = domain.MITMSessionStarting
	}
	m.CreatedAt, m.UpdatedAt = s.v4Times(m.CreatedAt, m.UpdatedAt)
	return m
}

func (s *Store) CreateMITMSession(ctx context.Context, m domain.MITMSession) error {
	if err := v4RequireStoreID("mitm session id", m.ID); err != nil {
		return err
	}
	m = s.normalizeMITMSession(m)
	if err := m.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO mitm_sessions (`+mitmSessionInsertCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		m.ID, m.EngagementID, nullableID(m.TargetID), nullableID(m.AppArtifactID),
		string(m.Status), m.Profile, m.CARef, nullableID(m.CaptureArtifactID),
		m.ErrorCode, formatTime(m.CreatedAt), formatTime(m.UpdatedAt))
	return mapConstraintErr(err)
}

func scanMITMSession(sc scanner) (domain.MITMSession, error) {
	var m domain.MITMSession
	var status, createdAt, updatedAt string
	if err := sc.Scan(&m.ID, &m.EngagementID, &m.TargetID, &m.AppArtifactID,
		&status, &m.Profile, &m.CARef, &m.CaptureArtifactID, &m.ErrorCode,
		&createdAt, &updatedAt); err != nil {
		return m, err
	}
	m.Status = domain.MITMSessionStatus(status)
	m.CreatedAt = parseTime(createdAt)
	m.UpdatedAt = parseTime(updatedAt)
	return m, nil
}

func (s *Store) GetMITMSession(ctx context.Context, id string) (*domain.MITMSession, error) {
	m, err := scanMITMSession(s.db.QueryRowContext(ctx, `SELECT `+mitmSessionSelectCols+` FROM mitm_sessions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Store) ListMITMSessions(ctx context.Context, engagementID string) ([]domain.MITMSession, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+mitmSessionSelectCols+` FROM mitm_sessions WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.MITMSession{}
	for rows.Next() {
		m, err := scanMITMSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) UpdateMITMSessionStatus(ctx context.Context, id string, status domain.MITMSessionStatus) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanMITMSession(conn.QueryRowContext(ctx,
			`SELECT `+mitmSessionSelectCols+` FROM mitm_sessions WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !current.Status.CanTransitionTo(status) {
			return v4InvalidTransition("mitm session", current.Status, status)
		}
		_, err = conn.ExecContext(ctx, `UPDATE mitm_sessions SET status=?, updated_at=? WHERE id=?`,
			string(status), formatTime(s.nowUTC()), id)
		return mapConstraintErr(err)
	})
}

// --- IAP fixtures, SKUs, orders, receipts and ledger ---

const iapFixtureCols = `id, engagement_id, name, status, seed_json, created_at, updated_at`

func (s *Store) normalizeIAPFixture(f domain.IAPFixture) domain.IAPFixture {
	if f.Status == "" {
		f.Status = domain.IAPFixtureCreated
	}
	f.SeedJSON = v4JSONOr(f.SeedJSON, "{}")
	f.CreatedAt, f.UpdatedAt = s.v4Times(f.CreatedAt, f.UpdatedAt)
	return f
}

func (s *Store) CreateIAPFixture(ctx context.Context, f domain.IAPFixture) error {
	if err := v4RequireStoreID("iap fixture id", f.ID); err != nil {
		return err
	}
	f = s.normalizeIAPFixture(f)
	if err := f.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO iap_fixtures (`+iapFixtureCols+`) VALUES (?,?,?,?,?,?,?)`,
		f.ID, f.EngagementID, f.Name, string(f.Status), f.SeedJSON,
		formatTime(f.CreatedAt), formatTime(f.UpdatedAt))
	return mapConstraintErr(err)
}

func scanIAPFixture(sc scanner) (domain.IAPFixture, error) {
	var f domain.IAPFixture
	var status, createdAt, updatedAt string
	if err := sc.Scan(&f.ID, &f.EngagementID, &f.Name, &status, &f.SeedJSON, &createdAt, &updatedAt); err != nil {
		return f, err
	}
	f.Status = domain.IAPFixtureStatus(status)
	f.CreatedAt = parseTime(createdAt)
	f.UpdatedAt = parseTime(updatedAt)
	return f, nil
}

func (s *Store) GetIAPFixture(ctx context.Context, id string) (*domain.IAPFixture, error) {
	f, err := scanIAPFixture(s.db.QueryRowContext(ctx, `SELECT `+iapFixtureCols+` FROM iap_fixtures WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) ListIAPFixtures(ctx context.Context, engagementID string) ([]domain.IAPFixture, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+iapFixtureCols+` FROM iap_fixtures WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.IAPFixture{}
	for rows.Next() {
		f, err := scanIAPFixture(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) UpdateIAPFixtureStatus(ctx context.Context, id string, status domain.IAPFixtureStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown iap fixture status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE iap_fixtures SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const iapSKUCols = `id, fixture_id, sku, kind, price_cents, currency, metadata_json, created_at, updated_at`

func (s *Store) normalizeIAPSKU(sku domain.IAPSKU) domain.IAPSKU {
	sku.MetadataJSON = v4JSONOr(sku.MetadataJSON, "{}")
	sku.CreatedAt, sku.UpdatedAt = s.v4Times(sku.CreatedAt, sku.UpdatedAt)
	return sku
}

func (s *Store) CreateIAPSKU(ctx context.Context, sku domain.IAPSKU) error {
	if err := v4RequireStoreID("iap sku id", sku.ID); err != nil {
		return err
	}
	sku = s.normalizeIAPSKU(sku)
	if err := sku.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO iap_skus (`+iapSKUCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		sku.ID, sku.FixtureID, sku.SKU, string(sku.Kind), sku.PriceCents,
		sku.Currency, sku.MetadataJSON, formatTime(sku.CreatedAt), formatTime(sku.UpdatedAt))
	return mapConstraintErr(err)
}

func scanIAPSKU(sc scanner) (domain.IAPSKU, error) {
	var sku domain.IAPSKU
	var kind, createdAt, updatedAt string
	if err := sc.Scan(&sku.ID, &sku.FixtureID, &sku.SKU, &kind, &sku.PriceCents,
		&sku.Currency, &sku.MetadataJSON, &createdAt, &updatedAt); err != nil {
		return sku, err
	}
	sku.Kind = domain.IAPSKUKind(kind)
	sku.CreatedAt = parseTime(createdAt)
	sku.UpdatedAt = parseTime(updatedAt)
	return sku, nil
}

func (s *Store) GetIAPSKU(ctx context.Context, fixtureID, skuCode string) (*domain.IAPSKU, error) {
	sku, err := scanIAPSKU(s.db.QueryRowContext(ctx,
		`SELECT `+iapSKUCols+` FROM iap_skus WHERE fixture_id=? AND sku=?`, fixtureID, skuCode))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &sku, nil
}

func (s *Store) ListIAPSKUs(ctx context.Context, fixtureID string) ([]domain.IAPSKU, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+iapSKUCols+` FROM iap_skus WHERE fixture_id=? ORDER BY sku, id`, fixtureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.IAPSKU{}
	for rows.Next() {
		sku, err := scanIAPSKU(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sku)
	}
	return out, rows.Err()
}

const iapOrderCols = `id, fixture_id, account_id, sku, quantity, total_cents, status, created_at, updated_at`

func (s *Store) normalizeIAPOrder(o domain.IAPOrder) domain.IAPOrder {
	if o.Status == "" {
		o.Status = domain.IAPOrderPending
	}
	o.CreatedAt, o.UpdatedAt = s.v4Times(o.CreatedAt, o.UpdatedAt)
	return o
}

func (s *Store) CreateIAPOrder(ctx context.Context, o domain.IAPOrder) error {
	if err := v4RequireStoreID("iap order id", o.ID); err != nil {
		return err
	}
	o = s.normalizeIAPOrder(o)
	if err := o.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO iap_orders (`+iapOrderCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		o.ID, o.FixtureID, o.AccountID, o.SKU, o.Quantity, o.TotalCents,
		string(o.Status), formatTime(o.CreatedAt), formatTime(o.UpdatedAt))
	return mapConstraintErr(err)
}

func scanIAPOrder(sc scanner) (domain.IAPOrder, error) {
	var o domain.IAPOrder
	var status, createdAt, updatedAt string
	if err := sc.Scan(&o.ID, &o.FixtureID, &o.AccountID, &o.SKU, &o.Quantity,
		&o.TotalCents, &status, &createdAt, &updatedAt); err != nil {
		return o, err
	}
	o.Status = domain.IAPOrderStatus(status)
	o.CreatedAt = parseTime(createdAt)
	o.UpdatedAt = parseTime(updatedAt)
	return o, nil
}

func (s *Store) GetIAPOrder(ctx context.Context, id string) (*domain.IAPOrder, error) {
	o, err := scanIAPOrder(s.db.QueryRowContext(ctx, `SELECT `+iapOrderCols+` FROM iap_orders WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

func (s *Store) ListIAPOrders(ctx context.Context, fixtureID, accountID string) ([]domain.IAPOrder, error) {
	query := `SELECT ` + iapOrderCols + ` FROM iap_orders WHERE fixture_id=?`
	args := []any{fixtureID}
	if accountID != "" {
		query += ` AND account_id=?`
		args = append(args, accountID)
	}
	query += ` ORDER BY created_at, id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.IAPOrder{}
	for rows.Next() {
		o, err := scanIAPOrder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) UpdateIAPOrderStatus(ctx context.Context, id string, status domain.IAPOrderStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown iap order status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE iap_orders SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const iapReceiptCols = `id, fixture_id, account_id, sku, receipt_hash, status, issued_at, consumed_at`

func (s *Store) normalizeIAPReceipt(r domain.IAPReceipt) domain.IAPReceipt {
	if r.Status == "" {
		r.Status = domain.IAPReceiptIssued
	}
	if r.IssuedAt.IsZero() {
		r.IssuedAt = s.nowUTC()
	} else {
		r.IssuedAt = r.IssuedAt.UTC()
	}
	r.ConsumedAt = v4UTCOrZero(r.ConsumedAt)
	return r
}

func (s *Store) CreateIAPReceipt(ctx context.Context, r domain.IAPReceipt) error {
	if err := v4RequireStoreID("iap receipt id", r.ID); err != nil {
		return err
	}
	r = s.normalizeIAPReceipt(r)
	if err := r.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO iap_receipts (`+iapReceiptCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		r.ID, r.FixtureID, r.AccountID, r.SKU, r.ReceiptHash, string(r.Status),
		formatTime(r.IssuedAt), formatOptionalTime(r.ConsumedAt))
	return mapConstraintErr(err)
}

func scanIAPReceipt(sc scanner) (domain.IAPReceipt, error) {
	var r domain.IAPReceipt
	var status, issuedAt, consumedAt string
	if err := sc.Scan(&r.ID, &r.FixtureID, &r.AccountID, &r.SKU, &r.ReceiptHash,
		&status, &issuedAt, &consumedAt); err != nil {
		return r, err
	}
	r.Status = domain.IAPReceiptStatus(status)
	r.IssuedAt = parseTime(issuedAt)
	r.ConsumedAt = parseOptionalTime(consumedAt)
	return r, nil
}

func (s *Store) GetIAPReceipt(ctx context.Context, id string) (*domain.IAPReceipt, error) {
	r, err := scanIAPReceipt(s.db.QueryRowContext(ctx, `SELECT `+iapReceiptCols+` FROM iap_receipts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) GetIAPReceiptByHash(ctx context.Context, fixtureID, receiptHash string) (*domain.IAPReceipt, error) {
	r, err := scanIAPReceipt(s.db.QueryRowContext(ctx,
		`SELECT `+iapReceiptCols+` FROM iap_receipts WHERE fixture_id=? AND receipt_hash=?`, fixtureID, receiptHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListIAPReceipts(ctx context.Context, fixtureID string) ([]domain.IAPReceipt, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+iapReceiptCols+` FROM iap_receipts WHERE fixture_id=? ORDER BY issued_at, id`, fixtureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.IAPReceipt{}
	for rows.Next() {
		r, err := scanIAPReceipt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateIAPReceiptStatus(ctx context.Context, id string, status domain.IAPReceiptStatus, consumedAt time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("unknown iap receipt status %q", status)
	}
	var consumed string
	if !consumedAt.IsZero() {
		consumed = formatTime(consumedAt.UTC())
	} else if status != domain.IAPReceiptIssued {
		consumed = formatTime(s.nowUTC())
	}
	res, err := s.db.ExecContext(ctx, `UPDATE iap_receipts SET status=?,
		consumed_at=CASE WHEN ?<>'' THEN ? ELSE consumed_at END WHERE id=?`,
		string(status), consumed, consumed, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const iapLedgerEntryCols = `id, fixture_id, account_id, currency, delta, balance_after, reason, created_at`

func (s *Store) CreateIAPLedgerEntry(ctx context.Context, e domain.IAPLedgerEntry) error {
	if err := v4RequireStoreID("iap ledger entry id", e.ID); err != nil {
		return err
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = s.nowUTC()
	} else {
		e.CreatedAt = e.CreatedAt.UTC()
	}
	if err := e.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO iap_ledger_entries (`+iapLedgerEntryCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		e.ID, e.FixtureID, e.AccountID, e.Currency, e.Delta, e.BalanceAfter,
		e.Reason, formatTime(e.CreatedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListIAPLedgerEntries(ctx context.Context, fixtureID, accountID string) ([]domain.IAPLedgerEntry, error) {
	query := `SELECT ` + iapLedgerEntryCols + ` FROM iap_ledger_entries WHERE fixture_id=?`
	args := []any{fixtureID}
	if accountID != "" {
		query += ` AND account_id=?`
		args = append(args, accountID)
	}
	query += ` ORDER BY created_at, id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.IAPLedgerEntry{}
	for rows.Next() {
		var e domain.IAPLedgerEntry
		var createdAt string
		if err := rows.Scan(&e.ID, &e.FixtureID, &e.AccountID, &e.Currency,
			&e.Delta, &e.BalanceAfter, &e.Reason, &createdAt); err != nil {
			return nil, err
		}
		e.CreatedAt = parseTime(createdAt)
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Impact proofs ---

const impactProofSelectCols = `id, engagement_id, goal, kind, target_ref, before_json,
	after_json, proof_sha256, evidence_ids_json, exploit_actor, verified_by, status,
	created_at, updated_at`

func (s *Store) normalizeImpactProof(p domain.ImpactProof) domain.ImpactProof {
	if p.Status == "" {
		p.Status = domain.ImpactProofDraft
	}
	if p.EvidenceIDs == nil {
		p.EvidenceIDs = []string{}
	}
	p.CreatedAt, p.UpdatedAt = s.v4Times(p.CreatedAt, p.UpdatedAt)
	return p
}

func (s *Store) CreateImpactProof(ctx context.Context, p domain.ImpactProof) error {
	if err := v4RequireStoreID("impact proof id", p.ID); err != nil {
		return err
	}
	p = s.normalizeImpactProof(p)
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Status != domain.ImpactProofDraft {
		return fmt.Errorf("%w: impact proof must be created in draft status, got %s", ErrConflict, p.Status)
	}
	evidenceIDsJSON, err := v4MarshalStringList(p.EvidenceIDs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO impact_proofs (`+impactProofSelectCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.EngagementID, string(p.Goal), p.Kind, p.TargetRef,
		p.BeforeJSON, p.AfterJSON, p.ProofSHA256, evidenceIDsJSON, p.ExploitActor,
		p.VerifiedBy, string(p.Status), formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func scanImpactProof(sc scanner) (domain.ImpactProof, error) {
	var p domain.ImpactProof
	var goal, evidenceIDsJSON, status, createdAt, updatedAt string
	if err := sc.Scan(&p.ID, &p.EngagementID, &goal, &p.Kind, &p.TargetRef,
		&p.BeforeJSON, &p.AfterJSON, &p.ProofSHA256, &evidenceIDsJSON,
		&p.ExploitActor, &p.VerifiedBy, &status, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.Goal = domain.ImpactGoalV4(goal)
	evidenceIDs, err := v4UnmarshalStringList("impact_proofs.evidence_ids_json", evidenceIDsJSON)
	if err != nil {
		return domain.ImpactProof{}, err
	}
	p.EvidenceIDs = evidenceIDs
	p.Status = domain.ImpactProofStatus(status)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) GetImpactProof(ctx context.Context, id string) (*domain.ImpactProof, error) {
	p, err := scanImpactProof(s.db.QueryRowContext(ctx, `SELECT `+impactProofSelectCols+` FROM impact_proofs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListImpactProofs(ctx context.Context, engagementID string) ([]domain.ImpactProof, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+impactProofSelectCols+` FROM impact_proofs WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ImpactProof{}
	for rows.Next() {
		p, err := scanImpactProof(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateImpactProofStatus enforces draft -> verified|rejected, immutable
// terminal states and verifier independence (verifier cannot equal the exploit
// actor).
func (s *Store) UpdateImpactProofStatus(ctx context.Context, id string, status domain.ImpactProofStatus, verifiedBy string) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		p, err := scanImpactProof(conn.QueryRowContext(ctx, `SELECT `+impactProofSelectCols+` FROM impact_proofs WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !p.Status.CanTransitionTo(status) {
			return v4InvalidTransition("impact proof", p.Status, status)
		}
		p.Status = status
		p.VerifiedBy = strings.TrimSpace(verifiedBy)
		p.UpdatedAt = s.nowUTC()
		if err := p.Validate(); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `UPDATE impact_proofs SET status=?, verified_by=?, updated_at=? WHERE id=?`,
			string(p.Status), p.VerifiedBy, formatTime(p.UpdatedAt), id)
		return mapConstraintErr(err)
	})
}

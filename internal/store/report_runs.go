package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// U4 report run/export/PoC package persistence (migration 00028).

const reportRunCols = `id, engagement_id, run_id, profile, language, input_hash, status, artifact_id, created_at, updated_at`
const reportExportCols = `id, report_run_id, format, artifact_id, sha256, size_bytes, created_at`
const pocPackageCols = `id, finding_id, poc_id, package_artifact_id, manifest_sha256, entrypoint, language, status, created_at, updated_at`

func normalizeReportRunForCreate(r domain.ReportRun, now time.Time) (domain.ReportRun, error) {
	if strings.TrimSpace(r.ID) == "" {
		return r, errors.New("report run id is required")
	}
	if strings.TrimSpace(r.EngagementID) == "" {
		return r, errors.New("report run engagement_id is required")
	}
	if r.Profile == "" {
		r.Profile = domain.DefaultReportProfile
	}
	if !r.Profile.Valid() {
		return r, fmt.Errorf("unknown report profile %q", r.Profile)
	}
	if r.Language == "" {
		r.Language = domain.DefaultReportLanguage
	}
	if !r.Language.Valid() {
		return r, fmt.Errorf("unknown report language %q", r.Language)
	}
	if strings.TrimSpace(r.InputHash) == "" {
		return r, errors.New("report run input_hash is required")
	}
	if r.Status == "" {
		r.Status = domain.ReportRunStatusPending
	}
	if !r.Status.Valid() {
		return r, fmt.Errorf("unknown report run status %q", r.Status)
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	} else {
		r.CreatedAt = r.CreatedAt.UTC()
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = r.CreatedAt
	} else {
		r.UpdatedAt = r.UpdatedAt.UTC()
	}
	return r, nil
}

func (s *Store) CreateReportRun(ctx context.Context, rr domain.ReportRun) error {
	rr, err := normalizeReportRunForCreate(rr, s.nowUTC())
	if err != nil {
		return err
	}
	rr.ID = s.SanitizeText(rr.ID)
	rr.EngagementID = s.SanitizeText(rr.EngagementID)
	rr.RunID = s.SanitizeText(rr.RunID)
	rr.InputHash = s.SanitizeText(rr.InputHash)
	rr.ArtifactID = s.SanitizeText(rr.ArtifactID)
	_, err = s.db.ExecContext(ctx, `INSERT INTO report_runs (`+reportRunCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		rr.ID, rr.EngagementID, rr.RunID, string(rr.Profile), string(rr.Language), rr.InputHash,
		string(rr.Status), rr.ArtifactID, formatTime(rr.CreatedAt), formatTime(rr.UpdatedAt))
	return mapConstraintErr(err)
}

func scanReportRun(sc scanner) (domain.ReportRun, error) {
	var r domain.ReportRun
	var profile, language, status, createdAt, updatedAt string
	if err := sc.Scan(&r.ID, &r.EngagementID, &r.RunID, &profile, &language, &r.InputHash, &status, &r.ArtifactID, &createdAt, &updatedAt); err != nil {
		return r, err
	}
	r.Profile = domain.ReportProfile(profile)
	if !r.Profile.Valid() {
		return domain.ReportRun{}, fmt.Errorf("stored report run %s has invalid profile %q", r.ID, profile)
	}
	r.Language = domain.ReportLanguage(language)
	if !r.Language.Valid() {
		return domain.ReportRun{}, fmt.Errorf("stored report run %s has invalid language %q", r.ID, language)
	}
	r.Status = domain.ReportRunStatus(status)
	if !r.Status.Valid() {
		return domain.ReportRun{}, fmt.Errorf("stored report run %s has invalid status %q", r.ID, status)
	}
	r.CreatedAt = parseTime(createdAt)
	r.UpdatedAt = parseTime(updatedAt)
	return r, nil
}

func (s *Store) GetReportRun(ctx context.Context, id string) (*domain.ReportRun, error) {
	r, err := scanReportRun(s.db.QueryRowContext(ctx, `SELECT `+reportRunCols+` FROM report_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) listReportRuns(ctx context.Context, q string, args ...any) ([]domain.ReportRun, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ReportRun{}
	for rows.Next() {
		r, err := scanReportRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListReportRunsByEngagement(ctx context.Context, engagementID string) ([]domain.ReportRun, error) {
	return s.listReportRuns(ctx, `SELECT `+reportRunCols+` FROM report_runs WHERE engagement_id=? ORDER BY created_at DESC, id DESC`, engagementID)
}

func (s *Store) ListReportRunsByRun(ctx context.Context, runID string) ([]domain.ReportRun, error) {
	return s.listReportRuns(ctx, `SELECT `+reportRunCols+` FROM report_runs WHERE run_id=? ORDER BY created_at DESC, id DESC`, runID)
}

// ListReportRunsByScope returns deterministic newest-first profile report
// runs filtered by optional engagement/run/profile/language, with bounded
// limit/offset pagination and total count.
func (s *Store) ListReportRunsByScope(ctx context.Context, engagementID, runID string, profile domain.ReportProfile, language domain.ReportLanguage, limit, offset int) ([]domain.ReportRun, int, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	where := ` WHERE 1=1`
	args := []any{}
	if v := strings.TrimSpace(engagementID); v != "" {
		where += ` AND engagement_id=?`
		args = append(args, v)
	}
	if v := strings.TrimSpace(runID); v != "" {
		where += ` AND run_id=?`
		args = append(args, v)
	}
	if profile != "" {
		if !profile.Valid() {
			return nil, 0, fmt.Errorf("unknown report profile %q", profile)
		}
		where += ` AND profile=?`
		args = append(args, string(profile))
	}
	if language != "" {
		if !language.Valid() {
			return nil, 0, fmt.Errorf("unknown report language %q", language)
		}
		where += ` AND language=?`
		args = append(args, string(language))
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM report_runs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := `SELECT ` + reportRunCols + ` FROM report_runs` + where + ` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := s.listReportRuns(ctx, q, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

func (s *Store) UpdateReportRunStatus(ctx context.Context, id string, status domain.ReportRunStatus, artifactID string) error {
	if !status.Valid() {
		return fmt.Errorf("unknown report run status %q", status)
	}
	now := s.nowUTC()
	res, err := s.db.ExecContext(ctx, `UPDATE report_runs SET status=?, artifact_id=?, updated_at=? WHERE id=?`,
		string(status), artifactID, formatTime(now), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateReportExport(ctx context.Context, ex domain.ReportExport) error {
	if strings.TrimSpace(ex.ID) == "" {
		return errors.New("report export id is required")
	}
	if strings.TrimSpace(ex.ReportRunID) == "" {
		return errors.New("report export report_run_id is required")
	}
	if !ex.Format.Valid() {
		return fmt.Errorf("unknown report export format %q", ex.Format)
	}
	if ex.SizeBytes < 0 {
		return errors.New("report export size_bytes must be non-negative")
	}
	if ex.CreatedAt.IsZero() {
		ex.CreatedAt = s.nowUTC()
	} else {
		ex.CreatedAt = ex.CreatedAt.UTC()
	}
	ex.ID = s.SanitizeText(ex.ID)
	ex.ReportRunID = s.SanitizeText(ex.ReportRunID)
	ex.ArtifactID = s.SanitizeText(ex.ArtifactID)
	ex.SHA256 = s.SanitizeText(ex.SHA256)
	_, err := s.db.ExecContext(ctx, `INSERT INTO report_exports (`+reportExportCols+`) VALUES (?,?,?,?,?,?,?)`,
		ex.ID, ex.ReportRunID, string(ex.Format), ex.ArtifactID, ex.SHA256, ex.SizeBytes, formatTime(ex.CreatedAt))
	return mapConstraintErr(err)
}

func scanReportExport(sc scanner) (domain.ReportExport, error) {
	var ex domain.ReportExport
	var format, createdAt string
	if err := sc.Scan(&ex.ID, &ex.ReportRunID, &format, &ex.ArtifactID, &ex.SHA256, &ex.SizeBytes, &createdAt); err != nil {
		return ex, err
	}
	ex.Format = domain.ReportFormat(format)
	if !ex.Format.Valid() {
		return domain.ReportExport{}, fmt.Errorf("stored report export %s has invalid format %q", ex.ID, format)
	}
	ex.CreatedAt = parseTime(createdAt)
	return ex, nil
}

func (s *Store) listReportExports(ctx context.Context, q string, args ...any) ([]domain.ReportExport, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ReportExport{}
	for rows.Next() {
		ex, err := scanReportExport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ex)
	}
	return out, rows.Err()
}

func (s *Store) ListReportExportsByReportRun(ctx context.Context, reportRunID string) ([]domain.ReportExport, error) {
	return s.listReportExports(ctx, `SELECT `+reportExportCols+` FROM report_exports WHERE report_run_id=? ORDER BY created_at, id`, reportRunID)
}

func (s *Store) GetLatestReportExport(ctx context.Context, reportRunID string) (*domain.ReportExport, error) {
	ex, err := scanReportExport(s.db.QueryRowContext(ctx, `SELECT `+reportExportCols+` FROM report_exports WHERE report_run_id=? ORDER BY created_at DESC, id DESC LIMIT 1`, reportRunID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ex, nil
}

func normalizePOCPackageForCreate(p domain.POCPackage, now time.Time) (domain.POCPackage, error) {
	if strings.TrimSpace(p.ID) == "" {
		return p, errors.New("poc package id is required")
	}
	if strings.TrimSpace(p.FindingID) == "" || strings.TrimSpace(p.POCID) == "" {
		return p, errors.New("poc package finding_id and poc_id are required")
	}
	if p.Status == "" {
		p.Status = domain.POCPackageStatusDraft
	}
	if !p.Status.Valid() {
		return p, fmt.Errorf("unknown poc package status %q", p.Status)
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	} else {
		p.CreatedAt = p.CreatedAt.UTC()
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	} else {
		p.UpdatedAt = p.UpdatedAt.UTC()
	}
	return p, nil
}

func (s *Store) CreatePOCPackage(ctx context.Context, p domain.POCPackage) error {
	p, err := normalizePOCPackageForCreate(p, s.nowUTC())
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO poc_packages (`+pocPackageCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.FindingID, p.POCID, p.PackageArtifactID, p.ManifestSHA256, p.Entrypoint, p.Language,
		string(p.Status), formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func scanPOCPackage(sc scanner) (domain.POCPackage, error) {
	var p domain.POCPackage
	var status, createdAt, updatedAt string
	if err := sc.Scan(&p.ID, &p.FindingID, &p.POCID, &p.PackageArtifactID, &p.ManifestSHA256, &p.Entrypoint, &p.Language, &status, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.Status = domain.POCPackageStatus(status)
	if !p.Status.Valid() {
		return domain.POCPackage{}, fmt.Errorf("stored poc package %s has invalid status %q", p.ID, status)
	}
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) GetPOCPackage(ctx context.Context, id string) (*domain.POCPackage, error) {
	p, err := scanPOCPackage(s.db.QueryRowContext(ctx, `SELECT `+pocPackageCols+` FROM poc_packages WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) GetLatestPOCPackageByPOC(ctx context.Context, pocID string) (*domain.POCPackage, error) {
	p, err := scanPOCPackage(s.db.QueryRowContext(ctx, `SELECT `+pocPackageCols+` FROM poc_packages WHERE poc_id=? ORDER BY created_at DESC, id DESC LIMIT 1`, pocID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListPOCPackagesByFinding(ctx context.Context, findingID string) ([]domain.POCPackage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+pocPackageCols+` FROM poc_packages WHERE finding_id=? ORDER BY created_at, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.POCPackage{}
	for rows.Next() {
		p, err := scanPOCPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpdatePOCPackageStatus(ctx context.Context, id string, status domain.POCPackageStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown poc package status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE poc_packages SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListEvidenceByEngagement lists canonical evidence for an engagement ordered
// by created_at then id.
func (s *Store) ListEvidenceByEngagement(ctx context.Context, engagementID string) ([]domain.Evidence, error) {
	return s.listEvidence(ctx, "engagement_id=?", engagementID)
}

// ListPOCRunByPOC lists replay runs for a PoC ordered by started_at then id.
func (s *Store) ListPOCRunByPOC(ctx context.Context, pocID string) ([]domain.POCRun, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+pocRunCols+` FROM poc_runs WHERE poc_id=? ORDER BY started_at, id`, pocID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.POCRun{}
	for rows.Next() {
		r, err := scanPOCRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListCleanupActionsByEngagement lists cleanup actions for an engagement
// ordered by created_at then id.
func (s *Store) ListCleanupActionsByEngagement(ctx context.Context, engagementID string) ([]domain.CleanupAction, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cleanupActionCols+` FROM cleanup_actions WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CleanupAction{}
	for rows.Next() {
		a, err := scanCleanupAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListPersistenceItemsByEngagement lists persistence items for an engagement
// ordered by created_at then id.
func (s *Store) ListPersistenceItemsByEngagement(ctx context.Context, engagementID string) ([]domain.PersistenceItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+persistenceItemCols+` FROM persistence_items WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PersistenceItem{}
	for rows.Next() {
		item, err := scanPersistenceItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
